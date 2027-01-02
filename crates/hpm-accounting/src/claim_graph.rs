//! Unique Custody-Root Claim Graph & Anti-Double-Counting Engine (`FC-09`, `SPEC-04 §2.1`).
//!
//! Every onchain entitlement is keyed by a unique [`CustodyRootKey`]
//! `(chain, owner, protocol, receipt_asset, token_id)`. Even when a pledged receipt is referenced
//! across multiple analytical branches (e.g., nested yield-tree decomposition AND collateralized
//! borrowing), portfolio NAV aggregation deduplicates strictly by custody root, verifies
//! attribution conservation via `hpm-kernel`, excludes `LookThroughOnly` / pledged layers via
//! `hpm-kernel::aggregate_tree_nav`, and bounds realizable value by actual exit capacity.

use alloy_primitives::{Address, B256, U256};
use hashbrown::HashTable;
use hashbrown::hash_table::Entry;
use hpm_domain::{
    AssetId, AssetKind, CanonicalWriter, Chain, Debt, Health, PositionId, ProtocolId,
    ReceiptStandard,
};
use hpm_kernel::{CustodyNodeMode, KernelMathError, Rounding, verify_claim_attribution};
use serde::{Deserialize, Serialize};
use smallvec::{SmallVec, smallvec};

use crate::error::AccountingError;
use crate::signed_math::checked_mul_div_u256_val;

mod serde_custody_mode {
    use hpm_kernel::CustodyNodeMode;
    use serde::{Deserialize, Deserializer, Serializer, de};

    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde(with) serialize contract requires &T parameter"
    )]
    pub(super) fn serialize<S: Serializer>(
        mode: &CustodyNodeMode,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let tag = match mode {
            CustodyNodeMode::Held => "held",
            CustodyNodeMode::LookThroughOnly => "look_through_only",
        };
        serializer.serialize_str(tag)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<CustodyNodeMode, D::Error> {
        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "held" => Ok(CustodyNodeMode::Held),
            "look_through_only" => Ok(CustodyNodeMode::LookThroughOnly),
            other => Err(de::Error::custom(format!(
                "invalid custody_mode '{other}', expected 'held' or 'look_through_only'"
            ))),
        }
    }
}

/// Dense 4-byte handle into [`ClaimGraph`]'s contiguous arena (zero `Box` per node).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClaimNodeId(pub u32);

/// Unique onchain custody root identifying a single onchain entitlement (`FC-09`, `SPEC-04 §2.1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CustodyRootKey {
    /// Network where the claim resides.
    pub chain: Chain,
    /// Beneficial owner or custodian address.
    pub owner: Address,
    /// Protocol issuing or custoding the receipt.
    pub protocol: ProtocolId,
    /// Receipt asset identifier (native gas currency, ERC-20 token, vault share, or NFT collection).
    pub receipt_asset: AssetId,
    /// `Some(token_id)` for non-fungible ERC-721 positions (e.g., Slipstream CLMM), `None` for
    /// fungible ERC-20 / native / ERC-4626 claims.
    pub token_id: Option<U256>,
}

#[inline]
const fn mix_u64(state: u64, value: u64) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    state.rotate_left(5).wrapping_mul(K) ^ value
}

#[inline]
const fn mix_address(state: u64, addr: Address) -> u64 {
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
    ] = addr.0.0;
    let lo = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let hi = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
    let tail = u64::from_le_bytes([b16, b17, b18, b19, 0, 0, 0, 0]);
    mix_u64(mix_u64(mix_u64(state, lo), hi), tail)
}

/// Deterministic, allocation-free 64-bit hash over all fields of [`CustodyRootKey`] with final
/// `SplitMix` avalanche so both H2 SIMD tags (high bits) and bucket indices (low bits) distribute
/// uniformly even for sequential synthetic addresses.
#[inline]
fn hash_custody_root(root: &CustodyRootKey) -> u64 {
    const SEED: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut h = mix_u64(SEED, root.chain.chain_id().0);
    h = mix_address(h, root.owner);
    h = mix_u64(h, u64::from(root.protocol.as_u8()));
    h = mix_u64(h, root.receipt_asset.chain.chain_id().0);
    h = match root.receipt_asset.kind {
        AssetKind::Native => mix_u64(h, 0),
        AssetKind::Erc20(addr) => mix_address(mix_u64(h, 1), addr),
    };
    if let Some(id) = root.token_id {
        let [l0, l1, l2, l3] = *id.as_limbs();
        h = mix_u64(h, 1);
        h = mix_u64(h, l0);
        h = mix_u64(h, l1);
        h = mix_u64(h, l2);
        h = mix_u64(h, l3);
    } else {
        h = mix_u64(h, 0);
    }
    h ^= h.wrapping_shr(33);
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h.wrapping_shr(33);
    h
}

impl CustodyRootKey {
    /// Computes the canonical, domain-separated BLAKE3 digest uniquely identifying this custody root.
    #[must_use]
    pub fn canonical_hash(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v1/custody-root");
        w.write_u64(self.chain.chain_id().0)
            .write_address(self.owner)
            .write_str(self.protocol.tag())
            .write_asset_id(self.receipt_asset);
        match self.token_id {
            Some(id) => {
                w.write_u8(1).write_u256(id);
            }
            None => {
                w.write_u8(0);
            }
        }
        w.finalize()
    }
}

/// Single observed onchain ownership claim at a unique [`CustodyRootKey`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnershipClaim {
    /// Unique custody root key.
    pub root: CustodyRootKey,
    /// Token / receipt standard (`Erc20Fungible`, `Erc4626Share`, `Erc721Nft`, etc.).
    pub standard: ReceiptStandard,
    /// Observed onchain quantity in smallest receipt units.
    pub observed_quantity: U256,
    /// Optional real market exit capacity in receipt units (`FC-09` exit-capacity bound).
    /// When `Some(cap)` and `cap < observed_quantity`, realizable valuation is capped at `cap`!
    pub exit_capacity_quantity: Option<U256>,
    /// Accounting custody mode (`Held` vs. `LookThroughOnly`).
    #[serde(with = "serde_custody_mode")]
    pub custody_mode: CustodyNodeMode,
    /// Optional outer wrapper custody root into which this receipt is pledged/wrapped.
    /// Any claim with `pledged_into.is_some()` is strictly excluded from held NAV aggregation.
    pub pledged_into: Option<CustodyRootKey>,
    /// Mark-to-model valuation in smallest units of portfolio `base_currency`.
    pub mark_value_base: U256,
    /// Realizable unwind valuation in smallest units of portfolio `base_currency` (prior to
    /// capacity capping; capacity scaling is enforced deterministically).
    pub realizable_value_base: U256,
}

impl OwnershipClaim {
    /// Returns `true` iff this claim is an actually held outermost custody root (not look-through
    /// only and not pledged into an outer wrapper).
    #[must_use]
    pub const fn is_effectively_held(&self) -> bool {
        matches!(self.custody_mode, CustodyNodeMode::Held) && self.pledged_into.is_none()
    }

    /// Computes the capacity-bounded realizable value in smallest units of `base_currency`
    /// (`FC-09` exit capacity bound, rounded conservatively `Rounding::Down`).
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::Math`] if proportional capacity scaling overflows.
    pub fn capacity_bounded_realizable_base(&self) -> Result<U256, AccountingError> {
        let Some(cap) = self.exit_capacity_quantity else {
            return Ok(self.realizable_value_base);
        };
        if self.observed_quantity.is_zero() || cap >= self.observed_quantity {
            return Ok(self.realizable_value_base);
        }
        if let (Ok(real_128), Ok(cap_128), Ok(obs_128)) = (
            u128::try_from(self.realizable_value_base),
            u128::try_from(cap),
            u128::try_from(self.observed_quantity),
        ) && let Some(prod) = real_128.checked_mul(cap_128)
            && let Some(quot) = prod.checked_div(obs_128)
        {
            return Ok(U256::from(quot));
        }
        checked_mul_div_u256_val(
            self.realizable_value_base,
            cap,
            self.observed_quantity,
            Rounding::Down,
        )
    }
}

/// Deterministic attribution assigning a portion of an [`OwnershipClaim`] to a logical
/// [`PositionId`] (supports shared fungible receipts across multiple strategies).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimAttribution {
    /// Target unique custody root.
    pub root: CustodyRootKey,
    /// Logical position receiving this attribution.
    pub position_id: PositionId,
    /// Analytical branch tag (e.g., `"yield_tree"` vs `"lending_collateral"`).
    pub branch_tag: String,
    /// Attributed quantity in smallest receipt units.
    pub quantity: U256,
    /// Whether this branch view is look-through/display-only (`CustodyNodeMode::LookThroughOnly`)
    /// or primary held ownership (`CustodyNodeMode::Held`).
    #[serde(with = "serde_custody_mode")]
    pub branch_mode: CustodyNodeMode,
}

/// First-class protocol debt liability reconciled at `(chain, owner, protocol, risk_account)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiabilityClaim {
    /// Chain where debt resides.
    pub chain: Chain,
    /// Borrower account address.
    pub owner: Address,
    /// Lending protocol.
    pub protocol: ProtocolId,
    /// Market / risk-account scope identifier (`B256::ZERO` for pooled markets).
    pub risk_account: B256,
    /// Exact typed borrowed liability units.
    pub debt: Debt,
    /// Collateral value in `base_currency` smallest units.
    pub collateral_base: U256,
    /// Debt value in `base_currency` smallest units.
    pub debt_base: U256,
    /// Explicit health representation (`Health::NoDebt` when `debt.raw == 0`).
    pub health: Health,
    /// Whether this debt is already repaid inside the unwind bundle (prevents double subtraction!).
    pub debt_repayment_mode: DebtRepaymentMode,
}

/// Indicates whether a liability is repaid inside an unwind route or remains deducted separately.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed debt-repayment accounting mode preventing double-subtraction"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DebtRepaymentMode {
    /// Liability is NOT repaid inside the unwind route and must be deducted from gross NAV.
    DeductFromGrossNav,
    /// Liability is already repaid inside the synthesized unwind route (NEVER subtract twice!).
    RepaidInsideUnwind,
}

/// Verified attribution summary for a single [`CustodyRootKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedRootAttribution {
    /// Canonical custody root hash.
    pub root_hash: B256,
    /// Observed onchain quantity.
    pub observed_quantity: U256,
    /// Sum of primary held attributions across positions.
    pub total_attributed: U256,
    /// Exact non-negative unallocated / rounding residual (`observed - total_attributed`).
    pub rounding_residual: U256,
}

/// Deduplicated portfolio NAV totals without per-root `canonical_hash()` attribution vectors.
///
/// Enforces the exact same acyclicity, conservation, capacity-bounding, and non-double-subtracted
/// liability invariants as [`DeduplicatedNavSummary`] while skipping per-root EIP-55/BLAKE3
/// hashing when callers only consume aggregate NAV totals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeduplicatedNavTotals {
    /// Portfolio denominator currency.
    pub base_currency: AssetId,
    /// Number of unique effectively held custody roots counted in NAV.
    pub held_root_count: usize,
    /// Number of look-through or pledged roots excluded from NAV sum to prevent double counting.
    pub excluded_look_through_count: usize,
    /// Gross mark-to-model value across unique held custody roots.
    pub gross_mark_base: U256,
    /// Gross capacity-bounded realizable unwind value across unique held custody roots.
    pub gross_realizable_base: U256,
    /// Total liabilities NOT already repaid inside unwinds.
    pub deducted_liabilities_base: U256,
    /// Net mark-to-model portfolio NAV (`gross_mark - deducted_liabilities`, floored at 0).
    pub net_mark_base: U256,
    /// Net realizable portfolio NAV (`gross_realizable - deducted_liabilities`, floored at 0).
    pub net_realizable_base: U256,
    /// Mark-to-model insolvency deficit (`deducted_liabilities - gross_mark`, or `0` when solvent).
    pub mark_insolvency_deficit_base: U256,
    /// Realizable insolvency deficit (`deducted_liabilities - gross_realizable`, or `0` when
    /// solvent).
    pub realizable_insolvency_deficit_base: U256,
    /// Total capacity shortfall where `observed_quantity > exit_capacity_quantity` (`FC-09`).
    pub capacity_haircut_base: U256,
}

/// Deduplicated portfolio NAV summary produced by [`ClaimGraph::compute_deduplicated_nav`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeduplicatedNavSummary {
    /// Portfolio denominator currency.
    pub base_currency: AssetId,
    /// Number of unique effectively held custody roots counted in NAV.
    pub held_root_count: usize,
    /// Number of look-through or pledged roots excluded from NAV sum to prevent double counting.
    pub excluded_look_through_count: usize,
    /// Gross mark-to-model value across unique held custody roots.
    pub gross_mark_base: U256,
    /// Gross capacity-bounded realizable unwind value across unique held custody roots.
    pub gross_realizable_base: U256,
    /// Total liabilities NOT already repaid inside unwinds.
    pub deducted_liabilities_base: U256,
    /// Net mark-to-model portfolio NAV (`gross_mark - deducted_liabilities`, floored at 0 with
    /// explicit deficit tracking in [`Self::mark_insolvency_deficit_base`]).
    pub net_mark_base: U256,
    /// Net realizable portfolio NAV (`gross_realizable - deducted_liabilities`, floored at 0 with
    /// explicit deficit tracking in [`Self::realizable_insolvency_deficit_base`]).
    pub net_realizable_base: U256,
    /// Mark-to-model insolvency deficit (`deducted_liabilities - gross_mark`, or `0` when solvent).
    pub mark_insolvency_deficit_base: U256,
    /// Realizable insolvency deficit (`deducted_liabilities - gross_realizable`, or `0` when
    /// solvent).
    pub realizable_insolvency_deficit_base: U256,
    /// Total capacity shortfall where `observed_quantity > exit_capacity_quantity` (`FC-09`).
    pub capacity_haircut_base: U256,
    /// Exact conservation verifications for every custody root.
    pub verified_attributions: Vec<VerifiedRootAttribution>,
}

impl DeduplicatedNavSummary {
    /// Returns `true` iff nonzero deducted liabilities meet or exceed gross mark NAV or gross
    /// realizable NAV (zero or negative net equity).
    #[must_use]
    pub fn is_insolvent(&self) -> bool {
        !self.deducted_liabilities_base.is_zero()
            && (self.deducted_liabilities_base >= self.gross_mark_base
                || self.deducted_liabilities_base >= self.gross_realizable_base)
    }

    /// Returns `true` iff deducted liabilities strictly exceed gross mark NAV.
    #[must_use]
    pub fn has_mark_deficit(&self) -> bool {
        !self.mark_insolvency_deficit_base.is_zero()
    }

    /// Returns `true` iff deducted liabilities strictly exceed gross realizable NAV.
    #[must_use]
    pub fn has_realizable_deficit(&self) -> bool {
        !self.realizable_insolvency_deficit_base.is_zero()
    }
}

/// Sentinel in [`ClaimGraph::pledge_targets`] indicating a claim is not pledged into any outer
/// custody root.
const PLEDGE_NONE: u32 = u32::MAX;
/// Sentinel in [`ClaimGraph::pledge_targets`] indicating a claim pledges into an outer custody
/// root that has not yet been registered in `claims`.
const PLEDGE_UNRESOLVED: u32 = u32::MAX - 1;

/// Incremental per-claim accumulator for primary `CustodyNodeMode::Held` attributions.
#[derive(Clone, Copy, Debug)]
struct HeldAttrEntry {
    claim_id: ClaimNodeId,
    total: U256,
    flags: u8,
}

#[inline]
fn hash_claim_node_id(id: ClaimNodeId) -> u64 {
    let mut h = u64::from(id.0).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h ^= h.wrapping_shr(33);
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^ h.wrapping_shr(33)
}

#[inline]
fn conservation_holds_fast(observed: U256, total: U256, flags: u8) -> bool {
    if (flags & ATTR_FLAG_U256_OVERFLOW) != 0 {
        return false;
    }
    if (flags & ATTR_FLAG_HAS_WIDE_ITEM) == 0
        && u128::try_from(observed).is_ok()
        && u128::try_from(total).is_err()
    {
        return false;
    }
    total <= observed
}

/// Arena-backed unique custody-root Claim Graph (`FC-09`, `SPEC-04 §2.1`).
///
/// Stores all claims in contiguous `Vec` arenas indexed by [`ClaimNodeId`] with a compact 4-byte
/// open-addressed [`HashTable`] root index (zero duplicate `CustodyRootKey` copies, zero `Box`
/// per node, and zero `dyn`).
#[derive(Clone, Debug)]
pub struct ClaimGraph {
    base_currency: AssetId,
    claims: Vec<OwnershipClaim>,
    root_index: HashTable<ClaimNodeId>,
    pledge_targets: Vec<u32>,
    pending_pledge_heads: HashTable<(u64, u32)>,
    pending_pledge_pool: Vec<(u32, u32)>,
    attributions: Vec<ClaimAttribution>,
    attribution_claim_ids: Vec<ClaimNodeId>,
    held_entries: Vec<HeldAttrEntry>,
    held_entry_index: HashTable<u32>,
    has_conservation_violation: bool,
    liabilities: Vec<LiabilityClaim>,
    pledge_edge_count: usize,
    forward_pledge_count: usize,
    backward_pledge_count: usize,
}

impl PartialEq for ClaimGraph {
    fn eq(&self, other: &Self) -> bool {
        self.base_currency == other.base_currency
            && self.pledge_edge_count == other.pledge_edge_count
            && self.claims == other.claims
            && self.attributions == other.attributions
            && self.attribution_claim_ids == other.attribution_claim_ids
            && self.liabilities == other.liabilities
    }
}

impl Eq for ClaimGraph {}

impl ClaimGraph {
    /// Creates an empty [`ClaimGraph`] denominated in `base_currency`.
    #[must_use]
    pub const fn new(base_currency: AssetId) -> Self {
        Self {
            base_currency,
            claims: Vec::new(),
            root_index: HashTable::new(),
            pledge_targets: Vec::new(),
            pending_pledge_heads: HashTable::new(),
            pending_pledge_pool: Vec::new(),
            attributions: Vec::new(),
            attribution_claim_ids: Vec::new(),
            held_entries: Vec::new(),
            held_entry_index: HashTable::new(),
            has_conservation_violation: false,
            liabilities: Vec::new(),
            pledge_edge_count: 0,
            forward_pledge_count: 0,
            backward_pledge_count: 0,
        }
    }

    /// Creates an empty [`ClaimGraph`] pre-sized for `claim_capacity` custody claims.
    #[must_use]
    pub fn with_capacity(base_currency: AssetId, claim_capacity: usize) -> Self {
        Self {
            base_currency,
            claims: Vec::with_capacity(claim_capacity),
            root_index: HashTable::with_capacity(claim_capacity),
            pledge_targets: Vec::with_capacity(claim_capacity),
            pending_pledge_heads: HashTable::new(),
            pending_pledge_pool: Vec::new(),
            attributions: Vec::new(),
            attribution_claim_ids: Vec::new(),
            held_entries: Vec::new(),
            held_entry_index: HashTable::new(),
            has_conservation_violation: false,
            liabilities: Vec::new(),
            pledge_edge_count: 0,
            forward_pledge_count: 0,
            backward_pledge_count: 0,
        }
    }

    #[inline]
    const fn record_resolved_pledge_direction(&mut self, from_id: u32, to_id: u32) {
        if to_id < from_id {
            self.backward_pledge_count = self.backward_pledge_count.saturating_add(1);
        } else if to_id > from_id {
            self.forward_pledge_count = self.forward_pledge_count.saturating_add(1);
        }
    }

    #[inline]
    fn find_claim_id_with_hash(&self, root: &CustodyRootKey, hash: u64) -> Option<ClaimNodeId> {
        if self.claims.is_empty() {
            return None;
        }
        let claims = &self.claims;
        self.root_index
            .find(hash, |&id| {
                usize::try_from(id.0)
                    .ok()
                    .and_then(|idx| claims.get(idx))
                    .is_some_and(|c| c.root == *root)
            })
            .copied()
    }

    #[inline]
    fn find_claim_id(&self, root: &CustodyRootKey) -> Option<ClaimNodeId> {
        if self.claims.is_empty() {
            return None;
        }
        self.find_claim_id_with_hash(root, hash_custody_root(root))
    }

    #[inline]
    fn find_held_entry(&self, claim_id: ClaimNodeId) -> Option<HeldAttrEntry> {
        if self.held_entries.is_empty() {
            return None;
        }
        let entries = &self.held_entries;
        let slot = *self
            .held_entry_index
            .find(hash_claim_node_id(claim_id), |&idx| {
                usize::try_from(idx)
                    .ok()
                    .and_then(|i| entries.get(i))
                    .is_some_and(|e| e.claim_id == claim_id)
            })?;
        usize::try_from(slot)
            .ok()
            .and_then(|i| entries.get(i))
            .copied()
    }

    fn record_pending_pledge(
        &mut self,
        waiter_id: u32,
        outer_hash: u64,
    ) -> Result<(), AccountingError> {
        let waiter_idx = usize::try_from(waiter_id)
            .map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
        let outer_root = self
            .claims
            .get(waiter_idx)
            .and_then(|c| c.pledged_into)
            .ok_or(AccountingError::Math(KernelMathError::InvalidInput))?;
        let pool_idx = u32::try_from(self.pending_pledge_pool.len())
            .map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
        if pool_idx >= PLEDGE_UNRESOLVED {
            return Err(AccountingError::Math(KernelMathError::Overflow));
        }

        let claims = &self.claims;
        let pool = &mut self.pending_pledge_pool;
        match self.pending_pledge_heads.entry(
            outer_hash,
            |&(entry_hash, head)| {
                entry_hash == outer_hash
                    && usize::try_from(head)
                        .ok()
                        .and_then(|h| pool.get(h))
                        .and_then(|&(w, _)| usize::try_from(w).ok())
                        .and_then(|wi| claims.get(wi))
                        .is_some_and(|c| c.pledged_into == Some(outer_root))
            },
            |&(entry_hash, _)| entry_hash,
        ) {
            Entry::Occupied(mut occ) => {
                let (_, prev_head) = *occ.get();
                pool.push((waiter_id, prev_head));
                occ.get_mut().1 = pool_idx;
            }
            Entry::Vacant(vac) => {
                pool.push((waiter_id, PLEDGE_NONE));
                vac.insert((outer_hash, pool_idx));
            }
        }
        Ok(())
    }

    fn resolve_pending_pledges_for(&mut self, target_id: ClaimNodeId, target_hash: u64) {
        let Ok(target_idx) = usize::try_from(target_id.0) else {
            return;
        };
        let Some(target_root) = self.claims.get(target_idx).map(|c| c.root) else {
            return;
        };
        let claims = &self.claims;
        let pool = &self.pending_pledge_pool;
        let Ok(occ) = self
            .pending_pledge_heads
            .find_entry(target_hash, |&(entry_hash, head)| {
                entry_hash == target_hash
                    && usize::try_from(head)
                        .ok()
                        .and_then(|h| pool.get(h))
                        .and_then(|&(w, _)| usize::try_from(w).ok())
                        .and_then(|wi| claims.get(wi))
                        .is_some_and(|c| c.pledged_into == Some(target_root))
            })
        else {
            return;
        };
        let ((_, mut cur), _) = occ.remove();
        while cur != PLEDGE_NONE {
            let Ok(pool_i) = usize::try_from(cur) else {
                break;
            };
            let Some(&(waiter_id, next)) = self.pending_pledge_pool.get(pool_i) else {
                break;
            };
            if let Ok(waiter_idx) = usize::try_from(waiter_id)
                && let Some(slot) = self.pledge_targets.get_mut(waiter_idx)
            {
                *slot = target_id.0;
                self.record_resolved_pledge_direction(waiter_id, target_id.0);
            }
            cur = next;
        }
        if self.pending_pledge_heads.is_empty() {
            self.pending_pledge_pool.clear();
        }
    }

    fn record_held_attribution(
        &mut self,
        claim_id: ClaimNodeId,
        quantity: U256,
    ) -> Result<(), AccountingError> {
        let hash = hash_claim_node_id(claim_id);
        if self.held_entries.is_empty() {
            self.held_entries.reserve(16);
            self.held_entry_index.reserve(16, |_| 0);
        }
        let entries = &mut self.held_entries;
        let slot_idx = match self.held_entry_index.entry(
            hash,
            |&idx| {
                usize::try_from(idx)
                    .ok()
                    .and_then(|i| entries.get(i))
                    .is_some_and(|e| e.claim_id == claim_id)
            },
            |&idx| {
                usize::try_from(idx)
                    .ok()
                    .and_then(|i| entries.get(i))
                    .map_or(0, |e| hash_claim_node_id(e.claim_id))
            },
        ) {
            Entry::Occupied(occ) => usize::try_from(*occ.get())
                .map_err(|_| AccountingError::Math(KernelMathError::Overflow))?,
            Entry::Vacant(vac) => {
                let next_u32 = u32::try_from(entries.len())
                    .map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
                let next_idx = entries.len();
                entries.push(HeldAttrEntry {
                    claim_id,
                    total: U256::ZERO,
                    flags: ATTR_FLAG_HAS_HELD,
                });
                vac.insert(next_u32);
                next_idx
            }
        };

        let entry = entries
            .get_mut(slot_idx)
            .ok_or(AccountingError::Math(KernelMathError::InvalidInput))?;
        if u128::try_from(quantity).is_err() {
            entry.flags |= ATTR_FLAG_HAS_WIDE_ITEM;
        }
        if (entry.flags & ATTR_FLAG_U256_OVERFLOW) == 0 {
            if let Some(next) = entry.total.checked_add(quantity) {
                entry.total = next;
            } else {
                entry.flags |= ATTR_FLAG_U256_OVERFLOW;
            }
        }

        if !self.has_conservation_violation {
            let claim_idx = usize::try_from(claim_id.0)
                .map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
            let claim = self
                .claims
                .get(claim_idx)
                .ok_or(AccountingError::Math(KernelMathError::InvalidInput))?;
            if !claim.is_effectively_held()
                || !conservation_holds_fast(claim.observed_quantity, entry.total, entry.flags)
            {
                self.has_conservation_violation = true;
            }
        }
        Ok(())
    }

    /// Returns the graph's base denominator currency.
    #[must_use]
    pub const fn base_currency(&self) -> AssetId {
        self.base_currency
    }

    /// Registers an [`OwnershipClaim`] under its unique [`CustodyRootKey`].
    ///
    /// - If the identical custody root is already registered with identical `observed_quantity`,
    ///   this is idempotent (promoting `pledged_into` / `LookThroughOnly` conservatively if either
    ///   observation indicates the receipt is pledged, and tightening `exit_capacity_quantity` to
    ///   the stricter bound!).
    /// - If the same custody root is registered with a conflicting `observed_quantity`, returns
    ///   [`AccountingError::DuplicateCustodyRoot`].
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::DuplicateCustodyRoot`] on conflicting quantity for the same root,
    /// or [`AccountingError::CycleDetected`] if a claim pledges into itself.
    pub fn upsert_claim(&mut self, claim: OwnershipClaim) -> Result<ClaimNodeId, AccountingError> {
        if claim.pledged_into.as_ref() == Some(&claim.root) {
            return Err(AccountingError::CycleDetected {
                label: claim.root.canonical_hash().to_string(),
            });
        }

        let outer_lookup = claim.pledged_into.as_ref().map(|outer| {
            let outer_hash = hash_custody_root(outer);
            let outer_id = self.find_claim_id_with_hash(outer, outer_hash);
            (outer_hash, outer_id)
        });

        let hash = hash_custody_root(&claim.root);
        let claims = &mut self.claims;
        let existing_id = match self.root_index.entry(
            hash,
            |&id| {
                usize::try_from(id.0)
                    .ok()
                    .and_then(|idx| claims.get(idx))
                    .is_some_and(|c| c.root == claim.root)
            },
            |&id| {
                usize::try_from(id.0)
                    .ok()
                    .and_then(|idx| claims.get(idx))
                    .map_or(0, |c| hash_custody_root(&c.root))
            },
        ) {
            Entry::Occupied(occ) => Some(*occ.get()),
            Entry::Vacant(vac) => {
                let id_u32 = u32::try_from(claims.len())
                    .map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
                if id_u32 >= PLEDGE_UNRESOLVED {
                    return Err(AccountingError::Math(KernelMathError::Overflow));
                }
                let id = ClaimNodeId(id_u32);
                let (target, newly_pending) = match outer_lookup {
                    Some((_, Some(oid))) => {
                        self.pledge_edge_count = self.pledge_edge_count.saturating_add(1);
                        if oid.0 < id_u32 {
                            self.backward_pledge_count =
                                self.backward_pledge_count.saturating_add(1);
                        } else if oid.0 > id_u32 {
                            self.forward_pledge_count = self.forward_pledge_count.saturating_add(1);
                        }
                        (oid.0, None)
                    }
                    Some((o_hash, None)) => {
                        self.pledge_edge_count = self.pledge_edge_count.saturating_add(1);
                        (PLEDGE_UNRESOLVED, Some((id_u32, o_hash)))
                    }
                    None => (PLEDGE_NONE, None),
                };
                claims.push(claim);
                self.pledge_targets.push(target);
                vac.insert(id);
                if let Some((waiter_id, o_hash)) = newly_pending {
                    self.record_pending_pledge(waiter_id, o_hash)?;
                }
                if !self.pending_pledge_heads.is_empty() {
                    self.resolve_pending_pledges_for(id, hash);
                }
                return Ok(id);
            }
        };

        if let Some(existing_id) = existing_id {
            let (newly_pending, demoted) =
                self.merge_existing_claim(existing_id, &claim, outer_lookup)?;
            if let Some((waiter_id, o_hash)) = newly_pending {
                self.record_pending_pledge(waiter_id, o_hash)?;
            }
            if demoted
                && !self.has_conservation_violation
                && self.find_held_entry(existing_id).is_some()
            {
                self.has_conservation_violation = true;
            }
            return Ok(existing_id);
        }
        Err(AccountingError::Math(KernelMathError::InvalidInput))
    }

    fn merge_existing_claim(
        &mut self,
        existing_id: ClaimNodeId,
        claim: &OwnershipClaim,
        outer_lookup: Option<(u64, Option<ClaimNodeId>)>,
    ) -> Result<(Option<(u32, u64)>, bool), AccountingError> {
        let idx = usize::try_from(existing_id.0)
            .map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
        let existing = self
            .claims
            .get_mut(idx)
            .ok_or(AccountingError::Math(KernelMathError::InvalidInput))?;
        if existing.observed_quantity != claim.observed_quantity
            || existing.standard != claim.standard
            || existing.mark_value_base != claim.mark_value_base
            || existing.realizable_value_base != claim.realizable_value_base
        {
            return Err(AccountingError::DuplicateCustodyRoot {
                root_hash: claim.root.canonical_hash(),
            });
        }
        let was_held = existing.is_effectively_held();
        let mut newly_pending: Option<(u32, u64)> = None;
        // Conservatively merge pledge & look-through status (if ANY branch knows this
        // receipt is pledged into an outer wrapper, it MUST NOT be double-counted as
        // held!), while rejecting conflicting pledge destinations.
        if let Some(next_pledge) = claim.pledged_into {
            if let Some(prev_pledge) = existing.pledged_into {
                if prev_pledge != next_pledge {
                    return Err(AccountingError::DuplicateCustodyRoot {
                        root_hash: claim.root.canonical_hash(),
                    });
                }
            } else {
                self.pledge_edge_count = self.pledge_edge_count.saturating_add(1);
                let target = match outer_lookup {
                    Some((_, Some(oid))) => {
                        if oid.0 < existing_id.0 {
                            self.backward_pledge_count =
                                self.backward_pledge_count.saturating_add(1);
                        } else if oid.0 > existing_id.0 {
                            self.forward_pledge_count = self.forward_pledge_count.saturating_add(1);
                        }
                        oid.0
                    }
                    Some((o_hash, None)) => {
                        newly_pending = Some((existing_id.0, o_hash));
                        PLEDGE_UNRESOLVED
                    }
                    None => PLEDGE_NONE,
                };
                if let Some(slot) = self.pledge_targets.get_mut(idx) {
                    *slot = target;
                }
            }
            existing.pledged_into = Some(next_pledge);
            existing.custody_mode = CustodyNodeMode::LookThroughOnly;
        } else if claim.custody_mode == CustodyNodeMode::LookThroughOnly {
            existing.custody_mode = CustodyNodeMode::LookThroughOnly;
        }
        let demoted = was_held && !existing.is_effectively_held();
        // Conservatively take the tighter exit capacity bound.
        existing.exit_capacity_quantity = match (
            existing.exit_capacity_quantity,
            claim.exit_capacity_quantity,
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        Ok((newly_pending, demoted))
    }

    /// Adds a [`ClaimAttribution`] linking a custody root to a logical position and analytical
    /// branch.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::InvalidInput`] if `attribution.root` has not been registered.
    pub fn add_attribution(
        &mut self,
        attribution: ClaimAttribution,
    ) -> Result<(), AccountingError> {
        let Some(claim_id) = self.find_claim_id(&attribution.root) else {
            return Err(AccountingError::InvalidInput(format!(
                "attribution references unregistered custody root {}",
                attribution.root.canonical_hash()
            )));
        };
        let is_held = attribution.branch_mode == CustodyNodeMode::Held;
        let quantity = attribution.quantity;
        self.attributions.push(attribution);
        self.attribution_claim_ids.push(claim_id);
        if is_held {
            self.record_held_attribution(claim_id, quantity)?;
        }
        Ok(())
    }

    /// Registers a first-class protocol debt [`LiabilityClaim`].
    pub fn add_liability(&mut self, liability: LiabilityClaim) {
        self.liabilities.push(liability);
    }

    /// Borrows all registered claims in arena order.
    #[must_use]
    pub fn claims(&self) -> &[OwnershipClaim] {
        &self.claims
    }

    /// Borrows all registered attributions.
    #[must_use]
    pub fn attributions(&self) -> &[ClaimAttribution] {
        &self.attributions
    }

    /// Borrows all registered liabilities.
    #[must_use]
    pub fn liabilities(&self) -> &[LiabilityClaim] {
        &self.liabilities
    }

    /// Looks up a registered [`OwnershipClaim`] by its unique [`CustodyRootKey`].
    #[must_use]
    pub fn get_claim(&self, root: &CustodyRootKey) -> Option<&OwnershipClaim> {
        let id = self.find_claim_id(root)?;
        let idx = usize::try_from(id.0).ok()?;
        self.claims.get(idx)
    }

    /// Looks up a registered [`OwnershipClaim`] along with its dense [`ClaimNodeId`].
    #[must_use]
    pub fn get_claim_with_id(
        &self,
        root: &CustodyRootKey,
    ) -> Option<(ClaimNodeId, &OwnershipClaim)> {
        let id = self.find_claim_id(root)?;
        let idx = usize::try_from(id.0).ok()?;
        let claim = self.claims.get(idx)?;
        Some((id, claim))
    }

    /// Verifies that the `pledged_into` graph is strictly acyclic and has no dangling outer
    /// custody root references using O(N) indexed 3-color DFS traversal.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::CycleDetected`] if any pledge chain cycles, or
    /// [`AccountingError::InvalidInput`] if `pledged_into` points to an unregistered custody root.
    pub fn verify_acyclic_pledges(&self) -> Result<(), AccountingError> {
        const UNVISITED: u8 = 0;
        const VISITING: u8 = 1;
        const VISITED: u8 = 2;

        if self.pledge_edge_count == 0 {
            return Ok(());
        }
        // Strictly monotone topological order: every pledge edge is resolved (`< n`) and either
        // strictly increasing (`u < v`) or strictly decreasing (`v < u`), which proves acyclicity
        // and absence of unregistered outer roots in O(1).
        let resolved_count = self
            .forward_pledge_count
            .saturating_add(self.backward_pledge_count);
        if resolved_count == self.pledge_edge_count
            && (self.forward_pledge_count == 0 || self.backward_pledge_count == 0)
        {
            return Ok(());
        }
        let n = self.claims.len();
        if self.pledge_targets.len() != n {
            return Err(AccountingError::Math(KernelMathError::InvalidInput));
        }

        let targets = self.pledge_targets.as_slice();
        if n < usize::from(u16::MAX) {
            return self.verify_acyclic_pledges_stamped_u16(targets);
        }

        let mut colors_buf: Vec<u8> = vec![UNVISITED; n];
        let colors = colors_buf.as_mut_slice();
        let mut path: SmallVec<[usize; 64]> = SmallVec::new();

        for start_idx in 0..n {
            if colors.get(start_idx).copied() != Some(UNVISITED) {
                continue;
            }
            let Some(&first_target) = targets.get(start_idx) else {
                return Err(AccountingError::Math(KernelMathError::InvalidInput));
            };
            if first_target == PLEDGE_NONE {
                if let Some(slot) = colors.get_mut(start_idx) {
                    *slot = VISITED;
                }
                continue;
            }
            path.clear();
            let mut cur_idx = start_idx;
            loop {
                match colors.get(cur_idx).copied() {
                    Some(VISITED) => break,
                    Some(VISITING) => return Err(self.cycle_detected_error(cur_idx)),
                    Some(UNVISITED) => {
                        let Some(&target) = targets.get(cur_idx) else {
                            return Err(AccountingError::Math(KernelMathError::InvalidInput));
                        };
                        if target == PLEDGE_NONE {
                            if let Some(slot) = colors.get_mut(cur_idx) {
                                *slot = VISITED;
                            }
                            break;
                        }
                        if target == PLEDGE_UNRESOLVED {
                            return Err(self.unregistered_outer_root_error(cur_idx));
                        }
                        if let Some(slot) = colors.get_mut(cur_idx) {
                            *slot = VISITING;
                        }
                        path.push(cur_idx);
                        cur_idx = usize::try_from(target)
                            .map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
                    }
                    _ => return Err(AccountingError::Math(KernelMathError::InvalidInput)),
                }
            }
            for &visited_idx in &path {
                if let Some(slot) = colors.get_mut(visited_idx) {
                    *slot = VISITED;
                }
            }
        }
        Ok(())
    }

    #[cold]
    fn cycle_detected_error(&self, idx: usize) -> AccountingError {
        let label = self
            .claims
            .get(idx)
            .map_or_else(String::new, |c| c.root.canonical_hash().to_string());
        AccountingError::CycleDetected { label }
    }

    #[cold]
    fn unregistered_outer_root_error(&self, cur_idx: usize) -> AccountingError {
        let Some(claim) = self.claims.get(cur_idx) else {
            return AccountingError::Math(KernelMathError::InvalidInput);
        };
        let Some(ref outer_root) = claim.pledged_into else {
            return AccountingError::Math(KernelMathError::InvalidInput);
        };
        AccountingError::InvalidInput(format!(
            "custody root {} pledges into unregistered outer custody root {}",
            claim.root.canonical_hash(),
            outer_root.canonical_hash()
        ))
    }

    fn verify_acyclic_pledges_stamped_u16(&self, targets: &[u32]) -> Result<(), AccountingError> {
        let n = targets.len();
        let mut stamps_buf: SmallVec<[u16; 4096]> = smallvec![0u16; n];
        let stamps = stamps_buf.as_mut_slice();

        for (start_idx, &first_target) in targets.iter().enumerate() {
            let Some(&start_stamp) = stamps.get(start_idx) else {
                return Err(AccountingError::Math(KernelMathError::InvalidInput));
            };
            if start_stamp != 0 {
                continue;
            }
            let Ok(run_id) = u16::try_from(start_idx.saturating_add(1)) else {
                return Err(AccountingError::Math(KernelMathError::Overflow));
            };
            if first_target == PLEDGE_NONE {
                if let Some(slot) = stamps.get_mut(start_idx) {
                    *slot = run_id;
                }
                continue;
            }
            if let Some(slot) = stamps.get_mut(start_idx) {
                *slot = run_id;
            }
            let mut target = first_target;
            let mut prev_idx = start_idx;
            loop {
                if target == PLEDGE_NONE {
                    break;
                }
                if target == PLEDGE_UNRESOLVED {
                    return Err(self.unregistered_outer_root_error(prev_idx));
                }
                let next_idx = usize::try_from(target)
                    .map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
                let Some(next_slot) = stamps.get_mut(next_idx) else {
                    return Err(AccountingError::Math(KernelMathError::InvalidInput));
                };
                let seen = *next_slot;
                if seen != 0 {
                    if seen == run_id {
                        return Err(self.cycle_detected_error(next_idx));
                    }
                    break;
                }
                *next_slot = run_id;
                let Some(&next_target) = targets.get(next_idx) else {
                    return Err(AccountingError::Math(KernelMathError::InvalidInput));
                };
                prev_idx = next_idx;
                target = next_target;
            }
        }
        Ok(())
    }

    /// Verifies attribution conservation (`sum(held_attributions) + residual == observed_quantity`)
    /// for EVERY registered custody root (including unattributed roots with `total_attributed = 0`
    /// and `rounding_residual = observed_quantity`), delegating directly to
    /// `hpm_kernel::verify_claim_attribution` when quantities fit in `u128` (and checked `U256`
    /// arithmetic for full 256-bit quantities).
    ///
    /// Note: Look-through display branches (`branch_mode == LookThroughOnly`) may inspect the same
    /// receipt for nested UI attribution without violating primary custody conservation, while
    /// primary held attributions (`branch_mode == Held`) can NEVER exceed `observed_quantity`!
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::AttributionExceedsClaim`] if primary attributions for any custody
    /// root exceed its observed onchain balance.
    pub fn verify_all_attributions(&self) -> Result<Vec<VerifiedRootAttribution>, AccountingError> {
        self.verify_attributions_scoped(None, None)
    }

    fn verify_attributions_scoped(
        &self,
        chain_filter: Option<Chain>,
        protocol_filter: Option<&str>,
    ) -> Result<Vec<VerifiedRootAttribution>, AccountingError> {
        let resolved_proto = resolve_protocol_filter(protocol_filter);
        let unfiltered =
            chain_filter.is_none() && matches!(resolved_proto, ResolvedProtocolFilter::Any);
        let mut results = if unfiltered {
            Vec::with_capacity(self.claims.len())
        } else {
            Vec::new()
        };

        if self.has_conservation_violation {
            self.verify_all_attributions_conservation_only()?;
        }
        if matches!(resolved_proto, ResolvedProtocolFilter::Unknown) {
            return Ok(results);
        }

        if self.held_entries.is_empty() {
            for claim in &self.claims {
                if unfiltered || claim_matches_resolved_scope(claim, chain_filter, resolved_proto) {
                    results.push(VerifiedRootAttribution {
                        root_hash: claim.root.canonical_hash(),
                        observed_quantity: claim.observed_quantity,
                        total_attributed: U256::ZERO,
                        rounding_residual: claim.observed_quantity,
                    });
                }
            }
            return Ok(results);
        }

        for (idx, claim) in self.claims.iter().enumerate() {
            if !unfiltered && !claim_matches_resolved_scope(claim, chain_filter, resolved_proto) {
                continue;
            }
            let id_u32 =
                u32::try_from(idx).map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
            let (total_attributed, rounding_residual) =
                match self.find_held_entry(ClaimNodeId(id_u32)) {
                    None => (U256::ZERO, claim.observed_quantity),
                    Some(entry) => {
                        let residual = claim
                            .observed_quantity
                            .checked_sub(entry.total)
                            .ok_or_else(|| AccountingError::AttributionExceedsClaim {
                                root_hash: claim.root.canonical_hash(),
                                observed: claim.observed_quantity,
                                attributed: entry.total,
                            })?;
                        (entry.total, residual)
                    }
                };
            results.push(VerifiedRootAttribution {
                root_hash: claim.root.canonical_hash(),
                observed_quantity: claim.observed_quantity,
                total_attributed,
                rounding_residual,
            });
        }
        Ok(results)
    }

    fn verify_all_attributions_conservation_only(&self) -> Result<(), AccountingError> {
        if !self.has_conservation_violation {
            return Ok(());
        }
        for (idx, claim) in self.claims.iter().enumerate() {
            let id_u32 =
                u32::try_from(idx).map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
            let Some(entry) = self.find_held_entry(ClaimNodeId(id_u32)) else {
                continue;
            };
            if !claim.is_effectively_held() {
                let root_hash = claim.root.canonical_hash();
                return Err(AccountingError::InvalidInput(format!(
                    "pledged or look-through custody root {root_hash} cannot carry primary Held attributions"
                )));
            }
            let _ = verify_accumulated_root_conservation(
                || claim.root.canonical_hash(),
                claim.observed_quantity,
                entry.total,
                entry.flags,
            )?;
        }
        Ok(())
    }

    /// Computes strictly deduplicated portfolio NAV totals across unique held custody roots
    /// without materializing per-root `canonical_hash()` attribution summaries.
    ///
    /// Enforces identical acyclicity, attribution conservation, capacity-bounding, and liability
    /// invariants as [`Self::compute_deduplicated_nav`].
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError`] on pledge cycle, attribution conservation breach, or overflow.
    pub fn compute_deduplicated_nav_totals(
        &self,
    ) -> Result<DeduplicatedNavTotals, AccountingError> {
        self.compute_scoped_nav_totals(None, None)
    }

    /// Computes strictly deduplicated scoped NAV totals without materializing per-root
    /// `canonical_hash()` attribution summaries.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError`] on pledge cycle, attribution conservation breach, or overflow.
    pub fn compute_scoped_nav_totals(
        &self,
        chain_filter: Option<Chain>,
        protocol_filter: Option<&str>,
    ) -> Result<DeduplicatedNavTotals, AccountingError> {
        self.verify_acyclic_pledges()?;
        self.verify_all_attributions_conservation_only()?;
        self.aggregate_scoped_nav_totals_unchecked(chain_filter, protocol_filter)
    }

    fn aggregate_scoped_nav_totals_unchecked(
        &self,
        chain_filter: Option<Chain>,
        protocol_filter: Option<&str>,
    ) -> Result<DeduplicatedNavTotals, AccountingError> {
        let resolved_proto = resolve_protocol_filter(protocol_filter);
        if matches!(resolved_proto, ResolvedProtocolFilter::Unknown) {
            return Ok(empty_nav_totals(self.base_currency));
        }

        let mut held_root_count: usize = 0;
        let mut excluded_look_through_count: usize = 0;
        let mut gross_mark_u256 = U256::ZERO;
        let mut gross_realizable_u256 = U256::ZERO;
        let mut capacity_haircut_base = U256::ZERO;

        for claim in &self.claims {
            if !claim_matches_resolved_scope(claim, chain_filter, resolved_proto) {
                continue;
            }
            if claim.is_effectively_held() {
                held_root_count = held_root_count.saturating_add(1);
                let bounded_realizable = claim.capacity_bounded_realizable_base()?;
                gross_mark_u256 = gross_mark_u256
                    .checked_add(claim.mark_value_base)
                    .ok_or(KernelMathError::Overflow)?;
                gross_realizable_u256 = gross_realizable_u256
                    .checked_add(bounded_realizable)
                    .ok_or(KernelMathError::Overflow)?;
                let haircut = claim
                    .realizable_value_base
                    .saturating_sub(bounded_realizable);
                capacity_haircut_base = capacity_haircut_base
                    .checked_add(haircut)
                    .ok_or(KernelMathError::Overflow)?;
            } else {
                excluded_look_through_count = excluded_look_through_count.saturating_add(1);
            }
        }

        let deducted_liabilities_base = sum_scoped_deducted_liabilities_resolved(
            &self.liabilities,
            chain_filter,
            resolved_proto,
        )?;

        Ok(finalize_nav_totals(
            self.base_currency,
            held_root_count,
            excluded_look_through_count,
            gross_mark_u256,
            gross_realizable_u256,
            capacity_haircut_base,
            deducted_liabilities_base,
        ))
    }

    /// Computes strictly deduplicated portfolio NAV across unique held custody roots (`FC-09`),
    /// enforcing:
    /// 1. Acyclic pledge lineage (`verify_acyclic_pledges`).
    /// 2. Conservation of all primary claim attributions (`verify_all_attributions`).
    /// 3. Anti-double-counting checked NAV aggregation (excluding every `LookThroughOnly` and
    ///    pledged inner receipt!).
    /// 4. Exit capacity bounding (`capacity_bounded_realizable_base`).
    /// 5. Non-double-subtracted liability deduction (`DeductFromGrossNav` only).
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError`] on pledge cycle, attribution conservation breach, or overflow.
    pub fn compute_deduplicated_nav(&self) -> Result<DeduplicatedNavSummary, AccountingError> {
        self.compute_scoped_nav(None, None)
    }

    /// Computes strictly deduplicated NAV for a chain and/or protocol slice of this [`ClaimGraph`],
    /// preserving full-graph acyclic pledge status so receipts pledged into outer wrappers outside
    /// the slice are never double-counted as held, and deducting only matching scoped liabilities.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError`] on pledge cycle, attribution conservation breach, or overflow.
    pub fn compute_scoped_nav(
        &self,
        chain_filter: Option<Chain>,
        protocol_filter: Option<&str>,
    ) -> Result<DeduplicatedNavSummary, AccountingError> {
        self.verify_acyclic_pledges()?;
        let verified_attributions =
            self.verify_attributions_scoped(chain_filter, protocol_filter)?;
        let totals = self.aggregate_scoped_nav_totals_unchecked(chain_filter, protocol_filter)?;

        Ok(DeduplicatedNavSummary {
            base_currency: totals.base_currency,
            held_root_count: totals.held_root_count,
            excluded_look_through_count: totals.excluded_look_through_count,
            gross_mark_base: totals.gross_mark_base,
            gross_realizable_base: totals.gross_realizable_base,
            deducted_liabilities_base: totals.deducted_liabilities_base,
            net_mark_base: totals.net_mark_base,
            net_realizable_base: totals.net_realizable_base,
            mark_insolvency_deficit_base: totals.mark_insolvency_deficit_base,
            realizable_insolvency_deficit_base: totals.realizable_insolvency_deficit_base,
            capacity_haircut_base: totals.capacity_haircut_base,
            verified_attributions,
        })
    }
}

const CHAIN_COUNT: usize = Chain::ALL.len();
const SCOPE_SLOT_COUNT: usize = CHAIN_COUNT * ProtocolId::COUNT;
const EMPTY_SCOPE_SLOT: u16 = u16::MAX;
const MAX_PROTOCOL_TAG_LEN: usize = 32;

#[inline]
const fn chain_slot(chain: Chain) -> usize {
    match chain {
        Chain::EthereumMainnet => 0,
        Chain::Base => 1,
        Chain::Optimism => 2,
        Chain::ArbitrumOne => 3,
    }
}

#[inline]
fn scope_slot(chain: Chain, protocol: ProtocolId) -> usize {
    chain_slot(chain)
        .saturating_mul(ProtocolId::COUNT)
        .saturating_add(usize::from(protocol.as_u8()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResolvedProtocolFilter {
    Any,
    Match(ProtocolId),
    Unknown,
}

#[inline]
fn resolve_protocol_filter_ascii(raw: &str) -> Option<ProtocolId> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PROTOCOL_TAG_LEN {
        return None;
    }
    if !bytes.iter().any(u8::is_ascii_uppercase) {
        return ProtocolId::from_tag(raw).ok();
    }
    if !bytes.is_ascii() {
        return None;
    }
    let mut lower = [0u8; MAX_PROTOCOL_TAG_LEN];
    let dst = lower.get_mut(..bytes.len())?;
    for (out, &byte) in dst.iter_mut().zip(bytes) {
        *out = byte.to_ascii_lowercase();
    }
    let lowered = core::str::from_utf8(dst).ok()?;
    ProtocolId::from_tag(lowered).ok()
}

#[inline]
fn resolve_protocol_filter(protocol_filter: Option<&str>) -> ResolvedProtocolFilter {
    protocol_filter.map_or(ResolvedProtocolFilter::Any, |raw| {
        resolve_protocol_filter_ascii(raw).map_or(
            ResolvedProtocolFilter::Unknown,
            ResolvedProtocolFilter::Match,
        )
    })
}

#[inline]
const fn empty_nav_totals(base_currency: AssetId) -> DeduplicatedNavTotals {
    DeduplicatedNavTotals {
        base_currency,
        held_root_count: 0,
        excluded_look_through_count: 0,
        gross_mark_base: U256::ZERO,
        gross_realizable_base: U256::ZERO,
        deducted_liabilities_base: U256::ZERO,
        net_mark_base: U256::ZERO,
        net_realizable_base: U256::ZERO,
        mark_insolvency_deficit_base: U256::ZERO,
        realizable_insolvency_deficit_base: U256::ZERO,
        capacity_haircut_base: U256::ZERO,
    }
}

#[inline]
const fn finalize_nav_totals(
    base_currency: AssetId,
    held_root_count: usize,
    excluded_look_through_count: usize,
    gross_mark_base: U256,
    gross_realizable_base: U256,
    capacity_haircut_base: U256,
    deducted_liabilities_base: U256,
) -> DeduplicatedNavTotals {
    let net_mark_base = gross_mark_base.saturating_sub(deducted_liabilities_base);
    let net_realizable_base = gross_realizable_base.saturating_sub(deducted_liabilities_base);
    let mark_insolvency_deficit_base = deducted_liabilities_base.saturating_sub(gross_mark_base);
    let realizable_insolvency_deficit_base =
        deducted_liabilities_base.saturating_sub(gross_realizable_base);
    DeduplicatedNavTotals {
        base_currency,
        held_root_count,
        excluded_look_through_count,
        gross_mark_base,
        gross_realizable_base,
        deducted_liabilities_base,
        net_mark_base,
        net_realizable_base,
        mark_insolvency_deficit_base,
        realizable_insolvency_deficit_base,
        capacity_haircut_base,
    }
}

/// Pre-aggregated `(chain, protocol)` rollup bucket for `O(1)` dense-slot scoped NAV queries on
/// an immutable [`ValidatedClaimGraph`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ScopeNavBucket {
    chain: Chain,
    protocol: ProtocolId,
    held_root_count: usize,
    excluded_look_through_count: usize,
    gross_mark_base: U256,
    gross_realizable_base: U256,
    capacity_haircut_base: U256,
    deducted_liabilities_base: U256,
    has_math_error: bool,
}

impl ScopeNavBucket {
    const fn empty(chain: Chain, protocol: ProtocolId) -> Self {
        Self {
            chain,
            protocol,
            held_root_count: 0,
            excluded_look_through_count: 0,
            gross_mark_base: U256::ZERO,
            gross_realizable_base: U256::ZERO,
            capacity_haircut_base: U256::ZERO,
            deducted_liabilities_base: U256::ZERO,
            has_math_error: false,
        }
    }

    #[inline]
    const fn fold_bucket(&mut self, other: &Self) {
        if self.has_math_error || other.has_math_error {
            self.has_math_error = true;
            return;
        }
        self.held_root_count = self.held_root_count.saturating_add(other.held_root_count);
        self.excluded_look_through_count = self
            .excluded_look_through_count
            .saturating_add(other.excluded_look_through_count);
        if let (Some(mark), Some(real), Some(haircut), Some(liab)) = (
            self.gross_mark_base.checked_add(other.gross_mark_base),
            self.gross_realizable_base
                .checked_add(other.gross_realizable_base),
            self.capacity_haircut_base
                .checked_add(other.capacity_haircut_base),
            self.deducted_liabilities_base
                .checked_add(other.deducted_liabilities_base),
        ) {
            self.gross_mark_base = mark;
            self.gross_realizable_base = real;
            self.capacity_haircut_base = haircut;
            self.deducted_liabilities_base = liab;
        } else {
            self.has_math_error = true;
        }
    }

    #[inline]
    const fn to_totals(self, base_currency: AssetId) -> Option<DeduplicatedNavTotals> {
        if self.has_math_error {
            return None;
        }
        Some(finalize_nav_totals(
            base_currency,
            self.held_root_count,
            self.excluded_look_through_count,
            self.gross_mark_base,
            self.gross_realizable_base,
            self.capacity_haircut_base,
            self.deducted_liabilities_base,
        ))
    }
}

#[inline]
fn get_or_insert_scope_bucket<'a>(
    buckets: &'a mut Vec<ScopeNavBucket>,
    slot_index: &mut [u16; SCOPE_SLOT_COUNT],
    chain: Chain,
    protocol: ProtocolId,
) -> Option<&'a mut ScopeNavBucket> {
    let slot = slot_index.get_mut(scope_slot(chain, protocol))?;
    if *slot == EMPTY_SCOPE_SLOT {
        let encoded = u16::try_from(buckets.len()).ok()?;
        buckets.push(ScopeNavBucket::empty(chain, protocol));
        *slot = encoded;
    }
    buckets.get_mut(usize::from(*slot))
}

struct ScopeRollupIndex {
    totals_pool: Vec<Option<DeduplicatedNavTotals>>,
    slot_index: [u16; SCOPE_SLOT_COUNT],
    proto_index: [u16; ProtocolId::COUNT],
    by_chain: [Option<DeduplicatedNavTotals>; CHAIN_COUNT],
    unfiltered: Option<DeduplicatedNavTotals>,
}

fn finalize_scope_rollup_index(
    base_currency: AssetId,
    buckets: &[ScopeNavBucket],
    rollup: &mut ScopeRollupIndex,
) {
    let mut chain_accs = [
        ScopeNavBucket::empty(Chain::EthereumMainnet, ProtocolId::AaveV3),
        ScopeNavBucket::empty(Chain::Base, ProtocolId::AaveV3),
        ScopeNavBucket::empty(Chain::Optimism, ProtocolId::AaveV3),
        ScopeNavBucket::empty(Chain::ArbitrumOne, ProtocolId::AaveV3),
    ];
    let mut all_acc = ScopeNavBucket::empty(Chain::EthereumMainnet, ProtocolId::AaveV3);
    let mut proto_local_slot = [EMPTY_SCOPE_SLOT; ProtocolId::COUNT];
    let mut proto_accs: Vec<ScopeNavBucket> = Vec::with_capacity(buckets.len().min(32));

    for bucket in buckets {
        if let Some(chain_acc) = chain_accs.get_mut(chain_slot(bucket.chain)) {
            chain_acc.fold_bucket(bucket);
        }
        all_acc.fold_bucket(bucket);
        let proto_slot = usize::from(bucket.protocol.as_u8());
        if let Some(slot_ref) = proto_local_slot.get_mut(proto_slot) {
            if *slot_ref == EMPTY_SCOPE_SLOT {
                if let Ok(encoded) = u16::try_from(proto_accs.len()) {
                    proto_accs.push(*bucket);
                    *slot_ref = encoded;
                }
            } else if let Some(acc) = proto_accs.get_mut(usize::from(*slot_ref)) {
                acc.fold_bucket(bucket);
            }
        }
    }

    let proto_base = buckets.len();
    for (dst, &local_slot) in rollup.proto_index.iter_mut().zip(&proto_local_slot) {
        if local_slot != EMPTY_SCOPE_SLOT
            && let Ok(encoded) = u16::try_from(proto_base.saturating_add(usize::from(local_slot)))
        {
            *dst = encoded;
        }
    }

    rollup
        .totals_pool
        .reserve(proto_base.saturating_add(proto_accs.len()));
    for bucket in buckets {
        rollup.totals_pool.push(bucket.to_totals(base_currency));
    }
    for acc in proto_accs {
        rollup.totals_pool.push(acc.to_totals(base_currency));
    }

    let [c0, c1, c2, c3] = chain_accs;
    rollup.by_chain = [
        c0.to_totals(base_currency),
        c1.to_totals(base_currency),
        c2.to_totals(base_currency),
        c3.to_totals(base_currency),
    ];
    rollup.unfiltered = all_acc.to_totals(base_currency);
}

fn build_scope_rollup_index(graph: &ClaimGraph) -> ScopeRollupIndex {
    let mut rollup = ScopeRollupIndex {
        totals_pool: Vec::new(),
        slot_index: [EMPTY_SCOPE_SLOT; SCOPE_SLOT_COUNT],
        proto_index: [EMPTY_SCOPE_SLOT; ProtocolId::COUNT],
        by_chain: [None; CHAIN_COUNT],
        unfiltered: None,
    };
    if graph.claims.is_empty() && graph.liabilities.is_empty() {
        let zero = empty_nav_totals(graph.base_currency);
        rollup.by_chain = [Some(zero); CHAIN_COUNT];
        rollup.unfiltered = Some(zero);
        return rollup;
    }

    let mut buckets: Vec<ScopeNavBucket> = Vec::with_capacity(graph.claims.len().min(64));

    for claim in &graph.claims {
        let Some(bucket) = get_or_insert_scope_bucket(
            &mut buckets,
            &mut rollup.slot_index,
            claim.root.chain,
            claim.root.protocol,
        ) else {
            continue;
        };
        if claim.is_effectively_held() {
            bucket.held_root_count = bucket.held_root_count.saturating_add(1);
            if !bucket.has_math_error {
                match claim.capacity_bounded_realizable_base() {
                    Ok(bounded_realizable) => {
                        let haircut = claim
                            .realizable_value_base
                            .saturating_sub(bounded_realizable);
                        if let (Some(next_mark), Some(next_real), Some(next_haircut)) = (
                            bucket.gross_mark_base.checked_add(claim.mark_value_base),
                            bucket.gross_realizable_base.checked_add(bounded_realizable),
                            bucket.capacity_haircut_base.checked_add(haircut),
                        ) {
                            bucket.gross_mark_base = next_mark;
                            bucket.gross_realizable_base = next_real;
                            bucket.capacity_haircut_base = next_haircut;
                        } else {
                            bucket.has_math_error = true;
                        }
                    }
                    Err(_) => {
                        bucket.has_math_error = true;
                    }
                }
            }
        } else {
            bucket.excluded_look_through_count =
                bucket.excluded_look_through_count.saturating_add(1);
        }
    }

    for liab in &graph.liabilities {
        if liab.debt_repayment_mode != DebtRepaymentMode::DeductFromGrossNav {
            continue;
        }
        if let Some(bucket) = get_or_insert_scope_bucket(
            &mut buckets,
            &mut rollup.slot_index,
            liab.chain,
            liab.protocol,
        ) && !bucket.has_math_error
        {
            if let Some(next_liab) = bucket.deducted_liabilities_base.checked_add(liab.debt_base) {
                bucket.deducted_liabilities_base = next_liab;
            } else {
                bucket.has_math_error = true;
            }
        }
    }

    finalize_scope_rollup_index(graph.base_currency, &buckets, &mut rollup);
    rollup
}

/// Immutable [`ClaimGraph`] whose pledge acyclicity, attribution conservation, and per-scope
/// `(chain, protocol)` NAV rollups were computed once.
///
/// Serves every scoped NAV query shape (`(None, None)`, `(Some(chain), None)`,
/// `(Some(chain), Some(protocol))`, `(None, Some(protocol))`) in `O(1)` via pre-finalized
/// dense direct-slot tables with zero `U256` arithmetic on read.
#[derive(Clone, Debug)]
pub struct ValidatedClaimGraph {
    graph: ClaimGraph,
    totals_pool: Vec<Option<DeduplicatedNavTotals>>,
    slot_index: [u16; SCOPE_SLOT_COUNT],
    proto_index: [u16; ProtocolId::COUNT],
    by_chain: [Option<DeduplicatedNavTotals>; CHAIN_COUNT],
    unfiltered: Option<DeduplicatedNavTotals>,
}

impl PartialEq for ValidatedClaimGraph {
    fn eq(&self, other: &Self) -> bool {
        self.graph == other.graph
    }
}

impl Eq for ValidatedClaimGraph {}

impl ValidatedClaimGraph {
    /// Validates pledge acyclicity and primary attribution conservation once, pre-aggregates
    /// per-`(chain, protocol)`, per-chain, and per-protocol NAV rollups, and wraps `graph`.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError`] if pledge acyclicity or attribution conservation fails.
    pub fn validate(graph: ClaimGraph) -> Result<Self, AccountingError> {
        graph.verify_acyclic_pledges()?;
        graph.verify_all_attributions_conservation_only()?;
        let rollup = build_scope_rollup_index(&graph);
        Ok(Self {
            graph,
            totals_pool: rollup.totals_pool,
            slot_index: rollup.slot_index,
            proto_index: rollup.proto_index,
            by_chain: rollup.by_chain,
            unfiltered: rollup.unfiltered,
        })
    }

    /// Borrows the underlying immutable [`ClaimGraph`].
    #[must_use]
    pub const fn graph(&self) -> &ClaimGraph {
        &self.graph
    }

    /// Unwraps the underlying [`ClaimGraph`].
    #[must_use]
    pub fn into_inner(self) -> ClaimGraph {
        self.graph
    }

    #[inline]
    fn lookup_pooled_totals(&self, slot: u16) -> Option<DeduplicatedNavTotals> {
        if slot == EMPTY_SCOPE_SLOT {
            return Some(empty_nav_totals(self.graph.base_currency));
        }
        self.totals_pool.get(usize::from(slot)).copied().flatten()
    }

    /// Computes strictly deduplicated scoped NAV totals reusing the one-time graph validation
    /// and pre-finalized `(chain, protocol)` / per-chain / per-protocol rollups (`O(1)` across
    /// all 4 filter combinations), with exact fail-safe fallback to full scan on overflow or
    /// capacity-math error.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::Math`] on 256-bit overflow.
    pub fn compute_scoped_nav_totals(
        &self,
        chain_filter: Option<Chain>,
        protocol_filter: Option<&str>,
    ) -> Result<DeduplicatedNavTotals, AccountingError> {
        let fast = match (chain_filter, protocol_filter) {
            (None, None) => self.unfiltered,
            (Some(chain), None) => self.by_chain.get(chain_slot(chain)).copied().flatten(),
            (Some(chain), Some(raw_proto)) => {
                let Some(proto) = resolve_protocol_filter_ascii(raw_proto) else {
                    return Ok(empty_nav_totals(self.graph.base_currency));
                };
                self.slot_index
                    .get(scope_slot(chain, proto))
                    .copied()
                    .and_then(|slot| self.lookup_pooled_totals(slot))
            }
            (None, Some(raw_proto)) => {
                let Some(proto) = resolve_protocol_filter_ascii(raw_proto) else {
                    return Ok(empty_nav_totals(self.graph.base_currency));
                };
                self.proto_index
                    .get(usize::from(proto.as_u8()))
                    .copied()
                    .and_then(|slot| self.lookup_pooled_totals(slot))
            }
        };
        if let Some(totals) = fast {
            return Ok(totals);
        }
        self.graph
            .aggregate_scoped_nav_totals_unchecked(chain_filter, protocol_filter)
    }
}

#[cfg(test)]
fn sum_scoped_deducted_liabilities(
    liabilities: &[LiabilityClaim],
    chain_filter: Option<Chain>,
    protocol_filter: Option<&str>,
) -> Result<U256, AccountingError> {
    sum_scoped_deducted_liabilities_resolved(
        liabilities,
        chain_filter,
        resolve_protocol_filter(protocol_filter),
    )
}

fn sum_scoped_deducted_liabilities_resolved(
    liabilities: &[LiabilityClaim],
    chain_filter: Option<Chain>,
    protocol_filter: ResolvedProtocolFilter,
) -> Result<U256, AccountingError> {
    if matches!(protocol_filter, ResolvedProtocolFilter::Unknown) {
        return Ok(U256::ZERO);
    }
    let mut total = U256::ZERO;
    for liab in liabilities {
        let chain_ok = chain_filter.is_none_or(|c| liab.chain == c);
        let proto_ok = match protocol_filter {
            ResolvedProtocolFilter::Any => true,
            ResolvedProtocolFilter::Match(proto) => liab.protocol == proto,
            ResolvedProtocolFilter::Unknown => false,
        };
        if chain_ok && proto_ok && liab.debt_repayment_mode == DebtRepaymentMode::DeductFromGrossNav
        {
            total = total
                .checked_add(liab.debt_base)
                .ok_or(KernelMathError::Overflow)?;
        }
    }
    Ok(total)
}

const ATTR_FLAG_HAS_HELD: u8 = 1 << 0;
const ATTR_FLAG_HAS_WIDE_ITEM: u8 = 1 << 1;
const ATTR_FLAG_U256_OVERFLOW: u8 = 1 << 2;

#[inline]
fn claim_matches_resolved_scope(
    claim: &OwnershipClaim,
    chain_filter: Option<Chain>,
    protocol_filter: ResolvedProtocolFilter,
) -> bool {
    let chain_ok = chain_filter.is_none_or(|c| claim.root.chain == c);
    let proto_ok = match protocol_filter {
        ResolvedProtocolFilter::Any => true,
        ResolvedProtocolFilter::Match(proto) => claim.root.protocol == proto,
        ResolvedProtocolFilter::Unknown => false,
    };
    chain_ok && proto_ok
}

fn verify_accumulated_root_conservation(
    root_hash_lazy: impl FnOnce() -> B256,
    observed: U256,
    total: U256,
    flags: u8,
) -> Result<(U256, U256), AccountingError> {
    if (flags & ATTR_FLAG_U256_OVERFLOW) != 0 {
        return Err(AccountingError::Math(KernelMathError::Overflow));
    }

    // Use `hpm_kernel::verify_claim_attribution` directly when observed and every individual
    // attribution fit in `u128` (preserving exact `KernelMathError::Overflow` if their sum exceeds
    // `u128::MAX`).
    if (flags & ATTR_FLAG_HAS_WIDE_ITEM) == 0
        && let Ok(obs_128) = u128::try_from(observed)
    {
        let total_128 =
            u128::try_from(total).map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
        return match verify_claim_attribution(obs_128, &[total_128]) {
            Ok(rem) => {
                let attributed = obs_128.checked_sub(rem).ok_or(KernelMathError::Underflow)?;
                Ok((U256::from(attributed), U256::from(rem)))
            }
            Err(KernelMathError::Underflow) => Err(AccountingError::AttributionExceedsClaim {
                root_hash: root_hash_lazy(),
                observed,
                attributed: total,
            }),
            Err(e) => Err(AccountingError::Math(e)),
        };
    }

    // Full 256-bit exact conservation fallback.
    let residual =
        observed
            .checked_sub(total)
            .ok_or_else(|| AccountingError::AttributionExceedsClaim {
                root_hash: root_hash_lazy(),
                observed,
                attributed: total,
            })?;
    Ok((total, residual))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use alloy_primitives::{Address, B256, U256, address};
    use hpm_domain::{AssetId, Chain, Debt, Health, PositionId, ProtocolId, ReceiptStandard};
    use hpm_kernel::{CustodyNodeMode, KernelMathError, verify_claim_attribution};

    use super::{
        ClaimAttribution, ClaimGraph, ClaimNodeId, CustodyRootKey, DebtRepaymentMode,
        DeduplicatedNavSummary, DeduplicatedNavTotals, LiabilityClaim, OwnershipClaim,
        ValidatedClaimGraph, VerifiedRootAttribution, sum_scoped_deducted_liabilities,
    };
    use crate::error::AccountingError;

    const OWNER: Address = address!("0x1111111111111111111111111111111111111111");
    const BASE_ASSET_ADDR: Address = address!("0x4200000000000000000000000000000000000006");

    fn test_addr(seed: u32) -> Address {
        let mut bytes = [0u8; 20];
        bytes[0] = 0xAA;
        let sb = seed.to_be_bytes();
        bytes[16] = sb[0];
        bytes[17] = sb[1];
        bytes[18] = sb[2];
        bytes[19] = sb[3];
        Address::from(bytes)
    }

    fn make_root(
        chain: Chain,
        protocol: ProtocolId,
        seed: u32,
        token_id: Option<U256>,
    ) -> CustodyRootKey {
        CustodyRootKey {
            chain,
            owner: OWNER,
            protocol,
            receipt_asset: AssetId::erc20(chain, test_addr(seed)),
            token_id,
        }
    }

    fn make_pid(label: &str) -> PositionId {
        PositionId::new(label).expect("valid test position id")
    }

    fn simple_claim(
        root: CustodyRootKey,
        observed: U256,
        exit_capacity_quantity: Option<U256>,
        custody_mode: CustodyNodeMode,
        pledged_into: Option<CustodyRootKey>,
        mark_value_base: U256,
        realizable_value_base: U256,
    ) -> OwnershipClaim {
        OwnershipClaim {
            root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: observed,
            exit_capacity_quantity,
            custody_mode,
            pledged_into,
            mark_value_base,
            realizable_value_base,
        }
    }

    fn make_attr(
        root: CustodyRootKey,
        pid: &str,
        quantity: U256,
        branch_mode: CustodyNodeMode,
    ) -> ClaimAttribution {
        ClaimAttribution {
            root,
            position_id: make_pid(pid),
            branch_tag: "primary".to_owned(),
            quantity,
            branch_mode,
        }
    }

    fn reference_verify_acyclic_pledges(graph: &ClaimGraph) -> Result<(), AccountingError> {
        let mut root_map: BTreeMap<CustodyRootKey, usize> = BTreeMap::new();
        for (idx, claim) in graph.claims().iter().enumerate() {
            root_map.insert(claim.root, idx);
        }
        let mut colors = vec![0u8; graph.claims().len()];
        let mut path = Vec::new();
        for start in 0..graph.claims().len() {
            if colors.get(start).copied() != Some(0) {
                continue;
            }
            path.clear();
            let mut cur = Some(start);
            while let Some(idx) = cur {
                match colors.get(idx).copied() {
                    Some(2) => break,
                    Some(1) => {
                        let label = graph
                            .claims()
                            .get(idx)
                            .map_or_else(String::new, |c| c.root.canonical_hash().to_string());
                        return Err(AccountingError::CycleDetected { label });
                    }
                    Some(0) => {
                        if let Some(slot) = colors.get_mut(idx) {
                            *slot = 1;
                        }
                        path.push(idx);
                        let claim = graph
                            .claims()
                            .get(idx)
                            .ok_or(AccountingError::Math(KernelMathError::InvalidInput))?;
                        if let Some(outer) = claim.pledged_into {
                            let Some(&next_idx) = root_map.get(&outer) else {
                                return Err(AccountingError::InvalidInput(format!(
                                    "custody root {} pledges into unregistered outer custody root {}",
                                    claim.root.canonical_hash(),
                                    outer.canonical_hash()
                                )));
                            };
                            cur = Some(next_idx);
                        } else {
                            cur = None;
                        }
                    }
                    _ => return Err(AccountingError::Math(KernelMathError::InvalidInput)),
                }
            }
            for &v in &path {
                if let Some(slot) = colors.get_mut(v) {
                    *slot = 2;
                }
            }
        }
        Ok(())
    }

    fn reference_verify_all_attributions(
        graph: &ClaimGraph,
    ) -> Result<Vec<(usize, VerifiedRootAttribution)>, AccountingError> {
        let mut grouped: BTreeMap<CustodyRootKey, Vec<U256>> = BTreeMap::new();
        for attr in graph.attributions() {
            if attr.branch_mode == CustodyNodeMode::Held {
                grouped.entry(attr.root).or_default().push(attr.quantity);
            }
        }
        let mut all_verified = Vec::with_capacity(graph.claims().len());
        for (idx, claim) in graph.claims().iter().enumerate() {
            let root_hash = claim.root.canonical_hash();
            let items = grouped.get(&claim.root).map_or(&[][..], Vec::as_slice);
            if items.is_empty() {
                all_verified.push((
                    idx,
                    VerifiedRootAttribution {
                        root_hash,
                        observed_quantity: claim.observed_quantity,
                        total_attributed: U256::ZERO,
                        rounding_residual: claim.observed_quantity,
                    },
                ));
                continue;
            }
            if !claim.is_effectively_held() {
                return Err(AccountingError::InvalidInput(format!(
                    "pledged or look-through custody root {root_hash} cannot carry primary Held attributions"
                )));
            }
            let (total_attributed, rounding_residual) =
                reference_verify_single(root_hash, claim.observed_quantity, items)?;
            all_verified.push((
                idx,
                VerifiedRootAttribution {
                    root_hash,
                    observed_quantity: claim.observed_quantity,
                    total_attributed,
                    rounding_residual,
                },
            ));
        }
        Ok(all_verified)
    }

    /// Reference oracle mirroring the original unindexed `BTreeMap` grouping + full-graph
    /// `canonical_hash()` semantics prior to the Wave 4 optimization.
    fn reference_compute_scoped_nav(
        graph: &ClaimGraph,
        chain_filter: Option<Chain>,
        protocol_filter: Option<&str>,
    ) -> Result<DeduplicatedNavSummary, AccountingError> {
        reference_verify_acyclic_pledges(graph)?;
        let all_verified = reference_verify_all_attributions(graph)?;

        let mut held_root_count = 0usize;
        let mut excluded_look_through_count = 0usize;
        let mut gross_mark_base = U256::ZERO;
        let mut gross_realizable_base = U256::ZERO;
        let mut capacity_haircut_base = U256::ZERO;
        for claim in graph.claims() {
            let chain_ok = chain_filter.is_none_or(|c| claim.root.chain == c);
            let proto_ok =
                protocol_filter.is_none_or(|p| claim.root.protocol.tag().eq_ignore_ascii_case(p));
            if !(chain_ok && proto_ok) {
                continue;
            }
            if claim.is_effectively_held() {
                held_root_count = held_root_count.saturating_add(1);
                let bounded = claim.capacity_bounded_realizable_base()?;
                gross_mark_base = gross_mark_base
                    .checked_add(claim.mark_value_base)
                    .ok_or(KernelMathError::Overflow)?;
                gross_realizable_base = gross_realizable_base
                    .checked_add(bounded)
                    .ok_or(KernelMathError::Overflow)?;
                let haircut = claim.realizable_value_base.saturating_sub(bounded);
                capacity_haircut_base = capacity_haircut_base
                    .checked_add(haircut)
                    .ok_or(KernelMathError::Overflow)?;
            } else {
                excluded_look_through_count = excluded_look_through_count.saturating_add(1);
            }
        }
        let deducted_liabilities_base =
            sum_scoped_deducted_liabilities(graph.liabilities(), chain_filter, protocol_filter)?;
        let mut verified_attributions = Vec::new();
        for (idx, rec) in all_verified {
            if let Some(claim) = graph.claims().get(idx) {
                let chain_ok = chain_filter.is_none_or(|c| claim.root.chain == c);
                let proto_ok = protocol_filter
                    .is_none_or(|p| claim.root.protocol.tag().eq_ignore_ascii_case(p));
                if chain_ok && proto_ok {
                    verified_attributions.push(rec);
                }
            }
        }
        Ok(DeduplicatedNavSummary {
            base_currency: graph.base_currency(),
            held_root_count,
            excluded_look_through_count,
            gross_mark_base,
            gross_realizable_base,
            deducted_liabilities_base,
            net_mark_base: gross_mark_base.saturating_sub(deducted_liabilities_base),
            net_realizable_base: gross_realizable_base.saturating_sub(deducted_liabilities_base),
            mark_insolvency_deficit_base: deducted_liabilities_base.saturating_sub(gross_mark_base),
            realizable_insolvency_deficit_base: deducted_liabilities_base
                .saturating_sub(gross_realizable_base),
            capacity_haircut_base,
            verified_attributions,
        })
    }

    fn reference_verify_single(
        root_hash: B256,
        observed: U256,
        items: &[U256],
    ) -> Result<(U256, U256), AccountingError> {
        if let Ok(obs_128) = u128::try_from(observed) {
            let mut items_128 = Vec::with_capacity(items.len());
            let mut all_128 = true;
            for &v in items {
                if let Ok(v128) = u128::try_from(v) {
                    items_128.push(v128);
                } else {
                    all_128 = false;
                    break;
                }
            }
            if all_128 {
                return match verify_claim_attribution(obs_128, &items_128) {
                    Ok(rem) => {
                        let attr = obs_128.checked_sub(rem).ok_or(KernelMathError::Underflow)?;
                        Ok((U256::from(attr), U256::from(rem)))
                    }
                    Err(KernelMathError::Underflow) => {
                        let mut sum = U256::ZERO;
                        for &v in items {
                            sum = sum.checked_add(v).ok_or(KernelMathError::Overflow)?;
                        }
                        Err(AccountingError::AttributionExceedsClaim {
                            root_hash,
                            observed,
                            attributed: sum,
                        })
                    }
                    Err(e) => Err(AccountingError::Math(e)),
                };
            }
        }
        let mut total = U256::ZERO;
        for &item in items {
            total = total.checked_add(item).ok_or(KernelMathError::Overflow)?;
        }
        let residual =
            observed
                .checked_sub(total)
                .ok_or(AccountingError::AttributionExceedsClaim {
                    root_hash,
                    observed,
                    attributed: total,
                })?;
        Ok((total, residual))
    }

    fn totals_from_summary(s: &DeduplicatedNavSummary) -> DeduplicatedNavTotals {
        DeduplicatedNavTotals {
            base_currency: s.base_currency,
            held_root_count: s.held_root_count,
            excluded_look_through_count: s.excluded_look_through_count,
            gross_mark_base: s.gross_mark_base,
            gross_realizable_base: s.gross_realizable_base,
            deducted_liabilities_base: s.deducted_liabilities_base,
            net_mark_base: s.net_mark_base,
            net_realizable_base: s.net_realizable_base,
            mark_insolvency_deficit_base: s.mark_insolvency_deficit_base,
            realizable_insolvency_deficit_base: s.realizable_insolvency_deficit_base,
            capacity_haircut_base: s.capacity_haircut_base,
        }
    }

    struct MixedRoots {
        outer_base_pendle: CustodyRootKey,
        mid_base_beefy: CustodyRootKey,
        inner_eth_aave: CustodyRootKey,
        held_arb_morpho: CustodyRootKey,
        held_base_nft: CustodyRootKey,
        wide_256_root: CustodyRootKey,
        unattributed_root: CustodyRootKey,
        zero_qty_root: CustodyRootKey,
    }

    fn populate_mixed_claims(graph: &mut ClaimGraph, r: &MixedRoots) {
        let mut nft_claim = simple_claim(
            r.held_base_nft,
            U256::from(1u64),
            None,
            CustodyNodeMode::Held,
            None,
            U256::from(3_000u64),
            U256::from(2_800u64),
        );
        nft_claim.standard = ReceiptStandard::Erc721Nft;
        let claims = [
            simple_claim(
                r.outer_base_pendle,
                U256::from(10_000u64),
                Some(U256::from(7_500u64)),
                CustodyNodeMode::Held,
                None,
                U256::from(10_000u64),
                U256::from(9_600u64),
            ),
            simple_claim(
                r.mid_base_beefy,
                U256::from(10_000u64),
                None,
                CustodyNodeMode::LookThroughOnly,
                Some(r.outer_base_pendle),
                U256::from(10_000u64),
                U256::from(9_600u64),
            ),
            simple_claim(
                r.inner_eth_aave,
                U256::from(10_000u64),
                None,
                CustodyNodeMode::LookThroughOnly,
                Some(r.mid_base_beefy),
                U256::from(10_000u64),
                U256::from(9_600u64),
            ),
            simple_claim(
                r.held_arb_morpho,
                U256::from(5_000u64),
                Some(U256::from(6_000u64)),
                CustodyNodeMode::Held,
                None,
                U256::from(5_000u64),
                U256::from(4_900u64),
            ),
            nft_claim,
            simple_claim(
                r.wide_256_root,
                U256::from_limbs([100, 0, 1, 0]),
                None,
                CustodyNodeMode::Held,
                None,
                U256::from(8_000u64),
                U256::from(7_900u64),
            ),
            simple_claim(
                r.unattributed_root,
                U256::from(250u64),
                None,
                CustodyNodeMode::Held,
                None,
                U256::from(250u64),
                U256::from(240u64),
            ),
            simple_claim(
                r.zero_qty_root,
                U256::ZERO,
                Some(U256::ZERO),
                CustodyNodeMode::Held,
                None,
                U256::ZERO,
                U256::ZERO,
            ),
        ];
        for claim in claims {
            graph.upsert_claim(claim).expect("upsert claim succeeds");
        }
    }

    fn populate_mixed_liabilities(graph: &mut ClaimGraph, base: AssetId) {
        for (chain, protocol, risk_byte, raw, mode) in [
            (
                Chain::Base,
                ProtocolId::PendleV4,
                0x00u8,
                2_000u64,
                DebtRepaymentMode::DeductFromGrossNav,
            ),
            (
                Chain::Base,
                ProtocolId::PendleV4,
                0x11u8,
                1_500u64,
                DebtRepaymentMode::RepaidInsideUnwind,
            ),
            (
                Chain::ArbitrumOne,
                ProtocolId::MorphoBlue,
                0x22u8,
                6_000u64,
                DebtRepaymentMode::DeductFromGrossNav,
            ),
        ] {
            graph.add_liability(LiabilityClaim {
                chain,
                owner: OWNER,
                protocol,
                risk_account: B256::repeat_byte(risk_byte),
                debt: Debt {
                    asset: base,
                    raw: U256::from(raw),
                },
                collateral_base: U256::from(10_000u64),
                debt_base: U256::from(raw),
                health: Health::NoDebt,
                debt_repayment_mode: mode,
            });
        }
    }

    fn build_mixed_differential_graph() -> ClaimGraph {
        let base = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);
        let mut graph = ClaimGraph::with_capacity(base, 16);
        let r = MixedRoots {
            outer_base_pendle: make_root(Chain::Base, ProtocolId::PendleV4, 1, None),
            mid_base_beefy: make_root(Chain::Base, ProtocolId::BeefyClm, 2, None),
            inner_eth_aave: make_root(Chain::EthereumMainnet, ProtocolId::AaveV3, 3, None),
            held_arb_morpho: make_root(Chain::ArbitrumOne, ProtocolId::MorphoBlue, 4, None),
            held_base_nft: make_root(
                Chain::Base,
                ProtocolId::PendleV4,
                5,
                Some(U256::from(42u64)),
            ),
            wide_256_root: make_root(Chain::Optimism, ProtocolId::AaveV3, 6, None),
            unattributed_root: make_root(Chain::Base, ProtocolId::AaveV3, 7, None),
            zero_qty_root: make_root(Chain::ArbitrumOne, ProtocolId::PendleV4, 8, None),
        };
        populate_mixed_claims(&mut graph, &r);

        let attrs = [
            make_attr(
                r.outer_base_pendle,
                "p1",
                U256::from(4_000u64),
                CustodyNodeMode::Held,
            ),
            make_attr(
                r.outer_base_pendle,
                "p2",
                U256::from(5_999u64),
                CustodyNodeMode::Held,
            ),
            make_attr(
                r.mid_base_beefy,
                "p3",
                U256::from(10_000u64),
                CustodyNodeMode::LookThroughOnly,
            ),
            make_attr(
                r.held_arb_morpho,
                "p4",
                U256::from(5_000u64),
                CustodyNodeMode::Held,
            ),
            make_attr(
                r.wide_256_root,
                "p5",
                U256::from_limbs([40, 0, 1, 0]),
                CustodyNodeMode::Held,
            ),
            make_attr(
                r.wide_256_root,
                "p6",
                U256::from(50u64),
                CustodyNodeMode::Held,
            ),
            make_attr(r.zero_qty_root, "p7", U256::ZERO, CustodyNodeMode::Held),
        ];
        for attr in attrs {
            graph
                .add_attribution(attr)
                .expect("add_attribution succeeds");
        }
        populate_mixed_liabilities(&mut graph, base);
        graph
    }

    #[test]
    fn scoped_and_totals_match_reference_oracle_bit_exact() {
        let graph = build_mixed_differential_graph();
        let filters: &[(Option<Chain>, Option<&str>)] = &[
            (None, None),
            (Some(Chain::Base), None),
            (Some(Chain::Base), Some("pendle_v4")),
            (Some(Chain::Base), Some("PENDLE_V4")),
            (None, Some("aave_v3")),
            (Some(Chain::ArbitrumOne), Some("morpho_blue")),
            (Some(Chain::Optimism), Some("aave_v3")),
            (Some(Chain::EthereumMainnet), Some("aave_v3")),
            (Some(Chain::Base), Some("unknown_protocol")),
        ];

        let validated = ValidatedClaimGraph::validate(graph.clone()).expect("validate succeeds");

        for &(chain_f, proto_f) in filters {
            let expected = reference_compute_scoped_nav(&graph, chain_f, proto_f);
            let actual = graph.compute_scoped_nav(chain_f, proto_f);
            assert_eq!(
                actual, expected,
                "compute_scoped_nav must be bit-exact vs reference for ({chain_f:?}, {proto_f:?})"
            );
            if let Ok(ref exp_summary) = expected {
                let exp_totals = totals_from_summary(exp_summary);
                assert_eq!(
                    graph.compute_scoped_nav_totals(chain_f, proto_f),
                    Ok(exp_totals),
                    "compute_scoped_nav_totals must match reference for ({chain_f:?}, {proto_f:?})"
                );
                assert_eq!(
                    validated.compute_scoped_nav_totals(chain_f, proto_f),
                    Ok(exp_totals),
                    "ValidatedClaimGraph scoped totals must match reference"
                );
            }
        }

        let all_verified = graph.verify_all_attributions();
        let full_summary = reference_compute_scoped_nav(&graph, None, None);
        assert_eq!(
            all_verified,
            full_summary.map(|s| s.verified_attributions),
            "verify_all_attributions must match full reference verified_attributions"
        );
    }

    #[test]
    fn out_of_scope_over_attribution_fails_closed_identically() {
        let base = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);
        let in_scope = make_root(Chain::Base, ProtocolId::PendleV4, 10, None);
        let out_scope = make_root(Chain::EthereumMainnet, ProtocolId::AaveV3, 11, None);
        let mut g = ClaimGraph::new(base);
        g.upsert_claim(simple_claim(
            in_scope,
            U256::from(1_000u64),
            None,
            CustodyNodeMode::Held,
            None,
            U256::from(1_000u64),
            U256::from(1_000u64),
        ))
        .expect("in-scope claim");
        g.upsert_claim(simple_claim(
            out_scope,
            U256::from(100u64),
            None,
            CustodyNodeMode::Held,
            None,
            U256::from(100u64),
            U256::from(100u64),
        ))
        .expect("out-of-scope claim");
        g.add_attribution(make_attr(
            out_scope,
            "a",
            U256::from(60u64),
            CustodyNodeMode::Held,
        ))
        .expect("attr a");
        g.add_attribution(make_attr(
            out_scope,
            "b",
            U256::from(41u64),
            CustodyNodeMode::Held,
        ))
        .expect("attr b");

        let expected = reference_compute_scoped_nav(&g, Some(Chain::Base), Some("pendle_v4"));
        assert!(
            matches!(
                expected,
                Err(AccountingError::AttributionExceedsClaim { root_hash, observed, attributed })
                    if root_hash == out_scope.canonical_hash()
                        && observed == U256::from(100u64)
                        && attributed == U256::from(101u64)
            ),
            "reference rejects out-of-scope over-attribution"
        );
        assert_eq!(
            g.compute_scoped_nav(Some(Chain::Base), Some("pendle_v4")),
            expected,
            "compute_scoped_nav fails closed identically on out-of-scope conservation breach"
        );
        assert_eq!(
            g.compute_scoped_nav_totals(Some(Chain::Base), Some("pendle_v4"))
                .err(),
            expected.err(),
            "compute_scoped_nav_totals fails closed identically on out-of-scope breach"
        );
    }

    #[test]
    fn out_of_scope_zero_held_on_promoted_pledge_fails_closed_identically() {
        let base = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);
        let in_scope = make_root(Chain::Base, ProtocolId::PendleV4, 10, None);
        let out_scope = make_root(Chain::EthereumMainnet, ProtocolId::AaveV3, 11, None);
        let out_outer = make_root(Chain::EthereumMainnet, ProtocolId::BeefyClm, 12, None);

        let mut g = ClaimGraph::new(base);
        for (root, qty) in [(in_scope, 500u64), (out_outer, 100u64), (out_scope, 100u64)] {
            g.upsert_claim(simple_claim(
                root,
                U256::from(qty),
                None,
                CustodyNodeMode::Held,
                None,
                U256::from(qty),
                U256::from(qty),
            ))
            .expect("initial claim");
        }
        g.add_attribution(make_attr(
            out_scope,
            "zero_held",
            U256::ZERO,
            CustodyNodeMode::Held,
        ))
        .expect("zero-qty held attribution");
        // Promote `out_scope` to pledged into `out_outer` AFTER `add_attribution`.
        g.upsert_claim(simple_claim(
            out_scope,
            U256::from(100u64),
            None,
            CustodyNodeMode::LookThroughOnly,
            Some(out_outer),
            U256::from(100u64),
            U256::from(100u64),
        ))
        .expect("promote to pledged");

        let expected = reference_compute_scoped_nav(&g, Some(Chain::Base), Some("pendle_v4"));
        assert!(
            matches!(expected, Err(AccountingError::InvalidInput(_))),
            "reference rejects zero-qty Held attribution on promoted pledged root"
        );
        assert_eq!(
            g.compute_scoped_nav(Some(Chain::Base), Some("pendle_v4")),
            expected,
            "compute_scoped_nav rejects zero-qty Held attribution on promoted pledged root"
        );
        assert_eq!(
            g.compute_scoped_nav_totals(Some(Chain::Base), Some("pendle_v4"))
                .err(),
            expected.err(),
            "compute_scoped_nav_totals rejects zero-qty Held attribution on promoted pledged root"
        );
    }

    #[test]
    fn out_of_scope_u128_overflow_and_error_precedence_match_reference() {
        let base = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);
        let in_scope = make_root(Chain::Base, ProtocolId::PendleV4, 13, None);
        let out_scope = make_root(Chain::EthereumMainnet, ProtocolId::AaveV3, 14, None);

        // u128 sum overflow edge case (`observed <= u128::MAX`, items `[u128::MAX, 1]`).
        let mut g_u128 = ClaimGraph::new(base);
        g_u128
            .upsert_claim(simple_claim(
                out_scope,
                U256::from(100u64),
                None,
                CustodyNodeMode::Held,
                None,
                U256::from(100u64),
                U256::from(100u64),
            ))
            .expect("u128 root");
        g_u128
            .add_attribution(make_attr(
                out_scope,
                "ovf1",
                U256::from(u128::MAX),
                CustodyNodeMode::Held,
            ))
            .expect("u128::MAX attr");
        g_u128
            .add_attribution(make_attr(
                out_scope,
                "ovf2",
                U256::from(1u64),
                CustodyNodeMode::Held,
            ))
            .expect("plus 1 attr");
        let exp_u128 = reference_compute_scoped_nav(&g_u128, Some(Chain::Base), Some("pendle_v4"));
        assert_eq!(
            exp_u128,
            Err(AccountingError::Math(KernelMathError::Overflow)),
            "reference returns KernelMathError::Overflow on u128 attribution sum overflow"
        );
        assert_eq!(
            g_u128.compute_scoped_nav(Some(Chain::Base), Some("pendle_v4")),
            exp_u128,
            "u128 attribution sum overflow matches reference identically"
        );

        // Error precedence: idx 0 AttributionExceedsClaim precedes idx 1 U256 overflow.
        let mut g_prec = ClaimGraph::new(base);
        g_prec
            .upsert_claim(simple_claim(
                in_scope,
                U256::from(10u64),
                None,
                CustodyNodeMode::Held,
                None,
                U256::from(10u64),
                U256::from(10u64),
            ))
            .expect("idx 0 claim");
        g_prec
            .upsert_claim(simple_claim(
                out_scope,
                U256::MAX,
                None,
                CustodyNodeMode::Held,
                None,
                U256::from(10u64),
                U256::from(10u64),
            ))
            .expect("idx 1 claim");
        g_prec
            .add_attribution(make_attr(out_scope, "m1", U256::MAX, CustodyNodeMode::Held))
            .expect("U256::MAX");
        g_prec
            .add_attribution(make_attr(
                out_scope,
                "m2",
                U256::from(1u64),
                CustodyNodeMode::Held,
            ))
            .expect("plus 1");
        g_prec
            .add_attribution(make_attr(
                in_scope,
                "o0",
                U256::from(11u64),
                CustodyNodeMode::Held,
            ))
            .expect("idx 0 over");
        assert_eq!(
            g_prec.compute_scoped_nav(Some(Chain::Base), Some("pendle_v4")),
            reference_compute_scoped_nav(&g_prec, Some(Chain::Base), Some("pendle_v4")),
            "lowest-index claim conservation error takes precedence over later U256 overflow"
        );
    }

    #[test]
    fn out_of_scope_pledge_cycle_fails_closed_identically() {
        let base = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);
        let in_scope = make_root(Chain::Base, ProtocolId::PendleV4, 15, None);
        let cycle_a = make_root(Chain::EthereumMainnet, ProtocolId::AaveV3, 16, None);
        let cycle_b = make_root(Chain::EthereumMainnet, ProtocolId::BeefyClm, 17, None);
        let mut g = ClaimGraph::new(base);
        g.upsert_claim(simple_claim(
            in_scope,
            U256::from(100u64),
            None,
            CustodyNodeMode::Held,
            None,
            U256::from(100u64),
            U256::from(100u64),
        ))
        .expect("in-scope claim");
        g.upsert_claim(simple_claim(
            cycle_a,
            U256::from(100u64),
            None,
            CustodyNodeMode::LookThroughOnly,
            Some(cycle_b),
            U256::from(100u64),
            U256::from(100u64),
        ))
        .expect("cycle a");
        g.upsert_claim(simple_claim(
            cycle_b,
            U256::from(100u64),
            None,
            CustodyNodeMode::LookThroughOnly,
            Some(cycle_a),
            U256::from(100u64),
            U256::from(100u64),
        ))
        .expect("cycle b");

        let expected = reference_compute_scoped_nav(&g, Some(Chain::Base), Some("pendle_v4"));
        assert!(
            matches!(expected, Err(AccountingError::CycleDetected { .. })),
            "reference detects out-of-scope pledge cycle"
        );
        assert_eq!(
            g.compute_scoped_nav(Some(Chain::Base), Some("pendle_v4")),
            expected,
            "compute_scoped_nav detects out-of-scope pledge cycle identically"
        );
    }

    #[test]
    fn serde_roundtrip_reconstructed_claim_graph_parity() {
        // `ClaimGraph` keeps all fields private and does not derive `Deserialize`, so cached
        // `attribution_claim_ids` can never become stale across deserialization. Verify that
        // serializing and deserializing all public record types and rebuilding `ClaimGraph`
        // yields an equal graph with bit-exact NAV/hash/error parity.
        let base = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);
        let root_a = make_root(Chain::Base, ProtocolId::PendleV4, 21, None);
        let root_b = make_root(Chain::EthereumMainnet, ProtocolId::AaveV3, 22, None);

        let mut original = ClaimGraph::new(base);
        let id_a = original.upsert_claim(simple_claim(
            root_a,
            U256::from(2_000u64),
            Some(U256::from(1_500u64)),
            CustodyNodeMode::Held,
            None,
            U256::from(2_000u64),
            U256::from(2_000u64),
        ));
        let id_b = original.upsert_claim(simple_claim(
            root_b,
            U256::from(4_000u64),
            None,
            CustodyNodeMode::Held,
            None,
            U256::from(4_000u64),
            U256::from(3_900u64),
        ));
        assert_eq!(id_a, Ok(ClaimNodeId(0)), "first node id is 0");
        assert_eq!(id_b, Ok(ClaimNodeId(1)), "second node id is 1");
        original
            .add_attribution(make_attr(
                root_a,
                "rt_a",
                U256::from(1_234u64),
                CustodyNodeMode::Held,
            ))
            .expect("attr a");
        original
            .add_attribution(make_attr(
                root_b,
                "rt_b",
                U256::from(3_000u64),
                CustodyNodeMode::Held,
            ))
            .expect("attr b");
        original.add_liability(LiabilityClaim {
            chain: Chain::Base,
            owner: OWNER,
            protocol: ProtocolId::PendleV4,
            risk_account: B256::ZERO,
            debt: Debt {
                asset: base,
                raw: U256::from(500u64),
            },
            collateral_base: U256::from(2_000u64),
            debt_base: U256::from(500u64),
            health: Health::NoDebt,
            debt_repayment_mode: DebtRepaymentMode::DeductFromGrossNav,
        });

        let claims_json = serde_json::to_string(original.claims()).expect("serialize claims");
        let attrs_json = serde_json::to_string(original.attributions()).expect("serialize attrs");
        let liabs_json = serde_json::to_string(original.liabilities()).expect("serialize liabs");
        let id_json = serde_json::to_string(&ClaimNodeId(1)).expect("serialize ClaimNodeId");

        let parsed_claims: Vec<OwnershipClaim> =
            serde_json::from_str(&claims_json).expect("deserialize claims");
        let parsed_attrs: Vec<ClaimAttribution> =
            serde_json::from_str(&attrs_json).expect("deserialize attrs");
        let parsed_liabs: Vec<LiabilityClaim> =
            serde_json::from_str(&liabs_json).expect("deserialize liabs");
        let parsed_id: ClaimNodeId =
            serde_json::from_str(&id_json).expect("deserialize ClaimNodeId");
        assert_eq!(parsed_id, ClaimNodeId(1), "node id round-trips");

        let mut rebuilt = ClaimGraph::new(base);
        for claim in parsed_claims {
            rebuilt.upsert_claim(claim).expect("rebuilt upsert");
        }
        for attr in parsed_attrs {
            rebuilt.add_attribution(attr).expect("rebuilt attr");
        }
        for liab in parsed_liabs {
            rebuilt.add_liability(liab);
        }

        assert_eq!(rebuilt, original, "rebuilt ClaimGraph equals original");
        assert_eq!(
            rebuilt.compute_scoped_nav(Some(Chain::Base), Some("pendle_v4")),
            original.compute_scoped_nav(Some(Chain::Base), Some("pendle_v4")),
            "scoped nav parity across serde round-trip"
        );
        assert_eq!(
            rebuilt.compute_deduplicated_nav(),
            original.compute_deduplicated_nav(),
            "full nav parity across serde round-trip"
        );
        assert_eq!(
            rebuilt.compute_deduplicated_nav_totals(),
            original.compute_deduplicated_nav_totals(),
            "totals parity across serde round-trip"
        );
    }

    #[test]
    fn look_through_only_attributions_match_reference_without_held_buffers() {
        let base = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);
        let root_a = make_root(Chain::Base, ProtocolId::PendleV4, 30, None);
        let root_b = make_root(Chain::EthereumMainnet, ProtocolId::AaveV3, 31, None);
        let mut graph = ClaimGraph::new(base);
        graph
            .upsert_claim(simple_claim(
                root_a,
                U256::from(500u64),
                None,
                CustodyNodeMode::Held,
                None,
                U256::from(500u64),
                U256::from(500u64),
            ))
            .expect("root_a");
        graph
            .upsert_claim(simple_claim(
                root_b,
                U256::from(700u64),
                None,
                CustodyNodeMode::LookThroughOnly,
                Some(root_a),
                U256::from(700u64),
                U256::from(700u64),
            ))
            .expect("root_b");
        graph
            .add_attribution(make_attr(
                root_b,
                "lt_only",
                U256::from(999_999u64),
                CustodyNodeMode::LookThroughOnly,
            ))
            .expect("look-through attr");

        assert_eq!(
            graph.compute_scoped_nav(Some(Chain::Base), Some("pendle_v4")),
            reference_compute_scoped_nav(&graph, Some(Chain::Base), Some("pendle_v4")),
            "look-through-only attributions scoped nav parity"
        );
        assert_eq!(
            graph.compute_deduplicated_nav(),
            reference_compute_scoped_nav(&graph, None, None),
            "look-through-only attributions full nav parity"
        );
    }

    fn build_spill_test_roots(count: u32) -> Vec<CustodyRootKey> {
        let chains = [
            Chain::Base,
            Chain::EthereumMainnet,
            Chain::ArbitrumOne,
            Chain::Optimism,
        ];
        let protos = [
            ProtocolId::PendleV4,
            ProtocolId::BeefyClm,
            ProtocolId::AaveV3,
        ];
        let mut roots = Vec::with_capacity(usize::try_from(count).expect("fits usize"));
        for i in 0u32..count {
            let chain = *chains
                .get(usize::try_from(i % 4).expect("0..4"))
                .expect("chain");
            let proto = *protos
                .get(usize::try_from(i % 3).expect("0..3"))
                .expect("proto");
            let token_id = (i % 5 == 0).then(|| U256::from(u64::from(i).saturating_add(1)));
            roots.push(make_root(chain, proto, i, token_id));
        }
        roots
    }

    #[test]
    fn hashtable_growth_smallvec_spill_and_deep_pledge_chain_match_reference() {
        let base = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);
        // 1,030 claims force multiple HashTable rehashes + SmallVec<[u8; 512]> heap spill,
        // and a depth-75 pledge chain forces SmallVec<[usize; 64]> path heap spill.
        let mut graph = ClaimGraph::new(base);
        let roots = build_spill_test_roots(1_030);

        // Insert claims: indices 0..75 form a depth-75 linear pledge chain into root 75 (Held).
        for (idx, &root) in roots.iter().enumerate() {
            let pledged_into = if idx < 75 {
                roots.get(idx.saturating_add(1)).copied()
            } else {
                None
            };
            let mode = if pledged_into.is_some() {
                CustodyNodeMode::LookThroughOnly
            } else {
                CustodyNodeMode::Held
            };
            let val = U256::from(1_000u64.saturating_add(u64::try_from(idx).unwrap_or(0)));
            let id = graph
                .upsert_claim(simple_claim(root, val, None, mode, pledged_into, val, val))
                .expect("upsert succeeds");
            assert_eq!(
                usize::try_from(id.0).expect("fits usize"),
                idx,
                "dense ClaimNodeId matches arena index at {idx}"
            );
        }

        // Verify every lookup matches arena entry after multiple rehashes.
        for (idx, &root) in roots.iter().enumerate() {
            let (id, claim) = graph.get_claim_with_id(&root).expect("claim found");
            assert_eq!(
                usize::try_from(id.0).expect("fits usize"),
                idx,
                "get_claim_with_id index parity at {idx}"
            );
            assert_eq!(claim.root, root, "get_claim_with_id root parity at {idx}");
            assert_eq!(
                graph.get_claim(&root),
                Some(claim),
                "get_claim agrees with get_claim_with_id at {idx}"
            );
        }

        // Unregistered key lookup must return None.
        let missing = make_root(Chain::Base, ProtocolId::MorphoBlue, 999_999, None);
        assert!(
            graph.get_claim(&missing).is_none(),
            "missing root returns None"
        );

        // Differential parity vs reference BTreeMap oracle (including deep chain + spill).
        assert_eq!(
            graph.verify_acyclic_pledges(),
            reference_verify_acyclic_pledges(&graph),
            "deep pledge chain acyclicity parity"
        );
        assert_eq!(
            graph.compute_deduplicated_nav(),
            reference_compute_scoped_nav(&graph, None, None),
            "1030-claim full nav parity"
        );

        // PartialEq must agree between ClaimGraph::new and ClaimGraph::with_capacity(2048).
        let mut presized = ClaimGraph::with_capacity(base, 2_048);
        for claim in graph.claims() {
            presized.upsert_claim(claim.clone()).expect("re-upsert");
        }
        assert_eq!(
            graph, presized,
            "ClaimGraph equality must be independent of HashTable capacity"
        );

        // Introducing a cycle closing depth-75 root 75 back into root 0 must fail with CycleDetected.
        let mut cyclic = graph;
        let root_75 = *roots.get(75).expect("root 75");
        let root_0 = *roots.first().expect("root 0");
        let val_75 = U256::from(1_075u64);
        cyclic
            .upsert_claim(simple_claim(
                root_75,
                val_75,
                None,
                CustodyNodeMode::LookThroughOnly,
                Some(root_0),
                val_75,
                val_75,
            ))
            .expect("promote root 75 to pledge into root 0");
        assert!(
            matches!(
                cyclic.verify_acyclic_pledges(),
                Err(AccountingError::CycleDetected { .. })
            ),
            "depth-76 pledge cycle spanning SmallVec spill must be rejected"
        );
    }

    #[test]
    fn custody_root_canonical_hash_write_asset_id_matches_display_digest() {
        let mut roots = Vec::new();
        for chain in [
            Chain::EthereumMainnet,
            Chain::Base,
            Chain::ArbitrumOne,
            Chain::Optimism,
        ] {
            for asset in [
                AssetId::native(chain),
                AssetId::erc20(chain, BASE_ASSET_ADDR),
                AssetId::erc20(chain, test_addr(42)),
            ] {
                for token_id in [None, Some(U256::ZERO), Some(U256::MAX)] {
                    roots.push(CustodyRootKey {
                        chain,
                        owner: OWNER,
                        protocol: ProtocolId::PendleV4,
                        receipt_asset: asset,
                        token_id,
                    });
                }
            }
        }
        for root in roots {
            let mut expected = hpm_domain::CanonicalWriter::new("hpm.dev/v1/custody-root");
            expected
                .write_u64(root.chain.chain_id().0)
                .write_address(root.owner)
                .write_str(root.protocol.tag())
                .write_str(&root.receipt_asset.to_string());
            match root.token_id {
                Some(id) => {
                    expected.write_u8(1).write_u256(id);
                }
                None => {
                    expected.write_u8(0);
                }
            }
            assert_eq!(
                root.canonical_hash(),
                expected.finalize(),
                "canonical_hash must match reference Display BLAKE3 for {root:?}"
            );
        }
    }

    #[test]
    fn validated_claim_graph_empty_graph_rollup_parity() {
        let base = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);
        let empty = ClaimGraph::new(base);
        let validated_empty = ValidatedClaimGraph::validate(empty.clone()).expect("empty valid");
        assert_eq!(
            validated_empty.compute_scoped_nav_totals(None, None),
            empty.compute_scoped_nav_totals(None, None)
        );
        assert_eq!(
            validated_empty.compute_scoped_nav_totals(Some(Chain::Base), Some("pendle_v4")),
            empty.compute_scoped_nav_totals(Some(Chain::Base), Some("pendle_v4"))
        );
    }

    #[test]
    fn validated_claim_graph_scope_rollups_match_direct_scan_across_filters() {
        let base = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);

        let chains = [
            Chain::EthereumMainnet,
            Chain::Base,
            Chain::ArbitrumOne,
            Chain::Optimism,
        ];
        let protos = [
            ProtocolId::PendleV4,
            ProtocolId::AaveV3,
            ProtocolId::BeefyClm,
            ProtocolId::MorphoBlue,
        ];
        let mut g = ClaimGraph::with_capacity(base, 256);
        for i in 0u32..256u32 {
            let chain = *chains
                .get(usize::try_from(i % 4).expect("mod 4"))
                .expect("chain");
            let protocol = *protos
                .get(usize::try_from((i / 4) % 4).expect("mod 4"))
                .expect("proto");
            let receipt_asset = if i % 11 == 0 {
                AssetId::native(chain)
            } else {
                AssetId::erc20(chain, test_addr(i.saturating_add(1)))
            };
            let root = CustodyRootKey {
                chain,
                owner: test_addr(10_000u32.saturating_add(i)),
                protocol,
                receipt_asset,
                token_id: (i % 5 == 0).then(|| U256::from(u64::from(i))),
            };
            let qty = U256::from(10_000u64.saturating_add(u64::from(i)));
            let cap = (i % 6 == 0).then(|| qty.checked_div(U256::from(2u64)).expect("non-zero"));
            let mode = if i % 9 == 0 {
                CustodyNodeMode::LookThroughOnly
            } else {
                CustodyNodeMode::Held
            };
            g.upsert_claim(simple_claim(
                root,
                qty,
                cap,
                mode,
                None,
                qty.saturating_mul(U256::from(2u64)),
                qty,
            ))
            .expect("upsert");
        }
        // Liability-only bucket (insolvency deficit) + RepaidInsideUnwind exclusion.
        for (chain, protocol, tag, amount, mode) in [
            (
                Chain::Optimism,
                ProtocolId::CompoundV3,
                0x77u8,
                99_999u64,
                DebtRepaymentMode::DeductFromGrossNav,
            ),
            (
                Chain::Base,
                ProtocolId::PendleV4,
                0x88u8,
                50_000u64,
                DebtRepaymentMode::RepaidInsideUnwind,
            ),
        ] {
            g.add_liability(LiabilityClaim {
                chain,
                owner: OWNER,
                protocol,
                risk_account: B256::repeat_byte(tag),
                debt: Debt {
                    asset: base,
                    raw: U256::from(amount),
                },
                collateral_base: U256::from(10_000u64),
                debt_base: U256::from(amount),
                health: Health::NoDebt,
                debt_repayment_mode: mode,
            });
        }

        let validated = ValidatedClaimGraph::validate(g.clone()).expect("validate");
        for (cf, pf) in [
            (None, None),
            (Some(Chain::Base), None),
            (Some(Chain::Optimism), None),
            (None, Some("aave_v3")),
            (None, Some("PENDLE_V4")),
            (Some(Chain::Optimism), Some("compound_v3")),
            (Some(Chain::ArbitrumOne), Some("morpho_blue")),
            (Some(Chain::Base), Some("unknown_protocol")),
        ] {
            assert_eq!(
                validated.compute_scoped_nav_totals(cf, pf),
                g.compute_scoped_nav_totals(cf, pf),
                "rollup parity mismatch for ({cf:?}, {pf:?})"
            );
        }
    }

    #[test]
    fn validated_claim_graph_bucket_overflow_isolation_and_fallback_match_scan() {
        let base = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);
        let mut g = ClaimGraph::new(base);
        // Bucket 1: Base / AaveV3 overflows internally (U256::MAX + 1).
        for i in 0u32..2u32 {
            let root = CustodyRootKey {
                chain: Chain::Base,
                owner: OWNER,
                protocol: ProtocolId::AaveV3,
                receipt_asset: AssetId::erc20(Chain::Base, test_addr(10u32.saturating_add(i))),
                token_id: None,
            };
            let mark = if i == 0 { U256::MAX } else { U256::from(1u64) };
            g.upsert_claim(simple_claim(
                root,
                U256::from(100u64),
                None,
                CustodyNodeMode::Held,
                None,
                mark,
                U256::from(50u64),
            ))
            .expect("upsert");
        }
        // Bucket 2 (Optimism / PendleV4) fits alone, but overflows when combined with Bucket 3.
        let op_root = CustodyRootKey {
            chain: Chain::Optimism,
            owner: OWNER,
            protocol: ProtocolId::PendleV4,
            receipt_asset: AssetId::erc20(Chain::Optimism, test_addr(20)),
            token_id: None,
        };
        g.upsert_claim(simple_claim(
            op_root,
            U256::from(100u64),
            None,
            CustodyNodeMode::Held,
            None,
            U256::MAX,
            U256::from(75u64),
        ))
        .expect("upsert");
        let arb_root = CustodyRootKey {
            chain: Chain::ArbitrumOne,
            owner: OWNER,
            protocol: ProtocolId::PendleV4,
            receipt_asset: AssetId::erc20(Chain::ArbitrumOne, test_addr(21)),
            token_id: None,
        };
        g.upsert_claim(simple_claim(
            arb_root,
            U256::from(100u64),
            None,
            CustodyNodeMode::Held,
            None,
            U256::from(5u64),
            U256::from(25u64),
        ))
        .expect("upsert");

        let validated = ValidatedClaimGraph::validate(g.clone()).expect("validate succeeds");
        for (cf, pf) in [
            (None, None),
            (Some(Chain::Base), None),
            (Some(Chain::Base), Some("aave_v3")),
            (Some(Chain::Optimism), Some("pendle_v4")),
            (Some(Chain::ArbitrumOne), Some("pendle_v4")),
            (None, Some("pendle_v4")),
        ] {
            assert_eq!(
                validated.compute_scoped_nav_totals(cf, pf),
                g.compute_scoped_nav_totals(cf, pf),
                "bucket overflow fallback must match direct scan for ({cf:?}, {pf:?})"
            );
        }
        assert!(
            validated
                .compute_scoped_nav_totals(Some(Chain::Optimism), Some("pendle_v4"))
                .is_ok(),
            "healthy bucket must not be poisoned by sibling overflowing bucket"
        );
        assert_eq!(
            validated.compute_scoped_nav_totals(None, Some("pendle_v4")),
            Err(AccountingError::Math(KernelMathError::Overflow)),
            "cross-bucket overflow must return Overflow"
        );
        assert_eq!(
            validated.compute_scoped_nav_totals(Some(Chain::Base), Some("aave_v3")),
            Err(AccountingError::Math(KernelMathError::Overflow)),
            "in-bucket overflow must return Overflow"
        );
    }

    #[test]
    fn resolve_protocol_filter_ascii_covers_all_93_protocols_and_rejects_invalid() {
        for proto in ProtocolId::ALL {
            let tag = proto.tag();
            assert!(
                tag.len() <= super::MAX_PROTOCOL_TAG_LEN,
                "protocol tag {tag} exceeds MAX_PROTOCOL_TAG_LEN"
            );
            assert_eq!(super::resolve_protocol_filter_ascii(tag), Some(proto));
            assert_eq!(
                super::resolve_protocol_filter_ascii(&tag.to_ascii_uppercase()),
                Some(proto)
            );
        }
        assert_eq!(super::resolve_protocol_filter_ascii(""), None);
        assert_eq!(super::resolve_protocol_filter_ascii("unknown_proto"), None);
        assert_eq!(
            super::resolve_protocol_filter_ascii("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            None
        );
        let non_ascii = format!("{}ave_v3", char::from_u32(0x00E4).unwrap());
        assert_eq!(super::resolve_protocol_filter_ascii(&non_ascii), None);
        let non_ascii_upper = format!("A{}ve_v3", char::from_u32(0x00E4).unwrap());
        assert_eq!(super::resolve_protocol_filter_ascii(&non_ascii_upper), None);
    }

    #[test]
    fn dense_scope_index_matches_direct_scan_across_64_buckets() {
        let base_asset = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);
        let mut g = ClaimGraph::new(base_asset);
        let protos = ProtocolId::ALL.get(..16).unwrap();
        let mut seq = 1u32;
        for chain in Chain::ALL {
            for &proto in protos {
                let root = make_root(chain, proto, seq, None);
                let mark = U256::from(1000u64.saturating_add(u64::from(seq).saturating_mul(17)));
                let real = U256::from(950u64.saturating_add(u64::from(seq).saturating_mul(13)));
                g.upsert_claim(simple_claim(
                    root,
                    U256::from(100u64),
                    None,
                    CustodyNodeMode::Held,
                    None,
                    mark,
                    real,
                ))
                .expect("upsert");
                if seq.is_multiple_of(3) {
                    g.add_liability(LiabilityClaim {
                        chain,
                        owner: OWNER,
                        protocol: proto,
                        risk_account: B256::ZERO,
                        debt: Debt {
                            asset: base_asset,
                            raw: U256::from(200u64),
                        },
                        collateral_base: mark,
                        debt_base: U256::from(200u64.saturating_add(u64::from(seq))),
                        health: Health::NoDebt,
                        debt_repayment_mode: DebtRepaymentMode::DeductFromGrossNav,
                    });
                }
                seq = seq.saturating_add(1);
            }
        }

        let validated = ValidatedClaimGraph::validate(g.clone()).expect("validate 64-bucket graph");
        assert_eq!(
            validated.compute_scoped_nav_totals(None, None),
            g.compute_scoped_nav_totals(None, None)
        );
        for chain in Chain::ALL {
            assert_eq!(
                validated.compute_scoped_nav_totals(Some(chain), None),
                g.compute_scoped_nav_totals(Some(chain), None)
            );
            for &proto in protos {
                let upper = proto.tag().to_ascii_uppercase();
                assert_eq!(
                    validated.compute_scoped_nav_totals(Some(chain), Some(proto.tag())),
                    g.compute_scoped_nav_totals(Some(chain), Some(proto.tag()))
                );
                assert_eq!(
                    validated.compute_scoped_nav_totals(Some(chain), Some(&upper)),
                    g.compute_scoped_nav_totals(Some(chain), Some(&upper))
                );
            }
            assert_eq!(
                validated.compute_scoped_nav_totals(Some(chain), Some("no_such_protocol")),
                g.compute_scoped_nav_totals(Some(chain), Some("no_such_protocol"))
            );
        }
        for &proto in protos {
            let upper = proto.tag().to_ascii_uppercase();
            assert_eq!(
                validated.compute_scoped_nav_totals(None, Some(proto.tag())),
                g.compute_scoped_nav_totals(None, Some(proto.tag()))
            );
            assert_eq!(
                validated.compute_scoped_nav_totals(None, Some(&upper)),
                g.compute_scoped_nav_totals(None, Some(&upper))
            );
        }
        assert_eq!(
            validated.compute_scoped_nav_totals(None, Some("no_such_protocol")),
            g.compute_scoped_nav_totals(None, Some("no_such_protocol"))
        );
    }

    #[test]
    fn forward_pledge_star_and_deep_chain_resolution_matches_reverse_order() {
        let base_asset = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);
        let star_outer = make_root(Chain::Base, ProtocolId::AaveV3, 9_000, None);
        let mut forward = ClaimGraph::new(base_asset);
        let mut backward = ClaimGraph::new(base_asset);

        // Star: 128 inner claims all pledge into the same not-yet-registered outer root.
        let mut star_claims = Vec::new();
        for i in 0u32..128 {
            let r = make_root(Chain::Base, ProtocolId::AaveV3, 1_000 + i, None);
            star_claims.push(simple_claim(
                r,
                U256::from(100u64),
                None,
                CustodyNodeMode::LookThroughOnly,
                Some(star_outer),
                U256::from(100u64),
                U256::from(95u64),
            ));
        }
        let outer_claim = simple_claim(
            star_outer,
            U256::from(12_800u64),
            None,
            CustodyNodeMode::Held,
            None,
            U256::from(12_800u64),
            U256::from(12_160u64),
        );

        for c in &star_claims {
            forward.upsert_claim(c.clone()).expect("forward star inner");
        }
        forward
            .upsert_claim(outer_claim.clone())
            .expect("forward star outer");

        backward
            .upsert_claim(outer_claim)
            .expect("backward star outer");
        for c in &star_claims {
            backward
                .upsert_claim(c.clone())
                .expect("backward star inner");
        }

        // Deep chain of 64 pledges inserted inner-before-outer vs outer-before-inner.
        let mut chain_roots = Vec::new();
        for i in 0u32..64 {
            chain_roots.push(make_root(
                Chain::Base,
                ProtocolId::MorphoBlue,
                5_000 + i,
                None,
            ));
        }
        for (i, &root) in chain_roots.iter().enumerate() {
            let outer = chain_roots.get(i + 1).copied();
            let mode = if outer.is_some() {
                CustodyNodeMode::LookThroughOnly
            } else {
                CustodyNodeMode::Held
            };
            forward
                .upsert_claim(simple_claim(
                    root,
                    U256::from(50u64),
                    None,
                    mode,
                    outer,
                    U256::from(50u64),
                    U256::from(49u64),
                ))
                .expect("forward chain");
        }
        for (i, &root) in chain_roots.iter().enumerate().rev() {
            let outer = chain_roots.get(i + 1).copied();
            let mode = if outer.is_some() {
                CustodyNodeMode::LookThroughOnly
            } else {
                CustodyNodeMode::Held
            };
            backward
                .upsert_claim(simple_claim(
                    root,
                    U256::from(50u64),
                    None,
                    mode,
                    outer,
                    U256::from(50u64),
                    U256::from(49u64),
                ))
                .expect("backward chain");
        }

        assert!(forward.verify_acyclic_pledges().is_ok());
        assert!(backward.verify_acyclic_pledges().is_ok());
        assert_eq!(
            forward
                .compute_deduplicated_nav_totals()
                .expect("forward nav"),
            backward
                .compute_deduplicated_nav_totals()
                .expect("backward nav")
        );
    }

    #[test]
    fn reupsert_promotes_unpledged_to_forward_pledge_and_flags_held_attribution() {
        let base_asset = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);
        let root_a = make_root(Chain::Base, ProtocolId::AaveV3, 7_001, None);
        let root_b = make_root(Chain::Base, ProtocolId::AaveV3, 7_002, None);

        let mut g = ClaimGraph::new(base_asset);
        g.upsert_claim(simple_claim(
            root_a,
            U256::from(100u64),
            None,
            CustodyNodeMode::Held,
            None,
            U256::from(100u64),
            U256::from(100u64),
        ))
        .expect("insert a");
        g.add_attribution(ClaimAttribution {
            root: root_a,
            position_id: PositionId::new("pos-a").expect("pos id"),
            branch_tag: "primary".to_owned(),
            quantity: U256::from(60u64),
            branch_mode: CustodyNodeMode::Held,
        })
        .expect("add held attr");
        assert!(g.compute_deduplicated_nav_totals().is_ok());

        // Re-upsert A with a forward pledge to not-yet-registered B.
        g.upsert_claim(simple_claim(
            root_a,
            U256::from(100u64),
            None,
            CustodyNodeMode::LookThroughOnly,
            Some(root_b),
            U256::from(100u64),
            U256::from(100u64),
        ))
        .expect("promote a to forward pledge");
        assert!(matches!(
            g.verify_acyclic_pledges(),
            Err(AccountingError::InvalidInput(_))
        ));

        // Register B: pledge graph is now acyclic, but A's primary Held attribution must fail.
        g.upsert_claim(simple_claim(
            root_b,
            U256::from(100u64),
            None,
            CustodyNodeMode::Held,
            None,
            U256::from(100u64),
            U256::from(100u64),
        ))
        .expect("insert b");
        assert!(g.verify_acyclic_pledges().is_ok());
        assert!(matches!(
            g.compute_deduplicated_nav_totals(),
            Err(AccountingError::InvalidInput(_))
        ));
        // Even an unknown-protocol scoped query must still report the conservation breach.
        assert!(matches!(
            g.compute_scoped_nav(None, Some("no_such_protocol")),
            Err(AccountingError::InvalidInput(_))
        ));
    }

    #[test]
    fn cycle_and_unregistered_pledge_error_priority_matches_claim_order() {
        let base_asset = AssetId::erc20(Chain::Base, BASE_ASSET_ADDR);
        let r0 = make_root(Chain::Base, ProtocolId::AaveV3, 8_001, None);
        let r1 = make_root(Chain::Base, ProtocolId::AaveV3, 8_002, None);
        let r2 = make_root(Chain::Base, ProtocolId::AaveV3, 8_003, None);
        let missing = make_root(Chain::Base, ProtocolId::AaveV3, 8_099, None);

        // Cycle at indices 0..=1, unregistered at index 2 => CycleDetected(r0).
        let mut g1 = ClaimGraph::new(base_asset);
        g1.upsert_claim(simple_claim(
            r0,
            U256::from(10u64),
            None,
            CustodyNodeMode::LookThroughOnly,
            Some(r1),
            U256::from(10u64),
            U256::from(10u64),
        ))
        .expect("r0");
        g1.upsert_claim(simple_claim(
            r1,
            U256::from(10u64),
            None,
            CustodyNodeMode::LookThroughOnly,
            Some(r0),
            U256::from(10u64),
            U256::from(10u64),
        ))
        .expect("r1");
        g1.upsert_claim(simple_claim(
            r2,
            U256::from(10u64),
            None,
            CustodyNodeMode::LookThroughOnly,
            Some(missing),
            U256::from(10u64),
            U256::from(10u64),
        ))
        .expect("r2");
        assert_eq!(
            g1.verify_acyclic_pledges(),
            Err(AccountingError::CycleDetected {
                label: r0.canonical_hash().to_string(),
            })
        );

        // Unregistered at index 0, cycle at indices 1..=2 => InvalidInput for r2.
        let mut g2 = ClaimGraph::new(base_asset);
        g2.upsert_claim(simple_claim(
            r2,
            U256::from(10u64),
            None,
            CustodyNodeMode::LookThroughOnly,
            Some(missing),
            U256::from(10u64),
            U256::from(10u64),
        ))
        .expect("r2");
        g2.upsert_claim(simple_claim(
            r0,
            U256::from(10u64),
            None,
            CustodyNodeMode::LookThroughOnly,
            Some(r1),
            U256::from(10u64),
            U256::from(10u64),
        ))
        .expect("r0");
        g2.upsert_claim(simple_claim(
            r1,
            U256::from(10u64),
            None,
            CustodyNodeMode::LookThroughOnly,
            Some(r0),
            U256::from(10u64),
            U256::from(10u64),
        ))
        .expect("r1");
        assert!(matches!(
            g2.verify_acyclic_pledges(),
            Err(AccountingError::InvalidInput(_))
        ));
    }
}
