//! Unique Custody-Root Claim Graph & Anti-Double-Counting Engine (`FC-09`, `SPEC-04 §2.1`).
//!
//! Every onchain entitlement is keyed by a unique [`CustodyRootKey`]
//! `(chain, owner, protocol, receipt_asset, token_id)`. Even when a pledged receipt is referenced
//! across multiple analytical branches (e.g., nested yield-tree decomposition AND collateralized
//! borrowing), portfolio NAV aggregation deduplicates strictly by custody root, verifies
//! attribution conservation via `hpm-kernel`, excludes `LookThroughOnly` / pledged layers via
//! `hpm-kernel::aggregate_tree_nav`, and bounds realizable value by actual exit capacity.

use core::fmt::{self, Write as _};
use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AssetId, CanonicalWriter, Chain, Debt, Health, PositionId, ProtocolId, ReceiptStandard,
};
use hpm_kernel::{CustodyNodeMode, KernelMathError, Rounding, verify_claim_attribution};
use serde::{Deserialize, Serialize};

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

/// Fixed-capacity stack byte buffer implementing [`fmt::Write`] for zero-heap formatting of
/// bounded canonical keys such as [`AssetId`].
struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }
}

impl<const N: usize> fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let next_len = self.len.checked_add(bytes.len()).ok_or(fmt::Error)?;
        let dst = self.buf.get_mut(self.len..next_len).ok_or(fmt::Error)?;
        dst.copy_from_slice(bytes);
        self.len = next_len;
        Ok(())
    }
}

impl CustodyRootKey {
    /// Computes the canonical, domain-separated BLAKE3 digest uniquely identifying this custody root.
    #[must_use]
    pub fn canonical_hash(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v1/custody-root");
        w.write_u64(self.chain.chain_id().0)
            .write_address(self.owner)
            .write_str(self.protocol.tag());
        let mut asset_buf = StackBuf::<80>::new();
        if write!(&mut asset_buf, "{}", self.receipt_asset).is_ok() {
            w.write_bytes(asset_buf.as_bytes());
        } else {
            let mut fallback = String::new();
            let _ = write!(&mut fallback, "{}", self.receipt_asset);
            w.write_str(&fallback);
        }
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

/// Arena-backed unique custody-root Claim Graph (`FC-09`, `SPEC-04 §2.1`).
///
/// Stores all claims in contiguous `Vec` arenas indexed by [`ClaimNodeId`] with zero `Box` per
/// node and zero `dyn`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimGraph {
    base_currency: AssetId,
    claims: Vec<OwnershipClaim>,
    root_index: BTreeMap<CustodyRootKey, ClaimNodeId>,
    attributions: Vec<ClaimAttribution>,
    liabilities: Vec<LiabilityClaim>,
}

impl ClaimGraph {
    /// Creates an empty [`ClaimGraph`] denominated in `base_currency`.
    #[must_use]
    pub const fn new(base_currency: AssetId) -> Self {
        Self {
            base_currency,
            claims: Vec::new(),
            root_index: BTreeMap::new(),
            attributions: Vec::new(),
            liabilities: Vec::new(),
        }
    }

    /// Creates an empty [`ClaimGraph`] pre-sized for `claim_capacity` custody claims.
    #[must_use]
    pub fn with_capacity(base_currency: AssetId, claim_capacity: usize) -> Self {
        Self {
            base_currency,
            claims: Vec::with_capacity(claim_capacity),
            root_index: BTreeMap::new(),
            attributions: Vec::new(),
            liabilities: Vec::new(),
        }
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
        if claim.pledged_into == Some(claim.root) {
            return Err(AccountingError::CycleDetected {
                label: claim.root.canonical_hash().to_string(),
            });
        }

        if let Some(&existing_id) = self.root_index.get(&claim.root) {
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
            // Conservatively merge pledge & look-through status (if ANY branch knows this receipt
            // is pledged into an outer wrapper, it MUST NOT be double-counted as held!), while
            // rejecting conflicting pledge destinations.
            if let Some(next_pledge) = claim.pledged_into {
                if let Some(prev_pledge) = existing.pledged_into
                    && prev_pledge != next_pledge
                {
                    return Err(AccountingError::DuplicateCustodyRoot {
                        root_hash: claim.root.canonical_hash(),
                    });
                }
                existing.pledged_into = Some(next_pledge);
                existing.custody_mode = CustodyNodeMode::LookThroughOnly;
            } else if claim.custody_mode == CustodyNodeMode::LookThroughOnly {
                existing.custody_mode = CustodyNodeMode::LookThroughOnly;
            }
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
            return Ok(existing_id);
        }

        let id_u32 = u32::try_from(self.claims.len())
            .map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
        let id = ClaimNodeId(id_u32);
        self.root_index.insert(claim.root, id);
        self.claims.push(claim);
        Ok(id)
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
        if !self.root_index.contains_key(&attribution.root) {
            return Err(AccountingError::InvalidInput(format!(
                "attribution references unregistered custody root {}",
                attribution.root.canonical_hash()
            )));
        }
        self.attributions.push(attribution);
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
        let id = self.root_index.get(root)?;
        let idx = usize::try_from(id.0).ok()?;
        self.claims.get(idx)
    }

    /// Looks up a registered [`OwnershipClaim`] along with its dense [`ClaimNodeId`].
    #[must_use]
    pub fn get_claim_with_id(
        &self,
        root: &CustodyRootKey,
    ) -> Option<(ClaimNodeId, &OwnershipClaim)> {
        let &id = self.root_index.get(root)?;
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

        let mut colors = vec![UNVISITED; self.claims.len()];
        let mut path: Vec<usize> = Vec::new();

        for start_idx in 0..self.claims.len() {
            if colors.get(start_idx).copied() != Some(UNVISITED) {
                continue;
            }
            path.clear();
            let mut cur_idx = Some(start_idx);
            while let Some(idx) = cur_idx {
                match colors.get(idx).copied() {
                    Some(VISITED) => break,
                    Some(VISITING) => {
                        let label = self
                            .claims
                            .get(idx)
                            .map_or_else(String::new, |c| c.root.canonical_hash().to_string());
                        return Err(AccountingError::CycleDetected { label });
                    }
                    Some(UNVISITED) => {
                        if let Some(slot) = colors.get_mut(idx) {
                            *slot = VISITING;
                        }
                        path.push(idx);
                        let claim = self
                            .claims
                            .get(idx)
                            .ok_or(AccountingError::Math(KernelMathError::InvalidInput))?;
                        if let Some(outer_root) = claim.pledged_into {
                            let Some(&outer_id) = self.root_index.get(&outer_root) else {
                                return Err(AccountingError::InvalidInput(format!(
                                    "custody root {} pledges into unregistered outer custody root {}",
                                    claim.root.canonical_hash(),
                                    outer_root.canonical_hash()
                                )));
                            };
                            let next_idx = usize::try_from(outer_id.0)
                                .map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
                            cur_idx = Some(next_idx);
                        } else {
                            cur_idx = None;
                        }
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
        Ok(self
            .verify_all_attributions_indexed()?
            .into_iter()
            .map(|(_, verified)| verified)
            .collect())
    }

    fn verify_all_attributions_indexed(
        &self,
    ) -> Result<Vec<(usize, VerifiedRootAttribution)>, AccountingError> {
        let mut results = Vec::with_capacity(self.claims.len());
        if self.attributions.is_empty() {
            for (idx, claim) in self.claims.iter().enumerate() {
                results.push((
                    idx,
                    VerifiedRootAttribution {
                        root_hash: claim.root.canonical_hash(),
                        observed_quantity: claim.observed_quantity,
                        total_attributed: U256::ZERO,
                        rounding_residual: claim.observed_quantity,
                    },
                ));
            }
            return Ok(results);
        }

        let (offsets, packed) = self.pack_held_attributions()?;
        let mut scratch_u128: Vec<u128> = Vec::new();
        for (idx, claim) in self.claims.iter().enumerate() {
            let root_hash = claim.root.canonical_hash();
            let start = offsets.get(idx).copied().unwrap_or(0);
            let end = offsets.get(idx.saturating_add(1)).copied().unwrap_or(start);
            let items = packed.get(start..end).unwrap_or(&[]);
            if items.is_empty() {
                results.push((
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
            let (total_attributed, residual) = verify_single_root_conservation(
                || root_hash,
                claim.observed_quantity,
                items,
                &mut scratch_u128,
            )?;
            results.push((
                idx,
                VerifiedRootAttribution {
                    root_hash,
                    observed_quantity: claim.observed_quantity,
                    total_attributed,
                    rounding_residual: residual,
                },
            ));
        }
        Ok(results)
    }

    fn verify_all_attributions_conservation_only(&self) -> Result<(), AccountingError> {
        if self.attributions.is_empty() {
            return Ok(());
        }
        let (offsets, packed) = self.pack_held_attributions()?;
        let mut scratch_u128: Vec<u128> = Vec::new();
        for (idx, claim) in self.claims.iter().enumerate() {
            let start = offsets.get(idx).copied().unwrap_or(0);
            let end = offsets.get(idx.saturating_add(1)).copied().unwrap_or(start);
            let items = packed.get(start..end).unwrap_or(&[]);
            if items.is_empty() {
                continue;
            }
            if !claim.is_effectively_held() {
                let root_hash = claim.root.canonical_hash();
                return Err(AccountingError::InvalidInput(format!(
                    "pledged or look-through custody root {root_hash} cannot carry primary Held attributions"
                )));
            }
            let _ = verify_single_root_conservation(
                || claim.root.canonical_hash(),
                claim.observed_quantity,
                items,
                &mut scratch_u128,
            )?;
        }
        Ok(())
    }

    /// Packs primary `Held` attribution quantities by dense [`ClaimNodeId`] using CSR counting
    /// offsets so conservation checks avoid `BTreeMap<CustodyRootKey, Vec<U256>>` allocations.
    fn pack_held_attributions(&self) -> Result<(Vec<usize>, Vec<U256>), AccountingError> {
        let n = self.claims.len();
        let mut counts = vec![0usize; n];
        let mut held_total = 0usize;
        for attr in &self.attributions {
            if attr.branch_mode != CustodyNodeMode::Held {
                continue;
            }
            let Some(&claim_id) = self.root_index.get(&attr.root) else {
                return Err(AccountingError::InvalidInput(format!(
                    "attribution references unregistered custody root {}",
                    attr.root.canonical_hash()
                )));
            };
            let idx = usize::try_from(claim_id.0)
                .map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
            let count = counts
                .get_mut(idx)
                .ok_or(AccountingError::Math(KernelMathError::InvalidInput))?;
            *count = count
                .checked_add(1)
                .ok_or(AccountingError::Math(KernelMathError::Overflow))?;
            held_total = held_total
                .checked_add(1)
                .ok_or(AccountingError::Math(KernelMathError::Overflow))?;
        }

        let mut offsets = Vec::with_capacity(n.saturating_add(1));
        let mut cursors = Vec::with_capacity(n);
        let mut acc = 0usize;
        offsets.push(0);
        for &c in &counts {
            cursors.push(acc);
            acc = acc
                .checked_add(c)
                .ok_or(AccountingError::Math(KernelMathError::Overflow))?;
            offsets.push(acc);
        }

        let mut packed = vec![U256::ZERO; held_total];
        for attr in &self.attributions {
            if attr.branch_mode != CustodyNodeMode::Held {
                continue;
            }
            if let Some(&claim_id) = self.root_index.get(&attr.root)
                && let Ok(idx) = usize::try_from(claim_id.0)
                && let Some(cursor) = cursors.get_mut(idx)
            {
                let pos = *cursor;
                *cursor = pos.saturating_add(1);
                if let Some(slot) = packed.get_mut(pos) {
                    *slot = attr.quantity;
                }
            }
        }
        Ok((offsets, packed))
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
        let mut held_root_count: usize = 0;
        let mut excluded_look_through_count: usize = 0;
        let mut gross_mark_u256 = U256::ZERO;
        let mut gross_realizable_u256 = U256::ZERO;
        let mut capacity_haircut_base = U256::ZERO;

        for claim in &self.claims {
            let chain_ok = chain_filter.is_none_or(|c| claim.root.chain == c);
            let proto_ok =
                protocol_filter.is_none_or(|p| claim.root.protocol.tag().eq_ignore_ascii_case(p));
            if !(chain_ok && proto_ok) {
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

        let deducted_liabilities_base =
            sum_scoped_deducted_liabilities(&self.liabilities, chain_filter, protocol_filter)?;

        let net_mark_base = gross_mark_u256.saturating_sub(deducted_liabilities_base);
        let net_realizable_base = gross_realizable_u256.saturating_sub(deducted_liabilities_base);
        let mark_insolvency_deficit_base =
            deducted_liabilities_base.saturating_sub(gross_mark_u256);
        let realizable_insolvency_deficit_base =
            deducted_liabilities_base.saturating_sub(gross_realizable_u256);

        Ok(DeduplicatedNavTotals {
            base_currency: self.base_currency,
            held_root_count,
            excluded_look_through_count,
            gross_mark_base: gross_mark_u256,
            gross_realizable_base: gross_realizable_u256,
            deducted_liabilities_base,
            net_mark_base,
            net_realizable_base,
            mark_insolvency_deficit_base,
            realizable_insolvency_deficit_base,
            capacity_haircut_base,
        })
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
        let all_verified = self.verify_all_attributions_indexed()?;
        let totals = self.aggregate_scoped_nav_totals_unchecked(chain_filter, protocol_filter)?;

        let mut verified_attributions: Vec<VerifiedRootAttribution> =
            Vec::with_capacity(all_verified.len());
        for (idx, verified) in all_verified {
            if let Some(claim) = self.claims.get(idx) {
                let chain_ok = chain_filter.is_none_or(|c| claim.root.chain == c);
                let proto_ok = protocol_filter
                    .is_none_or(|p| claim.root.protocol.tag().eq_ignore_ascii_case(p));
                if chain_ok && proto_ok {
                    verified_attributions.push(verified);
                }
            }
        }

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

/// Immutable [`ClaimGraph`] whose pledge acyclicity and attribution conservation were verified once.
///
/// Allows read-only scoped NAV queries without re-running full graph validation or per-root
/// hashing on every read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedClaimGraph {
    graph: ClaimGraph,
}

impl ValidatedClaimGraph {
    /// Validates pledge acyclicity and primary attribution conservation once and wraps `graph`.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError`] if pledge acyclicity or attribution conservation fails.
    pub fn validate(graph: ClaimGraph) -> Result<Self, AccountingError> {
        graph.verify_acyclic_pledges()?;
        graph.verify_all_attributions_conservation_only()?;
        Ok(Self { graph })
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

    /// Computes strictly deduplicated scoped NAV totals reusing the one-time graph validation.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::Math`] on 256-bit overflow.
    pub fn compute_scoped_nav_totals(
        &self,
        chain_filter: Option<Chain>,
        protocol_filter: Option<&str>,
    ) -> Result<DeduplicatedNavTotals, AccountingError> {
        self.graph
            .aggregate_scoped_nav_totals_unchecked(chain_filter, protocol_filter)
    }
}

fn sum_scoped_deducted_liabilities(
    liabilities: &[LiabilityClaim],
    chain_filter: Option<Chain>,
    protocol_filter: Option<&str>,
) -> Result<U256, AccountingError> {
    let mut total = U256::ZERO;
    for liab in liabilities {
        let chain_ok = chain_filter.is_none_or(|c| liab.chain == c);
        let proto_ok = protocol_filter.is_none_or(|p| liab.protocol.tag().eq_ignore_ascii_case(p));
        if chain_ok && proto_ok && liab.debt_repayment_mode == DebtRepaymentMode::DeductFromGrossNav
        {
            total = total
                .checked_add(liab.debt_base)
                .ok_or(KernelMathError::Overflow)?;
        }
    }
    Ok(total)
}

fn verify_single_root_conservation(
    root_hash_lazy: impl FnOnce() -> B256,
    observed: U256,
    items: &[U256],
    items_128: &mut Vec<u128>,
) -> Result<(U256, U256), AccountingError> {
    // Use `hpm_kernel::verify_claim_attribution` directly when values fit in `u128`.
    if let Ok(obs_128) = u128::try_from(observed) {
        items_128.clear();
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
            match verify_claim_attribution(obs_128, items_128) {
                Ok(rem) => {
                    let attributed = obs_128.checked_sub(rem).ok_or(KernelMathError::Underflow)?;
                    return Ok((U256::from(attributed), U256::from(rem)));
                }
                Err(KernelMathError::Underflow) => {
                    let mut sum = U256::ZERO;
                    for &v in items {
                        sum = sum.checked_add(v).ok_or(KernelMathError::Overflow)?;
                    }
                    return Err(AccountingError::AttributionExceedsClaim {
                        root_hash: root_hash_lazy(),
                        observed,
                        attributed: sum,
                    });
                }
                Err(e) => return Err(AccountingError::Math(e)),
            }
        }
    }

    // Full 256-bit exact conservation fallback.
    let mut total = U256::ZERO;
    for &item in items {
        total = total.checked_add(item).ok_or(KernelMathError::Overflow)?;
    }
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
