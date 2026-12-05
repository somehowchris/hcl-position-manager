//! Sequential 5-pass deterministic Flow DAG optimization pipeline (`SPEC-02 §2`).

pub mod cross_chain;
pub mod netting;
pub mod pooling;
pub mod residual;
pub mod serialization;
pub mod swap_merge;

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, address};
use hpm_domain::{
    AssetId, AsyncBoundary, AsyncExecutionStrategy, AtomicBundle, Availability, BoundaryId,
    CanonicalWriter, Chain, Diagnostic, ExecutionTarget, GraphIdx, NettedFlowRecord,
    OptimizationSummary, PositionId,
};
use serde::{Deserialize, Serialize};

use crate::dag::{CheckpointSensitivity, EntitlementClass};

/// Ethereum Mainnet USDT address requiring zero-first ERC-20 `approve(spender, 0)` reset.
pub const MAINNET_USDT_ADDRESS: Address = address!("dAC17F958D2ee523a2206206994597C13D831ec7");

/// Audited rewrite witness validating Pass 2 netting and Pass 5 cancellation (`FLOW-002` / `FC-06`).
///
/// Verified via [`hpm_kernel::verify_netting_rewrite`] alongside authenticated pre/post balances
/// and per-child checkpoint evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteWitness {
    /// Chain where the rewrite applies.
    pub chain: Chain,
    /// Affected token asset.
    pub asset: AssetId,
    /// Supplying vertex index.
    pub supplier_node: GraphIdx,
    /// Consuming vertex index.
    pub consumer_node: GraphIdx,
    /// Supplying logical position ID.
    pub supplier_position: PositionId,
    /// Consuming logical position ID.
    pub consumer_position: PositionId,
    /// Authenticated supplier obligation amount BEFORE rewrite.
    pub before_supplier_amount: u128,
    /// Authenticated consumer obligation amount BEFORE rewrite.
    pub before_consumer_amount: u128,
    /// Authenticated supplier residual amount AFTER rewrite.
    pub after_supplier_amount: u128,
    /// Authenticated consumer residual amount AFTER rewrite.
    pub after_consumer_amount: u128,
    /// Amount cancelled internally (`min(before_supplier, before_consumer)`).
    pub netted_amount: u128,
    /// External market inflows required after rewrite.
    pub external_in: Vec<u128>,
    /// External market outflows remaining after rewrite.
    pub external_out: Vec<u128>,
    /// Gross position inflows satisfied.
    pub position_inflows: Vec<u128>,
    /// Gross position outflows satisfied.
    pub position_outflows: Vec<u128>,
    /// Realized output guaranteed to each participating child position.
    pub child_outputs: Vec<u128>,
    /// Individual guaranteed minimum output for each child position.
    pub child_mins: Vec<u128>,
    /// Deterministic rounding remainder allocated (`0` for exact 1:1 netting).
    pub remainder_allocated: u128,
    /// Verified entitlement class shared by both flows.
    pub entitlement: EntitlementClass,
    /// Verified checkpoint preservation status (`FC-06`).
    pub checkpoint_status: CheckpointSensitivity,
    /// Authenticated checkpoint-preservation proof digest bound to the supplier child (`B256::ZERO`
    /// only when entitlement/checkpoint is insensitive).
    pub supplier_checkpoint_evidence: B256,
    /// Authenticated checkpoint-preservation proof digest bound to the consumer child (`B256::ZERO`
    /// only when entitlement/checkpoint is insensitive).
    pub consumer_checkpoint_evidence: B256,
    /// Domain-separated BLAKE3 commitment over ALL witness fields including entitlement & checkpoint.
    pub witness_digest: B256,
}

impl RewriteWitness {
    /// Computes the canonical BLAKE3 digest committing every field of a rewrite witness, including
    /// pre/post balances, `entitlement`, `checkpoint_status`, and per-child checkpoint evidence.
    #[must_use]
    pub fn compute_digest(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v1/flow-rewrite-witness");
        w.write_u64(self.chain.chain_id().0);
        write_asset_id(&mut w, self.asset);
        w.write_u32(self.supplier_node.0)
            .write_u32(self.consumer_node.0)
            .write_str(self.supplier_position.as_str())
            .write_str(self.consumer_position.as_str())
            .write_u128(self.before_supplier_amount)
            .write_u128(self.before_consumer_amount)
            .write_u128(self.after_supplier_amount)
            .write_u128(self.after_consumer_amount)
            .write_u128(self.netted_amount)
            .write_u128(self.remainder_allocated);

        write_u128_slice(&mut w, &self.external_in);
        write_u128_slice(&mut w, &self.external_out);
        write_u128_slice(&mut w, &self.position_inflows);
        write_u128_slice(&mut w, &self.position_outflows);
        write_u128_slice(&mut w, &self.child_outputs);
        write_u128_slice(&mut w, &self.child_mins);

        write_entitlement(&mut w, self.entitlement);
        write_checkpoint(&mut w, self.checkpoint_status);
        w.write_b256(self.supplier_checkpoint_evidence)
            .write_b256(self.consumer_checkpoint_evidence);

        w.finalize()
    }
    /// Computes a non-zero 32-byte domain-separated commitment binding `(chain, asset, entitlement)`
    /// for [`hpm_kernel::verify_netting_rewrite`] (`FC-06`).
    #[must_use]
    pub fn entitlement_commitment(&self) -> [u8; 32] {
        let mut w = CanonicalWriter::new("hpm.dev/v1/fc06-entitlement-commitment");
        w.write_u64(self.chain.chain_id().0);
        write_asset_id(&mut w, self.asset);
        write_entitlement(&mut w, self.entitlement);
        w.finalize().0
    }
}

fn write_u128_slice(w: &mut CanonicalWriter, items: &[u128]) {
    w.write_u32(u32::try_from(items.len()).unwrap_or(u32::MAX));
    for &item in items {
        w.write_u128(item);
    }
}

fn write_entitlement(w: &mut CanonicalWriter, entitlement: EntitlementClass) {
    match entitlement {
        EntitlementClass::FungibleWallet => {
            w.write_u8(0);
        }
        EntitlementClass::VaultShare { vault } => {
            w.write_u8(1).write_address(vault);
        }
        EntitlementClass::RewardCheckpointed {
            gauge,
            checkpoint_id,
        } => {
            w.write_u8(2).write_address(gauge).write_u64(checkpoint_id);
        }
        EntitlementClass::ProtocolClaim {
            protocol,
            market_tag,
        } => {
            w.write_u8(3)
                .write_str(protocol.tag())
                .write_b256(market_tag);
        }
    }
}

fn write_checkpoint(w: &mut CanonicalWriter, status: CheckpointSensitivity) {
    match status {
        CheckpointSensitivity::Insensitive => {
            w.write_u8(0);
        }
        CheckpointSensitivity::RequiresOnchainCheckpoint { checkpoint_tag } => {
            w.write_u8(1).write_b256(checkpoint_tag);
        }
        CheckpointSensitivity::PreservedByWitness { proof } => {
            w.write_u8(2).write_b256(proof.canonical_digest());
        }
    }
}

/// Whether a Pass 3 swap consolidation was justified by a real pinned joint quote vs a
/// non-executable dry-run isolated-sum estimate (`M10`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Pass 3 quote provenance distinguishing executable quotes from dry-run estimates"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapQuoteProvenance {
    /// Backed by an explicit pinned joint swap quote (`SwapMergePolicy::ExplicitQuotes`).
    PinnedJointQuote,
    /// Produced by `SimulatedConservativeEstimate` (strictly dry-run / non-executable; blocks
    /// simulation readiness and operator approval with `E6001`).
    DryRunIsolatedEstimateOnly,
}

/// Audit record for a Pass 3 consolidated multi-position swap node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapConsolidation {
    /// Newly emitted consolidated swap node index.
    pub consolidated_node: GraphIdx,
    /// Original member swap nodes merged into `consolidated_node`.
    pub member_nodes: Vec<GraphIdx>,
    /// Chain where the swap executes.
    pub chain: Chain,
    /// Input token asset.
    pub asset_in: AssetId,
    /// Output token asset.
    pub asset_out: AssetId,
    /// Exact total consolidated input amount.
    pub total_amount_in: u128,
    /// Expected merged output amount.
    pub merged_expected_out: u128,
    /// Exact strongest-child aggregate floor sealed onto the consolidated swap (`min_amount_out`).
    pub sealed_aggregate_floor: u128,
    /// Per-member pro-rata allocated output amounts (summing exactly to `merged_expected_out`).
    pub child_allocations: Vec<u128>,
    /// Exact integer rounding remainder distributed deterministically.
    pub rounding_remainder: u128,
    /// Gas units saved relative to isolated swap execution.
    pub gas_saved_units: u64,
    /// Quote provenance (`DryRunIsolatedEstimateOnly` keeps plan strictly non-approvable).
    pub quote_provenance: SwapQuoteProvenance,
}

/// Quote input used by Pass 3 to evaluate joint vs. isolated swap optimality (`SPEC-02 §2.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapGroupQuote {
    /// Expected output of the merged swap in smallest units of `asset_out`.
    pub merged_expected_out: u128,
    /// Estimated execution gas units for the merged swap. With a separate
    /// [`SwapGroupFeeDelta`], this excludes approval gas.
    pub merged_gas_units: u64,
    /// Gas-to-output-asset conversion numerator (`gas_cost_out = gas_units * num / den`).
    pub gas_price_out_num: u128,
    /// Gas-to-output-asset conversion denominator (must be > 0; `1` when price is 0).
    pub gas_price_out_den: u128,
}

/// Overhead of the isolated and merged transaction layouts in a pinned swap comparison.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwapGroupFeeDelta {
    /// Isolated approval gas after deduplication by token and spender.
    pub isolated_approval_gas_units: u64,
    /// Merged approval gas after deduplication by token and spender.
    pub merged_approval_gas_units: u64,
    /// Isolated calldata DA fees in output-asset units.
    pub isolated_da_fee_out: u128,
    /// Merged calldata DA fees in output-asset units.
    pub merged_da_fee_out: u128,
}

/// Policy supplying Pass 3 merged swap quotes without trait objects (zero `dyn`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Pass 3 swap quote evaluation policy"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwapMergePolicy {
    /// Default fail-closed: requires an explicit pinned joint quote keyed by
    /// `(chain, asset_in, asset_out, total_in)`; skips consolidation whenever no pinned quote exists.
    ExplicitQuotes(BTreeMap<(Chain, AssetId, AssetId, u128), SwapGroupQuote>),
    /// Pinned joint quotes that separately account for approval gas and calldata DA.
    ExplicitPricedQuotes(
        BTreeMap<(Chain, AssetId, AssetId, u128), (SwapGroupQuote, SwapGroupFeeDelta)>,
    ),
    /// Opt-in offline estimation mode (ONLY for synthetic benchmarks/offline previews) assuming
    /// merged execution preserves isolated gross output while saving per-leg base router overhead.
    SimulatedConservativeEstimate,
}

impl Default for SwapMergePolicy {
    fn default() -> Self {
        Self::ExplicitQuotes(BTreeMap::new())
    }
}

/// Outcome of evaluating a destination-chain node for `ParallelPreAsync` Wave 0 admission.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed wave admission decision outcome"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaveAdmissionOutcome {
    /// Admitted to concurrent pre-async Wave 0 (all 5 safety preconditions verified).
    AdmittedWave0,
    /// Deferred to post-async Wave 1+ behind `AsyncBoundary`.
    DeferredPostAsync,
}

/// Per-destination-node audit record explaining Pass 5 wave placement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreAsyncDecision {
    /// Evaluated destination vertex index.
    pub node: GraphIdx,
    /// Target chain.
    pub chain: Chain,
    /// Final wave admission outcome.
    pub outcome: WaveAdmissionOutcome,
    /// Assigned execution wave.
    pub assigned_wave: u16,
    /// Bitmask of missing `PreAsyncSafetyFlags` preconditions (`0` when all 5 hold).
    pub missing_preconditions_mask: u8,
    /// Human-readable reason for deferral (empty when admitted).
    pub reason: String,
}

/// Default minimum verified destination native gas reserve (`0.001 ETH` in wei) required for
/// `ParallelPreAsync` Wave 0 admission (`M12`).
pub const DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI: u128 = 1_000_000_000_000_000;

/// Conservative default Wave 0 per-executable-node tx gas fee reserve (`0.0005 ETH`) (`M12`).
///
/// Deducted from destination native balance alongside `pre_async_native_spend` so Wave 0 execution
/// fees can NEVER erode `reserved_native_gas_wei`.
pub const DEFAULT_WAVE0_TX_GAS_FEE_PER_NODE_WEI: u128 = 500_000_000_000_000;

/// Required on-chain `HpmPostConditionGuard` commitment propagated from a verified
/// `BorrowCapAssertion` vertex onto a planned `AtomicBundle` (`M7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BundleGuardRequirement {
    /// Owning planned `AtomicBundle::bundle_id`.
    pub bundle_id: u32,
    /// Required `PostConditionCommitment::guard_address`.
    pub guard_address: Address,
    /// Required `PostConditionCommitment::checks_digest`.
    pub checks_digest: B256,
    /// Verified debt token contract enforced by `DebtTokenCapCheck`.
    pub debt_token: Address,
    /// Verified borrower account enforced by `DebtTokenCapCheck`.
    pub account: Address,
    /// Verified non-vacuous `maxDebtBalance` bound (`<= cap_bound`).
    pub max_debt_raw: u128,
}

/// Planned atomic bundle metadata carrying explicit `M7` required guard constraints alongside
/// `AtomicBundle` routing & `FC-07` boundary fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedBundle {
    /// Bundle identifier matching `AtomicBundle::bundle_id`.
    pub bundle_id: u32,
    /// Execution wave (`0` = pre-async, `1+` = post-async).
    pub wave: u16,
    /// Target EVM chain.
    pub chain: Chain,
    /// Concrete lowering backend target.
    pub target: ExecutionTarget,
    /// Originating transaction sender EOA.
    pub sender: Address,
    /// On-chain executor/VM contract address.
    pub executor: Address,
    /// Required upstream async boundaries (`FC-07`).
    pub required_boundaries: Vec<BoundaryId>,
    /// Required on-chain `HpmPostConditionGuard` commitments for borrow-cap assertions (`M7`).
    pub required_guards: Vec<BundleGuardRequirement>,
}

/// Verified on-chain ERC-4626 vault exchange-rate snapshot observed at a pinned block (`M9`/`FC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PinnedVaultRate {
    /// Canonical block hash at which `(total_assets, total_shares)` were observed.
    pub snapshot_block_hash: B256,
    /// Observed `IERC4626.totalAssets()` at `snapshot_block_hash` (must be `> 0`).
    pub total_assets: u128,
    /// Observed `IERC4626.totalSupply()` at `snapshot_block_hash` (must be `> 0`).
    pub total_shares: u128,
}

/// Configuration parameters governing the 5-pass Flow DAG optimizer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowPlannerConfig {
    /// Cross-chain async execution strategy (`ParallelPreAsync` default vs `SequentialSourceFirst`).
    pub async_strategy: AsyncExecutionStrategy,
    /// Portfolio base currency used for `PlanResponse` and slippage-saved reporting.
    pub base_currency: AssetId,
    /// Set of `(Chain, TokenAddress)` pairs requiring zero-first ERC-20 `approve(spender, 0)`.
    pub zero_reset_tokens: BTreeSet<(Chain, Address)>,
    /// Observed wallet balances `(Chain, Owner, AssetId) -> balance` for Pass 4 `E6005` & Pass 5
    /// pre-existing destination inventory & native gas cover verification.
    pub observed_balances: BTreeMap<(Chain, Address, AssetId), u128>,
    /// Explicitly reserved destination native gas balances `(Chain, Sender) -> wei` verified by
    /// Pass 5 `ParallelPreAsync` admission (`M12` — NEVER inferred from raw observed balance!).
    pub reserved_native_gas_wei: BTreeMap<(Chain, Address), u128>,
    /// Optional per-sender Wave 1+ gas requirement `(Chain, Sender) -> wei` (falls back to
    /// `min_pre_async_gas_reserve_wei` when omitted).
    pub required_wave1_plus_gas_wei: BTreeMap<(Chain, Address), u128>,
    /// Optional explicit Wave 0 execution gas fee budget `(Chain, Sender) -> wei` (Pass 5 enforces
    /// `max(explicit, wave0_executable_nodes * min_wave0_tx_gas_fee_per_node_wei)` > 0 per `M12`).
    pub estimated_wave0_gas_fee_wei: BTreeMap<(Chain, Address), u128>,
    /// Conservative minimum Wave 0 tx gas fee per executable Wave 0 node in wei (must be `> 0`;
    /// defaults to [`DEFAULT_WAVE0_TX_GAS_FEE_PER_NODE_WEI`]).
    pub min_wave0_tx_gas_fee_per_node_wei: u128,
    /// Minimum required reserved destination native gas in wei for Wave 0 admission.
    pub min_pre_async_gas_reserve_wei: u128,
    /// Pinned on-chain ERC-4626 vault snapshot rates `(Chain, VaultAddress) -> PinnedVaultRate`
    /// required by Pass 2 `FC-06` `VaultShare` netting (`M9` — fail-closed if unpinned!).
    pub pinned_vault_rates: BTreeMap<(Chain, Address), PinnedVaultRate>,
    /// Conservative assumed DEX fee/impact saved (in bps) on Pass 2 netted volume.
    pub assumed_netting_fee_bps: u32,
    /// Optional exact rational conversion prices `(base_smallest_units_num, asset_smallest_units_den)`
    /// for pricing non-`base_currency` Pass 2 netted volumes into `base_currency` smallest units.
    /// Assets absent from this map (when `asset != base_currency`) contribute `0` rather than
    /// summing raw heterogeneous native units into `estimated_slippage_saved_base`.
    pub asset_base_prices: BTreeMap<AssetId, (u128, u128)>,
    /// Pass 3 swap merge quote evaluation policy (defaults to fail-closed `ExplicitQuotes`).
    pub swap_merge_policy: SwapMergePolicy,
    /// Optional explicit primary source chain for `SequentialSourceFirst` & multi-hop bridges.
    pub primary_source_chain: Option<Chain>,
}

impl FlowPlannerConfig {
    /// Creates a default [`FlowPlannerConfig`] using `ParallelPreAsync` (default), fail-closed
    /// `ExplicitQuotes` swap policy, and Ethereum Mainnet USDT in `zero_reset_tokens`.
    #[must_use]
    pub fn new(base_currency: AssetId) -> Self {
        let mut zero_reset_tokens = BTreeSet::new();
        zero_reset_tokens.insert((Chain::EthereumMainnet, MAINNET_USDT_ADDRESS));
        Self {
            async_strategy: AsyncExecutionStrategy::ParallelPreAsync,
            base_currency,
            zero_reset_tokens,
            observed_balances: BTreeMap::new(),
            reserved_native_gas_wei: BTreeMap::new(),
            required_wave1_plus_gas_wei: BTreeMap::new(),
            estimated_wave0_gas_fee_wei: BTreeMap::new(),
            min_wave0_tx_gas_fee_per_node_wei: DEFAULT_WAVE0_TX_GAS_FEE_PER_NODE_WEI,
            min_pre_async_gas_reserve_wei: DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI,
            pinned_vault_rates: BTreeMap::new(),
            assumed_netting_fee_bps: 30,
            asset_base_prices: BTreeMap::new(),
            swap_merge_policy: SwapMergePolicy::default(),
            primary_source_chain: None,
        }
    }
}

/// Mutable accumulator threaded cleanly through Passes 1..=5.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OptimizationAccumulator {
    /// Count of deduplicated snapshot reads (Pass 1).
    pub pooled_reads_count: u32,
    /// Count of coalesced ERC-20 approvals (Pass 1).
    pub coalesced_approvals_count: u32,
    /// Count of pooled shared gauge claims (Pass 1).
    pub pooled_claims_count: u32,
    /// Approvals flagged as requiring zero-first reset `(chain, token, spender)`.
    pub zero_reset_approvals: Vec<(Chain, Address, Address)>,
    /// Audit log of internally netted opposing flows (Pass 2 & Pass 5).
    pub netted_flows: Vec<NettedFlowRecord>,
    /// Kernel-verified rewrite witnesses (Pass 2 & Pass 5).
    pub rewrite_witnesses: Vec<RewriteWitness>,
    /// Count of merged multi-position swap groups (Pass 3).
    pub merged_swap_groups: u32,
    /// Detailed records of Pass 3 swap consolidations.
    pub swap_consolidations: Vec<SwapConsolidation>,
    /// Set `true` iff any Pass 3 consolidation used `SimulatedConservativeEstimate` (dry-run only;
    /// forces `ready_for_simulation = false` and `can_approve = false` per `M10`).
    pub used_unquoted_swap_estimate: bool,
    /// Count of eliminated bidirectional/consolidated/round-trip bridges (Pass 5).
    pub eliminated_bridges_count: u32,
    /// Estimated total EVM gas units saved across all passes.
    pub estimated_gas_saved_units: u64,
    /// Estimated slippage/fee saved in smallest units of `base_currency`.
    pub estimated_slippage_saved_base: u128,
    /// Diagnostics emitted during optimization (e.g., `E6005`, `E5001`, `E4007`, `FC-06` notes).
    pub diagnostics: Vec<Diagnostic>,
    /// Wave placement audit records from Pass 5.
    pub pre_async_decisions: Vec<PreAsyncDecision>,
    /// Partitioned atomic bundles produced by Pass 5.
    pub atomic_bundles: Vec<AtomicBundle>,
    /// Planned bundles carrying propagated `M7` required guard constraints.
    pub planned_bundles: Vec<PlannedBundle>,
    /// Flattened `M7` required guard constraints across all planned bundles.
    pub required_bundle_guards: Vec<BundleGuardRequirement>,
    /// Cross-chain async boundaries produced by Pass 5.
    pub async_boundaries: Vec<AsyncBoundary>,
}

impl OptimizationAccumulator {
    /// Projects the accumulator into the canonical `hpm_domain::OptimizationSummary` DTO.
    #[must_use]
    pub fn to_summary(&self) -> OptimizationSummary {
        OptimizationSummary {
            pooled_reads_count: self.pooled_reads_count,
            coalesced_approvals_count: self.coalesced_approvals_count,
            netted_flows: self.netted_flows.clone(),
            merged_swap_groups: self.merged_swap_groups,
            eliminated_bridges_count: self.eliminated_bridges_count,
            estimated_gas_saved_units: self.estimated_gas_saved_units,
            estimated_slippage_saved_base_raw: self.estimated_slippage_saved_base.to_string(),
        }
    }

    /// Moves `netted_flows` into the canonical `hpm_domain::OptimizationSummary` DTO without
    /// cloning.
    #[must_use]
    pub(crate) fn take_summary(&mut self) -> OptimizationSummary {
        OptimizationSummary {
            pooled_reads_count: self.pooled_reads_count,
            coalesced_approvals_count: self.coalesced_approvals_count,
            netted_flows: core::mem::take(&mut self.netted_flows),
            merged_swap_groups: self.merged_swap_groups,
            eliminated_bridges_count: self.eliminated_bridges_count,
            estimated_gas_saved_units: self.estimated_gas_saved_units,
            estimated_slippage_saved_base_raw: self.estimated_slippage_saved_base.to_string(),
        }
    }
}

/// Whether an optimization pass mutated the DAG topology (added vertices, added edges, or
/// redirected edges), invalidating a previously verified topological ordering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TopologyChange {
    /// Graph topology was untouched; cached topological order remains valid.
    Unchanged,
    /// Vertices or edges were added or redirected; cached topological order must be recomputed.
    Mutated,
}

/// Formats `asset` into `w` via [`CanonicalWriter::write_asset_id`] (cached zero-alloc EIP-55
/// encoding with byte-for-byte parity with `AssetId::fmt`).
pub(crate) fn write_asset_id(w: &mut CanonicalWriter, asset: AssetId) {
    w.write_asset_id(asset);
}

/// Zero-copy borrowed custody-domain key used across Passes 1, 2, 3, and 5 (`BTreeMap` friendly).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CustodyKeyRef<'a> {
    pub owner: Address,
    pub scope_tag: &'a str,
}

impl<'a> CustodyKeyRef<'a> {
    pub(crate) fn from_vertex(v: &'a crate::dag::FlowVertex) -> Self {
        v.custody.as_ref().map_or(
            Self {
                owner: v.sender,
                scope_tag: "",
            },
            |c| Self {
                owner: c.owner,
                scope_tag: c.scope_tag.as_str(),
            },
        )
    }
}

/// Ordered projection of closed `Availability` for deterministic `BTreeMap` bucket keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum AvailabilityKey {
    Const,
    Snapshot(B256),
    InTx(u32),
    AfterReceipt(u32),
}

impl From<Availability> for AvailabilityKey {
    fn from(value: Availability) -> Self {
        match value {
            Availability::Const => Self::Const,
            Availability::Snapshot(id) => Self::Snapshot(id.0),
            Availability::InTx(batch) => Self::InTx(batch.0),
            Availability::AfterReceipt(boundary) => Self::AfterReceipt(boundary.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_asset_id_matches_display_digest_verbatim() {
        let samples = [
            AssetId::native(Chain::EthereumMainnet),
            AssetId::native(Chain::Base),
            AssetId::native(Chain::ArbitrumOne),
            AssetId::erc20(Chain::EthereumMainnet, MAINNET_USDT_ADDRESS),
            AssetId::erc20(Chain::EthereumMainnet, Address::ZERO),
            AssetId::erc20(Chain::Base, Address::repeat_byte(0xff)),
            AssetId::erc20(
                Chain::Base,
                address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
            ),
            AssetId::erc20(
                Chain::ArbitrumOne,
                address!("d8dA6BF26964aF9D7eEd9e03E53415D37aA96045"),
            ),
        ];
        for asset in samples {
            let mut w_stack = CanonicalWriter::new("test.asset");
            write_asset_id(&mut w_stack, asset);
            let mut w_fmt = CanonicalWriter::new("test.asset");
            w_fmt.write_str(&asset.to_string());
            assert_eq!(
                w_stack.finalize(),
                w_fmt.finalize(),
                "stack-formatted AssetId digest must match Display verbatim for {asset}"
            );
        }
    }
}
