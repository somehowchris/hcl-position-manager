//! Sequential 5-pass deterministic Flow DAG optimization pipeline (`SPEC-02 §2`).

pub mod cross_chain;
pub mod netting;
pub mod pooling;
pub mod serialization;
pub mod swap_merge;

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, address};
use hpm_domain::{
    AssetId, AsyncBoundary, AsyncExecutionStrategy, AtomicBundle, Availability, CanonicalWriter,
    Chain, Diagnostic, GraphIdx, NettedFlowRecord, OptimizationSummary, PositionId,
};
use serde::{Deserialize, Serialize};

use crate::dag::{CheckpointSensitivity, EntitlementClass};

/// Ethereum Mainnet USDT address requiring zero-first ERC-20 `approve(spender, 0)` reset.
pub const MAINNET_USDT_ADDRESS: Address = address!("dAC17F958D2ee523a2206206994597C13D831ec7");

/// Audited rewrite witness validating every Pass 2 netting and Pass 5 cancellation transformation
/// via [`hpm_kernel::verify_flow_rewrite`] (`FLOW-002` / `FC-06`).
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
    /// Amount cancelled internally (`min(supply, demand)`).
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
    /// Domain-separated BLAKE3 commitment over all witness fields.
    pub witness_digest: B256,
}

impl RewriteWitness {
    /// Computes the canonical BLAKE3 digest for a rewrite witness.
    #[must_use]
    pub fn compute_digest(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v1/flow-rewrite-witness");
        w.write_u64(self.chain.chain_id().0)
            .write_str(&self.asset.to_string())
            .write_u32(self.supplier_node.0)
            .write_u32(self.consumer_node.0)
            .write_str(self.supplier_position.as_str())
            .write_str(self.consumer_position.as_str())
            .write_u128(self.netted_amount)
            .write_u128(self.remainder_allocated);

        write_u128_slice(&mut w, &self.external_in);
        write_u128_slice(&mut w, &self.external_out);
        write_u128_slice(&mut w, &self.position_inflows);
        write_u128_slice(&mut w, &self.position_outflows);
        write_u128_slice(&mut w, &self.child_outputs);
        write_u128_slice(&mut w, &self.child_mins);
        w.finalize()
    }
}

fn write_u128_slice(w: &mut CanonicalWriter, items: &[u128]) {
    w.write_u32(u32::try_from(items.len()).unwrap_or(u32::MAX));
    for &item in items {
        w.write_u128(item);
    }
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
    /// Per-member pro-rata allocated output amounts (summing exactly to `merged_expected_out`).
    pub child_allocations: Vec<u128>,
    /// Exact integer rounding remainder distributed deterministically.
    pub rounding_remainder: u128,
    /// Gas units saved relative to isolated swap execution.
    pub gas_saved_units: u64,
}

/// Quote input used by Pass 3 to evaluate joint vs. isolated swap optimality (`SPEC-02 §2.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapGroupQuote {
    /// Expected output of the merged swap in smallest units of `asset_out`.
    pub merged_expected_out: u128,
    /// Estimated total gas units for executing the merged swap.
    pub merged_gas_units: u64,
    /// Gas-to-output-asset conversion numerator (`gas_cost_out = gas_units * num / den`).
    pub gas_price_out_num: u128,
    /// Gas-to-output-asset conversion denominator (must be > 0; `1` when price is 0).
    pub gas_price_out_den: u128,
}

/// Policy supplying Pass 3 merged swap quotes without trait objects (zero `dyn`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Pass 3 swap quote evaluation policy"
)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SwapMergePolicy {
    /// Conservative default: assumes merged execution preserves isolated gross output while saving
    /// per-transaction base router overhead (`65_000` gas per merged extra leg).
    #[default]
    ConservativeDefault,
    /// Caller-supplied deterministic quote table keyed by `(chain, asset_in, asset_out, total_in)`.
    ExplicitQuotes(BTreeMap<(Chain, AssetId, AssetId, u128), SwapGroupQuote>),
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

/// Configuration parameters governing the 5-pass Flow DAG optimizer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowPlannerConfig {
    /// Cross-chain async execution strategy (`ParallelPreAsync` default vs `SequentialSourceFirst`).
    pub async_strategy: AsyncExecutionStrategy,
    /// Portfolio base currency used for `PlanResponse` and slippage-saved reporting.
    pub base_currency: AssetId,
    /// Set of `(Chain, TokenAddress)` pairs requiring zero-first ERC-20 `approve(spender, 0)`.
    pub zero_reset_tokens: BTreeSet<(Chain, Address)>,
    /// Optional observed wallet balances `(Chain, Owner, AssetId) -> balance` for Pass 4 `E6005`.
    pub observed_balances: BTreeMap<(Chain, Address, AssetId), u128>,
    /// Conservative assumed DEX fee/impact saved (in bps) on Pass 2 netted volume.
    pub assumed_netting_fee_bps: u32,
    /// Pass 3 swap merge quote evaluation policy.
    pub swap_merge_policy: SwapMergePolicy,
    /// Optional explicit primary source chain for `SequentialSourceFirst`.
    pub primary_source_chain: Option<Chain>,
}

impl FlowPlannerConfig {
    /// Creates a default [`FlowPlannerConfig`] using `ParallelPreAsync` (default) and pre-populating
    /// Ethereum Mainnet USDT in `zero_reset_tokens`.
    #[must_use]
    pub fn new(base_currency: AssetId) -> Self {
        let mut zero_reset_tokens = BTreeSet::new();
        zero_reset_tokens.insert((Chain::EthereumMainnet, MAINNET_USDT_ADDRESS));
        Self {
            async_strategy: AsyncExecutionStrategy::ParallelPreAsync,
            base_currency,
            zero_reset_tokens,
            observed_balances: BTreeMap::new(),
            assumed_netting_fee_bps: 30,
            swap_merge_policy: SwapMergePolicy::ConservativeDefault,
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
    /// Count of eliminated bidirectional/consolidated/round-trip bridges (Pass 5).
    pub eliminated_bridges_count: u32,
    /// Estimated total EVM gas units saved across all passes.
    pub estimated_gas_saved_units: u64,
    /// Estimated slippage/fee saved in smallest units of `base_currency`.
    pub estimated_slippage_saved_base: u128,
    /// Diagnostics emitted during optimization (e.g., `E6005`, `E5001`, `FC-06` notes).
    pub diagnostics: Vec<Diagnostic>,
    /// Wave placement audit records from Pass 5.
    pub pre_async_decisions: Vec<PreAsyncDecision>,
    /// Partitioned atomic bundles produced by Pass 5.
    pub atomic_bundles: Vec<AtomicBundle>,
    /// Cross-chain async boundaries produced by Pass 5.
    pub async_boundaries: Vec<AsyncBoundary>,
}

impl OptimizationAccumulator {
    /// Converts accumulated telemetry into the canonical `hpm_domain::OptimizationSummary` DTO.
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
}

/// Canonical sortable availability epoch key used for pass grouping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum AvailabilityKey {
    Const,
    Snapshot([u8; 32]),
    InTx(u32),
    AfterReceipt(u32),
}

impl From<Availability> for AvailabilityKey {
    fn from(value: Availability) -> Self {
        match value {
            Availability::Const => Self::Const,
            Availability::Snapshot(id) => Self::Snapshot(id.0.0),
            Availability::InTx(batch) => Self::InTx(batch.0),
            Availability::AfterReceipt(boundary) => Self::AfterReceipt(boundary.0),
        }
    }
}

/// Canonical sortable custody domain key `(chain, owner, scope_tag)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CustodyKey {
    pub chain: Chain,
    pub owner: Address,
    pub scope_tag: String,
}

impl CustodyKey {
    pub(crate) fn from_vertex(vertex: &crate::dag::FlowVertex) -> Self {
        vertex.custody.as_ref().map_or_else(
            || Self {
                chain: vertex.chain,
                owner: vertex.sender,
                scope_tag: "default".to_owned(),
            },
            |c| Self {
                chain: c.chain,
                owner: c.owner,
                scope_tag: c.scope_tag.clone(),
            },
        )
    }
}
