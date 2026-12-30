//! Zero-panic flat-arena execution DAG, Terraform-style position reconciliation, Kahn topological
//! sorting, Tarjan SCC cycle extraction, and zero-clone branch failure propagation (`FLOW-001`).

use core::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, VecDeque};

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::{
    AssetId, AssetKind, Availability, BatchId, BoundaryId, Chain, DependencyKind, DiagCode,
    Diagnostic, ExecutionTarget, FlowEdge, FlowNode, FlowNodeKind, GraphIdx, Known, NodeStateDto,
    PositionId, ProgramId, ProtocolId, SourceSpan, Stage, TokenAmountDto,
};
use hpm_execution_ir::{
    ActionGraph, CustodyDomain, EntitlementEffect, IrNode, IrOp, PostConditionCommitment,
    ProgramIr, ResourceAccess,
};
use hpm_kernel::verify_topo_order;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use crate::error::FlowGraphError;

/// Whether an action's numeric input amount is statically resolved vs still unresolved SSA.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed static vs unresolved SSA amount status ontology"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AmountResolution {
    /// Concrete amount is resolved and available for optimization/lowering.
    #[default]
    Resolved,
    /// Amount comes from an unresolved SSA / runtime producer (`can_approve` MUST remain false
    /// and cross-chain boundaries MUST still be emitted).
    Unresolved,
}

// ============================================================================
// Terraform-Style Declarative Diff Reconciliation (SPEC-02 §1.1)
// ============================================================================

/// Declarative classification of how a desired HCL position differs from observed onchain state.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Terraform-style position reconciliation ontology matching SPEC-02 §1.1"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PositionChangeKind {
    /// Deploy a brand-new position (`observed == 0 && desired > 0`).
    Create,
    /// Increase an existing position size (`desired > observed + hysteresis`).
    Increase,
    /// Partially reduce an existing position size (`0 < desired < observed - hysteresis`).
    Decrease,
    /// Modify protocol parameters in place (e.g., CLMM tick range rebalance) at unchanged size.
    UpdateInPlace,
    /// Full exit (`desired == 0 && observed > 0`).
    Destroy,
    /// Observed state already matches desired state within hysteresis tolerance.
    NoOp,
}

/// Desired declarative target specification for one logical position.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredPositionSpec {
    /// Logical position identifier.
    pub position_id: PositionId,
    /// Target chain.
    pub chain: Chain,
    /// Target protocol.
    pub protocol: ProtocolId,
    /// Primary funding/receipt asset.
    pub asset: AssetId,
    /// Desired target amount in smallest units.
    pub target_amount: U256,
    /// Hysteresis band in smallest units below which changes are classified as `NoOp`.
    pub hysteresis_amount: U256,
    /// Canonical hash of protocol-specific non-amount parameters (e.g., CLMM ticks, eMode).
    pub params_hash: B256,
}

/// Observed onchain snapshot state for a logical position.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedPositionState {
    /// Logical position identifier.
    pub position_id: PositionId,
    /// Observed onchain amount wrapped in [`Known`] (NEVER silently zero on `Unavailable`!).
    pub observed_amount: Known<U256>,
    /// Observed protocol parameter commitment hash.
    pub params_hash: B256,
}

/// Reconciled diff entry produced by [`reconcile_positions`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PositionDiff {
    /// Logical position identifier.
    pub position_id: PositionId,
    /// Target chain.
    pub chain: Chain,
    /// Target protocol.
    pub protocol: ProtocolId,
    /// Classified change action.
    pub change: PositionChangeKind,
    /// Observed amount (or `None` when observation blocked).
    pub observed_amount: Option<U256>,
    /// Desired target amount.
    pub target_amount: U256,
    /// Unsigned delta magnitude `|target - observed|`.
    pub delta_amount: U256,
}

/// Output of Terraform-style reconciliation across a multi-position portfolio.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciliationReport {
    /// Per-position classified diffs for positions with valid observations.
    pub diffs: Vec<PositionDiff>,
    /// Blocking diagnostics (e.g., `E6001` for `Known::Unavailable` / `Unknown` / `Stale`).
    pub diagnostics: Vec<Diagnostic>,
}

/// Keep the last observation for each requested ID. A small strategy can share a
/// wallet with many unrelated positions, or receive many updates for just one ID.
fn index_observations<'a>(
    desired: &'a [DesiredPositionSpec],
    observed: &'a [ObservedPositionState],
) -> BTreeMap<&'a str, Option<&'a ObservedPositionState>> {
    let mut obs_by_id = BTreeMap::new();
    if desired.is_empty() {
        return obs_by_id;
    }

    let mut entries = observed.iter();
    while let Some(entry) = entries.next() {
        obs_by_id.insert(entry.position_id.as_str(), Some(entry));
        // Switch to requested IDs only once they would make a smaller index.
        // Leave at least two more observations per request to amortize the rebuild.
        if obs_by_id.len() > desired.len() && entries.len() >= desired.len().saturating_mul(2) {
            obs_by_id = desired
                .iter()
                .map(|spec| {
                    let id = spec.position_id.as_str();
                    (id, obs_by_id.get(id).copied().flatten())
                })
                .collect();
            break;
        }
    }
    // Only the switch leaves entries here. Fill even previously unseen slots.
    for entry in entries {
        if let Some(slot) = obs_by_id.get_mut(entry.position_id.as_str()) {
            *slot = Some(entry);
        }
    }

    obs_by_id
}

/// Reconciles positions in desired order using the last observation for each position ID.
///
/// An absent ID yields `Create` or `NoOp`. An unusable observation (including one older than
/// `max_stale_blocks`) emits an `E6001` diagnostic and never defaults to zero.
#[must_use]
pub fn reconcile_positions(
    desired: &[DesiredPositionSpec],
    observed: &[ObservedPositionState],
    max_stale_blocks: u64,
) -> ReconciliationReport {
    let obs_by_id = index_observations(desired, observed);
    let mut diffs = Vec::with_capacity(desired.len());
    let mut diagnostics = Vec::new();

    for spec in desired {
        let Some(Some(obs)) = obs_by_id.get(spec.position_id.as_str()) else {
            // No prior onchain position entry exists: classify Create vs NoOp.
            let change = if spec.target_amount.is_zero() {
                PositionChangeKind::NoOp
            } else {
                PositionChangeKind::Create
            };
            diffs.push(PositionDiff {
                position_id: spec.position_id.clone(),
                chain: spec.chain,
                protocol: spec.protocol,
                change,
                observed_amount: Some(U256::ZERO),
                target_amount: spec.target_amount,
                delta_amount: spec.target_amount,
            });
            continue;
        };

        let current = match obs.observed_amount.clone().accept_stale(max_stale_blocks) {
            Ok(val) => val,
            Err(err) => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E6001,
                        format!(
                            "position `{}` blocked: required observation unusable ({err})",
                            spec.position_id
                        ),
                    )
                    .with_help(
                        "Verify eRPC upstream availability or refresh pinned snapshot before planning.",
                    ),
                );
                continue;
            }
        };

        let params_delta = if obs.params_hash == spec.params_hash {
            ParamsDelta::Unchanged
        } else {
            ParamsDelta::Changed
        };
        let (change, delta) = classify_delta(
            current,
            spec.target_amount,
            spec.hysteresis_amount,
            params_delta,
        );

        diffs.push(PositionDiff {
            position_id: spec.position_id.clone(),
            chain: spec.chain,
            protocol: spec.protocol,
            change,
            observed_amount: Some(current),
            target_amount: spec.target_amount,
            delta_amount: delta,
        });
    }

    ReconciliationReport { diffs, diagnostics }
}

/// Explicit two-variant enum replacing a boolean parameter in [`classify_delta`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParamsDelta {
    Unchanged,
    Changed,
}

/// Pure classifier mapping `(observed, target, hysteresis, params_delta)` to a
/// [`PositionChangeKind`].
fn classify_delta(
    observed: U256,
    target: U256,
    hysteresis: U256,
    params_delta: ParamsDelta,
) -> (PositionChangeKind, U256) {
    if observed.is_zero() && !target.is_zero() {
        return (PositionChangeKind::Create, target);
    }
    if !observed.is_zero() && target.is_zero() {
        return (PositionChangeKind::Destroy, observed);
    }
    if target > observed {
        let diff = target.saturating_sub(observed);
        if diff > hysteresis {
            return (PositionChangeKind::Increase, diff);
        }
    } else if observed > target {
        let diff = observed.saturating_sub(target);
        if diff > hysteresis {
            return (PositionChangeKind::Decrease, diff);
        }
    }
    if params_delta == ParamsDelta::Changed && !target.is_zero() {
        (PositionChangeKind::UpdateInPlace, U256::ZERO)
    } else {
        (PositionChangeKind::NoOp, U256::ZERO)
    }
}

// ============================================================================
// Rich Flow Vertex Metadata for Optimization Passes
// ============================================================================

/// Whether a DAG vertex is locked inside an immutable Makina Merkle leaf.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Makina immutability lock status"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MakinaLockStatus {
    /// Normal mutable flow node eligible for optimization passes.
    #[default]
    Unlocked,
    /// Opaque verified Makina Merkle leaf: optimizer passes MUST NOT merge, reorder, or mutate.
    LockedInApprovedLeaf,
}

/// Economic entitlement class governing whether opposing token flows are truly fungible (`FC-06`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed entitlement equivalence taxonomy enforcing FC-06"
)]
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(tag = "entitlement", rename_all = "snake_case")]
pub enum EntitlementClass {
    /// Plain fungible ERC-20 or native balance held in wallet custody.
    #[default]
    FungibleWallet,
    /// Protocol vault / ERC-4626 share entitlement where share exchange rate & min-shares matter.
    VaultShare {
        /// Vault contract address.
        vault: Address,
    },
    /// Staked gauge / reward-checkpointed balance where withdraw+deposit alters reward accrual.
    RewardCheckpointed {
        /// Gauge or distributor contract address.
        gauge: Address,
        /// Epoch or checkpoint identifier.
        checkpoint_id: u64,
    },
    /// Protocol-specific non-interchangeable claim (e.g., PT/YT, isolated lending market).
    ProtocolClaim {
        /// Protocol identifier.
        protocol: ProtocolId,
        /// Market / pool discriminator hash.
        market_tag: B256,
    },
}

/// Whether a symbolic `assert_borrow_cap` assertion has been lowered into a verified on-chain
/// `HpmPostConditionGuard.assertLendingInvariants` (`DebtTokenCapCheck`) (`M7`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed symbolic borrow-cap on-chain enforcement state"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BorrowCapEnforcement {
    /// Unresolved symbolic borrow cap NOT yet bound to an on-chain reverting `DebtTokenCapCheck`
    /// (MUST block simulation readiness & operator approval with `E5002`).
    #[default]
    PendingOnchainGuard,
    /// Verified as lowered into a concrete on-chain `HpmPostConditionGuard` `DebtTokenCapCheck`,
    /// preserving the exact `(guard_address, checks_digest, debt_token, account, max_debt_raw)`
    /// constraint enforced against the executing `LoweredBundle` at approval time (`M7`).
    EnforcedByGuard {
        /// Verified deployed `HpmPostConditionGuard` contract address.
        guard_address: Address,
        /// Canonical BLAKE3 `PostConditionCommitment::checks_digest` over the verified guard calldata.
        checks_digest: B256,
        /// Verified debt token contract checked by `DebtTokenCapCheck`.
        debt_token: Address,
        /// Verified borrower account checked by `DebtTokenCapCheck`.
        account: Address,
        /// Verified non-vacuous `maxDebtBalance` bound (`<= cap_bound`).
        max_debt_raw: u128,
    },
}

/// Verifiable protocol-specific invariance proof establishing that Pass 2 netting preserves
/// vault-share floors or on-chain reward checkpoints (`FC-06` / `M9`).
///
/// Replaces arbitrary caller-supplied digests so unverified placeholder hashes can NEVER authorize
/// netting of `VaultShare` or `RewardCheckpointed` flows.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed protocol-verified checkpoint invariance proof ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "proof_kind", rename_all = "snake_case")]
pub enum CheckpointInvarianceProof {
    /// Pinned-snapshot ERC-4626 exact share-exchange-rate proof verifying
    /// `floor(realized_amount * total_shares / total_assets) >= min_child_output` with zero
    /// reward-checkpoint side effects.
    Erc4626ExactShareRate {
        /// Target ERC-4626 vault address (MUST match `EntitlementClass::VaultShare { vault }`).
        vault: Address,
        /// Non-zero pinned snapshot block hash where `(total_assets, total_shares)` was observed.
        snapshot_block_hash: B256,
        /// Observed positive `totalAssets()` at `snapshot_block_hash`.
        total_assets: u128,
        /// Observed positive `totalSupply()` at `snapshot_block_hash`.
        total_shares: u128,
    },
    /// Live scheduled on-chain checkpoint/claim vertex inside the SAME execution DAG targeting
    /// `gauge` (verified directly against active vertices in [`FlowDagArena`]).
    ScheduledOnchainCheckpoint {
        /// Target gauge/distributor address (MUST match `EntitlementClass::RewardCheckpointed`).
        gauge: Address,
        /// Target checkpoint/epoch ID (MUST match `EntitlementClass::RewardCheckpointed`).
        checkpoint_id: u64,
        /// Dense index of the active on-chain checkpoint/claim vertex inside the live DAG.
        checkpoint_node: GraphIdx,
    },
}

impl CheckpointInvarianceProof {
    /// Computes the canonical domain-separated BLAKE3 digest committing all proof parameters.
    #[must_use]
    pub fn canonical_digest(self) -> B256 {
        let mut w = hpm_domain::CanonicalWriter::new("hpm.dev/v1/fc06-checkpoint-invariance-proof");
        match self {
            Self::Erc4626ExactShareRate {
                vault,
                snapshot_block_hash,
                total_assets,
                total_shares,
            } => {
                w.write_u8(1)
                    .write_address(vault)
                    .write_b256(snapshot_block_hash)
                    .write_u128(total_assets)
                    .write_u128(total_shares);
            }
            Self::ScheduledOnchainCheckpoint {
                gauge,
                checkpoint_id,
                checkpoint_node,
            } => {
                w.write_u8(2)
                    .write_address(gauge)
                    .write_u64(checkpoint_id)
                    .write_u32(checkpoint_node.0);
            }
        }
        w.finalize()
    }
}

/// Whether netting an opposing flow would disrupt an onchain reward checkpoint or share-mint
/// invariant (`FC-06`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed FC-06 reward-checkpoint sensitivity classification"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "sensitivity", rename_all = "snake_case")]
pub enum CheckpointSensitivity {
    /// Safe to net purely by signed raw-unit conservation + per-child minimums.
    #[default]
    Insensitive,
    /// Mutates a reward checkpoint or vault share ratio; netting is FORBIDDEN unless an explicit
    /// verifiable protocol invariance proof is attached.
    RequiresOnchainCheckpoint {
        /// Canonical tag identifying the checkpointed contract/epoch.
        checkpoint_tag: B256,
    },
    /// Carries an explicit verifiable protocol invariance proof checked directly against vault
    /// exchange-rate math or live DAG checkpoint vertices (`M9`).
    PreservedByWitness {
        /// Verifiable protocol invariance proof (NEVER an arbitrary opaque placeholder hash!).
        proof: CheckpointInvarianceProof,
    },
}

/// Whether a cross-chain flow explicitly requires intermediate destination yield (preventing
/// Pass 5 round-trip collapse).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed round-trip yield requirement switch"
)]
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IntermediateYieldRequirement {
    /// Pure fungible transport without intermediate yield dependency.
    #[default]
    None,
    /// Must touch destination chain for an intermediate yield/protocol operation.
    Required,
}

/// Bitset capturing all 5 `ParallelPreAsync` safety preconditions (`SPEC-02 §4.2`, zero excessive
/// bool fields).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PreAsyncSafetyFlags(u8);

impl PreAsyncSafetyFlags {
    /// Bit 0: executes strictly using pre-existing destination inventory.
    pub const HAS_PREEXISTING_INVENTORY: u8 = 1 << 0;
    /// Bit 1: destination native gas is explicitly reserved.
    pub const HAS_RESERVED_NATIVE_GAS: u8 = 1 << 1;
    /// Bit 2: remains economically safe & policy-compliant if source leg/bridge fails or refunds.
    pub const SAFE_IF_SOURCE_FAILS: u8 = 1 << 2;
    /// Bit 3: shares no conflicting locks on allowances, nonce lanes, or policy cooldowns with Wave 1+.
    pub const DISJOINT_NONCE_ALLOWANCE_COOLDOWN: u8 = 1 << 3;
    /// Bit 4: shares no conflicting risk accounts, pool state, or portfolio health limits with Wave 1+.
    pub const DISJOINT_RISK_AND_POOL_LIMITS: u8 = 1 << 4;

    /// Mask requiring ALL 5 safety preconditions to hold.
    pub const ALL_FIVE_PRECONDITIONS: u8 = Self::HAS_PREEXISTING_INVENTORY
        | Self::HAS_RESERVED_NATIVE_GAS
        | Self::SAFE_IF_SOURCE_FAILS
        | Self::DISJOINT_NONCE_ALLOWANCE_COOLDOWN
        | Self::DISJOINT_RISK_AND_POOL_LIMITS;

    /// Constructs flags from raw bits.
    #[must_use]
    pub const fn new(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns raw bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` iff every bit in `mask` is set.
    #[must_use]
    pub const fn contains(self, mask: u8) -> bool {
        (self.0 & mask) == mask
    }

    /// Returns `true` iff all 5 `ParallelPreAsync` safety preconditions are satisfied.
    #[must_use]
    pub const fn all_satisfied(self) -> bool {
        self.contains(Self::ALL_FIVE_PRECONDITIONS)
    }

    /// Returns bits that are missing relative to [`Self::ALL_FIVE_PRECONDITIONS`].
    #[must_use]
    pub const fn missing_mask(self) -> u8 {
        Self::ALL_FIVE_PRECONDITIONS & !self.0
    }
}

/// Optional specialized metadata carried by a [`FlowVertex`] to drive the 5 optimization passes.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed flow-vertex pass payload ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "detail", rename_all = "snake_case")]
pub enum FlowNodePayload {
    /// No extra pass-specific metadata.
    Generic,
    /// Offchain pinned read eligible for Pass 1 deduplication.
    OffchainRead {
        /// Pinned snapshot identifier.
        snapshot_id: B256,
        /// Target contract address.
        target: Address,
        /// 4-byte function selector.
        selector: [u8; 4],
        /// Canonical ABI-encoded arguments.
        encoded_args: Bytes,
    },
    /// ERC-20 `approve(spender, amount)` eligible for Pass 1 exact-sum coalescing.
    Approval {
        /// ERC-20 token address.
        token: Address,
        /// Approved spender address.
        spender: Address,
        /// Exact required allowance amount.
        amount: u128,
        /// Whether token requires zero-first reset (e.g., Mainnet USDT).
        requires_zero_reset: bool,
    },
    /// Shared protocol gauge/reward claim eligible for Pass 1 claim pooling.
    GaugeClaim {
        /// Target protocol.
        protocol: ProtocolId,
        /// Gauge or distributor contract address.
        gauge: Address,
        /// Reward token expected.
        reward_asset: AssetId,
    },
    /// Token flow obligation (supply or demand) eligible for Pass 2 netting (`FC-06` guarded).
    TokenObligation {
        /// Asset supplied or demanded.
        asset: AssetId,
        /// Direction: supply (`Supply`) vs demand (`Demand`).
        direction: FlowDirection,
        /// Raw token amount in smallest units.
        amount: u128,
        /// Individual child position's guaranteed minimum output/shares (NEVER violated!).
        min_child_output: u128,
        /// Entitlement equivalence class (`FC-06`).
        entitlement: EntitlementClass,
        /// Reward-checkpoint sensitivity (`FC-06`).
        checkpoint: CheckpointSensitivity,
    },
    /// Swap leg eligible for Pass 3 unified swap consolidation.
    SwapLeg {
        /// Input asset.
        asset_in: AssetId,
        /// Output asset.
        asset_out: AssetId,
        /// Exact input amount in smallest units.
        amount_in: u128,
        /// Expected output amount (isolated quote) in smallest units.
        expected_out: u128,
        /// Individual child minimum acceptable output in smallest units (`0` when unset or `> u128::MAX`).
        min_amount_out: u128,
        /// Exact full-width `U256` minimum output floor from IR (never clamped to `u128::MAX`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exact_min_amount_out: Option<U256>,
        /// Slippage policy cap in bps.
        max_slippage_bps: u32,
        /// Estimated isolated gas units.
        isolated_gas_units: u64,
    },
    /// Cross-chain bridge leg eligible for Pass 5 cancellation/consolidation & async splitting.
    BridgeLeg {
        /// Bridge protocol.
        protocol: ProtocolId,
        /// Source chain.
        source_chain: Chain,
        /// Destination chain.
        dest_chain: Chain,
        /// Fungible cross-chain asset family key (e.g., `"WETH"`, `"USDC"`).
        asset_family: String,
        /// Source-chain asset.
        asset_in: AssetId,
        /// Destination-chain asset.
        asset_out: AssetId,
        /// Bridge amount in smallest units (`0` only when `amount_resolution == Unresolved` or cancelled).
        amount: u128,
        /// Whether `amount` was concretely resolved from SSA vs unresolved runtime value (`FC-07`).
        amount_resolution: AmountResolution,
        /// Minimum delivered amount on destination.
        min_dest_amount: u128,
        /// Expected p50 settlement time in seconds.
        expected_p50_secs: u64,
        /// Expected p95 settlement time in seconds.
        expected_p95_secs: u64,
        /// Whether intermediate destination yield is explicitly required.
        intermediate_yield: IntermediateYieldRequirement,
    },
    /// Lending action metadata for Pass 4 health-factor serialization.
    LendingAction {
        /// Protocol identifier.
        protocol: ProtocolId,
        /// Lending market identifier.
        market: B256,
        /// Asset lent/borrowed/repaid/withdrawn.
        asset: AssetId,
        /// Action amount in smallest units.
        amount: u128,
    },
    /// Position update metadata (e.g., Uniswap v4 tick-range update) preserving protocol,
    /// target contract, and optional 32-byte pool/market identifier.
    PositionUpdate {
        /// Protocol identifier.
        protocol: ProtocolId,
        /// Target position manager or pool contract address.
        target: Address,
        /// Optional protocol-specific 32-byte pool/market identifier (e.g., Uniswap v4 `PoolId`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pool_id: Option<B256>,
    },
    /// Explicit symbolic borrow-cap assertion lowered from `IrOp::CheckedMath("assert_borrow_cap")`
    /// (`M7` — NEVER treated as a no-op compile node; blocks approval until lowered into an
    /// on-chain `HpmPostConditionGuard.assertLendingInvariants` `DebtTokenCapCheck`!).
    BorrowCapAssertion {
        /// Borrowed debt asset bounded by the mandate cap (if typed on SSA inputs).
        asset: Option<AssetId>,
        /// Static upper cap bound if resolved from SSA inputs.
        cap_bound: Option<u128>,
        /// On-chain enforcement status (`PendingOnchainGuard` blocks approval fail-closed).
        enforcement: BorrowCapEnforcement,
    },
}

/// Direction of a token obligation in Pass 2 netting.
#[expect(clippy::exhaustive_enums, reason = "closed token flow direction")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowDirection {
    /// Position supplies / frees tokens (`+Q`).
    Supply,
    /// Position requires / consumes tokens (`-Q`).
    Demand,
}

/// Single vertex stored contiguously inside [`FlowDagArena`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowVertex {
    /// Dense 4-byte arena index.
    pub idx: GraphIdx,
    /// Human-readable semantic label.
    pub label: String,
    /// Node category aligned 1:1 with `SPEC-02`.
    pub kind: FlowNodeKind,
    /// Execution chain.
    pub chain: Chain,
    /// Optional owning logical position ID.
    pub position_id: Option<PositionId>,
    /// Optional protocol-specific 32-byte pool/market identifier (e.g., Uniswap v4 `PoolId`).
    pub pool_id: Option<B256>,
    /// Execution target backend for lowering.
    pub target: ExecutionTarget,
    /// Originating sender EOA.
    pub sender: Address,
    /// Executor contract or EOA address.
    pub executor: Address,
    /// Assigned wave (`0` = pre-async, `1+` = post-async).
    pub wave: u16,
    /// Optional explicit compiler batch ID respected during bundle materialization.
    pub batch_id: Option<BatchId>,
    /// Assigned atomic bundle ID (populated in Pass 5).
    pub bundle_id: Option<u32>,
    /// Optional compiler-assigned async boundary ID produced by this vertex (`FC-07` / Blocker #2).
    pub produced_boundary: Option<BoundaryId>,
    /// Explicit upstream receipt/bridge boundaries required before this vertex executes (`FC-07`).
    pub required_boundaries: SmallVec<[BoundaryId; 2]>,
    /// Coarse compiler stage.
    pub stage: Stage,
    /// Closed availability epoch.
    pub availability: Availability,
    /// Current evaluation/optimization state.
    pub state: NodeStateDto,
    /// Optional beneficial custody scope.
    pub custody: Option<CustodyDomain>,
    /// Declared resource read/write locks.
    pub resources: SmallVec<[ResourceAccess; 0]>,
    /// Declared ownership/liability entitlements.
    pub entitlements: SmallVec<[EntitlementEffect; 0]>,
    /// Input token quantities for display/accounting.
    pub token_in: SmallVec<[TokenAmountDto; 0]>,
    /// Output token quantities for display/accounting.
    pub token_out: SmallVec<[TokenAmountDto; 0]>,
    /// Optional exact full-width minimum acceptable output floor for a swap leg.
    pub min_amount_out: Option<TokenAmountDto>,
    /// Makina immutability lock status.
    pub makina_lock: MakinaLockStatus,
    /// Safety precondition bitset for `ParallelPreAsync` destination admission.
    pub pre_async_safety: PreAsyncSafetyFlags,
    /// Specialized optimization payload.
    pub payload: FlowNodePayload,
    /// Optional originating HCL source span.
    pub source_span: Option<SourceSpan>,
}

impl FlowVertex {
    /// Returns `true` if this node performs an onchain state write or onchain assertion bundle entry.
    #[must_use]
    pub const fn is_onchain_write(&self) -> bool {
        !matches!(
            self.kind,
            FlowNodeKind::CompilePure | FlowNodeKind::OffchainRead
        )
    }

    /// Returns `true` iff this vertex is an executable on-chain state-mutating action (strictly
    /// excluding `CompilePure`, `OffchainRead`, `ExternalQuote`, and `Assert`) (`M9`).
    #[must_use]
    pub const fn is_executable_onchain_action(&self) -> bool {
        matches!(
            self.kind,
            FlowNodeKind::ConvexSwap
                | FlowNodeKind::Deposit
                | FlowNodeKind::Update
                | FlowNodeKind::Withdraw
                | FlowNodeKind::Claim
                | FlowNodeKind::Borrow
                | FlowNodeKind::Repay
                | FlowNodeKind::Bridge
        )
    }

    /// Returns `true` if this node is still active (not optimized away, failed, or blocked).
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self.state, NodeStateDto::Ready)
    }

    /// Projects this internal arena vertex into the canonical `hpm_domain::FlowNode` DTO.
    #[must_use]
    pub fn to_dto(&self) -> FlowNode {
        FlowNode {
            idx: self.idx,
            label: self.label.clone(),
            kind: self.kind,
            chain: self.chain,
            position_id: self.position_id.clone(),
            pool_id: self.pool_id,
            wave: self.wave,
            bundle_id: self.bundle_id,
            stage: self.stage,
            state: self.state,
            token_in: self.token_in.iter().cloned().collect(),
            token_out: self.token_out.iter().cloned().collect(),
            min_amount_out: self.min_amount_out.as_ref().map(|t| TokenAmountDto {
                asset: t.asset,
                amount_raw: String::from(t.amount_raw.as_str()),
                display: String::from(t.display.as_str()),
            }),
            source_span: self.source_span,
        }
    }
}

/// Directed edge stored contiguously inside [`FlowDagArena`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowGraphEdge {
    /// Producer or prerequisite vertex index.
    pub from: GraphIdx,
    /// Consumer or dependent vertex index.
    pub to: GraphIdx,
    /// Dependency semantics.
    pub kind: DependencyKind,
    /// Optional transferred asset.
    pub asset: Option<AssetId>,
    /// Optional exact raw transfer amount.
    pub amount_raw: Option<u128>,
    /// Optional base-currency valuation amount.
    pub base_value_raw: Option<u128>,
}

impl FlowGraphEdge {
    /// Projects this edge into the canonical `hpm_domain::FlowEdge` DTO.
    #[must_use]
    pub fn to_dto(&self) -> FlowEdge {
        FlowEdge {
            from: self.from,
            to: self.to,
            kind: self.kind,
            asset: self.asset,
            amount_raw: self.amount_raw.map(|v| v.to_string()),
            base_value_raw: self.base_value_raw.map(|v| v.to_string()),
        }
    }
}

// ============================================================================
// Flat Contiguous Arena ExecutionDag (Zero Panics, Zero Clones in Traversal)
// ============================================================================

/// Contiguous, flat-arena execution DAG with zero panics, zero
/// unchecked indexing, zero `dyn`, and zero vector cloning during graph traversals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowDagArena {
    vertices: Vec<FlowVertex>,
    edges: Vec<FlowGraphEdge>,
    program_id: Option<ProgramId>,
}

impl FlowDagArena {
    /// Creates an empty [`FlowDagArena`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-allocates arena capacity for `node_cap` vertices and `edge_cap` edges.
    #[must_use]
    pub fn with_capacity(node_cap: usize, edge_cap: usize) -> Self {
        Self {
            vertices: Vec::with_capacity(node_cap),
            edges: Vec::with_capacity(edge_cap),
            program_id: None,
        }
    }

    /// Reserves capacity for at least `additional_nodes` vertices and `additional_edges` edges.
    pub fn reserve(&mut self, additional_nodes: usize, additional_edges: usize) {
        self.vertices.reserve(additional_nodes);
        self.edges.reserve(additional_edges);
    }

    /// Optional source [`ProgramId`] attached when lifted from a compiled [`ProgramIr`].
    #[must_use]
    pub const fn program_id(&self) -> Option<ProgramId> {
        self.program_id
    }

    /// Attaches the authoritative source [`ProgramId`] to this arena so [`crate::FlowPlanner`]
    /// binds approval eligibility strictly to [`hpm_execution_ir::LoweredBundle::program_id`].
    #[must_use]
    pub const fn with_program_id(mut self, program_id: ProgramId) -> Self {
        self.program_id = Some(program_id);
        self
    }

    /// Sets the authoritative source [`ProgramId`] on this arena in place.
    pub(crate) const fn set_program_id(&mut self, program_id: ProgramId) {
        self.program_id = Some(program_id);
    }

    /// Number of vertices in the arena.
    #[must_use]
    pub const fn node_count(&self) -> usize {
        self.vertices.len()
    }

    /// Number of directed edges in the arena.
    #[must_use]
    pub const fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Borrows all vertices as a contiguous slice.
    #[must_use]
    pub fn vertices(&self) -> &[FlowVertex] {
        &self.vertices
    }

    /// Mutable access to all vertices.
    pub fn vertices_mut(&mut self) -> &mut [FlowVertex] {
        &mut self.vertices
    }

    /// Borrows all directed edges as a contiguous slice.
    #[must_use]
    pub fn edges(&self) -> &[FlowGraphEdge] {
        &self.edges
    }

    /// Mutable access to the edge list.
    pub const fn edges_mut(&mut self) -> &mut Vec<FlowGraphEdge> {
        &mut self.edges
    }

    /// Checked O(1) vertex lookup.
    #[must_use]
    pub fn get(&self, idx: GraphIdx) -> Option<&FlowVertex> {
        let i = usize::try_from(idx.0).ok()?;
        self.vertices.get(i)
    }

    /// Checked O(1) mutable vertex lookup.
    #[must_use]
    pub fn get_mut(&mut self, idx: GraphIdx) -> Option<&mut FlowVertex> {
        let i = usize::try_from(idx.0).ok()?;
        self.vertices.get_mut(i)
    }

    /// Appends a new vertex, assigning its dense [`GraphIdx`].
    ///
    /// # Errors
    ///
    /// Returns [`FlowGraphError::CapacityExceeded`] if the arena already has `u32::MAX` nodes.
    pub fn push_vertex(&mut self, mut vertex: FlowVertex) -> Result<GraphIdx, FlowGraphError> {
        let idx =
            u32::try_from(self.vertices.len()).map_err(|_| FlowGraphError::CapacityExceeded)?;
        let handle = GraphIdx(idx);
        vertex.idx = handle;
        self.vertices.push(vertex);
        Ok(handle)
    }

    /// Appends a validated directed edge between existing vertices.
    ///
    /// # Errors
    ///
    /// Returns [`FlowGraphError::InvalidNode`] if either endpoint does not exist.
    pub fn push_edge(&mut self, edge: FlowGraphEdge) -> Result<(), FlowGraphError> {
        let len = self.vertices.len();
        if self.get(edge.from).is_none() {
            return Err(FlowGraphError::InvalidNode(edge.from, len));
        }
        if self.get(edge.to).is_none() {
            return Err(FlowGraphError::InvalidNode(edge.to, len));
        }
        self.edges.push(edge);
        Ok(())
    }

    /// Deduplicates by (from, to, kind, asset, amount) in `O(E)` expected time, preserving
    /// first-seen order and the first valuation for each key.
    pub fn deduplicate_edges(&mut self) {
        // Compiler output often groups inputs by destination. Strict endpoint order proves
        // every full key is unique, even when several inputs feed the same destination.
        if self
            .edges
            .is_sorted_by(|a, b| (a.to, a.from) < (b.to, b.from))
        {
            return;
        }
        let mut seen = std::collections::HashSet::with_capacity(self.edges.len());
        self.edges.retain(|e| {
            let key = (
                e.from.0,
                e.to.0,
                dep_kind_rank(e.kind),
                e.asset,
                e.amount_raw,
            );
            seen.insert(key)
        });
    }

    /// Lifts a complete compiled [`ProgramIr`] into a [`FlowDagArena`], propagating its canonical
    /// [`ProgramId`] so downstream lowering and approval verification strictly bind every
    /// [`hpm_execution_ir::LoweredBundle`] to the exact compiled program (`B2`).
    ///
    /// # Errors
    ///
    /// Returns [`FlowGraphError`] on arena capacity overflow or invalid edge references.
    pub fn from_program_ir(
        ir: &ProgramIr,
        default_target: ExecutionTarget,
        default_sender: Address,
        default_executor: Address,
    ) -> Result<Self, FlowGraphError> {
        let arena =
            Self::from_action_graph(&ir.graph, default_target, default_sender, default_executor)?;
        Ok(arena.with_program_id(ir.compute_program_id()))
    }

    /// Lifts a compiled `hpm_execution_ir::ActionGraph` into a [`FlowDagArena`], resolving SSA
    /// constant amounts for bridges, swaps, and lending actions while marking dynamic/unresolved
    /// amounts explicitly so `AsyncBoundary` records are never dropped (`FC-07`).
    ///
    /// # Errors
    ///
    /// Returns [`FlowGraphError`] on arena capacity overflow or invalid edge references.
    pub fn from_action_graph(
        graph: &ActionGraph,
        default_target: ExecutionTarget,
        default_sender: Address,
        default_executor: Address,
    ) -> Result<Self, FlowGraphError> {
        let mut const_amounts: BTreeMap<hpm_execution_ir::ValueId, u128> = BTreeMap::new();
        for ir_node in graph.nodes() {
            if let IrOp::ConstLiteral { canonical_bytes } = &ir_node.op
                && let Some(parsed) = decode_const_literal_u128(canonical_bytes)
                && let Some(&out_val) = ir_node.outputs.first()
            {
                const_amounts.insert(out_val, parsed);
            }
        }

        let mut arena = Self::with_capacity(graph.node_count(), graph.edges().len());
        for ir_node in graph.nodes() {
            let vertex = lift_ir_node(
                graph,
                ir_node,
                &const_amounts,
                default_target,
                default_sender,
                default_executor,
            );
            let _ = arena.push_vertex(vertex)?;
        }
        for edge in graph.edges() {
            arena.push_edge(FlowGraphEdge {
                from: GraphIdx(edge.from.0),
                to: GraphIdx(edge.to.0),
                kind: edge.kind,
                asset: None,
                amount_raw: None,
                base_value_raw: None,
            })?;
        }
        Ok(arena)
    }

    /// Computes a topological order choosing the smallest ready `GraphIdx` first. Uses arena
    /// order for forward edges and Kahn's algorithm otherwise. Validates the rank certificate
    /// via [`hpm_kernel::verify_topo_order`] and extracts the minimal canonical cycle via
    /// Tarjan's SCC algorithm if a cycle exists.
    ///
    /// # Errors
    ///
    /// Returns [`FlowGraphError::CycleDetected`] with the minimal canonical cycle path on any
    /// cycle, [`FlowGraphError::InvalidNode`] on corrupted edge handles,
    /// [`FlowGraphError::CapacityExceeded`] on counter overflow, or
    /// [`FlowGraphError::TopoVerificationFailed`] if kernel rank validation fails.
    pub fn topo_order_verified(&self) -> Result<Vec<GraphIdx>, FlowGraphError> {
        // With from < to < n, the smallest remaining index is always ready.
        // Leave possible u32 indegree overflow and invalid handles to Kahn's
        // original validation order.
        if let Ok(n) = u32::try_from(self.vertices.len())
            && u32::try_from(self.edges.len()).is_ok()
            && self
                .edges
                .iter()
                .all(|edge| edge.from < edge.to && edge.to.0 < n)
        {
            let edge_pairs: Vec<_> = self
                .edges
                .iter()
                .map(|edge| (edge.from.0, edge.to.0))
                .collect();
            let ranks: Vec<_> = (0..n).collect();
            if !verify_topo_order(&edge_pairs, &ranks) {
                return Err(FlowGraphError::TopoVerificationFailed);
            }
            return Ok(ranks.into_iter().map(GraphIdx).collect());
        }
        self.topo_order_kahn()
    }

    fn topo_order_kahn(&self) -> Result<Vec<GraphIdx>, FlowGraphError> {
        let n = self.vertices.len();
        let edge_count = self.edges.len();
        let mut indegree = vec![0u32; n];
        let mut out_offsets = vec![0usize; n.saturating_add(1)];
        let mut edge_pairs: Vec<(u32, u32)> = Vec::with_capacity(edge_count);

        for edge in &self.edges {
            let from_u = usize::try_from(edge.from.0)
                .map_err(|_| FlowGraphError::InvalidNode(edge.from, n))?;
            let to_u =
                usize::try_from(edge.to.0).map_err(|_| FlowGraphError::InvalidNode(edge.to, n))?;
            if from_u >= n {
                return Err(FlowGraphError::InvalidNode(edge.from, n));
            }
            let out_slot = out_offsets
                .get_mut(from_u.saturating_add(1))
                .ok_or(FlowGraphError::InvalidNode(edge.from, n))?;
            *out_slot = out_slot
                .checked_add(1)
                .ok_or(FlowGraphError::CapacityExceeded)?;
            let deg = indegree
                .get_mut(to_u)
                .ok_or(FlowGraphError::InvalidNode(edge.to, n))?;
            *deg = deg.checked_add(1).ok_or(FlowGraphError::CapacityExceeded)?;
            edge_pairs.push((edge.from.0, edge.to.0));
        }

        let mut running = 0usize;
        for slot in &mut out_offsets {
            running = running
                .checked_add(*slot)
                .ok_or(FlowGraphError::CapacityExceeded)?;
            *slot = running;
        }
        let mut out_targets = vec![0u32; edge_count];
        let mut cursor: Vec<usize> = Vec::with_capacity(n);
        cursor.extend(out_offsets.iter().take(n).copied());
        for &(from_u32, to_u32) in &edge_pairs {
            if let Ok(from_u) = usize::try_from(from_u32)
                && let Some(pos) = cursor.get_mut(from_u)
            {
                if let Some(dst) = out_targets.get_mut(*pos) {
                    *dst = to_u32;
                }
                *pos = pos.saturating_add(1);
            }
        }

        let mut ready: BinaryHeap<Reverse<u32>> = BinaryHeap::new();
        for (idx, &deg) in indegree.iter().enumerate() {
            if deg == 0 {
                let id = u32::try_from(idx).map_err(|_| FlowGraphError::CapacityExceeded)?;
                ready.push(Reverse(id));
            }
        }

        let mut order = Vec::with_capacity(n);
        let mut ranks = vec![0u32; n];
        while let Some(Reverse(u)) = ready.pop() {
            let rank = u32::try_from(order.len()).map_err(|_| FlowGraphError::CapacityExceeded)?;
            let u_idx = usize::try_from(u).map_err(|_| FlowGraphError::CapacityExceeded)?;
            if let Some(slot) = ranks.get_mut(u_idx) {
                *slot = rank;
            }
            order.push(GraphIdx(u));
            if let (Some(&start), Some(&end)) = (
                out_offsets.get(u_idx),
                out_offsets.get(u_idx.saturating_add(1)),
            ) && let Some(neighbors) = out_targets.get(start..end)
            {
                for &v in neighbors {
                    let v_idx = usize::try_from(v).map_err(|_| FlowGraphError::CapacityExceeded)?;
                    if let Some(deg) = indegree.get_mut(v_idx) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.push(Reverse(v));
                        }
                    }
                }
            }
        }

        if order.len() != n {
            let mut adj: Vec<SmallVec<[u32; 4]>> = vec![SmallVec::new(); n];
            for (u_idx, list) in adj.iter_mut().enumerate() {
                if let (Some(&start), Some(&end)) = (
                    out_offsets.get(u_idx),
                    out_offsets.get(u_idx.saturating_add(1)),
                ) && let Some(neighbors) = out_targets.get(start..end)
                {
                    list.extend_from_slice(neighbors);
                    list.sort_unstable();
                }
            }
            let cycle_path = extract_minimal_cycle(&adj);
            return Err(FlowGraphError::CycleDetected {
                node_count: n.saturating_sub(order.len()),
                cycle_path,
            });
        }

        if !verify_topo_order(&edge_pairs, &ranks) {
            return Err(FlowGraphError::TopoVerificationFailed);
        }

        Ok(order)
    }

    /// Checks whether a directed path exists from `src` to `dst` using zero-clone iterative BFS.
    #[must_use]
    pub fn has_path(&self, src: GraphIdx, dst: GraphIdx) -> bool {
        if src == dst {
            return true;
        }
        let n = self.vertices.len();
        let Ok(src_i) = usize::try_from(src.0) else {
            return false;
        };
        let Ok(dst_i) = usize::try_from(dst.0) else {
            return false;
        };
        if src_i >= n || dst_i >= n {
            return false;
        }

        let adj = self.build_out_adjacency();
        let mut visited = vec![false; n];
        let mut queue = VecDeque::new();
        if let Some(v) = visited.get_mut(src_i) {
            *v = true;
        }
        queue.push_back(src_i);

        while let Some(u) = queue.pop_front() {
            if let Some(neighbors) = adj.get(u) {
                for &next in neighbors {
                    if next == dst_i {
                        return true;
                    }
                    if let Some(vis) = visited.get_mut(next)
                        && !*vis
                    {
                        *vis = true;
                        queue.push_back(next);
                    }
                }
            }
        }
        false
    }

    /// Checks whether ANY active `OnchainWrite` vertex lies strictly on a directed path between
    /// `first` and `second` (used by Pass 1 snapshot read deduplication).
    #[must_use]
    pub fn has_intervening_write(&self, first: GraphIdx, second: GraphIdx) -> bool {
        let n = self.vertices.len();
        let (Ok(start), Ok(end)) = (usize::try_from(first.0), usize::try_from(second.0)) else {
            return true;
        };
        if start >= n || end >= n {
            return true;
        }
        let out_adj = self.build_out_adjacency();
        let in_adj = self.build_in_adjacency();

        let fwd = reachable_mask(&out_adj, start);
        let bwd = reachable_mask(&in_adj, end);

        for (i, vertex) in self.vertices.iter().enumerate() {
            if i == start || i == end {
                continue;
            }
            let from_start = fwd.get(i).copied().unwrap_or(false);
            let to_end = bwd.get(i).copied().unwrap_or(false);
            if from_start && to_end && vertex.is_active() && vertex.is_onchain_write() {
                return true;
            }
        }
        false
    }

    /// Propagates [`NodeStateDto::Failed`] from every directly failed vertex to ONLY its
    /// transitive descendants as [`NodeStateDto::Blocked`] via zero-clone iterative BFS.
    ///
    /// Independent sibling branches remain [`NodeStateDto::Ready`] (`FLOW-001` scenario).
    /// Returns the number of newly blocked descendant vertices.
    pub fn propagate_branch_failures(&mut self) -> usize {
        if !self
            .vertices
            .iter()
            .any(|v| v.state == NodeStateDto::Failed)
        {
            return 0;
        }
        let n = self.vertices.len();
        let out_adj = self.build_out_adjacency();
        let mut queue = VecDeque::new();
        let mut visited = vec![false; n];

        for (idx, vertex) in self.vertices.iter().enumerate() {
            if vertex.state == NodeStateDto::Failed {
                if let Some(vis) = visited.get_mut(idx) {
                    *vis = true;
                }
                queue.push_back(idx);
            }
        }

        let mut newly_blocked: usize = 0;
        while let Some(u) = queue.pop_front() {
            if let Some(neighbors) = out_adj.get(u) {
                for &v in neighbors {
                    if let Some(vis) = visited.get_mut(v)
                        && !*vis
                    {
                        *vis = true;
                        if let Some(node) = self.vertices.get_mut(v)
                            && node.state == NodeStateDto::Ready
                        {
                            node.state = NodeStateDto::Blocked;
                            newly_blocked = newly_blocked.saturating_add(1);
                        }
                        queue.push_back(v);
                    }
                }
            }
        }
        newly_blocked
    }

    /// Builds dense forward adjacency lists (indices only, zero node clones).
    #[must_use]
    pub fn build_out_adjacency(&self) -> Vec<SmallVec<[usize; 4]>> {
        let n = self.vertices.len();
        let mut adj: Vec<SmallVec<[usize; 4]>> = vec![SmallVec::new(); n];
        for edge in &self.edges {
            if let (Ok(from), Ok(to)) = (usize::try_from(edge.from.0), usize::try_from(edge.to.0))
                && to < n
                && let Some(list) = adj.get_mut(from)
            {
                list.push(to);
            }
        }
        adj
    }

    /// Builds dense reverse adjacency lists (indices only, zero node clones).
    #[must_use]
    pub fn build_in_adjacency(&self) -> Vec<SmallVec<[usize; 4]>> {
        let n = self.vertices.len();
        let mut adj: Vec<SmallVec<[usize; 4]>> = vec![SmallVec::new(); n];
        for edge in &self.edges {
            if let (Ok(from), Ok(to)) = (usize::try_from(edge.from.0), usize::try_from(edge.to.0))
                && from < n
                && let Some(list) = adj.get_mut(to)
            {
                list.push(from);
            }
        }
        adj
    }

    /// Redirects all edges incident to `replaced` onto `representative`, removing self-loops and
    /// deduplicating in `O(E log E)`.
    pub fn redirect_edges(&mut self, replaced: GraphIdx, representative: GraphIdx) {
        for edge in &mut self.edges {
            if edge.from == replaced {
                edge.from = representative;
            }
            if edge.to == replaced {
                edge.to = representative;
            }
        }
        self.edges.retain(|e| e.from != e.to);
        self.deduplicate_edges();
    }

    /// Batch-redirects a set of `replaced -> representative` node mappings in a single `O(E log E)`
    /// sweep (avoids quadratic edge scans when pooling hundreds of redundant nodes).
    pub fn redirect_edges_batch(&mut self, replacements: &BTreeMap<GraphIdx, GraphIdx>) {
        if replacements.is_empty() {
            return;
        }
        for edge in &mut self.edges {
            if let Some(&rep) = replacements.get(&edge.from) {
                edge.from = rep;
            }
            if let Some(&rep) = replacements.get(&edge.to) {
                edge.to = rep;
            }
        }
        self.edges.retain(|e| e.from != e.to);
        self.deduplicate_edges();
    }

    /// Dense O(1)-lookup variant of [`Self::redirect_edges_batch`] backed by a flat vertex table,
    /// avoiding `BTreeMap` allocations while preserving identical self-loop removal and
    /// canonical first-seen edge deduplication order.
    pub(crate) fn redirect_edges_table(&mut self, replacements: &[Option<GraphIdx>]) {
        if replacements.is_empty() {
            return;
        }
        for edge in &mut self.edges {
            if let Ok(from_i) = usize::try_from(edge.from.0)
                && let Some(&Some(rep)) = replacements.get(from_i)
            {
                edge.from = rep;
            }
            if let Ok(to_i) = usize::try_from(edge.to.0)
                && let Some(&Some(rep)) = replacements.get(to_i)
            {
                edge.to = rep;
            }
        }
        self.edges.retain(|e| e.from != e.to);
        self.deduplicate_edges();
    }
}

const fn dep_kind_rank(kind: DependencyKind) -> u8 {
    match kind {
        DependencyKind::TokenFlow => 0,
        DependencyKind::RuntimeBinding => 1,
        DependencyKind::ResourceOrder => 2,
        DependencyKind::AsyncBridgeArrival => 3,
        DependencyKind::SnapshotGuard => 4,
    }
}

/// Outcome of [`ReachabilityScratch::update_len_ge_2`] / [`ReachabilityScratch::update_len_ge_2_aux`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LenGe2Update {
    /// `start` reached `prev_anchor` at distance `>= 2` without entering `S(prev_anchor)`,
    /// extending the existing epoch buffer monotonically in `O(|new vertices| + |new edges|)`.
    ExtendedPrev,
    /// Computed exact `S(start)` in a fresh epoch.
    Recomputed,
}

/// Reusable zero-allocation BFS reachability scratchpad (`O(visited)` per query with epoch
/// timestamps, zero per-query `Vec` allocations).
#[derive(Debug, Default)]
pub(crate) struct ReachabilityScratch {
    stamps: Vec<u32>,
    epoch: u32,
    aux_stamps: Vec<u32>,
    aux_epoch: u32,
    queue: VecDeque<usize>,
    probe_d1: Vec<usize>,
    probe_ge2: Vec<usize>,
    hit_e2_d1: Vec<usize>,
    hit_e2_ge2: Vec<usize>,
}

impl ReachabilityScratch {
    pub(crate) fn with_nodes(n: usize) -> Self {
        Self {
            stamps: vec![0u32; n],
            epoch: 0,
            aux_stamps: vec![0u32; n],
            aux_epoch: 0,
            queue: VecDeque::new(),
            probe_d1: Vec::new(),
            probe_ge2: Vec::new(),
            hit_e2_d1: Vec::new(),
            hit_e2_ge2: Vec::new(),
        }
    }

    pub(crate) fn has_path(
        &mut self,
        adj: &[SmallVec<[usize; 4]>],
        src: usize,
        dst: usize,
    ) -> bool {
        if src == dst {
            return true;
        }
        if src >= adj.len() || dst >= adj.len() {
            return false;
        }
        self.ensure_capacity(adj.len());
        self.next_epoch();
        self.queue.clear();
        if let Some(s) = self.stamps.get_mut(src) {
            *s = self.epoch;
        }
        self.queue.push_back(src);

        while let Some(u) = self.queue.pop_front() {
            if let Some(neighbors) = adj.get(u) {
                for &next in neighbors {
                    if next == dst {
                        return true;
                    }
                    if let Some(stamp) = self.stamps.get_mut(next)
                        && *stamp != self.epoch
                    {
                        *stamp = self.epoch;
                        self.queue.push_back(next);
                    }
                }
            }
        }
        false
    }

    /// Bidirectional O(1)-short-circuited reachability check choosing forward vs backward BFS
    /// based on endpoint degree (`in_adj[dst].len() < out_adj[src].len()`).
    pub(crate) fn has_path_bidir(
        &mut self,
        out_adj: &[SmallVec<[usize; 4]>],
        in_adj: &[SmallVec<[usize; 4]>],
        src: usize,
        dst: usize,
    ) -> bool {
        if src == dst {
            return true;
        }
        let (Some(src_outs), Some(dst_ins)) = (out_adj.get(src), in_adj.get(dst)) else {
            return false;
        };
        if src_outs.is_empty() || dst_ins.is_empty() {
            return false;
        }
        if dst_ins.len() < src_outs.len() {
            self.has_path(in_adj, dst, src)
        } else {
            self.has_path(out_adj, src, dst)
        }
    }

    /// Rank-bounded bidirectional reachability check for DAGs equipped with a strict topological
    /// ranking `topo_rank` where every directed edge `u -> v` between ranked vertices satisfies
    /// `topo_rank[u] < topo_rank[v]`.
    ///
    /// - Returns `true` immediately when `src == dst` (matching [`Self::has_path_bidir`]).
    /// - Falls back to [`Self::has_path_bidir`] if `topo_rank` does not cover `out_adj`/`in_adj`
    ///   or either endpoint carries the unranked sentinel `usize::MAX`.
    /// - Rejects in `O(1)` when `src_rank >= dst_rank`.
    /// - Checks direct adjacency in `O(min(deg_out(src), deg_in(dst)))` without bumping epochs or
    ///   touching queues when `src_rank + 1 == dst_rank` (falling through to ranked BFS if any
    ///   direct neighbor is unranked with `usize::MAX`).
    /// - Otherwise runs forward or backward BFS pruned to vertices with finite rank strictly
    ///   inside `(src_rank, dst_rank)` while never silently skipping unranked (`usize::MAX`)
    ///   intermediate nodes.
    pub(crate) fn has_path_bidir_ranked(
        &mut self,
        out_adj: &[SmallVec<[usize; 4]>],
        in_adj: &[SmallVec<[usize; 4]>],
        topo_rank: &[usize],
        src: usize,
        dst: usize,
    ) -> bool {
        if src == dst {
            return true;
        }
        let (Some(src_outs), Some(dst_ins)) = (out_adj.get(src), in_adj.get(dst)) else {
            return false;
        };
        if src_outs.is_empty() || dst_ins.is_empty() {
            return false;
        }
        if topo_rank.len() < out_adj.len() || topo_rank.len() < in_adj.len() {
            return self.has_path_bidir(out_adj, in_adj, src, dst);
        }
        let (Some(&src_rank), Some(&dst_rank)) = (topo_rank.get(src), topo_rank.get(dst)) else {
            return self.has_path_bidir(out_adj, in_adj, src, dst);
        };
        if src_rank == usize::MAX || dst_rank == usize::MAX {
            return self.has_path_bidir(out_adj, in_adj, src, dst);
        }
        if src_rank >= dst_rank {
            return false;
        }
        if src_rank.saturating_add(1) == dst_rank {
            let (neighbors, target) = if dst_ins.len() < src_outs.len() {
                (dst_ins.as_slice(), src)
            } else {
                (src_outs.as_slice(), dst)
            };
            let mut has_unranked = false;
            for &neighbor in neighbors {
                if neighbor == target {
                    return true;
                }
                if topo_rank.get(neighbor).copied().unwrap_or(usize::MAX) == usize::MAX {
                    has_unranked = true;
                }
            }
            if !has_unranked {
                return false;
            }
        }
        if dst_ins.len() < src_outs.len() {
            self.has_path_ranked_bwd(in_adj, topo_rank, dst, src, src_rank)
        } else {
            self.has_path_ranked_fwd(out_adj, topo_rank, src, dst, dst_rank)
        }
    }

    fn has_path_ranked_fwd(
        &mut self,
        out_adj: &[SmallVec<[usize; 4]>],
        topo_rank: &[usize],
        src: usize,
        dst: usize,
        dst_rank: usize,
    ) -> bool {
        self.ensure_capacity(out_adj.len());
        self.next_epoch();
        self.queue.clear();
        if let Some(s) = self.stamps.get_mut(src) {
            *s = self.epoch;
        }
        self.queue.push_back(src);

        while let Some(u) = self.queue.pop_front() {
            if let Some(neighbors) = out_adj.get(u) {
                for &next in neighbors {
                    if next == dst {
                        return true;
                    }
                    let next_rank = topo_rank.get(next).copied().unwrap_or(usize::MAX);
                    if next_rank != usize::MAX && next_rank >= dst_rank {
                        continue;
                    }
                    if let Some(stamp) = self.stamps.get_mut(next)
                        && *stamp != self.epoch
                    {
                        *stamp = self.epoch;
                        self.queue.push_back(next);
                    }
                }
            }
        }
        false
    }

    fn has_path_ranked_bwd(
        &mut self,
        in_adj: &[SmallVec<[usize; 4]>],
        topo_rank: &[usize],
        start: usize,
        target: usize,
        target_rank: usize,
    ) -> bool {
        self.ensure_capacity(in_adj.len());
        self.next_epoch();
        self.queue.clear();
        if let Some(s) = self.stamps.get_mut(start) {
            *s = self.epoch;
        }
        self.queue.push_back(start);

        while let Some(u) = self.queue.pop_front() {
            if let Some(preds) = in_adj.get(u) {
                for &prev in preds {
                    if prev == target {
                        return true;
                    }
                    let prev_rank = topo_rank.get(prev).copied().unwrap_or(usize::MAX);
                    if prev_rank != usize::MAX && prev_rank <= target_rank {
                        continue;
                    }
                    if let Some(stamp) = self.stamps.get_mut(prev)
                        && *stamp != self.epoch
                    {
                        *stamp = self.epoch;
                        self.queue.push_back(prev);
                    }
                }
            }
        }
        false
    }

    /// Returns `true` iff there exists a directed path `src -> x -> ... -> dst` of length `>= 2`
    /// (passing through at least one distinct intermediate vertex `x != src, x != dst`).
    ///
    /// Contracting `{u, v}` in a DAG introduces a cycle if and only if `has_path_len_ge_2(u, v)`
    /// or `has_path_len_ge_2(v, u)`. Short-circuits in O(1) whenever `out_adj[src]` or
    /// `in_adj[dst]` is empty, and searches backward over `in_adj` when
    /// `in_adj[dst].len() < out_adj[src].len()`.
    pub(crate) fn has_path_len_ge_2(
        &mut self,
        out_adj: &[SmallVec<[usize; 4]>],
        in_adj: &[SmallVec<[usize; 4]>],
        src: usize,
        dst: usize,
    ) -> bool {
        if src == dst
            || src >= out_adj.len()
            || dst >= out_adj.len()
            || src >= in_adj.len()
            || dst >= in_adj.len()
        {
            return false;
        }
        let (Some(src_outs), Some(dst_ins)) = (out_adj.get(src), in_adj.get(dst)) else {
            return false;
        };
        if src_outs.is_empty() || dst_ins.is_empty() {
            return false;
        }
        if dst_ins.len() < src_outs.len() {
            self.has_path_len_ge_2_dir(in_adj, dst, src)
        } else {
            self.has_path_len_ge_2_dir(out_adj, src, dst)
        }
    }

    fn has_path_len_ge_2_dir(
        &mut self,
        adj: &[SmallVec<[usize; 4]>],
        start: usize,
        target: usize,
    ) -> bool {
        self.ensure_capacity(adj.len());
        self.next_epoch();
        self.queue.clear();
        if let Some(s) = self.stamps.get_mut(start) {
            *s = self.epoch;
        }
        if let Some(first_hop) = adj.get(start) {
            for &mid in first_hop {
                if mid == target {
                    // Direct length-1 edge start -> target becomes a self-loop on contraction, not a cycle.
                    continue;
                }
                if let Some(stamp) = self.stamps.get_mut(mid)
                    && *stamp != self.epoch
                {
                    *stamp = self.epoch;
                    self.queue.push_back(mid);
                }
            }
        }

        while let Some(u) = self.queue.pop_front() {
            if let Some(neighbors) = adj.get(u) {
                for &next in neighbors {
                    if next == target {
                        return true;
                    }
                    if let Some(stamp) = self.stamps.get_mut(next)
                        && *stamp != self.epoch
                    {
                        *stamp = self.epoch;
                        self.queue.push_back(next);
                    }
                }
            }
        }
        false
    }

    /// Marks every vertex reachable from `start` over `adj` in the primary epoch buffer.
    pub(crate) fn mark_reachable(&mut self, adj: &[SmallVec<[usize; 4]>], start: usize) {
        self.ensure_capacity(adj.len());
        self.next_epoch();
        if let Some(s) = self.stamps.get_mut(start) {
            *s = self.epoch;
        } else {
            return;
        }
        if adj.get(start).is_none_or(SmallVec::is_empty) {
            return;
        }
        self.queue.clear();
        self.queue.push_back(start);
        while let Some(u) = self.queue.pop_front() {
            if let Some(neighbors) = adj.get(u) {
                for &next in neighbors {
                    if let Some(stamp) = self.stamps.get_mut(next)
                        && *stamp != self.epoch
                    {
                        *stamp = self.epoch;
                        self.queue.push_back(next);
                    }
                }
            }
        }
    }

    /// Incrementally extends the current primary epoch reachability set from `start` without
    /// advancing the epoch (amortized O(V + E) across all edges added from one source vertex).
    pub(crate) fn extend_reachable(&mut self, adj: &[SmallVec<[usize; 4]>], start: usize) {
        if self.stamps.get(start).copied() == Some(self.epoch) {
            return;
        }
        if let Some(s) = self.stamps.get_mut(start) {
            *s = self.epoch;
        } else {
            return;
        }
        if adj.get(start).is_none_or(SmallVec::is_empty) {
            return;
        }
        self.queue.clear();
        self.queue.push_back(start);
        while let Some(u) = self.queue.pop_front() {
            if let Some(neighbors) = adj.get(u) {
                for &next in neighbors {
                    if let Some(stamp) = self.stamps.get_mut(next)
                        && *stamp != self.epoch
                    {
                        *stamp = self.epoch;
                        self.queue.push_back(next);
                    }
                }
            }
        }
    }

    /// Returns `true` iff `idx` was visited in the current primary epoch.
    #[must_use]
    pub(crate) fn is_marked(&self, idx: usize) -> bool {
        self.stamps.get(idx).copied() == Some(self.epoch)
    }

    /// Marks every vertex reachable from `start` over `adj` in the auxiliary epoch buffer.
    pub(crate) fn mark_reachable_aux(&mut self, adj: &[SmallVec<[usize; 4]>], start: usize) {
        self.ensure_capacity(adj.len());
        self.next_aux_epoch();
        if let Some(s) = self.aux_stamps.get_mut(start) {
            *s = self.aux_epoch;
        } else {
            return;
        }
        if adj.get(start).is_none_or(SmallVec::is_empty) {
            return;
        }
        self.queue.clear();
        self.queue.push_back(start);
        while let Some(u) = self.queue.pop_front() {
            if let Some(neighbors) = adj.get(u) {
                for &next in neighbors {
                    if let Some(stamp) = self.aux_stamps.get_mut(next)
                        && *stamp != self.aux_epoch
                    {
                        *stamp = self.aux_epoch;
                        self.queue.push_back(next);
                    }
                }
            }
        }
    }

    /// Returns `true` iff `idx` was visited in the current auxiliary epoch.
    #[must_use]
    pub(crate) fn is_aux_marked(&self, idx: usize) -> bool {
        self.aux_stamps.get(idx).copied() == Some(self.aux_epoch)
    }

    /// Incrementally extends the current auxiliary epoch reachability set from `start` without
    /// advancing `aux_epoch` (amortized `O(V + E)` along chains of ancestors/descendants).
    pub(crate) fn extend_reachable_aux(&mut self, adj: &[SmallVec<[usize; 4]>], start: usize) {
        self.ensure_capacity(adj.len());
        if self.aux_stamps.get(start).copied() == Some(self.aux_epoch) {
            return;
        }
        if let Some(s) = self.aux_stamps.get_mut(start) {
            *s = self.aux_epoch;
        } else {
            return;
        }
        if adj.get(start).is_none_or(SmallVec::is_empty) {
            return;
        }
        self.queue.clear();
        self.queue.push_back(start);
        while let Some(u) = self.queue.pop_front() {
            if let Some(neighbors) = adj.get(u) {
                for &next in neighbors {
                    if let Some(stamp) = self.aux_stamps.get_mut(next)
                        && *stamp != self.aux_epoch
                    {
                        *stamp = self.aux_epoch;
                        self.queue.push_back(next);
                    }
                }
            }
        }
    }

    /// Marks every vertex `v != start` reachable from `start` over `adj` via a directed path of
    /// length `>= 2` in the primary epoch buffer (`is_marked(v)` is `true` iff `dist(start, v) >= 2`).
    pub(crate) fn mark_len_ge_2(&mut self, adj: &[SmallVec<[usize; 4]>], start: usize) {
        self.ensure_capacity(adj.len());
        let (e1, e2) = self.next_epoch_pair();
        mark_len_ge_2_into(&mut self.stamps, &mut self.queue, e1, e2, adj, start);
    }

    /// Updates the primary distance-`>=2` reachability buffer from `prev_anchor` to `start`
    /// (with no graph mutations since `prev_anchor` was computed).
    ///
    /// Probes outward from `start` without entering `S(prev_anchor)`. Whenever `start` reaches
    /// `prev_anchor` at distance `>= 2` (for ANY hop count `2, 3, 4, ...` or branching/diamond
    /// DAG), extends the existing epoch monotonically in `O(|new vertices| + |new edges|)` and
    /// returns [`LenGe2Update::ExtendedPrev`]. Otherwise finishes the exact BFS into the probe
    /// epoch with zero wasted work and returns [`LenGe2Update::Recomputed`].
    pub(crate) fn update_len_ge_2(
        &mut self,
        adj: &[SmallVec<[usize; 4]>],
        prev_anchor: usize,
        start: usize,
    ) -> LenGe2Update {
        self.ensure_capacity(adj.len());
        let mut buffers = LenGe2ProbeBuffers {
            queue: &mut self.queue,
            probe_d1: &mut self.probe_d1,
            probe_ge2: &mut self.probe_ge2,
            hit_e2_d1: &mut self.hit_e2_d1,
            hit_e2_ge2: &mut self.hit_e2_ge2,
        };
        update_len_ge_2_into(
            &mut self.stamps,
            &mut self.epoch,
            &mut buffers,
            adj,
            prev_anchor,
            start,
        )
    }

    /// Marks every vertex `v != start` reachable from `start` over `adj` via a directed path of
    /// length `>= 2` in the auxiliary epoch buffer (`is_aux_marked(v)` is `true` iff length `>= 2`).
    pub(crate) fn mark_len_ge_2_aux(&mut self, adj: &[SmallVec<[usize; 4]>], start: usize) {
        self.ensure_capacity(adj.len());
        let (e1, e2) = self.next_aux_epoch_pair();
        mark_len_ge_2_into(&mut self.aux_stamps, &mut self.queue, e1, e2, adj, start);
    }

    /// Auxiliary-buffer counterpart to [`Self::update_len_ge_2`].
    pub(crate) fn update_len_ge_2_aux(
        &mut self,
        adj: &[SmallVec<[usize; 4]>],
        prev_anchor: usize,
        start: usize,
    ) -> LenGe2Update {
        self.ensure_capacity(adj.len());
        let mut buffers = LenGe2ProbeBuffers {
            queue: &mut self.queue,
            probe_d1: &mut self.probe_d1,
            probe_ge2: &mut self.probe_ge2,
            hit_e2_d1: &mut self.hit_e2_d1,
            hit_e2_ge2: &mut self.hit_e2_ge2,
        };
        update_len_ge_2_into(
            &mut self.aux_stamps,
            &mut self.aux_epoch,
            &mut buffers,
            adj,
            prev_anchor,
            start,
        )
    }

    /// Starts a fresh primary marking epoch for caller-driven membership deduplication (e.g.,
    /// incremental DAG level propagation in Pass 3).
    pub(crate) fn begin_marks(&mut self, n: usize) {
        self.ensure_capacity(n);
        self.next_epoch();
    }

    /// Marks `idx` in the current primary epoch and returns `true` iff it was previously unmarked.
    pub(crate) fn try_mark(&mut self, idx: usize) -> bool {
        if let Some(slot) = self.stamps.get_mut(idx)
            && *slot != self.epoch
        {
            *slot = self.epoch;
            return true;
        }
        false
    }

    /// Single multi-source, level-pruned reachability query checking whether ANY directed path of
    /// length `>= 1` connects two distinct vertices in `members` in a DAG whose `levels` satisfy
    /// `levels[u] < levels[v]` for every edge `u -> v`.
    pub(crate) fn has_inter_member_path_bounded(
        &mut self,
        out_adj: &[SmallVec<[usize; 4]>],
        levels: &[u32],
        members: &[GraphIdx],
        min_lvl: u32,
        max_lvl: u32,
    ) -> bool {
        self.ensure_capacity(out_adj.len());
        self.next_aux_epoch();
        self.next_epoch();
        self.queue.clear();

        let mut any_target = false;
        for &m in members {
            let Ok(m_i) = usize::try_from(m.0) else {
                continue;
            };
            let Some(&lvl) = levels.get(m_i) else {
                continue;
            };
            if lvl > min_lvl
                && let Some(slot) = self.aux_stamps.get_mut(m_i)
            {
                *slot = self.aux_epoch;
                any_target = true;
            }
            if lvl < max_lvl
                && out_adj.get(m_i).is_some_and(|nbrs| !nbrs.is_empty())
                && let Some(slot) = self.stamps.get_mut(m_i)
                && *slot != self.epoch
            {
                *slot = self.epoch;
                self.queue.push_back(m_i);
            }
        }
        if !any_target || self.queue.is_empty() {
            return false;
        }

        while let Some(u) = self.queue.pop_front() {
            if let Some(nbrs) = out_adj.get(u) {
                for &v in nbrs {
                    let Some(&v_lvl) = levels.get(v) else {
                        continue;
                    };
                    if v_lvl > max_lvl {
                        continue;
                    }
                    if self.aux_stamps.get(v).copied() == Some(self.aux_epoch) {
                        return true;
                    }
                    if v_lvl < max_lvl
                        && let Some(stamp) = self.stamps.get_mut(v)
                        && *stamp != self.epoch
                    {
                        *stamp = self.epoch;
                        self.queue.push_back(v);
                    }
                }
            }
        }
        false
    }

    /// Zero-allocation reachability query checking whether `start` can reach ANY target in
    /// `targets` (ignoring `start` itself) over `adj`.
    #[cfg(test)]
    pub(crate) fn can_reach_any_other(
        &mut self,
        adj: &[SmallVec<[usize; 4]>],
        start: usize,
        targets: &[u32],
    ) -> bool {
        if start >= adj.len() {
            return true;
        }
        if adj.get(start).is_none_or(SmallVec::is_empty) {
            return false;
        }
        self.ensure_capacity(adj.len());
        self.next_aux_epoch();
        let mut any_target = false;
        for &t in targets {
            if let Ok(t_i) = usize::try_from(t)
                && t_i != start
                && let Some(slot) = self.aux_stamps.get_mut(t_i)
            {
                *slot = self.aux_epoch;
                any_target = true;
            }
        }
        if !any_target {
            return false;
        }
        self.next_epoch();
        self.queue.clear();
        if let Some(s) = self.stamps.get_mut(start) {
            *s = self.epoch;
        }
        self.queue.push_back(start);
        while let Some(u) = self.queue.pop_front() {
            if let Some(nbrs) = adj.get(u) {
                for &v in nbrs {
                    if self.aux_stamps.get(v).copied() == Some(self.aux_epoch) {
                        return true;
                    }
                    if let Some(stamp) = self.stamps.get_mut(v)
                        && *stamp != self.epoch
                    {
                        *stamp = self.epoch;
                        self.queue.push_back(v);
                    }
                }
            }
        }
        false
    }

    /// Level-pruned zero-allocation reachability query checking whether `start` can reach ANY
    /// target `t != start` in `targets` over an acyclic `adj` whose strict topological levels
    /// satisfy `levels[u] < levels[v]` for every edge `u -> v`.
    ///
    /// Returns `false` in `O(|targets|)` with zero BFS whenever `levels[start] >= max_{t != start} levels[t]`.
    pub(crate) fn can_reach_any_other_leveled(
        &mut self,
        adj: &[SmallVec<[usize; 4]>],
        levels: &[u32],
        start: usize,
        targets: &[u32],
    ) -> bool {
        if start >= adj.len() {
            return true;
        }
        let Some(&start_lvl) = levels.get(start) else {
            return true;
        };
        if adj.get(start).is_none_or(SmallVec::is_empty) {
            return false;
        }

        let mut max_target_lvl = 0u32;
        let mut any_higher = false;
        for &t in targets {
            if let Ok(t_i) = usize::try_from(t)
                && t_i != start
                && let Some(&t_lvl) = levels.get(t_i)
                && t_lvl > start_lvl
            {
                max_target_lvl = max_target_lvl.max(t_lvl);
                any_higher = true;
            }
        }
        if !any_higher {
            return false;
        }

        self.ensure_capacity(adj.len());
        self.next_aux_epoch();
        for &t in targets {
            if let Ok(t_i) = usize::try_from(t)
                && t_i != start
                && levels.get(t_i).is_some_and(|&lvl| lvl > start_lvl)
                && let Some(slot) = self.aux_stamps.get_mut(t_i)
            {
                *slot = self.aux_epoch;
            }
        }
        self.next_epoch();
        self.queue.clear();
        if let Some(s) = self.stamps.get_mut(start) {
            *s = self.epoch;
        }
        self.queue.push_back(start);
        while let Some(u) = self.queue.pop_front() {
            if let Some(nbrs) = adj.get(u) {
                for &v in nbrs {
                    let Some(&v_lvl) = levels.get(v) else {
                        continue;
                    };
                    if v_lvl > max_target_lvl {
                        continue;
                    }
                    if self.aux_stamps.get(v).copied() == Some(self.aux_epoch) {
                        return true;
                    }
                    if v_lvl < max_target_lvl
                        && let Some(stamp) = self.stamps.get_mut(v)
                        && *stamp != self.epoch
                    {
                        *stamp = self.epoch;
                        self.queue.push_back(v);
                    }
                }
            }
        }
        false
    }

    /// Zero-allocation check whether ANY active `OnchainWrite` vertex lies strictly on a directed
    /// path between `start` and `end`.
    #[cfg(test)]
    pub(crate) fn has_intervening_write(
        &mut self,
        arena: &FlowDagArena,
        out_adj: &[SmallVec<[usize; 4]>],
        in_adj: &[SmallVec<[usize; 4]>],
        start: usize,
        end: usize,
    ) -> bool {
        let n = arena.node_count();
        if start == end || start >= n || end >= n {
            return false;
        }
        if out_adj.get(start).is_none_or(SmallVec::is_empty)
            || in_adj.get(end).is_none_or(SmallVec::is_empty)
        {
            return false;
        }
        self.ensure_capacity(n);
        self.next_epoch();
        self.queue.clear();
        if let Some(s) = self.stamps.get_mut(start) {
            *s = self.epoch;
        }
        self.queue.push_back(start);
        while let Some(u) = self.queue.pop_front() {
            if let Some(nbrs) = out_adj.get(u) {
                for &v in nbrs {
                    if let Some(stamp) = self.stamps.get_mut(v)
                        && *stamp != self.epoch
                    {
                        *stamp = self.epoch;
                        self.queue.push_back(v);
                    }
                }
            }
        }
        if self.stamps.get(end).copied() != Some(self.epoch) {
            return false;
        }

        self.next_aux_epoch();
        self.queue.clear();
        if let Some(s) = self.aux_stamps.get_mut(end) {
            *s = self.aux_epoch;
        }
        self.queue.push_back(end);
        while let Some(u) = self.queue.pop_front() {
            if let Some(preds) = in_adj.get(u) {
                for &p in preds {
                    if let Some(stamp) = self.aux_stamps.get_mut(p)
                        && *stamp != self.aux_epoch
                    {
                        *stamp = self.aux_epoch;
                        if p != start
                            && p != end
                            && self.stamps.get(p).copied() == Some(self.epoch)
                            && arena
                                .vertices
                                .get(p)
                                .is_some_and(|v| v.is_active() && v.is_onchain_write())
                        {
                            return true;
                        }
                        self.queue.push_back(p);
                    }
                }
            }
        }
        false
    }

    fn ensure_capacity(&mut self, n: usize) {
        if self.stamps.len() < n {
            self.stamps.resize(n, 0);
        }
        if self.aux_stamps.len() < n {
            self.aux_stamps.resize(n, 0);
        }
    }

    fn next_epoch(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.stamps.fill(0);
            self.epoch = 1;
        }
    }

    fn next_aux_epoch(&mut self) {
        self.aux_epoch = self.aux_epoch.wrapping_add(1);
        if self.aux_epoch == 0 {
            self.aux_stamps.fill(0);
            self.aux_epoch = 1;
        }
    }

    fn next_epoch_pair(&mut self) -> (u32, u32) {
        if self.epoch >= u32::MAX - 2 {
            self.stamps.fill(0);
            self.epoch = 0;
        }
        let e1 = self.epoch.saturating_add(1);
        let e2 = e1.saturating_add(1);
        self.epoch = e2;
        (e1, e2)
    }

    fn next_aux_epoch_pair(&mut self) -> (u32, u32) {
        if self.aux_epoch >= u32::MAX - 2 {
            self.aux_stamps.fill(0);
            self.aux_epoch = 0;
        }
        let e1 = self.aux_epoch.saturating_add(1);
        let e2 = e1.saturating_add(1);
        self.aux_epoch = e2;
        (e1, e2)
    }
}

fn mark_len_ge_2_into(
    stamps: &mut [u32],
    queue: &mut VecDeque<usize>,
    e1: u32,
    e2: u32,
    adj: &[SmallVec<[usize; 4]>],
    start: usize,
) {
    if let Some(s) = stamps.get_mut(start) {
        *s = e1;
    } else {
        return;
    }
    let Some(first_hop) = adj.get(start) else {
        return;
    };
    if first_hop.is_empty() {
        return;
    }
    queue.clear();
    for &first in first_hop {
        if first == start {
            continue;
        }
        if let Some(slot) = stamps.get_mut(first)
            && *slot != e1
        {
            *slot = e1;
            queue.push_back(first);
        }
    }
    drain_len_ge_2_queue(stamps, queue, e1, e2, adj, start);
}

struct LenGe2ProbeBuffers<'a> {
    queue: &'a mut VecDeque<usize>,
    probe_d1: &'a mut Vec<usize>,
    probe_ge2: &'a mut Vec<usize>,
    hit_e2_d1: &'a mut Vec<usize>,
    hit_e2_ge2: &'a mut Vec<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrevProbeHit {
    Missed,
    Dist1,
    DistGe2,
}

fn update_len_ge_2_into(
    stamps: &mut [u32],
    epoch: &mut u32,
    buf: &mut LenGe2ProbeBuffers<'_>,
    adj: &[SmallVec<[usize; 4]>],
    prev_anchor: usize,
    start: usize,
) -> LenGe2Update {
    let e2 = *epoch;
    let e1 = e2.saturating_sub(1);
    let can_probe = (2..u32::MAX - 4).contains(&e2)
        && start != prev_anchor
        && start < adj.len()
        && prev_anchor < adj.len()
        && stamps.get(start).is_some_and(|&s| s != e1 && s != e2);
    if !can_probe {
        if *epoch >= u32::MAX - 2 {
            stamps.fill(0);
            *epoch = 0;
        }
        let next_e1 = epoch.saturating_add(1);
        let next_e2 = next_e1.saturating_add(1);
        *epoch = next_e2;
        mark_len_ge_2_into(stamps, buf.queue, next_e1, next_e2, adj, start);
        return LenGe2Update::Recomputed;
    }

    let p1 = e2.saturating_add(1);
    let p2 = p1.saturating_add(1);
    let Some(first_hop) = adj.get(start) else {
        *epoch = p2;
        if let Some(s) = stamps.get_mut(start) {
            *s = p1;
        }
        return LenGe2Update::Recomputed;
    };
    if first_hop.is_empty() {
        *epoch = p2;
        if let Some(s) = stamps.get_mut(start) {
            *s = p1;
        }
        return LenGe2Update::Recomputed;
    }

    let prev_hit =
        probe_len_ge_2_outside_prev(stamps, buf, adj, first_hop, prev_anchor, start, e2, p1, p2);

    if prev_hit == PrevProbeHit::DistGe2 {
        commit_len_ge_2_extension(stamps, buf, adj, prev_anchor, start, e1, e2);
        return LenGe2Update::ExtendedPrev;
    }

    finish_len_ge_2_recompute(stamps, buf, adj, prev_anchor, start, prev_hit, p1, p2);
    *epoch = p2;
    LenGe2Update::Recomputed
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal epoch-stamped probe helper avoiding extra wrapper allocations"
)]
fn probe_len_ge_2_outside_prev(
    stamps: &mut [u32],
    buf: &mut LenGe2ProbeBuffers<'_>,
    adj: &[SmallVec<[usize; 4]>],
    first_hop: &[usize],
    prev_anchor: usize,
    start: usize,
    e2: u32,
    p1: u32,
    p2: u32,
) -> PrevProbeHit {
    buf.queue.clear();
    buf.probe_d1.clear();
    buf.probe_ge2.clear();
    buf.hit_e2_d1.clear();
    buf.hit_e2_ge2.clear();

    if let Some(s) = stamps.get_mut(start) {
        *s = p1;
    }
    let mut prev_hit = PrevProbeHit::Missed;

    for &first in first_hop {
        if first == start {
            continue;
        }
        if first == prev_anchor {
            prev_hit = PrevProbeHit::Dist1;
            continue;
        }
        if let Some(slot) = stamps.get_mut(first) {
            if *slot == e2 {
                buf.hit_e2_d1.push(first);
                continue;
            }
            if *slot != p1 {
                *slot = p1;
                buf.probe_d1.push(first);
                buf.queue.push_back(first);
            }
        }
    }

    while let Some(u) = buf.queue.pop_front() {
        if let Some(neighbors) = adj.get(u) {
            for &next in neighbors {
                if next == start {
                    continue;
                }
                if next == prev_anchor {
                    prev_hit = PrevProbeHit::DistGe2;
                    continue;
                }
                if let Some(slot) = stamps.get_mut(next) {
                    if *slot == p2 {
                        continue;
                    }
                    if *slot == e2 {
                        buf.hit_e2_ge2.push(next);
                        continue;
                    }
                    let was_p1 = *slot == p1;
                    *slot = p2;
                    buf.probe_ge2.push(next);
                    if !was_p1 {
                        buf.queue.push_back(next);
                    }
                }
            }
        }
    }
    prev_hit
}

fn commit_len_ge_2_extension(
    stamps: &mut [u32],
    buf: &LenGe2ProbeBuffers<'_>,
    adj: &[SmallVec<[usize; 4]>],
    prev_anchor: usize,
    start: usize,
    e1: u32,
    e2: u32,
) {
    if let Some(slot) = stamps.get_mut(start) {
        *slot = e1;
    }
    for &v in buf.probe_d1.iter() {
        if let Some(slot) = stamps.get_mut(v) {
            *slot = e1;
        }
    }
    for &v in buf.probe_ge2.iter() {
        if let Some(slot) = stamps.get_mut(v) {
            *slot = e2;
        }
    }
    if let Some(slot) = stamps.get_mut(prev_anchor) {
        *slot = e2;
    }
    if let Some(prev_nbrs) = adj.get(prev_anchor) {
        for &u in prev_nbrs {
            if u != start
                && let Some(slot) = stamps.get_mut(u)
            {
                *slot = e2;
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal fallback completion helper sharing probe buffers"
)]
fn finish_len_ge_2_recompute(
    stamps: &mut [u32],
    buf: &mut LenGe2ProbeBuffers<'_>,
    adj: &[SmallVec<[usize; 4]>],
    prev_anchor: usize,
    start: usize,
    prev_hit: PrevProbeHit,
    p1: u32,
    p2: u32,
) {
    for &v in buf.hit_e2_ge2.iter() {
        if let Some(slot) = stamps.get_mut(v)
            && *slot != p2
        {
            *slot = p2;
            buf.queue.push_back(v);
        }
    }
    for &v in buf.hit_e2_d1.iter() {
        if let Some(slot) = stamps.get_mut(v)
            && *slot != p2
            && *slot != p1
        {
            *slot = p1;
            buf.queue.push_back(v);
        }
    }
    if prev_hit == PrevProbeHit::Dist1
        && let Some(slot) = stamps.get_mut(prev_anchor)
        && *slot != p2
        && *slot != p1
    {
        *slot = p1;
        buf.queue.push_back(prev_anchor);
    }
    drain_len_ge_2_queue(stamps, buf.queue, p1, p2, adj, start);
}

fn drain_len_ge_2_queue(
    stamps: &mut [u32],
    queue: &mut VecDeque<usize>,
    e1: u32,
    e2: u32,
    adj: &[SmallVec<[usize; 4]>],
    start: usize,
) {
    while let Some(u) = queue.pop_front() {
        if let Some(neighbors) = adj.get(u) {
            for &next in neighbors {
                if next == start {
                    continue;
                }
                if let Some(slot) = stamps.get_mut(next) {
                    if *slot == e2 {
                        continue;
                    }
                    let was_dist1 = *slot == e1;
                    *slot = e2;
                    if !was_dist1 {
                        queue.push_back(next);
                    }
                }
            }
        }
    }
}

/// Zero-clone BFS reachability mask from `start`.
fn reachable_mask(adj: &[SmallVec<[usize; 4]>], start: usize) -> Vec<bool> {
    let n = adj.len();
    let mut visited = vec![false; n];
    if let Some(v) = visited.get_mut(start) {
        *v = true;
    } else {
        return visited;
    }
    let mut queue = VecDeque::new();
    queue.push_back(start);
    while let Some(u) = queue.pop_front() {
        if let Some(neighbors) = adj.get(u) {
            for &next in neighbors {
                if let Some(vis) = visited.get_mut(next)
                    && !*vis
                {
                    *vis = true;
                    queue.push_back(next);
                }
            }
        }
    }
    visited
}

/// Iterative Tarjan SCC cycle extraction returning the minimal canonical cycle path (zero recursion
/// stack overflow on 5,000+ node graphs!).
fn extract_minimal_cycle(adj: &[SmallVec<[u32; 4]>]) -> Vec<GraphIdx> {
    let n = adj.len();
    let mut index_counter: u32 = 0;
    let mut disc = vec![None::<u32>; n];
    let mut low = vec![0u32; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut sccs: Vec<Vec<u32>> = Vec::new();

    for start in 0..n {
        if disc.get(start).copied().flatten().is_some() {
            continue;
        }
        // Iterative DFS frame: (node_idx, next_neighbor_pos)
        let mut call_stack: Vec<(usize, usize)> = vec![(start, 0)];
        while let Some((u, next_pos)) = call_stack.last_mut() {
            let u_val = *u;
            if *next_pos == 0 && disc.get(u_val).copied().flatten().is_none() {
                if let Some(d) = disc.get_mut(u_val) {
                    *d = Some(index_counter);
                }
                if let Some(l) = low.get_mut(u_val) {
                    *l = index_counter;
                }
                index_counter = index_counter.saturating_add(1);
                tarjan_stack.push(u_val);
                if let Some(flag) = on_stack.get_mut(u_val) {
                    *flag = true;
                }
            }

            let neighbor_opt = adj.get(u_val).and_then(|list| list.get(*next_pos).copied());

            if let Some(v_u32) = neighbor_opt {
                *next_pos = next_pos.saturating_add(1);
                let Ok(v) = usize::try_from(v_u32) else {
                    continue;
                };
                if disc.get(v).copied().flatten().is_none() {
                    call_stack.push((v, 0));
                } else if on_stack.get(v).copied().unwrap_or(false)
                    && let Some(v_disc) = disc.get(v).copied().flatten()
                    && let Some(u_low) = low.get_mut(u_val)
                {
                    *u_low = (*u_low).min(v_disc);
                }
            } else {
                // Finished all neighbors of u_val.
                let u_low_val = low.get(u_val).copied().unwrap_or(0);
                let u_disc_val = disc.get(u_val).copied().flatten().unwrap_or(0);
                if u_low_val == u_disc_val {
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        if let Some(flag) = on_stack.get_mut(w) {
                            *flag = false;
                        }
                        if let Ok(w_u32) = u32::try_from(w) {
                            comp.push(w_u32);
                        }
                        if w == u_val {
                            break;
                        }
                    }
                    let has_self_loop = comp.len() == 1
                        && comp.first().is_some_and(|&only| {
                            usize::try_from(only)
                                .ok()
                                .and_then(|idx| adj.get(idx))
                                .is_some_and(|nbrs| nbrs.contains(&only))
                        });
                    if comp.len() > 1 || has_self_loop {
                        comp.sort_unstable();
                        sccs.push(comp);
                    }
                }
                let _ = call_stack.pop();
                if let Some((parent, _)) = call_stack.last()
                    && let Some(p_low) = low.get_mut(*parent)
                {
                    *p_low = (*p_low).min(u_low_val);
                }
            }
        }
    }

    sccs.sort();
    sccs.into_iter()
        .next()
        .unwrap_or_default()
        .into_iter()
        .map(GraphIdx)
        .collect()
}

const fn lending_payload(protocol: ProtocolId, asset: AssetId, amount: u128) -> FlowNodePayload {
    FlowNodePayload::LendingAction {
        protocol,
        market: B256::ZERO,
        asset,
        amount,
    }
}

/// Decodes a numeric `u128` amount from `IrOp::ConstLiteral::canonical_bytes`.
///
/// Matches `hpm-hcl`'s canonical encoding verbatim:
/// - `Uint256`: tag `2` + 32-byte big-endian `U256` (33 bytes);
/// - `Quantity`: tag `11` + UTF-8 `AssetId` + `:` + 32-byte big-endian `U256`;
/// - Fallback: pure ASCII decimal string for synthetic direct-IR tests.
fn decode_const_literal_u128(canonical_bytes: &[u8]) -> Option<u128> {
    if canonical_bytes.first() == Some(&2)
        && canonical_bytes.len() == 33
        && let Some(slice) = canonical_bytes.get(1..33)
    {
        return u128::try_from(U256::from_be_slice(slice)).ok();
    }
    if canonical_bytes.first() == Some(&11)
        && canonical_bytes.len() >= 34
        && let Some(colon_idx) = canonical_bytes.len().checked_sub(33)
        && canonical_bytes.get(colon_idx) == Some(&b':')
        && let Some(slice) = canonical_bytes.get(colon_idx.saturating_add(1)..)
        && slice.len() == 32
    {
        return u128::try_from(U256::from_be_slice(slice)).ok();
    }
    if !canonical_bytes.is_empty() && canonical_bytes.iter().all(u8::is_ascii_digit) {
        return core::str::from_utf8(canonical_bytes)
            .ok()
            .and_then(|s| s.parse::<u128>().ok());
    }
    None
}

/// Resolves the primary numeric input amount for an `IrNode` from constant SSA literals.
fn resolve_ir_input_amount(
    ir: &IrNode,
    const_amounts: &BTreeMap<hpm_execution_ir::ValueId, u128>,
) -> Option<u128> {
    ir.inputs
        .iter()
        .find_map(|val_id| const_amounts.get(val_id).copied())
}

mod borrow_cap_guard_abi {
    use super::sol;

    sol! {
        struct CodehashCheck {
            address target;
            bytes32 expectedHash;
        }
        struct BeaconCodehashCheck {
            address proxy;
            bytes32 expectedProxyHash;
            bytes4 beaconLookupSelector;
            address expectedBeacon;
            bytes32 expectedBeaconHash;
            bytes32 expectedImplHash;
        }
        struct DiamondFacetCheck {
            address diamond;
            bytes4 selector;
            bytes32 expectedFacetHash;
        }
        struct BalanceFloorCheck {
            address token;
            address account;
            uint256 minPostBal;
        }
        struct MaxSpendCheck {
            address token;
            address account;
            uint256 preBalance;
            uint256 maxSpend;
        }
        struct BalanceDeltaCheck {
            address token;
            address account;
            uint256 preBalance;
            uint256 minIncrease;
            uint256 maxDecrease;
        }
        struct ZeroAllowanceCheck {
            address token;
            address owner;
            address spender;
        }
        struct AaveHealthCheck {
            address pool;
            address account;
            uint256 minHealthFactor;
            uint256 maxTotalDebtBase;
        }
        struct CompoundLiquidityCheck {
            address comptroller;
            address account;
            uint256 minLiquidity;
            uint256 maxShortfall;
        }
        struct DebtTokenCapCheck {
            address debtToken;
            address account;
            uint256 maxDebtBalance;
        }
        struct PostConditionBundle {
            uint256 deadline;
            CodehashCheck[] codeChecks;
            BeaconCodehashCheck[] beaconChecks;
            DiamondFacetCheck[] diamondChecks;
            BalanceFloorCheck[] balanceFloors;
            MaxSpendCheck[] maxSpends;
            BalanceDeltaCheck[] balanceDeltas;
            ZeroAllowanceCheck[] zeroAllowances;
            AaveHealthCheck[] aaveHealthChecks;
            CompoundLiquidityCheck[] compoundLiquidityChecks;
            DebtTokenCapCheck[] debtTokenCaps;
        }
        function assertPostConditions(PostConditionBundle bundle) external view;
        function assertLendingInvariants(
            AaveHealthCheck[] aaveChecks,
            CompoundLiquidityCheck[] compoundChecks,
            DebtTokenCapCheck[] debtCaps
        ) external view;
    }
}

fn decode_guard_debt_token_caps(
    idx: GraphIdx,
    guard_calldata: &[u8],
) -> Result<Vec<borrow_cap_guard_abi::DebtTokenCapCheck>, FlowGraphError> {
    let prefix = guard_calldata.get(0..4).ok_or_else(|| {
        FlowGraphError::BorrowCapGuardVerificationFailed {
            node: idx,
            detail: "guard calldata shorter than 4-byte selector".to_owned(),
        }
    })?;
    let selector = [
        prefix.first().copied().unwrap_or(0),
        prefix.get(1).copied().unwrap_or(0),
        prefix.get(2).copied().unwrap_or(0),
        prefix.get(3).copied().unwrap_or(0),
    ];
    match selector {
        borrow_cap_guard_abi::assertPostConditionsCall::SELECTOR => {
            let decoded = borrow_cap_guard_abi::assertPostConditionsCall::abi_decode(guard_calldata)
                .map_err(|err| FlowGraphError::BorrowCapGuardVerificationFailed {
                    node: idx,
                    detail: format!("invalid assertPostConditions ABI calldata: {err}"),
                })?;
            if decoded.bundle.deadline.is_zero() {
                return Err(FlowGraphError::BorrowCapGuardVerificationFailed {
                    node: idx,
                    detail: "assertPostConditions bundle has zero deadline".to_owned(),
                });
            }
            Ok(decoded.bundle.debtTokenCaps)
        }
        borrow_cap_guard_abi::assertLendingInvariantsCall::SELECTOR => {
            let decoded =
                borrow_cap_guard_abi::assertLendingInvariantsCall::abi_decode(guard_calldata)
                    .map_err(|err| FlowGraphError::BorrowCapGuardVerificationFailed {
                        node: idx,
                        detail: format!("invalid assertLendingInvariants ABI calldata: {err}"),
                    })?;
            Ok(decoded.debtCaps)
        }
        _ => Err(FlowGraphError::BorrowCapGuardVerificationFailed {
            node: idx,
            detail: "guard calldata selector is neither assertPostConditions nor assertLendingInvariants"
                .to_owned(),
        }),
    }
}

/// Verifies lowered `HpmPostConditionGuard` calldata against `commitment` before clearing
/// `BorrowCapEnforcement::PendingOnchainGuard` (`M7`).
///
/// Recomputes `PostConditionCommitment::compute_checks_digest(guard_calldata)`, ABI-decodes
/// `assertPostConditions` or `assertLendingInvariants`, and requires a non-vacuous matching
/// `DebtTokenCapCheck` (`debtToken == expected_debt_token`, `account == expected_account`,
/// `maxDebtBalance < U256::MAX`, and `maxDebtBalance <= cap_bound`).
///
/// # Errors
///
/// Returns [`FlowGraphError::InvalidNode`] if `idx` does not exist or is not a
/// `BorrowCapAssertion`, or [`FlowGraphError::BorrowCapGuardVerificationFailed`] on any
/// commitment mismatch, ABI decode failure, unresolved cap/token, or missing matching debt cap.
pub fn mark_borrow_cap_enforced_by_guard(
    arena: &mut FlowDagArena,
    idx: GraphIdx,
    expected_debt_token: Address,
    expected_account: Address,
    commitment: &PostConditionCommitment,
    guard_calldata: &[u8],
) -> Result<(), FlowGraphError> {
    if expected_debt_token.is_zero()
        || expected_account.is_zero()
        || commitment.guard_address.is_zero()
        || commitment.checks_digest.is_zero()
        || commitment.health_check_count == 0
    {
        return Err(FlowGraphError::BorrowCapGuardVerificationFailed {
            node: idx,
            detail: "debt token, account, guard address, checks_digest, and health_check_count must be non-zero"
                .to_owned(),
        });
    }
    let computed_digest = PostConditionCommitment::compute_checks_digest(guard_calldata);
    if computed_digest != commitment.checks_digest {
        return Err(FlowGraphError::BorrowCapGuardVerificationFailed {
            node: idx,
            detail: format!(
                "guard calldata digest {computed_digest} disagrees with PostConditionCommitment::checks_digest {}",
                commitment.checks_digest
            ),
        });
    }

    let len = arena.node_count();
    let vertex = arena
        .get(idx)
        .ok_or(FlowGraphError::InvalidNode(idx, len))?;
    let FlowNodePayload::BorrowCapAssertion {
        asset, cap_bound, ..
    } = vertex.payload
    else {
        return Err(FlowGraphError::InvalidNode(idx, len));
    };

    let cap = cap_bound.ok_or_else(|| FlowGraphError::BorrowCapGuardVerificationFailed {
        node: idx,
        detail: "symbolic borrow-cap assertion lacks a concrete resolved cap_bound".to_owned(),
    })?;
    let vertex_account = vertex.custody.as_ref().map_or(vertex.sender, |c| c.owner);
    if !vertex_account.is_zero() && expected_account != vertex_account {
        return Err(FlowGraphError::BorrowCapGuardVerificationFailed {
            node: idx,
            detail: format!(
                "expected_account {expected_account} does not match vertex account {vertex_account}"
            ),
        });
    }
    if let Some(a) = asset
        && let AssetKind::Erc20(tok_addr) = a.kind
        && expected_debt_token != tok_addr
    {
        return Err(FlowGraphError::BorrowCapGuardVerificationFailed {
            node: idx,
            detail: format!(
                "expected_debt_token {expected_debt_token} disagrees with assertion debt asset {tok_addr}"
            ),
        });
    }

    let debt_caps = decode_guard_debt_token_caps(idx, guard_calldata)?;
    let cap_u256 = U256::from(cap);
    let matched_max_debt = debt_caps
        .iter()
        .find(|c| {
            c.debtToken == expected_debt_token
                && c.account == expected_account
                && c.maxDebtBalance < U256::MAX
                && c.maxDebtBalance <= cap_u256
        })
        .and_then(|c| u128::try_from(c.maxDebtBalance).ok());
    let Some(max_debt_raw) = matched_max_debt else {
        return Err(FlowGraphError::BorrowCapGuardVerificationFailed {
            node: idx,
            detail: format!(
                "guard calldata lacks a non-vacuous DebtTokenCapCheck for (debt_token={expected_debt_token}, account={expected_account}, maxDebtBalance<={cap})"
            ),
        });
    };

    if let Some(v_mut) = arena.get_mut(idx)
        && let FlowNodePayload::BorrowCapAssertion { enforcement, .. } = &mut v_mut.payload
    {
        *enforcement = BorrowCapEnforcement::EnforcedByGuard {
            guard_address: commitment.guard_address,
            checks_digest: commitment.checks_digest,
            debt_token: expected_debt_token,
            account: expected_account,
            max_debt_raw,
        };
    }
    Ok(())
}

/// Resolves an input SSA value's typed [`AssetId`] from `graph.values()`, if present.
fn resolve_ir_input_asset(graph: &ActionGraph, ir: &IrNode) -> Option<AssetId> {
    ir.inputs.iter().find_map(|&val_id| {
        let val = graph.get_value(val_id)?;
        match val.ty {
            hpm_execution_ir::IrType::Quantity { asset }
            | hpm_execution_ir::IrType::Debt { asset } => Some(asset),
            _ => None,
        }
    })
}

/// Deterministically encodes an `OffchainRead`'s input arguments / SSA `ValueId`s so Pass 1
/// `pool_offchain_reads` only coalesces reads with identical arguments (never aliasing distinct
/// calls such as `balanceOf(A)` vs `balanceOf(B)`).
fn encode_offchain_read_args(graph: &ActionGraph, ir: &IrNode) -> Bytes {
    if ir.inputs.is_empty() {
        return Bytes::new();
    }
    let mut buf = Vec::with_capacity(ir.inputs.len().saturating_mul(16));
    let count = u32::try_from(ir.inputs.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&count.to_le_bytes());
    for &val_id in &ir.inputs {
        let const_bytes = graph
            .get_value(val_id)
            .and_then(|v| graph.get_node(v.producer))
            .and_then(|node| match &node.op {
                IrOp::ConstLiteral { canonical_bytes } => Some(canonical_bytes.as_slice()),
                _ => None,
            });
        if let Some(bytes) = const_bytes {
            buf.push(0x01);
            let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(bytes);
        } else {
            buf.push(0x02);
            buf.extend_from_slice(&val_id.0.to_le_bytes());
        }
    }
    Bytes::from(buf)
}

/// Maps an `IrOp` into its corresponding `(FlowNodeKind, FlowNodePayload)`.
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive single-dispatch mapping across all IrOp variants"
)]
fn map_ir_op(
    graph: &ActionGraph,
    ir: &IrNode,
    const_amounts: &BTreeMap<hpm_execution_ir::ValueId, u128>,
) -> (FlowNodeKind, FlowNodePayload) {
    let native = AssetId::native(ir.chain);
    let resolved_amt = resolve_ir_input_amount(ir, const_amounts);
    match &ir.op {
        IrOp::CheckedMath { builtin } if builtin == "assert_borrow_cap" => (
            FlowNodeKind::Assert,
            FlowNodePayload::BorrowCapAssertion {
                asset: resolve_ir_input_asset(graph, ir),
                cap_bound: resolved_amt,
                enforcement: BorrowCapEnforcement::PendingOnchainGuard,
            },
        ),
        IrOp::ConstLiteral { .. } | IrOp::ParamHole { .. } | IrOp::CheckedMath { .. } => {
            (FlowNodeKind::CompilePure, FlowNodePayload::Generic)
        }
        IrOp::OffchainRead {
            target, selector, ..
        } => {
            let snapshot_id = match ir.availability {
                Availability::Snapshot(id) => id.0,
                _ => ir
                    .provenance
                    .required_snapshots()
                    .first()
                    .map_or(B256::ZERO, |sid| sid.0),
            };
            (
                FlowNodeKind::OffchainRead,
                FlowNodePayload::OffchainRead {
                    snapshot_id,
                    target: *target,
                    selector: *selector,
                    encoded_args: encode_offchain_read_args(graph, ir),
                },
            )
        }
        IrOp::Deposit {
            protocol, pool_id, ..
        } => (
            FlowNodeKind::Deposit,
            FlowNodePayload::LendingAction {
                protocol: *protocol,
                market: pool_id.unwrap_or(B256::ZERO),
                asset: resolve_ir_input_asset(graph, ir).unwrap_or(native),
                amount: resolved_amt.unwrap_or(0),
            },
        ),
        IrOp::Update {
            protocol,
            target,
            pool_id,
        } => (
            FlowNodeKind::Update,
            FlowNodePayload::PositionUpdate {
                protocol: *protocol,
                target: *target,
                pool_id: *pool_id,
            },
        ),
        IrOp::ContractCall { .. } => (FlowNodeKind::Update, FlowNodePayload::Generic),
        IrOp::Withdraw { protocol, .. } => (
            FlowNodeKind::Withdraw,
            lending_payload(
                *protocol,
                resolve_ir_input_asset(graph, ir).unwrap_or(native),
                resolved_amt.unwrap_or(0),
            ),
        ),
        IrOp::Swap {
            asset_in,
            asset_out,
            max_slippage_bps,
            min_amount_out,
        } => (
            FlowNodeKind::ConvexSwap,
            FlowNodePayload::SwapLeg {
                asset_in: *asset_in,
                asset_out: *asset_out,
                amount_in: resolved_amt.unwrap_or(0),
                expected_out: 0,
                min_amount_out: min_amount_out
                    .and_then(|v| u128::try_from(v).ok())
                    .unwrap_or(0),
                exact_min_amount_out: *min_amount_out,
                max_slippage_bps: *max_slippage_bps,
                isolated_gas_units: 140_000,
            },
        ),
        IrOp::Claim { protocol, gauge } => (
            FlowNodeKind::Claim,
            FlowNodePayload::GaugeClaim {
                protocol: *protocol,
                gauge: *gauge,
                reward_asset: native,
            },
        ),
        IrOp::Borrow {
            protocol, asset, ..
        } => (
            FlowNodeKind::Borrow,
            lending_payload(*protocol, *asset, resolved_amt.unwrap_or(0)),
        ),
        IrOp::Repay {
            protocol, asset, ..
        } => (
            FlowNodeKind::Repay,
            lending_payload(*protocol, *asset, resolved_amt.unwrap_or(0)),
        ),
        IrOp::Bridge {
            protocol,
            dest_chain,
            asset_in,
            asset_out,
        } => map_bridge_op(
            ir.chain,
            *protocol,
            *dest_chain,
            *asset_in,
            *asset_out,
            resolved_amt,
        ),
        IrOp::Assert { .. } => (FlowNodeKind::Assert, FlowNodePayload::Generic),
    }
}

fn map_bridge_op(
    source_chain: Chain,
    protocol: ProtocolId,
    dest_chain: Chain,
    asset_in: AssetId,
    asset_out: AssetId,
    resolved_amt: Option<u128>,
) -> (FlowNodeKind, FlowNodePayload) {
    let (amount, amount_resolution) = match resolved_amt {
        Some(a) if a > 0 => (a, AmountResolution::Resolved),
        _ => (0, AmountResolution::Unresolved),
    };
    (
        FlowNodeKind::Bridge,
        FlowNodePayload::BridgeLeg {
            protocol,
            source_chain,
            dest_chain,
            asset_family: format!("{asset_in}->{asset_out}"),
            asset_in,
            asset_out,
            amount,
            amount_resolution,
            min_dest_amount: 0,
            expected_p50_secs: 45,
            expected_p95_secs: 180,
            intermediate_yield: IntermediateYieldRequirement::None,
        },
    )
}

/// Maps an `hpm_execution_ir::IrNode` into an arena [`FlowVertex`], preserving per-action
/// `execution_target`, compiler-assigned `batch_id`, and the full order-independent
/// [`hpm_domain::AvailabilityProvenance`] boundary union (`FC-07` / Blocker #2).
fn lift_ir_node(
    graph: &ActionGraph,
    ir: &IrNode,
    const_amounts: &BTreeMap<hpm_execution_ir::ValueId, u128>,
    default_target: ExecutionTarget,
    sender: Address,
    executor: Address,
) -> FlowVertex {
    let target = ir.execution_target.unwrap_or(default_target);
    let (kind, payload) = map_ir_op(graph, ir, const_amounts);
    let makina_lock = MakinaLockStatus::Unlocked;
    let in_tx_avail = match ir.availability {
        Availability::InTx(b) => Some(b),
        _ => None,
    };
    let batch_id = ir.batch_id.or(ir.provenance.in_tx_batch).or(in_tx_avail);
    // ActionGraph::push_node merges the primary availability into provenance
    // and normalizes it. Its read-only nodes already carry the full sorted union.
    let required_boundaries = SmallVec::from_slice(ir.provenance.required_boundaries());

    let produced_boundary = ir.produced_boundary.or_else(|| {
        if matches!(ir.op, IrOp::Bridge { .. }) {
            ir.outputs
                .iter()
                .find_map(|&val_id| match graph.get_value(val_id)?.availability {
                    Availability::AfterReceipt(bid) => Some(bid),
                    _ => None,
                })
        } else {
            None
        }
    });

    let pool_id = match &ir.op {
        IrOp::Deposit { pool_id, .. } | IrOp::Update { pool_id, .. } => *pool_id,
        _ => None,
    };

    let min_amount_out = match &ir.op {
        IrOp::Swap {
            asset_out,
            min_amount_out: Some(min_out),
            ..
        } => Some(TokenAmountDto {
            asset: *asset_out,
            amount_raw: format!("{min_out}"),
            display: format!("min_out {min_out}"),
        }),
        _ => None,
    };

    FlowVertex {
        idx: GraphIdx(ir.id.0),
        label: ir.label.clone(),
        kind,
        chain: ir.chain,
        position_id: None,
        pool_id,
        target,
        sender,
        executor,
        wave: 0,
        batch_id,
        bundle_id: None,
        produced_boundary,
        required_boundaries,
        stage: ir.stage,
        availability: ir.availability,
        state: NodeStateDto::Ready,
        custody: ir.custody.clone(),
        resources: SmallVec::from_slice(&ir.resources),
        entitlements: SmallVec::from_slice(&ir.entitlements),
        token_in: SmallVec::new(),
        token_out: SmallVec::new(),
        min_amount_out,
        makina_lock,
        pre_async_safety: PreAsyncSafetyFlags::default(),
        payload,
        source_span: ir.source_span,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_reconciliation_uses_the_last_observation_in_desired_order() {
        let want = |id: &str, target: u64| DesiredPositionSpec {
            position_id: PositionId::new(id).expect("position"),
            chain: Chain::Base,
            protocol: ProtocolId::Weth,
            asset: AssetId::native(Chain::Base),
            target_amount: U256::from(target),
            hysteresis_amount: U256::ZERO,
            params_hash: B256::ZERO,
        };
        let seen = |id: &str, amount| ObservedPositionState {
            position_id: PositionId::new(id).expect("position"),
            observed_amount: amount,
            params_hash: B256::ZERO,
        };
        let desired = [
            want("held", 5),
            want("missing", 1),
            want("early", 7),
            want("blocked", 1),
            want("held", 9),
            want("late", 0),
        ];
        let balance = Known::Known(U256::from(7));
        let unavailable = Known::Unavailable(hpm_domain::UnavailableReason::RpcTimeout);
        let latest = [
            seen("early", balance.clone()),
            seen("held", balance.clone()),
            seen("blocked", unavailable.clone()),
            seen("late", balance.clone()),
        ];
        let expected = reconcile_positions(&desired, &latest, 0);
        assert_eq!(
            expected.diffs.iter().map(|d| d.change).collect::<Vec<_>>(),
            [
                PositionChangeKind::Decrease,
                PositionChangeKind::Create,
                PositionChangeKind::NoOp,
                PositionChangeKind::Increase,
                PositionChangeKind::Destroy,
            ]
        );
        assert_eq!(expected.diagnostics.len(), 1);

        // Many updates for one ID should still need just one index entry.
        let repeated = vec![seen("held", balance.clone()); 64];
        assert_eq!(index_observations(&desired, &repeated).len(), 1);

        // Vary the gap across the switch. Preserve an early match, replace
        // matches in both directions, and accept a late first observation.
        for gap in [0, 12, 13, 64] {
            let mut observed = vec![
                seen("early", balance.clone()),
                seen("held", unavailable.clone()),
                seen("blocked", balance.clone()),
            ];
            observed.extend((0..gap).map(|i| seen(&format!("other_{i}"), Known::Known(U256::MAX))));
            observed.extend(latest.iter().skip(1).cloned());
            assert_eq!(reconcile_positions(&desired, &observed, 0), expected);
            if gap == 64 {
                assert!(index_observations(&desired, &observed).len() <= desired.len());
            }
        }
    }

    #[test]
    fn lifting_preserves_normalized_receipt_union_and_primary_boundary() {
        let mut graph = ActionGraph::new();
        let mut provenance = hpm_domain::AvailabilityProvenance::default();
        provenance
            .boundary_ids
            .extend((0..70).rev().map(BoundaryId));
        provenance.boundary_ids.push(BoundaryId(2));
        let node = IrNode {
            id: hpm_execution_ir::NodeId(0),
            label: "join".to_owned(),
            chain: Chain::Base,
            op: IrOp::Assert {
                label: "joined".to_owned(),
            },
            inputs: SmallVec::new(),
            outputs: SmallVec::new(),
            stage: Stage::Transaction,
            availability: Availability::AfterReceipt(BoundaryId(70)),
            provenance,
            execution_target: None,
            batch_id: None,
            produced_boundary: None,
            effects: hpm_domain::EffectSet::from_bits(hpm_domain::EffectSet::ASSERT),
            custody: None,
            resources: SmallVec::new(),
            entitlements: SmallVec::new(),
            source_span: None,
        };
        assert!(graph.push_node(node).is_ok());
        let arena = FlowDagArena::from_action_graph(
            &graph,
            ExecutionTarget::Weiroll,
            Address::ZERO,
            Address::ZERO,
        )
        .expect("lift");
        let expected: Vec<_> = (0..=70).map(BoundaryId).collect();
        assert_eq!(
            arena
                .get(GraphIdx(0))
                .expect("join")
                .required_boundaries
                .as_slice(),
            expected.as_slice()
        );
    }

    #[test]
    fn flow_vertex_inline_footprint_is_compact() {
        let size = size_of::<FlowVertex>();
        assert!(
            size <= 704,
            "FlowVertex inline size regressed to {size} bytes (expected <= 704 bytes)"
        );
    }

    #[test]
    fn has_path_len_ge_2_forward_and_backward_agree_on_all_edge_cases() {
        // DAG: 0 -> 1 (direct), 0 -> 2 -> 3, 0 -> 3 (direct + len 2), 0 -> 4, 0 -> 5, 4 -> 5
        // Node 0 has high out-degree (5) while node 3 has in-degree 2 (triggers backward BFS),
        // and node 1 has in-degree 1 (triggers backward BFS and skips direct length-1 edge).
        let n = 6;
        let edges = [
            (0usize, 1usize),
            (0, 2),
            (2, 3),
            (0, 3),
            (0, 4),
            (0, 5),
            (4, 5),
        ];
        let mut out_adj: Vec<SmallVec<[usize; 4]>> = vec![SmallVec::new(); n];
        let mut in_adj: Vec<SmallVec<[usize; 4]>> = vec![SmallVec::new(); n];
        for (u, v) in edges {
            if let Some(o) = out_adj.get_mut(u) {
                o.push(v);
            }
            if let Some(i) = in_adj.get_mut(v) {
                i.push(u);
            }
        }

        let mut scratch = ReachabilityScratch::with_nodes(n);
        assert!(
            !scratch.has_path_len_ge_2(&out_adj, &in_adj, 0, 1),
            "direct length-1 edge 0 -> 1 must not report length >= 2"
        );
        assert!(
            !scratch.has_path_len_ge_2(&out_adj, &in_adj, 1, 0),
            "reverse of direct edge 0 -> 1 has no path"
        );
        assert!(
            scratch.has_path_len_ge_2(&out_adj, &in_adj, 0, 3),
            "0 -> 2 -> 3 must report length >= 2 even when direct edge 0 -> 3 also exists"
        );
        assert!(
            !scratch.has_path_len_ge_2(&out_adj, &in_adj, 3, 0),
            "node 0 has 0 in-degree; must short-circuit false"
        );
        assert!(
            scratch.has_path_len_ge_2(&out_adj, &in_adj, 0, 5),
            "0 -> 4 -> 5 must report length >= 2 alongside direct edge 0 -> 5"
        );
        assert!(
            !scratch.has_path_len_ge_2(&out_adj, &in_adj, 2, 5),
            "disconnected pair 2 -> 5 must report false"
        );
    }

    fn test_vertex(
        label: &str,
        sender: Address,
        resources: SmallVec<[ResourceAccess; 0]>,
    ) -> FlowVertex {
        FlowVertex {
            idx: GraphIdx(0),
            label: label.to_owned(),
            kind: FlowNodeKind::Update,
            chain: Chain::Base,
            position_id: None,
            pool_id: None,
            target: ExecutionTarget::Weiroll,
            sender,
            executor: Address::with_last_byte(0xEE),
            wave: 0,
            batch_id: Some(BatchId(0)),
            bundle_id: None,
            produced_boundary: None,
            required_boundaries: SmallVec::new(),
            stage: Stage::Transaction,
            availability: Availability::InTx(BatchId(0)),
            state: NodeStateDto::Ready,
            custody: None,
            resources,
            entitlements: SmallVec::new(),
            token_in: SmallVec::new(),
            token_out: SmallVec::new(),
            min_amount_out: None,
            makina_lock: MakinaLockStatus::Unlocked,
            pre_async_safety: PreAsyncSafetyFlags::default(),
            payload: FlowNodePayload::Generic,
            source_span: None,
        }
    }

    #[test]
    fn topo_order_verified_matches_kahn_on_small_graphs_and_corrupted_edges() {
        // All ordered pairs of edges, including parallel edges, self-loops,
        // two-node cycles and two distinct invalid handles to check error order.
        let edge = |from, to| FlowGraphEdge {
            from: GraphIdx(from),
            to: GraphIdx(to),
            kind: DependencyKind::ResourceOrder,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        };
        for n in 0..=3 {
            let mut arena = FlowDagArena::new();
            for _ in 0..n {
                arena
                    .push_vertex(test_vertex("v", Address::ZERO, SmallVec::new()))
                    .expect("vertex");
            }
            assert_eq!(arena.topo_order_verified(), arena.topo_order_kahn());
            let endpoints: Vec<_> = (0..n + 2)
                .flat_map(|u| (0..n + 2).map(move |v| (u, v)))
                .collect();
            for &(a, b) in &endpoints {
                for &(c, d) in &endpoints {
                    arena.edges = vec![edge(a, b), edge(c, d)];
                    assert_eq!(
                        arena.topo_order_verified(),
                        arena.topo_order_kahn(),
                        "n={n}, {a}->{b}, {c}->{d}"
                    );
                }
            }
        }
    }

    fn unranked_pass4d_reference(arena: &mut FlowDagArena) -> Vec<GraphIdx> {
        use hpm_execution_ir::{AccessMode, ResourceKey};

        let initial_topo = arena.topo_order_verified().expect("initial topo");
        let mut ref_rank = vec![usize::MAX; arena.node_count()];
        for (r, &idx) in initial_topo.iter().enumerate() {
            if let Ok(i) = usize::try_from(idx.0)
                && let Some(slot) = ref_rank.get_mut(i)
            {
                *slot = r;
            }
        }
        let mut ref_out = arena.build_out_adjacency();
        let mut ref_in = arena.build_in_adjacency();
        let mut ref_scratch = ReachabilityScratch::with_nodes(arena.node_count());
        let mut ref_writers: BTreeMap<(u16, ResourceKey), Vec<GraphIdx>> = BTreeMap::new();
        for v in arena.vertices() {
            for res in &v.resources {
                if res.mode == AccessMode::Write {
                    ref_writers
                        .entry((v.wave, res.key))
                        .or_default()
                        .push(v.idx);
                }
            }
        }
        for (_k, mut list) in ref_writers {
            list.sort_unstable();
            list.dedup();
            list.sort_by_key(|idx| {
                let r = usize::try_from(idx.0)
                    .ok()
                    .and_then(|i| ref_rank.get(i).copied())
                    .unwrap_or(usize::MAX);
                (r, *idx)
            });
            for pair in list.windows(2) {
                if let [prev, next] = *pair
                    && let (Ok(pi), Ok(ni)) = (usize::try_from(prev.0), usize::try_from(next.0))
                    && !ref_scratch.has_path_bidir(&ref_out, &ref_in, ni, pi)
                    && !ref_scratch.has_path_bidir(&ref_out, &ref_in, pi, ni)
                {
                    assert!(
                        arena
                            .push_edge(FlowGraphEdge {
                                from: prev,
                                to: next,
                                kind: DependencyKind::ResourceOrder,
                                asset: None,
                                amount_raw: None,
                                base_value_raw: None,
                            })
                            .is_ok()
                    );
                    if let Some(o) = ref_out.get_mut(pi) {
                        o.push(ni);
                    }
                    if let Some(i) = ref_in.get_mut(ni) {
                        i.push(pi);
                    }
                }
            }
        }
        arena.deduplicate_edges();
        arena.topo_order_verified().expect("ref topo")
    }

    #[test]
    fn has_path_bidir_ranked_handles_self_bounds_unranked_and_adjacent_ranks() {
        // Graph: 0 -> 1 -> 2, 0 -> 3 -> 4, 2 -> 4 (plus direct edge 1 -> 2, non-edge 1 -> 3).
        let n = 5;
        let edges = [(0usize, 1usize), (1, 2), (0, 3), (3, 4), (2, 4)];
        let mut out_adj: Vec<SmallVec<[usize; 4]>> = vec![SmallVec::new(); n];
        let mut in_adj: Vec<SmallVec<[usize; 4]>> = vec![SmallVec::new(); n];
        for (u, v) in edges {
            if let Some(o) = out_adj.get_mut(u) {
                o.push(v);
            }
            if let Some(i) = in_adj.get_mut(v) {
                i.push(u);
            }
        }
        let topo_rank = [0usize, 1, 2, 3, 4];
        let mut scratch = ReachabilityScratch::with_nodes(n);

        // (a) src == dst (including out-of-bounds, identical to has_path_bidir)
        assert!(scratch.has_path_bidir_ranked(&out_adj, &in_adj, &topo_rank, 2, 2));
        assert!(scratch.has_path_bidir_ranked(&out_adj, &in_adj, &topo_rank, 99, 99));
        assert!(!scratch.has_path_bidir_ranked(&out_adj, &in_adj, &topo_rank, 0, 99));
        assert!(!scratch.has_path_bidir_ranked(&out_adj, &in_adj, &topo_rank, 99, 0));

        // Short topo_rank falls back cleanly to unranked has_path_bidir
        let short_rank = [0usize, 1];
        assert!(scratch.has_path_bidir_ranked(&out_adj, &in_adj, &short_rank, 0, 4));
        assert!(!scratch.has_path_bidir_ranked(&out_adj, &in_adj, &short_rank, 4, 0));

        // Endpoint usize::MAX falls back cleanly
        let partial_endpoint = [usize::MAX, 1, 2, 3, usize::MAX];
        assert!(scratch.has_path_bidir_ranked(&out_adj, &in_adj, &partial_endpoint, 0, 4));
        assert!(!scratch.has_path_bidir_ranked(&out_adj, &in_adj, &partial_endpoint, 3, 2));

        // Intermediate usize::MAX is never silently skipped, even when src_rank + 1 == dst_rank
        // 0 (rank 0) -> 1 (unranked) -> 2 (rank 1)
        let partial_mid = [0usize, usize::MAX, 1, 2, 3];
        assert!(
            scratch.has_path_bidir_ranked(&out_adj, &in_adj, &partial_mid, 0, 2),
            "unranked intermediate node must still be explored when src_rank + 1 == dst_rank"
        );
        // Multi-hop path through unranked node 1: 0 (rank 0) -> 1 (unranked) -> 2 (rank 1) -> 4 (rank 3)
        assert!(scratch.has_path_bidir_ranked(&out_adj, &in_adj, &partial_mid, 0, 4));

        // (b) src_rank + 1 == dst_rank direct edge vs non-edge, without bumping epoch
        let epoch_before = scratch.epoch;
        assert!(scratch.has_path_bidir_ranked(&out_adj, &in_adj, &topo_rank, 1, 2));
        assert!(!scratch.has_path_bidir_ranked(&out_adj, &in_adj, &topo_rank, 2, 3));
        assert!(!scratch.has_path_bidir_ranked(&out_adj, &in_adj, &topo_rank, 4, 0));
        assert_eq!(
            scratch.epoch, epoch_before,
            "adjacent-rank direct checks and reverse-rank rejects must not bump BFS epoch"
        );
    }

    #[test]
    fn has_path_bidir_ranked_matches_unranked_oracle_on_random_dags() {
        let mut state: u64 = 0x5eed_cafe_1234_9876;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for trial in 0..48usize {
            let n = 2 + (trial % 28);
            // Generate a random permutation as the topological order so node indices are scrambled
            let mut order: Vec<usize> = (0..n).collect();
            for i in (1..n).rev() {
                let j =
                    usize::try_from(next_u64() % u64::try_from(i + 1).unwrap_or(1)).unwrap_or(0);
                order.swap(i, j);
            }
            let mut topo_rank = vec![usize::MAX; n];
            for (rank, &node) in order.iter().enumerate() {
                if let Some(slot) = topo_rank.get_mut(node) {
                    *slot = rank;
                }
            }

            let density_pct = 10 + (trial % 5) * 15;
            let mut out_adj: Vec<SmallVec<[usize; 4]>> = vec![SmallVec::new(); n];
            let mut in_adj: Vec<SmallVec<[usize; 4]>> = vec![SmallVec::new(); n];
            for r_u in 0..n {
                for r_v in (r_u + 1)..n {
                    let roll = usize::try_from(next_u64() % 100).unwrap_or(0);
                    if roll < density_pct
                        && let (Some(&u), Some(&v)) = (order.get(r_u), order.get(r_v))
                    {
                        if let Some(o) = out_adj.get_mut(u) {
                            o.push(v);
                        }
                        if let Some(i) = in_adj.get_mut(v) {
                            i.push(u);
                        }
                    }
                }
            }

            let mut scratch = ReachabilityScratch::with_nodes(n);
            for src in 0..n {
                for dst in 0..n {
                    let expected = scratch.has_path_bidir(&out_adj, &in_adj, src, dst);
                    let actual =
                        scratch.has_path_bidir_ranked(&out_adj, &in_adj, &topo_rank, src, dst);
                    assert_eq!(
                        actual,
                        expected,
                        "mismatch on trial={trial}, n={n}, src={src} (rank {:?}), dst={dst} (rank {:?})",
                        topo_rank.get(src),
                        topo_rank.get(dst)
                    );
                }
            }
        }
    }

    #[test]
    fn deduplicate_edges_matches_first_seen_reference_after_ordered_prefixes() {
        let edge = |from, to| FlowGraphEdge {
            from: GraphIdx(from),
            to: GraphIdx(to),
            kind: DependencyKind::TokenFlow,
            asset: Some(AssetId::native(Chain::Base)),
            amount_raw: Some(100),
            base_value_raw: Some(1),
        };
        let ordered = [edge(0, 1), edge(0, 2), edge(1, 2), edge(0, 3)];
        let tails = [
            edge(2, 3),
            edge(0, 1),
            edge(0, 3),
            FlowGraphEdge {
                base_value_raw: Some(99),
                ..edge(0, 3)
            },
            FlowGraphEdge {
                kind: DependencyKind::RuntimeBinding,
                ..edge(0, 3)
            },
            FlowGraphEdge {
                asset: None,
                ..edge(0, 3)
            },
            FlowGraphEdge {
                amount_raw: Some(200),
                ..edge(0, 3)
            },
        ];
        let mut arena = FlowDagArena::new();
        for i in 0..4 {
            arena
                .push_vertex(test_vertex(
                    &format!("v{i}"),
                    Address::ZERO,
                    SmallVec::new(),
                ))
                .expect("test vertex");
        }
        for len in 0..=ordered.len() {
            for tail in std::iter::once(None).chain(tails.iter().map(Some)) {
                arena.edges_mut().clear();
                for edge in ordered.iter().take(len).chain(tail) {
                    arena.push_edge(edge.clone()).expect("valid test endpoints");
                }
                let mut seen = std::collections::HashSet::new();
                let mut expected = arena.edges().to_vec();
                expected.retain(|e| seen.insert((e.from, e.to, e.kind, e.asset, e.amount_raw)));

                arena.deduplicate_edges();
                assert_eq!(
                    arena.edges(),
                    expected,
                    "prefix length {len}, tail {tail:?}"
                );
            }
        }
    }

    #[test]
    fn deduplicate_edges_preserves_exact_first_seen_order() {
        let mut arena = FlowDagArena::with_capacity(4, 16);
        for i in 0..4u32 {
            assert!(
                arena
                    .push_vertex(test_vertex(
                        &format!("v{i}"),
                        Address::ZERO,
                        SmallVec::new()
                    ))
                    .is_ok()
            );
        }

        let eth = AssetId::native(Chain::Base);
        let mk_e = |from: u32,
                    to: u32,
                    kind: DependencyKind,
                    asset: Option<AssetId>,
                    amount_raw: Option<u128>,
                    base_value_raw: Option<u128>| FlowGraphEdge {
            from: GraphIdx(from),
            to: GraphIdx(to),
            kind,
            asset,
            amount_raw,
            base_value_raw,
        };

        let raw_edges = [
            mk_e(2, 3, DependencyKind::ResourceOrder, None, None, Some(10)),
            mk_e(
                0,
                1,
                DependencyKind::TokenFlow,
                Some(eth),
                Some(100),
                Some(1),
            ),
            mk_e(2, 3, DependencyKind::ResourceOrder, None, None, Some(99)),
            mk_e(
                0,
                1,
                DependencyKind::RuntimeBinding,
                Some(eth),
                Some(100),
                Some(2),
            ),
            mk_e(
                0,
                1,
                DependencyKind::TokenFlow,
                Some(eth),
                Some(200),
                Some(3),
            ),
            mk_e(
                0,
                1,
                DependencyKind::TokenFlow,
                Some(eth),
                Some(100),
                Some(4),
            ),
            mk_e(1, 2, DependencyKind::SnapshotGuard, None, None, None),
            mk_e(1, 2, DependencyKind::SnapshotGuard, None, None, Some(77)),
        ];
        for edge in raw_edges {
            assert!(arena.push_edge(edge).is_ok());
        }

        arena.deduplicate_edges();
        let kept: Vec<_> = arena
            .edges()
            .iter()
            .map(|e| (e.from.0, e.to.0, e.kind, e.amount_raw, e.base_value_raw))
            .collect();
        assert_eq!(
            kept,
            vec![
                (2, 3, DependencyKind::ResourceOrder, None, Some(10)),
                (0, 1, DependencyKind::TokenFlow, Some(100), Some(1)),
                (0, 1, DependencyKind::RuntimeBinding, Some(100), Some(2)),
                (0, 1, DependencyKind::TokenFlow, Some(200), Some(3)),
                (1, 2, DependencyKind::SnapshotGuard, None, None),
            ]
        );
    }

    #[test]
    fn pass4_overlapping_completed_lanes_match_unranked_reference() {
        use hpm_execution_ir::{AccessMode, ResourceKey};

        let mut arena = FlowDagArena::new();
        // Lanes 0 and 1 are complete chains with no path between them.
        // Lane 2 reuses a transitive path in each and must connect the two.
        // Lane 3 needs paths involving both tagged and untagged vertices.
        let lanes: &[&[u8]] = &[
            &[0, 2, 2],
            &[0],
            &[0, 2],
            &[1, 2],
            &[1],
            &[1, 2, 3],
            &[3],
            &[3],
        ];
        for keys in lanes {
            let resources = keys
                .iter()
                .map(|&id| ResourceAccess {
                    key: ResourceKey::NonceDomain {
                        chain: Chain::Base,
                        sender: Address::with_last_byte(id),
                    },
                    mode: AccessMode::Write,
                })
                .collect();
            arena
                .push_vertex(test_vertex("update", Address::ZERO, resources))
                .expect("vertex");
        }

        let mut expected = arena.clone();
        let expected_topo = unranked_pass4d_reference(&mut expected);
        let config = crate::passes::FlowPlannerConfig::new(AssetId::native(Chain::Base));
        let mut acc = crate::passes::OptimizationAccumulator::default();
        let actual_topo =
            crate::passes::serialization::run_pass4_serialization(&mut arena, &config, &mut acc)
                .expect("pass4");
        assert_eq!(actual_topo, expected_topo);
        assert_eq!(arena.edges(), expected.edges());
    }

    #[test]
    fn pass4_multilane_diamond_with_overlapping_lanes_matches_unranked_reference() {
        use hpm_execution_ir::{AccessMode, ResourceKey};

        let sender_a = Address::with_last_byte(0x0A);
        let sender_b = Address::with_last_byte(0x0B);
        let key_a = ResourceKey::NonceDomain {
            chain: Chain::Base,
            sender: sender_a,
        };
        let key_b = ResourceKey::NonceDomain {
            chain: Chain::Base,
            sender: sender_b,
        };
        let key_allow = ResourceKey::Allowance {
            chain: Chain::Base,
            owner: sender_a,
            token: Address::with_last_byte(0xCC),
            spender: Address::with_last_byte(0xDD),
        };
        let push_dep = |arena: &mut FlowDagArena, from: GraphIdx, to: GraphIdx| {
            assert!(
                arena
                    .push_edge(FlowGraphEdge {
                        from,
                        to,
                        kind: DependencyKind::RuntimeBinding,
                        asset: None,
                        amount_raw: None,
                        base_value_raw: None,
                    })
                    .is_ok()
            );
        };

        // Diamond: root -> {w0..w11} -> sink -> dn0..dn7 with overlapping lanes & duplicate keys.
        let mut arena = FlowDagArena::with_capacity(32, 64);
        let root = arena
            .push_vertex(test_vertex("root", sender_a, SmallVec::new()))
            .unwrap_or(GraphIdx(0));
        let patterns: [&[ResourceKey]; 12] = [
            &[key_a, key_a, key_allow],
            &[key_b],
            &[key_a, key_b],
            &[key_allow],
            &[key_a],
            &[key_b, key_allow, key_b],
            &[key_a, key_allow],
            &[key_b],
            &[key_a, key_b],
            &[key_allow],
            &[key_a],
            &[key_b, key_allow],
        ];
        let mut writers = Vec::new();
        for (i, keys) in patterns.iter().enumerate() {
            let resources = keys
                .iter()
                .map(|&key| ResourceAccess {
                    key,
                    mode: AccessMode::Write,
                })
                .collect();
            let w = arena
                .push_vertex(test_vertex(&format!("w{i}"), sender_a, resources))
                .unwrap_or(GraphIdx(0));
            push_dep(&mut arena, root, w);
            writers.push(w);
        }
        if let (Some(&w1), Some(&w4)) = (writers.get(1), writers.get(4)) {
            push_dep(&mut arena, w1, w4);
        }
        let sink = arena
            .push_vertex(test_vertex("sink", sender_a, SmallVec::new()))
            .unwrap_or(GraphIdx(0));
        for &w in &writers {
            push_dep(&mut arena, w, sink);
        }
        let mut prev_dn = sink;
        for i in 0..8 {
            let dn = arena
                .push_vertex(test_vertex(&format!("dn{i}"), sender_a, SmallVec::new()))
                .unwrap_or(GraphIdx(0));
            push_dep(&mut arena, prev_dn, dn);
            prev_dn = dn;
        }

        let mut expected_arena = arena.clone();
        let expected_topo = unranked_pass4d_reference(&mut expected_arena);

        let config = crate::passes::FlowPlannerConfig::new(AssetId::native(Chain::Base));
        let mut acc = crate::passes::OptimizationAccumulator::default();
        let actual_topo =
            crate::passes::serialization::run_pass4_serialization(&mut arena, &config, &mut acc)
                .expect("pass4");

        assert_eq!(actual_topo, expected_topo);
        assert_eq!(arena.edges(), expected_arena.edges());
    }
}
