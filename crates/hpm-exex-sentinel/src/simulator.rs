//! Stage-2 counterfactual `evm2 1.0.0` threat simulator and deterministic 7-class trigger
//! evaluator (`SPEC-14 §2.4, §3.2, §3.4 & §5.2`, `ADR-030`).
//!
//! Provides a bounded priority simulation queue (`W9154`), `lane_id = 0` [`ProtocolRiskSignal`]
//! intake, and strictly counterfactual (`ReplayCommitMode::Discard`) execution against
//! `StateOverlayStack::replay_session` with `Version::memory_limit` (`64 MiB`) and full EVM
//! invariant checks preserved (NEVER stripping
//! `EIP3607 | BASE_FEE_CHECK | BALANCE_CHECK | BLOCK_GAS_LIMIT_CHECK`).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::{Arc, Weak};

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, Log, U256, b256};
use hashbrown::{HashMap, HashSet};
use hpm_domain::Chain;
use hpm_exex_core::{
    CanonicalStateReader, OverlayPin, ProtocolRiskKind, ProtocolRiskSignal, StateOverlayStack,
    TimelockStage,
};
use hpm_kernel::BPS_DENOMINATOR;
use hpm_sim::{
    CallFrame, CallFrameKind, ChainSimulator, CoWStateDelta, DEFAULT_SIM_MEMORY_LIMIT_BYTES,
    Evm2ReplaySession, LayeredOverlayDb, ReplayCommitMode, ReplayOptions, ReplayTxOutcome,
    ReplayTxRequest, SimAccountInfo, SimBytecode, SimError, SimStateRead,
};
use smallvec::SmallVec;

use crate::error::{SentinelError, SentinelWarning};
use crate::policy::{AdminMutationFlags, ProtectTriggers, TriggerClass};

/// Default bounded Stage-2 speculative simulation queue depth (`SPEC-14 §5.4`, `W9154`).
pub const DEFAULT_SIM_QUEUE_CAPACITY: usize = 64;

/// Default maximum `evm2` call/create frames permitted during counterfactual threat analysis.
pub const DEFAULT_SENTINEL_MAX_CALL_FRAMES: usize = 4_096;

/// Canonical ERC-20 `balanceOf(address)` 4-byte selector (`0x70a08231`).
pub const SELECTOR_ERC20_BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];

/// Canonical ERC-4626 `convertToAssets(uint256)` 4-byte selector (`0x07a2d13a`).
pub const SELECTOR_ERC4626_CONVERT_TO_ASSETS: [u8; 4] = [0x07, 0xa2, 0xd1, 0x3a];

/// Canonical ERC-20 `approve(address,uint256)` 4-byte selector (`0x095ea7b3`).
pub const SELECTOR_ERC20_APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];

/// Canonical ERC-721/1155 `setApprovalForAll(address,bool)` 4-byte selector (`0xa22cb465`).
pub const SELECTOR_SET_APPROVAL_FOR_ALL: [u8; 4] = [0xa2, 0x2c, 0xb4, 0x65];

/// Canonical EIP-1967 / Transparent / Beacon `implementation()` 4-byte selector (`0x5c60da1b`).
pub const SELECTOR_PROXY_IMPLEMENTATION: [u8; 4] = [0x5c, 0x60, 0xda, 0x1b];

/// Canonical EIP-1967 `admin()` 4-byte selector (`0xf851a440`).
pub const SELECTOR_PROXY_ADMIN: [u8; 4] = [0xf8, 0x51, 0xa4, 0x40];

/// Canonical EIP-1967 `beacon()` 4-byte selector (`0x59659e90`).
pub const SELECTOR_PROXY_BEACON: [u8; 4] = [0x59, 0x65, 0x9e, 0x90];

/// Canonical Chainlink `latestRoundData()` 4-byte selector (`0xfeaf968c`).
pub const SELECTOR_CHAINLINK_LATEST_ROUND_DATA: [u8; 4] = [0xfe, 0xaf, 0x96, 0x8c];

/// Maximum supported oracle decimal scale (`10^38` fits cleanly inside `U256`).
pub const MAX_ORACLE_FEED_DECIMALS: u8 = 38;

/// Canonical flashloan entry selectors (`Aave v3` + `ERC-3156` + `Balancer`).
const FLASHLOAN_SELECTORS: [[u8; 4]; 3] = [
    [0xab, 0x9c, 0x4b, 0x5d], // Aave flashLoan
    [0x5c, 0xff, 0xe9, 0xde], // ERC-3156 flashLoan
    [0x5c, 0x38, 0x44, 0x9e], // Balancer flashLoan
];

/// Canonical AMM swap selectors (`UniV2`, `UniV3/CLMM`, `Curve exchange`).
const SWAP_SELECTORS: [[u8; 4]; 3] = [
    [0x02, 0x2c, 0x0d, 0x9f], // UniV2 swap
    [0x12, 0x8a, 0xcb, 0x08], // UniV3 swap
    [0x3d, 0xf0, 0x21, 0x24], // Curve exchange
];

/// Canonical EIP-1967 implementation storage slot (`keccak256("eip1967.proxy.implementation") - 1`).
pub const EIP1967_IMPLEMENTATION_SLOT: B256 =
    b256!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc");

/// Canonical EIP-1967 admin storage slot (`keccak256("eip1967.proxy.admin") - 1`).
pub const EIP1967_ADMIN_SLOT: B256 =
    b256!("b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103");

/// Canonical EIP-1967 beacon storage slot (`keccak256("eip1967.proxy.beacon") - 1`).
pub const EIP1967_BEACON_SLOT: B256 =
    b256!("a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50");

const EIP1967_IMPLEMENTATION_SLOT_U256: U256 = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
const EIP1967_ADMIN_SLOT_U256: U256 = U256::from_be_bytes(EIP1967_ADMIN_SLOT.0);
const EIP1967_BEACON_SLOT_U256: U256 = U256::from_be_bytes(EIP1967_BEACON_SLOT.0);

/// Precomputed `keccak256("Paused(address)")`.
const TOPIC_PAUSED: B256 =
    b256!("62e78cea01bee320cd4e420270b5ea74000d11b0c9f74754ebdbfc544b05a258");
/// Precomputed `keccak256("DiamondCut((address,uint8,bytes4[])[],address,bytes)")`.
const TOPIC_DIAMOND_CUT: B256 =
    b256!("8faa70878671ccd212d20771b795c50af8fd3ff6cf27f4bde57e5d4de0aeb673");
/// Precomputed `keccak256("CallScheduled(bytes32,uint256,address,uint256,bytes,bytes32,uint256)")`.
const TOPIC_CALL_SCHEDULED: B256 =
    b256!("4cf4410cc57040e44862ef0f45f3dd5a5e02db8eb8add648d4b0e236f1d07dca");
/// Precomputed `keccak256("Upgraded(address)")`.
const TOPIC_UPGRADED: B256 =
    b256!("bc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b");
/// Precomputed `keccak256("BeaconUpgraded(address)")`.
const TOPIC_BEACON_UPGRADED: B256 =
    b256!("1cf3b03a6cf19fa2baba4df148e9dcabedea7f8a5c07840e207e5c089be95d3e");
/// Precomputed `keccak256("Approval(address,address,uint256)")`.
const TOPIC_APPROVAL: B256 =
    b256!("8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925");
/// Precomputed `keccak256("ApprovalForAll(address,address,bool)")`.
const TOPIC_APPROVAL_FOR_ALL: B256 =
    b256!("17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31");

/// Maximum cached probe-set entries per session/engine before bounded FIFO eviction.
///
/// Sized at `4_096` so large fleets (500–4,000+ positions) never thrash mid-sweep while keeping
/// memory strictly bounded to a few hundred KiB and clearing immediately on overlay transitions.
const MAX_PRE_PROBE_CACHE_ENTRIES: usize = 4_096;

/// Maximum deduplicated `(target, calldata)` static-view entries retained per immutable state
/// snapshot (pre-tx overlay or single post-tx state) before bounded FIFO eviction.
const MAX_STATIC_VIEW_CACHE_ENTRIES: usize = 4_096;

/// Maximum deduplicated `ProxyAndCodehash` snapshots retained per immutable state snapshot.
const MAX_PROXY_SNAPSHOT_CACHE_ENTRIES: usize = 4_096;

/// EIP-7702 3-byte delegation designator prefix (`0xef0100`).
const EIP7702_PREFIX: [u8; 3] = [0xef, 0x01, 0x00];

/// Stage-2 simulation queue priority class (`SPEC-14 §5.2 & §5.4`).
///
/// Lower discriminant values carry strictly higher priority during queue shedding (`W9154`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed three-level Stage-2 simulation queue priority ontology"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SimPriority {
    /// Highest priority: `lane_id = 0` [`ProtocolRiskSignal`] from `ExEx` #2.
    ProtocolRiskSignal = 0,
    /// Direct Stage-1 watchlist match touching a monitored position/pool/vault/oracle/proxy.
    WatchedContractHit = 1,
    /// Unknown fresh-wrapper candidate promoted by Tier-A ONNX pre-triage.
    OnnxTierAEscalated = 2,
}

impl SimPriority {
    /// Zero-based priority lane index (`0` = highest priority).
    #[must_use]
    pub const fn lane_index(self) -> usize {
        match self {
            Self::ProtocolRiskSignal => 0,
            Self::WatchedContractHit => 1,
            Self::OnnxTierAEscalated => 2,
        }
    }
}

/// Queued transaction candidate waiting for Stage-2 counterfactual `evm2` simulation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimCandidate {
    /// Candidate transaction hash.
    pub tx_hash: B256,
    /// Scheduling priority class.
    pub priority: SimPriority,
    /// Observation timestamp in Unix milliseconds.
    pub seen_at_unix_ms: u64,
    /// Raw EIP-2718 bytes (when originating from a live mempool/preconf/block feed).
    pub raw_eip2718: Bytes,
    /// Optional recovered sender override (bypasses redundant ECDSA recovery on trusted feeds).
    pub sender_override: Option<Address>,
}

/// Bounded Stage-2 simulation priority queue (`W9154`).
///
/// Sheds oldest lower-priority candidates with [`SentinelWarning::SimQueueBackpressure`] when
/// saturated so speculative mempool floods can NEVER stall `ExExEvent::FinishedHeight`.
#[derive(Clone, Debug)]
pub struct SimCandidateQueue {
    max_depth: usize,
    lanes: [VecDeque<SimCandidate>; 3],
}

impl Default for SimCandidateQueue {
    fn default() -> Self {
        Self::new(DEFAULT_SIM_QUEUE_CAPACITY)
    }
}

impl SimCandidateQueue {
    /// Creates a bounded priority queue with capacity `max_depth.max(1)`.
    #[must_use]
    pub fn new(max_depth: usize) -> Self {
        let cap = max_depth.max(1);
        Self {
            max_depth: cap,
            lanes: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
        }
    }

    /// Configured maximum queue capacity across all priority lanes.
    #[must_use]
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// Current total queued candidates across all priority lanes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lanes.iter().map(VecDeque::len).sum()
    }

    /// Returns `true` iff all priority lanes are empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Enqueues `candidate`, shedding the oldest strictly lower-priority candidate (or equal
    /// priority when inserting [`SimPriority::ProtocolRiskSignal`]) if the queue is at capacity.
    ///
    /// Returns `Some(SentinelWarning::SimQueueBackpressure)` (`W9154`) whenever any item is shed.
    pub fn enqueue(&mut self, candidate: SimCandidate) -> Option<SentinelWarning> {
        let target_lane = candidate.priority.lane_index();
        let mut warning = None;

        if self.len() >= self.max_depth {
            let shed_from = self.find_shed_lane(candidate.priority);
            if let Some(lane_idx) = shed_from {
                if let Some(lane) = self.lanes.get_mut(lane_idx)
                    && let Some(dropped) = lane.pop_front()
                {
                    warning = Some(SentinelWarning::SimQueueBackpressure {
                        dropped_tx_hash: dropped.tx_hash,
                        queue_depth: self.max_depth,
                    });
                }
            } else {
                // Queue is completely saturated with higher-priority work: shed incoming candidate.
                return Some(SentinelWarning::SimQueueBackpressure {
                    dropped_tx_hash: candidate.tx_hash,
                    queue_depth: self.len(),
                });
            }
        }

        if let Some(lane) = self.lanes.get_mut(target_lane) {
            lane.push_back(candidate);
        }
        warning
    }

    /// Pops the oldest highest-priority candidate ready for Stage-2 simulation.
    #[must_use]
    pub fn dequeue(&mut self) -> Option<SimCandidate> {
        for lane in &mut self.lanes {
            if let Some(item) = lane.pop_front() {
                return Some(item);
            }
        }
        None
    }

    /// Clears all pending candidates (e.g., on canonical block commit or chain reorg).
    pub fn clear(&mut self) {
        for lane in &mut self.lanes {
            lane.clear();
        }
    }

    fn find_shed_lane(&self, incoming: SimPriority) -> Option<usize> {
        let incoming_idx = incoming.lane_index();
        // Prefer shedding lowest priority first (2 -> 1 -> 0).
        for idx in (0..3usize).rev() {
            let is_non_empty = self.lanes.get(idx).is_some_and(|lane| !lane.is_empty());
            if !is_non_empty {
                continue;
            }
            if idx > incoming_idx
                || (idx == incoming_idx && matches!(incoming, SimPriority::ProtocolRiskSignal))
            {
                return Some(idx);
            }
        }
        None
    }
}

/// Specific structural/admin mutation observed counterfactually or via `lane_id = 0` risk signal.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed structural/admin mutation ontology covering SPEC-14 §3.2 & §5.2"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AdminMutationKind {
    /// EIP-1967 proxy implementation slot mutated or `Upgraded` event emitted.
    ProxyImplChanged,
    /// EIP-1967 beacon slot mutated or `BeaconUpgraded` event emitted.
    BeaconImplChanged,
    /// EIP-2535 `DiamondCut` facet replacement/removal detected.
    DiamondFacetCut,
    /// Protocol `Paused(address)` or critical supply/borrow cap freeze detected.
    ProtocolPaused,
    /// Governance timelock operation queued/executed (`CallScheduled` / `QueueTransaction`).
    TimelockQueued,
    /// Runtime `EXTCODEHASH` of a watched contract changed unexpectedly.
    CodehashDrift,
    /// Runtime `SELFDESTRUCT` or metamorphic bytecode detected (`E3033`).
    SelfDestruct,
    /// Unexpected EIP-7702 (`0xef0100`) EOA delegation designator written (`E3034`).
    UnexpectedEip7702,
}

impl AdminMutationKind {
    /// Required [`AdminMutationFlags`] bit authorizing this mutation to trigger protection.
    #[must_use]
    pub const fn required_flag_bit(self) -> u8 {
        match self {
            Self::ProxyImplChanged | Self::BeaconImplChanged | Self::DiamondFacetCut => {
                AdminMutationFlags::PROXY_IMPL_CHANGE
            }
            Self::ProtocolPaused => AdminMutationFlags::PAUSE_EVENT,
            Self::TimelockQueued => AdminMutationFlags::TIMELOCK_QUEUE,
            Self::CodehashDrift | Self::SelfDestruct | Self::UnexpectedEip7702 => {
                AdminMutationFlags::CODEHASH_DRIFT
            }
        }
    }
}

/// Observed AMM pool ERC-20 reserve balance before and after counterfactual execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolReserveObservation {
    /// Monitored pool contract address.
    pub pool: Address,
    /// Underlying ERC-20 token address.
    pub token: Address,
    /// Pre-tx ERC-20 token balance held by `pool`.
    pub pre_balance: U256,
    /// Post-tx counterfactual ERC-20 token balance held by `pool`.
    pub post_balance: U256,
}

/// Observed spot vs TWAP price pair for [`TriggerClass::PriceDepegBps`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriceDepegObservation {
    /// Monitored pool or oracle pair address.
    pub pool: Address,
    /// Post-tx counterfactual spot price scaled to `1e18`.
    pub spot_price_e18: U256,
    /// Reference TWAP price scaled to `1e18`.
    pub twap_price_e18: U256,
    /// Optional on-chain `STATICCALL` target returning spot price word for `GuardV2` precondition.
    pub spot_call_target: Address,
    /// Calldata for `spot_call_target` (defaults to empty if only off-chain evaluated).
    pub spot_call_data: Bytes,
    /// 0-based 32-byte word offset in `spot_call_target` return buffer.
    pub spot_word_offset: u16,
    /// Optional on-chain `STATICCALL` target returning TWAP price word for `GuardV2` precondition.
    pub twap_call_target: Address,
    /// Calldata for `twap_call_target`.
    pub twap_call_data: Bytes,
    /// 0-based 32-byte word offset in `twap_call_target` return buffer.
    pub twap_word_offset: u16,
}

/// Observed concentrated-liquidity range & inventory skew for [`TriggerClass::LpRangeCliff`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LpRangeObservation {
    /// Concentrated-liquidity pool address.
    pub pool: Address,
    /// Position lower tick bound.
    pub tick_lower: i32,
    /// Position upper tick bound.
    pub tick_upper: i32,
    /// Post-tx counterfactual pool tick.
    pub post_tick: i32,
    /// Post-tx single-sided inventory skew in basis points (`0..=10_000`).
    pub post_single_sided_skew_bps: u16,
    /// Target address for on-chain `STATICCALL` `GuardV2` precondition (e.g., pool `slot0()`).
    pub state_call_target: Address,
    /// Calldata for `state_call_target` (e.g., `slot0()` selector `0x3850c7bd`).
    pub state_call_data: Bytes,
    /// 0-based 32-byte word offset of the compared unsigned metric word.
    pub metric_word_offset: u16,
    /// Observed unsigned metric word (e.g. `sqrtPriceX96` at cliff) bound into `GuardV2`.
    pub observed_metric_word: U256,
}

/// Observed lending position health factor for [`TriggerClass::LendingHealthFactor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LendingHealthObservation {
    /// Lending pool / market address (e.g., Aave v3 `Pool`).
    pub pool: Address,
    /// Holder / borrower account address.
    pub account: Address,
    /// Pre-tx health factor in basis points (`10_000 = 1.00x`).
    pub pre_hf_bps: u32,
    /// Post-tx counterfactual health factor in basis points (`10_000 = 1.00x`).
    pub post_hf_bps: u32,
    /// Calldata for stateless `GuardV2` health-factor query (e.g., `getUserAccountData(account)`).
    pub hf_call_data: Bytes,
    /// 0-based 32-byte word offset of the health-factor `uint256` word (`5` for Aave v3).
    pub hf_word_offset: u16,
    /// Multiplier scaling basis points into the contract's raw health-factor unit (`1e14` for 1e18 HF).
    pub hf_bps_to_raw_scale: U256,
}

/// Observed ERC-4626 / vault share conversion rate for [`TriggerClass::VaultSharePriceDrop`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultShareRateObservation {
    /// Vault contract address.
    pub vault: Address,
    /// Reference share amount passed to `convertToAssets(scale_shares)`.
    pub scale_shares: U256,
    /// Pre-tx (or high-water-mark) assets out for `scale_shares`.
    pub pre_assets_out: U256,
    /// Post-tx counterfactual assets out for `scale_shares`.
    pub post_assets_out: U256,
}

/// Observed oracle answer jump, staleness, or L2 sequencer status for [`TriggerClass::OracleShock`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleShockObservation {
    /// Oracle contract address.
    pub oracle: Address,
    /// Previous normalized `1e18` price answer.
    pub old_price_e18: U256,
    /// Newly observed normalized `1e18` price answer.
    pub new_price_e18: U256,
    /// Elapsed heartbeat staleness in seconds.
    pub stale_secs: u64,
    /// `true` iff the L2 sequencer uptime feed reports operational (or on L1).
    pub sequencer_up: bool,
    /// Calldata for stateless `GuardV2` oracle query (e.g., `latestRoundData()` `0xfeaf968c`).
    pub price_call_data: Bytes,
    /// 0-based 32-byte word offset of the oracle answer word (`1` for Chainlink `latestRoundData`).
    pub price_word_offset: u16,
    /// Native decimal precision of the oracle feed answer (`8` for Chainlink USD feeds, `18` for ETH).
    pub feed_decimals: u8,
    /// Optional 0-based 32-byte word offset of `updatedAt` in the oracle query return (`Some(3)` for Chainlink).
    pub updated_at_word_offset: Option<u16>,
    /// Observed on-chain `updatedAt` Unix timestamp in seconds (binds stale-feed `GuardV2` checks).
    pub observed_updated_at_secs: Option<u64>,
}

/// Observed structural/admin mutation for [`TriggerClass::ProxyOrAdminMutation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdminMutationObservation {
    /// Affected proxy, protocol, beacon, diamond, or custody contract address.
    pub target: Address,
    /// Specific mutation classification.
    pub kind: AdminMutationKind,
    /// Expected pre-mutation runtime `EXTCODEHASH` of `target` (only when `target`'s own bytecode changed).
    pub old_codehash: Option<B256>,
    /// Observed post-mutation runtime `EXTCODEHASH` of `target`, if changed.
    pub new_codehash: Option<B256>,
    /// Mutated storage slot (e.g., EIP-1967 slot), if observed directly.
    pub storage_slot: Option<B256>,
    /// Affected 4-byte selector (e.g., `DiamondCut` or Timelock target selector).
    pub selector: Option<[u8; 4]>,
    /// Previous implementation / admin / beacon address for proxy/beacon upgrades.
    pub old_impl: Option<Address>,
    /// Newly observed implementation / admin / beacon address for proxy/beacon upgrades.
    pub new_impl: Option<Address>,
    /// Verified 4-byte getter selector exposed by `target` returning the changed implementation
    /// address in ABI word 0 (e.g., `implementation()` `0x5c60da1b`, `admin()` `0xf851a440`,
    /// `beacon()` `0x59659e90`).
    pub impl_getter_selector: Option<[u8; 4]>,
}

/// Complete deterministic observations fed into [`evaluate_triggers`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TriggerObservations {
    /// AMM pool reserve balance observations.
    pub pool_reserves: Vec<PoolReserveObservation>,
    /// Spot-vs-TWAP price divergence observations.
    pub price_depegs: Vec<PriceDepegObservation>,
    /// Concentrated-liquidity range & skew observations.
    pub lp_ranges: Vec<LpRangeObservation>,
    /// Lending health-factor observations.
    pub lending_health: Vec<LendingHealthObservation>,
    /// ERC-4626 / vault share-rate observations.
    pub vault_share_rates: Vec<VaultShareRateObservation>,
    /// Oracle jump / staleness / sequencer uptime observations.
    pub oracle_shocks: Vec<OracleShockObservation>,
    /// Structural/admin mutation observations.
    pub admin_mutations: Vec<AdminMutationObservation>,
}

/// Deterministic fired protection trigger carrying exact measured evidence and on-chain
/// `HpmPostConditionGuardV2` precondition witness parameters (`SPEC-14 §3.2 & §3.5`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed seven-trigger fired evidence ontology mirroring TriggerClass 1:1"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FiredTrigger {
    /// AMM pool reserve drained beyond `max_reserve_drain_bps`.
    PoolReserveDrain {
        /// Pool address.
        pool: Address,
        /// Drained ERC-20 token address.
        token: Address,
        /// Pre-tx reserve balance.
        pre_balance: U256,
        /// Post-tx reserve balance (`maxBalance` for `GuardV2` `Erc20BalanceAtMostCheck`).
        post_balance: U256,
        /// Exact observed drain in basis points (`0..=10_000`).
        observed_drain_bps: u16,
        /// Configured threshold in basis points.
        threshold_bps: u16,
    },
    /// Spot vs TWAP price diverged beyond `max_depeg_bps`.
    PriceDepegBps {
        /// Pool address.
        pool: Address,
        /// Post-tx spot price (`1e18`).
        spot_price_e18: U256,
        /// Reference TWAP price (`1e18`).
        twap_price_e18: U256,
        /// Exact observed divergence in basis points.
        observed_depeg_bps: u32,
        /// Configured threshold in basis points.
        threshold_bps: u16,
        /// `GuardV2` `STATICCALL` target A (spot).
        spot_call_target: Address,
        /// `GuardV2` `STATICCALL` calldata A.
        spot_call_data: Bytes,
        /// `GuardV2` word offset A.
        spot_word_offset: u16,
        /// `GuardV2` `STATICCALL` target B (TWAP).
        twap_call_target: Address,
        /// `GuardV2` `STATICCALL` calldata B.
        twap_call_data: Bytes,
        /// `GuardV2` word offset B.
        twap_word_offset: u16,
        /// Minimum absolute price spread required on-chain (`|spot - twap|`).
        min_abs_diff: U256,
    },
    /// Concentrated-liquidity range cliff or single-sided skew exceeded policy bounds.
    LpRangeCliff {
        /// Pool address.
        pool: Address,
        /// Post-tx pool tick.
        post_tick: i32,
        /// Position lower tick.
        tick_lower: i32,
        /// Position upper tick.
        tick_upper: i32,
        /// Observed single-sided skew in basis points.
        observed_skew_bps: u16,
        /// `true` iff lower bound was breached (`<=`), `false` for upper bound (`>=`).
        breached_lower: bool,
        /// `GuardV2` `STATICCALL` pool state target.
        state_call_target: Address,
        /// `GuardV2` `STATICCALL` calldata.
        state_call_data: Bytes,
        /// `GuardV2` word offset.
        metric_word_offset: u16,
        /// Observed on-chain unsigned metric word bound into `GuardV2`.
        observed_metric_word: U256,
    },
    /// Lending health factor dropped to or below `trigger_hf_bps`.
    LendingHealthFactor {
        /// Lending market address.
        pool: Address,
        /// Monitored borrower account.
        account: Address,
        /// Pre-tx health factor in basis points.
        pre_hf_bps: u32,
        /// Post-tx health factor in basis points.
        post_hf_bps: u32,
        /// Configured trigger threshold in basis points.
        trigger_hf_bps: u32,
        /// `true` iff `post_hf_bps <= critical_hf_bps`.
        is_critical: bool,
        /// `GuardV2` `STATICCALL` calldata.
        hf_call_data: Bytes,
        /// `GuardV2` word offset.
        hf_word_offset: u16,
        /// Maximum raw on-chain health-factor word bound into `GuardV2` `StaticCallUintLeCheck`.
        max_raw_hf: U256,
    },
    /// ERC-4626 / vault share conversion rate dropped beyond `max_share_drop_bps`.
    VaultSharePriceDrop {
        /// Vault address.
        vault: Address,
        /// Reference share unit.
        scale_shares: U256,
        /// Pre-tx assets out.
        pre_assets_out: U256,
        /// Post-tx assets out (`maxAssetsOut` for `GuardV2` `Erc4626ShareRateAtMostCheck`).
        post_assets_out: U256,
        /// Exact observed share-rate drop in basis points (`0..=10_000`).
        observed_drop_bps: u16,
        /// Configured threshold in basis points.
        threshold_bps: u16,
    },
    /// Oracle price jump, stale heartbeat, or L2 sequencer outage fired.
    OracleShock {
        /// Oracle contract address.
        oracle: Address,
        /// Previous `1e18` answer.
        old_price_e18: U256,
        /// Observed `1e18` answer.
        new_price_e18: U256,
        /// Observed jump in basis points.
        observed_jump_bps: u32,
        /// `true` iff price jump crossed `max_jump_bps` (binds native-decimal answer guard).
        price_jump_tripped: bool,
        /// Observed staleness in seconds.
        stale_secs: u64,
        /// `true` iff L2 sequencer uptime feed tripped.
        sequencer_down: bool,
        /// `GuardV2` `STATICCALL` calldata.
        price_call_data: Bytes,
        /// `GuardV2` word offset of the oracle answer word.
        price_word_offset: u16,
        /// Native decimal precision of the oracle feed answer (`8` for Chainlink USD feeds).
        feed_decimals: u8,
        /// Optional `GuardV2` word offset of `updatedAt` (`Some(3)` for Chainlink `latestRoundData`).
        updated_at_word_offset: Option<u16>,
        /// Maximum on-chain `updatedAt` Unix timestamp bound when stale-feed trigger fired.
        max_stale_timestamp_secs: Option<u64>,
    },
    /// Proxy/beacon/diamond upgrade, pause, timelock, codehash drift, `SELFDESTRUCT`, or EIP-7702.
    ProxyOrAdminMutation {
        /// Mutated contract or custody account.
        target: Address,
        /// Mutation kind.
        kind: AdminMutationKind,
        /// Pre-mutation codehash (binds `GuardV2` `CodehashChangedCheck` ONLY on direct bytecode mutations).
        old_codehash: Option<B256>,
        /// Post-mutation codehash, if changed.
        new_codehash: Option<B256>,
        /// Mutated storage slot, if known.
        storage_slot: Option<B256>,
        /// Previous implementation / admin / beacon address for proxy/beacon upgrades.
        old_impl: Option<Address>,
        /// Newly observed implementation / admin / beacon address for proxy/beacon upgrades.
        new_impl: Option<Address>,
        /// Verified 4-byte getter selector exposed on `target` returning the changed implementation.
        impl_getter_selector: Option<[u8; 4]>,
    },
}

impl FiredTrigger {
    /// Returns the canonical [`TriggerClass`] corresponding to this fired evidence.
    #[must_use]
    pub const fn class(&self) -> TriggerClass {
        match self {
            Self::PoolReserveDrain { .. } => TriggerClass::PoolReserveDrain,
            Self::PriceDepegBps { .. } => TriggerClass::PriceDepegBps,
            Self::LpRangeCliff { .. } => TriggerClass::LpRangeCliff,
            Self::LendingHealthFactor { .. } => TriggerClass::LendingHealthFactor,
            Self::VaultSharePriceDrop { .. } => TriggerClass::VaultSharePriceDrop,
            Self::OracleShock { .. } => TriggerClass::OracleShock,
            Self::ProxyOrAdminMutation { .. } => TriggerClass::ProxyOrAdminMutation,
        }
    }
}

/// Evaluates all 7 deterministic trigger classes against `obs` using exact zero-float,
/// zero-truncation wide integer cross-multiplication (`SPEC-14 §3.2`).
#[must_use]
pub fn evaluate_triggers(rules: &ProtectTriggers, obs: &TriggerObservations) -> Vec<FiredTrigger> {
    let mut fired = Vec::new();
    eval_pool_and_depeg_triggers(rules, obs, &mut fired);
    eval_lp_lending_and_vault_triggers(rules, obs, &mut fired);
    eval_oracle_and_admin_triggers(rules, obs, &mut fired);
    fired
}

fn eval_pool_and_depeg_triggers(
    rules: &ProtectTriggers,
    obs: &TriggerObservations,
    fired: &mut Vec<FiredTrigger>,
) {
    if let Some(rule) = rules.pool_reserve_drain {
        for item in &obs.pool_reserves {
            if !item.pre_balance.is_zero() && item.post_balance < item.pre_balance {
                let drop = item.pre_balance.saturating_sub(item.post_balance);
                if ratio_ge_bps(
                    drop,
                    item.pre_balance,
                    u32::from(rule.max_reserve_drain_bps),
                ) {
                    fired.push(FiredTrigger::PoolReserveDrain {
                        pool: item.pool,
                        token: item.token,
                        pre_balance: item.pre_balance,
                        post_balance: item.post_balance,
                        observed_drain_bps: exact_ratio_bps_u16(drop, item.pre_balance),
                        threshold_bps: rule.max_reserve_drain_bps,
                    });
                }
            }
        }
    }

    if let Some(rule) = rules.price_depeg {
        for item in &obs.price_depegs {
            if !item.twap_price_e18.is_zero() {
                let diff = item.spot_price_e18.abs_diff(item.twap_price_e18);
                if ratio_ge_bps(diff, item.twap_price_e18, u32::from(rule.max_depeg_bps)) {
                    fired.push(FiredTrigger::PriceDepegBps {
                        pool: item.pool,
                        spot_price_e18: item.spot_price_e18,
                        twap_price_e18: item.twap_price_e18,
                        observed_depeg_bps: exact_ratio_bps_u32(diff, item.twap_price_e18),
                        threshold_bps: rule.max_depeg_bps,
                        spot_call_target: item.spot_call_target,
                        spot_call_data: Bytes::clone(&item.spot_call_data),
                        spot_word_offset: item.spot_word_offset,
                        twap_call_target: item.twap_call_target,
                        twap_call_data: Bytes::clone(&item.twap_call_data),
                        twap_word_offset: item.twap_word_offset,
                        min_abs_diff: diff,
                    });
                }
            }
        }
    }
}

fn eval_lp_lending_and_vault_triggers(
    rules: &ProtectTriggers,
    obs: &TriggerObservations,
    fired: &mut Vec<FiredTrigger>,
) {
    if let Some(rule) = rules.lp_range_cliff {
        for item in &obs.lp_ranges {
            let lower_cliff = item.tick_lower.saturating_add(rule.buffer_ticks);
            let upper_cliff = item.tick_upper.saturating_sub(rule.buffer_ticks);
            let lower_breached = item.post_tick <= lower_cliff;
            let upper_breached = item.post_tick >= upper_cliff;
            let skew_breached = item.post_single_sided_skew_bps >= rule.max_skew_bps;
            if lower_breached || upper_breached || skew_breached {
                fired.push(FiredTrigger::LpRangeCliff {
                    pool: item.pool,
                    post_tick: item.post_tick,
                    tick_lower: item.tick_lower,
                    tick_upper: item.tick_upper,
                    observed_skew_bps: item.post_single_sided_skew_bps,
                    breached_lower: lower_breached,
                    state_call_target: item.state_call_target,
                    state_call_data: Bytes::clone(&item.state_call_data),
                    metric_word_offset: item.metric_word_offset,
                    observed_metric_word: item.observed_metric_word,
                });
            }
        }
    }

    if let Some(rule) = rules.lending_health {
        for item in &obs.lending_health {
            if item.post_hf_bps <= rule.trigger_hf_bps {
                let max_raw_hf =
                    U256::from(rule.trigger_hf_bps).saturating_mul(item.hf_bps_to_raw_scale);
                fired.push(FiredTrigger::LendingHealthFactor {
                    pool: item.pool,
                    account: item.account,
                    pre_hf_bps: item.pre_hf_bps,
                    post_hf_bps: item.post_hf_bps,
                    trigger_hf_bps: rule.trigger_hf_bps,
                    is_critical: item.post_hf_bps <= rule.critical_hf_bps,
                    hf_call_data: Bytes::clone(&item.hf_call_data),
                    hf_word_offset: item.hf_word_offset,
                    max_raw_hf,
                });
            }
        }
    }

    if let Some(rule) = rules.vault_share_drop {
        for item in &obs.vault_share_rates {
            if !item.pre_assets_out.is_zero() && item.post_assets_out < item.pre_assets_out {
                let drop = item.pre_assets_out.saturating_sub(item.post_assets_out);
                if ratio_ge_bps(
                    drop,
                    item.pre_assets_out,
                    u32::from(rule.max_share_drop_bps),
                ) {
                    fired.push(FiredTrigger::VaultSharePriceDrop {
                        vault: item.vault,
                        scale_shares: item.scale_shares,
                        pre_assets_out: item.pre_assets_out,
                        post_assets_out: item.post_assets_out,
                        observed_drop_bps: exact_ratio_bps_u16(drop, item.pre_assets_out),
                        threshold_bps: rule.max_share_drop_bps,
                    });
                }
            }
        }
    }
}

fn eval_oracle_and_admin_triggers(
    rules: &ProtectTriggers,
    obs: &TriggerObservations,
    fired: &mut Vec<FiredTrigger>,
) {
    if let Some(rule) = rules.oracle_shock {
        for item in &obs.oracle_shocks {
            let sequencer_down = rule.require_l2_sequencer_up && !item.sequencer_up;
            let stale_tripped = item.stale_secs > rule.max_heartbeat_secs;
            let jump_tripped = if item.old_price_e18.is_zero() {
                false
            } else {
                let diff = item.new_price_e18.abs_diff(item.old_price_e18);
                ratio_ge_bps(diff, item.old_price_e18, u32::from(rule.max_jump_bps))
            };
            if sequencer_down || stale_tripped || jump_tripped {
                let observed_jump_bps = if item.old_price_e18.is_zero() {
                    0
                } else {
                    exact_ratio_bps_u32(
                        item.new_price_e18.abs_diff(item.old_price_e18),
                        item.old_price_e18,
                    )
                };
                let max_stale_timestamp_secs = if stale_tripped {
                    item.observed_updated_at_secs
                } else {
                    None
                };
                fired.push(FiredTrigger::OracleShock {
                    oracle: item.oracle,
                    old_price_e18: item.old_price_e18,
                    new_price_e18: item.new_price_e18,
                    observed_jump_bps,
                    price_jump_tripped: jump_tripped,
                    stale_secs: item.stale_secs,
                    sequencer_down,
                    price_call_data: Bytes::clone(&item.price_call_data),
                    price_word_offset: item.price_word_offset,
                    feed_decimals: item.feed_decimals,
                    updated_at_word_offset: item.updated_at_word_offset,
                    max_stale_timestamp_secs,
                });
            }
        }
    }

    if let Some(rule) = rules.proxy_or_admin_mutation {
        for item in &obs.admin_mutations {
            if rule.flags.contains(item.kind.required_flag_bit()) {
                fired.push(FiredTrigger::ProxyOrAdminMutation {
                    target: item.target,
                    kind: item.kind,
                    old_codehash: item.old_codehash,
                    new_codehash: item.new_codehash,
                    storage_slot: item.storage_slot,
                    old_impl: item.old_impl,
                    new_impl: item.new_impl,
                    impl_getter_selector: item.impl_getter_selector,
                });
            }
        }
    }
}

/// Evaluates an incoming `lane_id = 0` [`ProtocolRiskSignal`] from `ExEx` #2 against `rules`
/// and `watched_addresses` (`SPEC-14 §5.2`).
///
/// When `watched_addresses` is non-empty, signals whose target contract is unwatched are ignored.
#[must_use]
pub fn evaluate_risk_signal(
    rules: &ProtectTriggers,
    signal: &ProtocolRiskSignal,
    watched_addresses: &HashSet<Address>,
) -> Option<FiredTrigger> {
    match &signal.kind {
        ProtocolRiskKind::OracleAnomaly { .. } => {
            eval_oracle_risk_signal(rules, &signal.kind, watched_addresses)
        }
        _ => eval_admin_risk_signal(rules, &signal.kind, watched_addresses),
    }
}

fn eval_oracle_risk_signal(
    rules: &ProtectTriggers,
    kind: &ProtocolRiskKind,
    watched_addresses: &HashSet<Address>,
) -> Option<FiredTrigger> {
    let ProtocolRiskKind::OracleAnomaly {
        oracle,
        old_answer_e18,
        new_answer_e18,
        deviation_bps,
        stale_secs,
        ..
    } = kind
    else {
        return None;
    };
    let oracle_addr = Address::from(oracle.0);
    let rule = rules.oracle_shock?;
    if !watched_addresses.is_empty() && !watched_addresses.contains(&oracle_addr) {
        return None;
    }
    let price_jump_tripped = *deviation_bps >= u32::from(rule.max_jump_bps);
    let stale_tripped = *stale_secs > rule.max_heartbeat_secs;
    if !price_jump_tripped && !stale_tripped {
        return None;
    }
    Some(FiredTrigger::OracleShock {
        oracle: oracle_addr,
        old_price_e18: U256::from_be_bytes(old_answer_e18.0),
        new_price_e18: U256::from_be_bytes(new_answer_e18.0),
        observed_jump_bps: *deviation_bps,
        price_jump_tripped,
        stale_secs: *stale_secs,
        sequencer_down: false,
        price_call_data: Bytes::from_static(&SELECTOR_CHAINLINK_LATEST_ROUND_DATA),
        price_word_offset: 1,
        feed_decimals: 18,
        updated_at_word_offset: Some(3),
        max_stale_timestamp_secs: None,
    })
}

struct ClassifiedAdminRisk {
    target: Address,
    kind: AdminMutationKind,
    old_codehash: Option<B256>,
    new_codehash: Option<B256>,
    storage_slot: Option<B256>,
    old_impl: Option<Address>,
    new_impl: Option<Address>,
    impl_getter_selector: Option<[u8; 4]>,
    already_watch_checked: bool,
}

const fn simple_admin_risk(target: Address, kind: AdminMutationKind) -> ClassifiedAdminRisk {
    ClassifiedAdminRisk {
        target,
        kind,
        old_codehash: None,
        new_codehash: None,
        storage_slot: None,
        old_impl: None,
        new_impl: None,
        impl_getter_selector: None,
        already_watch_checked: false,
    }
}

fn classify_admin_risk_kind(
    kind: &ProtocolRiskKind,
    watched_addresses: &HashSet<Address>,
) -> Option<ClassifiedAdminRisk> {
    let is_watched =
        |addr: Address| watched_addresses.is_empty() || watched_addresses.contains(&addr);
    match kind {
        ProtocolRiskKind::ProxyImplementationChanged {
            contract,
            old_impl,
            new_impl,
            old_codehash,
            new_codehash,
            ..
        } => Some(ClassifiedAdminRisk {
            old_codehash: Some(B256::from(old_codehash.0)),
            new_codehash: Some(B256::from(new_codehash.0)),
            storage_slot: Some(EIP1967_IMPLEMENTATION_SLOT),
            old_impl: Some(Address::from(old_impl.0)),
            new_impl: Some(Address::from(new_impl.0)),
            impl_getter_selector: Some(SELECTOR_PROXY_IMPLEMENTATION),
            ..simple_admin_risk(
                Address::from(contract.0),
                AdminMutationKind::ProxyImplChanged,
            )
        }),
        ProtocolRiskKind::BeaconImplementationChanged {
            beacon,
            old_impl,
            new_impl,
            ..
        } => Some(ClassifiedAdminRisk {
            storage_slot: Some(EIP1967_BEACON_SLOT),
            old_impl: Some(Address::from(old_impl.0)),
            new_impl: Some(Address::from(new_impl.0)),
            impl_getter_selector: Some(SELECTOR_PROXY_IMPLEMENTATION),
            ..simple_admin_risk(
                Address::from(beacon.0),
                AdminMutationKind::BeaconImplChanged,
            )
        }),
        ProtocolRiskKind::DiamondFacetCut { diamond, .. } => Some(simple_admin_risk(
            Address::from(diamond.0),
            AdminMutationKind::DiamondFacetCut,
        )),
        ProtocolRiskKind::ProtocolPausedOrCapChanged { target, .. } => Some(simple_admin_risk(
            Address::from(target.0),
            AdminMutationKind::ProtocolPaused,
        )),
        ProtocolRiskKind::GovernanceTimelockEvent {
            timelock,
            stage,
            target,
            ..
        } => {
            let call_target = Address::from(target.0);
            if matches!(stage, TimelockStage::Cancelled)
                || (!is_watched(Address::from(timelock.0)) && !is_watched(call_target))
            {
                return None;
            }
            Some(ClassifiedAdminRisk {
                already_watch_checked: true,
                ..simple_admin_risk(call_target, AdminMutationKind::TimelockQueued)
            })
        }
        ProtocolRiskKind::BridgeRiskStateChanged {
            contract,
            pause_mask,
            rate_limit_remaining_bps,
            disputed_root,
            ..
        } => (*pause_mask != 0 || *rate_limit_remaining_bps == 0 || disputed_root.is_some()).then(
            || simple_admin_risk(Address::from(contract.0), AdminMutationKind::ProtocolPaused),
        ),
        ProtocolRiskKind::MetamorphicOrSelfdestructDetected { contract, codehash } => {
            Some(ClassifiedAdminRisk {
                old_codehash: Some(B256::from(codehash.0)),
                ..simple_admin_risk(Address::from(contract.0), AdminMutationKind::SelfDestruct)
            })
        }
        ProtocolRiskKind::UnexpectedEip7702Delegation { account, .. } => {
            Some(ClassifiedAdminRisk {
                old_codehash: Some(KECCAK256_EMPTY),
                ..simple_admin_risk(
                    Address::from(account.0),
                    AdminMutationKind::UnexpectedEip7702,
                )
            })
        }
        ProtocolRiskKind::OracleAnomaly { .. } => None,
    }
}

fn eval_admin_risk_signal(
    rules: &ProtectTriggers,
    kind: &ProtocolRiskKind,
    watched_addresses: &HashSet<Address>,
) -> Option<FiredTrigger> {
    let rule = rules.proxy_or_admin_mutation?;
    let classified = classify_admin_risk_kind(kind, watched_addresses)?;
    if !classified.already_watch_checked
        && !watched_addresses.is_empty()
        && !watched_addresses.contains(&classified.target)
    {
        return None;
    }
    if !rule.flags.contains(classified.kind.required_flag_bit()) {
        return None;
    }
    Some(FiredTrigger::ProxyOrAdminMutation {
        target: classified.target,
        kind: classified.kind,
        old_codehash: classified.old_codehash,
        new_codehash: classified.new_codehash,
        storage_slot: classified.storage_slot,
        old_impl: classified.old_impl,
        new_impl: classified.new_impl,
        impl_getter_selector: classified.impl_getter_selector,
    })
}

/// Counterfactual `evm2` simulation configuration (`SPEC-14 §3.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CounterfactualSimConfig {
    /// Maximum call/create frames permitted per candidate simulation.
    pub max_call_frames: usize,
    /// Per-frame `evm2::Version::memory_limit` in bytes (default `64 MiB`).
    pub memory_limit_bytes: u64,
}

impl Default for CounterfactualSimConfig {
    fn default() -> Self {
        Self {
            max_call_frames: DEFAULT_SENTINEL_MAX_CALL_FRAMES,
            memory_limit_bytes: DEFAULT_SIM_MEMORY_LIMIT_BYTES,
        }
    }
}

/// Candidate transaction payload executed counterfactually in Stage-2.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-form counterfactual transaction input (raw EIP-2718 or structured request)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CounterfactualTxInput {
    /// Raw EIP-2718 (or OP `0x7e` deposit) encoded transaction bytes.
    RawEip2718 {
        /// Transaction hash.
        tx_hash: B256,
        /// Encoded EIP-2718 transaction bytes.
        raw_eip2718: Bytes,
        /// Optional trusted sender override (skips ECDSA recovery when present).
        sender_override: Option<Address>,
    },
    /// Structured [`ReplayTxRequest`] for deterministic replay & testing.
    Structured {
        /// Transaction hash.
        tx_hash: B256,
        /// Structured transaction execution request.
        request: Box<ReplayTxRequest>,
    },
}

impl CounterfactualTxInput {
    /// Returns the candidate transaction hash.
    #[must_use]
    pub const fn tx_hash(&self) -> B256 {
        match self {
            Self::RawEip2718 { tx_hash, .. } | Self::Structured { tx_hash, .. } => *tx_hash,
        }
    }
}

/// Static-view / storage probe evaluated pre- and post-tx during counterfactual simulation.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PositionStateProbe {
    /// Reads `ERC20(token).balanceOf(pool)` pre- and post-tx and optionally values the holder's
    /// share (`position_share_bps` of pool TVL, scaled by `unit_price_base_num / unit_price_base_den`).
    PoolTokenBalance {
        /// Monitored pool contract address.
        pool: Address,
        /// Monitored ERC-20 token address.
        token: Address,
        /// Optional fallback storage slot if token bytecode is a minimal fixture without ABI view.
        fallback_storage_slot: Option<U256>,
        /// Holder's proportional share of this pool reserve in basis points (`0..=10_000`).
        position_share_bps: u16,
        /// Numerator converting 1 smallest token unit to `base_currency` smallest unit.
        unit_price_base_num: U256,
        /// Denominator converting 1 smallest token unit to `base_currency` smallest unit (`>= 1`).
        unit_price_base_den: U256,
    },
    /// Reads `ERC4626(vault).convertToAssets(scale_shares)` pre- and post-tx.
    VaultShareRate {
        /// Monitored ERC-4626 vault address.
        vault: Address,
        /// Scale shares passed to `convertToAssets`.
        scale_shares: U256,
        /// Holder's share balance used to compute NAV loss in `base_currency`.
        held_shares: U256,
        /// Numerator converting 1 smallest underlying unit to `base_currency` unit.
        asset_price_base_num: U256,
        /// Denominator converting 1 smallest underlying unit to `base_currency` unit (`>= 1`).
        asset_price_base_den: U256,
    },
    /// Monitors `EXTCODEHASH` and EIP-1967 impl/admin/beacon slots on `target`.
    ProxyAndCodehash {
        /// Monitored proxy or implementation contract address.
        target: Address,
    },
    /// Reads spot and TWAP prices via `STATICCALL` pre- and post-tx to populate
    /// [`PriceDepegObservation`] (`TriggerClass::PriceDepegBps`).
    SpotTwapDepeg {
        /// Monitored pool or oracle pair address.
        pool: Address,
        /// Target address for spot price `STATICCALL`.
        spot_call_target: Address,
        /// ABI calldata for spot price `STATICCALL`.
        spot_call_data: Bytes,
        /// 0-based 32-byte word offset in spot return buffer.
        spot_word_offset: u16,
        /// Rational numerator scaling raw spot word to `1e18` price units (`>= 1`).
        spot_scale_num: U256,
        /// Rational denominator scaling raw spot word to `1e18` price units (`>= 1`).
        spot_scale_den: U256,
        /// Target address for TWAP price `STATICCALL`.
        twap_call_target: Address,
        /// ABI calldata for TWAP price `STATICCALL`.
        twap_call_data: Bytes,
        /// 0-based 32-byte word offset in TWAP return buffer.
        twap_word_offset: u16,
        /// Rational numerator scaling raw TWAP word to `1e18` price units (`>= 1`).
        twap_scale_num: U256,
        /// Rational denominator scaling raw TWAP word to `1e18` price units (`>= 1`).
        twap_scale_den: U256,
    },
    /// Reads concentrated-liquidity pool tick and unsigned metric word (e.g. `slot0()`) to
    /// populate [`LpRangeObservation`] (`TriggerClass::LpRangeCliff`).
    LpRange {
        /// Monitored concentrated-liquidity pool address.
        pool: Address,
        /// Position lower tick bound.
        tick_lower: i32,
        /// Position upper tick bound.
        tick_upper: i32,
        /// Target address for pool state `STATICCALL`.
        state_call_target: Address,
        /// ABI calldata for pool state `STATICCALL` (e.g., `slot0()` `0x3850c7bd`).
        state_call_data: Bytes,
        /// 0-based 32-byte word offset of the signed ABI `int24`/`int32` tick word (`1` for `slot0`).
        tick_word_offset: u16,
        /// 0-based 32-byte word offset of the unsigned metric word (`0` for `sqrtPriceX96`).
        metric_word_offset: u16,
    },
    /// Reads a lending borrower's health factor via `STATICCALL` (e.g., Aave v3
    /// `getUserAccountData(account)` word 5) to populate [`LendingHealthObservation`]
    /// (`TriggerClass::LendingHealthFactor`).
    LendingHealth {
        /// Lending pool / market contract address.
        pool: Address,
        /// Monitored borrower / holder account address.
        account: Address,
        /// ABI calldata for health-factor `STATICCALL`.
        hf_call_data: Bytes,
        /// 0-based 32-byte word offset of the unsigned health-factor word.
        hf_word_offset: u16,
        /// Multiplier scaling basis points into raw health-factor units (`1e14` for `1e18` HF).
        hf_bps_to_raw_scale: U256,
    },
    /// Reads an oracle feed (e.g., Chainlink `latestRoundData()`) and optional L2 sequencer uptime
    /// feed pre- and post-tx to populate [`OracleShockObservation`] (`TriggerClass::OracleShock`).
    OracleFeed {
        /// Oracle contract address.
        oracle: Address,
        /// ABI calldata for oracle query (e.g., `latestRoundData()` `0xfeaf968c`).
        price_call_data: Bytes,
        /// 0-based 32-byte word offset of the signed `int256` price answer word (`1` for Chainlink).
        price_word_offset: u16,
        /// Optional 0-based 32-byte word offset of the `updatedAt` timestamp word (`Some(3)` for Chainlink).
        updated_at_word_offset: Option<u16>,
        /// Native decimal precision of the oracle answer (e.g., `8` for Chainlink USD feeds).
        feed_decimals: u8,
        /// Optional L2 sequencer uptime feed address (`latestRoundData()` word 1 `answer == 0` means up).
        sequencer_uptime_feed: Option<Address>,
    },
}

impl PositionStateProbe {
    /// Pre-encodes the static-view ABI calldata for this probe into a reusable [`Bytes`] buffer
    /// (`None` for storage-only or multi-call probes).
    #[must_use]
    pub fn encode_calldata(&self) -> Option<Bytes> {
        match self {
            Self::PoolTokenBalance { pool, .. } => {
                let mut call = [0u8; 36];
                if let Some(dst) = call.get_mut(..4) {
                    dst.copy_from_slice(&SELECTOR_ERC20_BALANCE_OF);
                }
                if let Some(dst) = call.get_mut(16..36) {
                    dst.copy_from_slice(pool.as_slice());
                }
                Some(Bytes::copy_from_slice(&call))
            }
            Self::VaultShareRate { scale_shares, .. } => {
                let mut call = [0u8; 36];
                if let Some(dst) = call.get_mut(..4) {
                    dst.copy_from_slice(&SELECTOR_ERC4626_CONVERT_TO_ASSETS);
                }
                if let Some(dst) = call.get_mut(4..36) {
                    dst.copy_from_slice(&scale_shares.to_be_bytes::<32>());
                }
                Some(Bytes::copy_from_slice(&call))
            }
            Self::LpRange {
                state_call_data, ..
            } => Some(Bytes::clone(state_call_data)),
            Self::LendingHealth { hf_call_data, .. } => Some(Bytes::clone(hf_call_data)),
            Self::OracleFeed {
                price_call_data, ..
            } => Some(Bytes::clone(price_call_data)),
            Self::ProxyAndCodehash { .. } | Self::SpotTwapDepeg { .. } => None,
        }
    }
}

/// Compact bitmask of boolean structural security flags observed during counterfactual replay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StructuralSignalFlags(u16);

impl StructuralSignalFlags {
    /// Any EIP-1967 implementation slot was modified or `Upgraded` event emitted.
    pub const EIP1967_IMPL_WRITE: u16 = 1 << 0;
    /// Any EIP-1967 admin slot was modified.
    pub const EIP1967_ADMIN_WRITE: u16 = 1 << 1;
    /// Any EIP-1967 beacon slot was modified or `BeaconUpgraded` event emitted.
    pub const EIP1967_BEACON_WRITE: u16 = 1 << 2;
    /// A `DiamondCut` event log was emitted.
    pub const DIAMOND_CUT_EMITTED: u16 = 1 << 3;
    /// An EIP-7702 (`0xef0100`) delegation designator bytecode was written.
    pub const EIP7702_DELEGATION_WRITE: u16 = 1 << 4;
    /// A `Paused(address)` event log was emitted.
    pub const PAUSED_EVENT_EMITTED: u16 = 1 << 5;
    /// A same-tx flashloan + nested swap/reentry pattern was observed.
    pub const SAME_TX_FLASHLOAN_CYCLE: u16 = 1 << 6;
    /// Two or more distinct pools were swapped in a cyclic pattern inside the same transaction.
    pub const MULTI_POOL_CYCLIC_SWAP: u16 = 1 << 7;

    /// Constructs flags from raw bits.
    #[must_use]
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits & 0x00ff)
    }

    /// Returns the raw bitmask value.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Sets every bit present in `mask`.
    pub const fn set(&mut self, mask: u16) {
        self.0 |= mask & 0x00ff;
    }

    /// Returns `true` iff every bit in `mask` is set.
    #[must_use]
    pub const fn contains(self, mask: u16) -> bool {
        (self.0 & mask) == mask
    }
}

/// Structural diff telemetry extracted deterministically from a counterfactual [`ReplayTxOutcome`].
///
/// Directly powers both deterministic [`TriggerClass::ProxyOrAdminMutation`] triggers and the
/// 64-integer `state_diff_features` vector sent to Tier-B ONNX (`SPEC-14 §4.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StructuralDiffSignals {
    /// Total inspected internal call/create frames.
    pub total_frames: usize,
    /// Maximum call depth observed across all frames.
    pub max_call_depth: u32,
    /// Maximum reentrancy cycle depth on any single target contract.
    pub max_reentrancy_cycle_depth: u32,
    /// Number of distinct contracts touched in call frames and state diffs.
    pub unique_touched_contracts: usize,
    /// Total `CREATE` frames.
    pub create_count: u32,
    /// Total `CREATE2` frames.
    pub create2_count: u32,
    /// Total committed `SELFDESTRUCT` operations.
    pub selfdestruct_count: u32,
    /// Total `DELEGATECALL`/`CALLCODE` frames targeting unpinned codehashes.
    pub unpinned_delegatecall_count: u32,
    /// Committed Gnosis Safe silent module failure count.
    pub safe_module_failures_count: u32,
    /// Count of unlimited (`>= 2^255`) ERC-20 `approve` calls or `Approval` logs.
    pub unlimited_erc20_approval_count: u32,
    /// Count of `setApprovalForAll(..., true)` calls or `ApprovalForAll(..., true)` logs.
    pub set_approval_for_all_true_count: u32,
    /// Bitmask of boolean structural/admin/flashloan flags.
    pub flags: StructuralSignalFlags,
    /// Structural/admin mutation observations extracted from `state_delta`, `logs`, and `selfdestructs`.
    pub admin_mutations: Vec<AdminMutationObservation>,
}

impl StructuralDiffSignals {
    /// `true` iff any EIP-1967 implementation slot was modified.
    #[must_use]
    pub const fn eip1967_impl_write(&self) -> bool {
        self.flags
            .contains(StructuralSignalFlags::EIP1967_IMPL_WRITE)
    }

    /// `true` iff any EIP-1967 admin slot was modified.
    #[must_use]
    pub const fn eip1967_admin_write(&self) -> bool {
        self.flags
            .contains(StructuralSignalFlags::EIP1967_ADMIN_WRITE)
    }

    /// `true` iff any EIP-1967 beacon slot was modified.
    #[must_use]
    pub const fn eip1967_beacon_write(&self) -> bool {
        self.flags
            .contains(StructuralSignalFlags::EIP1967_BEACON_WRITE)
    }

    /// `true` iff a `DiamondCut` event log was emitted.
    #[must_use]
    pub const fn diamond_cut_emitted(&self) -> bool {
        self.flags
            .contains(StructuralSignalFlags::DIAMOND_CUT_EMITTED)
    }

    /// `true` iff an EIP-7702 delegation designator was written.
    #[must_use]
    pub const fn eip7702_delegation_write(&self) -> bool {
        self.flags
            .contains(StructuralSignalFlags::EIP7702_DELEGATION_WRITE)
    }

    /// `true` iff a `Paused(address)` event log was emitted.
    #[must_use]
    pub const fn paused_event_emitted(&self) -> bool {
        self.flags
            .contains(StructuralSignalFlags::PAUSED_EVENT_EMITTED)
    }

    /// `true` iff a same-tx flashloan cycle was observed.
    #[must_use]
    pub const fn same_tx_flashloan_cycle(&self) -> bool {
        self.flags
            .contains(StructuralSignalFlags::SAME_TX_FLASHLOAN_CYCLE)
    }

    /// `true` iff two or more distinct pools were swapped cyclically in the same transaction.
    #[must_use]
    pub const fn multi_pool_cyclic_swap(&self) -> bool {
        self.flags
            .contains(StructuralSignalFlags::MULTI_POOL_CYCLIC_SWAP)
    }
}

/// Closed classification of why a pre- or post-tx state probe failed and was preserved as
/// `Unknown` rather than coerced to `0`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed zero-allocation probe failure ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProbeReadFailureKind {
    /// Static view call reverted, halted, or failed EVM execution.
    ViewCallFailed,
    /// Static view call returned fewer bytes than required for the configured word offset.
    ShortReturnData,
    /// Underlying canonical/overlay state storage read failed.
    StorageReadFailed,
    /// Returned ABI word could not be decoded (e.g., negative oracle answer, invalid tick, or overflow).
    InvalidDecodedWord,
    /// Probe configuration had a zero rational denominator or unsupported decimal scale.
    InvalidScaleConfig,
}

/// Structured record of a pre- or post-tx state probe that failed to read cleanly and was
/// preserved as `Unknown` rather than coerced to `0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProbeReadFailure {
    /// Zero-based index of the failed probe inside the `probes` slice.
    pub probe_index: usize,
    /// Target contract queried by the failed probe.
    pub target: Address,
    /// Classification of the probe failure.
    pub kind: ProbeReadFailureKind,
}

/// Complete Stage-2 counterfactual `evm2` evaluation result.
#[derive(Clone, Debug)]
pub struct CounterfactualSimResult {
    /// Evaluated candidate transaction hash.
    pub tx_hash: B256,
    /// Complete counterfactual `evm2` execution outcome (`ReplayCommitMode::Discard`).
    pub outcome: ReplayTxOutcome,
    /// Extracted structural/security telemetry (shared with Tier-B ONNX encoder).
    pub structural: StructuralDiffSignals,
    /// Pre- and post-tx deterministic trigger observations.
    pub observations: TriggerObservations,
    /// Pre- and post-tx state probes that failed and were preserved as `Unknown` (never coerced to `0`).
    pub probe_failures: Vec<ProbeReadFailure>,
    /// Deterministic triggers that fired under the active policy.
    pub fired_triggers: Vec<FiredTrigger>,
    /// Pre-tx realizable portfolio value in `base_currency` smallest units (`V_pre`).
    pub v_pre_base: U256,
    /// Counterfactual unprotected post-tx portfolio value (`V_post,unprotected`).
    pub v_post_unprotected_base: U256,
    /// Avoidable loss `sat_sub(v_pre_base, v_post_unprotected_base)`.
    pub delta_loss_base: U256,
}

/// Full immutable identity of a 3-layer [`StateOverlayStack`] snapshot (`L0` canonical +
/// `L1` preconfirmation + `L2` mempool).
///
/// Any change to canonical block pin, reorg epoch, preconf subblock index/payload/state, or
/// mempool overlay state/tx list produces a distinct [`OverlayStateIdentity`], guaranteeing
/// immediate cache and warm-session invalidation across all overlay layers with zero stale reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OverlayStateIdentity {
    /// Active Layer-0/Layer-1 execution pin (`chain`, canonical block hash, `preconf_index`,
    /// effective timestamp/base fee, `prevrandao`, `reorg_epoch`).
    pub pin: OverlayPin,
    /// Active Layer-1 preconfirmation payload identifier (`None` when Layer 1 is absent).
    pub preconf_payload_id: Option<B256>,
    /// Order-independent 128-bit content digest of Layer-1 `preconf` [`CoWStateDelta`], if present.
    pub preconf_digest: Option<(u64, u64)>,
    /// 128-bit digest of Layer-2 `pending_tx_hashes`, when non-empty.
    pub mempool_txs_digest: Option<(u64, u64)>,
    /// Order-independent 128-bit content digest of Layer-2 `mempool` [`CoWStateDelta`], if present.
    pub mempool_digest: Option<(u64, u64)>,
}

impl OverlayStateIdentity {
    /// Constructs a canonical-only (`L0`) identity with empty Layer-1 and Layer-2 overlays.
    #[must_use]
    pub const fn canonical_only(pin: OverlayPin) -> Self {
        Self {
            pin,
            preconf_payload_id: None,
            preconf_digest: None,
            mempool_txs_digest: None,
            mempool_digest: None,
        }
    }

    /// Computes the exact 3-layer [`OverlayStateIdentity`] for `overlay`.
    #[must_use]
    pub fn from_overlay_stack(overlay: &StateOverlayStack) -> Self {
        Self {
            pin: overlay.pin(),
            preconf_payload_id: overlay.active_preconf_payload_id(),
            preconf_digest: overlay.preconf.as_ref().map(cow_delta_fingerprint),
            mempool_txs_digest: tx_hashes_fingerprint(overlay.pending_tx_hashes()),
            mempool_digest: overlay.mempool.as_ref().map(cow_delta_fingerprint),
        }
    }
}

/// Maximum uncompacted incremental Layer-2 mempool deltas retained on a shared
/// [`SharedOverlayReader`] when an off-reactor worker still holds an older snapshot.
///
/// On the normal sole-owner path (`Arc::strong_count == 1`), incoming mempool deltas are merged
/// in-place into [`SharedMempoolOverlay::Flat`] in `O(|delta|)` with zero tail depth and zero
/// copies of prior mempool or preconfirmation state.
const MEMPOOL_TAIL_COMPACT_LIMIT: usize = 16;

#[derive(Debug)]
pub(crate) struct MempoolDeltaEntry {
    delta: Arc<CoWStateDelta>,
    has_deleted_account: bool,
}

impl MempoolDeltaEntry {
    #[inline]
    fn from_delta_copy(delta: &CoWStateDelta) -> Self {
        Self {
            has_deleted_account: cow_delta_has_deleted_account(delta),
            delta: Arc::new(copy_cow_delta(delta)),
        }
    }

    #[inline]
    fn share(&self) -> Self {
        Self {
            delta: Arc::clone(&self.delta),
            has_deleted_account: self.has_deleted_account,
        }
    }
}

#[derive(Debug)]
pub(crate) struct LayeredMempoolOverlay {
    base: MempoolDeltaEntry,
    tail: SmallVec<[MempoolDeltaEntry; MEMPOOL_TAIL_COMPACT_LIMIT]>,
    any_deleted_account: bool,
}

#[derive(Debug)]
pub(crate) enum SharedMempoolOverlay {
    Empty,
    Flat(MempoolDeltaEntry),
    Layered(Box<LayeredMempoolOverlay>),
}

pub(crate) enum MempoolAdvanceStep {
    Ready(SharedMempoolOverlay),
    CompactFromMerged,
}

impl MempoolAdvanceStep {
    pub(crate) fn finish(self, merged: Option<&CoWStateDelta>) -> SharedMempoolOverlay {
        match self {
            Self::Ready(overlay) => overlay,
            Self::CompactFromMerged => merged.map_or(SharedMempoolOverlay::Empty, |delta| {
                SharedMempoolOverlay::Flat(MempoolDeltaEntry::from_delta_copy(delta))
            }),
        }
    }
}

#[inline]
fn cow_delta_has_deleted_account(delta: &CoWStateDelta) -> bool {
    delta.accounts.values().any(Option::is_none)
}

/// Immutable, `Arc`-shareable read-only 3-layer overlay reader (`L2 -> L1 -> L0`).
///
/// Preserves exact [`hpm_sim::LayeredOverlayDb`] lookup precedence, deletion shadowing
/// (`TMPO19-13`/`19`), and code stripping (`TMPO19-29`) matching [`StateOverlayStack`]
/// bit-for-bit. Enables warm thread-local sessions (`WARM_TLS_SIM_SESSION`),
/// `multi_pos_tx_cache`, and off-reactor [`OwnedCounterfactualSimSession`] workers to operate
/// across canonical (`L0`), Flashblocks (`L1`, `preconf = Some`), and mempool (`L2`, `mempool =
/// Some`) overlays with `O(1)` Layer-1 reuse and `O(|delta|)` incremental Layer-2 updates.
#[derive(Debug)]
pub struct SharedOverlayReader {
    identity: OverlayStateIdentity,
    canonical: Arc<CanonicalStateReader>,
    preconf: Option<Arc<CoWStateDelta>>,
    mempool: SharedMempoolOverlay,
}

impl SharedOverlayReader {
    /// Creates a canonical-only (`L0`) shared overlay reader pinned to `(pin, canonical)`.
    #[must_use]
    pub const fn canonical_only(pin: OverlayPin, canonical: Arc<CanonicalStateReader>) -> Self {
        Self {
            identity: OverlayStateIdentity::canonical_only(pin),
            canonical,
            preconf: None,
            mempool: SharedMempoolOverlay::Empty,
        }
    }

    pub(crate) const fn from_parts(
        identity: &OverlayStateIdentity,
        canonical: Arc<CanonicalStateReader>,
        preconf: Option<Arc<CoWStateDelta>>,
        mempool: SharedMempoolOverlay,
    ) -> Self {
        Self {
            identity: *identity,
            canonical,
            preconf,
            mempool,
        }
    }

    /// Snapshots `overlay`'s immutable Layer-0/Layer-1/Layer-2 read view sharing `canonical` in
    /// `O(1)` (`Arc::clone`) and copying `preconf` / `mempool` deltas once per overlay revision.
    #[must_use]
    pub fn from_overlay_stack(
        overlay: &StateOverlayStack,
        canonical: Arc<CanonicalStateReader>,
    ) -> Self {
        let identity = OverlayStateIdentity::from_overlay_stack(overlay);
        let preconf = overlay
            .preconf
            .as_ref()
            .map(|delta| Arc::new(copy_cow_delta(delta)));
        let mempool = overlay
            .mempool
            .as_ref()
            .map_or(SharedMempoolOverlay::Empty, |delta| {
                SharedMempoolOverlay::Flat(MempoolDeltaEntry::from_delta_copy(delta))
            });
        Self {
            identity,
            canonical,
            preconf,
            mempool,
        }
    }

    pub(crate) fn clone_preconf_arc(&self) -> Option<Arc<CoWStateDelta>> {
        self.preconf.as_ref().map(Arc::clone)
    }

    pub(crate) const fn has_preconf(&self) -> bool {
        self.preconf.is_some()
    }

    /// Advances Layer-2 mempool state by one incoming `delta` in `O(|delta|)` while reusing
    /// Layer-1 `preconf` in `O(1)`:
    /// - Sole owner (`Arc::try_unwrap` + unique flat `Arc`): merges `delta` in-place with zero
    ///   cloning of prior mempool state and strictly flat `O(1)` read depth.
    /// - Shared owner (off-reactor worker holds an older `Arc<SharedOverlayReader>`): leaves the
    ///   older snapshot 100% immutable and appends `Arc::new(copy_cow_delta(delta))` onto a
    ///   bounded tail (compacting from the merged stack every `MEMPOOL_TAIL_COMPACT_LIMIT`).
    pub(crate) fn advance_mempool_layer(
        prev_reader: Arc<Self>,
        incoming: &CoWStateDelta,
    ) -> (Option<Arc<CoWStateDelta>>, MempoolAdvanceStep) {
        match Arc::try_unwrap(prev_reader) {
            Ok(owned) => (
                owned.preconf,
                advance_mempool_owned(owned.mempool, incoming),
            ),
            Err(shared) => (
                shared.clone_preconf_arc(),
                advance_mempool_shared(&shared.mempool, incoming),
            ),
        }
    }

    /// Returns the full immutable 3-layer [`OverlayStateIdentity`] bound to this reader.
    #[must_use]
    pub const fn identity(&self) -> OverlayStateIdentity {
        self.identity
    }

    /// Returns the active [`OverlayPin`] bound to this reader.
    #[must_use]
    pub const fn pin(&self) -> OverlayPin {
        self.identity.pin
    }

    /// Returns a cheap `Arc::clone` of the underlying Layer-0 [`CanonicalStateReader`].
    #[must_use]
    pub fn canonical(&self) -> Arc<CanonicalStateReader> {
        Arc::clone(&self.canonical)
    }

    /// Returns `true` iff neither Layer-1 `preconf` nor Layer-2 `mempool` overlays are attached.
    #[must_use]
    pub const fn is_canonical_only(&self) -> bool {
        self.preconf.is_none() && matches!(self.mempool, SharedMempoolOverlay::Empty)
    }

    #[inline]
    fn flat_layered_view<'a>(
        &'a self,
        mempool: Option<&'a CoWStateDelta>,
    ) -> LayeredOverlayDb<'a, CanonicalStateReader> {
        LayeredOverlayDb::with_layers(
            self.canonical.as_ref(),
            self.preconf.as_deref(),
            mempool,
            None,
        )
    }
    #[inline(never)]
    fn basic_account_layered(
        &self,
        layered: &LayeredMempoolOverlay,
        address: Address,
    ) -> Result<Option<SimAccountInfo>, SimError> {
        for layer in layered.tail.iter().rev() {
            if let Some(entry) = layer.delta.accounts.get(&address) {
                return Ok(entry.as_ref().map(SimAccountInfo::without_code));
            }
        }
        if let Some(entry) = layered.base.delta.accounts.get(&address) {
            return Ok(entry.as_ref().map(SimAccountInfo::without_code));
        }
        self.flat_layered_view(None).basic_account(address)
    }

    #[inline(never)]
    fn code_by_hash_layered(
        &self,
        layered: &LayeredMempoolOverlay,
        code_hash: B256,
    ) -> Result<SimBytecode, SimError> {
        if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(SimBytecode::empty());
        }
        for layer in layered.tail.iter().rev() {
            if let Some(code) = layer.delta.contracts.get(&code_hash) {
                return Ok(code.share());
            }
        }
        if let Some(code) = layered.base.delta.contracts.get(&code_hash) {
            return Ok(code.share());
        }
        self.flat_layered_view(None).code_by_hash(code_hash)
    }

    #[inline(never)]
    fn storage_at_layered(
        &self,
        layered: &LayeredMempoolOverlay,
        address: Address,
        slot: U256,
    ) -> Result<U256, SimError> {
        // Step 1: Resolve merged L2 storage (`tail.rev() -> base`): first slot hit wins;
        // any `wiped == true` before a hit stops immediately at zero.
        for layer in layered.tail.iter().rev() {
            if let Some(acct_storage) = layer.delta.storage.get(&address) {
                if let Some(&value) = acct_storage.slots.get(&slot) {
                    return Ok(value);
                }
                if acct_storage.wiped {
                    return Ok(U256::ZERO);
                }
            }
        }
        if let Some(acct_storage) = layered.base.delta.storage.get(&address) {
            if let Some(&value) = acct_storage.slots.get(&slot) {
                return Ok(value);
            }
            if acct_storage.wiped {
                return Ok(U256::ZERO);
            }
        }
        // Step 2: Check whether the LATEST merged L2 account entry is an explicit
        // deletion `Some(None)` (matching `LayeredOverlayDb::storage_at` on the flattened
        // L2 delta even when an earlier delta deleted and a later delta recreated `address`).
        if layered.any_deleted_account {
            let mut latest_account: Option<&Option<SimAccountInfo>> = None;
            for layer in layered.tail.iter().rev() {
                if let Some(entry) = layer.delta.accounts.get(&address) {
                    latest_account = Some(entry);
                    break;
                }
            }
            if latest_account.is_none() {
                latest_account = layered.base.delta.accounts.get(&address);
            }
            if matches!(latest_account, Some(None)) {
                return Ok(U256::ZERO);
            }
        }
        // Step 3: Fall through to L1 preconf -> L0 canonical.
        self.flat_layered_view(None).storage_at(address, slot)
    }

    #[inline(never)]
    fn block_hash_layered(
        &self,
        layered: &LayeredMempoolOverlay,
        number: u64,
    ) -> Result<B256, SimError> {
        for layer in layered.tail.iter().rev() {
            if let Some(&hash) = layer.delta.block_hashes.get(&number) {
                return Ok(hash);
            }
        }
        if let Some(&hash) = layered.base.delta.block_hashes.get(&number) {
            return Ok(hash);
        }
        self.flat_layered_view(None).block_hash(number)
    }
}

impl SimStateRead for SharedOverlayReader {
    #[inline]
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        let mempool = match &self.mempool {
            SharedMempoolOverlay::Empty => None,
            SharedMempoolOverlay::Flat(entry) => Some(entry.delta.as_ref()),
            SharedMempoolOverlay::Layered(layered) => {
                return self.basic_account_layered(layered, address);
            }
        };
        self.flat_layered_view(mempool).basic_account(address)
    }

    #[inline]
    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        let mempool = match &self.mempool {
            SharedMempoolOverlay::Empty => None,
            SharedMempoolOverlay::Flat(entry) => Some(entry.delta.as_ref()),
            SharedMempoolOverlay::Layered(layered) => {
                return self.code_by_hash_layered(layered, code_hash);
            }
        };
        self.flat_layered_view(mempool).code_by_hash(code_hash)
    }

    #[inline]
    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        let mempool = match &self.mempool {
            SharedMempoolOverlay::Empty => None,
            SharedMempoolOverlay::Flat(entry) => Some(entry.delta.as_ref()),
            SharedMempoolOverlay::Layered(layered) => {
                return self.storage_at_layered(layered, address, slot);
            }
        };
        self.flat_layered_view(mempool).storage_at(address, slot)
    }

    #[inline]
    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        let mempool = match &self.mempool {
            SharedMempoolOverlay::Empty => None,
            SharedMempoolOverlay::Flat(entry) => Some(entry.delta.as_ref()),
            SharedMempoolOverlay::Layered(layered) => {
                return self.block_hash_layered(layered, number);
            }
        };
        self.flat_layered_view(mempool).block_hash(number)
    }
}

fn advance_mempool_owned(
    mempool: SharedMempoolOverlay,
    incoming: &CoWStateDelta,
) -> MempoolAdvanceStep {
    let incoming_is_empty = incoming.is_empty();
    let incoming_has_deleted = cow_delta_has_deleted_account(incoming);
    match mempool {
        SharedMempoolOverlay::Empty => MempoolAdvanceStep::Ready(SharedMempoolOverlay::Flat(
            MempoolDeltaEntry::from_delta_copy(incoming),
        )),
        SharedMempoolOverlay::Flat(mut base) => {
            if incoming_is_empty {
                MempoolAdvanceStep::Ready(SharedMempoolOverlay::Flat(base))
            } else if let Some(base_mut) = Arc::get_mut(&mut base.delta) {
                base_mut.merge(incoming);
                base.has_deleted_account |= incoming_has_deleted;
                MempoolAdvanceStep::Ready(SharedMempoolOverlay::Flat(base))
            } else {
                let any_deleted = base.has_deleted_account || incoming_has_deleted;
                let mut tail = SmallVec::new();
                tail.push(MempoolDeltaEntry {
                    delta: Arc::new(copy_cow_delta(incoming)),
                    has_deleted_account: incoming_has_deleted,
                });
                MempoolAdvanceStep::Ready(SharedMempoolOverlay::Layered(Box::new(
                    LayeredMempoolOverlay {
                        base,
                        tail,
                        any_deleted_account: any_deleted,
                    },
                )))
            }
        }
        SharedMempoolOverlay::Layered(mut layered) => {
            if let Some(base_mut) = Arc::get_mut(&mut layered.base.delta) {
                for layer in &layered.tail {
                    base_mut.merge(layer.delta.as_ref());
                }
                if !incoming_is_empty {
                    base_mut.merge(incoming);
                }
                layered.base.has_deleted_account |=
                    layered.any_deleted_account || incoming_has_deleted;
                MempoolAdvanceStep::Ready(SharedMempoolOverlay::Flat(layered.base))
            } else if incoming_is_empty {
                MempoolAdvanceStep::Ready(SharedMempoolOverlay::Layered(layered))
            } else if layered.tail.len() < MEMPOOL_TAIL_COMPACT_LIMIT {
                layered.tail.push(MempoolDeltaEntry {
                    delta: Arc::new(copy_cow_delta(incoming)),
                    has_deleted_account: incoming_has_deleted,
                });
                layered.any_deleted_account |= incoming_has_deleted;
                MempoolAdvanceStep::Ready(SharedMempoolOverlay::Layered(layered))
            } else {
                MempoolAdvanceStep::CompactFromMerged
            }
        }
    }
}

fn advance_mempool_shared(
    mempool: &SharedMempoolOverlay,
    incoming: &CoWStateDelta,
) -> MempoolAdvanceStep {
    let incoming_is_empty = incoming.is_empty();
    let incoming_has_deleted = cow_delta_has_deleted_account(incoming);
    match mempool {
        SharedMempoolOverlay::Empty => MempoolAdvanceStep::Ready(SharedMempoolOverlay::Flat(
            MempoolDeltaEntry::from_delta_copy(incoming),
        )),
        SharedMempoolOverlay::Flat(base) => {
            if incoming_is_empty {
                MempoolAdvanceStep::Ready(SharedMempoolOverlay::Flat(base.share()))
            } else {
                let any_deleted = base.has_deleted_account || incoming_has_deleted;
                let mut tail = SmallVec::new();
                tail.push(MempoolDeltaEntry {
                    delta: Arc::new(copy_cow_delta(incoming)),
                    has_deleted_account: incoming_has_deleted,
                });
                MempoolAdvanceStep::Ready(SharedMempoolOverlay::Layered(Box::new(
                    LayeredMempoolOverlay {
                        base: base.share(),
                        tail,
                        any_deleted_account: any_deleted,
                    },
                )))
            }
        }
        SharedMempoolOverlay::Layered(layered) => {
            if incoming_is_empty {
                let mut next_tail = SmallVec::with_capacity(layered.tail.len());
                for layer in &layered.tail {
                    next_tail.push(layer.share());
                }
                MempoolAdvanceStep::Ready(SharedMempoolOverlay::Layered(Box::new(
                    LayeredMempoolOverlay {
                        base: layered.base.share(),
                        tail: next_tail,
                        any_deleted_account: layered.any_deleted_account,
                    },
                )))
            } else if layered.tail.len() < MEMPOOL_TAIL_COMPACT_LIMIT {
                let mut next_tail = SmallVec::with_capacity(layered.tail.len().saturating_add(1));
                for layer in &layered.tail {
                    next_tail.push(layer.share());
                }
                next_tail.push(MempoolDeltaEntry {
                    delta: Arc::new(copy_cow_delta(incoming)),
                    has_deleted_account: incoming_has_deleted,
                });
                MempoolAdvanceStep::Ready(SharedMempoolOverlay::Layered(Box::new(
                    LayeredMempoolOverlay {
                        base: layered.base.share(),
                        tail: next_tail,
                        any_deleted_account: layered.any_deleted_account || incoming_has_deleted,
                    },
                )))
            } else {
                MempoolAdvanceStep::CompactFromMerged
            }
        }
    }
}

fn copy_cow_delta(src: &CoWStateDelta) -> CoWStateDelta {
    let mut out = CoWStateDelta::new();
    out.merge(src);
    out
}

#[derive(Debug, PartialEq, Eq)]
struct StaticCallKey {
    target: Address,
    calldata: Bytes,
}

impl core::hash::Hash for StaticCallKey {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.target.hash(state);
        self.calldata.as_ref().hash(state);
    }
}

#[derive(Clone, Copy)]
struct StaticCallKeyRef<'a> {
    target: Address,
    calldata: &'a [u8],
}

impl core::hash::Hash for StaticCallKeyRef<'_> {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.target.hash(state);
        self.calldata.hash(state);
    }
}

impl hashbrown::Equivalent<StaticCallKey> for StaticCallKeyRef<'_> {
    #[inline]
    fn equivalent(&self, key: &StaticCallKey) -> bool {
        self.target == key.target && self.calldata == key.calldata.as_ref()
    }
}

/// Strictly bounded per-snapshot deduplication cache for read-only `static_view_call`s
/// (`(target, calldata)`) and `ProxyAndCodehash` snapshots (`target`).
///
/// MUST ONLY be shared across probes executing against the EXACT same immutable EVM state
/// snapshot (same `(OverlayStateIdentity, ChainSimulator)` pre-tx, or same committed
/// `(OverlayStateIdentity, ChainSimulator, tx_hash, tx_input_fp, cfg)` post-tx) and always with
/// `Evm2ReplaySession::static_view_call`'s fixed `DEFAULT_VIEW_CALLER` and `DEFAULT_VIEW_GAS_LIMIT`.
#[derive(Debug, Default)]
struct StaticViewCallCache {
    entries: HashMap<StaticCallKey, Result<Bytes, ProbeReadFailureKind>>,
    eviction_queue: VecDeque<StaticCallKey>,
    proxy_snapshots: HashMap<Address, Result<ProbeReading, ProbeReadFailureKind>>,
    proxy_eviction_queue: VecDeque<Address>,
}

impl StaticViewCallCache {
    fn clear(&mut self) {
        self.entries.clear();
        self.eviction_queue.clear();
        self.proxy_snapshots.clear();
        self.proxy_eviction_queue.clear();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    fn proxy_len(&self) -> usize {
        self.proxy_snapshots.len()
    }

    fn get_static(
        &self,
        target: Address,
        calldata: &[u8],
    ) -> Option<Result<Bytes, ProbeReadFailureKind>> {
        let lookup = StaticCallKeyRef { target, calldata };
        self.entries.get(&lookup).map(|res| match res {
            Ok(bytes) => Ok(Bytes::clone(bytes)),
            Err(kind) => Err(*kind),
        })
    }

    fn insert_static(
        &mut self,
        target: Address,
        calldata: Bytes,
        result: &Result<Bytes, ProbeReadFailureKind>,
    ) {
        let lookup = StaticCallKeyRef {
            target,
            calldata: calldata.as_ref(),
        };
        if let Some(slot) = self.entries.get_mut(&lookup) {
            *slot = match result {
                Ok(bytes) => Ok(Bytes::clone(bytes)),
                Err(kind) => Err(*kind),
            };
            return;
        }
        while self.entries.len() >= MAX_STATIC_VIEW_CACHE_ENTRIES {
            let Some(oldest) = self.eviction_queue.pop_front() else {
                self.entries.clear();
                break;
            };
            self.entries.remove(&oldest);
        }
        let stored_val = match result {
            Ok(bytes) => Ok(Bytes::clone(bytes)),
            Err(kind) => Err(*kind),
        };
        self.entries.insert(
            StaticCallKey {
                target,
                calldata: Bytes::clone(&calldata),
            },
            stored_val,
        );
        self.eviction_queue
            .push_back(StaticCallKey { target, calldata });
    }

    fn get_proxy(&self, target: Address) -> Option<Result<ProbeReading, ProbeReadFailureKind>> {
        self.proxy_snapshots.get(&target).copied()
    }

    fn insert_proxy(
        &mut self,
        target: Address,
        result: Result<ProbeReading, ProbeReadFailureKind>,
    ) {
        if let Some(slot) = self.proxy_snapshots.get_mut(&target) {
            *slot = result;
            return;
        }
        while self.proxy_snapshots.len() >= MAX_PROXY_SNAPSHOT_CACHE_ENTRIES {
            let Some(oldest) = self.proxy_eviction_queue.pop_front() else {
                self.proxy_snapshots.clear();
                break;
            };
            self.proxy_snapshots.remove(&oldest);
        }
        self.proxy_snapshots.insert(target, result);
        self.proxy_eviction_queue.push_back(target);
    }
}

#[derive(Debug)]
struct CachedPreProbes {
    encoded_calldata: Vec<Option<Bytes>>,
    pre_readings: Vec<ProbeReading>,
    pre_failures: Vec<ProbeReadFailure>,
}

/// Overlay-identity- and execution-env-scoped cache of pre-tx probe readings, pre-encoded
/// static-view calldata, and shared `(target, calldata)` static-view return bytes (`TMPO19-24`).
///
/// Automatically clears all entries whenever [`OverlayStateIdentity`] (canonical block, L1
/// preconf subblock/delta, or L2 mempool delta) or [`ChainSimulator`] execution environment
/// changes, and enforces a strict bounded FIFO cap (`MAX_PRE_PROBE_CACHE_ENTRIES = 4_096`).
#[derive(Debug, Default)]
pub(crate) struct PreProbeCache {
    pinned_identity: Option<OverlayStateIdentity>,
    pinned_chain_sim: Option<ChainSimulator>,
    entries: HashMap<(u64, u64), Arc<CachedPreProbes>>,
    eviction_queue: VecDeque<(u64, u64)>,
    static_calls: StaticViewCallCache,
}

impl PreProbeCache {
    pub(crate) fn clear(&mut self) {
        self.pinned_identity = None;
        self.pinned_chain_sim = None;
        self.entries.clear();
        self.eviction_queue.clear();
        self.static_calls.clear();
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn static_call_len(&self) -> usize {
        self.static_calls.len()
    }

    fn matches_context(&self, identity: &OverlayStateIdentity, chain_sim: &ChainSimulator) -> bool {
        self.pinned_identity.as_ref() == Some(identity)
            && self
                .pinned_chain_sim
                .as_ref()
                .is_some_and(|pinned| pinned.same_execution_env(chain_sim))
    }

    fn ensure_context(&mut self, identity: &OverlayStateIdentity, chain_sim: &ChainSimulator) {
        if !self.matches_context(identity, chain_sim) {
            self.entries.clear();
            self.eviction_queue.clear();
            self.static_calls.clear();
            self.pinned_identity = Some(*identity);
            self.pinned_chain_sim = Some(chain_sim.share());
        }
    }

    fn get_cached(
        &self,
        identity: &OverlayStateIdentity,
        chain_sim: &ChainSimulator,
        probes: &[PositionStateProbe],
    ) -> Option<Arc<CachedPreProbes>> {
        if !self.matches_context(identity, chain_sim) {
            return None;
        }
        let fp = probes_fingerprint(probes);
        self.entries.get(&fp).map(Arc::clone)
    }

    fn get_or_capture<B: SimStateRead>(
        &mut self,
        identity: &OverlayStateIdentity,
        chain_sim: &ChainSimulator,
        session: &mut Evm2ReplaySession<'_, B>,
        probes: &[PositionStateProbe],
    ) -> Result<Arc<CachedPreProbes>, SentinelError> {
        self.ensure_context(identity, chain_sim);
        let fp = probes_fingerprint(probes);
        if let Some(existing) = self.entries.get(&fp) {
            return Ok(Arc::clone(existing));
        }
        let encoded_calldata: Vec<Option<Bytes>> = probes
            .iter()
            .map(PositionStateProbe::encode_calldata)
            .collect();
        let (pre_readings, pre_failures) = capture_probe_readings_with_calldata(
            session,
            probes,
            &encoded_calldata,
            Some(&mut self.static_calls),
        )?;
        let cached = Arc::new(CachedPreProbes {
            encoded_calldata,
            pre_readings,
            pre_failures,
        });
        while self.entries.len() >= MAX_PRE_PROBE_CACHE_ENTRIES {
            let Some(oldest) = self.eviction_queue.pop_front() else {
                self.entries.clear();
                break;
            };
            self.entries.remove(&oldest);
        }
        self.entries.insert(fp, Arc::clone(&cached));
        self.eviction_queue.push_back(fp);
        Ok(cached)
    }
}

#[derive(Clone, Copy)]
struct FastHash128 {
    h1: u64,
    h2: u64,
}

impl FastHash128 {
    #[inline]
    const fn new(seed1: u64, seed2: u64) -> Self {
        Self {
            h1: seed1,
            h2: seed2,
        }
    }

    #[inline]
    const fn mix_u64(&mut self, v: u64) -> &mut Self {
        self.h1 = splitmix64_hash(self.h1 ^ v);
        self.h2 = splitmix64_hash(self.h2.wrapping_add(v.rotate_left(23)));
        self
    }

    #[inline]
    fn write_u8(&mut self, v: u8) -> &mut Self {
        self.mix_u64(u64::from(v))
    }

    #[inline]
    fn write_u16(&mut self, v: u16) -> &mut Self {
        self.mix_u64(u64::from(v))
    }

    #[inline]
    const fn write_u64(&mut self, v: u64) -> &mut Self {
        self.mix_u64(v)
    }

    #[inline]
    const fn write_address(&mut self, addr: Address) -> &mut Self {
        let b = addr.0.0;
        let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let w1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        let w2 = u64::from_le_bytes([b[16], b[17], b[18], b[19], 20, 0, 0, 0]);
        self.mix_u64(w0);
        self.mix_u64(w1);
        self.mix_u64(w2)
    }

    #[inline]
    const fn write_u256(&mut self, val: U256) -> &mut Self {
        let limbs = val.as_limbs();
        self.mix_u64(limbs[0]);
        self.mix_u64(limbs[1]);
        self.mix_u64(limbs[2]);
        self.mix_u64(limbs[3])
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.mix_u64(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        let (chunks, rem) = bytes.as_chunks::<8>();
        for chunk in chunks {
            self.mix_u64(u64::from_le_bytes(*chunk));
        }
        if !rem.is_empty() {
            let mut tail = [0u8; 8];
            if let Some(dst) = tail.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            self.mix_u64(u64::from_le_bytes(tail));
        }
        self
    }

    #[inline]
    const fn finish(self) -> (u64, u64) {
        (splitmix64_hash(self.h1), splitmix64_hash(self.h2))
    }
}

#[inline]
const fn splitmix64_hash(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
fn cow_account_entry_hash(addr: Address, info_opt: Option<&SimAccountInfo>) -> (u64, u64) {
    let mut w = FastHash128::new(0x517C_C1B7_2722_0A95, 0x9E37_79B9_7F4A_7C15);
    w.write_u8(1).write_address(addr);
    match info_opt {
        Some(info) => {
            w.write_u8(1)
                .write_u256(info.balance)
                .write_u64(info.nonce)
                .write_bytes(info.normalized_code_hash().as_slice());
        }
        None => {
            w.write_u8(0);
        }
    }
    w.finish()
}

#[inline]
fn cow_storage_meta_hash(addr: Address, wiped_flag: u8, slots_len: usize) -> (u64, u64) {
    let mut w_meta = FastHash128::new(0x243F_6A88_85A3_08D3, 0x1319_8A2E_0370_7344);
    w_meta
        .write_u8(2)
        .write_address(addr)
        .write_u8(wiped_flag)
        .write_u64(u64::try_from(slots_len).unwrap_or(u64::MAX));
    w_meta.finish()
}

#[inline]
fn cow_storage_slot_hash(addr: Address, slot: U256, val: U256) -> (u64, u64) {
    let mut w_slot = FastHash128::new(0xA409_3822_299F_31D0, 0x082E_FA98_EC4E_6C89);
    w_slot
        .write_u8(3)
        .write_address(addr)
        .write_u256(slot)
        .write_u256(val);
    w_slot.finish()
}

#[inline]
fn cow_contract_entry_hash(code_hash: B256, code_len: usize) -> (u64, u64) {
    let mut w = FastHash128::new(0x4528_21E6_38D0_1377, 0xBE54_66CF_34E9_0C6C);
    w.write_u8(4)
        .write_bytes(code_hash.as_slice())
        .write_u64(u64::try_from(code_len).unwrap_or(u64::MAX));
    w.finish()
}

#[inline]
fn cow_block_hash_entry_hash(block_num: u64, block_hash: B256) -> (u64, u64) {
    let mut w = FastHash128::new(0xC0AC_29B7_C97C_50DD, 0x3F84_D5B5_B547_0917);
    w.write_u8(5)
        .write_u64(block_num)
        .write_bytes(block_hash.as_slice());
    w.finish()
}

/// Exact additive-group incremental accumulator for [`cow_delta_fingerprint`].
///
/// Exploits wrapping addition mod `2^64` over per-entry 128-bit hashes so merging an incoming
/// `delta` into a cumulative [`CoWStateDelta`] updates the exact fingerprint in `O(|delta|)` with
/// 0-bit drift versus a full scan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CowDeltaDigestAcc {
    acc_h1: u64,
    acc_h2: u64,
    total_slots: u64,
}

impl CowDeltaDigestAcc {
    #[inline]
    const fn add_pair(&mut self, (h1, h2): (u64, u64)) {
        self.acc_h1 = self.acc_h1.wrapping_add(h1);
        self.acc_h2 = self.acc_h2.wrapping_add(h2);
    }

    #[inline]
    const fn sub_pair(&mut self, (h1, h2): (u64, u64)) {
        self.acc_h1 = self.acc_h1.wrapping_sub(h1);
        self.acc_h2 = self.acc_h2.wrapping_sub(h2);
    }

    pub(crate) fn from_delta(delta: &CoWStateDelta) -> Self {
        let mut acc = Self::default();
        for (&addr, info_opt) in &delta.accounts {
            acc.add_pair(cow_account_entry_hash(addr, info_opt.as_ref()));
        }
        for (&addr, acct_storage) in &delta.storage {
            acc.add_pair(cow_storage_meta_hash(
                addr,
                u8::from(acct_storage.wiped),
                acct_storage.slots.len(),
            ));
            for (&slot, &val) in &acct_storage.slots {
                acc.total_slots = acc.total_slots.saturating_add(1);
                acc.add_pair(cow_storage_slot_hash(addr, slot, val));
            }
        }
        for (&code_hash, code) in &delta.contracts {
            acc.add_pair(cow_contract_entry_hash(code_hash, code.len()));
        }
        for (&block_num, &block_hash) in &delta.block_hashes {
            acc.add_pair(cow_block_hash_entry_hash(block_num, block_hash));
        }
        acc
    }

    /// Updates this accumulator in `O(|incoming|)` to match `current.merge_owned(incoming)`
    /// BEFORE `incoming` is merged into `current`.
    pub(crate) fn apply_incoming(&mut self, current: &CoWStateDelta, incoming: &CoWStateDelta) {
        if incoming.is_empty() {
            return;
        }
        for (&addr, info_opt) in &incoming.accounts {
            if let Some(prev) = current.accounts.get(&addr) {
                self.sub_pair(cow_account_entry_hash(addr, prev.as_ref()));
            }
            self.add_pair(cow_account_entry_hash(addr, info_opt.as_ref()));
        }

        for (&addr, incoming_storage) in &incoming.storage {
            if let Some(existing_storage) = current.storage.get(&addr) {
                if incoming_storage.wiped {
                    self.sub_pair(cow_storage_meta_hash(
                        addr,
                        u8::from(existing_storage.wiped),
                        existing_storage.slots.len(),
                    ));
                    for (&slot, &old_val) in &existing_storage.slots {
                        self.sub_pair(cow_storage_slot_hash(addr, slot, old_val));
                    }
                    let old_len = u64::try_from(existing_storage.slots.len()).unwrap_or(u64::MAX);
                    self.total_slots = self.total_slots.saturating_sub(old_len);

                    self.add_pair(cow_storage_meta_hash(addr, 1, incoming_storage.slots.len()));
                    for (&slot, &new_val) in &incoming_storage.slots {
                        self.total_slots = self.total_slots.saturating_add(1);
                        self.add_pair(cow_storage_slot_hash(addr, slot, new_val));
                    }
                } else if !incoming_storage.slots.is_empty() {
                    let mut new_slot_count = existing_storage.slots.len();
                    self.sub_pair(cow_storage_meta_hash(
                        addr,
                        u8::from(existing_storage.wiped),
                        existing_storage.slots.len(),
                    ));
                    for (&slot, &new_val) in &incoming_storage.slots {
                        if let Some(&old_val) = existing_storage.slots.get(&slot) {
                            self.sub_pair(cow_storage_slot_hash(addr, slot, old_val));
                        } else {
                            new_slot_count = new_slot_count.saturating_add(1);
                            self.total_slots = self.total_slots.saturating_add(1);
                        }
                        self.add_pair(cow_storage_slot_hash(addr, slot, new_val));
                    }
                    self.add_pair(cow_storage_meta_hash(
                        addr,
                        u8::from(existing_storage.wiped),
                        new_slot_count,
                    ));
                }
            } else {
                self.add_pair(cow_storage_meta_hash(
                    addr,
                    u8::from(incoming_storage.wiped),
                    incoming_storage.slots.len(),
                ));
                for (&slot, &new_val) in &incoming_storage.slots {
                    self.total_slots = self.total_slots.saturating_add(1);
                    self.add_pair(cow_storage_slot_hash(addr, slot, new_val));
                }
            }
        }

        for (&code_hash, code) in &incoming.contracts {
            if let Some(prev) = current.contracts.get(&code_hash) {
                self.sub_pair(cow_contract_entry_hash(code_hash, prev.len()));
            }
            self.add_pair(cow_contract_entry_hash(code_hash, code.len()));
        }

        for (&block_num, &block_hash) in &incoming.block_hashes {
            if let Some(&prev) = current.block_hashes.get(&block_num) {
                self.sub_pair(cow_block_hash_entry_hash(block_num, prev));
            }
            self.add_pair(cow_block_hash_entry_hash(block_num, block_hash));
        }
    }

    #[inline]
    pub(crate) fn finalize(&self, merged: &CoWStateDelta) -> (u64, u64) {
        let mut finalizer = FastHash128::new(0x9216_D5D9_8979_FB1B, 0xD131_0BA6_98DF_B5AC);
        finalizer
            .write_u64(self.acc_h1)
            .write_u64(self.acc_h2)
            .write_u64(u64::try_from(merged.accounts.len()).unwrap_or(u64::MAX))
            .write_u64(u64::try_from(merged.storage.len()).unwrap_or(u64::MAX))
            .write_u64(self.total_slots)
            .write_u64(u64::try_from(merged.contracts.len()).unwrap_or(u64::MAX))
            .write_u64(u64::try_from(merged.block_hashes.len()).unwrap_or(u64::MAX));
        finalizer.finish()
    }
}

fn cow_delta_fingerprint(delta: &CoWStateDelta) -> (u64, u64) {
    CowDeltaDigestAcc::from_delta(delta).finalize(delta)
}

pub(crate) fn tx_hashes_fingerprint(hashes: &[B256]) -> Option<(u64, u64)> {
    if hashes.is_empty() {
        return None;
    }
    let mut w = FastHash128::new(0x2F72_DBBD_7DFD_2F33, 0x7E4C_32A9_11B0_C9F7);
    w.write_u64(u64::try_from(hashes.len()).unwrap_or(u64::MAX));
    for h in hashes {
        w.write_bytes(h.as_slice());
    }
    Some(w.finish())
}

fn probes_fingerprint(probes: &[PositionStateProbe]) -> (u64, u64) {
    let mut w = FastHash128::new(0x243F_6A88_85A3_08D3, 0x1319_8A2E_0370_7344);
    w.write_u64(u64::try_from(probes.len()).unwrap_or(u64::MAX));
    for probe in probes {
        write_probe_fingerprint(&mut w, probe);
    }
    w.finish()
}

fn tx_input_fingerprint(tx_input: &CounterfactualTxInput) -> (u64, u64) {
    let mut w = FastHash128::new(0xA409_3822_299F_31D0, 0x082E_FA98_EC4E_6C89);
    match tx_input {
        CounterfactualTxInput::RawEip2718 {
            tx_hash,
            raw_eip2718,
            sender_override,
        } => {
            w.write_u8(1).write_bytes(tx_hash.as_slice());
            w.write_bytes(raw_eip2718.as_ref());
            if let Some(sender) = sender_override {
                w.write_u8(1).write_address(*sender);
            } else {
                w.write_u8(0);
            }
        }
        CounterfactualTxInput::Structured { tx_hash, request } => {
            w.write_u8(2)
                .write_bytes(tx_hash.as_slice())
                .write_address(request.caller);
            if let Some(to) = request.kind.to() {
                w.write_u8(1).write_address(*to);
            } else {
                w.write_u8(0);
            }
            w.write_bytes(request.data.as_ref())
                .write_u256(request.value)
                .write_u64(request.gas_limit)
                .write_u64(request.nonce)
                .write_u256(U256::from(request.max_fee_per_gas))
                .write_u256(U256::from(request.max_priority_fee_per_gas))
                .write_u8(u8::from(request.is_legacy));
            if let Some(ref env) = request.enveloped_tx {
                w.write_u8(1).write_bytes(env.as_ref());
            } else {
                w.write_u8(0);
            }
            w.write_u64(u64::try_from(request.access_list.0.len()).unwrap_or(u64::MAX));
            for item in &request.access_list.0 {
                w.write_address(item.address);
                for slot in &item.storage_keys {
                    w.write_bytes(slot.as_slice());
                }
            }
        }
    }
    w.finish()
}

fn write_probe_fingerprint(w: &mut FastHash128, probe: &PositionStateProbe) {
    match probe {
        PositionStateProbe::PoolTokenBalance {
            pool,
            token,
            fallback_storage_slot,
            ..
        } => {
            w.write_u8(1).write_address(*pool).write_address(*token);
            match fallback_storage_slot {
                Some(slot) => {
                    w.write_u8(1).write_u256(*slot);
                }
                None => {
                    w.write_u8(0);
                }
            }
        }
        PositionStateProbe::VaultShareRate {
            vault,
            scale_shares,
            ..
        } => {
            w.write_u8(2)
                .write_address(*vault)
                .write_u256(*scale_shares);
        }
        PositionStateProbe::ProxyAndCodehash { target } => {
            w.write_u8(3).write_address(*target);
        }
        other => write_extended_probe_fingerprint(w, other),
    }
}

fn write_extended_probe_fingerprint(w: &mut FastHash128, probe: &PositionStateProbe) {
    match probe {
        PositionStateProbe::SpotTwapDepeg {
            pool,
            spot_call_target,
            spot_call_data,
            spot_word_offset,
            spot_scale_num,
            spot_scale_den,
            twap_call_target,
            twap_call_data,
            twap_word_offset,
            twap_scale_num,
            twap_scale_den,
        } => {
            w.write_u8(4)
                .write_address(*pool)
                .write_address(*spot_call_target)
                .write_bytes(spot_call_data.as_ref())
                .write_u16(*spot_word_offset)
                .write_u256(*spot_scale_num)
                .write_u256(*spot_scale_den)
                .write_address(*twap_call_target)
                .write_bytes(twap_call_data.as_ref())
                .write_u16(*twap_word_offset)
                .write_u256(*twap_scale_num)
                .write_u256(*twap_scale_den);
        }
        PositionStateProbe::LpRange {
            state_call_target,
            state_call_data,
            tick_word_offset,
            metric_word_offset,
            ..
        } => {
            // `pool`, `tick_lower`, and `tick_upper` are never read during `capture_lp_range_probe`
            // (they are applied per position during `reconcile_extended_probe`), so positions with
            // distinct tick bounds on the same pool share pre-probe readings identically.
            w.write_u8(5)
                .write_address(*state_call_target)
                .write_bytes(state_call_data.as_ref())
                .write_u16(*tick_word_offset)
                .write_u16(*metric_word_offset);
        }
        PositionStateProbe::LendingHealth {
            pool,
            account,
            hf_call_data,
            hf_word_offset,
            hf_bps_to_raw_scale,
        } => {
            w.write_u8(6)
                .write_address(*pool)
                .write_address(*account)
                .write_bytes(hf_call_data.as_ref())
                .write_u16(*hf_word_offset)
                .write_u256(*hf_bps_to_raw_scale);
        }
        PositionStateProbe::OracleFeed {
            oracle,
            price_call_data,
            price_word_offset,
            updated_at_word_offset,
            feed_decimals,
            sequencer_uptime_feed,
        } => {
            w.write_u8(7)
                .write_address(*oracle)
                .write_bytes(price_call_data.as_ref())
                .write_u16(*price_word_offset)
                .write_u8(*feed_decimals);
            if let Some(off) = updated_at_word_offset {
                w.write_u8(1).write_u16(*off);
            } else {
                w.write_u8(0);
            }
            if let Some(addr) = sequencer_uptime_feed {
                w.write_u8(1).write_address(*addr);
            } else {
                w.write_u8(0);
            }
        }
        PositionStateProbe::PoolTokenBalance { .. }
        | PositionStateProbe::VaultShareRate { .. }
        | PositionStateProbe::ProxyAndCodehash { .. } => {}
    }
}

/// Reusable warm Stage-2 counterfactual `evm2 1.0.0` simulation session bound to an immutable
/// [`StateOverlayStack`] (`SPEC-14 §3.4`, `TMPO19-24`).
///
/// Retains `evm2`'s warm `InterpreterPool`, `StoragePool`, `cache.contracts` (bytecode + SIMD
/// jump tables), untouched L0 reads, pre-encoded probe calldata, and pin-scoped pre-tx probe
/// readings across candidate transactions on the same block!
#[derive(Debug)]
pub struct CounterfactualSimSession<'a> {
    overlay: &'a StateOverlayStack,
    identity: OverlayStateIdentity,
    session: Evm2ReplaySession<'a, CanonicalStateReader>,
    pre_probe_cache: PreProbeCache,
    post_static_calls: StaticViewCallCache,
    overlay_dirty: bool,
}

impl<'a> CounterfactualSimSession<'a> {
    /// Creates a new warm [`CounterfactualSimSession`] pinned to `overlay` and `chain_sim`.
    #[must_use]
    pub fn new(overlay: &'a StateOverlayStack, chain_sim: ChainSimulator) -> Self {
        let identity = OverlayStateIdentity::from_overlay_stack(overlay);
        let session = overlay.replay_session(chain_sim);
        Self {
            overlay,
            identity,
            session,
            pre_probe_cache: PreProbeCache::default(),
            post_static_calls: StaticViewCallCache::default(),
            overlay_dirty: false,
        }
    }

    /// Resets the underlying `evm2` session to `chain_sim` while keeping warm pools and
    /// `cache.contracts` intact whenever the chain family and upgrade spec match (`TMPO19-24`).
    pub fn reset_for_chain_sim(&mut self, chain_sim: ChainSimulator) {
        self.session.reset_for_chain_sim(chain_sim);
        self.overlay_dirty = false;
    }

    /// Clears only dirty candidate overlay keys while keeping warm `evm2` pools and untouched L0
    /// state hot.
    pub fn clear_overlay(&mut self) {
        self.session.clear_overlay();
        self.overlay_dirty = false;
    }

    /// Executes `tx_input` strictly counterfactually against the warm `evm2` session without
    /// mutating `overlay`, reusing cached pre-tx probe readings and pre-encoded calldata on
    /// matching [`OverlayStateIdentity`] and [`ChainSimulator`] environments.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::Simulation`] on `evm2` validation, budget exhaustion, or missing
    /// canonical witness state.
    pub fn simulate_counterfactual_tx(
        &mut self,
        tx_input: &CounterfactualTxInput,
        probes: &[PositionStateProbe],
        triggers: &ProtectTriggers,
        pinned_codehashes: &HashSet<B256>,
        watched_addresses: &HashSet<Address>,
        cfg: CounterfactualSimConfig,
    ) -> Result<CounterfactualSimResult, SentinelError> {
        if self.overlay_dirty {
            self.session.clear_overlay();
            self.overlay_dirty = false;
        }
        let chain_sim = self.session.chain_sim().share();
        let cached = self.pre_probe_cache.get_or_capture(
            &self.identity,
            &chain_sim,
            &mut self.session,
            probes,
        )?;
        self.overlay_dirty = true;
        self.post_static_calls.clear();
        let res = execute_counterfactual_with_cached_pre(
            self.overlay,
            self.identity.pin.effective_timestamp,
            &mut self.session,
            tx_input,
            probes,
            &cached,
            triggers,
            pinned_codehashes,
            watched_addresses,
            cfg,
            Some(&mut self.post_static_calls),
        );
        self.post_static_calls.clear();
        self.session.clear_overlay();
        self.overlay_dirty = false;
        res
    }

    /// Runs the Layer-1 anti-bait `COINBASE` / `GASPRICE` consistency probe reusing this warm
    /// `evm2` session across `baseline_sim` and `perturbed_sim` via [`Self::reset_for_chain_sim`].
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::Simulation`] on missing witness state or malformed transaction input.
    pub fn probe_coinbase_and_gasprice_bait(
        &mut self,
        baseline_sim: ChainSimulator,
        perturbed_sim: ChainSimulator,
        tx_input: &CounterfactualTxInput,
        cfg: CounterfactualSimConfig,
    ) -> Result<bool, SentinelError> {
        let opts = ReplayOptions::counterfactual(cfg.max_call_frames, cfg.memory_limit_bytes);
        self.session.reset_for_chain_sim(baseline_sim);
        let base_out = execute_tx_input(&mut self.session, tx_input, opts)?;
        self.session.reset_for_chain_sim(perturbed_sim);
        let alt_out = execute_tx_input(&mut self.session, tx_input, opts)?;
        self.session.clear_overlay();
        self.overlay_dirty = false;
        Ok(base_out.status == alt_out.status
            && base_out.state_delta.storage == alt_out.state_delta.storage
            && base_out.logs.len() == alt_out.logs.len())
    }
}

/// Borrowed per-position probe & trigger descriptor passed to
/// [`OwnedCounterfactualSimSession::simulate_counterfactual_tx_for_positions`].
#[derive(Clone, Copy, Debug)]
pub struct PositionProbeBatchItem<'a> {
    /// Monitored position identifier.
    pub position_key: B256,
    /// Pre/post state probes belonging to this position.
    pub probes: &'a [PositionStateProbe],
    /// Policy trigger thresholds for this position.
    pub triggers: &'a ProtectTriggers,
}

/// Per-position counterfactual probe & trigger evaluation produced from a single shared EVM
/// transaction execution.
#[derive(Clone, Debug)]
pub struct PositionTriggerEval {
    /// Monitored position identifier.
    pub position_key: B256,
    /// Pre- and post-tx deterministic trigger observations.
    pub observations: TriggerObservations,
    /// Pre- and post-tx state probes that failed and were preserved as `Unknown`.
    pub probe_failures: Vec<ProbeReadFailure>,
    /// Deterministic triggers that fired under this position's policy.
    pub fired_triggers: Vec<FiredTrigger>,
    /// Pre-tx realizable portfolio value (`V_pre`).
    pub v_pre_base: U256,
    /// Counterfactual unprotected post-tx portfolio value (`V_post,unprotected`).
    pub v_post_unprotected_base: U256,
    /// Avoidable loss `sat_sub(v_pre_base, v_post_unprotected_base)`.
    pub delta_loss_base: U256,
}

/// Immutable snapshot of manifest-pinned runtime codehashes and watched addresses shared cheaply
/// across off-reactor simulation workers via `Arc` without per-tx `HashSet` cloning.
#[derive(Clone, Debug, Default)]
pub struct SentinelWatchSnapshot {
    pinned_codehashes: HashSet<B256>,
    watched_addresses: HashSet<Address>,
}

impl SentinelWatchSnapshot {
    /// Builds a new snapshot from exact codehash and watched-address iterators.
    #[must_use]
    pub fn from_iters(
        pinned_codehashes: impl IntoIterator<Item = B256>,
        watched_addresses: impl IntoIterator<Item = Address>,
    ) -> Self {
        Self {
            pinned_codehashes: pinned_codehashes.into_iter().collect(),
            watched_addresses: watched_addresses.into_iter().collect(),
        }
    }

    /// Returns the manifest-pinned codehash set.
    #[must_use]
    pub const fn pinned_codehashes(&self) -> &HashSet<B256> {
        &self.pinned_codehashes
    }

    /// Returns the watched address set.
    #[must_use]
    pub const fn watched_addresses(&self) -> &HashSet<Address> {
        &self.watched_addresses
    }
}

/// Complete single-execution counterfactual batch across `P` monitored positions (`SPEC-14 §3.4`).
#[derive(Clone, Debug)]
pub struct SharedCounterfactualBatch {
    /// Evaluated candidate transaction hash.
    pub tx_hash: B256,
    /// Single counterfactual `evm2` execution outcome shared across all `P` positions.
    pub outcome: ReplayTxOutcome,
    /// Single extracted structural/security diff shared across all `P` positions.
    pub structural: StructuralDiffSignals,
    /// Per-position probe readings, trigger evaluations, and portfolio deltas in input order.
    pub positions: Vec<PositionTriggerEval>,
}

/// Owned `'static` warm counterfactual `evm2 1.0.0` simulation session suitable for dedicated
/// simulation worker threads (e.g., Reth `ExEx` mempool and Flashblocks evaluation off the async
/// reactor).
#[derive(Debug)]
pub struct OwnedCounterfactualSimSession {
    identity: OverlayStateIdentity,
    overlay_reader: Arc<SharedOverlayReader>,
    session: Evm2ReplaySession<'static, SharedOverlayReader>,
    pre_probe_cache: PreProbeCache,
    post_static_calls: StaticViewCallCache,
    overlay_dirty: bool,
}

impl OwnedCounterfactualSimSession {
    /// Creates a new owned warm [`OwnedCounterfactualSimSession`] pinned to canonical-only
    /// `(pin, canonical, chain_sim)`.
    #[must_use]
    pub fn new(
        pin: OverlayPin,
        canonical: Arc<CanonicalStateReader>,
        chain_sim: ChainSimulator,
    ) -> Self {
        let overlay_reader = Arc::new(SharedOverlayReader::canonical_only(pin, canonical));
        Self::new_with_overlay(overlay_reader, chain_sim)
    }

    /// Creates a new owned warm [`OwnedCounterfactualSimSession`] backed by a full 3-layer
    /// [`SharedOverlayReader`] (`L0` canonical + `L1` preconf + `L2` mempool).
    #[must_use]
    pub fn new_with_overlay(
        overlay_reader: Arc<SharedOverlayReader>,
        chain_sim: ChainSimulator,
    ) -> Self {
        let identity = overlay_reader.identity();
        let session = Evm2ReplaySession::new_owned(chain_sim, Arc::clone(&overlay_reader));
        Self {
            identity,
            overlay_reader,
            session,
            pre_probe_cache: PreProbeCache::default(),
            post_static_calls: StaticViewCallCache::default(),
            overlay_dirty: false,
        }
    }

    /// Returns the active [`OverlayPin`] bound to this session.
    #[must_use]
    pub const fn pin(&self) -> OverlayPin {
        self.identity.pin
    }

    /// Returns the full 3-layer [`OverlayStateIdentity`] bound to this session.
    #[must_use]
    pub const fn overlay_identity(&self) -> OverlayStateIdentity {
        self.identity
    }

    /// Resets the underlying `evm2` session to `chain_sim` when staying on the same overlay reader.
    pub fn reset_for_chain_sim(&mut self, chain_sim: ChainSimulator) {
        self.session.reset_for_chain_sim(chain_sim);
        self.overlay_dirty = false;
    }

    /// Executes `tx_input` **once** against the warm `evm2` session and evaluates all `positions`
    /// against the single committed post-tx state with exact `(target, calldata)` pre/post static
    /// probe deduplication before resetting dirty overlay keys (`TMPO19-24`).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::Simulation`] on `evm2` execution or witness read failure.
    pub fn simulate_counterfactual_tx_for_positions(
        &mut self,
        tx_input: &CounterfactualTxInput,
        positions: &[PositionProbeBatchItem<'_>],
        pinned_codehashes: &HashSet<B256>,
        watched_addresses: &HashSet<Address>,
        cfg: CounterfactualSimConfig,
    ) -> Result<SharedCounterfactualBatch, SentinelError> {
        if self.overlay_dirty {
            self.session.clear_overlay();
            self.overlay_dirty = false;
        }
        // 1. Warm all positions' pre-tx probe readings BEFORE mutating session state. Retain the
        //    returned `Arc<CachedPreProbes>` handles directly so cache rollover never evicts an
        //    in-flight batch entry and Step 4 skips repeat lookups. Shared `(target, calldata)`
        //    calls across positions are deduplicated inside `pre_probe_cache.static_calls`.
        let identity = self.overlay_reader.identity();
        let pin = identity.pin;
        let chain_sim = self.session.chain_sim().share();
        let mut warmed_pre = Vec::with_capacity(positions.len());
        for pos in positions {
            warmed_pre.push(self.pre_probe_cache.get_or_capture(
                &identity,
                &chain_sim,
                &mut self.session,
                pos.probes,
            )?);
        }

        // 2. Execute tx_input ONCE in Commit mode so post-tx state is immediately live in CacheDB.
        let opts = ReplayOptions::counterfactual(cfg.max_call_frames, cfg.memory_limit_bytes)
            .with_commit_mode(ReplayCommitMode::Commit);
        self.overlay_dirty = true;
        let outcome = match execute_tx_input(&mut self.session, tx_input, opts) {
            Ok(out) => out,
            Err(err) => {
                self.session.clear_overlay();
                self.overlay_dirty = false;
                return Err(err);
            }
        };

        // 3. Extract structural signals & enrich proxy getters ONCE for the transaction against
        //    the exact pre-tx layered state (`L2 -> L1 -> L0`).
        self.post_static_calls.clear();
        let mut structural = extract_structural_diff_signals(
            &outcome,
            self.overlay_reader.as_ref(),
            pinned_codehashes,
            watched_addresses,
        );
        if outcome.is_success() {
            enrich_proxy_getter_selectors(
                &mut self.session,
                Some(&mut self.post_static_calls),
                &mut structural.admin_mutations,
            );
        }

        // 4. Evaluate each position's post-tx probes & triggers against the live committed state,
        //    deduplicating identical `(target, calldata)` reads strictly within this single
        //    transaction's post-tx state snapshot.
        let effective_timestamp = pin.effective_timestamp;
        let mut per_pos = Vec::with_capacity(positions.len());
        let eval_res = (|| -> Result<(), SentinelError> {
            for (pos, cached_pre) in positions.iter().zip(warmed_pre) {
                let mut observations = TriggerObservations::default();
                let mut probe_failures = Vec::with_capacity(cached_pre.pre_failures.len());
                probe_failures.extend_from_slice(&cached_pre.pre_failures);
                let (v_pre_base, v_post_unprotected_base) = if outcome.is_success() {
                    let (post_readings, post_failures) = capture_post_probe_readings_with_calldata(
                        &mut self.session,
                        pos.probes,
                        &cached_pre.encoded_calldata,
                        &cached_pre.pre_readings,
                        &outcome.state_delta,
                        Some(&mut self.post_static_calls),
                    )?;
                    probe_failures.extend(post_failures);
                    reconcile_probe_observations(
                        &mut self.session,
                        Some(&mut self.post_static_calls),
                        pos.probes,
                        &cached_pre.pre_readings,
                        &post_readings,
                        effective_timestamp,
                        &mut observations,
                    )
                } else {
                    let pre_val = sum_pre_probe_values(pos.probes, &cached_pre.pre_readings);
                    (pre_val, pre_val)
                };
                observations
                    .admin_mutations
                    .extend(structural.admin_mutations.iter().copied());
                let fired_triggers = evaluate_triggers(pos.triggers, &observations);
                let delta_loss_base = v_pre_base.saturating_sub(v_post_unprotected_base);
                per_pos.push(PositionTriggerEval {
                    position_key: pos.position_key,
                    observations,
                    probe_failures,
                    fired_triggers,
                    v_pre_base,
                    v_post_unprotected_base,
                    delta_loss_base,
                });
            }
            Ok(())
        })();

        self.post_static_calls.clear();
        self.session.clear_overlay();
        self.overlay_dirty = false;
        eval_res?;

        Ok(SharedCounterfactualBatch {
            tx_hash: tx_input.tx_hash(),
            outcome,
            structural,
            positions: per_pos,
        })
    }

    /// Executes `tx_input` **once** against the warm `evm2` session using a shared
    /// [`SentinelWatchSnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::Simulation`] on `evm2` execution or witness read failure.
    pub fn simulate_counterfactual_tx_for_positions_with_snapshot(
        &mut self,
        tx_input: &CounterfactualTxInput,
        positions: &[PositionProbeBatchItem<'_>],
        watch: &SentinelWatchSnapshot,
        cfg: CounterfactualSimConfig,
    ) -> Result<SharedCounterfactualBatch, SentinelError> {
        self.simulate_counterfactual_tx_for_positions(
            tx_input,
            positions,
            watch.pinned_codehashes(),
            watch.watched_addresses(),
            cfg,
        )
    }
}

/// Weak-referenced 3-layer overlay reader kept inside thread-local warm `Evm2ReplaySession` slots
/// so dropping or advancing [`crate::engine::SentinelEngine`] on ANY thread immediately releases
/// strong handles to MDBX/Nitro worker channels and old `CoWStateDelta` overlays (preventing
/// cross-thread shutdown stalls and stale state retention).
struct WeakOverlayReader {
    weak: Weak<SharedOverlayReader>,
    chain: Chain,
    block_hash: B256,
}

impl WeakOverlayReader {
    fn upgrade(&self) -> Result<Arc<SharedOverlayReader>, SimError> {
        self.weak.upgrade().ok_or_else(|| SimError::RpcUnavailable {
            chain: self.chain,
            block_hash: self.block_hash,
            reason: "sentinel overlay state reader dropped".to_owned(),
        })
    }
}

impl SimStateRead for WeakOverlayReader {
    #[inline]
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        self.upgrade()?.basic_account(address)
    }

    #[inline]
    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        self.upgrade()?.code_by_hash(code_hash)
    }

    #[inline]
    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        self.upgrade()?.storage_at(address, slot)
    }

    #[inline]
    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        self.upgrade()?.block_hash(number)
    }
}

struct WarmTlsSimSlot {
    engine_id: u64,
    identity: OverlayStateIdentity,
    overlay_ptr: usize,
    session: Evm2ReplaySession<'static, WeakOverlayReader>,
    active_tx_key: Option<(B256, (u64, u64))>,
    overlay_dirty: bool,
}

thread_local! {
    static WARM_TLS_SIM_SESSION: RefCell<Option<WarmTlsSimSlot>> = const { RefCell::new(None) };
}

pub(crate) fn clear_warm_tls_session_for_engine(engine_id: u64) {
    let _ = WARM_TLS_SIM_SESSION.try_with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut()
            && guard
                .as_ref()
                .is_some_and(|slot| slot.engine_id == engine_id)
        {
            *guard = None;
        }
    });
}

#[derive(Clone, Debug)]
struct CachedTxExecCore {
    outcome: ReplayTxOutcome,
    structural: StructuralDiffSignals,
}

fn duplicate_exec_core(core: &CachedTxExecCore) -> CachedTxExecCore {
    core.clone()
}

/// Inline-to-hash set for `seen_positions` in [`CachedMultiPositionTx`]: zero heap allocation up
/// to 16 positions and `O(1)` lookup/insert for 500–5,000+ position fleets (eliminates `O(P^2)`
/// linear scans).
#[derive(Debug)]
struct SmallB256Set {
    inline: SmallVec<[B256; 16]>,
    spill: Option<HashSet<B256>>,
}

impl SmallB256Set {
    #[inline]
    fn with_first(first: B256) -> Self {
        let mut inline = SmallVec::new();
        inline.push(first);
        Self {
            inline,
            spill: None,
        }
    }

    #[inline]
    fn contains(&self, key: &B256) -> bool {
        self.spill
            .as_ref()
            .map_or_else(|| self.inline.contains(key), |set| set.contains(key))
    }

    #[inline]
    fn insert(&mut self, key: B256) {
        if let Some(set) = self.spill.as_mut() {
            set.insert(key);
            return;
        }
        if self.inline.contains(&key) {
            return;
        }
        if self.inline.len() < 16 {
            self.inline.push(key);
        } else {
            let mut set = HashSet::with_capacity(32);
            for existing in self.inline.drain(..) {
                set.insert(existing);
            }
            set.insert(key);
            self.spill = Some(set);
        }
    }
}

#[derive(Debug)]
struct CachedMultiPositionTx {
    identity: OverlayStateIdentity,
    overlay_ptr: usize,
    chain_sim: ChainSimulator,
    tx_hash: B256,
    tx_input_fp: (u64, u64),
    cfg: CounterfactualSimConfig,
    watchlist_revision: u64,
    pinned_codehashes_len: usize,
    seen_positions: SmallB256Set,
    core: CachedTxExecCore,
    post_static_calls: StaticViewCallCache,
}

/// Full-overlay-identity-scoped single-tx multi-position deduplication cache (`SPEC-14 §3.4`).
///
/// Reuses the exact `evm2` transaction execution, structural diff, and post-tx read-only
/// `(target, calldata)` static probe outputs when multiple distinct `position_key`s evaluate the
/// same candidate transaction against the exact same immutable
/// `(OverlayStateIdentity, overlay_ptr, ChainSimulator, Watchlist, Config)` across L0 canonical,
/// L1 Flashblocks (`preconf = Some`), and L2 mempool (`mempool = Some`). Whenever ANY overlay
/// layer changes OR the SAME `position_key` re-evaluates the transaction, the cache misses and
/// executes the EVM in full.
#[derive(Debug, Default)]
pub(crate) struct MultiPositionTxCache {
    entry: Option<CachedMultiPositionTx>,
}

impl MultiPositionTxCache {
    pub(crate) fn clear(&mut self) {
        self.entry = None;
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "checks all execution-pin and full 3-layer overlay identity invariants before reusing a shared tx outcome"
    )]
    fn matches_for_new_position(
        &self,
        identity: &OverlayStateIdentity,
        overlay_ptr: usize,
        chain_sim: &ChainSimulator,
        tx_hash: B256,
        tx_input_fp: (u64, u64),
        cfg: CounterfactualSimConfig,
        watchlist_revision: u64,
        pinned_codehashes_len: usize,
        position_key: B256,
    ) -> bool {
        self.entry.as_ref().is_some_and(|cached| {
            cached.identity == *identity
                && cached.overlay_ptr == overlay_ptr
                && cached.tx_hash == tx_hash
                && cached.tx_input_fp == tx_input_fp
                && cached.cfg == cfg
                && cached.watchlist_revision == watchlist_revision
                && cached.pinned_codehashes_len == pinned_codehashes_len
                && cached.chain_sim.same_execution_env(chain_sim)
                && !cached.seen_positions.contains(&position_key)
        })
    }
}

fn execute_tx_input<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    tx_input: &CounterfactualTxInput,
    opts: ReplayOptions,
) -> Result<ReplayTxOutcome, SentinelError> {
    let outcome = match tx_input {
        CounterfactualTxInput::RawEip2718 {
            raw_eip2718,
            sender_override,
            ..
        } => session.execute_raw_eip2718_tx(raw_eip2718.as_ref(), *sender_override, opts)?,
        CounterfactualTxInput::Structured { request, .. } => session.execute_tx(request, opts)?,
    };
    Ok(outcome)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal counterfactual executor sharing warm session, cached pre-probes, post-tx probe dedup cache, and policy sets"
)]
fn execute_counterfactual_with_cached_pre<S: SimStateRead, B: SimStateRead>(
    pre_state: &S,
    effective_timestamp: u64,
    session: &mut Evm2ReplaySession<'_, B>,
    tx_input: &CounterfactualTxInput,
    probes: &[PositionStateProbe],
    cached_pre: &CachedPreProbes,
    triggers: &ProtectTriggers,
    pinned_codehashes: &HashSet<B256>,
    watched_addresses: &HashSet<Address>,
    cfg: CounterfactualSimConfig,
    mut post_view_cache: Option<&mut StaticViewCallCache>,
) -> Result<CounterfactualSimResult, SentinelError> {
    // Execute in Commit mode on the caller-managed clean session so post-tx state is immediately
    // live in `CacheDB` without a redundant `apply_overlay_delta(&outcome.state_delta)` pass.
    let opts = ReplayOptions::counterfactual(cfg.max_call_frames, cfg.memory_limit_bytes)
        .with_commit_mode(ReplayCommitMode::Commit);
    let outcome = execute_tx_input(session, tx_input, opts)?;

    let mut observations = TriggerObservations::default();
    let mut probe_failures = Vec::with_capacity(cached_pre.pre_failures.len());
    probe_failures.extend_from_slice(&cached_pre.pre_failures);
    let (v_pre_base, v_post_unprotected_base) = if outcome.is_success() {
        let (post_readings, post_failures) = capture_post_probe_readings_with_calldata(
            session,
            probes,
            &cached_pre.encoded_calldata,
            &cached_pre.pre_readings,
            &outcome.state_delta,
            post_view_cache.as_deref_mut(),
        )?;
        probe_failures.extend(post_failures);
        reconcile_probe_observations(
            session,
            post_view_cache.as_deref_mut(),
            probes,
            &cached_pre.pre_readings,
            &post_readings,
            effective_timestamp,
            &mut observations,
        )
    } else {
        let pre_val = sum_pre_probe_values(probes, &cached_pre.pre_readings);
        (pre_val, pre_val)
    };

    let mut structural =
        extract_structural_diff_signals(&outcome, pre_state, pinned_codehashes, watched_addresses);
    if outcome.is_success() {
        enrich_proxy_getter_selectors(session, post_view_cache, &mut structural.admin_mutations);
    }
    observations
        .admin_mutations
        .extend(structural.admin_mutations.iter().copied());

    let fired_triggers = evaluate_triggers(triggers, &observations);
    let delta_loss_base = v_pre_base.saturating_sub(v_post_unprotected_base);

    Ok(CounterfactualSimResult {
        tx_hash: tx_input.tx_hash(),
        outcome,
        structural,
        observations,
        probe_failures,
        fired_triggers,
        v_pre_base,
        v_post_unprotected_base,
        delta_loss_base,
    })
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "warm thread-local evm2 session + multi-position single-tx & probe deduplication entry point across L0/L1/L2"
)]
pub(crate) fn simulate_counterfactual_tx_warm_tls(
    engine_id: u64,
    overlay_reader: &Arc<SharedOverlayReader>,
    chain_sim: &ChainSimulator,
    position_key: B256,
    tx_input: &CounterfactualTxInput,
    probes: &[PositionStateProbe],
    triggers: &ProtectTriggers,
    pinned_codehashes: &HashSet<B256>,
    watched_addresses: &HashSet<Address>,
    watchlist_revision: u64,
    cfg: CounterfactualSimConfig,
    pre_probe_cache: &mut PreProbeCache,
    multi_pos_tx_cache: &mut MultiPositionTxCache,
) -> Result<CounterfactualSimResult, SentinelError> {
    let identity = overlay_reader.identity();
    let pin = identity.pin;
    let tx_hash = tx_input.tx_hash();
    let tx_input_fp = tx_input_fingerprint(tx_input);
    let overlay_ptr = Arc::as_ptr(overlay_reader).addr();

    let tls_result = WARM_TLS_SIM_SESSION.try_with(|cell| {
        let Ok(mut slot_opt) = cell.try_borrow_mut() else {
            return None;
        };

        let needs_rebuild = slot_opt.as_ref().is_none_or(|slot| {
            slot.engine_id != engine_id
                || slot.identity != identity
                || slot.overlay_ptr != overlay_ptr
        });
        if needs_rebuild {
            let weak_reader = Arc::new(WeakOverlayReader {
                weak: Arc::downgrade(overlay_reader),
                chain: pin.chain,
                block_hash: pin.canonical_block_hash,
            });
            let session = Evm2ReplaySession::new_owned(chain_sim.share(), weak_reader);
            *slot_opt = Some(WarmTlsSimSlot {
                engine_id,
                identity,
                overlay_ptr,
                session,
                active_tx_key: None,
                overlay_dirty: false,
            });
        }

        let slot = slot_opt.as_mut()?;

        // Synchronize the warm TLS session's `ChainSimulator` BEFORE checking multi-position reuse
        // so perturbed block/fee/coinbase contexts never evaluate pre/post probes against a stale
        // execution environment on the same overlay identity.
        if !slot.session.chain_sim().same_execution_env(chain_sim) {
            slot.session.reset_for_chain_sim(chain_sim.share());
            slot.overlay_dirty = false;
            slot.active_tx_key = None;
        }

        // Multi-position reuse path: same (identity, overlay_ptr, chain_sim, tx_input, cfg,
        // watchlist) on a NEW distinct position_key reuses the single EVM execution, structural
        // signals, and deduplicated post-tx `(target, calldata)` probe outputs.
        if multi_pos_tx_cache.matches_for_new_position(
            &identity,
            overlay_ptr,
            chain_sim,
            tx_hash,
            tx_input_fp,
            cfg,
            watchlist_revision,
            pinned_codehashes.len(),
            position_key,
        ) && let Some(cached_entry) = multi_pos_tx_cache.entry.as_mut()
        {
            cached_entry.seen_positions.insert(position_key);
            let core = duplicate_exec_core(&cached_entry.core);
            let res = (|| -> Result<CounterfactualSimResult, SentinelError> {
                let cached_pre =
                    if let Some(hit) = pre_probe_cache.get_cached(&identity, chain_sim, probes) {
                        hit
                    } else {
                        if slot.overlay_dirty {
                            slot.session.clear_overlay();
                            slot.overlay_dirty = false;
                            slot.active_tx_key = None;
                        }
                        pre_probe_cache.get_or_capture(
                            &identity,
                            chain_sim,
                            &mut slot.session,
                            probes,
                        )?
                    };

                let mut observations = TriggerObservations::default();
                let mut probe_failures = Vec::with_capacity(cached_pre.pre_failures.len());
                probe_failures.extend_from_slice(&cached_pre.pre_failures);
                let (v_pre_base, v_post_unprotected_base) = if core.outcome.is_success() {
                    if slot.active_tx_key != Some((tx_hash, tx_input_fp)) {
                        if slot.overlay_dirty {
                            slot.session.clear_overlay();
                        }
                        slot.session.apply_overlay_delta(&core.outcome.state_delta);
                        slot.overlay_dirty = true;
                        slot.active_tx_key = Some((tx_hash, tx_input_fp));
                    }
                    let (post_readings, post_failures) = capture_post_probe_readings_with_calldata(
                        &mut slot.session,
                        probes,
                        &cached_pre.encoded_calldata,
                        &cached_pre.pre_readings,
                        &core.outcome.state_delta,
                        Some(&mut cached_entry.post_static_calls),
                    )?;
                    probe_failures.extend(post_failures);
                    reconcile_probe_observations(
                        &mut slot.session,
                        Some(&mut cached_entry.post_static_calls),
                        probes,
                        &cached_pre.pre_readings,
                        &post_readings,
                        pin.effective_timestamp,
                        &mut observations,
                    )
                } else {
                    let pre_val = sum_pre_probe_values(probes, &cached_pre.pre_readings);
                    (pre_val, pre_val)
                };

                observations
                    .admin_mutations
                    .extend(core.structural.admin_mutations.iter().copied());
                let fired_triggers = evaluate_triggers(triggers, &observations);
                let delta_loss_base = v_pre_base.saturating_sub(v_post_unprotected_base);
                Ok(CounterfactualSimResult {
                    tx_hash,
                    outcome: core.outcome,
                    structural: core.structural,
                    observations,
                    probe_failures,
                    fired_triggers,
                    v_pre_base,
                    v_post_unprotected_base,
                    delta_loss_base,
                })
            })();
            return Some(res);
        }

        // Fresh EVM execution path (first position for this tx or repeated evaluation of an
        // already-seen position_key).
        multi_pos_tx_cache.clear();
        slot.active_tx_key = None;
        if slot.overlay_dirty {
            slot.session.clear_overlay();
            slot.overlay_dirty = false;
        }

        let res = (|| -> Result<CounterfactualSimResult, SentinelError> {
            let cached_pre =
                pre_probe_cache.get_or_capture(&identity, chain_sim, &mut slot.session, probes)?;
            slot.overlay_dirty = true;
            let mut post_static_calls = StaticViewCallCache::default();
            let sim_res = execute_counterfactual_with_cached_pre(
                overlay_reader.as_ref(),
                pin.effective_timestamp,
                &mut slot.session,
                tx_input,
                probes,
                &cached_pre,
                triggers,
                pinned_codehashes,
                watched_addresses,
                cfg,
                Some(&mut post_static_calls),
            );
            match sim_res {
                Ok(result) => {
                    if result.outcome.is_success() {
                        slot.active_tx_key = Some((tx_hash, tx_input_fp));
                    } else {
                        slot.session.clear_overlay();
                        slot.overlay_dirty = false;
                        slot.active_tx_key = None;
                    }
                    let core = CachedTxExecCore {
                        outcome: result.outcome,
                        structural: result.structural,
                    };
                    let returned_core = duplicate_exec_core(&core);
                    multi_pos_tx_cache.entry = Some(CachedMultiPositionTx {
                        identity,
                        overlay_ptr,
                        chain_sim: chain_sim.share(),
                        tx_hash,
                        tx_input_fp,
                        cfg,
                        watchlist_revision,
                        pinned_codehashes_len: pinned_codehashes.len(),
                        seen_positions: SmallB256Set::with_first(position_key),
                        core,
                        post_static_calls,
                    });
                    Ok(CounterfactualSimResult {
                        tx_hash: result.tx_hash,
                        outcome: returned_core.outcome,
                        structural: returned_core.structural,
                        observations: result.observations,
                        probe_failures: result.probe_failures,
                        fired_triggers: result.fired_triggers,
                        v_pre_base: result.v_pre_base,
                        v_post_unprotected_base: result.v_post_unprotected_base,
                        delta_loss_base: result.delta_loss_base,
                    })
                }
                Err(err) => {
                    slot.session.clear_overlay();
                    slot.overlay_dirty = false;
                    slot.active_tx_key = None;
                    Err(err)
                }
            }
        })();
        Some(res)
    });

    if let Ok(Some(res)) = tls_result {
        return res;
    }

    // Fallback when TLS slot is unavailable (e.g., reentrant borrow or thread teardown): execute
    // directly against `overlay_reader` with full 3-layer overlay identity hygiene.
    let mut session = Evm2ReplaySession::new_owned(chain_sim.share(), Arc::clone(overlay_reader));
    let cached = pre_probe_cache.get_or_capture(&identity, chain_sim, &mut session, probes)?;
    let mut post_static_calls = StaticViewCallCache::default();
    execute_counterfactual_with_cached_pre(
        overlay_reader.as_ref(),
        pin.effective_timestamp,
        &mut session,
        tx_input,
        probes,
        &cached,
        triggers,
        pinned_codehashes,
        watched_addresses,
        cfg,
        Some(&mut post_static_calls),
    )
}

/// Executes `tx_input` strictly counterfactually (`ReplayCommitMode::Discard`) against `overlay`.
///
/// Evaluates pre- and post-tx `probes`, extracts structural diff signals, and evaluates all 7
/// deterministic trigger classes (`SPEC-14 §3.2 & §3.4`).
///
/// # Errors
///
/// Returns [`SentinelError::Simulation`] on `evm2` validation, budget exhaustion, or missing
/// canonical witness state.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit counterfactual simulation context, probes, policy triggers, and pin sets"
)]
pub fn simulate_counterfactual_tx(
    overlay: &StateOverlayStack,
    chain_sim: ChainSimulator,
    tx_input: &CounterfactualTxInput,
    probes: &[PositionStateProbe],
    triggers: &ProtectTriggers,
    pinned_codehashes: &HashSet<B256>,
    watched_addresses: &HashSet<Address>,
    cfg: CounterfactualSimConfig,
) -> Result<CounterfactualSimResult, SentinelError> {
    let mut session = overlay.replay_session(chain_sim);
    let encoded_calldata: Vec<Option<Bytes>> = probes
        .iter()
        .map(PositionStateProbe::encode_calldata)
        .collect();
    let mut pre_view_cache = (probes.len() > 1).then(StaticViewCallCache::default);
    let (pre_readings, pre_failures) = capture_probe_readings_with_calldata(
        &mut session,
        probes,
        &encoded_calldata,
        pre_view_cache.as_mut(),
    )?;
    let cached = CachedPreProbes {
        encoded_calldata,
        pre_readings,
        pre_failures,
    };
    let mut post_view_cache = (probes.len() > 1).then(StaticViewCallCache::default);
    execute_counterfactual_with_cached_pre(
        overlay,
        overlay.pin().effective_timestamp,
        &mut session,
        tx_input,
        probes,
        &cached,
        triggers,
        pinned_codehashes,
        watched_addresses,
        cfg,
        post_view_cache.as_mut(),
    )
}

/// Verifies whether executing `exit_tx` BEFORE `threat_tx` (`[T_exit, T_threat]`) preserves
/// `threat_tx` execution success, qualifying for `L1AtomicFrontrunIfPreserving` with
/// `canRevert: false` (`SPEC-14 §3.5`).
///
/// Runs inside a disposable `Evm2ReplaySession` without mutating `overlay`.
///
/// # Errors
///
/// Returns [`SentinelError::Simulation`] if simulation fails on missing state witnesses.
pub fn simulate_frontrun_preserving(
    overlay: &StateOverlayStack,
    chain_sim: ChainSimulator,
    exit_tx: &CounterfactualTxInput,
    threat_tx: &CounterfactualTxInput,
    cfg: CounterfactualSimConfig,
) -> Result<bool, SentinelError> {
    let mut session = overlay.replay_session(chain_sim);
    let commit_opts =
        ReplayOptions::candidate_screening(cfg.max_call_frames, cfg.memory_limit_bytes)
            .with_commit_mode(ReplayCommitMode::Commit);

    let exit_outcome = match exit_tx {
        CounterfactualTxInput::RawEip2718 {
            raw_eip2718,
            sender_override,
            ..
        } => session.execute_raw_eip2718_tx(raw_eip2718.as_ref(), *sender_override, commit_opts)?,
        CounterfactualTxInput::Structured { request, .. } => {
            session.execute_tx(request, commit_opts)?
        }
    };
    if !exit_outcome.is_success() {
        return Ok(false);
    }

    let threat_opts = ReplayOptions::counterfactual(cfg.max_call_frames, cfg.memory_limit_bytes);
    let threat_outcome = match threat_tx {
        CounterfactualTxInput::RawEip2718 {
            raw_eip2718,
            sender_override,
            ..
        } => session.execute_raw_eip2718_tx(raw_eip2718.as_ref(), *sender_override, threat_opts)?,
        CounterfactualTxInput::Structured { request, .. } => {
            session.execute_tx(request, threat_opts)?
        }
    };
    Ok(threat_outcome.is_success())
}

/// Layer-1 anti-bait probe detecting `COINBASE` / `GASPRICE`-conditional decoy transactions
/// (`SPEC-14 §3.5`).
///
/// Compares counterfactual execution under `baseline_sim` vs an alternative `perturbed_sim`
/// (different coinbase / gas-price context). Returns `Ok(true)` when execution status and storage
/// mutations remain consistent across both builder contexts, or `Ok(false)` when a
/// builder-conditional bait divergence is detected.
///
/// # Errors
///
/// Returns [`SentinelError::Simulation`] on missing witness state or malformed transaction input.
pub fn probe_coinbase_and_gasprice_bait(
    overlay: &StateOverlayStack,
    baseline_sim: ChainSimulator,
    perturbed_sim: ChainSimulator,
    tx_input: &CounterfactualTxInput,
    cfg: CounterfactualSimConfig,
) -> Result<bool, SentinelError> {
    let opts = ReplayOptions::counterfactual(cfg.max_call_frames, cfg.memory_limit_bytes);

    let mut session = overlay.replay_session(baseline_sim);
    let base_out = execute_tx_input(&mut session, tx_input, opts)?;
    session.reset_for_chain_sim(perturbed_sim);
    let alt_out = execute_tx_input(&mut session, tx_input, opts)?;

    if base_out.status != alt_out.status {
        return Ok(false);
    }
    if base_out.state_delta.storage != alt_out.state_delta.storage {
        return Ok(false);
    }
    if base_out.logs.len() != alt_out.logs.len() {
        return Ok(false);
    }
    Ok(true)
}

// Zero counts mean an address was touched through bytecode or a state change only.
// A single table gives both the distinct address count and target-only reentrancy.
struct SmallAddrCountMap {
    inline: SmallVec<[(Address, u32); 16]>,
    spill: Option<HashMap<Address, u32>>,
}

impl SmallAddrCountMap {
    #[inline]
    fn new() -> Self {
        Self {
            inline: SmallVec::new(),
            spill: None,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.spill.as_ref().map_or(self.inline.len(), HashMap::len)
    }

    #[inline]
    fn record(&mut self, addr: Address, calls: u32) -> u32 {
        if let Some(map) = self.spill.as_mut() {
            let entry = map.entry(addr).or_insert(0);
            *entry = entry.saturating_add(calls);
            return *entry;
        }
        for (existing, count) in &mut self.inline {
            if *existing == addr {
                *count = count.saturating_add(calls);
                return *count;
            }
        }
        if self.inline.len() < 16 {
            self.inline.push((addr, calls));
        } else {
            let mut map = HashMap::with_capacity(32);
            for (k, v) in self.inline.drain(..) {
                map.insert(k, v);
            }
            map.insert(addr, calls);
            self.spill = Some(map);
        }
        calls
    }
}

/// Extracts deterministic [`StructuralDiffSignals`] from an executed [`ReplayTxOutcome`].
#[must_use]
pub fn extract_structural_diff_signals<S: SimStateRead>(
    outcome: &ReplayTxOutcome,
    pre_state: &S,
    pinned_codehashes: &HashSet<B256>,
    watched_addresses: &HashSet<Address>,
) -> StructuralDiffSignals {
    let mut sig = StructuralDiffSignals {
        total_frames: outcome.call_frames.len(),
        selfdestruct_count: u32::try_from(outcome.selfdestructs.len()).unwrap_or(u32::MAX),
        safe_module_failures_count: u32::try_from(outcome.safe_module_failures.len())
            .unwrap_or(u32::MAX),
        ..StructuralDiffSignals::default()
    };

    let mut target_call_counts = SmallAddrCountMap::new();
    // The two flags below only distinguish zero, one, or multiple swap targets.
    let mut first_swap_target = None;
    let mut multiple_swap_targets = false;
    let mut saw_flashloan = false;

    for frame in &outcome.call_frames {
        if frame.depth > sig.max_call_depth {
            sig.max_call_depth = frame.depth;
        }
        let count = target_call_counts.record(frame.target, 1);
        if frame.bytecode_address != frame.target {
            target_call_counts.record(frame.bytecode_address, 0);
        }

        if count > sig.max_reentrancy_cycle_depth {
            sig.max_reentrancy_cycle_depth = count;
        }

        match frame.kind {
            CallFrameKind::Create => {
                sig.create_count = sig.create_count.saturating_add(1);
            }
            CallFrameKind::Create2 => {
                sig.create2_count = sig.create2_count.saturating_add(1);
            }
            CallFrameKind::DelegateCall | CallFrameKind::CallCode => {
                if frame.codehash != KECCAK256_EMPTY
                    && !frame.codehash.is_zero()
                    && !pinned_codehashes.contains(&frame.codehash)
                {
                    sig.unpinned_delegatecall_count =
                        sig.unpinned_delegatecall_count.saturating_add(1);
                }
            }
            CallFrameKind::Call | CallFrameKind::StaticCall => {}
        }

        if let Some(sel) = frame_selector(frame) {
            if FLASHLOAN_SELECTORS.contains(&sel) {
                saw_flashloan = true;
            }
            if !multiple_swap_targets && SWAP_SELECTORS.contains(&sel) {
                let first = first_swap_target.get_or_insert(frame.target);
                multiple_swap_targets = *first != frame.target;
            }
            if sel == SELECTOR_ERC20_APPROVE
                && let Some(amount_bytes) = frame.input.get(36..68)
                && is_unlimited_be_word(amount_bytes)
            {
                sig.unlimited_erc20_approval_count =
                    sig.unlimited_erc20_approval_count.saturating_add(1);
            }
            if sel == SELECTOR_SET_APPROVAL_FOR_ALL
                && let Some(flag_bytes) = frame.input.get(36..68)
                && flag_bytes.iter().any(|&b| b != 0)
            {
                sig.set_approval_for_all_true_count =
                    sig.set_approval_for_all_true_count.saturating_add(1);
            }
        }
    }

    for &addr in outcome.state_delta.touched_addresses() {
        target_call_counts.record(addr, 0);
    }
    sig.unique_touched_contracts = target_call_counts.len();
    if saw_flashloan && (first_swap_target.is_some() || sig.max_reentrancy_cycle_depth >= 2) {
        sig.flags
            .set(StructuralSignalFlags::SAME_TX_FLASHLOAN_CYCLE);
    }
    if multiple_swap_targets && sig.max_call_depth >= 1 {
        sig.flags.set(StructuralSignalFlags::MULTI_POOL_CYCLIC_SWAP);
    }

    inspect_storage_and_code_deltas(&outcome.state_delta, pre_state, watched_addresses, &mut sig);
    inspect_committed_logs(&outcome.logs, watched_addresses, &mut sig);
    collect_selfdestruct_mutations(outcome, pre_state, watched_addresses, &mut sig);

    sig
}

fn collect_selfdestruct_mutations<S: SimStateRead>(
    outcome: &ReplayTxOutcome,
    pre_state: &S,
    watched_addresses: &HashSet<Address>,
    sig: &mut StructuralDiffSignals,
) {
    for sd in &outcome.selfdestructs {
        if watched_addresses.is_empty() || watched_addresses.contains(&sd.contract) {
            let old_hash = pre_state
                .basic_account(sd.contract)
                .ok()
                .flatten()
                .map(|acc| acc.normalized_code_hash());
            sig.admin_mutations.push(AdminMutationObservation {
                target: sd.contract,
                kind: AdminMutationKind::SelfDestruct,
                old_codehash: old_hash,
                new_codehash: None,
                storage_slot: None,
                selector: None,
                old_impl: None,
                new_impl: None,
                impl_getter_selector: None,
            });
        }
    }
}

#[inline]
fn is_eip7702_delta_code(delta: &CoWStateDelta, code_hash: B256) -> bool {
    !delta.contracts.is_empty()
        && delta.contracts.get(&code_hash).is_some_and(|code| {
            code.is_eip7702()
                || code
                    .original_byte_slice()
                    .get(..3)
                    .is_some_and(|prefix| prefix == EIP7702_PREFIX)
        })
}

fn inspect_storage_and_code_deltas<S: SimStateRead>(
    delta: &CoWStateDelta,
    pre_state: &S,
    watched_addresses: &HashSet<Address>,
    sig: &mut StructuralDiffSignals,
) {
    let eip1967_slots = [
        (
            EIP1967_IMPLEMENTATION_SLOT_U256,
            EIP1967_IMPLEMENTATION_SLOT,
            StructuralSignalFlags::EIP1967_IMPL_WRITE,
            AdminMutationKind::ProxyImplChanged,
        ),
        (
            EIP1967_ADMIN_SLOT_U256,
            EIP1967_ADMIN_SLOT,
            StructuralSignalFlags::EIP1967_ADMIN_WRITE,
            AdminMutationKind::ProxyImplChanged,
        ),
        (
            EIP1967_BEACON_SLOT_U256,
            EIP1967_BEACON_SLOT,
            StructuralSignalFlags::EIP1967_BEACON_WRITE,
            AdminMutationKind::BeaconImplChanged,
        ),
    ];

    for (&addr, overlay) in &delta.storage {
        // Pure fast-skip when a contract only wrote 1..=3 ordinary low slots (`high_limb == 0`);
        // any high-limb write falls through to the canonical `[IMPL, ADMIN, BEACON]` order below.
        if overlay.slots.len() <= 3 && overlay.slots.keys().all(|s| s.as_limbs()[3] == 0) {
            continue;
        }
        let is_watched = watched_addresses.is_empty() || watched_addresses.contains(&addr);
        for (slot_u256, slot_b256, flag, kind) in eip1967_slots {
            let Some(&new_val) = overlay.slots.get(&slot_u256) else {
                continue;
            };
            sig.flags.set(flag);
            if !is_watched {
                continue;
            }
            let old_val = pre_state.storage_at(addr, slot_u256).unwrap_or(U256::ZERO);
            if old_val != new_val {
                sig.admin_mutations.push(AdminMutationObservation {
                    target: addr,
                    kind,
                    old_codehash: None,
                    new_codehash: None,
                    storage_slot: Some(slot_b256),
                    selector: None,
                    old_impl: Some(address_from_u256(old_val)),
                    new_impl: Some(address_from_u256(new_val)),
                    impl_getter_selector: None,
                });
            }
        }
    }

    for (&addr, next_opt) in &delta.accounts {
        let next_hash = next_opt
            .as_ref()
            .map_or(KECCAK256_EMPTY, SimAccountInfo::normalized_code_hash);
        let is_eip7702 = is_eip7702_delta_code(delta, next_hash);
        if is_eip7702 {
            sig.flags
                .set(StructuralSignalFlags::EIP7702_DELEGATION_WRITE);
        }

        // Only perform pre-state `basic_account` lookup when `addr` is watched!
        let is_watched = watched_addresses.is_empty() || watched_addresses.contains(&addr);
        if !is_watched {
            continue;
        }

        let pre_hash = pre_state
            .basic_account(addr)
            .ok()
            .flatten()
            .map_or(KECCAK256_EMPTY, |acc| acc.normalized_code_hash());

        if is_eip7702 {
            sig.admin_mutations.push(AdminMutationObservation {
                target: addr,
                kind: AdminMutationKind::UnexpectedEip7702,
                old_codehash: Some(pre_hash),
                new_codehash: Some(next_hash),
                storage_slot: None,
                selector: None,
                old_impl: None,
                new_impl: None,
                impl_getter_selector: None,
            });
        }

        if pre_hash != KECCAK256_EMPTY && next_hash != pre_hash {
            sig.admin_mutations.push(AdminMutationObservation {
                target: addr,
                kind: AdminMutationKind::CodehashDrift,
                old_codehash: Some(pre_hash),
                new_codehash: Some(next_hash),
                storage_slot: None,
                selector: None,
                old_impl: None,
                new_impl: None,
                impl_getter_selector: None,
            });
        }
    }
}

#[inline]
fn is_unlimited_be_word(word: &[u8]) -> bool {
    word.len() == 32 && word.first().is_some_and(|&b| b >= 0x80)
}

#[inline]
fn push_log_admin_mutation(
    out: &mut Vec<AdminMutationObservation>,
    target: Address,
    kind: AdminMutationKind,
    storage_slot: Option<B256>,
    new_impl: Option<Address>,
) {
    out.push(AdminMutationObservation {
        target,
        kind,
        old_codehash: None,
        new_codehash: None,
        storage_slot,
        selector: None,
        old_impl: None,
        new_impl,
        impl_getter_selector: None,
    });
}

// Guarantee the 1-byte leading-byte dispatch table in `inspect_committed_logs` stays strictly
// synchronized with the 7 watched event topics.
const _: () = {
    assert!(
        TOPIC_PAUSED.0[0] == 0x62,
        "TOPIC_PAUSED leading byte must match inspect_committed_logs dispatch"
    );
    assert!(
        TOPIC_DIAMOND_CUT.0[0] == 0x8f,
        "TOPIC_DIAMOND_CUT leading byte must match inspect_committed_logs dispatch"
    );
    assert!(
        TOPIC_CALL_SCHEDULED.0[0] == 0x4c,
        "TOPIC_CALL_SCHEDULED leading byte must match inspect_committed_logs dispatch"
    );
    assert!(
        TOPIC_UPGRADED.0[0] == 0xbc,
        "TOPIC_UPGRADED leading byte must match inspect_committed_logs dispatch"
    );
    assert!(
        TOPIC_BEACON_UPGRADED.0[0] == 0x1c,
        "TOPIC_BEACON_UPGRADED leading byte must match inspect_committed_logs dispatch"
    );
    assert!(
        TOPIC_APPROVAL.0[0] == 0x8c,
        "TOPIC_APPROVAL leading byte must match inspect_committed_logs dispatch"
    );
    assert!(
        TOPIC_APPROVAL_FOR_ALL.0[0] == 0x17,
        "TOPIC_APPROVAL_FOR_ALL leading byte must match inspect_committed_logs dispatch"
    );
};

fn inspect_committed_logs(
    logs: &[Log],
    watched_addresses: &HashSet<Address>,
    sig: &mut StructuralDiffSignals,
) {
    if logs.is_empty() {
        return;
    }

    let watch_all = watched_addresses.is_empty();
    for log in logs {
        let Some(&topic0) = log.topics().first() else {
            continue;
        };

        // Dispatch on the unique leading byte of `topic0` first so >99% of DeFi logs (`Transfer`,
        // `Swap`, `Sync`, `Mint`, `Burn`, etc.) reject in a single switch + optional 32-byte compare
        // without hashing `log.address` into `watched_addresses`.
        match topic0.0[0] {
            0x62 if topic0 == TOPIC_PAUSED => {
                sig.flags.set(StructuralSignalFlags::PAUSED_EVENT_EMITTED);
                if watch_all || watched_addresses.contains(&log.address) {
                    push_log_admin_mutation(
                        &mut sig.admin_mutations,
                        log.address,
                        AdminMutationKind::ProtocolPaused,
                        None,
                        None,
                    );
                }
            }
            0x8f if topic0 == TOPIC_DIAMOND_CUT => {
                sig.flags.set(StructuralSignalFlags::DIAMOND_CUT_EMITTED);
                if watch_all || watched_addresses.contains(&log.address) {
                    push_log_admin_mutation(
                        &mut sig.admin_mutations,
                        log.address,
                        AdminMutationKind::DiamondFacetCut,
                        None,
                        None,
                    );
                }
            }
            0x4c if topic0 == TOPIC_CALL_SCHEDULED => {
                if watch_all || watched_addresses.contains(&log.address) {
                    push_log_admin_mutation(
                        &mut sig.admin_mutations,
                        log.address,
                        AdminMutationKind::TimelockQueued,
                        None,
                        None,
                    );
                }
            }
            0xbc if topic0 == TOPIC_UPGRADED => {
                sig.flags.set(StructuralSignalFlags::EIP1967_IMPL_WRITE);
                if watch_all || watched_addresses.contains(&log.address) {
                    let new_impl = log.topics().get(1).copied().map(Address::from_word);
                    push_log_admin_mutation(
                        &mut sig.admin_mutations,
                        log.address,
                        AdminMutationKind::ProxyImplChanged,
                        Some(EIP1967_IMPLEMENTATION_SLOT),
                        new_impl,
                    );
                }
            }
            0x1c if topic0 == TOPIC_BEACON_UPGRADED => {
                sig.flags.set(StructuralSignalFlags::EIP1967_BEACON_WRITE);
                if watch_all || watched_addresses.contains(&log.address) {
                    let new_impl = log.topics().get(1).copied().map(Address::from_word);
                    push_log_admin_mutation(
                        &mut sig.admin_mutations,
                        log.address,
                        AdminMutationKind::BeaconImplChanged,
                        Some(EIP1967_BEACON_SLOT),
                        new_impl,
                    );
                }
            }
            0x8c if topic0 == TOPIC_APPROVAL => {
                if let Some(val_slice) = log.data.data.get(..32)
                    && is_unlimited_be_word(val_slice)
                {
                    sig.unlimited_erc20_approval_count =
                        sig.unlimited_erc20_approval_count.saturating_add(1);
                }
            }
            0x17 if topic0 == TOPIC_APPROVAL_FOR_ALL => {
                if let Some(val_slice) = log.data.data.get(..32)
                    && val_slice.iter().any(|&b| b != 0)
                {
                    sig.set_approval_for_all_true_count =
                        sig.set_approval_for_all_true_count.saturating_add(1);
                }
            }
            _ => {}
        }
    }
}

fn enrich_proxy_getter_selectors<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    mut view_cache: Option<&mut StaticViewCallCache>,
    mutations: &mut [AdminMutationObservation],
) {
    for mutation in mutations {
        if !matches!(
            mutation.kind,
            AdminMutationKind::ProxyImplChanged | AdminMutationKind::BeaconImplChanged
        ) || mutation.impl_getter_selector.is_some()
        {
            continue;
        }
        let candidate_selector = match mutation.storage_slot {
            Some(slot) if slot == EIP1967_ADMIN_SLOT => SELECTOR_PROXY_ADMIN,
            Some(slot) if slot == EIP1967_BEACON_SLOT => SELECTOR_PROXY_BEACON,
            _ => SELECTOR_PROXY_IMPLEMENTATION,
        };
        let candidate_calldata: &'static [u8] = match mutation.storage_slot {
            Some(slot) if slot == EIP1967_ADMIN_SLOT => &SELECTOR_PROXY_ADMIN,
            Some(slot) if slot == EIP1967_BEACON_SLOT => &SELECTOR_PROXY_BEACON,
            _ => &SELECTOR_PROXY_IMPLEMENTATION,
        };
        if let Some(getter_addr) = probe_proxy_getter_address(
            session,
            view_cache.as_deref_mut(),
            mutation.target,
            candidate_calldata,
        ) {
            match mutation.new_impl {
                Some(expected_new) if expected_new == getter_addr => {
                    mutation.impl_getter_selector = Some(candidate_selector);
                }
                None => {
                    mutation.new_impl = Some(getter_addr);
                    mutation.impl_getter_selector = Some(candidate_selector);
                }
                Some(_) => {}
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ProxySnapshot {
    codehash: B256,
    impl_slot: U256,
    admin_slot: U256,
    beacon_slot: U256,
}

#[derive(Clone, Copy, Debug)]
enum ProbeReading {
    Unknown,
    PoolBalance(U256),
    VaultAssetsOut(U256),
    ProxyCodehash(ProxySnapshot),
    SpotTwap {
        spot_price_e18: U256,
        twap_price_e18: U256,
    },
    LpState {
        tick: i32,
        metric_word: U256,
    },
    HealthFactorBps(u32),
    OracleState {
        price_e18: U256,
        updated_at_secs: Option<u64>,
        sequencer_up: bool,
    },
}

fn capture_probe_readings_with_calldata<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    probes: &[PositionStateProbe],
    encoded_calldata: &[Option<Bytes>],
    mut view_cache: Option<&mut StaticViewCallCache>,
) -> Result<(Vec<ProbeReading>, Vec<ProbeReadFailure>), SentinelError> {
    let mut readings = Vec::with_capacity(probes.len());
    let mut failures = Vec::new();

    for (idx, probe) in probes.iter().enumerate() {
        let pre_encoded = encoded_calldata.get(idx).and_then(Option::as_ref);
        let reading = capture_single_probe(
            session,
            view_cache.as_deref_mut(),
            idx,
            probe,
            pre_encoded,
            &mut failures,
        )?;
        readings.push(reading);
    }

    Ok((readings, failures))
}

fn capture_post_probe_readings_with_calldata<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    probes: &[PositionStateProbe],
    encoded_calldata: &[Option<Bytes>],
    pre_readings: &[ProbeReading],
    state_delta: &CoWStateDelta,
    mut view_cache: Option<&mut StaticViewCallCache>,
) -> Result<(Vec<ProbeReading>, Vec<ProbeReadFailure>), SentinelError> {
    let mut readings = Vec::with_capacity(probes.len());
    let mut failures = Vec::new();

    for (idx, probe) in probes.iter().enumerate() {
        // Pure state-delta skip: `ProxyAndCodehash` only reads `basic_account(target)` and the 3
        // EIP-1967 storage slots on `target`. When `pre_r` succeeded and `state_delta` touched
        // neither `accounts[target]` nor `storage[target]`, the post-tx snapshot is guaranteed
        // bit-identical to `pre_r` with zero failures.
        if let PositionStateProbe::ProxyAndCodehash { target } = probe
            && let Some(&pre_r @ ProbeReading::ProxyCodehash(_)) = pre_readings.get(idx)
            && !state_delta.accounts.contains_key(target)
            && !state_delta.storage.contains_key(target)
        {
            readings.push(pre_r);
            continue;
        }
        let pre_encoded = encoded_calldata.get(idx).and_then(Option::as_ref);
        let reading = capture_single_probe(
            session,
            view_cache.as_deref_mut(),
            idx,
            probe,
            pre_encoded,
            &mut failures,
        )?;
        readings.push(reading);
    }

    Ok((readings, failures))
}

fn capture_single_probe<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    view_cache: Option<&mut StaticViewCallCache>,
    idx: usize,
    probe: &PositionStateProbe,
    pre_encoded: Option<&Bytes>,
    failures: &mut Vec<ProbeReadFailure>,
) -> Result<ProbeReading, SentinelError> {
    match probe {
        PositionStateProbe::PoolTokenBalance {
            token,
            fallback_storage_slot,
            ..
        } => Ok(capture_pool_balance_probe(
            session,
            view_cache,
            idx,
            *token,
            *fallback_storage_slot,
            probe,
            pre_encoded,
            failures,
        )),
        PositionStateProbe::VaultShareRate { vault, .. } => Ok(capture_vault_share_probe(
            session,
            view_cache,
            idx,
            *vault,
            probe,
            pre_encoded,
            failures,
        )),
        PositionStateProbe::ProxyAndCodehash { target } => {
            capture_proxy_probe(session, view_cache, idx, *target, failures)
        }
        PositionStateProbe::SpotTwapDepeg { .. } => Ok(capture_spot_twap_probe(
            session, view_cache, idx, probe, failures,
        )),
        PositionStateProbe::LpRange { .. } => Ok(capture_lp_range_probe(
            session,
            view_cache,
            idx,
            probe,
            pre_encoded,
            failures,
        )),
        PositionStateProbe::LendingHealth { .. } => Ok(capture_lending_health_probe(
            session,
            view_cache,
            idx,
            probe,
            pre_encoded,
            failures,
        )),
        PositionStateProbe::OracleFeed { .. } => Ok(capture_oracle_feed_probe(
            session,
            view_cache,
            idx,
            probe,
            pre_encoded,
            failures,
        )),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal pool-balance probe passing optional snapshot static-view dedup cache"
)]
fn capture_pool_balance_probe<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    view_cache: Option<&mut StaticViewCallCache>,
    idx: usize,
    token: Address,
    fallback_storage_slot: Option<U256>,
    probe: &PositionStateProbe,
    pre_encoded: Option<&Bytes>,
    failures: &mut Vec<ProbeReadFailure>,
) -> ProbeReading {
    let view_res = if let Some(encoded) = pre_encoded {
        read_static_word(session, view_cache, token, encoded, 0)
    } else {
        let calldata = probe.encode_calldata().unwrap_or_default();
        read_static_word(session, view_cache, token, &calldata, 0)
    };
    match view_res {
        Ok(word) => ProbeReading::PoolBalance(U256::from_be_bytes(word)),
        Err(kind) => {
            if let Some(slot) = fallback_storage_slot {
                session.state_view().storage_at(token, slot).map_or_else(
                    |_| {
                        failures.push(ProbeReadFailure {
                            probe_index: idx,
                            target: token,
                            kind: ProbeReadFailureKind::StorageReadFailed,
                        });
                        ProbeReading::Unknown
                    },
                    ProbeReading::PoolBalance,
                )
            } else {
                failures.push(ProbeReadFailure {
                    probe_index: idx,
                    target: token,
                    kind,
                });
                ProbeReading::Unknown
            }
        }
    }
}

fn capture_vault_share_probe<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    view_cache: Option<&mut StaticViewCallCache>,
    idx: usize,
    vault: Address,
    probe: &PositionStateProbe,
    pre_encoded: Option<&Bytes>,
    failures: &mut Vec<ProbeReadFailure>,
) -> ProbeReading {
    let view_res = if let Some(encoded) = pre_encoded {
        read_static_word(session, view_cache, vault, encoded, 0)
    } else {
        let calldata = probe.encode_calldata().unwrap_or_default();
        read_static_word(session, view_cache, vault, &calldata, 0)
    };
    match view_res {
        Ok(word) => ProbeReading::VaultAssetsOut(U256::from_be_bytes(word)),
        Err(kind) => {
            failures.push(ProbeReadFailure {
                probe_index: idx,
                target: vault,
                kind,
            });
            ProbeReading::Unknown
        }
    }
}

fn capture_proxy_probe<B: SimStateRead>(
    session: &Evm2ReplaySession<'_, B>,
    view_cache: Option<&mut StaticViewCallCache>,
    idx: usize,
    target: Address,
    failures: &mut Vec<ProbeReadFailure>,
) -> Result<ProbeReading, SentinelError> {
    if let Some(cached) = view_cache
        .as_deref()
        .and_then(|cache| cache.get_proxy(target))
    {
        return match cached {
            Ok(reading) => Ok(reading),
            Err(kind) => {
                failures.push(ProbeReadFailure {
                    probe_index: idx,
                    target,
                    kind,
                });
                Ok(ProbeReading::Unknown)
            }
        };
    }

    let (codehash, impl_slot, admin_slot, beacon_slot) = {
        let view = session.state_view();
        let codehash = view
            .basic_account(target)?
            .map_or(KECCAK256_EMPTY, |acc| acc.normalized_code_hash());
        let Ok(impl_slot) = view.storage_at(target, EIP1967_IMPLEMENTATION_SLOT_U256) else {
            if let Some(cache) = view_cache {
                cache.insert_proxy(target, Err(ProbeReadFailureKind::StorageReadFailed));
            }
            failures.push(ProbeReadFailure {
                probe_index: idx,
                target,
                kind: ProbeReadFailureKind::StorageReadFailed,
            });
            return Ok(ProbeReading::Unknown);
        };
        let Ok(admin_slot) = view.storage_at(target, EIP1967_ADMIN_SLOT_U256) else {
            if let Some(cache) = view_cache {
                cache.insert_proxy(target, Err(ProbeReadFailureKind::StorageReadFailed));
            }
            failures.push(ProbeReadFailure {
                probe_index: idx,
                target,
                kind: ProbeReadFailureKind::StorageReadFailed,
            });
            return Ok(ProbeReading::Unknown);
        };
        let Ok(beacon_slot) = view.storage_at(target, EIP1967_BEACON_SLOT_U256) else {
            if let Some(cache) = view_cache {
                cache.insert_proxy(target, Err(ProbeReadFailureKind::StorageReadFailed));
            }
            failures.push(ProbeReadFailure {
                probe_index: idx,
                target,
                kind: ProbeReadFailureKind::StorageReadFailed,
            });
            return Ok(ProbeReading::Unknown);
        };
        (codehash, impl_slot, admin_slot, beacon_slot)
    };
    // Getter `STATICCALL`s (`implementation()`, `admin()`, `beacon()`) are evaluated lazily inside
    // `record_proxy_probe_diffs` ONLY when an EIP-1967 slot actually mutates (`pre_s != post_s`),
    // avoiding 6 unnecessary EVM static calls per monitored proxy on every non-upgrade tx.
    let reading = ProbeReading::ProxyCodehash(ProxySnapshot {
        codehash,
        impl_slot,
        admin_slot,
        beacon_slot,
    });
    if let Some(cache) = view_cache {
        cache.insert_proxy(target, Ok(reading));
    }
    Ok(reading)
}

fn capture_spot_twap_probe<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    mut view_cache: Option<&mut StaticViewCallCache>,
    idx: usize,
    probe: &PositionStateProbe,
    failures: &mut Vec<ProbeReadFailure>,
) -> ProbeReading {
    let PositionStateProbe::SpotTwapDepeg {
        spot_call_target,
        spot_call_data,
        spot_word_offset,
        spot_scale_num,
        spot_scale_den,
        twap_call_target,
        twap_call_data,
        twap_word_offset,
        twap_scale_num,
        twap_scale_den,
        ..
    } = probe
    else {
        return ProbeReading::Unknown;
    };
    if spot_scale_den.is_zero() || twap_scale_den.is_zero() {
        failures.push(ProbeReadFailure {
            probe_index: idx,
            target: *spot_call_target,
            kind: ProbeReadFailureKind::InvalidScaleConfig,
        });
        return ProbeReading::Unknown;
    }
    let spot_word = match read_static_word(
        session,
        view_cache.as_deref_mut(),
        *spot_call_target,
        spot_call_data,
        *spot_word_offset,
    ) {
        Ok(w) => w,
        Err(kind) => {
            failures.push(ProbeReadFailure {
                probe_index: idx,
                target: *spot_call_target,
                kind,
            });
            return ProbeReading::Unknown;
        }
    };
    let twap_word = match read_static_word(
        session,
        view_cache,
        *twap_call_target,
        twap_call_data,
        *twap_word_offset,
    ) {
        Ok(w) => w,
        Err(kind) => {
            failures.push(ProbeReadFailure {
                probe_index: idx,
                target: *twap_call_target,
                kind,
            });
            return ProbeReading::Unknown;
        }
    };
    let spot_price_e18 = scale_rational_floor(
        U256::from_be_bytes(spot_word),
        *spot_scale_num,
        *spot_scale_den,
    );
    let twap_price_e18 = scale_rational_floor(
        U256::from_be_bytes(twap_word),
        *twap_scale_num,
        *twap_scale_den,
    );
    ProbeReading::SpotTwap {
        spot_price_e18,
        twap_price_e18,
    }
}

fn capture_lp_range_probe<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    view_cache: Option<&mut StaticViewCallCache>,
    idx: usize,
    probe: &PositionStateProbe,
    pre_encoded: Option<&Bytes>,
    failures: &mut Vec<ProbeReadFailure>,
) -> ProbeReading {
    let PositionStateProbe::LpRange {
        state_call_target,
        state_call_data,
        tick_word_offset,
        metric_word_offset,
        ..
    } = probe
    else {
        return ProbeReading::Unknown;
    };
    let calldata = pre_encoded.unwrap_or(state_call_data);
    let Ok(output) = read_static_bytes(session, view_cache, *state_call_target, calldata) else {
        failures.push(ProbeReadFailure {
            probe_index: idx,
            target: *state_call_target,
            kind: ProbeReadFailureKind::ViewCallFailed,
        });
        return ProbeReading::Unknown;
    };
    let Some(tick_word) = extract_abi_word(&output, *tick_word_offset) else {
        failures.push(ProbeReadFailure {
            probe_index: idx,
            target: *state_call_target,
            kind: ProbeReadFailureKind::ShortReturnData,
        });
        return ProbeReading::Unknown;
    };
    let Some(metric_word_bytes) = extract_abi_word(&output, *metric_word_offset) else {
        failures.push(ProbeReadFailure {
            probe_index: idx,
            target: *state_call_target,
            kind: ProbeReadFailureKind::ShortReturnData,
        });
        return ProbeReading::Unknown;
    };
    let Some(tick) = decode_abi_i32_word(&tick_word) else {
        failures.push(ProbeReadFailure {
            probe_index: idx,
            target: *state_call_target,
            kind: ProbeReadFailureKind::InvalidDecodedWord,
        });
        return ProbeReading::Unknown;
    };
    ProbeReading::LpState {
        tick,
        metric_word: U256::from_be_bytes(metric_word_bytes),
    }
}

fn capture_lending_health_probe<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    view_cache: Option<&mut StaticViewCallCache>,
    idx: usize,
    probe: &PositionStateProbe,
    pre_encoded: Option<&Bytes>,
    failures: &mut Vec<ProbeReadFailure>,
) -> ProbeReading {
    let PositionStateProbe::LendingHealth {
        pool,
        hf_call_data,
        hf_word_offset,
        hf_bps_to_raw_scale,
        ..
    } = probe
    else {
        return ProbeReading::Unknown;
    };
    if hf_bps_to_raw_scale.is_zero() {
        failures.push(ProbeReadFailure {
            probe_index: idx,
            target: *pool,
            kind: ProbeReadFailureKind::InvalidScaleConfig,
        });
        return ProbeReading::Unknown;
    }
    let calldata = pre_encoded.unwrap_or(hf_call_data);
    match read_static_word(session, view_cache, *pool, calldata, *hf_word_offset) {
        Ok(word) => {
            let raw_hf = U256::from_be_bytes(word);
            let scaled = raw_hf
                .checked_div(*hf_bps_to_raw_scale)
                .unwrap_or(U256::ZERO);
            let hf_bps = u32::try_from(scaled).unwrap_or(u32::MAX);
            ProbeReading::HealthFactorBps(hf_bps)
        }
        Err(kind) => {
            failures.push(ProbeReadFailure {
                probe_index: idx,
                target: *pool,
                kind,
            });
            ProbeReading::Unknown
        }
    }
}

fn capture_oracle_feed_probe<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    mut view_cache: Option<&mut StaticViewCallCache>,
    idx: usize,
    probe: &PositionStateProbe,
    pre_encoded: Option<&Bytes>,
    failures: &mut Vec<ProbeReadFailure>,
) -> ProbeReading {
    let PositionStateProbe::OracleFeed {
        oracle,
        price_call_data,
        price_word_offset,
        updated_at_word_offset,
        feed_decimals,
        sequencer_uptime_feed,
    } = probe
    else {
        return ProbeReading::Unknown;
    };
    if *feed_decimals > MAX_ORACLE_FEED_DECIMALS {
        failures.push(ProbeReadFailure {
            probe_index: idx,
            target: *oracle,
            kind: ProbeReadFailureKind::InvalidScaleConfig,
        });
        return ProbeReading::Unknown;
    }
    let calldata = pre_encoded.unwrap_or(price_call_data);
    let Ok(output) = read_static_bytes(session, view_cache.as_deref_mut(), *oracle, calldata)
    else {
        failures.push(ProbeReadFailure {
            probe_index: idx,
            target: *oracle,
            kind: ProbeReadFailureKind::ViewCallFailed,
        });
        return ProbeReading::Unknown;
    };
    let Some(price_word) = extract_abi_word(&output, *price_word_offset) else {
        failures.push(ProbeReadFailure {
            probe_index: idx,
            target: *oracle,
            kind: ProbeReadFailureKind::ShortReturnData,
        });
        return ProbeReading::Unknown;
    };
    // Reject negative signed int256 oracle answers cleanly as Unknown.
    if (price_word[0] & 0x80) != 0 {
        failures.push(ProbeReadFailure {
            probe_index: idx,
            target: *oracle,
            kind: ProbeReadFailureKind::InvalidDecodedWord,
        });
        return ProbeReading::Unknown;
    }
    let Some(price_e18) =
        scale_feed_decimals_to_e18(U256::from_be_bytes(price_word), *feed_decimals)
    else {
        failures.push(ProbeReadFailure {
            probe_index: idx,
            target: *oracle,
            kind: ProbeReadFailureKind::InvalidDecodedWord,
        });
        return ProbeReading::Unknown;
    };

    let updated_at_secs = if let Some(u_off) = *updated_at_word_offset {
        let Some(ts_word) = extract_abi_word(&output, u_off) else {
            failures.push(ProbeReadFailure {
                probe_index: idx,
                target: *oracle,
                kind: ProbeReadFailureKind::ShortReturnData,
            });
            return ProbeReading::Unknown;
        };
        let Ok(ts) = u64::try_from(U256::from_be_bytes(ts_word)) else {
            failures.push(ProbeReadFailure {
                probe_index: idx,
                target: *oracle,
                kind: ProbeReadFailureKind::InvalidDecodedWord,
            });
            return ProbeReading::Unknown;
        };
        Some(ts)
    } else {
        None
    };

    let Some(sequencer_up) =
        read_sequencer_uptime_status(session, view_cache, idx, *sequencer_uptime_feed, failures)
    else {
        return ProbeReading::Unknown;
    };

    ProbeReading::OracleState {
        price_e18,
        updated_at_secs,
        sequencer_up,
    }
}

fn read_sequencer_uptime_status<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    view_cache: Option<&mut StaticViewCallCache>,
    idx: usize,
    sequencer_uptime_feed: Option<Address>,
    failures: &mut Vec<ProbeReadFailure>,
) -> Option<bool> {
    let Some(seq_addr) = sequencer_uptime_feed else {
        return Some(true);
    };
    let calldata = Bytes::from_static(&SELECTOR_CHAINLINK_LATEST_ROUND_DATA);
    match read_static_word(session, view_cache, seq_addr, &calldata, 1) {
        Ok(seq_word) => {
            if (seq_word[0] & 0x80) != 0 {
                failures.push(ProbeReadFailure {
                    probe_index: idx,
                    target: seq_addr,
                    kind: ProbeReadFailureKind::InvalidDecodedWord,
                });
                return None;
            }
            Some(U256::from_be_bytes(seq_word).is_zero())
        }
        Err(kind) => {
            failures.push(ProbeReadFailure {
                probe_index: idx,
                target: seq_addr,
                kind,
            });
            None
        }
    }
}

fn reconcile_probe_observations<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    mut view_cache: Option<&mut StaticViewCallCache>,
    probes: &[PositionStateProbe],
    pre: &[ProbeReading],
    post: &[ProbeReading],
    effective_timestamp: u64,
    obs: &mut TriggerObservations,
) -> (U256, U256) {
    let mut v_pre_total = U256::ZERO;
    let mut v_post_total = U256::ZERO;

    for (idx, probe) in probes.iter().enumerate() {
        let (Some(&pre_r), Some(&post_r)) = (pre.get(idx), post.get(idx)) else {
            continue;
        };
        let (delta_pre, delta_post) = reconcile_single_probe(
            session,
            view_cache.as_deref_mut(),
            probe,
            pre_r,
            post_r,
            effective_timestamp,
            obs,
        );
        v_pre_total = v_pre_total.saturating_add(delta_pre);
        v_post_total = v_post_total.saturating_add(delta_post);
    }

    (v_pre_total, v_post_total)
}

fn reconcile_single_probe<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    view_cache: Option<&mut StaticViewCallCache>,
    probe: &PositionStateProbe,
    pre_r: ProbeReading,
    post_r: ProbeReading,
    effective_timestamp: u64,
    obs: &mut TriggerObservations,
) -> (U256, U256) {
    if let Some(vals) = reconcile_pool_or_vault_probe(probe, pre_r, post_r, obs) {
        return vals;
    }
    if let (
        PositionStateProbe::ProxyAndCodehash { target },
        ProbeReading::ProxyCodehash(pre_snap),
        ProbeReading::ProxyCodehash(post_snap),
    ) = (probe, pre_r, post_r)
    {
        record_proxy_probe_diffs(
            session,
            view_cache,
            *target,
            pre_snap,
            post_snap,
            &mut obs.admin_mutations,
        );
        return (U256::ZERO, U256::ZERO);
    }
    reconcile_extended_probe(probe, pre_r, post_r, effective_timestamp, obs);
    (U256::ZERO, U256::ZERO)
}

fn reconcile_pool_or_vault_probe(
    probe: &PositionStateProbe,
    pre_r: ProbeReading,
    post_r: ProbeReading,
    obs: &mut TriggerObservations,
) -> Option<(U256, U256)> {
    match (probe, pre_r, post_r) {
        (
            PositionStateProbe::PoolTokenBalance {
                pool,
                token,
                position_share_bps,
                unit_price_base_num,
                unit_price_base_den,
                ..
            },
            ProbeReading::PoolBalance(pre_bal),
            ProbeReading::PoolBalance(post_bal),
        ) => {
            obs.pool_reserves.push(PoolReserveObservation {
                pool: *pool,
                token: *token,
                pre_balance: pre_bal,
                post_balance: post_bal,
            });
            let pre_share = scale_bps_floor(pre_bal, *position_share_bps);
            let post_share = scale_bps_floor(post_bal, *position_share_bps);
            Some((
                scale_rational_floor(pre_share, *unit_price_base_num, *unit_price_base_den),
                scale_rational_floor(post_share, *unit_price_base_num, *unit_price_base_den),
            ))
        }
        // D2-03: Preserve post-read failure as Unknown — never coerce into 0 / 100% loss!
        (
            PositionStateProbe::PoolTokenBalance {
                position_share_bps,
                unit_price_base_num,
                unit_price_base_den,
                ..
            },
            ProbeReading::PoolBalance(pre_bal),
            ProbeReading::Unknown,
        ) => {
            let pre_share = scale_bps_floor(pre_bal, *position_share_bps);
            let pre_valuation =
                scale_rational_floor(pre_share, *unit_price_base_num, *unit_price_base_den);
            Some((pre_valuation, pre_valuation))
        }
        (
            PositionStateProbe::VaultShareRate {
                vault,
                scale_shares,
                held_shares,
                asset_price_base_num,
                asset_price_base_den,
            },
            ProbeReading::VaultAssetsOut(pre_assets),
            ProbeReading::VaultAssetsOut(post_assets),
        ) => {
            obs.vault_share_rates.push(VaultShareRateObservation {
                vault: *vault,
                scale_shares: *scale_shares,
                pre_assets_out: pre_assets,
                post_assets_out: post_assets,
            });
            let pre_u = scale_rational_floor(*held_shares, pre_assets, *scale_shares);
            let post_u = scale_rational_floor(*held_shares, post_assets, *scale_shares);
            Some((
                scale_rational_floor(pre_u, *asset_price_base_num, *asset_price_base_den),
                scale_rational_floor(post_u, *asset_price_base_num, *asset_price_base_den),
            ))
        }
        // D2-03: Preserve post-read failure as Unknown — never coerce into 0 / 100% loss!
        (
            PositionStateProbe::VaultShareRate {
                scale_shares,
                held_shares,
                asset_price_base_num,
                asset_price_base_den,
                ..
            },
            ProbeReading::VaultAssetsOut(pre_assets),
            ProbeReading::Unknown,
        ) => {
            let pre_u = scale_rational_floor(*held_shares, pre_assets, *scale_shares);
            let pre_val = scale_rational_floor(pre_u, *asset_price_base_num, *asset_price_base_den);
            Some((pre_val, pre_val))
        }
        _ => None,
    }
}

fn reconcile_extended_probe(
    probe: &PositionStateProbe,
    pre_r: ProbeReading,
    post_r: ProbeReading,
    effective_timestamp: u64,
    obs: &mut TriggerObservations,
) {
    match (probe, pre_r, post_r) {
        (
            PositionStateProbe::SpotTwapDepeg {
                pool,
                spot_call_target,
                spot_call_data,
                spot_word_offset,
                twap_call_target,
                twap_call_data,
                twap_word_offset,
                ..
            },
            ProbeReading::SpotTwap { .. },
            ProbeReading::SpotTwap {
                spot_price_e18,
                twap_price_e18,
            },
        ) => {
            obs.price_depegs.push(PriceDepegObservation {
                pool: *pool,
                spot_price_e18,
                twap_price_e18,
                spot_call_target: *spot_call_target,
                spot_call_data: Bytes::clone(spot_call_data),
                spot_word_offset: *spot_word_offset,
                twap_call_target: *twap_call_target,
                twap_call_data: Bytes::clone(twap_call_data),
                twap_word_offset: *twap_word_offset,
            });
        }
        (
            PositionStateProbe::LpRange {
                pool,
                tick_lower,
                tick_upper,
                state_call_target,
                state_call_data,
                metric_word_offset,
                ..
            },
            ProbeReading::LpState { .. },
            ProbeReading::LpState { tick, metric_word },
        ) => {
            obs.lp_ranges.push(LpRangeObservation {
                pool: *pool,
                tick_lower: *tick_lower,
                tick_upper: *tick_upper,
                post_tick: tick,
                post_single_sided_skew_bps: compute_lp_single_sided_skew_bps(
                    *tick_lower,
                    *tick_upper,
                    tick,
                ),
                state_call_target: *state_call_target,
                state_call_data: Bytes::clone(state_call_data),
                metric_word_offset: *metric_word_offset,
                observed_metric_word: metric_word,
            });
        }
        _ => reconcile_lending_and_oracle_probe(probe, pre_r, post_r, effective_timestamp, obs),
    }
}

fn reconcile_lending_and_oracle_probe(
    probe: &PositionStateProbe,
    pre_r: ProbeReading,
    post_r: ProbeReading,
    effective_timestamp: u64,
    obs: &mut TriggerObservations,
) {
    match (probe, pre_r, post_r) {
        (
            PositionStateProbe::LendingHealth {
                pool,
                account,
                hf_call_data,
                hf_word_offset,
                hf_bps_to_raw_scale,
            },
            ProbeReading::HealthFactorBps(pre_hf_bps),
            ProbeReading::HealthFactorBps(post_hf_bps),
        ) => {
            obs.lending_health.push(LendingHealthObservation {
                pool: *pool,
                account: *account,
                pre_hf_bps,
                post_hf_bps,
                hf_call_data: Bytes::clone(hf_call_data),
                hf_word_offset: *hf_word_offset,
                hf_bps_to_raw_scale: *hf_bps_to_raw_scale,
            });
        }
        (
            PositionStateProbe::OracleFeed {
                oracle,
                price_call_data,
                price_word_offset,
                updated_at_word_offset,
                feed_decimals,
                ..
            },
            ProbeReading::OracleState {
                price_e18: pre_price_e18,
                ..
            },
            ProbeReading::OracleState {
                price_e18: post_price_e18,
                updated_at_secs,
                sequencer_up,
            },
        ) => {
            let stale_secs = updated_at_secs.map_or(0, |ts| effective_timestamp.saturating_sub(ts));
            obs.oracle_shocks.push(OracleShockObservation {
                oracle: *oracle,
                old_price_e18: pre_price_e18,
                new_price_e18: post_price_e18,
                stale_secs,
                sequencer_up,
                price_call_data: Bytes::clone(price_call_data),
                price_word_offset: *price_word_offset,
                feed_decimals: *feed_decimals,
                updated_at_word_offset: *updated_at_word_offset,
                observed_updated_at_secs: updated_at_secs,
            });
        }
        _ => {}
    }
}

fn record_proxy_probe_diffs<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    mut view_cache: Option<&mut StaticViewCallCache>,
    target: Address,
    pre: ProxySnapshot,
    post: ProxySnapshot,
    out: &mut Vec<AdminMutationObservation>,
) {
    struct ProxySlotCheck {
        pre: U256,
        post: U256,
        kind: AdminMutationKind,
        slot: B256,
        selector: [u8; 4],
        calldata: &'static [u8],
    }
    if pre.codehash != post.codehash {
        out.push(AdminMutationObservation {
            target,
            kind: AdminMutationKind::CodehashDrift,
            old_codehash: Some(pre.codehash),
            new_codehash: Some(post.codehash),
            storage_slot: None,
            selector: None,
            old_impl: None,
            new_impl: None,
            impl_getter_selector: None,
        });
    }
    let slot_checks = [
        ProxySlotCheck {
            pre: pre.impl_slot,
            post: post.impl_slot,
            kind: AdminMutationKind::ProxyImplChanged,
            slot: EIP1967_IMPLEMENTATION_SLOT,
            selector: SELECTOR_PROXY_IMPLEMENTATION,
            calldata: &SELECTOR_PROXY_IMPLEMENTATION,
        },
        ProxySlotCheck {
            pre: pre.admin_slot,
            post: post.admin_slot,
            kind: AdminMutationKind::ProxyImplChanged,
            slot: EIP1967_ADMIN_SLOT,
            selector: SELECTOR_PROXY_ADMIN,
            calldata: &SELECTOR_PROXY_ADMIN,
        },
        ProxySlotCheck {
            pre: pre.beacon_slot,
            post: post.beacon_slot,
            kind: AdminMutationKind::BeaconImplChanged,
            slot: EIP1967_BEACON_SLOT,
            selector: SELECTOR_PROXY_BEACON,
            calldata: &SELECTOR_PROXY_BEACON,
        },
    ];
    for check in slot_checks {
        if check.pre != check.post {
            let old_impl = address_from_u256(check.pre);
            let new_impl = address_from_u256(check.post);
            let post_getter = probe_proxy_getter_address(
                session,
                view_cache.as_deref_mut(),
                target,
                check.calldata,
            );
            let verified_selector = if post_getter == Some(new_impl) {
                Some(check.selector)
            } else {
                None
            };
            out.push(AdminMutationObservation {
                target,
                kind: check.kind,
                old_codehash: None,
                new_codehash: None,
                storage_slot: Some(check.slot),
                selector: None,
                old_impl: Some(old_impl),
                new_impl: Some(new_impl),
                impl_getter_selector: verified_selector,
            });
        }
    }
}

fn read_static_bytes<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    view_cache: Option<&mut StaticViewCallCache>,
    target: Address,
    calldata: &Bytes,
) -> Result<Bytes, ProbeReadFailureKind> {
    if let Some(cached) = view_cache
        .as_deref()
        .and_then(|cache| cache.get_static(target, calldata.as_ref()))
    {
        return cached;
    }
    let result = session
        .static_view_call(target, Bytes::clone(calldata))
        .map(|out| out.output)
        .map_err(|_| ProbeReadFailureKind::ViewCallFailed);
    if let Some(cache) = view_cache {
        cache.insert_static(target, Bytes::clone(calldata), &result);
    }
    result
}

fn read_static_word<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    view_cache: Option<&mut StaticViewCallCache>,
    target: Address,
    calldata: &Bytes,
    word_offset: u16,
) -> Result<[u8; 32], ProbeReadFailureKind> {
    let output = read_static_bytes(session, view_cache, target, calldata)?;
    extract_abi_word(&output, word_offset).ok_or(ProbeReadFailureKind::ShortReturnData)
}

fn extract_abi_word(data: &[u8], word_offset: u16) -> Option<[u8; 32]> {
    let start = usize::from(word_offset).checked_mul(32)?;
    let end = start.checked_add(32)?;
    let slice = data.get(start..end)?;
    <[u8; 32]>::try_from(slice).ok()
}

fn probe_proxy_getter_address<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    view_cache: Option<&mut StaticViewCallCache>,
    target: Address,
    calldata: &'static [u8],
) -> Option<Address> {
    let calldata = Bytes::from_static(calldata);
    let word = read_static_word(session, view_cache, target, &calldata, 0).ok()?;
    let addr_slice = word.get(12..32)?;
    let addr_bytes = <[u8; 20]>::try_from(addr_slice).ok()?;
    Some(Address::from(addr_bytes))
}

fn address_from_u256(slot_val: U256) -> Address {
    let bytes = slot_val.to_be_bytes::<32>();
    let mut addr = [0u8; 20];
    if let Some(src) = bytes.get(12..32) {
        addr.copy_from_slice(src);
    }
    Address::from(addr)
}

fn decode_abi_i32_word(word: &[u8; 32]) -> Option<i32> {
    let tail = word.get(28..32)?;
    let low = <[u8; 4]>::try_from(tail).ok()?;
    let val = i32::from_be_bytes(low);
    let prefix = word.get(..28)?;
    if val >= 0 {
        if prefix.iter().all(|&b| b == 0x00) {
            Some(val)
        } else {
            None
        }
    } else if prefix.iter().all(|&b| b == 0xff) {
        Some(val)
    } else {
        None
    }
}

fn compute_lp_single_sided_skew_bps(tick_lower: i32, tick_upper: i32, post_tick: i32) -> u16 {
    let full = u16::try_from(BPS_DENOMINATOR).unwrap_or(10_000);
    if tick_upper <= tick_lower || post_tick <= tick_lower || post_tick >= tick_upper {
        return full;
    }
    let span_i64 = i64::from(tick_upper).saturating_sub(i64::from(tick_lower));
    let dist_lo = i64::from(post_tick).saturating_sub(i64::from(tick_lower));
    let dist_hi = i64::from(tick_upper).saturating_sub(i64::from(post_tick));
    let dominant = dist_lo.max(dist_hi);
    let Ok(tick_range_u64) = u64::try_from(span_i64) else {
        return full;
    };
    let Ok(dom_u64) = u64::try_from(dominant) else {
        return full;
    };
    if tick_range_u64 == 0 {
        return full;
    }
    let bps = dom_u64
        .saturating_mul(u64::from(full))
        .checked_div(tick_range_u64)
        .unwrap_or_else(|| u64::from(full));
    u16::try_from(bps.min(u64::from(full))).unwrap_or(full)
}

pub(crate) fn pow10_u256(exp: u8) -> Option<U256> {
    let mut acc = U256::from(1u64);
    let ten = U256::from(10u64);
    for _ in 0..exp {
        acc = acc.checked_mul(ten)?;
    }
    Some(acc)
}

fn scale_feed_decimals_to_e18(raw_answer: U256, feed_decimals: u8) -> Option<U256> {
    match feed_decimals.cmp(&18) {
        core::cmp::Ordering::Equal => Some(raw_answer),
        core::cmp::Ordering::Less => {
            let shift = 18u8.checked_sub(feed_decimals)?;
            let factor = pow10_u256(shift)?;
            raw_answer.checked_mul(factor)
        }
        core::cmp::Ordering::Greater => {
            let shift = feed_decimals.checked_sub(18)?;
            let factor = pow10_u256(shift)?;
            raw_answer.checked_div(factor)
        }
    }
}

fn sum_pre_probe_values(probes: &[PositionStateProbe], pre: &[ProbeReading]) -> U256 {
    let mut total = U256::ZERO;
    for (idx, probe) in probes.iter().enumerate() {
        let Some(&reading) = pre.get(idx) else {
            continue;
        };
        match (probe, reading) {
            (
                PositionStateProbe::PoolTokenBalance {
                    position_share_bps,
                    unit_price_base_num,
                    unit_price_base_den,
                    ..
                },
                ProbeReading::PoolBalance(pre_bal),
            ) => {
                let share = scale_bps_floor(pre_bal, *position_share_bps);
                total = total.saturating_add(scale_rational_floor(
                    share,
                    *unit_price_base_num,
                    *unit_price_base_den,
                ));
            }
            (
                PositionStateProbe::VaultShareRate {
                    scale_shares,
                    held_shares,
                    asset_price_base_num,
                    asset_price_base_den,
                    ..
                },
                ProbeReading::VaultAssetsOut(pre_assets),
            ) => {
                let underlying = scale_rational_floor(*held_shares, pre_assets, *scale_shares);
                total = total.saturating_add(scale_rational_floor(
                    underlying,
                    *asset_price_base_num,
                    *asset_price_base_den,
                ));
            }
            _ => {}
        }
    }
    total
}

fn frame_selector(frame: &CallFrame) -> Option<[u8; 4]> {
    let slice = frame.input.get(..4)?;
    <[u8; 4]>::try_from(slice).ok()
}

/// Exact overflow-free 512-bit cross-multiplication testing `num * 10_000 >= den * threshold_bps`.
#[must_use]
fn ratio_ge_bps(num: U256, den: U256, threshold_bps: u32) -> bool {
    if den.is_zero() {
        return false;
    }
    let lhs = num.widening_mul::<256, 4, 512, 8>(U256::from(BPS_DENOMINATOR));
    let rhs = den.widening_mul::<256, 4, 512, 8>(U256::from(threshold_bps));
    lhs >= rhs
}

/// Exact floor basis-point ratio `floor(num * 10_000 / den)` saturated to `u16::MAX` (capped at `10_000`).
#[must_use]
fn exact_ratio_bps_u16(num: U256, den: U256) -> u16 {
    let raw = exact_ratio_bps_u32(num, den);
    u16::try_from(raw.min(10_000)).unwrap_or(10_000)
}

/// Exact floor basis-point ratio `floor(num * 10_000 / den)` saturated to `u32::MAX`.
#[must_use]
fn exact_ratio_bps_u32(num: U256, den: U256) -> u32 {
    if den.is_zero() {
        return 0;
    }
    hpm_kernel::mul_div_floor_u256(
        num.into_limbs(),
        U256::from(BPS_DENOMINATOR).into_limbs(),
        den.into_limbs(),
    )
    .map_or(u32::MAX, |limbs| {
        u32::try_from(U256::from_limbs(limbs)).unwrap_or(u32::MAX)
    })
}

#[must_use]
fn scale_bps_floor(amount: U256, bps: u16) -> U256 {
    hpm_kernel::mul_div_floor_u256(
        amount.into_limbs(),
        U256::from(bps).into_limbs(),
        U256::from(BPS_DENOMINATOR).into_limbs(),
    )
    .map_or(U256::ZERO, U256::from_limbs)
}

#[must_use]
fn scale_rational_floor(amount: U256, num: U256, den: U256) -> U256 {
    if den.is_zero() || amount.is_zero() || num.is_zero() {
        return U256::ZERO;
    }
    hpm_kernel::mul_div_floor_u256(amount.into_limbs(), num.into_limbs(), den.into_limbs())
        .map_or(U256::MAX, U256::from_limbs)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{address, bytes};
    use hpm_domain::{BlockRef, Chain, DiagCode};
    use hpm_exex_core::{CanonicalStateReader, OverlayPin, RiskSeverity};
    use hpm_pool_state::{AddressBytes, B256Bytes, U256Bytes};
    use hpm_rpc::SnapshotHeader;
    use hpm_sim::{
        BaseL1FeeConfig, OfflineWitnessDb, OfflineWitnessSnapshot, SimulationBlockMode,
        WitnessMissPolicy,
    };

    use super::*;
    use crate::policy::{
        LendingHealthRule, LpRangeCliffRule, OracleShockRule, PoolReserveDrainRule, PriceDepegRule,
        ProxyOrAdminMutationRule, VaultShareDropRule,
    };

    fn all_rules() -> ProtectTriggers {
        ProtectTriggers {
            pool_reserve_drain: Some(PoolReserveDrainRule {
                max_reserve_drain_bps: 1_500,
            }),
            price_depeg: Some(PriceDepegRule {
                max_depeg_bps: 150,
                twap_window_secs: 300,
            }),
            lp_range_cliff: Some(LpRangeCliffRule {
                buffer_ticks: 10,
                max_skew_bps: 9_000,
            }),
            lending_health: Some(LendingHealthRule {
                trigger_hf_bps: 11_500,
                critical_hf_bps: 10_500,
            }),
            vault_share_drop: Some(VaultShareDropRule {
                max_share_drop_bps: 100,
                mark_window_secs: 3_600,
            }),
            oracle_shock: Some(OracleShockRule {
                max_jump_bps: 500,
                max_heartbeat_secs: 3_600,
                require_l2_sequencer_up: true,
            }),
            proxy_or_admin_mutation: Some(ProxyOrAdminMutationRule {
                flags: AdminMutationFlags::ALL,
            }),
        }
    }

    #[test]
    fn evaluates_all_seven_deterministic_trigger_classes() {
        let rules = all_rules();
        let pool = address!("0x1111111111111111111111111111111111111111");
        let token = address!("0x2222222222222222222222222222222222222222");
        let vault = address!("0x3333333333333333333333333333333333333333");
        let oracle = address!("0x4444444444444444444444444444444444444444");
        let proxy = address!("0x5555555555555555555555555555555555555555");
        let account = address!("0x6666666666666666666666666666666666666666");

        let obs = TriggerObservations {
            pool_reserves: vec![PoolReserveObservation {
                pool,
                token,
                pre_balance: U256::from(10_000u64),
                post_balance: U256::from(8_000u64), // 20% drain >= 15%
            }],
            price_depegs: vec![PriceDepegObservation {
                pool,
                spot_price_e18: U256::from(1_020_000u64),
                twap_price_e18: U256::from(1_000_000u64), // 200 bps >= 150 bps
                spot_call_target: pool,
                spot_call_data: Bytes::from_static(&[0x38, 0x50, 0xc7, 0xbd]),
                spot_word_offset: 0,
                twap_call_target: oracle,
                twap_call_data: Bytes::from_static(&[0xfe, 0xaf, 0x96, 0x8c]),
                twap_word_offset: 1,
            }],
            lp_ranges: vec![LpRangeObservation {
                pool,
                tick_lower: -1_000,
                tick_upper: 1_000,
                post_tick: -995, // within 10 ticks of -1000
                post_single_sided_skew_bps: 8_500,
                state_call_target: pool,
                state_call_data: Bytes::from_static(&[0x38, 0x50, 0xc7, 0xbd]),
                metric_word_offset: 0,
                observed_metric_word: U256::from(123_456u64),
            }],
            lending_health: vec![LendingHealthObservation {
                pool,
                account,
                pre_hf_bps: 15_000,
                post_hf_bps: 10_400, // critical <= 10_500
                hf_call_data: Bytes::from_static(&[0xbf, 0x92, 0x85, 0x7c]),
                hf_word_offset: 5,
                hf_bps_to_raw_scale: U256::from(100_000_000_000_000u64),
            }],
            vault_share_rates: vec![VaultShareRateObservation {
                vault,
                scale_shares: U256::from(1_000_000u64),
                pre_assets_out: U256::from(1_000_000u64),
                post_assets_out: U256::from(985_000u64), // 150 bps >= 100 bps
            }],
            oracle_shocks: vec![OracleShockObservation {
                oracle,
                old_price_e18: U256::from(3_000u64),
                new_price_e18: U256::from(2_700u64), // 1000 bps >= 500 bps
                stale_secs: 60,
                sequencer_up: true,
                price_call_data: Bytes::from_static(&[0xfe, 0xaf, 0x96, 0x8c]),
                price_word_offset: 1,
                feed_decimals: 18,
                updated_at_word_offset: Some(3),
                observed_updated_at_secs: Some(1_770_000_000),
            }],
            admin_mutations: vec![AdminMutationObservation {
                target: proxy,
                kind: AdminMutationKind::ProxyImplChanged,
                old_codehash: None,
                new_codehash: None,
                storage_slot: Some(EIP1967_IMPLEMENTATION_SLOT),
                selector: None,
                old_impl: Some(Address::repeat_byte(0x01)),
                new_impl: Some(Address::repeat_byte(0x02)),
                impl_getter_selector: Some(SELECTOR_PROXY_IMPLEMENTATION),
            }],
        };

        let fired = evaluate_triggers(&rules, &obs);
        assert_eq!(fired.len(), 7);
        let classes: Vec<TriggerClass> = fired.iter().map(FiredTrigger::class).collect();
        assert_eq!(
            classes,
            vec![
                TriggerClass::PoolReserveDrain,
                TriggerClass::PriceDepegBps,
                TriggerClass::LpRangeCliff,
                TriggerClass::LendingHealthFactor,
                TriggerClass::VaultSharePriceDrop,
                TriggerClass::OracleShock,
                TriggerClass::ProxyOrAdminMutation,
            ]
        );
    }

    #[test]
    fn sim_queue_sheds_lower_priority_with_w9154_and_never_drops_risk_signal() {
        let mut q = SimCandidateQueue::new(2);
        let w0 = q.enqueue(SimCandidate {
            tx_hash: B256::repeat_byte(0x01),
            priority: SimPriority::OnnxTierAEscalated,
            seen_at_unix_ms: 1,
            raw_eip2718: Bytes::new(),
            sender_override: None,
        });
        assert!(w0.is_none());
        let w1 = q.enqueue(SimCandidate {
            tx_hash: B256::repeat_byte(0x02),
            priority: SimPriority::WatchedContractHit,
            seen_at_unix_ms: 2,
            raw_eip2718: Bytes::new(),
            sender_override: None,
        });
        assert!(w1.is_none());

        // Inserting a ProtocolRiskSignal when full must shed the OnnxTierAEscalated candidate.
        let w2 = q.enqueue(SimCandidate {
            tx_hash: B256::repeat_byte(0x03),
            priority: SimPriority::ProtocolRiskSignal,
            seen_at_unix_ms: 3,
            raw_eip2718: Bytes::new(),
            sender_override: None,
        });
        let warn = w2.expect("backpressure warning");
        assert_eq!(warn.diag_code(), DiagCode::W9154);
        assert!(matches!(
            warn,
            SentinelWarning::SimQueueBackpressure {
                dropped_tx_hash,
                queue_depth: 2,
            } if dropped_tx_hash == B256::repeat_byte(0x01)
        ));

        let first = q.dequeue().expect("first");
        assert_eq!(first.tx_hash, B256::repeat_byte(0x03));
        let second = q.dequeue().expect("second");
        assert_eq!(second.tx_hash, B256::repeat_byte(0x02));
        assert!(q.is_empty());
    }

    #[test]
    fn lane0_protocol_risk_signals_fire_admin_and_oracle_triggers() {
        let rules = all_rules();
        let target = address!("0x7777777777777777777777777777777777777777");
        let mut watched = HashSet::new();
        watched.insert(target);

        let proxy_sig = ProtocolRiskSignal {
            chain_id: 8453,
            block_number: 25_000_000,
            block_hash: B256Bytes([0x11; 32]),
            tx_hash: B256Bytes([0x22; 32]),
            tx_index: 0,
            severity: RiskSeverity::Critical,
            kind: ProtocolRiskKind::ProxyImplementationChanged {
                contract: AddressBytes(target.0.0),
                proxy_kind: 1,
                old_impl: AddressBytes([0x01; 20]),
                new_impl: AddressBytes([0x02; 20]),
                old_codehash: B256Bytes([0xaa; 32]),
                new_codehash: B256Bytes([0xbb; 32]),
            },
        };
        let fired = evaluate_risk_signal(&rules, &proxy_sig, &watched).expect("must fire");
        assert_eq!(fired.class(), TriggerClass::ProxyOrAdminMutation);

        let oracle_sig = ProtocolRiskSignal {
            chain_id: 8453,
            block_number: 25_000_000,
            block_hash: B256Bytes([0x11; 32]),
            tx_hash: B256Bytes([0x23; 32]),
            tx_index: 1,
            severity: RiskSeverity::High,
            kind: ProtocolRiskKind::OracleAnomaly {
                oracle: AddressBytes(target.0.0),
                feed_id: None,
                old_answer_e18: U256Bytes(U256::from(3_000u64).to_be_bytes::<32>()),
                new_answer_e18: U256Bytes(U256::from(2_400u64).to_be_bytes::<32>()),
                deviation_bps: 2_000,
                stale_secs: 10,
            },
        };
        let oracle_fired = evaluate_risk_signal(&rules, &oracle_sig, &watched).expect("must fire");
        assert_eq!(oracle_fired.class(), TriggerClass::OracleShock);
    }

    #[test]
    fn counterfactual_evm2_detects_eip1967_impl_slot_write_without_mutating_overlay() {
        let caller = address!("0x1000000000000000000000000000000000000001");
        let proxy = address!("0x2000000000000000000000000000000000000002");

        // Runtime bytecode that writes 0xdead to EIP-1967 implementation slot and returns cleanly:
        // PUSH2 0xdead; PUSH32 <EIP1967_IMPL_SLOT>; SSTORE; STOP
        let mut runtime = Vec::with_capacity(38);
        runtime.extend_from_slice(&[0x61, 0xde, 0xad, 0x7f]);
        runtime.extend_from_slice(EIP1967_IMPLEMENTATION_SLOT.as_slice());
        runtime.extend_from_slice(&[0x55, 0x00]);

        let header = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 22_000_000,
            block_hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x10),
            state_root: B256::repeat_byte(0x22),
            timestamp: 1_770_000_000,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x33)),
        };

        let mut snapshot = OfflineWitnessSnapshot::pinned_to(header);
        snapshot.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        snapshot.insert_contract(proxy, &runtime, U256::ZERO, 1);

        let witness_db =
            OfflineWitnessDb::new(snapshot, WitnessMissPolicy::AllowEmptyAccountLookup);
        let reader = CanonicalStateReader::InMemoryFixture(witness_db);
        let pin = OverlayPin::from_block_ref(
            BlockRef {
                chain: Chain::EthereumMainnet,
                number: header.block_number,
                hash: header.block_hash,
                parent_hash: header.parent_hash,
                state_root: header.state_root,
                timestamp: header.timestamp,
            },
            header.base_fee_per_gas,
            B256::repeat_byte(0x33),
            0,
        );
        let overlay = StateOverlayStack::new(pin, reader);

        let chain_sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(header.block_number),
        )
        .expect("valid mainnet simulator");

        let req = ReplayTxRequest::eip1559_call(
            caller,
            proxy,
            U256::ZERO,
            bytes!("3659cfe6"),
            0,
            200_000,
            2_000_000_000,
            1_000_000_000,
        );
        let tx_input = CounterfactualTxInput::Structured {
            tx_hash: B256::repeat_byte(0x99),
            request: Box::new(req),
        };
        let probes = [PositionStateProbe::ProxyAndCodehash { target: proxy }];
        let mut watched = HashSet::new();
        watched.insert(proxy);

        let result = simulate_counterfactual_tx(
            &overlay,
            chain_sim,
            &tx_input,
            &probes,
            &all_rules(),
            &HashSet::new(),
            &watched,
            CounterfactualSimConfig::default(),
        )
        .expect("counterfactual sim must succeed");

        assert!(result.outcome.is_success());
        assert!(result.structural.eip1967_impl_write());
        assert!(
            result
                .fired_triggers
                .iter()
                .any(|t| t.class() == TriggerClass::ProxyOrAdminMutation)
        );

        // Verify counterfactual Discard: overlay storage must still read zero!
        let impl_slot_u256 = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
        let post_overlay_val = overlay
            .storage_at(proxy, impl_slot_u256)
            .expect("read overlay");
        assert_eq!(
            post_overlay_val,
            U256::ZERO,
            "counterfactual simulation must NEVER mutate StateOverlayStack"
        );
    }

    #[test]
    fn coinbase_bait_probe_detects_builder_conditional_decoy() {
        let caller = address!("0x1000000000000000000000000000000000000001");
        let bait_contract = address!("0x3000000000000000000000000000000000000003");
        let expected_coinbase = Address::repeat_byte(0xaa);
        let other_coinbase = Address::repeat_byte(0xbb);

        // Bytecode: COINBASE; PUSH20 <expected_coinbase>; EQ; PUSH1 0x1f; JUMPI; PUSH1 0; PUSH1 0; REVERT; JUMPDEST; STOP
        let mut code = Vec::new();
        code.push(0x41); // COINBASE
        code.push(0x73); // PUSH20
        code.extend_from_slice(expected_coinbase.as_slice());
        code.push(0x14); // EQ
        code.push(0x60); // PUSH1
        code.push(0x1f); // dest = 31
        code.push(0x57); // JUMPI
        code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]); // REVERT
        assert_eq!(code.len(), 31);
        code.extend_from_slice(&[0x5b, 0x00]); // JUMPDEST; STOP

        let header = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 22_000_000,
            block_hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x10),
            state_root: B256::repeat_byte(0x22),
            timestamp: 1_770_000_000,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x33)),
        };

        let mut snapshot = OfflineWitnessSnapshot::pinned_to(header);
        snapshot.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        snapshot.insert_contract(bait_contract, &code, U256::ZERO, 1);

        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snapshot,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let pin = OverlayPin::from_block_ref(
            header.to_block_ref(),
            header.base_fee_per_gas,
            B256::repeat_byte(0x33),
            0,
        );
        let overlay = StateOverlayStack::new(pin, reader);

        let base_sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            expected_coinbase,
            BaseL1FeeConfig::zero(header.block_number),
        )
        .expect("base sim");
        let alt_sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            other_coinbase,
            BaseL1FeeConfig::zero(header.block_number),
        )
        .expect("alt sim");

        let tx_input = CounterfactualTxInput::Structured {
            tx_hash: B256::repeat_byte(0x55),
            request: Box::new(ReplayTxRequest::eip1559_call(
                caller,
                bait_contract,
                U256::ZERO,
                Bytes::new(),
                0,
                100_000,
                2_000_000_000,
                1_000_000_000,
            )),
        };

        let consistent = probe_coinbase_and_gasprice_bait(
            &overlay,
            base_sim,
            alt_sim,
            &tx_input,
            CounterfactualSimConfig::default(),
        )
        .expect("bait probe must execute cleanly");
        assert!(
            !consistent,
            "COINBASE-conditional decoy must fail consistency probe"
        );
    }

    #[test]
    fn hoisted_topic_constants_match_keccak256() {
        use alloy_primitives::keccak256;
        assert_eq!(TOPIC_PAUSED, keccak256(b"Paused(address)"));
        assert_eq!(
            TOPIC_DIAMOND_CUT,
            keccak256(b"DiamondCut((address,uint8,bytes4[])[],address,bytes)")
        );
        assert_eq!(
            TOPIC_CALL_SCHEDULED,
            keccak256(b"CallScheduled(bytes32,uint256,address,uint256,bytes,bytes32,uint256)")
        );
        assert_eq!(TOPIC_UPGRADED, keccak256(b"Upgraded(address)"));
        assert_eq!(TOPIC_BEACON_UPGRADED, keccak256(b"BeaconUpgraded(address)"));
        assert_eq!(
            TOPIC_APPROVAL,
            keccak256(b"Approval(address,address,uint256)")
        );
        assert_eq!(
            TOPIC_APPROVAL_FOR_ALL,
            keccak256(b"ApprovalForAll(address,address,bool)")
        );
    }

    #[test]
    fn warm_session_matches_stateless_and_preserves_overlay() {
        let caller = address!("0x1000000000000000000000000000000000000001");
        let proxy = address!("0x2000000000000000000000000000000000000002");
        let mut runtime = Vec::with_capacity(38);
        runtime.extend_from_slice(&[0x61, 0xde, 0xad, 0x7f]);
        runtime.extend_from_slice(EIP1967_IMPLEMENTATION_SLOT.as_slice());
        runtime.extend_from_slice(&[0x55, 0x00]);

        let header = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 22_000_000,
            block_hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x10),
            state_root: B256::repeat_byte(0x22),
            timestamp: 1_770_000_000,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x33)),
        };
        let mut snapshot = OfflineWitnessSnapshot::pinned_to(header);
        snapshot.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        snapshot.insert_contract(proxy, &runtime, U256::ZERO, 1);

        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snapshot,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let pin = OverlayPin::from_block_ref(
            header.to_block_ref(),
            header.base_fee_per_gas,
            B256::repeat_byte(0x33),
            0,
        );
        let overlay = StateOverlayStack::new(pin, reader);
        let chain_sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(header.block_number),
        )
        .expect("chain sim");

        let tx_input = CounterfactualTxInput::Structured {
            tx_hash: B256::repeat_byte(0x99),
            request: Box::new(ReplayTxRequest::eip1559_call(
                caller,
                proxy,
                U256::ZERO,
                bytes!("3659cfe6"),
                0,
                200_000,
                2_000_000_000,
                1_000_000_000,
            )),
        };
        let probes = [PositionStateProbe::ProxyAndCodehash { target: proxy }];
        let mut watched = HashSet::new();
        watched.insert(proxy);

        let mut warm = CounterfactualSimSession::new(&overlay, chain_sim);
        for _ in 0..3u8 {
            let res = warm
                .simulate_counterfactual_tx(
                    &tx_input,
                    &probes,
                    &all_rules(),
                    &HashSet::new(),
                    &watched,
                    CounterfactualSimConfig::default(),
                )
                .expect("warm counterfactual sim");
            assert!(res.outcome.is_success());
            assert!(res.structural.eip1967_impl_write());
            assert!(
                res.fired_triggers
                    .iter()
                    .any(|t| t.class() == TriggerClass::ProxyOrAdminMutation)
            );
        }
        assert_eq!(
            overlay
                .storage_at(proxy, EIP1967_IMPLEMENTATION_SLOT_U256)
                .expect("read overlay"),
            U256::ZERO
        );
    }

    /// Minimal EVM contract:
    /// - If `calldatasize == 64`: `SSTORE(calldata[0..32], calldata[32..64]); STOP`
    /// - Otherwise: loads slots `0..word_count` into memory and returns `32 * word_count` bytes.
    fn storage_backed_view_contract(word_count: u8) -> Vec<u8> {
        let mut code = Vec::new();
        // CALLDATASIZE; PUSH1 64; EQ; PUSH1 <write_pc>; JUMPI
        code.extend_from_slice(&[0x36, 0x60, 0x40, 0x14, 0x60]);
        let jump_patch_idx = code.len();
        code.push(0x00); // placeholder for write_pc
        code.push(0x57); // JUMPI

        // Read path: for i in 0..word_count: PUSH1 i; SLOAD; PUSH1 (i*32); MSTORE
        for i in 0..word_count {
            code.extend_from_slice(&[0x60, i, 0x54, 0x60, i.saturating_mul(32), 0x52]);
        }
        // PUSH1 (word_count * 32); PUSH1 0; RETURN
        code.extend_from_slice(&[0x60, word_count.saturating_mul(32), 0x60, 0x00, 0xf3]);

        let write_pc = u8::try_from(code.len()).expect("tiny contract pc");
        if let Some(slot) = code.get_mut(jump_patch_idx) {
            *slot = write_pc;
        }
        // JUMPDEST; PUSH1 32; CALLDATALOAD; PUSH1 0; CALLDATALOAD; SSTORE; STOP
        code.extend_from_slice(&[0x5b, 0x60, 0x20, 0x35, 0x60, 0x00, 0x35, 0x55, 0x00]);
        code
    }

    fn encode_sstore_calldata(slot: u64, value: U256) -> Bytes {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&U256::from(slot).to_be_bytes::<32>());
        buf[32..64].copy_from_slice(&value.to_be_bytes::<32>());
        Bytes::copy_from_slice(&buf)
    }

    fn test_mainnet_header() -> SnapshotHeader {
        SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 22_000_000,
            block_hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x10),
            state_root: B256::repeat_byte(0x22),
            timestamp: 1_770_000_000,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x33)),
        }
    }

    fn run_single_contract_sim(
        snapshot: OfflineWitnessSnapshot,
        header: SnapshotHeader,
        caller: Address,
        target: Address,
        calldata: Bytes,
        probes: &[PositionStateProbe],
    ) -> CounterfactualSimResult {
        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snapshot,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let pin = OverlayPin::from_block_ref(
            header.to_block_ref(),
            header.base_fee_per_gas,
            B256::repeat_byte(0x33),
            0,
        );
        let overlay = StateOverlayStack::new(pin, reader);
        let chain_sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(header.block_number),
        )
        .expect("chain sim");
        let tx_input = CounterfactualTxInput::Structured {
            tx_hash: B256::repeat_byte(0x77),
            request: Box::new(ReplayTxRequest::eip1559_call(
                caller,
                target,
                U256::ZERO,
                calldata,
                0,
                300_000,
                2_000_000_000,
                1_000_000_000,
            )),
        };
        simulate_counterfactual_tx(
            &overlay,
            chain_sim,
            &tx_input,
            probes,
            &all_rules(),
            &HashSet::new(),
            &HashSet::new(),
            CounterfactualSimConfig::default(),
        )
        .expect("counterfactual sim must succeed")
    }

    #[test]
    fn counterfactual_sim_fires_spot_twap_depeg_from_probe() {
        let caller = address!("0x1000000000000000000000000000000000000001");
        let pool = address!("0x2000000000000000000000000000000000000002");
        let header = test_mainnet_header();
        let mut snapshot = OfflineWitnessSnapshot::pinned_to(header);
        snapshot.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        // Word 0 = spot price (1e18), Word 1 = TWAP price (1e18).
        snapshot.insert_contract(pool, &storage_backed_view_contract(2), U256::ZERO, 1);
        snapshot.insert_storage(
            pool,
            U256::from(0u64),
            U256::from(1_000_000_000_000_000_000u128),
        );
        snapshot.insert_storage(
            pool,
            U256::from(1u64),
            U256::from(1_000_000_000_000_000_000u128),
        );

        let probes = [PositionStateProbe::SpotTwapDepeg {
            pool,
            spot_call_target: pool,
            spot_call_data: Bytes::from_static(&[0x38, 0x50, 0xc7, 0xbd]),
            spot_word_offset: 0,
            spot_scale_num: U256::from(1u64),
            spot_scale_den: U256::from(1u64),
            twap_call_target: pool,
            twap_call_data: Bytes::from_static(&[0x38, 0x50, 0xc7, 0xbd]),
            twap_word_offset: 1,
            twap_scale_num: U256::from(1u64),
            twap_scale_den: U256::from(1u64),
        }];
        // Candidate tx moves spot from 1.00e18 to 0.90e18 (1000 bps depeg >= 150 bps).
        let res = run_single_contract_sim(
            snapshot,
            header,
            caller,
            pool,
            encode_sstore_calldata(0, U256::from(900_000_000_000_000_000u128)),
            &probes,
        );
        assert_eq!(res.probe_failures.len(), 0);
        assert_eq!(res.observations.price_depegs.len(), 1);
        assert!(res.fired_triggers.iter().any(|t| matches!(
            t,
            FiredTrigger::PriceDepegBps {
                observed_depeg_bps: 1_000,
                ..
            }
        )));
    }

    #[test]
    fn counterfactual_sim_fires_lp_range_cliff_from_probe() {
        let caller = address!("0x1000000000000000000000000000000000000001");
        let pool = address!("0x2000000000000000000000000000000000000003");
        let header = test_mainnet_header();
        let mut snapshot = OfflineWitnessSnapshot::pinned_to(header);
        snapshot.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        // Word 0 = sqrtPriceX96, Word 1 = signed int24 tick.
        snapshot.insert_contract(pool, &storage_backed_view_contract(2), U256::ZERO, 1);
        snapshot.insert_storage(
            pool,
            U256::from(0u64),
            U256::from(79_228_162_514_264_337_593u128),
        );
        snapshot.insert_storage(pool, U256::from(1u64), U256::ZERO); // tick 0 inside [-1000, 1000]

        let probes = [PositionStateProbe::LpRange {
            pool,
            tick_lower: -1_000,
            tick_upper: 1_000,
            state_call_target: pool,
            state_call_data: Bytes::from_static(&[0x38, 0x50, 0xc7, 0xbd]),
            tick_word_offset: 1,
            metric_word_offset: 0,
        }];
        // Candidate tx drives signed tick to -995 (two's complement int256) within 10-tick buffer!
        let neg_995_word = U256::MAX.wrapping_sub(U256::from(994u64));
        let res = run_single_contract_sim(
            snapshot,
            header,
            caller,
            pool,
            encode_sstore_calldata(1, neg_995_word),
            &probes,
        );
        assert_eq!(res.probe_failures.len(), 0);
        assert_eq!(res.observations.lp_ranges.len(), 1);
        assert!(res.fired_triggers.iter().any(|t| matches!(
            t,
            FiredTrigger::LpRangeCliff {
                post_tick: -995,
                breached_lower: true,
                ..
            }
        )));
    }

    #[test]
    fn counterfactual_sim_fires_lending_health_factor_from_probe() {
        let caller = address!("0x1000000000000000000000000000000000000001");
        let lending_pool = address!("0x2000000000000000000000000000000000000004");
        let borrower = address!("0x3000000000000000000000000000000000000004");
        let header = test_mainnet_header();
        let mut snapshot = OfflineWitnessSnapshot::pinned_to(header);
        snapshot.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        // Word 5 = healthFactor (1e18 scaled, like Aave v3 getUserAccountData).
        snapshot.insert_contract(
            lending_pool,
            &storage_backed_view_contract(6),
            U256::ZERO,
            1,
        );
        snapshot.insert_storage(
            lending_pool,
            U256::from(5u64),
            U256::from(1_500_000_000_000_000_000u128), // 1.50x = 15_000 bps
        );

        let probes = [PositionStateProbe::LendingHealth {
            pool: lending_pool,
            account: borrower,
            hf_call_data: Bytes::from_static(&[0xbf, 0x92, 0x85, 0x7c]),
            hf_word_offset: 5,
            hf_bps_to_raw_scale: U256::from(100_000_000_000_000u64), // 1e14
        }];
        // Candidate tx drops health factor to 1.04x (10_400 bps <= 10_500 critical).
        let res = run_single_contract_sim(
            snapshot,
            header,
            caller,
            lending_pool,
            encode_sstore_calldata(5, U256::from(1_040_000_000_000_000_000u128)),
            &probes,
        );
        assert_eq!(res.probe_failures.len(), 0);
        assert_eq!(res.observations.lending_health.len(), 1);
        assert!(res.fired_triggers.iter().any(|t| matches!(
            t,
            FiredTrigger::LendingHealthFactor {
                pre_hf_bps: 15_000,
                post_hf_bps: 10_400,
                is_critical: true,
                ..
            }
        )));
    }

    #[test]
    fn counterfactual_sim_fires_oracle_shock_from_8_decimal_chainlink_probe() {
        let caller = address!("0x1000000000000000000000000000000000000001");
        let oracle = address!("0x2000000000000000000000000000000000000005");
        let header = test_mainnet_header();
        let mut snapshot = OfflineWitnessSnapshot::pinned_to(header);
        snapshot.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        // Chainlink latestRoundData layout: word 0=roundId, word 1=answer (8 decimals), word 3=updatedAt.
        snapshot.insert_contract(oracle, &storage_backed_view_contract(5), U256::ZERO, 1);
        snapshot.insert_storage(oracle, U256::from(1u64), U256::from(200_000_000_000u64)); // $2,000.00 (8 dec)
        snapshot.insert_storage(
            oracle,
            U256::from(3u64),
            U256::from(header.timestamp.saturating_sub(60)),
        );

        let probes = [PositionStateProbe::OracleFeed {
            oracle,
            price_call_data: Bytes::from_static(&SELECTOR_CHAINLINK_LATEST_ROUND_DATA),
            price_word_offset: 1,
            updated_at_word_offset: Some(3),
            feed_decimals: 8,
            sequencer_uptime_feed: None,
        }];
        // Candidate tx moves Chainlink answer from $2,000 to $1,800 (1000 bps >= 500 bps).
        let res = run_single_contract_sim(
            snapshot,
            header,
            caller,
            oracle,
            encode_sstore_calldata(1, U256::from(180_000_000_000u64)),
            &probes,
        );
        assert_eq!(res.probe_failures.len(), 0);
        assert_eq!(res.observations.oracle_shocks.len(), 1);
        assert!(res.fired_triggers.iter().any(|t| matches!(
            t,
            FiredTrigger::OracleShock {
                observed_jump_bps: 1_000,
                price_jump_tripped: true,
                feed_decimals: 8,
                ..
            }
        )));
    }

    /// Mock contract whose view behavior is controlled by slot 0:
    /// - slot 0 == 0: returns 32-byte word from slot 1 (normal read)
    /// - slot 0 == 1: REVERT(0, 0)
    /// - slot 0 == 2: RETURN(0, 16) (short 16-byte payload)
    ///
    /// Calling with 64-byte calldata sets `SSTORE(calldata[0..32], calldata[32..64])`.
    fn toggleable_fault_view_contract() -> Vec<u8> {
        let mut code = Vec::new();
        // if calldatasize == 64 -> write_pc
        code.extend_from_slice(&[0x36, 0x60, 0x40, 0x14, 0x60]);
        let write_patch = code.len();
        code.push(0x00);
        code.push(0x57);

        // mode = SLOAD(0)
        // if mode == 1 -> revert_pc
        code.extend_from_slice(&[0x60, 0x00, 0x54, 0x60, 0x01, 0x14, 0x60]);
        let revert_patch = code.len();
        code.push(0x00);
        code.push(0x57);

        // if mode == 2 -> short_pc
        code.extend_from_slice(&[0x60, 0x00, 0x54, 0x60, 0x02, 0x14, 0x60]);
        let short_patch = code.len();
        code.push(0x00);
        code.push(0x57);

        // normal: MSTORE(0, SLOAD(1)); RETURN(0, 32)
        code.extend_from_slice(&[
            0x60, 0x01, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ]);

        let revert_pc = u8::try_from(code.len()).expect("revert pc");
        if let Some(slot) = code.get_mut(revert_patch) {
            *slot = revert_pc;
        }
        code.extend_from_slice(&[0x5b, 0x60, 0x00, 0x60, 0x00, 0xfd]);

        let short_pc = u8::try_from(code.len()).expect("short pc");
        if let Some(slot) = code.get_mut(short_patch) {
            *slot = short_pc;
        }
        code.extend_from_slice(&[0x5b, 0x60, 0x10, 0x60, 0x00, 0xf3]);

        let write_pc = u8::try_from(code.len()).expect("write pc");
        if let Some(slot) = code.get_mut(write_patch) {
            *slot = write_pc;
        }
        code.extend_from_slice(&[0x5b, 0x60, 0x20, 0x35, 0x60, 0x00, 0x35, 0x55, 0x00]);
        code
    }

    #[test]
    fn post_read_revert_and_short_data_are_preserved_as_unknown_never_zero() {
        let caller = address!("0x1000000000000000000000000000000000000001");
        let target = address!("0x2000000000000000000000000000000000000006");
        let pool = address!("0x2000000000000000000000000000000000000007");
        let header = test_mainnet_header();
        let code = toggleable_fault_view_contract();

        let vault_probe = [PositionStateProbe::VaultShareRate {
            vault: target,
            scale_shares: U256::from(1_000_000u64),
            held_shares: U256::from(1_000_000u64),
            asset_price_base_num: U256::from(1u64),
            asset_price_base_den: U256::from(1u64),
        }];
        let token_probe = [PositionStateProbe::PoolTokenBalance {
            pool,
            token: target,
            fallback_storage_slot: None,
            position_share_bps: 10_000,
            unit_price_base_num: U256::from(1u64),
            unit_price_base_den: U256::from(1u64),
        }];

        // Case 1: VaultShareRate post-read reverts -> Unknown, zero loss, no false 100%-loss trigger!
        let mut snap1 = OfflineWitnessSnapshot::pinned_to(header);
        snap1.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        snap1.insert_contract(target, &code, U256::ZERO, 1);
        snap1.insert_storage(target, U256::from(0u64), U256::ZERO);
        snap1.insert_storage(target, U256::from(1u64), U256::from(1_000_000u64));
        let res_revert = run_single_contract_sim(
            snap1,
            header,
            caller,
            target,
            encode_sstore_calldata(0, U256::from(1u64)),
            &vault_probe,
        );
        assert!(res_revert.outcome.is_success());
        assert_eq!(res_revert.fired_triggers.len(), 0);
        assert_eq!(res_revert.observations.vault_share_rates.len(), 0);
        assert_eq!(res_revert.v_pre_base, U256::from(1_000_000u64));
        assert_eq!(res_revert.v_post_unprotected_base, U256::from(1_000_000u64));
        assert_eq!(res_revert.delta_loss_base, U256::ZERO);
        assert_eq!(
            res_revert.probe_failures,
            vec![ProbeReadFailure {
                probe_index: 0,
                target,
                kind: ProbeReadFailureKind::ViewCallFailed,
            }]
        );

        // Case 2: VaultShareRate post-read returns short 16-byte buffer -> Unknown, zero loss!
        let mut snap2 = OfflineWitnessSnapshot::pinned_to(header);
        snap2.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        snap2.insert_contract(target, &code, U256::ZERO, 1);
        snap2.insert_storage(target, U256::from(0u64), U256::ZERO);
        snap2.insert_storage(target, U256::from(1u64), U256::from(1_000_000u64));
        let res_short = run_single_contract_sim(
            snap2,
            header,
            caller,
            target,
            encode_sstore_calldata(0, U256::from(2u64)),
            &vault_probe,
        );
        assert_eq!(res_short.fired_triggers.len(), 0);
        assert_eq!(res_short.delta_loss_base, U256::ZERO);
        assert_eq!(
            res_short.probe_failures,
            vec![ProbeReadFailure {
                probe_index: 0,
                target,
                kind: ProbeReadFailureKind::ShortReturnData,
            }]
        );

        // Case 3: PoolTokenBalance without fallback_storage_slot post-read reverts -> Unknown!
        let mut snap3 = OfflineWitnessSnapshot::pinned_to(header);
        snap3.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        snap3.insert_contract(target, &code, U256::ZERO, 1);
        snap3.insert_storage(target, U256::from(0u64), U256::ZERO);
        snap3.insert_storage(target, U256::from(1u64), U256::from(5_000_000u64));
        let res_token = run_single_contract_sim(
            snap3,
            header,
            caller,
            target,
            encode_sstore_calldata(0, U256::from(1u64)),
            &token_probe,
        );
        assert_eq!(res_token.fired_triggers.len(), 0);
        assert_eq!(res_token.observations.pool_reserves.len(), 0);
        assert_eq!(res_token.delta_loss_base, U256::ZERO);
        assert_eq!(
            res_token.probe_failures,
            vec![ProbeReadFailure {
                probe_index: 0,
                target,
                kind: ProbeReadFailureKind::ViewCallFailed,
            }]
        );
    }

    #[test]
    fn owned_sim_session_handles_over_64_distinct_probe_sets_across_cache_rollover() {
        let caller = address!("0x1000000000000000000000000000000000000001");
        let target = address!("0x2000000000000000000000000000000000000006");
        let header = test_mainnet_header();
        let code = toggleable_fault_view_contract();
        let mut snap = OfflineWitnessSnapshot::pinned_to(header);
        snap.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_contract(target, &code, U256::ZERO, 1);
        snap.insert_storage(target, U256::ZERO, U256::ZERO);
        snap.insert_storage(target, U256::from(1u64), U256::from(1_000_000u64));

        let pin = OverlayPin::from_block_ref(
            header.to_block_ref(),
            header.base_fee_per_gas,
            header.prevrandao.unwrap_or(B256::ZERO),
            0,
        );
        let canonical = Arc::new(CanonicalStateReader::InMemoryFixture(
            OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup),
        ));
        let sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(header.block_number),
        )
        .expect("mainnet sim");

        let mut owned = OwnedCounterfactualSimSession::new(pin, canonical, sim);
        let tx_input = CounterfactualTxInput::Structured {
            tx_hash: B256::repeat_byte(0x77),
            request: Box::new(ReplayTxRequest::eip1559_call(
                caller,
                target,
                U256::ZERO,
                encode_sstore_calldata(1, U256::from(500_000u64)),
                0,
                200_000,
                2_000_000_000,
                100_000_000,
            )),
        };

        // 70 distinct probe sets (> MAX_PRE_PROBE_CACHE_ENTRIES = 64) force cache rollover mid-batch.
        let probe_sets: Vec<[PositionStateProbe; 1]> = (1u16..=70)
            .map(|i| {
                [PositionStateProbe::PoolTokenBalance {
                    pool: target,
                    token: target,
                    fallback_storage_slot: Some(U256::from(1u64)),
                    position_share_bps: i.saturating_mul(100),
                    unit_price_base_num: U256::from(1u64),
                    unit_price_base_den: U256::from(1u64),
                }]
            })
            .collect();
        let triggers = ProtectTriggers {
            pool_reserve_drain: Some(PoolReserveDrainRule {
                max_reserve_drain_bps: 1_000,
            }),
            ..ProtectTriggers::default()
        };
        let batch_items: Vec<PositionProbeBatchItem<'_>> = probe_sets
            .iter()
            .enumerate()
            .map(|(idx, probes)| {
                let mut key_bytes = [0u8; 32];
                key_bytes[31] = u8::try_from(idx.saturating_add(1)).unwrap_or(0);
                PositionProbeBatchItem {
                    position_key: B256::from(key_bytes),
                    probes: probes.as_slice(),
                    triggers: &triggers,
                }
            })
            .collect();

        let watch = SentinelWatchSnapshot::from_iters([], [target]);
        let batch = owned
            .simulate_counterfactual_tx_for_positions_with_snapshot(
                &tx_input,
                &batch_items,
                &watch,
                CounterfactualSimConfig::default(),
            )
            .expect("batch with >64 distinct probe sets must survive cache rollover");

        assert_eq!(batch.positions.len(), 70);
        for (idx, pos_eval) in batch.positions.iter().enumerate() {
            let share_bps = u64::try_from(idx.saturating_add(1))
                .unwrap_or(0)
                .saturating_mul(100);
            let expected_loss = U256::from(500_000u64)
                .saturating_mul(U256::from(share_bps))
                .checked_div(U256::from(10_000u64))
                .unwrap_or(U256::ZERO);
            assert_eq!(pos_eval.delta_loss_base, expected_loss);
            assert_ne!(pos_eval.fired_triggers.len(), 0);
        }
    }

    #[test]
    fn swap_flags_track_distinct_targets_without_counting_bytecode_as_calls() {
        use alloy_eips::eip2930::AccessList;
        use hpm_sim::{ReplayStopReason, StateDiffSummary};

        let db = OfflineWitnessDb::new(
            OfflineWitnessSnapshot::new(),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        );
        let mut outcome = ReplayTxOutcome {
            status: true,
            stop_reason: ReplayStopReason::Return,
            gas_used: 100_000,
            state_gas_spent: 0,
            floor_gas: 0,
            refunded: 0,
            output: Bytes::new(),
            created_address: None,
            logs: Vec::new(),
            call_frames: Vec::new(),
            selfdestructs: Vec::new(),
            safe_module_failures: Vec::new(),
            erc20_false_returns: Vec::new(),
            access_list: AccessList::default(),
            l1_fee_wei: U256::ZERO,
            operator_fee_wei: U256::ZERO,
            state_delta: CoWStateDelta::new(),
            diff_summary: StateDiffSummary::default(),
        };
        let inspect = |tx: &ReplayTxOutcome| {
            extract_structural_diff_signals(tx, &db, &HashSet::new(), &HashSet::new())
        };
        let call = |target, bytecode_address, selector: [u8; 4]| CallFrame {
            depth: 0,
            kind: CallFrameKind::Call,
            caller: Address::ZERO,
            target,
            bytecode_address,
            codehash: B256::ZERO,
            value: U256::ZERO,
            gas_limit: 100_000,
            gas_used: 1_000,
            input: Bytes::copy_from_slice(&selector),
            output: Bytes::new(),
            succeeded: true,
            committed: true,
        };
        let lender = Address::repeat_byte(1);
        let pool = Address::repeat_byte(2);
        let other = Address::repeat_byte(3);
        outcome
            .call_frames
            .push(call(lender, lender, FLASHLOAN_SELECTORS[0]));
        assert!(!inspect(&outcome).same_tx_flashloan_cycle());

        outcome
            .call_frames
            .push(call(pool, other, SWAP_SELECTORS[0]));
        let first = inspect(&outcome);
        assert!(first.same_tx_flashloan_cycle());
        assert_eq!(first.max_reentrancy_cycle_depth, 1);
        assert_eq!(first.unique_touched_contracts, 3);

        // Spill the inline table through bytecode-only addresses, then call one of them.
        for id in 4..=20 {
            let addr = Address::repeat_byte(id);
            outcome
                .call_frames
                .push(call(pool, addr, SWAP_SELECTORS[1]));
        }
        outcome
            .state_delta
            .insert_storage(pool, U256::ZERO, U256::ONE);
        outcome
            .state_delta
            .insert_storage(Address::repeat_byte(21), U256::ZERO, U256::ONE);
        let single = inspect(&outcome);
        assert_eq!(single.max_reentrancy_cycle_depth, 18);
        assert_eq!(single.unique_touched_contracts, 21);
        assert!(!single.multi_pool_cyclic_swap());

        outcome
            .call_frames
            .push(call(other, other, SWAP_SELECTORS[2]));
        assert!(!inspect(&outcome).multi_pool_cyclic_swap());
        let mut nested = call(lender, lender, SELECTOR_ERC20_BALANCE_OF);
        nested.depth = 1;
        outcome.call_frames.push(nested);
        let multi = inspect(&outcome);
        assert!(multi.multi_pool_cyclic_swap());
        assert_eq!(multi.max_reentrancy_cycle_depth, 18);
        assert_eq!(multi.unique_touched_contracts, 21);
    }

    #[test]
    fn structural_diff_emits_eip1967_admin_mutations_in_canonical_order_for_small_slot_maps() {
        let proxy = Address::repeat_byte(0x55);
        let new_impl = Address::repeat_byte(0x11);
        let new_admin = Address::repeat_byte(0x22);
        let new_beacon = Address::repeat_byte(0x33);

        let to_u256 = |addr: Address| {
            let mut word = [0u8; 32];
            word[12..32].copy_from_slice(addr.as_slice());
            U256::from_be_bytes(word)
        };

        let header = test_mainnet_header();
        let pre_state = OfflineWitnessDb::new(
            OfflineWitnessSnapshot::pinned_to(header),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        );
        let watched = HashSet::from([proxy]);

        // Repeat with freshly randomized HashMaps (`overlay.slots.len() == 3`) to prove
        // deterministic canonical `[IMPL, ADMIN, BEACON]` ordering regardless of bucket order.
        for _ in 0..20 {
            let mut delta = CoWStateDelta::new();
            let slots = &mut delta.storage.entry(proxy).or_default().slots;
            slots.insert(EIP1967_BEACON_SLOT_U256, to_u256(new_beacon));
            slots.insert(EIP1967_ADMIN_SLOT_U256, to_u256(new_admin));
            slots.insert(EIP1967_IMPLEMENTATION_SLOT_U256, to_u256(new_impl));
            let mut sig = StructuralDiffSignals::default();
            inspect_storage_and_code_deltas(&delta, &pre_state, &watched, &mut sig);
            let emitted_slots: Vec<Option<B256>> =
                sig.admin_mutations.iter().map(|m| m.storage_slot).collect();
            assert_eq!(
                emitted_slots,
                vec![
                    Some(EIP1967_IMPLEMENTATION_SLOT),
                    Some(EIP1967_ADMIN_SLOT),
                    Some(EIP1967_BEACON_SLOT),
                ]
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "three-step TLS env-switch regression test setting up two distinct ChainSimulators"
    )]
    fn warm_tls_resets_chain_sim_before_multi_position_reuse() {
        // Contract returning `block.timestamp` on any call: `TIMESTAMP 0 MSTORE 32 0 RETURN`.
        let ts_code = [0x42u8, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        let caller = address!("0x1000000000000000000000000000000000000001");
        let contract = address!("0x2000000000000000000000000000000000000009");
        let header = test_mainnet_header();
        let mut snap = OfflineWitnessSnapshot::pinned_to(header);
        snap.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_contract(contract, &ts_code, U256::ZERO, 1);

        let pin = OverlayPin::from_block_ref(
            header.to_block_ref(),
            header.base_fee_per_gas,
            header.prevrandao.unwrap_or(B256::ZERO),
            0,
        );
        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let canonical_arc = Arc::new(reader.share());
        let overlay = StateOverlayStack::new(pin, reader);
        let overlay_reader = Arc::new(SharedOverlayReader::from_overlay_stack(
            &overlay,
            canonical_arc,
        ));

        let ts_a = header.timestamp.saturating_add(12);
        let ts_b = header.timestamp.saturating_add(112);
        let sim_a = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HypotheticalChildBlock {
                next_block_number: header.block_number.saturating_add(1),
                next_timestamp: ts_a,
                next_base_fee: None,
            },
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(header.block_number),
        )
        .expect("sim_a");
        let sim_b = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HypotheticalChildBlock {
                next_block_number: header.block_number.saturating_add(1),
                next_timestamp: ts_b,
                next_base_fee: None,
            },
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(header.block_number),
        )
        .expect("sim_b");

        let tx_input = CounterfactualTxInput::Structured {
            tx_hash: B256::repeat_byte(0x88),
            request: Box::new(ReplayTxRequest::eip1559_call(
                caller,
                contract,
                U256::ZERO,
                Bytes::new(),
                0,
                100_000,
                2_000_000_000,
                100_000_000,
            )),
        };
        let probes = [PositionStateProbe::PoolTokenBalance {
            pool: contract,
            token: contract,
            fallback_storage_slot: None,
            position_share_bps: 10_000,
            unit_price_base_num: U256::from(1u64),
            unit_price_base_den: U256::from(1u64),
        }];
        let triggers = ProtectTriggers::default();
        let pinned = HashSet::new();
        let watched = HashSet::from([contract]);
        let cfg = CounterfactualSimConfig::default();

        // 1. Prime `multi_pos_a` on `sim_a` (`ts_a`) for position 1.
        let mut pre_cache_a = PreProbeCache::default();
        let mut multi_pos_a = MultiPositionTxCache::default();
        let res1 = simulate_counterfactual_tx_warm_tls(
            9_001,
            &overlay_reader,
            &sim_a,
            B256::repeat_byte(0x01),
            &tx_input,
            &probes,
            &triggers,
            &pinned,
            &watched,
            1,
            cfg,
            &mut pre_cache_a,
            &mut multi_pos_a,
        )
        .expect("pos 1 on sim_a");
        assert_eq!(res1.v_post_unprotected_base, U256::from(ts_a));

        // 2. Overwrite the shared TLS slot on this thread with `sim_b` (`ts_b`) using a separate
        //    cache (same engine_id, overlay_reader), leaving `multi_pos_a` bound to `sim_a`.
        let mut pre_cache_b = PreProbeCache::default();
        let mut multi_pos_b = MultiPositionTxCache::default();
        let res_b = simulate_counterfactual_tx_warm_tls(
            9_001,
            &overlay_reader,
            &sim_b,
            B256::repeat_byte(0x01),
            &tx_input,
            &probes,
            &triggers,
            &pinned,
            &watched,
            1,
            cfg,
            &mut pre_cache_b,
            &mut multi_pos_b,
        )
        .expect("pos 1 on sim_b");
        assert_eq!(res_b.v_post_unprotected_base, U256::from(ts_b));

        // 3. Re-enter multi-position reuse on position 2 with `sim_a` (`ts_a`): TLS MUST reset
        //    its `ChainSimulator` from `sim_b` -> `sim_a` so post-tx probes read `ts_a`!
        let res2 = simulate_counterfactual_tx_warm_tls(
            9_001,
            &overlay_reader,
            &sim_a,
            B256::repeat_byte(0x02),
            &tx_input,
            &probes,
            &triggers,
            &pinned,
            &watched,
            1,
            cfg,
            &mut pre_cache_a,
            &mut multi_pos_a,
        )
        .expect("pos 2 multi-position reuse on sim_a");
        assert_eq!(
            res2.v_post_unprotected_base,
            U256::from(ts_a),
            "multi-position TLS reuse must reset ChainSimulator to ts_a instead of reading stale ts_b"
        );
        clear_warm_tls_session_for_engine(9_001);
    }

    #[test]
    fn cow_delta_fingerprint_order_independent_and_mutation_sensitive() {
        let a1 = address!("0x1000000000000000000000000000000000000001");
        let a2 = address!("0x2000000000000000000000000000000000000002");
        let a3 = address!("0x3000000000000000000000000000000000000003");
        let code_a =
            Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
        let code_hash_a = alloy_primitives::keccak256(&code_a);

        // Build two deltas with identical contents inserted in opposite orders -> identical digest.
        let mut d1 = CoWStateDelta::new();
        d1.insert_account(
            a1,
            SimAccountInfo::new(U256::from(100u64), 1, KECCAK256_EMPTY, None),
        );
        d1.insert_account(
            a2,
            SimAccountInfo::new(U256::from(200u64), 2, code_hash_a, None),
        );
        d1.delete_account(a3);
        d1.insert_storage(a2, U256::ZERO, U256::from(11u64));
        d1.insert_storage(a2, U256::from(1u64), U256::from(22u64));
        d1.insert_contract(code_hash_a, SimBytecode::from_stored(Bytes::clone(&code_a)));
        d1.insert_block_hash(99, B256::repeat_byte(0xaa));

        let mut d2 = CoWStateDelta::new();
        d2.insert_block_hash(99, B256::repeat_byte(0xaa));
        d2.insert_contract(code_hash_a, SimBytecode::from_stored(Bytes::clone(&code_a)));
        d2.insert_storage(a2, U256::from(1u64), U256::from(22u64));
        d2.insert_storage(a2, U256::ZERO, U256::from(11u64));
        d2.delete_account(a3);
        d2.insert_account(
            a2,
            SimAccountInfo::new(U256::from(200u64), 2, code_hash_a, None),
        );
        d2.insert_account(
            a1,
            SimAccountInfo::new(U256::from(100u64), 1, KECCAK256_EMPTY, None),
        );

        let base_fp = cow_delta_fingerprint(&d1);
        assert_eq!(base_fp, cow_delta_fingerprint(&d2));

        // Mutate every single field independently and assert digest changes every time:
        let mut d_bal = d1.clone();
        d_bal.insert_account(
            a1,
            SimAccountInfo::new(U256::from(101u64), 1, KECCAK256_EMPTY, None),
        );
        assert_ne!(base_fp, cow_delta_fingerprint(&d_bal));

        let mut d_nonce = d1.clone();
        d_nonce.insert_account(
            a1,
            SimAccountInfo::new(U256::from(100u64), 2, KECCAK256_EMPTY, None),
        );
        assert_ne!(base_fp, cow_delta_fingerprint(&d_nonce));

        let mut d_del_vs_empty = d1.clone();
        d_del_vs_empty.insert_account(a3, SimAccountInfo::empty());
        assert_ne!(base_fp, cow_delta_fingerprint(&d_del_vs_empty));

        let mut d_slot = d1.clone();
        d_slot.insert_storage(a2, U256::ZERO, U256::from(12u64));
        assert_ne!(base_fp, cow_delta_fingerprint(&d_slot));

        let mut d_wiped = d1.clone();
        d_wiped.wipe_storage(a2);
        d_wiped.insert_storage(a2, U256::ZERO, U256::from(11u64));
        d_wiped.insert_storage(a2, U256::from(1u64), U256::from(22u64));
        assert_ne!(base_fp, cow_delta_fingerprint(&d_wiped));

        let mut d_bhash = d1.clone();
        d_bhash.insert_block_hash(99, B256::repeat_byte(0xbb));
        assert_ne!(base_fp, cow_delta_fingerprint(&d_bhash));
    }

    /// Multi-purpose test pool/oracle/proxy contract:
    /// - `0x70a08231` (`balanceOf(address)`): returns `SLOAD(0)`
    /// - `0x3850c7bd` (`slot0()`): returns `[SLOAD(1), SLOAD(2)]` (64 bytes: sqrtPriceX96, tick)
    /// - `0x07a2d13a` (`convertToAssets(uint256)`): returns `SLOAD(3)`
    /// - `0xfeaf968c` (`latestRoundData()`): returns `[0, SLOAD(4), 0, SLOAD(5)]` (128 bytes)
    /// - `0x5c60da1b` (`implementation()`): returns `SLOAD(EIP1967_IMPLEMENTATION_SLOT)`
    /// - `0x11111111` (drain + tick cliff + HF/vault shock): writes slot 0 = `200_000`, slot 2 = `995`,
    ///   slot 3 = `500_000`, slot 4 = `500_000_000`
    /// - `0x22222222` (benign tiny move): writes slot 0 = SLOAD(0) - 10, slot 2 = SLOAD(2) + 1
    /// - `0x33333333` (revert): `REVERT(0, 0)`
    fn build_multi_probe_test_contract() -> Vec<u8> {
        let mut code = Vec::new();
        // selector = CALLDATALOAD(0) >> 224
        code.extend_from_slice(&[0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c]);
        let mut patches: Vec<(usize, &str)> = Vec::new();
        let dispatch: &[([u8; 4], &str)] = &[
            (SELECTOR_ERC20_BALANCE_OF, "bal"),
            ([0x38, 0x50, 0xc7, 0xbd], "slot0"),
            (SELECTOR_ERC4626_CONVERT_TO_ASSETS, "vault"),
            (SELECTOR_CHAINLINK_LATEST_ROUND_DATA, "oracle"),
            (SELECTOR_PROXY_IMPLEMENTATION, "impl"),
            ([0x11, 0x11, 0x11, 0x11], "drain"),
            ([0x22, 0x22, 0x22, 0x22], "benign"),
            ([0x33, 0x33, 0x33, 0x33], "revert"),
        ];
        for &(sel, name) in dispatch {
            code.push(0x80); // DUP1
            code.push(0x63); // PUSH4
            code.extend_from_slice(&sel);
            code.push(0x14); // EQ
            code.push(0x61); // PUSH2 <offset>
            patches.push((code.len(), name));
            code.extend_from_slice(&[0x00, 0x00]);
            code.push(0x57); // JUMPI
        }
        // Fallback: revert(0, 0)
        code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]);

        let mut offsets: HashMap<&str, u16> = HashMap::new();
        let cur_offset = |c: &Vec<u8>| u16::try_from(c.len()).expect("code len fits u16");

        // bal: return SLOAD(0)
        offsets.insert("bal", cur_offset(&code));
        code.extend_from_slice(&[
            0x5b, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ]);

        // slot0: return [SLOAD(1), SLOAD(2)]
        offsets.insert("slot0", cur_offset(&code));
        code.extend_from_slice(&[
            0x5b, 0x60, 0x01, 0x54, 0x60, 0x00, 0x52, 0x60, 0x02, 0x54, 0x60, 0x20, 0x52, 0x60,
            0x40, 0x60, 0x00, 0xf3,
        ]);

        // vault: return SLOAD(3)
        offsets.insert("vault", cur_offset(&code));
        code.extend_from_slice(&[
            0x5b, 0x60, 0x03, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ]);

        // oracle: return [0, SLOAD(4), 0, SLOAD(5)]
        offsets.insert("oracle", cur_offset(&code));
        code.extend_from_slice(&[
            0x5b, 0x60, 0x04, 0x54, 0x60, 0x20, 0x52, 0x60, 0x05, 0x54, 0x60, 0x60, 0x52, 0x60,
            0x80, 0x60, 0x00, 0xf3,
        ]);

        // impl: return SLOAD(EIP1967_IMPLEMENTATION_SLOT)
        offsets.insert("impl", cur_offset(&code));
        code.push(0x5b);
        code.push(0x7f); // PUSH32
        code.extend_from_slice(EIP1967_IMPLEMENTATION_SLOT.as_slice());
        code.extend_from_slice(&[0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);

        // drain: slot0 = 200_000 (0x030d40), slot2 = 995 (0x03e3), slot3 = 500_000 (0x07a120),
        // slot4 = 500_000_000 (0x1dcd6500), EIP1967_IMPL = 0xdead...dead
        offsets.insert("drain", cur_offset(&code));
        code.extend_from_slice(&[
            0x5b, 0x62, 0x03, 0x0d, 0x40, 0x60, 0x00, 0x55, // SSTORE(0, 200_000)
            0x61, 0x03, 0xe3, 0x60, 0x02, 0x55, // SSTORE(2, 995)
            0x62, 0x07, 0xa1, 0x20, 0x60, 0x03, 0x55, // SSTORE(3, 500_000)
            0x63, 0x1d, 0xcd, 0x65, 0x00, 0x60, 0x04, 0x55, // SSTORE(4, 500_000_000)
            0x73, // PUSH20 new_impl
            0xde, 0xad, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0xbe, 0xef, 0x7f, // PUSH32 EIP1967_IMPL_SLOT
        ]);
        code.extend_from_slice(EIP1967_IMPLEMENTATION_SLOT.as_slice());
        code.extend_from_slice(&[0x55, 0x00]); // SSTORE, STOP

        // benign: slot0 = SLOAD(0) - 10, slot2 = SLOAD(2) + 1
        offsets.insert("benign", cur_offset(&code));
        code.extend_from_slice(&[
            0x5b, 0x60, 0x0a, 0x60, 0x00, 0x54, 0x03, 0x60, 0x00, 0x55, 0x60, 0x01, 0x60, 0x02,
            0x54, 0x01, 0x60, 0x02, 0x55, 0x00,
        ]);

        // revert: REVERT(0, 0)
        offsets.insert("revert", cur_offset(&code));
        code.extend_from_slice(&[0x5b, 0x60, 0x00, 0x60, 0x00, 0xfd]);

        for (pos, name) in patches {
            let off = offsets
                .get(name)
                .copied()
                .expect("patch offset")
                .to_be_bytes();
            if let Some(dst) = code.get_mut(pos..pos.saturating_add(2)) {
                dst.copy_from_slice(&off);
            }
        }
        code
    }

    fn assert_sim_results_exact_eq(
        label: &str,
        cold: &CounterfactualSimResult,
        fast: &CounterfactualSimResult,
    ) {
        assert_eq!(cold.tx_hash, fast.tx_hash, "{label}: tx_hash");
        assert_eq!(cold.outcome.status, fast.outcome.status, "{label}: status");
        assert_eq!(
            cold.outcome.stop_reason, fast.outcome.stop_reason,
            "{label}: stop_reason"
        );
        assert_eq!(
            cold.outcome.gas_used, fast.outcome.gas_used,
            "{label}: gas_used"
        );
        assert_eq!(cold.outcome.output, fast.outcome.output, "{label}: output");
        assert_eq!(cold.outcome.logs, fast.outcome.logs, "{label}: logs");
        assert_eq!(
            cold.outcome.state_delta, fast.outcome.state_delta,
            "{label}: state_delta"
        );
        assert_eq!(cold.structural, fast.structural, "{label}: structural");
        assert_eq!(
            cold.observations, fast.observations,
            "{label}: observations"
        );
        assert_eq!(
            cold.probe_failures, fast.probe_failures,
            "{label}: probe_failures"
        );
        assert_eq!(
            cold.fired_triggers, fast.fired_triggers,
            "{label}: fired_triggers"
        );
        assert_eq!(cold.v_pre_base, fast.v_pre_base, "{label}: v_pre_base");
        assert_eq!(
            cold.v_post_unprotected_base, fast.v_post_unprotected_base,
            "{label}: v_post_unprotected_base"
        );
        assert_eq!(
            cold.delta_loss_base, fast.delta_loss_base,
            "{label}: delta_loss_base"
        );
    }

    fn assert_owned_pos_eq_cold(
        label: &str,
        cold: &CounterfactualSimResult,
        batch: &SharedCounterfactualBatch,
        pos_eval: &PositionTriggerEval,
    ) {
        assert_eq!(cold.tx_hash, batch.tx_hash, "{label}: batch tx_hash");
        assert_eq!(cold.outcome.status, batch.outcome.status, "{label}: status");
        assert_eq!(
            cold.outcome.gas_used, batch.outcome.gas_used,
            "{label}: gas_used"
        );
        assert_eq!(
            cold.outcome.state_delta, batch.outcome.state_delta,
            "{label}: state_delta"
        );
        assert_eq!(cold.structural, batch.structural, "{label}: structural");
        assert_eq!(
            cold.observations, pos_eval.observations,
            "{label}: observations"
        );
        assert_eq!(
            cold.probe_failures, pos_eval.probe_failures,
            "{label}: probe_failures"
        );
        assert_eq!(
            cold.fired_triggers, pos_eval.fired_triggers,
            "{label}: fired_triggers"
        );
        assert_eq!(cold.v_pre_base, pos_eval.v_pre_base, "{label}: v_pre_base");
        assert_eq!(
            cold.v_post_unprotected_base, pos_eval.v_post_unprotected_base,
            "{label}: v_post_unprotected_base"
        );
        assert_eq!(
            cold.delta_loss_base, pos_eval.delta_loss_base,
            "{label}: delta_loss_base"
        );
    }

    fn sign_test_eip1559_raw_tx(
        seed: u8,
        chain_id: u64,
        nonce: u64,
        to: Address,
        input: Bytes,
    ) -> (Address, B256, Bytes) {
        use alloy_consensus::transaction::TxEip1559;
        use alloy_consensus::{EthereumTxEnvelope, SignableTransaction, TxEip4844};
        use alloy_eips::eip2718::Encodable2718;
        use alloy_eips::eip2930::AccessList;
        use alloy_primitives::{Signature, TxKind, keccak256};
        use k256::ecdsa::SigningKey;

        let sk = SigningKey::from_slice(&[seed.max(1); 32]).expect("signing key");
        let encoded_vk = sk.verifying_key().to_encoded_point(false);
        let addr_hash = keccak256(encoded_vk.as_bytes().get(1..).expect("uncompressed vk"));
        let sender = Address::from_slice(addr_hash.get(12..).expect("address tail"));
        let tx = TxEip1559 {
            chain_id,
            nonce,
            gas_limit: 400_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 100_000_000,
            to: TxKind::Call(to),
            value: U256::ZERO,
            input,
            access_list: AccessList::default(),
        };
        let sighash = tx.signature_hash();
        let (sig, rec_id) = sk
            .sign_prehash_recoverable(sighash.as_slice())
            .expect("sign");
        let raw64 = sig.to_bytes();
        let alloy_sig = Signature::new(
            U256::from_be_slice(raw64.get(0..32).expect("sig r")),
            U256::from_be_slice(raw64.get(32..64).expect("sig s")),
            rec_id.is_y_odd(),
        );
        let env = EthereumTxEnvelope::<TxEip4844>::Eip1559(tx.into_signed(alloy_sig));
        let raw = Bytes::from(env.encoded_2718());
        let tx_hash = keccak256(&raw);
        (sender, tx_hash, raw)
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive differential equivalence proof across L0/L1/L2, consecutive subblocks, threats, benign txs, and reverts"
    )]
    fn differential_equivalence_cold_vs_warm_tls_and_owned_across_l0_l1_l2_and_subblocks() {
        let header = test_mainnet_header();
        let (caller, raw_drain_hash, raw_drain_bytes) = sign_test_eip1559_raw_tx(
            0x44,
            header.chain.chain_id().0,
            0,
            address!("0x2000000000000000000000000000000000000001"),
            Bytes::from_static(&[0x11, 0x11, 0x11, 0x11]),
        );
        let pool_a = address!("0x2000000000000000000000000000000000000001");
        let pool_b = address!("0x2000000000000000000000000000000000000002");
        let reverting_probe_contract = address!("0x2000000000000000000000000000000000000003");
        let deleted_contract = address!("0x2000000000000000000000000000000000000004");
        let code = build_multi_probe_test_contract();
        let revert_only_code = [0x60u8, 0x00, 0x60, 0x00, 0xfd];

        let mut snap = OfflineWitnessSnapshot::pinned_to(header);
        snap.insert_eoa(caller, U256::from(100_000_000_000_000_000_000u128), 0);
        for &p in &[pool_a, pool_b] {
            let _ = snap.insert_contract(p, &code, U256::ZERO, 1);
            snap.insert_storage(p, U256::ZERO, U256::from(1_000_000u64));
            snap.insert_storage(p, U256::from(1u64), U256::from(1_000_000_000_000u64));
            snap.insert_storage(p, U256::from(2u64), U256::from(100u64));
            snap.insert_storage(p, U256::from(3u64), U256::from(1_000_000u64));
            snap.insert_storage(p, U256::from(4u64), U256::from(1_000_000_000u64));
            snap.insert_storage(p, U256::from(5u64), U256::from(header.timestamp));
            snap.insert_storage(p, EIP1967_IMPLEMENTATION_SLOT_U256, U256::from(0x1234u64));
        }
        let _ = snap.insert_contract(reverting_probe_contract, &revert_only_code, U256::ZERO, 1);
        let _ = snap.insert_contract(deleted_contract, &code, U256::ZERO, 1);
        snap.insert_storage(deleted_contract, U256::ZERO, U256::from(999_999u64));

        let pin0 = OverlayPin::from_block_ref(
            header.to_block_ref(),
            header.base_fee_per_gas,
            header.prevrandao.unwrap_or(B256::ZERO),
            0,
        );
        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let canonical_arc = Arc::new(reader.share());
        let mut overlay = StateOverlayStack::new(pin0, reader);
        let sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(header.block_number),
        )
        .expect("chain sim");

        let rules = all_rules();
        let pinned = HashSet::new();
        let watched = HashSet::from([pool_a, pool_b, reverting_probe_contract, deleted_contract]);
        let cfg = CounterfactualSimConfig::default();

        // 16 positions sharing pool_a & pool_b with distinct tick bounds, shares, probes, and
        // failing probes to exercise every probe variant + dedup + ProbeReadFailure index fidelity.
        let mut pos_specs: Vec<(B256, Vec<PositionStateProbe>)> = Vec::with_capacity(16);
        for i in 0u16..16 {
            let mut kb = [0u8; 32];
            kb[31] = u8::try_from(i.saturating_add(1)).unwrap_or(1);
            let target_pool = if i % 2 == 0 { pool_a } else { pool_b };
            let tick_upper = if i % 4 == 0 { 1_000 } else { 2_000 };
            let mut probes = vec![
                PositionStateProbe::PoolTokenBalance {
                    pool: target_pool,
                    token: target_pool,
                    fallback_storage_slot: None,
                    position_share_bps: i.saturating_mul(500).saturating_add(500),
                    unit_price_base_num: U256::from(2u64),
                    unit_price_base_den: U256::from(1u64),
                },
                PositionStateProbe::LpRange {
                    pool: target_pool,
                    tick_lower: -1_000,
                    tick_upper,
                    state_call_target: target_pool,
                    state_call_data: Bytes::from_static(&[0x38, 0x50, 0xc7, 0xbd]),
                    tick_word_offset: 1,
                    metric_word_offset: 0,
                },
                PositionStateProbe::VaultShareRate {
                    vault: target_pool,
                    scale_shares: U256::from(1_000_000u64),
                    held_shares: U256::from(100_000u64)
                        .saturating_mul(U256::from(i.saturating_add(1))),
                    asset_price_base_num: U256::from(1u64),
                    asset_price_base_den: U256::from(1u64),
                },
                PositionStateProbe::OracleFeed {
                    oracle: target_pool,
                    price_call_data: Bytes::from_static(&SELECTOR_CHAINLINK_LATEST_ROUND_DATA),
                    price_word_offset: 1,
                    updated_at_word_offset: Some(3),
                    feed_decimals: 8,
                    sequencer_uptime_feed: None,
                },
                PositionStateProbe::ProxyAndCodehash {
                    target: target_pool,
                },
            ];
            if i % 3 == 0 {
                probes.push(PositionStateProbe::PoolTokenBalance {
                    pool: reverting_probe_contract,
                    token: reverting_probe_contract,
                    fallback_storage_slot: None,
                    position_share_bps: 1_000,
                    unit_price_base_num: U256::from(1u64),
                    unit_price_base_den: U256::from(1u64),
                });
            }
            if i % 5 == 0 {
                probes.push(PositionStateProbe::PoolTokenBalance {
                    pool: deleted_contract,
                    token: deleted_contract,
                    fallback_storage_slot: Some(U256::ZERO),
                    position_share_bps: 2_500,
                    unit_price_base_num: U256::from(1u64),
                    unit_price_base_den: U256::from(1u64),
                });
            }
            pos_specs.push((B256::from(kb), probes));
        }

        let txs = vec![
            (
                "raw_drain_threat",
                CounterfactualTxInput::RawEip2718 {
                    tx_hash: raw_drain_hash,
                    raw_eip2718: raw_drain_bytes,
                    sender_override: None,
                },
            ),
            (
                "structured_benign",
                CounterfactualTxInput::Structured {
                    tx_hash: B256::repeat_byte(0x22),
                    request: Box::new(ReplayTxRequest::eip1559_call(
                        caller,
                        pool_a,
                        U256::ZERO,
                        Bytes::from_static(&[0x22, 0x22, 0x22, 0x22]),
                        0,
                        400_000,
                        2_000_000_000,
                        100_000_000,
                    )),
                },
            ),
            (
                "structured_revert",
                CounterfactualTxInput::Structured {
                    tx_hash: B256::repeat_byte(0x33),
                    request: Box::new(ReplayTxRequest::eip1559_call(
                        caller,
                        pool_a,
                        U256::ZERO,
                        Bytes::from_static(&[0x33, 0x33, 0x33, 0x33]),
                        0,
                        400_000,
                        2_000_000_000,
                        100_000_000,
                    )),
                },
            ),
        ];

        // Reuse ONE persistent PreProbeCache + MultiPositionTxCache + TLS engine across ALL
        // overlay transitions to prove both exact equivalence AND zero stale leakage!
        let engine_id = 9_100;
        let mut pre_cache = PreProbeCache::default();
        let mut multi_pos = MultiPositionTxCache::default();

        // Build 5 sequential overlay stages:
        // 0: L0 canonical
        // 1: L1 Flashblocks subblock 0 (modifies pool_a balance & deletes deleted_contract!)
        // 2: L1 Flashblocks subblock 1 (advances pool_a & pool_b further!)
        // 3: L1 + L2 Mempool (layers mempool delta on top of subblock 1!)
        // 4: L2 Mempool only (clears L1, keeps L2!)
        for stage in 0u8..5 {
            let stage_name = match stage {
                0 => "L0_canonical",
                1 => {
                    let mut l1 = CoWStateDelta::new();
                    l1.insert_storage(pool_a, U256::ZERO, U256::from(850_000u64));
                    l1.insert_storage(pool_a, U256::from(2u64), U256::from(200u64));
                    l1.delete_account(deleted_contract);
                    overlay.pin.preconf_index = Some(0);
                    overlay.preconf = Some(l1);
                    "L1_flashblock_0"
                }
                2 => {
                    let mut l1 = CoWStateDelta::new();
                    l1.insert_storage(pool_a, U256::ZERO, U256::from(700_000u64));
                    l1.insert_storage(pool_b, U256::ZERO, U256::from(900_000u64));
                    l1.insert_storage(pool_a, U256::from(4u64), U256::from(950_000_000u64));
                    overlay.pin.preconf_index = Some(1);
                    overlay.preconf = Some(l1);
                    "L1_flashblock_1"
                }
                3 => {
                    let mut l2 = CoWStateDelta::new();
                    l2.insert_storage(pool_a, U256::ZERO, U256::from(650_000u64));
                    l2.insert_storage(pool_b, U256::from(3u64), U256::from(920_000u64));
                    overlay.apply_pending_delta(B256::repeat_byte(0x99), l2);
                    "L1_plus_L2_mempool"
                }
                _ => {
                    overlay.clear_preconf();
                    "L2_mempool_only"
                }
            };

            let overlay_reader = Arc::new(SharedOverlayReader::from_overlay_stack(
                &overlay,
                Arc::clone(&canonical_arc),
            ));
            let mut owned = OwnedCounterfactualSimSession::new_with_overlay(
                Arc::clone(&overlay_reader),
                sim.share(),
            );
            let batch_items: Vec<PositionProbeBatchItem<'_>> = pos_specs
                .iter()
                .map(|(key, probes)| PositionProbeBatchItem {
                    position_key: *key,
                    probes: probes.as_slice(),
                    triggers: &rules,
                })
                .collect();

            for (tx_label, tx_input) in &txs {
                let batch = owned
                    .simulate_counterfactual_tx_for_positions(
                        tx_input,
                        &batch_items,
                        &pinned,
                        &watched,
                        cfg,
                    )
                    .expect("owned batch");

                for (idx, (pos_key, probes)) in pos_specs.iter().enumerate() {
                    let cold = simulate_counterfactual_tx(
                        &overlay,
                        sim.share(),
                        tx_input,
                        probes,
                        &rules,
                        &pinned,
                        &watched,
                        cfg,
                    )
                    .expect("cold sim");
                    let warm_tls = simulate_counterfactual_tx_warm_tls(
                        engine_id,
                        &overlay_reader,
                        &sim,
                        *pos_key,
                        tx_input,
                        probes,
                        &rules,
                        &pinned,
                        &watched,
                        1,
                        cfg,
                        &mut pre_cache,
                        &mut multi_pos,
                    )
                    .expect("warm tls sim");

                    let ctx_label = format!("{stage_name}/{tx_label}/pos_{idx}");
                    assert_sim_results_exact_eq(&ctx_label, &cold, &warm_tls);
                    let pos_eval = batch.positions.get(idx).expect("batch position");
                    assert_owned_pos_eq_cold(&ctx_label, &cold, &batch, pos_eval);

                    if *tx_label == "raw_drain_threat" && idx % 2 == 0 {
                        assert!(
                            !warm_tls.fired_triggers.is_empty(),
                            "{ctx_label}: drain threat must fire triggers"
                        );
                    }
                    if *tx_label == "structured_revert" {
                        assert!(!warm_tls.outcome.is_success());
                        assert_eq!(warm_tls.delta_loss_base, U256::ZERO);
                    }
                }
            }
        }
        clear_warm_tls_session_for_engine(engine_id);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "tests same-block preconf and mempool mutation invalidation with zero stale cache reads"
    )]
    fn cache_invalidation_on_preconf_and_mempool_mutation_same_canonical_block() {
        let header = test_mainnet_header();
        let caller = address!("0x1000000000000000000000000000000000000001");
        let pool = address!("0x2000000000000000000000000000000000000001");
        let code = build_multi_probe_test_contract();

        let mut snap = OfflineWitnessSnapshot::pinned_to(header);
        snap.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        let _ = snap.insert_contract(pool, &code, U256::ZERO, 1);
        snap.insert_storage(pool, U256::ZERO, U256::from(1_000_000u64));

        let mut pin = OverlayPin::from_block_ref(
            header.to_block_ref(),
            header.base_fee_per_gas,
            header.prevrandao.unwrap_or(B256::ZERO),
            0,
        );
        pin.preconf_index = Some(0);
        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let canonical_arc = Arc::new(reader.share());
        let mut overlay = StateOverlayStack::new(pin, reader);

        let sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(header.block_number),
        )
        .expect("chain sim");

        let probes = [PositionStateProbe::PoolTokenBalance {
            pool,
            token: pool,
            fallback_storage_slot: None,
            position_share_bps: 10_000,
            unit_price_base_num: U256::from(1u64),
            unit_price_base_den: U256::from(1u64),
        }];
        let tx_input = CounterfactualTxInput::Structured {
            tx_hash: B256::repeat_byte(0x77),
            request: Box::new(ReplayTxRequest::eip1559_call(
                caller,
                pool,
                U256::ZERO,
                Bytes::from_static(&[0x22, 0x22, 0x22, 0x22]), // benign: slot0 - 10
                0,
                200_000,
                2_000_000_000,
                100_000_000,
            )),
        };
        let triggers = ProtectTriggers::default();
        let pinned = HashSet::new();
        let watched = HashSet::from([pool]);
        let cfg = CounterfactualSimConfig::default();

        let engine_id = 9_200;
        let mut pre_cache = PreProbeCache::default();
        let mut multi_pos = MultiPositionTxCache::default();

        // 1. Seed preconf = 800_000 on pin(preconf_index=Some(0)).
        let mut l1_v1 = CoWStateDelta::new();
        l1_v1.insert_storage(pool, U256::ZERO, U256::from(800_000u64));
        overlay.preconf = Some(l1_v1);
        let reader_v1 = Arc::new(SharedOverlayReader::from_overlay_stack(
            &overlay,
            Arc::clone(&canonical_arc),
        ));
        let r1 = simulate_counterfactual_tx_warm_tls(
            engine_id,
            &reader_v1,
            &sim,
            B256::repeat_byte(0x01),
            &tx_input,
            &probes,
            &triggers,
            &pinned,
            &watched,
            1,
            cfg,
            &mut pre_cache,
            &mut multi_pos,
        )
        .expect("v1");
        assert_eq!(r1.v_pre_base, U256::from(800_000u64));
        assert_eq!(r1.v_post_unprotected_base, U256::from(799_990u64));

        // 2. Mutate preconf to 600_000 on the EXACT SAME canonical block AND EXACT SAME OverlayPin!
        let mut l1_v2 = CoWStateDelta::new();
        l1_v2.insert_storage(pool, U256::ZERO, U256::from(600_000u64));
        overlay.preconf = Some(l1_v2);
        let reader_v2 = Arc::new(SharedOverlayReader::from_overlay_stack(
            &overlay,
            Arc::clone(&canonical_arc),
        ));
        assert_eq!(
            reader_v1.pin(),
            reader_v2.pin(),
            "pin intentionally unchanged"
        );
        assert_ne!(
            reader_v1.identity(),
            reader_v2.identity(),
            "identity must detect preconf mutation on identical pin"
        );
        // Evaluate with a DIFFERENT position_key (0x02) that would have hit multi_pos_tx_cache
        // if overlay identity did not include the preconf content digest!
        let r2 = simulate_counterfactual_tx_warm_tls(
            engine_id,
            &reader_v2,
            &sim,
            B256::repeat_byte(0x02),
            &tx_input,
            &probes,
            &triggers,
            &pinned,
            &watched,
            1,
            cfg,
            &mut pre_cache,
            &mut multi_pos,
        )
        .expect("v2");
        assert_eq!(r2.v_pre_base, U256::from(600_000u64));
        assert_eq!(r2.v_post_unprotected_base, U256::from(599_990u64));

        // 3. Layer L2 mempool = 400_000 on the EXACT SAME canonical block AND OverlayPin!
        let mut l2 = CoWStateDelta::new();
        l2.insert_storage(pool, U256::ZERO, U256::from(400_000u64));
        overlay.apply_pending_delta(B256::repeat_byte(0xab), l2);
        let reader_v3 = Arc::new(SharedOverlayReader::from_overlay_stack(
            &overlay,
            Arc::clone(&canonical_arc),
        ));
        assert_eq!(reader_v2.pin(), reader_v3.pin());
        assert_ne!(reader_v2.identity(), reader_v3.identity());
        let r3 = simulate_counterfactual_tx_warm_tls(
            engine_id,
            &reader_v3,
            &sim,
            B256::repeat_byte(0x03),
            &tx_input,
            &probes,
            &triggers,
            &pinned,
            &watched,
            1,
            cfg,
            &mut pre_cache,
            &mut multi_pos,
        )
        .expect("v3");
        assert_eq!(r3.v_pre_base, U256::from(400_000u64));
        assert_eq!(r3.v_post_unprotected_base, U256::from(399_990u64));

        // 4. Evict L2 mempool -> must revert immediately to L1 (600_000)!
        overlay.evict_pending_mempool();
        let reader_v4 = Arc::new(SharedOverlayReader::from_overlay_stack(
            &overlay,
            Arc::clone(&canonical_arc),
        ));
        let r4 = simulate_counterfactual_tx_warm_tls(
            engine_id,
            &reader_v4,
            &sim,
            B256::repeat_byte(0x04),
            &tx_input,
            &probes,
            &triggers,
            &pinned,
            &watched,
            1,
            cfg,
            &mut pre_cache,
            &mut multi_pos,
        )
        .expect("v4");
        assert_eq!(r4.v_pre_base, U256::from(600_000u64));
        assert_eq!(r4.v_post_unprotected_base, U256::from(599_990u64));

        clear_warm_tls_session_for_engine(engine_id);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies shared static-call probe dedup and per-position trigger fidelity across 200 positions on 10 pools"
    )]
    fn probe_dedup_shares_static_calls_across_200_positions_on_10_pools() {
        let header = test_mainnet_header();
        let caller = address!("0x1000000000000000000000000000000000000001");
        let code = build_multi_probe_test_contract();
        let mut snap = OfflineWitnessSnapshot::pinned_to(header);
        snap.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        let mut pools = Vec::with_capacity(10);
        for p in 1u8..=10 {
            let addr = Address::from([
                0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, p,
            ]);
            let _ = snap.insert_contract(addr, &code, U256::ZERO, 1);
            snap.insert_storage(addr, U256::ZERO, U256::from(1_000_000u64));
            snap.insert_storage(addr, U256::from(1u64), U256::from(1_000_000_000_000u64));
            snap.insert_storage(addr, U256::from(2u64), U256::from(100u64));
            pools.push(addr);
        }

        let pin = OverlayPin::from_block_ref(
            header.to_block_ref(),
            header.base_fee_per_gas,
            header.prevrandao.unwrap_or(B256::ZERO),
            0,
        );
        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let canonical_arc = Arc::new(reader.share());
        let mut overlay = StateOverlayStack::new(pin, reader);
        let primary_pool = pools.first().copied().expect("pool 0");
        let mut l1 = CoWStateDelta::new();
        l1.insert_storage(primary_pool, U256::ZERO, U256::from(900_000u64));
        overlay.pin.preconf_index = Some(2);
        overlay.preconf = Some(l1);

        let overlay_reader = Arc::new(SharedOverlayReader::from_overlay_stack(
            &overlay,
            canonical_arc,
        ));
        let sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(header.block_number),
        )
        .expect("chain sim");

        let mut owned =
            OwnedCounterfactualSimSession::new_with_overlay(Arc::clone(&overlay_reader), sim);

        let rules = ProtectTriggers {
            lp_range_cliff: Some(LpRangeCliffRule {
                buffer_ticks: 10,
                max_skew_bps: 9_900,
            }),
            pool_reserve_drain: Some(PoolReserveDrainRule {
                max_reserve_drain_bps: 1_500,
            }),
            ..ProtectTriggers::default()
        };

        // 200 positions sharing 10 pools, each with unique tick_upper & position_share_bps!
        let pos_specs: Vec<(B256, [PositionStateProbe; 2])> = (0usize..200)
            .map(|i| {
                let mut kb = [0u8; 32];
                let idx_bytes = u64::try_from(i.saturating_add(1))
                    .unwrap_or(1)
                    .to_be_bytes();
                kb[24..32].copy_from_slice(&idx_bytes);
                let pool = pools
                    .get(i.checked_rem(10).unwrap_or(0))
                    .copied()
                    .expect("pool");
                let tick_upper = if i % 2 == 0 { 1_000 } else { 5_000 };
                let share = u16::try_from(i % 900).unwrap_or(0).saturating_add(100);
                (
                    B256::from(kb),
                    [
                        PositionStateProbe::PoolTokenBalance {
                            pool,
                            token: pool,
                            fallback_storage_slot: None,
                            position_share_bps: share,
                            unit_price_base_num: U256::from(1u64),
                            unit_price_base_den: U256::from(1u64),
                        },
                        PositionStateProbe::LpRange {
                            pool,
                            tick_lower: -1_000,
                            tick_upper,
                            state_call_target: pool,
                            state_call_data: Bytes::from_static(&[0x38, 0x50, 0xc7, 0xbd]),
                            tick_word_offset: 1,
                            metric_word_offset: 0,
                        },
                    ],
                )
            })
            .collect();

        let batch_items: Vec<PositionProbeBatchItem<'_>> = pos_specs
            .iter()
            .map(|(k, probes)| PositionProbeBatchItem {
                position_key: *k,
                probes: probes.as_slice(),
                triggers: &rules,
            })
            .collect();

        let tx_input = CounterfactualTxInput::Structured {
            tx_hash: B256::repeat_byte(0x51),
            request: Box::new(ReplayTxRequest::eip1559_call(
                caller,
                primary_pool,
                U256::ZERO,
                Bytes::from_static(&[0x11, 0x11, 0x11, 0x11]), // drains pool 0 & moves tick -> 995
                0,
                400_000,
                2_000_000_000,
                100_000_000,
            )),
        };

        let watched: HashSet<Address> = pools.iter().copied().collect();
        let batch = owned
            .simulate_counterfactual_tx_for_positions(
                &tx_input,
                &batch_items,
                &HashSet::new(),
                &watched,
                CounterfactualSimConfig::default(),
            )
            .expect("owned L1 batch");

        assert_eq!(batch.positions.len(), 200);
        // 10 unique pools -> at most 10 unique pre-probe sets and 20 unique static calls (balanceOf + slot0 per pool)!
        assert_eq!(owned.pre_probe_cache.len(), 10);
        assert_eq!(owned.pre_probe_cache.static_call_len(), 20);
        // Post-tx static cache must be cleared unconditionally after the batch finishes!
        assert_eq!(owned.post_static_calls.len(), 0);
        assert_eq!(owned.post_static_calls.proxy_len(), 0);

        // Verify distinct per-position LpRange verdicts on pool 0 (even idx has tick_upper=1000 ->
        // post_tick=995 fires LpRangeCliff; odd idx has tick_upper=5000 -> does NOT fire LpRangeCliff).
        for (i, pos_eval) in batch.positions.iter().enumerate() {
            if i % 10 == 0 {
                let has_lp_cliff = pos_eval
                    .fired_triggers
                    .iter()
                    .any(|t| matches!(t, FiredTrigger::LpRangeCliff { .. }));
                assert_eq!(
                    has_lp_cliff,
                    i % 2 == 0,
                    "position {i} on pool 0 must respect its own tick_upper"
                );
                let has_drain = pos_eval
                    .fired_triggers
                    .iter()
                    .any(|t| matches!(t, FiredTrigger::PoolReserveDrain { .. }));
                assert!(
                    has_drain,
                    "position {i} on pool 0 must detect reserve drain"
                );
            }
        }
    }

    #[test]
    fn pre_probe_and_static_view_caches_strictly_bounded_after_10000_distinct_probes() {
        // Minimal view contract returning `CALLDATALOAD(4)` (the unique 32-byte probe ID):
        // `PUSH1 0x04 CALLDATALOAD PUSH1 0x00 MSTORE PUSH1 0x20 PUSH1 0x00 RETURN`
        let echo_code = [
            0x60u8, 0x04, 0x35, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        let target = address!("0x4000000000000000000000000000000000000001");
        let header = test_mainnet_header();
        let mut snap = OfflineWitnessSnapshot::pinned_to(header);
        let _ = snap.insert_contract(target, &echo_code, U256::ZERO, 1);

        let pin = OverlayPin::from_block_ref(
            header.to_block_ref(),
            header.base_fee_per_gas,
            header.prevrandao.unwrap_or(B256::ZERO),
            0,
        );
        let overlay = StateOverlayStack::new(
            pin,
            CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
                snap,
                WitnessMissPolicy::AllowEmptyAccountLookup,
            )),
        );
        let sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(header.block_number),
        )
        .expect("chain sim");

        let identity = OverlayStateIdentity::from_overlay_stack(&overlay);
        let mut session = overlay.replay_session(sim.share());
        let mut pre_cache = PreProbeCache::default();

        // Feed 10,000 completely distinct probes (unique calldata -> unique probe fingerprint AND
        // unique StaticCallKey) and assert strict memory bounds + exact reading fidelity.
        for i in 1u64..=10_000 {
            let mut pool_bytes = [0u8; 20];
            pool_bytes[12..20].copy_from_slice(&i.to_be_bytes());
            let unique_pool = Address::from(pool_bytes);
            let probes = [PositionStateProbe::PoolTokenBalance {
                pool: unique_pool,
                token: target,
                fallback_storage_slot: None,
                position_share_bps: 10_000,
                unit_price_base_num: U256::from(1u64),
                unit_price_base_den: U256::from(1u64),
            }];
            let cached = pre_cache
                .get_or_capture(&identity, &sim, &mut session, &probes)
                .expect("capture unique probe");
            assert!(
                matches!(cached.pre_readings.first(), Some(ProbeReading::PoolBalance(v)) if *v == U256::from(i)),
                "probe {i} must return exact value {i}"
            );
            assert!(pre_cache.len() <= MAX_PRE_PROBE_CACHE_ENTRIES);
            assert!(pre_cache.static_call_len() <= MAX_STATIC_VIEW_CACHE_ENTRIES);
        }

        assert_eq!(pre_cache.len(), MAX_PRE_PROBE_CACHE_ENTRIES);
        assert_eq!(pre_cache.static_call_len(), MAX_STATIC_VIEW_CACHE_ENTRIES);

        // Also verify proxy_snapshots FIFO bound after 10,000 distinct addresses.
        let mut proxy_cache = StaticViewCallCache::default();
        for i in 1u64..=10_000 {
            let mut addr_bytes = [0u8; 20];
            addr_bytes[12..20].copy_from_slice(&i.to_be_bytes());
            proxy_cache.insert_proxy(Address::from(addr_bytes), Ok(ProbeReading::Unknown));
            assert!(proxy_cache.proxy_len() <= MAX_PROXY_SNAPSHOT_CACHE_ENTRIES);
        }
        assert_eq!(proxy_cache.proxy_len(), MAX_PROXY_SNAPSHOT_CACHE_ENTRIES);
    }

    fn eip1967_upgrade_and_getter_proxy_code(new_impl: Address) -> Vec<u8> {
        let mut proxy_code = Vec::new();
        proxy_code.extend_from_slice(&[0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63]);
        proxy_code.extend_from_slice(&SELECTOR_PROXY_IMPLEMENTATION);
        proxy_code.extend_from_slice(&[0x14, 0x60]);
        let getter_pc_patch = proxy_code.len();
        proxy_code.push(0x00);
        proxy_code.push(0x57);
        proxy_code.push(0x73);
        proxy_code.extend_from_slice(new_impl.as_slice());
        proxy_code.push(0x7f);
        proxy_code.extend_from_slice(EIP1967_IMPLEMENTATION_SLOT.as_slice());
        proxy_code.extend_from_slice(&[0x55, 0x00]);
        let getter_pc = u8::try_from(proxy_code.len()).expect("small proxy bytecode");
        if let Some(slot) = proxy_code.get_mut(getter_pc_patch) {
            *slot = getter_pc;
        }
        proxy_code.push(0x5b);
        proxy_code.push(0x7f);
        proxy_code.extend_from_slice(EIP1967_IMPLEMENTATION_SLOT.as_slice());
        proxy_code.extend_from_slice(&[0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
        proxy_code
    }

    fn build_two_proxy_overlay(
        caller: Address,
        upgraded_proxy: Address,
        idle_proxy: Address,
        new_impl: Address,
    ) -> (StateOverlayStack, ChainSimulator) {
        let proxy_code = eip1967_upgrade_and_getter_proxy_code(new_impl);
        let header = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 22_000_123,
            block_hash: B256::repeat_byte(0x41),
            parent_hash: B256::repeat_byte(0x40),
            state_root: B256::repeat_byte(0x42),
            timestamp: 1_770_000_100,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x43)),
        };
        let mut snapshot = OfflineWitnessSnapshot::pinned_to(header);
        snapshot.insert_eoa(caller, U256::from(10_000_000_000_000_000_000u128), 0);
        snapshot.insert_contract(upgraded_proxy, &proxy_code, U256::ZERO, 1);
        snapshot.insert_contract(idle_proxy, &proxy_code, U256::ZERO, 1);

        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snapshot,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let pin = OverlayPin::from_block_ref(
            header.to_block_ref(),
            header.base_fee_per_gas,
            B256::repeat_byte(0x43),
            0,
        );
        let overlay = StateOverlayStack::new(pin, reader);
        let chain_sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(header.block_number),
        )
        .expect("chain sim");
        (overlay, chain_sim)
    }

    #[test]
    fn lazy_proxy_getter_verifies_mutated_slot_and_skips_untouched_proxies() {
        let caller = address!("0x1000000000000000000000000000000000000001");
        let upgraded_proxy = address!("0x2000000000000000000000000000000000000002");
        let idle_proxy = address!("0x2000000000000000000000000000000000000003");
        let new_impl = address!("0xdeadbeef0000000000000000000000000000cafe");
        let (overlay, chain_sim) =
            build_two_proxy_overlay(caller, upgraded_proxy, idle_proxy, new_impl);

        let probes = [
            PositionStateProbe::ProxyAndCodehash {
                target: upgraded_proxy,
            },
            PositionStateProbe::ProxyAndCodehash { target: idle_proxy },
        ];
        let mut watched = HashSet::new();
        watched.insert(upgraded_proxy);
        watched.insert(idle_proxy);

        // 1. Non-upgrade tx (EOA transfer touching neither proxy): zero proxy mutations, zero getter calls.
        let benign_tx = CounterfactualTxInput::Structured {
            tx_hash: B256::repeat_byte(0x71),
            request: Box::new(ReplayTxRequest::eip1559_call(
                caller,
                Address::repeat_byte(0x99),
                U256::from(1u64),
                Bytes::new(),
                0,
                100_000,
                2_000_000_000,
                1_000_000_000,
            )),
        };
        let mut warm = CounterfactualSimSession::new(&overlay, chain_sim.share());
        let benign_res = warm
            .simulate_counterfactual_tx(
                &benign_tx,
                &probes,
                &all_rules(),
                &HashSet::new(),
                &watched,
                CounterfactualSimConfig::default(),
            )
            .expect("benign sim");
        assert!(benign_res.outcome.is_success(), "benign tx must succeed");
        assert!(
            benign_res.observations.admin_mutations.is_empty(),
            "untouched proxies must emit zero admin mutations"
        );
        assert!(
            benign_res.probe_failures.is_empty(),
            "untouched proxies must emit zero probe failures"
        );

        // 2. Real upgrade tx on `upgraded_proxy`: lazy getter MUST run and verify `SELECTOR_PROXY_IMPLEMENTATION`.
        let upgrade_tx = CounterfactualTxInput::Structured {
            tx_hash: B256::repeat_byte(0x72),
            request: Box::new(ReplayTxRequest::eip1559_call(
                caller,
                upgraded_proxy,
                U256::ZERO,
                bytes!("3659cfe6"),
                0,
                200_000,
                2_000_000_000,
                1_000_000_000,
            )),
        };
        let upgrade_res = warm
            .simulate_counterfactual_tx(
                &upgrade_tx,
                &probes,
                &all_rules(),
                &HashSet::new(),
                &watched,
                CounterfactualSimConfig::default(),
            )
            .expect("upgrade sim");
        assert!(upgrade_res.outcome.is_success(), "upgrade tx must succeed");
        assert!(
            upgrade_res.observations.admin_mutations.iter().any(|m| {
                m.target == upgraded_proxy
                    && m.kind == AdminMutationKind::ProxyImplChanged
                    && m.storage_slot == Some(EIP1967_IMPLEMENTATION_SLOT)
                    && m.new_impl == Some(new_impl)
                    && m.impl_getter_selector == Some(SELECTOR_PROXY_IMPLEMENTATION)
            }),
            "lazy getter verification must preserve exact impl_getter_selector on mutated slot"
        );
        assert!(
            !upgrade_res
                .observations
                .admin_mutations
                .iter()
                .any(|m| m.target == idle_proxy),
            "untouched idle proxy must emit no admin mutation"
        );
    }

    #[test]
    fn topic_first_log_inspection_matches_all_seven_topics_and_ignores_noise() {
        use alloy_primitives::LogData;

        let watched_addr = address!("0x1111111111111111111111111111111111111111");
        let unwatched_addr = address!("0x2222222222222222222222222222222222222222");
        let new_impl_word = B256::left_padding_from(
            address!("0x3333333333333333333333333333333333333333").as_slice(),
        );
        let mut watched = HashSet::new();
        watched.insert(watched_addr);

        let mk_log = |addr: Address, topics: Vec<B256>, data: Vec<u8>| Log {
            address: addr,
            data: LogData::new_unchecked(topics, Bytes::from(data)),
        };

        // Include a `Sync`-like colliding leading byte (0x1c...) and `Transfer` noise.
        let mut sync_like = [0u8; 32];
        sync_like[0] = 0x1c;
        sync_like[1] = 0x41;
        let mut unlimited_word = [0u8; 32];
        unlimited_word[0] = 0x80;
        let mut limited_word = [0u8; 32];
        limited_word[0] = 0x7f;
        limited_word[31] = 0xff;
        let mut true_word = [0u8; 32];
        true_word[31] = 0x01;
        let false_word = [0u8; 32];

        let logs = vec![
            mk_log(watched_addr, vec![B256::from(sync_like)], vec![]),
            mk_log(watched_addr, vec![B256::repeat_byte(0xdd)], vec![]),
            mk_log(watched_addr, vec![TOPIC_PAUSED], vec![]),
            mk_log(unwatched_addr, vec![TOPIC_PAUSED], vec![]),
            mk_log(watched_addr, vec![TOPIC_DIAMOND_CUT], vec![]),
            mk_log(watched_addr, vec![TOPIC_CALL_SCHEDULED], vec![]),
            mk_log(unwatched_addr, vec![TOPIC_CALL_SCHEDULED], vec![]),
            mk_log(watched_addr, vec![TOPIC_UPGRADED, new_impl_word], vec![]),
            mk_log(
                watched_addr,
                vec![TOPIC_BEACON_UPGRADED, new_impl_word],
                vec![],
            ),
            mk_log(
                unwatched_addr,
                vec![TOPIC_APPROVAL],
                unlimited_word.to_vec(),
            ),
            mk_log(watched_addr, vec![TOPIC_APPROVAL], limited_word.to_vec()),
            mk_log(
                unwatched_addr,
                vec![TOPIC_APPROVAL_FOR_ALL],
                true_word.to_vec(),
            ),
            mk_log(
                watched_addr,
                vec![TOPIC_APPROVAL_FOR_ALL],
                false_word.to_vec(),
            ),
        ];

        let mut sig = StructuralDiffSignals::default();
        inspect_committed_logs(&logs, &watched, &mut sig);

        assert!(
            sig.flags
                .contains(StructuralSignalFlags::PAUSED_EVENT_EMITTED)
        );
        assert!(
            sig.flags
                .contains(StructuralSignalFlags::DIAMOND_CUT_EMITTED)
        );
        assert!(
            sig.flags
                .contains(StructuralSignalFlags::EIP1967_IMPL_WRITE)
        );
        assert!(
            sig.flags
                .contains(StructuralSignalFlags::EIP1967_BEACON_WRITE)
        );
        assert_eq!(
            sig.unlimited_erc20_approval_count, 1,
            "only >= 2^255 approval counts"
        );
        assert_eq!(
            sig.set_approval_for_all_true_count, 1,
            "only non-zero approval-for-all counts"
        );
        assert_eq!(
            sig.admin_mutations.len(),
            5,
            "exactly the 5 watched admin events must be recorded"
        );
        assert!(
            sig.admin_mutations.iter().all(|m| m.target == watched_addr),
            "unwatched addresses must never emit admin mutations"
        );
    }
}
