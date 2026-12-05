//! Stage-2 counterfactual `evm2 1.0.0` threat simulator and deterministic 7-class trigger
//! evaluator (`SPEC-14 §2.4, §3.2, §3.4 & §5.2`, `ADR-030`).
//!
//! Provides a bounded priority simulation queue (`W9154`), `lane_id = 0` [`ProtocolRiskSignal`]
//! intake, and strictly counterfactual (`ReplayCommitMode::Discard`) execution against
//! `StateOverlayStack::replay_session` with `Version::memory_limit` (`64 MiB`) and full EVM
//! invariant checks preserved (NEVER stripping
//! `EIP3607 | BASE_FEE_CHECK | BALANCE_CHECK | BLOCK_GAS_LIMIT_CHECK`).

use std::collections::VecDeque;

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, Log, U256, b256};
use hashbrown::{HashMap, HashSet};
use hpm_domain::CanonicalWriter;
use hpm_exex_core::{
    CanonicalStateReader, OverlayPin, ProtocolRiskKind, ProtocolRiskSignal, StateOverlayStack,
    TimelockStage,
};
use hpm_kernel::BPS_DENOMINATOR;
use hpm_sim::{
    CallFrame, CallFrameKind, ChainSimulator, CoWStateDelta, DEFAULT_SIM_MEMORY_LIMIT_BYTES,
    Evm2ReplaySession, ReplayCommitMode, ReplayOptions, ReplayTxOutcome, ReplayTxRequest,
    SimStateRead,
};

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

/// Domain separator for [`probes_fingerprint`].
const PROBE_CACHE_FINGERPRINT_DOMAIN: &str = "hpm.dev/v2.1/sentinel-probe-fingerprint";
/// Maximum cached probe-set entries per session/engine before eviction.
const MAX_PRE_PROBE_CACHE_ENTRIES: usize = 64;

/// Maximum half-U256 threshold (`2^255`) classifying an ERC-20 `approve` as "unlimited".
const UNLIMITED_APPROVAL_THRESHOLD: U256 = U256::from_limbs([0, 0, 0, 1u64 << 63]);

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
}

/// Observed structural/admin mutation for [`TriggerClass::ProxyOrAdminMutation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdminMutationObservation {
    /// Affected proxy, protocol, beacon, diamond, or custody contract address.
    pub target: Address,
    /// Specific mutation classification.
    pub kind: AdminMutationKind,
    /// Expected pre-mutation runtime `EXTCODEHASH` (binds `CodehashChangedCheck` in `GuardV2`).
    pub old_codehash: Option<B256>,
    /// Observed post-mutation runtime `EXTCODEHASH`, if changed.
    pub new_codehash: Option<B256>,
    /// Mutated storage slot (e.g., EIP-1967 slot), if observed directly.
    pub storage_slot: Option<B256>,
    /// Affected 4-byte selector (e.g., `DiamondCut` or Timelock target selector).
    pub selector: Option<[u8; 4]>,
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
        /// Observed staleness in seconds.
        stale_secs: u64,
        /// `true` iff L2 sequencer uptime feed tripped.
        sequencer_down: bool,
        /// `GuardV2` `STATICCALL` calldata.
        price_call_data: Bytes,
        /// `GuardV2` word offset.
        price_word_offset: u16,
    },
    /// Proxy/beacon/diamond upgrade, pause, timelock, codehash drift, `SELFDESTRUCT`, or EIP-7702.
    ProxyOrAdminMutation {
        /// Mutated contract or custody account.
        target: Address,
        /// Mutation kind.
        kind: AdminMutationKind,
        /// Pre-mutation codehash (binds `GuardV2` `CodehashChangedCheck` when present).
        old_codehash: Option<B256>,
        /// Post-mutation codehash, if changed.
        new_codehash: Option<B256>,
        /// Mutated storage slot, if known.
        storage_slot: Option<B256>,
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
                fired.push(FiredTrigger::OracleShock {
                    oracle: item.oracle,
                    old_price_e18: item.old_price_e18,
                    new_price_e18: item.new_price_e18,
                    observed_jump_bps,
                    stale_secs: item.stale_secs,
                    sequencer_down,
                    price_call_data: Bytes::clone(&item.price_call_data),
                    price_word_offset: item.price_word_offset,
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
    if *deviation_bps < u32::from(rule.max_jump_bps) && *stale_secs <= rule.max_heartbeat_secs {
        return None;
    }
    Some(FiredTrigger::OracleShock {
        oracle: oracle_addr,
        old_price_e18: U256::from_be_bytes(old_answer_e18.0),
        new_price_e18: U256::from_be_bytes(new_answer_e18.0),
        observed_jump_bps: *deviation_bps,
        stale_secs: *stale_secs,
        sequencer_down: false,
        price_call_data: Bytes::from_static(&[0xfe, 0xaf, 0x96, 0x8c]),
        price_word_offset: 1,
    })
}

struct ClassifiedAdminRisk {
    target: Address,
    kind: AdminMutationKind,
    old_codehash: Option<B256>,
    new_codehash: Option<B256>,
    storage_slot: Option<B256>,
    already_watch_checked: bool,
}

fn classify_admin_risk_kind(
    kind: &ProtocolRiskKind,
    watched_addresses: &HashSet<Address>,
) -> Option<ClassifiedAdminRisk> {
    let is_watched =
        |addr: Address| watched_addresses.is_empty() || watched_addresses.contains(&addr);
    let simple = |target: Address, mutation_kind: AdminMutationKind| ClassifiedAdminRisk {
        target,
        kind: mutation_kind,
        old_codehash: None,
        new_codehash: None,
        storage_slot: None,
        already_watch_checked: false,
    };
    match kind {
        ProtocolRiskKind::ProxyImplementationChanged {
            contract,
            old_codehash,
            new_codehash,
            ..
        } => Some(ClassifiedAdminRisk {
            target: Address::from(contract.0),
            kind: AdminMutationKind::ProxyImplChanged,
            old_codehash: Some(B256::from(old_codehash.0)),
            new_codehash: Some(B256::from(new_codehash.0)),
            storage_slot: Some(EIP1967_IMPLEMENTATION_SLOT),
            already_watch_checked: false,
        }),
        ProtocolRiskKind::BeaconImplementationChanged { beacon, .. } => Some(ClassifiedAdminRisk {
            storage_slot: Some(EIP1967_BEACON_SLOT),
            ..simple(
                Address::from(beacon.0),
                AdminMutationKind::BeaconImplChanged,
            )
        }),
        ProtocolRiskKind::DiamondFacetCut { diamond, .. } => Some(simple(
            Address::from(diamond.0),
            AdminMutationKind::DiamondFacetCut,
        )),
        ProtocolRiskKind::ProtocolPausedOrCapChanged { target, .. } => Some(simple(
            Address::from(target.0),
            AdminMutationKind::ProtocolPaused,
        )),
        ProtocolRiskKind::GovernanceTimelockEvent {
            timelock,
            stage,
            target,
            ..
        } => {
            if matches!(stage, TimelockStage::Cancelled) {
                return None;
            }
            let call_target = Address::from(target.0);
            if !is_watched(Address::from(timelock.0)) && !is_watched(call_target) {
                return None;
            }
            Some(ClassifiedAdminRisk {
                already_watch_checked: true,
                ..simple(call_target, AdminMutationKind::TimelockQueued)
            })
        }
        ProtocolRiskKind::BridgeRiskStateChanged {
            contract,
            pause_mask,
            rate_limit_remaining_bps,
            disputed_root,
            ..
        } => {
            if *pause_mask == 0 && *rate_limit_remaining_bps > 0 && disputed_root.is_none() {
                return None;
            }
            Some(simple(
                Address::from(contract.0),
                AdminMutationKind::ProtocolPaused,
            ))
        }
        ProtocolRiskKind::MetamorphicOrSelfdestructDetected { contract, codehash } => {
            Some(ClassifiedAdminRisk {
                old_codehash: Some(B256::from(codehash.0)),
                ..simple(Address::from(contract.0), AdminMutationKind::SelfDestruct)
            })
        }
        ProtocolRiskKind::UnexpectedEip7702Delegation { account, .. } => {
            Some(ClassifiedAdminRisk {
                old_codehash: Some(KECCAK256_EMPTY),
                ..simple(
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
}

impl PositionStateProbe {
    /// Pre-encodes the static-view ABI calldata for this probe into a reusable [`Bytes`] buffer
    /// (`None` for storage-only probes such as [`Self::ProxyAndCodehash`]).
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
            Self::ProxyAndCodehash { .. } => None,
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
    /// Deterministic triggers that fired under the active policy.
    pub fired_triggers: Vec<FiredTrigger>,
    /// Pre-tx realizable portfolio value in `base_currency` smallest units (`V_pre`).
    pub v_pre_base: U256,
    /// Counterfactual unprotected post-tx portfolio value (`V_post,unprotected`).
    pub v_post_unprotected_base: U256,
    /// Avoidable loss `sat_sub(v_pre_base, v_post_unprotected_base)`.
    pub delta_loss_base: U256,
}

#[derive(Debug)]
struct CachedPreProbes {
    encoded_calldata: Vec<Option<Bytes>>,
    pre_readings: Vec<ProbeReading>,
}

/// Pin-scoped cache of pre-tx probe readings and pre-encoded static-view calldata (`TMPO19-24`).
///
/// Automatically clears all entries whenever [`OverlayPin`] advances or reorgs.
#[derive(Debug, Default)]
pub(crate) struct PreProbeCache {
    pinned_overlay: Option<OverlayPin>,
    entries: HashMap<B256, CachedPreProbes>,
}

impl PreProbeCache {
    pub(crate) fn clear(&mut self) {
        self.pinned_overlay = None;
        self.entries.clear();
    }

    fn ensure_pin(&mut self, pin: OverlayPin) {
        if self.pinned_overlay != Some(pin) {
            self.entries.clear();
            self.pinned_overlay = Some(pin);
        }
    }

    fn get_or_capture<B: SimStateRead>(
        &mut self,
        pin: OverlayPin,
        session: &mut Evm2ReplaySession<'_, B>,
        probes: &[PositionStateProbe],
    ) -> Result<&CachedPreProbes, SentinelError> {
        self.ensure_pin(pin);
        let fp = probes_fingerprint(probes);
        if !self.entries.contains_key(&fp) {
            if self.entries.len() >= MAX_PRE_PROBE_CACHE_ENTRIES {
                self.entries.clear();
            }
            let encoded_calldata: Vec<Option<Bytes>> = probes
                .iter()
                .map(PositionStateProbe::encode_calldata)
                .collect();
            let pre_readings =
                capture_probe_readings_with_calldata(session, probes, &encoded_calldata)?;
            self.entries.insert(
                fp,
                CachedPreProbes {
                    encoded_calldata,
                    pre_readings,
                },
            );
        }
        self.entries.get(&fp).ok_or_else(|| {
            SentinelError::WalOrCheckpoint(
                "pre-probe cache missing freshly inserted entry".to_owned(),
            )
        })
    }
}

fn probes_fingerprint(probes: &[PositionStateProbe]) -> B256 {
    let mut w = CanonicalWriter::new(PROBE_CACHE_FINGERPRINT_DOMAIN);
    w.write_u64(u64::try_from(probes.len()).unwrap_or(u64::MAX));
    for probe in probes {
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
        }
    }
    w.finalize()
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
    session: Evm2ReplaySession<'a, CanonicalStateReader>,
    pre_probe_cache: PreProbeCache,
}

impl<'a> CounterfactualSimSession<'a> {
    /// Creates a new warm [`CounterfactualSimSession`] pinned to `overlay` and `chain_sim`.
    #[must_use]
    pub fn new(overlay: &'a StateOverlayStack, chain_sim: ChainSimulator) -> Self {
        let session = overlay.replay_session(chain_sim);
        Self {
            overlay,
            session,
            pre_probe_cache: PreProbeCache::default(),
        }
    }

    /// Resets the underlying `evm2` session to `chain_sim` while keeping warm pools and
    /// `cache.contracts` intact whenever the chain family and upgrade spec match (`TMPO19-24`).
    pub fn reset_for_chain_sim(&mut self, chain_sim: ChainSimulator) {
        self.session.reset_for_chain_sim(chain_sim);
    }

    /// Clears only dirty candidate overlay keys while keeping warm `evm2` pools and untouched L0
    /// state hot.
    pub fn clear_overlay(&mut self) {
        self.session.clear_overlay();
    }

    /// Executes `tx_input` strictly counterfactually against the warm `evm2` session without
    /// mutating `overlay`, reusing cached pre-tx probe readings and pre-encoded calldata on
    /// matching [`OverlayPin`]s.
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
        self.session.clear_overlay();
        let pin = self.overlay.pin();
        let cached = self
            .pre_probe_cache
            .get_or_capture(pin, &mut self.session, probes)?;
        let res = execute_counterfactual_with_cached_pre(
            self.overlay,
            &mut self.session,
            tx_input,
            probes,
            cached,
            triggers,
            pinned_codehashes,
            watched_addresses,
            cfg,
        );
        self.session.clear_overlay();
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
        Ok(base_out.status == alt_out.status
            && base_out.state_delta.storage == alt_out.state_delta.storage
            && base_out.logs.len() == alt_out.logs.len())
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
    reason = "internal counterfactual executor sharing warm session, cached pre-probes, and policy sets"
)]
fn execute_counterfactual_with_cached_pre(
    overlay: &StateOverlayStack,
    session: &mut Evm2ReplaySession<'_, CanonicalStateReader>,
    tx_input: &CounterfactualTxInput,
    probes: &[PositionStateProbe],
    cached_pre: &CachedPreProbes,
    triggers: &ProtectTriggers,
    pinned_codehashes: &HashSet<B256>,
    watched_addresses: &HashSet<Address>,
    cfg: CounterfactualSimConfig,
) -> Result<CounterfactualSimResult, SentinelError> {
    let opts = ReplayOptions::counterfactual(cfg.max_call_frames, cfg.memory_limit_bytes);
    let outcome = execute_tx_input(session, tx_input, opts)?;

    let mut observations = TriggerObservations::default();
    let (v_pre_base, v_post_unprotected_base) = if outcome.is_success() {
        session.apply_overlay_delta(&outcome.state_delta);
        let post_readings =
            capture_probe_readings_with_calldata(session, probes, &cached_pre.encoded_calldata)?;
        reconcile_probe_observations(
            probes,
            &cached_pre.pre_readings,
            &post_readings,
            &mut observations,
        )
    } else {
        let pre_val = sum_pre_probe_values(probes, &cached_pre.pre_readings);
        (pre_val, pre_val)
    };

    let structural =
        extract_structural_diff_signals(&outcome, overlay, pinned_codehashes, watched_addresses);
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
        fired_triggers,
        v_pre_base,
        v_post_unprotected_base,
        delta_loss_base,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper allowing SentinelEngine to reuse pin-scoped pre-probe readings"
)]
pub(crate) fn simulate_counterfactual_tx_with_pre_cache(
    overlay: &StateOverlayStack,
    chain_sim: ChainSimulator,
    tx_input: &CounterfactualTxInput,
    probes: &[PositionStateProbe],
    triggers: &ProtectTriggers,
    pinned_codehashes: &HashSet<B256>,
    watched_addresses: &HashSet<Address>,
    cfg: CounterfactualSimConfig,
    pre_probe_cache: &mut PreProbeCache,
) -> Result<CounterfactualSimResult, SentinelError> {
    let mut session = overlay.replay_session(chain_sim);
    let cached = pre_probe_cache.get_or_capture(overlay.pin(), &mut session, probes)?;
    execute_counterfactual_with_cached_pre(
        overlay,
        &mut session,
        tx_input,
        probes,
        cached,
        triggers,
        pinned_codehashes,
        watched_addresses,
        cfg,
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
    let pre_readings =
        capture_probe_readings_with_calldata(&mut session, probes, &encoded_calldata)?;
    let cached = CachedPreProbes {
        encoded_calldata,
        pre_readings,
    };
    execute_counterfactual_with_cached_pre(
        overlay,
        &mut session,
        tx_input,
        probes,
        &cached,
        triggers,
        pinned_codehashes,
        watched_addresses,
        cfg,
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

    let frame_cap = outcome.call_frames.len();
    let touched_cap = frame_cap
        .saturating_mul(2)
        .saturating_add(outcome.state_delta.accounts.len())
        .saturating_add(outcome.state_delta.storage.len());
    let mut unique_contracts: HashSet<Address> = HashSet::with_capacity(touched_cap);
    let mut target_call_counts: HashMap<Address, u32> = HashMap::with_capacity(frame_cap);
    let mut swapped_pools: HashSet<Address> = HashSet::new();
    let mut saw_flashloan = false;

    for frame in &outcome.call_frames {
        if frame.depth > sig.max_call_depth {
            sig.max_call_depth = frame.depth;
        }
        unique_contracts.insert(frame.target);
        unique_contracts.insert(frame.bytecode_address);

        let count_entry = target_call_counts.entry(frame.target).or_insert(0);
        *count_entry = count_entry.saturating_add(1);
        if *count_entry > sig.max_reentrancy_cycle_depth {
            sig.max_reentrancy_cycle_depth = *count_entry;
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
            if SWAP_SELECTORS.contains(&sel) {
                swapped_pools.insert(frame.target);
            }
            if sel == SELECTOR_ERC20_APPROVE
                && let Some(amount_bytes) = frame.input.get(36..68)
                && U256::from_be_slice(amount_bytes) >= UNLIMITED_APPROVAL_THRESHOLD
            {
                sig.unlimited_erc20_approval_count =
                    sig.unlimited_erc20_approval_count.saturating_add(1);
            }
            if sel == SELECTOR_SET_APPROVAL_FOR_ALL
                && let Some(flag_bytes) = frame.input.get(36..68)
                && !U256::from_be_slice(flag_bytes).is_zero()
            {
                sig.set_approval_for_all_true_count =
                    sig.set_approval_for_all_true_count.saturating_add(1);
            }
        }
    }

    for &addr in outcome.state_delta.touched_addresses() {
        unique_contracts.insert(addr);
    }
    sig.unique_touched_contracts = unique_contracts.len();
    if saw_flashloan && (!swapped_pools.is_empty() || sig.max_reentrancy_cycle_depth >= 2) {
        sig.flags
            .set(StructuralSignalFlags::SAME_TX_FLASHLOAN_CYCLE);
    }
    if swapped_pools.len() >= 2 && sig.max_call_depth >= 1 {
        sig.flags.set(StructuralSignalFlags::MULTI_POOL_CYCLIC_SWAP);
    }

    inspect_storage_and_code_deltas(&outcome.state_delta, pre_state, watched_addresses, &mut sig);
    inspect_committed_logs(&outcome.logs, watched_addresses, &mut sig);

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
            });
        }
    }

    sig
}

fn inspect_storage_and_code_deltas<S: SimStateRead>(
    delta: &CoWStateDelta,
    pre_state: &S,
    watched_addresses: &HashSet<Address>,
    sig: &mut StructuralDiffSignals,
) {
    for (&addr, overlay) in &delta.storage {
        let is_watched = watched_addresses.is_empty() || watched_addresses.contains(&addr);
        if overlay
            .slots
            .contains_key(&EIP1967_IMPLEMENTATION_SLOT_U256)
        {
            sig.flags.set(StructuralSignalFlags::EIP1967_IMPL_WRITE);
            if is_watched {
                let old_hash = pre_state
                    .basic_account(addr)
                    .ok()
                    .flatten()
                    .map(|acc| acc.normalized_code_hash());
                sig.admin_mutations.push(AdminMutationObservation {
                    target: addr,
                    kind: AdminMutationKind::ProxyImplChanged,
                    old_codehash: old_hash,
                    new_codehash: None,
                    storage_slot: Some(EIP1967_IMPLEMENTATION_SLOT),
                    selector: None,
                });
            }
        }
        if overlay.slots.contains_key(&EIP1967_ADMIN_SLOT_U256) {
            sig.flags.set(StructuralSignalFlags::EIP1967_ADMIN_WRITE);
            if is_watched {
                sig.admin_mutations.push(AdminMutationObservation {
                    target: addr,
                    kind: AdminMutationKind::ProxyImplChanged,
                    old_codehash: None,
                    new_codehash: None,
                    storage_slot: Some(EIP1967_ADMIN_SLOT),
                    selector: None,
                });
            }
        }
        if overlay.slots.contains_key(&EIP1967_BEACON_SLOT_U256) {
            sig.flags.set(StructuralSignalFlags::EIP1967_BEACON_WRITE);
            if is_watched {
                sig.admin_mutations.push(AdminMutationObservation {
                    target: addr,
                    kind: AdminMutationKind::BeaconImplChanged,
                    old_codehash: None,
                    new_codehash: None,
                    storage_slot: Some(EIP1967_BEACON_SLOT),
                    selector: None,
                });
            }
        }
    }

    for (&addr, next_opt) in &delta.accounts {
        let next_hash = next_opt.as_ref().map_or(
            KECCAK256_EMPTY,
            hpm_sim::SimAccountInfo::normalized_code_hash,
        );
        let is_eip7702 = delta.contracts.get(&next_hash).is_some_and(|code| {
            code.is_eip7702()
                || code
                    .original_byte_slice()
                    .get(..3)
                    .is_some_and(|prefix| prefix == EIP7702_PREFIX)
        });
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
            });
        }
    }
}

fn inspect_committed_logs(
    logs: &[Log],
    watched_addresses: &HashSet<Address>,
    sig: &mut StructuralDiffSignals,
) {
    if logs.is_empty() {
        return;
    }

    for log in logs {
        let Some(&topic0) = log.topics().first() else {
            continue;
        };
        let is_watched = watched_addresses.is_empty() || watched_addresses.contains(&log.address);

        if topic0 == TOPIC_PAUSED {
            sig.flags.set(StructuralSignalFlags::PAUSED_EVENT_EMITTED);
            if is_watched {
                sig.admin_mutations.push(AdminMutationObservation {
                    target: log.address,
                    kind: AdminMutationKind::ProtocolPaused,
                    old_codehash: None,
                    new_codehash: None,
                    storage_slot: None,
                    selector: None,
                });
            }
        } else if topic0 == TOPIC_DIAMOND_CUT {
            sig.flags.set(StructuralSignalFlags::DIAMOND_CUT_EMITTED);
            if is_watched {
                sig.admin_mutations.push(AdminMutationObservation {
                    target: log.address,
                    kind: AdminMutationKind::DiamondFacetCut,
                    old_codehash: None,
                    new_codehash: None,
                    storage_slot: None,
                    selector: None,
                });
            }
        } else if topic0 == TOPIC_CALL_SCHEDULED {
            if is_watched {
                sig.admin_mutations.push(AdminMutationObservation {
                    target: log.address,
                    kind: AdminMutationKind::TimelockQueued,
                    old_codehash: None,
                    new_codehash: None,
                    storage_slot: None,
                    selector: None,
                });
            }
        } else if topic0 == TOPIC_UPGRADED {
            sig.flags.set(StructuralSignalFlags::EIP1967_IMPL_WRITE);
            if is_watched {
                sig.admin_mutations.push(AdminMutationObservation {
                    target: log.address,
                    kind: AdminMutationKind::ProxyImplChanged,
                    old_codehash: None,
                    new_codehash: None,
                    storage_slot: Some(EIP1967_IMPLEMENTATION_SLOT),
                    selector: None,
                });
            }
        } else if topic0 == TOPIC_BEACON_UPGRADED {
            sig.flags.set(StructuralSignalFlags::EIP1967_BEACON_WRITE);
            if is_watched {
                sig.admin_mutations.push(AdminMutationObservation {
                    target: log.address,
                    kind: AdminMutationKind::BeaconImplChanged,
                    old_codehash: None,
                    new_codehash: None,
                    storage_slot: Some(EIP1967_BEACON_SLOT),
                    selector: None,
                });
            }
        } else if topic0 == TOPIC_APPROVAL
            && log.data.data.len() >= 32
            && let Some(val_slice) = log.data.data.get(..32)
            && U256::from_be_slice(val_slice) >= UNLIMITED_APPROVAL_THRESHOLD
        {
            sig.unlimited_erc20_approval_count =
                sig.unlimited_erc20_approval_count.saturating_add(1);
        } else if topic0 == TOPIC_APPROVAL_FOR_ALL
            && log.data.data.len() >= 32
            && let Some(val_slice) = log.data.data.get(..32)
            && !U256::from_be_slice(val_slice).is_zero()
        {
            sig.set_approval_for_all_true_count =
                sig.set_approval_for_all_true_count.saturating_add(1);
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ProbeReading {
    PoolBalance(U256),
    VaultAssetsOut(U256),
    ProxyCodehash {
        codehash: B256,
        impl_slot: U256,
        admin_slot: U256,
        beacon_slot: U256,
    },
}

fn capture_probe_readings_with_calldata<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    probes: &[PositionStateProbe],
    encoded_calldata: &[Option<Bytes>],
) -> Result<Vec<ProbeReading>, SentinelError> {
    let mut readings = Vec::with_capacity(probes.len());

    for (idx, probe) in probes.iter().enumerate() {
        match probe {
            PositionStateProbe::PoolTokenBalance {
                token,
                fallback_storage_slot,
                ..
            } => {
                let calldata = encoded_calldata
                    .get(idx)
                    .and_then(Option::as_ref)
                    .map_or_else(|| probe.encode_calldata().unwrap_or_default(), Bytes::clone);
                let bal = match session.static_view_call(*token, calldata) {
                    Ok(out) if out.output.len() >= 32 => {
                        out.output.get(..32).map_or(U256::ZERO, U256::from_be_slice)
                    }
                    _ => match fallback_storage_slot {
                        Some(slot) => session.state_view().storage_at(*token, *slot)?,
                        None => U256::ZERO,
                    },
                };
                readings.push(ProbeReading::PoolBalance(bal));
            }
            PositionStateProbe::VaultShareRate { vault, .. } => {
                let calldata = encoded_calldata
                    .get(idx)
                    .and_then(Option::as_ref)
                    .map_or_else(|| probe.encode_calldata().unwrap_or_default(), Bytes::clone);
                let assets = match session.static_view_call(*vault, calldata) {
                    Ok(out) if out.output.len() >= 32 => {
                        out.output.get(..32).map_or(U256::ZERO, U256::from_be_slice)
                    }
                    _ => U256::ZERO,
                };
                readings.push(ProbeReading::VaultAssetsOut(assets));
            }
            PositionStateProbe::ProxyAndCodehash { target } => {
                let view = session.state_view();
                let codehash = view
                    .basic_account(*target)?
                    .map_or(KECCAK256_EMPTY, |acc| acc.normalized_code_hash());
                let impl_slot = view
                    .storage_at(*target, EIP1967_IMPLEMENTATION_SLOT_U256)
                    .unwrap_or(U256::ZERO);
                let admin_slot = view
                    .storage_at(*target, EIP1967_ADMIN_SLOT_U256)
                    .unwrap_or(U256::ZERO);
                let beacon_slot = view
                    .storage_at(*target, EIP1967_BEACON_SLOT_U256)
                    .unwrap_or(U256::ZERO);
                readings.push(ProbeReading::ProxyCodehash {
                    codehash,
                    impl_slot,
                    admin_slot,
                    beacon_slot,
                });
            }
        }
    }

    Ok(readings)
}

fn reconcile_probe_observations(
    probes: &[PositionStateProbe],
    pre: &[ProbeReading],
    post: &[ProbeReading],
    obs: &mut TriggerObservations,
) -> (U256, U256) {
    let mut v_pre_total = U256::ZERO;
    let mut v_post_total = U256::ZERO;

    for (idx, probe) in probes.iter().enumerate() {
        let (Some(&pre_r), Some(&post_r)) = (pre.get(idx), post.get(idx)) else {
            continue;
        };
        let (delta_pre, delta_post) = reconcile_single_probe(probe, pre_r, post_r, obs);
        v_pre_total = v_pre_total.saturating_add(delta_pre);
        v_post_total = v_post_total.saturating_add(delta_post);
    }

    (v_pre_total, v_post_total)
}

fn reconcile_single_probe(
    probe: &PositionStateProbe,
    pre_r: ProbeReading,
    post_r: ProbeReading,
    obs: &mut TriggerObservations,
) -> (U256, U256) {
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
            (
                scale_rational_floor(pre_share, *unit_price_base_num, *unit_price_base_den),
                scale_rational_floor(post_share, *unit_price_base_num, *unit_price_base_den),
            )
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
            (
                scale_rational_floor(pre_u, *asset_price_base_num, *asset_price_base_den),
                scale_rational_floor(post_u, *asset_price_base_num, *asset_price_base_den),
            )
        }
        (
            PositionStateProbe::ProxyAndCodehash { target },
            ProbeReading::ProxyCodehash {
                codehash: pre_hash,
                impl_slot: pre_impl,
                admin_slot: pre_admin,
                beacon_slot: pre_beacon,
            },
            ProbeReading::ProxyCodehash {
                codehash: post_hash,
                impl_slot: post_impl,
                admin_slot: post_admin,
                beacon_slot: post_beacon,
            },
        ) => {
            record_proxy_probe_diffs(
                *target,
                (pre_hash, post_hash),
                (pre_impl, post_impl),
                (pre_admin, post_admin),
                (pre_beacon, post_beacon),
                &mut obs.admin_mutations,
            );
            (U256::ZERO, U256::ZERO)
        }
        _ => (U256::ZERO, U256::ZERO),
    }
}

fn record_proxy_probe_diffs(
    target: Address,
    hashes: (B256, B256),
    impl_slots: (U256, U256),
    admin_slots: (U256, U256),
    beacon_slots: (U256, U256),
    out: &mut Vec<AdminMutationObservation>,
) {
    let (pre_hash, post_hash) = hashes;
    if pre_hash != post_hash {
        out.push(AdminMutationObservation {
            target,
            kind: AdminMutationKind::CodehashDrift,
            old_codehash: Some(pre_hash),
            new_codehash: Some(post_hash),
            storage_slot: None,
            selector: None,
        });
    }
    let slot_checks = [
        (
            impl_slots,
            AdminMutationKind::ProxyImplChanged,
            EIP1967_IMPLEMENTATION_SLOT,
        ),
        (
            admin_slots,
            AdminMutationKind::ProxyImplChanged,
            EIP1967_ADMIN_SLOT,
        ),
        (
            beacon_slots,
            AdminMutationKind::BeaconImplChanged,
            EIP1967_BEACON_SLOT,
        ),
    ];
    for ((pre_s, post_s), kind, slot) in slot_checks {
        if pre_s != post_s {
            out.push(AdminMutationObservation {
                target,
                kind,
                old_codehash: Some(pre_hash),
                new_codehash: Some(post_hash),
                storage_slot: Some(slot),
                selector: None,
            });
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
            }],
            admin_mutations: vec![AdminMutationObservation {
                target: proxy,
                kind: AdminMutationKind::ProxyImplChanged,
                old_codehash: Some(B256::repeat_byte(0xAA)),
                new_codehash: Some(B256::repeat_byte(0xBB)),
                storage_slot: Some(EIP1967_IMPLEMENTATION_SLOT),
                selector: None,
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
}
