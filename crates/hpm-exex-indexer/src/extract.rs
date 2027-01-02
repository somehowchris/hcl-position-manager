//! 3-Channel Direct + Deep-Call Signal Extractor (`SPEC-15 §2`, `ADR-030`).
//!
//! Achieves 100% persistent state-mutation completeness across arbitrary call depths without
//! router-specific calldata parsers:
//! - **Channel 1 (Receipt Event Logs):** Scans every [`hpm_exex_core::CommittedReceiptLog`] (reverted sub-frames
//!   already stripped by EVM) across factory creations, AMM swaps/syncs/mints/burns, bridge events,
//!   proxy upgrades, `DiamondCut`, governance/timelocks, and oracle updates.
//! - **Channel 2 (`BundleState` Account/Storage/Bytecode Diffs):** Processes every
//!   [`hpm_exex_core::AccountDiff`], [`StorageSlotDiff`], and [`hpm_exex_core::DeployedCodeDiff`] (`CREATE`/`CREATE2`, `SELFDESTRUCT`/EIP-6780,
//!   EIP-7702 code writes, `DELEGATECALL`-proof EIP-1967/Beacon/Unitroller/Safe proxy slot writes)
//!   with zero re-execution — even when ZERO event logs are emitted.
//! - **Channel 3 (Bounded Selective `evm2` `HpmInspector` Replay):** Replays strictly high-signal
//!   transactions via [`Evm2ReplaySession`] (`InspectorConfig::without_steps()`,
//!   `AccessListMode::Disabled`, `Version::memory_limit = 64 MiB`), hard-capped at
//!   [`MAX_CH3_TXS_PER_BLOCK`] (`32`) and per-block millisecond budgets with deterministic
//!   priority-ordered shedding emitting [`ExExIndexerWarning::SelectiveTraceBudgetTrimmed`]
//!   (`W9251`).

use std::sync::{Arc, OnceLock};
use std::time::Instant;

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, address, b256};
use alloy_sol_types::SolEvent;
use hashbrown::{HashMap, HashSet};
use hpm_domain::Chain;
use hpm_exex_core::{
    AccountTransitionKind, BundleDiffView, CanonicalBlockFrame, CanonicalStateReader,
    ProtocolRiskKind, ProtocolRiskSignal, RawCommittedTx, RiskSeverity, SentinelWatchlistSync,
    StorageSlotDiff,
};
use hpm_indexer::{delta_sync_topic0s, factory_creation_topic0s};
use hpm_pool_state::{AddressBytes, B256Bytes};
use hpm_protocols::amm_registry::{
    AMM_VENUES, BALANCER_V3_VAULT, SINGLETON_GROUP_EKUBO, SINGLETON_GROUP_PANCAKE_INFINITY,
    SINGLETON_GROUP_UNIV4,
};
use hpm_registry::verify::{NATIVE_PRECOMPILE_CODE, NATIVE_PRECOMPILE_CODEHASH, PrecompileClass};
use hpm_registry::{
    COMPOUND_UNITROLLER_IMPL_SLOT, EIP1967_BEACON_SLOT, EIP1967_IMPLEMENTATION_SLOT, ProxyKind,
    extract_eip1167_clone_target, extract_eip7702_delegate, scan_evm_bytecode_for_selfdestruct,
};
use hpm_sim::{
    AccessListMode, BaseL1FeeConfig, CallFrame, ChainSimulator, CoWStateDelta,
    DEFAULT_SIM_MEMORY_LIMIT_BYTES, Evm2ReplaySession, LayeredOverlayDb, ReplayCommitMode,
    ReplayOptions, ReplayTxOutcome, SafeModuleFailure, SelfDestructRecord, SimAccountInfo,
    SimBytecode, SimError, SimStateRead, SimulationBlockMode,
};
use parking_lot::{Mutex, RwLock};
use smallvec::SmallVec;

use crate::error::{ExExIndexerError, ExExIndexerWarning};

/// Hard maximum number of transactions replayed by Channel 3 per block (`SPEC-15 §2.1`).
pub const MAX_CH3_TXS_PER_BLOCK: usize = 32;

/// Maximum admitted Channel-3 transactions per non-priority trigger bucket (`SPEC-15 §2.1`).
pub const MAX_CH3_PER_BUCKET: usize = 8;

/// Default Channel-3 wall-clock budget for Ethereum L1, Optimism, and Arbitrum One (`15 ms`).
pub const MAX_CH3_TIME_BUDGET_MS_STANDARD: u64 = 15;

/// Tight Channel-3 wall-clock budget for 200 ms Base post-Denim blocks (`5 ms`).
pub const MAX_CH3_TIME_BUDGET_MS_BASE_DENIM: u64 = 5;

/// EIP-1967 proxy admin storage slot:
/// `bytes32(uint256(keccak256('eip1967.proxy.admin')) - 1)`.
pub const EIP1967_ADMIN_SLOT: B256 =
    b256!("b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103");

/// Gnosis Safe `SafeProxy` singleton mastercopy storage slot (`0`).
pub const SAFE_MASTERCOPY_SLOT: B256 = B256::ZERO;

/// Gnosis Safe transaction guard storage slot: `keccak256("guard_manager.guard.address")`.
pub const SAFE_GUARD_SLOT: B256 =
    b256!("4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8");

/// Gnosis Safe fallback handler storage slot: `keccak256("fallback_manager.handler.address")`.
pub const SAFE_FALLBACK_HANDLER_SLOT: B256 =
    b256!("6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5");

/// Pre-computed `U256` proxy/beacon/Unitroller/Safe storage slot constants (hoisted out of hot
/// per-storage-diff Channel-2 loops).
const EIP1967_IMPL_SLOT_U256: U256 = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
const EIP1967_ADMIN_SLOT_U256: U256 = U256::from_be_bytes(EIP1967_ADMIN_SLOT.0);
const EIP1967_BEACON_SLOT_U256: U256 = U256::from_be_bytes(EIP1967_BEACON_SLOT.0);
const UNITROLLER_IMPL_SLOT_U256: U256 = U256::from_be_bytes(COMPOUND_UNITROLLER_IMPL_SLOT.0);
const SAFE_MASTERCOPY_SLOT_U256: U256 = U256::from_be_bytes(SAFE_MASTERCOPY_SLOT.0);
const SAFE_GUARD_SLOT_U256: U256 = U256::from_be_bytes(SAFE_GUARD_SLOT.0);
const SAFE_FALLBACK_SLOT_U256: U256 = U256::from_be_bytes(SAFE_FALLBACK_HANDLER_SLOT.0);

/// Watch-set bitmask bit for watched AMM pools.
pub const WATCH_POOL: u16 = 1 << 0;
/// Watch-set bitmask bit for EIP-1153 transient-storage singletons.
pub const WATCH_SINGLETON: u16 = 1 << 1;
/// Watch-set bitmask bit for watched lending/vault/governance/proxy contracts.
pub const WATCH_PROTOCOL_OR_PROXY: u16 = 1 << 2;
/// Watch-set bitmask bit for watched EIP-1967 beacon contracts.
pub const WATCH_BEACON: u16 = 1 << 3;
/// Watch-set bitmask bit for watched Compound/Moonwell `Unitroller` contracts.
pub const WATCH_UNITROLLER: u16 = 1 << 4;
/// Watch-set bitmask bit for watched price oracle feeds.
pub const WATCH_ORACLE: u16 = 1 << 5;
/// Watch-set bitmask bit for watched cross-chain bridge contracts.
pub const WATCH_BRIDGE: u16 = 1 << 6;
/// Watch-set bitmask bit for watched custody accounts (Safes, Calibers, EOAs).
pub const WATCH_CUSTODY: u16 = 1 << 7;
/// Watch-set bitmask bit for Morpho Blue singleton contracts whose Channel-2 storage diffs are
/// grouped into `Channel2Signal::storage_by_address`.
pub const WATCH_MORPHO_SINGLETON: u16 = 1 << 8;

/// Combined mask covering all watched security / indexing surfaces (`is_any_watched`).
const WATCH_ANY_SECURITY_MASK: u16 = WATCH_POOL
    | WATCH_SINGLETON
    | WATCH_PROTOCOL_OR_PROXY
    | WATCH_BEACON
    | WATCH_UNITROLLER
    | WATCH_ORACLE
    | WATCH_BRIDGE
    | WATCH_CUSTODY;

/// Landed `HpmPostConditionGuardV2` predicted CREATE2 address (`ADR-030`, `SPEC-15 §2.1`).
pub const HPM_POST_CONDITION_GUARD_V2_ADDRESS: Address =
    address!("3b13FF960418bB284F0B62dA668ecB853E688D36");

mod topic_sol {
    use alloy_sol_types::sol;

    sol! {
        // Proxy / Beacon / Diamond / Safe administrative events
        event Upgraded(address indexed implementation);
        event AdminChanged(address previousAdmin, address newAdmin);
        event BeaconUpgraded(address indexed beacon);
        event NewImplementation(address oldImplementation, address newImplementation);
        event EnabledModule(address indexed module);
        event DisabledModule(address indexed module);
        event ChangedGuard(address indexed guard);
        event AddedOwner(address indexed owner);
        event RemovedOwner(address indexed owner);

        struct FacetCut {
            address facetAddress;
            uint8 action;
            bytes4[] functionSelectors;
        }
        event DiamondCut(FacetCut[] _diamondCut, address _init, bytes _calldata);

        // Governance / Timelock / AccessControl / Pause events
        event CallScheduled(
            bytes32 indexed id,
            uint256 indexed index,
            address target,
            uint256 value,
            bytes data,
            bytes32 predecessor,
            uint256 delay
        );
        event CallExecuted(
            bytes32 indexed id,
            uint256 indexed index,
            address target,
            uint256 value,
            bytes data
        );
        event Cancelled(bytes32 indexed id);
        event MinDelayChange(uint256 oldDuration, uint256 newDuration);
        event QueueTransaction(
            bytes32 indexed txHash,
            address indexed target,
            uint256 value,
            string signature,
            bytes data,
            uint256 eta
        );
        event ExecuteTransaction(
            bytes32 indexed txHash,
            address indexed target,
            uint256 value,
            string signature,
            bytes data,
            uint256 eta
        );
        event CancelTransaction(
            bytes32 indexed txHash,
            address indexed target,
            uint256 value,
            string signature,
            bytes data,
            uint256 eta
        );
        event RoleGranted(bytes32 indexed role, address indexed account, address indexed sender);
        event RoleRevoked(bytes32 indexed role, address indexed account, address indexed sender);
        event Paused(address account);
        event Unpaused(address account);

        // Oracle updates
        event AnswerUpdated(int256 indexed current, uint256 indexed roundId, uint256 updatedAt);
        event PriceFeedUpdate(bytes32 indexed id, uint64 publishTime, int64 price, uint64 conf);
        event OpPoked(address indexed caller, uint256 val, uint256 age);

        // Extended AMM factory / registry events beyond hpm_indexer::factory_creation_topic0s
        event Approve(address indexed poolFactory, address indexed votingRewardsFactory, address indexed gaugeFactory);
        event AddressModified(uint256 indexed id, address newAddress, uint256 version);
        event LBPairCreated(address indexed tokenX, address indexed tokenY, uint256 indexed binStep, address LBPair, uint256 pid);
        event TwocryptoPoolDeployed(address pool, string name, string symbol, address[2] coins, address math, bytes32 salt, uint256 packedA, uint256 packedGamma, uint256 packedFeeParams, address deployer);
        event TricryptoPoolDeployed(address pool, string name, string symbol, address[3] coins, address math, bytes32 salt, uint256 packedA, uint256 packedGamma, uint256 packedFeeParams, address deployer);
        event DexDeployed(address dex, uint256 id);
        event PoolInit(address indexed base, address indexed quote, uint256 indexed poolIdx);
        event EkuboPoolInitialized(bytes32 poolId, uint160 sqrtRatio, int32 tick);
        event Donate(bytes32 indexed id, address indexed sender, uint256 amount0, uint256 amount1);

        // Lending / Staking / Gauge events
        event ReserveDataUpdated(
            address indexed reserve,
            uint256 liquidityRate,
            uint256 stableBorrowRate,
            uint256 variableBorrowRate,
            uint256 liquidityIndex,
            uint256 variableBorrowIndex
        );
        event GaugeCreated(
            address indexed poolFactory,
            address indexed votingRewardsFactory,
            address indexed gaugeFactory,
            address pool,
            address bribeVotingReward,
            address feeVotingReward,
            address gauge,
            address creator
        );
        event GaugeKilled(address indexed gauge);

        // Bridge events (source deposits/burns/sends + destination fills + risk/pause/disputes)
        event FundsDeposited(
            bytes32 inputToken,
            bytes32 outputToken,
            uint256 inputAmount,
            uint256 outputAmount,
            uint256 indexed destinationChainId,
            uint256 indexed depositId,
            uint32 quoteTimestamp,
            uint32 fillDeadline,
            uint32 exclusivityDeadline,
            bytes32 indexed depositor,
            bytes32 recipient,
            bytes32 exclusiveRelayer,
            bytes message
        );
        event V3FundsDeposited(
            address inputToken,
            address outputToken,
            uint256 inputAmount,
            uint256 outputAmount,
            uint256 indexed destinationChainId,
            uint32 indexed depositId,
            uint32 quoteTimestamp,
            uint32 fillDeadline,
            uint32 exclusivityDeadline,
            address indexed depositor,
            address recipient,
            address exclusiveRelayer,
            bytes message
        );
        event MessageSent(bytes message);
        event DepositForBurn(
            address indexed burnToken,
            uint256 amount,
            address indexed depositor,
            bytes32 mintRecipient,
            uint32 destinationDomain,
            bytes32 destinationTokenMessenger,
            bytes32 destinationCaller,
            uint256 maxFee,
            uint32 indexed minFinalityThreshold,
            bytes hookData
        );
        event OFTSent(
            bytes32 indexed guid,
            uint32 dstEid,
            address indexed fromAddress,
            uint256 amountSentLD,
            uint256 amountReceivedLD
        );
        event DispatchId(bytes32 indexed messageId);
        event SentTransferRemote(uint32 indexed destination, bytes32 indexed recipient, uint256 amount);
        event SendERC20(address indexed token, address indexed from, address indexed to, uint256 amount, uint256 destination);
        event SentMessage(address indexed target, address sender, bytes message, uint256 messageNonce, uint256 gasLimit);
        event TransactionDeposited(address indexed from, address indexed to, uint256 indexed version, bytes opaqueData);
        event MessagePassed(
            uint256 indexed nonce,
            address indexed sender,
            address indexed target,
            uint256 value,
            uint256 gasLimit,
            bytes data,
            bytes32 withdrawalHash
        );
        event WithdrawalProven(bytes32 indexed withdrawalHash, address indexed from, address indexed to);
        event WithdrawalFinalized(bytes32 indexed withdrawalHash, bool success);
        event MessageDelivered(
            uint256 indexed messageIndex,
            bytes32 indexed beforeInboxAcc,
            address inbox,
            uint8 kind,
            address sender,
            bytes32 messageDataHash,
            uint256 baseFeeL1,
            uint64 timestamp
        );
        event OutBoxTransactionExecuted(address indexed to, address indexed l2Sender, uint256 indexed zero, uint256 transactionIndex);
        event PausedDeposits(bool isPaused);
        event PausedFills(bool isPaused);
        event RootBundleDisputed(address indexed disputer, uint256 requestTime);
        event Cursed(bytes32 subject);
        event Uncursed(bytes32 subject);
        event IsmSet(address indexed ism);
        event PacketSent(bytes encodedPayload, bytes options, address sendLibrary);
        event PacketDelivered(uint32 srcEid, bytes32 sender, uint64 nonce, address receiver);
        event LogMessagePublished(address indexed sender, uint64 sequence, uint32 nonce, bytes payload, uint8 consistencyLevel);
        event InboundQueued(bytes32 digest);
    }
}

/// Compile-time `topic0` constant for Solidly `FactoryRegistry.Approve(address,address,address)`.
pub const APPROVE_TOPIC0: B256 = topic_sol::Approve::SIGNATURE_HASH;

/// Canonical `topic0` for Solidly `FactoryRegistry.Approve(address,address,address)`.
#[must_use]
pub const fn factory_registry_approve_topic() -> B256 {
    APPROVE_TOPIC0
}

/// Canonical `topic0` for EIP-1967 `Upgraded(address)`.
#[must_use]
pub const fn eip1967_upgraded_topic() -> B256 {
    topic_sol::Upgraded::SIGNATURE_HASH
}

/// Canonical `topic0` for EIP-1967 `AdminChanged(address,address)`.
#[must_use]
pub const fn eip1967_admin_changed_topic() -> B256 {
    topic_sol::AdminChanged::SIGNATURE_HASH
}

/// Canonical `topic0` for EIP-1967 `BeaconUpgraded(address)`.
#[must_use]
pub const fn eip1967_beacon_upgraded_topic() -> B256 {
    topic_sol::BeaconUpgraded::SIGNATURE_HASH
}

/// Canonical `topic0` for EIP-2535 `DiamondCut(FacetCut[],address,bytes)`.
#[must_use]
pub const fn diamond_cut_topic() -> B256 {
    topic_sol::DiamondCut::SIGNATURE_HASH
}

/// Canonical `topic0` for `OpenZeppelin` `TimelockController.CallScheduled`.
#[must_use]
pub const fn timelock_call_scheduled_topic() -> B256 {
    topic_sol::CallScheduled::SIGNATURE_HASH
}

/// Canonical `topic0` for `OpenZeppelin` `TimelockController.CallExecuted`.
#[must_use]
pub const fn timelock_call_executed_topic() -> B256 {
    topic_sol::CallExecuted::SIGNATURE_HASH
}

/// Canonical `topic0` for `OpenZeppelin` `TimelockController.Cancelled`.
#[must_use]
pub const fn timelock_cancelled_topic() -> B256 {
    topic_sol::Cancelled::SIGNATURE_HASH
}

/// Canonical `topic0` for `OpenZeppelin` `TimelockController.MinDelayChange`.
#[must_use]
pub const fn timelock_min_delay_change_topic() -> B256 {
    topic_sol::MinDelayChange::SIGNATURE_HASH
}

/// Canonical `topic0` for Chainlink `AnswerUpdated(int256,uint256,uint256)`.
#[must_use]
pub const fn chainlink_answer_updated_topic() -> B256 {
    topic_sol::AnswerUpdated::SIGNATURE_HASH
}

/// Canonical `topic0` for Pyth `PriceFeedUpdate(bytes32,uint64,int64,uint64)`.
#[must_use]
pub const fn pyth_price_feed_update_topic() -> B256 {
    topic_sol::PriceFeedUpdate::SIGNATURE_HASH
}

/// Canonical `topic0` for standard `Paused(address)`.
#[must_use]
pub const fn paused_topic() -> B256 {
    topic_sol::Paused::SIGNATURE_HASH
}

/// Canonical `topic0` for standard `Unpaused(address)`.
#[must_use]
pub const fn unpaused_topic() -> B256 {
    topic_sol::Unpaused::SIGNATURE_HASH
}

/// Deterministic Channel-3 selective `evm2` replay trigger taxonomy ordered strictly from highest
/// to lowest scheduling priority (`SPEC-15 §2.1 & §5.3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed five-variant SPEC-15 Channel-3 trigger ontology ordered by scheduling priority"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Channel3TriggerReason {
    /// Channel 2 observed a storage mutation on a watched AMM/bridge/lending/oracle/proxy/Safe
    /// with ZERO corresponding Channel 1 log from that address (highest priority, never shed
    /// before lower-priority buckets).
    SilentWatchedStorageMutation = 0,
    /// Transaction touched a monitored holder custody account or watched bridge wrapper requiring
    /// deep `SafeModuleFailure` / inner relayer inspection.
    CustodyOrBridgeDeepWrapper = 1,
    /// Multiple transactions in the same block contended on a watchlisted pool/vault/market.
    IntraBlockWatchlistContention = 2,
    /// Transaction touched a watched EIP-1153 transient-storage singleton (`UniV4`, `Infinity`,
    /// `Ekubo`, `Balancer V3`, `HpmPostConditionGuardV2`).
    TransientFlashAccounting = 3,
    /// Channel 2 observed a newly created contract (`CREATE`/`CREATE2`) without a recognized
    /// Tier-1 factory creation log.
    UnknownDeepFactoryCreate = 4,
}

/// Coarse Channel-1 receipt event log classification.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Channel-1 log classification taxonomy"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Channel1LogKind {
    /// AMM / market factory pool creation or singleton `Initialize` event.
    FactoryPoolCreation = 0,
    /// AMM `Swap`, `Sync`, `Mint`, `Burn`, `ModifyLiquidity`, `Donate`, or fee-update event.
    AmmStateMutation = 1,
    /// Cross-chain bridge deposit, fill, relay, challenge, pause, or risk event.
    BridgeEvent = 2,
    /// EIP-1967 `Upgraded`, `AdminChanged`, `BeaconUpgraded`, `NewImplementation`, or Safe admin.
    ProxyAdminEvent = 3,
    /// EIP-2535 `DiamondCut` event.
    DiamondCut = 4,
    /// Governance timelock, `AccessControl` role change, or protocol `Paused`/`Unpaused`.
    GovernanceOrTimelock = 5,
    /// Chainlink, Pyth, or Chronicle oracle update event.
    OracleUpdate = 6,
    /// Lending reserve, vault deposit/withdraw, or staking gauge lifecycle event.
    LendingOrVaultOrStaking = 7,
    /// Other event emitted by a watched contract address.
    OtherWatched = 8,
}

/// Classified Channel-1 receipt log referencing the parent [`BundleDiffView::receipt_logs`] entry
/// by index to avoid duplicating log payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channel1Signal {
    /// Index into [`BundleDiffView::receipt_logs`].
    pub receipt_log_idx: usize,
    /// Block number containing this log.
    pub block_number: u64,
    /// Zero-based transaction index within the block.
    pub tx_index: u32,
    /// Emitting transaction hash.
    pub tx_hash: B256,
    /// Block-wide log index.
    pub log_index: u32,
    /// Emitting contract address.
    pub address: Address,
    /// First indexed topic (`topic0`).
    pub topic0: B256,
    /// Classified log category.
    pub kind: Channel1LogKind,
}

/// Proxy storage slot mutation category detected directly via Channel 2 (`DELEGATECALL`-proof).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed seven-variant proxy storage slot mutation taxonomy"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProxySlotMutationKind {
    /// EIP-1967 implementation slot (`0x360894a1...`).
    Eip1967Impl = 0,
    /// EIP-1967 admin slot (`0xb5312768...`).
    Eip1967Admin = 1,
    /// EIP-1967 beacon slot (`0xa3f0ad74...`).
    Eip1967Beacon = 2,
    /// Compound / Moonwell `Unitroller` implementation slot (`2`).
    CompoundUnitrollerImpl = 3,
    /// Gnosis Safe mastercopy singleton slot (`0`).
    SafeMasterCopy = 4,
    /// Gnosis Safe guard manager slot (`0x4a204f62...`).
    SafeGuard = 5,
    /// Gnosis Safe fallback handler slot (`0x6c9a6c4a...`).
    SafeFallbackHandler = 6,
}

impl ProxySlotMutationKind {
    /// Compact `u8` proxy kind tag carried inside `ProtocolRiskKind::ProxyImplementationChanged`.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Eip1967Impl => 1,
            Self::Eip1967Admin => 2,
            Self::Eip1967Beacon => 3,
            Self::CompoundUnitrollerImpl => 4,
            Self::SafeMasterCopy => 5,
            Self::SafeGuard => 6,
            Self::SafeFallbackHandler => 7,
        }
    }
}

/// Direct Channel-2 proxy, beacon, Unitroller, or Safe slot write detected without needing logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxySlotMutation {
    /// Proxy contract whose storage trie was mutated.
    pub address: Address,
    /// Proxy slot category.
    pub kind: ProxySlotMutationKind,
    /// Exact storage slot key.
    pub slot: U256,
    /// Previous 20-byte target extracted from the low 160 bits of the prior word.
    pub old_target: Address,
    /// New 20-byte target extracted from the low 160 bits of the post-block word.
    pub new_target: Address,
    /// `true` iff this address emitted zero Channel-1 logs in the same block (silent tamper!).
    pub silent_without_logs: bool,
}

/// Newly created contract captured directly from Channel 2 (`BundleDiffView`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedContractSignal {
    /// Newly deployed contract address.
    pub address: Address,
    /// Keccak256 runtime bytecode hash.
    pub codehash: B256,
    /// Raw runtime bytecode (`Bytes::clone` O(1) refcount bump).
    pub bytecode: Bytes,
    /// Extracted EIP-1167 minimal clone implementation address, if applicable.
    pub eip1167_target: Option<Address>,
    /// Extracted EIP-7702 delegate address if bytecode is `0xef0100 || 20B`.
    pub eip7702_delegate: Option<Address>,
    /// `true` iff this account matches a Base B20 native precompile (`0xef`).
    pub is_base_b20_precompile: bool,
    /// `true` iff static bytecode scan detected an executable `SELFDESTRUCT` (`0xFF`) opcode.
    pub has_selfdestruct: bool,
}

/// Consolidated Channel-2 (`BundleState`) extraction output for one canonical block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Channel2Signal {
    /// Newly created contracts (`AccountTransitionKind::Created` / `DestroyedChanged`).
    pub created_contracts: Vec<CreatedContractSignal>,
    /// Accounts destroyed in this block (`SELFDESTRUCT` / EIP-6780).
    pub destroyed_accounts: Vec<Address>,
    /// Accounts whose runtime code became an EIP-7702 delegation designator (`(account, delegate)`).
    pub eip7702_mutations: Vec<(Address, Address)>,
    /// `DELEGATECALL`-proof proxy/beacon/Unitroller/Safe slot mutations.
    pub proxy_slot_mutations: Vec<ProxySlotMutation>,
    /// All persistent storage diffs grouped by mutated contract address.
    pub storage_by_address: HashMap<Address, Vec<StorageSlotDiff>>,
    /// Watched addresses mutated in Channel 2 with ZERO Channel-1 event logs emitted.
    pub silent_watched_mutations: Vec<Address>,
    /// New bytecode table indexed by `codehash` for O(1) lookup by discovery/materializer.
    pub deployed_code_by_hash: HashMap<B256, Bytes>,
}

/// Scheduled Channel-3 selective replay candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channel3Candidate {
    /// Zero-based transaction index within the block.
    pub tx_index: u32,
    /// Transaction hash.
    pub tx_hash: B256,
    /// Highest-priority trigger reason admitting this transaction.
    pub reason: Channel3TriggerReason,
    /// Optional primary watched address associated with the trigger.
    pub target: Option<Address>,
}

/// Output captured from a single Channel-3 selective `evm2` `HpmInspector` transaction replay.
#[derive(Clone, Debug)]
pub struct Channel3TraceResult {
    /// Zero-based transaction index within the block.
    pub tx_index: u32,
    /// Transaction hash.
    pub tx_hash: B256,
    /// Trigger reason that admitted this transaction.
    pub reason: Channel3TriggerReason,
    /// Whether top-level execution succeeded.
    pub succeeded: bool,
    /// Final gas consumed during local `evm2` replay.
    pub gas_used: u64,
    /// Captured deep call frames (`InspectorConfig::without_steps()`).
    pub call_frames: Vec<CallFrame>,
    /// Committed `SELFDESTRUCT` records.
    pub selfdestructs: Vec<SelfDestructRecord>,
    /// Committed Gnosis Safe `ExecutionFromModuleFailure` records.
    pub safe_module_failures: Vec<SafeModuleFailure>,
    /// Per-transaction copy-on-write state diff.
    pub state_delta: CoWStateDelta,
}

/// Active address watch sets driving Channel-2 silent-mutation detection and Channel-3 trigger
/// selection. Updated atomically on `SentinelWatchlistSync` and entity discovery.
#[derive(Clone, Debug, Default)]
pub struct ExtractionWatchSets {
    /// Watched AMM pools (including Sentinel-protected pools).
    pub watched_pools: HashSet<Address>,
    /// Watched singleton managers (`UniV4 PoolManager`, `Infinity`, `Balancer V3`, `Ekubo`, `GuardV2`).
    pub transient_singletons: HashSet<Address>,
    /// Watched lending markets, vaults, governance timelocks, and upgradeable proxies.
    pub watched_protocols_and_proxies: HashSet<Address>,
    /// Tracked EIP-1967 Beacon contracts mapped to their dependent child proxy count.
    pub watched_beacons: HashMap<Address, u32>,
    /// Tracked Compound/Moonwell `Unitroller` contracts (watching slot `2`).
    pub watched_unitrollers: HashSet<Address>,
    /// Watched price oracle feeds.
    pub watched_oracles: HashSet<Address>,
    /// Watched cross-chain bridge contracts.
    pub watched_bridges: HashSet<Address>,
    /// Watched holder custody accounts (Gnosis Safes, Makina Calibers, EOAs).
    pub watched_custody_accounts: HashSet<Address>,
    /// Watched Morpho Blue singleton contracts whose Channel-2 slot diffs populate
    /// [`Channel2Signal::storage_by_address`].
    pub watched_morpho_singletons: HashSet<Address>,
    /// Verified AMM factory / singleton addresses for Tier-1 log recognition.
    pub known_factories: HashSet<Address>,
    /// Pre-compiled O(1) per-address watch bitmask (`WATCH_*` flags).
    addr_flags: HashMap<Address, u16>,
    /// Snapshot of set lengths at the last [`Self::rebuild_addr_flags`] synchronization so direct
    /// mutations to public fields fall back safely without ever returning stale answers.
    addr_flags_lens: [usize; 9],
}

impl ExtractionWatchSets {
    /// Initializes chain-scoped watch sets pre-populated with canonical EIP-1153 singletons,
    /// `HpmPostConditionGuardV2`, and all verified `AMM_VENUES` factories on `chain`.
    #[must_use]
    pub fn for_chain(chain: Chain) -> Self {
        let mut sets = Self::default();
        sets.transient_singletons.insert(BALANCER_V3_VAULT);
        sets.transient_singletons
            .insert(HPM_POST_CONDITION_GUARD_V2_ADDRESS);
        for venue in AMM_VENUES {
            if venue.chain == chain {
                sets.known_factories.insert(venue.factory_or_vault);
                if matches!(
                    venue.singleton_group,
                    SINGLETON_GROUP_UNIV4
                        | SINGLETON_GROUP_BALANCER_V3_TAG
                        | SINGLETON_GROUP_EKUBO
                        | SINGLETON_GROUP_PANCAKE_INFINITY
                ) {
                    sets.transient_singletons.insert(venue.factory_or_vault);
                }
            }
        }
        sets.rebuild_addr_flags();
        sets
    }

    #[inline]
    fn current_set_lens(&self) -> [usize; 9] {
        [
            self.watched_pools.len(),
            self.transient_singletons.len(),
            self.watched_protocols_and_proxies.len(),
            self.watched_beacons.len(),
            self.watched_unitrollers.len(),
            self.watched_oracles.len(),
            self.watched_bridges.len(),
            self.watched_custody_accounts.len(),
            self.watched_morpho_singletons.len(),
        ]
    }

    /// Rebuilds the pre-compiled single-probe `addr_flags` bitmask table from the underlying
    /// typed watch sets.
    pub fn rebuild_addr_flags(&mut self) {
        let total = self
            .watched_pools
            .len()
            .saturating_add(self.transient_singletons.len())
            .saturating_add(self.watched_protocols_and_proxies.len())
            .saturating_add(self.watched_beacons.len())
            .saturating_add(self.watched_unitrollers.len())
            .saturating_add(self.watched_oracles.len())
            .saturating_add(self.watched_bridges.len())
            .saturating_add(self.watched_custody_accounts.len())
            .saturating_add(self.watched_morpho_singletons.len());
        self.addr_flags.clear();
        self.addr_flags.reserve(total);
        for &a in &self.watched_pools {
            *self.addr_flags.entry(a).or_insert(0) |= WATCH_POOL;
        }
        for &a in &self.transient_singletons {
            *self.addr_flags.entry(a).or_insert(0) |= WATCH_SINGLETON;
        }
        for &a in &self.watched_protocols_and_proxies {
            *self.addr_flags.entry(a).or_insert(0) |= WATCH_PROTOCOL_OR_PROXY;
        }
        for &a in self.watched_beacons.keys() {
            *self.addr_flags.entry(a).or_insert(0) |= WATCH_BEACON;
        }
        for &a in &self.watched_unitrollers {
            *self.addr_flags.entry(a).or_insert(0) |= WATCH_UNITROLLER;
        }
        for &a in &self.watched_oracles {
            *self.addr_flags.entry(a).or_insert(0) |= WATCH_ORACLE;
        }
        for &a in &self.watched_bridges {
            *self.addr_flags.entry(a).or_insert(0) |= WATCH_BRIDGE;
        }
        for &a in &self.watched_custody_accounts {
            *self.addr_flags.entry(a).or_insert(0) |= WATCH_CUSTODY;
        }
        for &a in &self.watched_morpho_singletons {
            *self.addr_flags.entry(a).or_insert(0) |= WATCH_MORPHO_SINGLETON;
        }
        self.addr_flags_lens = self.current_set_lens();
    }

    /// Inserts a watched pool and keeps the O(1) bitmask index synchronized.
    pub fn watch_pool(&mut self, addr: Address) {
        let was_synced = self.addr_flags_lens == self.current_set_lens();
        self.watched_pools.insert(addr);
        if was_synced {
            *self.addr_flags.entry(addr).or_insert(0) |= WATCH_POOL;
            self.addr_flags_lens = self.current_set_lens();
        }
    }

    /// Inserts a watched Morpho Blue singleton contract and keeps the O(1) bitmask index
    /// synchronized.
    pub fn watch_morpho_singleton(&mut self, addr: Address) {
        let was_synced = self.addr_flags_lens == self.current_set_lens();
        self.watched_morpho_singletons.insert(addr);
        if was_synced {
            *self.addr_flags.entry(addr).or_insert(0) |= WATCH_MORPHO_SINGLETON;
            self.addr_flags_lens = self.current_set_lens();
        }
    }

    #[inline]
    fn sync_flag_insert(&mut self, addr: Address, bit: u16) {
        *self.addr_flags.entry(addr).or_insert(0) |= bit;
        self.addr_flags_lens = self.current_set_lens();
    }

    #[inline]
    fn sync_flag_remove(&mut self, addr: Address, bit: u16) {
        if let Some(entry) = self.addr_flags.get_mut(&addr) {
            *entry &= !bit;
            if *entry == 0 {
                self.addr_flags.remove(&addr);
            }
        }
        self.addr_flags_lens = self.current_set_lens();
    }

    /// Inserts a watched pool in O(1), returning `true` iff newly inserted, while keeping
    /// `addr_flags` synchronized without an O(N) rebuild.
    pub(crate) fn insert_watched_pool(&mut self, addr: Address) -> bool {
        let was_synced = self.addr_flags_lens == self.current_set_lens();
        let inserted = self.watched_pools.insert(addr);
        if inserted && was_synced {
            self.sync_flag_insert(addr, WATCH_POOL);
        }
        inserted
    }

    /// Inserts a watched EIP-1153 transient singleton in O(1), returning `true` iff newly inserted.
    pub(crate) fn insert_transient_singleton(&mut self, addr: Address) -> bool {
        let was_synced = self.addr_flags_lens == self.current_set_lens();
        let inserted = self.transient_singletons.insert(addr);
        if inserted && was_synced {
            self.sync_flag_insert(addr, WATCH_SINGLETON);
        }
        inserted
    }

    /// Inserts a watched bridge contract in O(1), returning `true` iff newly inserted.
    pub(crate) fn insert_watched_bridge(&mut self, addr: Address) -> bool {
        let was_synced = self.addr_flags_lens == self.current_set_lens();
        let inserted = self.watched_bridges.insert(addr);
        if inserted && was_synced {
            self.sync_flag_insert(addr, WATCH_BRIDGE);
        }
        inserted
    }

    /// Inserts a watched protocol or proxy contract in O(1), returning `true` iff newly inserted.
    pub(crate) fn insert_watched_protocol_or_proxy(&mut self, addr: Address) -> bool {
        let was_synced = self.addr_flags_lens == self.current_set_lens();
        let inserted = self.watched_protocols_and_proxies.insert(addr);
        if inserted && was_synced {
            self.sync_flag_insert(addr, WATCH_PROTOCOL_OR_PROXY);
        }
        inserted
    }

    /// Inserts a watched oracle contract in O(1), returning `true` iff newly inserted.
    pub(crate) fn insert_watched_oracle(&mut self, addr: Address) -> bool {
        let was_synced = self.addr_flags_lens == self.current_set_lens();
        let inserted = self.watched_oracles.insert(addr);
        if inserted && was_synced {
            self.sync_flag_insert(addr, WATCH_ORACLE);
        }
        inserted
    }

    /// Removes a watched pool in O(1) while keeping `addr_flags` synchronized.
    pub(crate) fn remove_watched_pool(&mut self, addr: Address) {
        let was_synced = self.addr_flags_lens == self.current_set_lens();
        if self.watched_pools.remove(&addr) && was_synced {
            self.sync_flag_remove(addr, WATCH_POOL);
        }
    }

    /// Removes a watched EIP-1153 transient singleton in O(1) while keeping `addr_flags` synchronized.
    pub(crate) fn remove_transient_singleton(&mut self, addr: Address) {
        let was_synced = self.addr_flags_lens == self.current_set_lens();
        if self.transient_singletons.remove(&addr) && was_synced {
            self.sync_flag_remove(addr, WATCH_SINGLETON);
        }
    }

    /// Removes a watched bridge contract in O(1) while keeping `addr_flags` synchronized.
    pub(crate) fn remove_watched_bridge(&mut self, addr: Address) {
        let was_synced = self.addr_flags_lens == self.current_set_lens();
        if self.watched_bridges.remove(&addr) && was_synced {
            self.sync_flag_remove(addr, WATCH_BRIDGE);
        }
    }

    /// Removes a watched protocol or proxy contract in O(1) while keeping `addr_flags` synchronized.
    pub(crate) fn remove_watched_protocol_or_proxy(&mut self, addr: Address) {
        let was_synced = self.addr_flags_lens == self.current_set_lens();
        if self.watched_protocols_and_proxies.remove(&addr) && was_synced {
            self.sync_flag_remove(addr, WATCH_PROTOCOL_OR_PROXY);
        }
    }

    /// Removes a watched oracle contract in O(1) while keeping `addr_flags` synchronized.
    pub(crate) fn remove_watched_oracle(&mut self, addr: Address) {
        let was_synced = self.addr_flags_lens == self.current_set_lens();
        if self.watched_oracles.remove(&addr) && was_synced {
            self.sync_flag_remove(addr, WATCH_ORACLE);
        }
    }

    /// Merges a [`SentinelWatchlistSync`] update from `ExEx` #1 (`hpm-exex-sentinel`).
    pub fn apply_watchlist_sync(&mut self, sync: &SentinelWatchlistSync) {
        let was_synced = self.addr_flags_lens == self.current_set_lens();
        for addr in &sync.watched_pools {
            let a = addr.to_address();
            self.watched_pools.insert(a);
            if was_synced {
                *self.addr_flags.entry(a).or_insert(0) |= WATCH_POOL;
            }
        }
        for addr in &sync.watched_protocols_and_proxies {
            let a = addr.to_address();
            self.watched_protocols_and_proxies.insert(a);
            if was_synced {
                *self.addr_flags.entry(a).or_insert(0) |= WATCH_PROTOCOL_OR_PROXY;
            }
        }
        for addr in &sync.watched_oracles {
            let a = addr.to_address();
            self.watched_oracles.insert(a);
            if was_synced {
                *self.addr_flags.entry(a).or_insert(0) |= WATCH_ORACLE;
            }
        }
        for addr in &sync.watched_bridges {
            let a = addr.to_address();
            self.watched_bridges.insert(a);
            if was_synced {
                *self.addr_flags.entry(a).or_insert(0) |= WATCH_BRIDGE;
            }
        }
        for addr in &sync.watched_custody_accounts {
            let a = addr.to_address();
            self.watched_custody_accounts.insert(a);
            if was_synced {
                *self.addr_flags.entry(a).or_insert(0) |= WATCH_CUSTODY;
            }
        }
        if was_synced {
            self.addr_flags_lens = self.current_set_lens();
        } else {
            self.rebuild_addr_flags();
        }
    }

    /// Returns the `WATCH_*` bitmask for `addr` in a single O(1) hash probe when synchronized,
    /// falling back transparently to set lookups if public fields were mutated directly.
    #[must_use]
    #[inline]
    pub fn flags_for(&self, addr: Address) -> u16 {
        if self.addr_flags_lens == self.current_set_lens() {
            return self.addr_flags.get(&addr).copied().unwrap_or(0);
        }
        let mut flags: u16 = 0;
        if !self.watched_pools.is_empty() && self.watched_pools.contains(&addr) {
            flags |= WATCH_POOL;
        }
        if !self.transient_singletons.is_empty() && self.transient_singletons.contains(&addr) {
            flags |= WATCH_SINGLETON;
        }
        if !self.watched_protocols_and_proxies.is_empty()
            && self.watched_protocols_and_proxies.contains(&addr)
        {
            flags |= WATCH_PROTOCOL_OR_PROXY;
        }
        if !self.watched_beacons.is_empty() && self.watched_beacons.contains_key(&addr) {
            flags |= WATCH_BEACON;
        }
        if !self.watched_unitrollers.is_empty() && self.watched_unitrollers.contains(&addr) {
            flags |= WATCH_UNITROLLER;
        }
        if !self.watched_oracles.is_empty() && self.watched_oracles.contains(&addr) {
            flags |= WATCH_ORACLE;
        }
        if !self.watched_bridges.is_empty() && self.watched_bridges.contains(&addr) {
            flags |= WATCH_BRIDGE;
        }
        if !self.watched_custody_accounts.is_empty()
            && self.watched_custody_accounts.contains(&addr)
        {
            flags |= WATCH_CUSTODY;
        }
        if !self.watched_morpho_singletons.is_empty()
            && self.watched_morpho_singletons.contains(&addr)
        {
            flags |= WATCH_MORPHO_SINGLETON;
        }
        flags
    }

    /// Returns `true` iff `addr` belongs to any watched security or indexing surface.
    #[must_use]
    #[inline]
    pub fn is_any_watched(&self, addr: Address) -> bool {
        (self.flags_for(addr) & WATCH_ANY_SECURITY_MASK) != 0
    }
}

const DEDUP_TX_HASH_THRESHOLD: usize = 8;

#[derive(Default)]
struct DedupTxIndices {
    list: SmallVec<[u32; 4]>,
    max_tx: u32,
    overflow_seen: Option<HashSet<u32>>,
}

impl DedupTxIndices {
    fn insert(&mut self, tx_index: u32) {
        if self.list.is_empty() {
            self.list.push(tx_index);
            self.max_tx = tx_index;
            return;
        }
        if tx_index == self.max_tx {
            return;
        }
        if tx_index > self.max_tx {
            self.list.push(tx_index);
            self.max_tx = tx_index;
            if let Some(seen) = self.overflow_seen.as_mut() {
                seen.insert(tx_index);
            }
            return;
        }
        if let Some(seen) = self.overflow_seen.as_mut() {
            if seen.insert(tx_index) {
                self.list.push(tx_index);
            }
            return;
        }
        if self.list.len() >= DEDUP_TX_HASH_THRESHOLD {
            let mut seen = HashSet::with_capacity(self.list.len().saturating_add(1));
            for &existing in &self.list {
                seen.insert(existing);
            }
            if seen.insert(tx_index) {
                self.list.push(tx_index);
            }
            self.overflow_seen = Some(seen);
        } else if !self.list.contains(&tx_index) {
            self.list.push(tx_index);
        }
    }

    fn len(&self) -> usize {
        self.list.len()
    }

    fn as_slice(&self) -> &[u32] {
        self.list.as_slice()
    }
}

/// Static-dispatch lazy provider for cumulative prior-block [`CoWStateDelta`] overlays during
/// Channel-3 selective EVM replay (`extract_block_with_lazy_overlay`).
pub(crate) trait PriorOverlayProvider {
    fn materialize_prior_overlay(&mut self) -> Option<&CoWStateDelta>;
}

impl PriorOverlayProvider for Option<&CoWStateDelta> {
    #[inline]
    fn materialize_prior_overlay(&mut self) -> Option<&CoWStateDelta> {
        *self
    }
}

const SINGLETON_GROUP_BALANCER_V3_TAG: u16 =
    hpm_protocols::amm_registry::SINGLETON_GROUP_BALANCER_V3;

/// Complete 3-channel extraction result for one canonical block.
#[derive(Clone, Debug, Default)]
pub struct BlockExtractionResult {
    /// Classified Channel-1 receipt logs across arbitrary call depth.
    pub ch1_signals: Vec<Channel1Signal>,
    /// Consolidated Channel-2 `BundleState` account, storage, proxy, and bytecode signals.
    pub ch2: Channel2Signal,
    /// Scheduled Channel-3 candidate transactions after priority ordering and cap trimming.
    pub ch3_admitted: Vec<Channel3Candidate>,
    /// Executed Channel-3 selective `evm2` `HpmInspector` traces.
    pub ch3_traces: Vec<Channel3TraceResult>,
    /// Number of lower-priority Channel-3 candidates shed by budget caps (`W9251`).
    pub ch3_trimmed_count: usize,
    /// Non-blocking warnings emitted during extraction (`W9251`).
    pub warnings: Vec<ExExIndexerWarning>,
    /// High-priority `lane_id = 0` risk signals detected directly during extraction (silent proxy
    /// upgrades, beacon mutations, `SELFDESTRUCT` deployments, unexpected EIP-7702 delegations).
    pub risk_signals: Vec<ProtocolRiskSignal>,
}

/// Minimal per-transaction metadata required to compute the exact Channel-3 replay prefix
/// (`0..=max_tx_index`) without eagerly EIP-2718-encoding every transaction in a block
/// (`SPEC-15 §2.1`, `D1-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ch3TxMeta {
    /// Canonical zero-based transaction index within the block.
    pub tx_index: u32,
    /// Recovered transaction sender (`tx.origin`).
    pub sender: Address,
    /// Call destination (`None` for contract creation).
    pub to: Option<Address>,
    /// Whether the transaction receipt succeeded (`true`) or reverted (`false`).
    pub succeeded: bool,
}

/// Maximum entries retained in the per-extractor bytecode-effects cache before reset.
const MAX_BYTECODE_EFFECTS_CACHE_ENTRIES: usize = 16_384;

/// OP Stack / Base system predeploy addresses whose state or balance may be touched implicitly by
/// block-start deposits or per-tx fee settlement.
const OP_SEQUENCER_FEE_VAULT: Address = address!("4200000000000000000000000000000000000011");
const OP_L1_BLOCK_PREDEPLOY: Address = address!("4200000000000000000000000000000000000015");
const OP_BASE_FEE_VAULT: Address = address!("4200000000000000000000000000000000000019");
const OP_L1_FEE_VAULT: Address = address!("420000000000000000000000000000000000001a");
const OP_OPERATOR_FEE_VAULT: Address = address!("420000000000000000000000000000000000001b");

/// Static external-interaction capability bitflags for a contract's runtime bytecode.
const BYTECODE_CAN_WRITE_EXTERNAL: u8 = 1 << 0;
const BYTECODE_CAN_READ_EXTERNAL: u8 = 1 << 1;
const BYTECODE_IS_EIP7702: u8 = 1 << 2;

/// Static external-interaction capability summary for a contract's runtime bytecode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BytecodeEffects {
    flags: u8,
    /// Fixed implementation address if runtime code is an EIP-1167 minimal clone.
    eip1167_target: Option<Address>,
}

impl BytecodeEffects {
    #[inline]
    const fn can_write_external(self) -> bool {
        (self.flags & BYTECODE_CAN_WRITE_EXTERNAL) != 0
    }

    #[inline]
    const fn can_read_external(self) -> bool {
        (self.flags & BYTECODE_CAN_READ_EXTERNAL) != 0
    }

    #[inline]
    const fn is_eip7702(self) -> bool {
        (self.flags & BYTECODE_IS_EIP7702) != 0
    }
}

/// Provably-sound write-footprint classification for one Channel-3 predecessor transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PredecessorClass {
    /// Guaranteed by EVM rules to mutate only `sender` and optionally `dest` (plus coinbase / L2
    /// fee vaults). `can_read_external` is `true` iff this tx could read external state if
    /// retained inside a dependency closure.
    Bounded {
        sender: Address,
        dest: Option<Address>,
        can_read_external: bool,
    },
    /// Conservative fallback: may mutate arbitrary contracts, deploy code, update EIP-7702
    /// delegations, or execute an OP Stack `0x7e` deposit.
    UnknownExternal,
}

#[derive(Debug, Default)]
struct SwappableCh3State {
    active: RwLock<Option<CanonicalStateReader>>,
}

impl SwappableCh3State {
    fn set(&self, reader: CanonicalStateReader) {
        *self.active.write() = Some(reader);
    }

    fn clear(&self) {
        *self.active.write() = None;
    }
}

impl SimStateRead for SwappableCh3State {
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        let guard = self.active.read();
        let Some(reader) = guard.as_ref() else {
            return Err(SimError::MissingWitness {
                key: format!("ch3 warm state unset for account {address}"),
            });
        };
        reader.basic_account(address)
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        let guard = self.active.read();
        let Some(reader) = guard.as_ref() else {
            return Err(SimError::MissingWitness {
                key: format!("ch3 warm state unset for code {code_hash}"),
            });
        };
        reader.code_by_hash(code_hash)
    }

    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        let guard = self.active.read();
        let Some(reader) = guard.as_ref() else {
            return Err(SimError::MissingWitness {
                key: format!("ch3 warm state unset for storage {address}:{slot}"),
            });
        };
        reader.storage_at(address, slot)
    }

    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        let guard = self.active.read();
        let Some(reader) = guard.as_ref() else {
            return Err(SimError::MissingWitness {
                key: format!("ch3 warm state unset for block_hash {number}"),
            });
        };
        reader.block_hash(number)
    }
}

#[derive(Debug)]
struct WarmCh3Session {
    state: Arc<SwappableCh3State>,
    session: Evm2ReplaySession<'static, SwappableCh3State>,
}

thread_local! {
    /// Per-thread warm `Evm2ReplaySession` cache keeping `!Send` `evm2` internals off
    /// [`WarmCh3SessionPool`] so [`ThreeChannelExtractor`] and [`crate::ExExIndexerEngine`] remain
    /// `Send` for Reth `install_exex` (`Future: Send + 'static`) hosts while retaining warm
    /// `InterpreterPool`, `StoragePool`, and `cache.contracts` reuse across blocks.
    static TLS_WARM_CH3_SESSION: std::cell::RefCell<Option<WarmCh3Session>> =
        const { std::cell::RefCell::new(None) };
}

#[derive(Debug, Default)]
struct WarmCh3Runtime {
    bytecode_effects: HashMap<B256, BytecodeEffects>,
}

/// Reusable warm Channel-3 replay pool retaining `evm2`'s `InterpreterPool`, `StoragePool`,
/// `cache.contracts` (thread-locally), and content-addressed bytecode-effects cache across blocks.
#[derive(Debug)]
struct WarmCh3SessionPool {
    runtime: Mutex<WarmCh3Runtime>,
}

impl WarmCh3SessionPool {
    fn new() -> Self {
        Self {
            runtime: Mutex::new(WarmCh3Runtime::default()),
        }
    }
}

impl Clone for WarmCh3SessionPool {
    fn clone(&self) -> Self {
        Self::new()
    }
}

/// RAII lease binding `base_state` into the warm `Evm2ReplaySession` for one block extraction and
/// strictly clearing overlays + dropping the `CanonicalStateReader` handle on exit (`TMPO19-24`).
struct ActiveCh3Lease<'a> {
    guard: parking_lot::MutexGuard<'a, WarmCh3Runtime>,
    warm: Option<WarmCh3Session>,
}

impl<'a> ActiveCh3Lease<'a> {
    fn acquire(
        pool: &'a WarmCh3SessionPool,
        chain_sim: ChainSimulator,
        base_state: &CanonicalStateReader,
        prior_overlay: Option<&CoWStateDelta>,
    ) -> Self {
        let guard = pool.runtime.lock();
        let taken = TLS_WARM_CH3_SESSION
            .try_with(|cell| cell.try_borrow_mut().ok().and_then(|mut slot| slot.take()))
            .ok()
            .flatten();
        let warm = if let Some(mut warm) = taken {
            let same_env = warm.session.chain_sim().same_execution_env(&chain_sim);
            warm.state.set(base_state.share());
            warm.session.reset_for_chain_sim(chain_sim);
            if same_env {
                // Flush mutable account/storage/blockhash caches while preserving warm
                // InterpreterPool, StoragePool, TxRegistry, Precompiles, and `cache.contracts`
                // so a different CanonicalStateReader on the same block header never sees stale
                // reads (`TMPO19-24`).
                warm.session.invalidate_cached_reads();
            }
            if let Some(overlay) = prior_overlay {
                warm.session.apply_overlay_delta(overlay);
            }
            warm
        } else {
            let state = Arc::new(SwappableCh3State::default());
            state.set(base_state.share());
            let mut session = Evm2ReplaySession::new_owned(chain_sim, Arc::clone(&state));
            if let Some(overlay) = prior_overlay {
                session.apply_overlay_delta(overlay);
            }
            WarmCh3Session { state, session }
        };
        Self {
            guard,
            warm: Some(warm),
        }
    }

    fn split_mut(
        &mut self,
    ) -> (
        Option<&mut Evm2ReplaySession<'static, SwappableCh3State>>,
        &mut HashMap<B256, BytecodeEffects>,
    ) {
        (
            self.warm.as_mut().map(|w| &mut w.session),
            &mut self.guard.bytecode_effects,
        )
    }
}

impl Drop for ActiveCh3Lease<'_> {
    fn drop(&mut self) {
        if let Some(mut warm) = self.warm.take() {
            warm.session.clear_overlay();
            warm.state.clear();
            let _ = TLS_WARM_CH3_SESSION.try_with(|cell| {
                if let Ok(mut slot) = cell.try_borrow_mut() {
                    *slot = Some(warm);
                }
            });
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "precomputes all canonical Channel-1 topic classification entries in exact precedence order"
)]
fn canonical_topic_to_kind() -> &'static HashMap<B256, Channel1LogKind> {
    static TOPIC_TO_KIND: OnceLock<HashMap<B256, Channel1LogKind>> = OnceLock::new();
    TOPIC_TO_KIND.get_or_init(|| {
        // Insert strictly in descending precedence order using `entry().or_insert()` so a single
        // O(1) hash probe replaces 7 sequential HashSet checks.
        let mut topic_to_kind: HashMap<B256, Channel1LogKind> = HashMap::with_capacity(128);

        // 1. FactoryPoolCreation (highest precedence)
        for t in factory_creation_topic0s().into_iter().chain([
            APPROVE_TOPIC0,
            topic_sol::AddressModified::SIGNATURE_HASH,
            topic_sol::LBPairCreated::SIGNATURE_HASH,
            topic_sol::TwocryptoPoolDeployed::SIGNATURE_HASH,
            topic_sol::TricryptoPoolDeployed::SIGNATURE_HASH,
            topic_sol::DexDeployed::SIGNATURE_HASH,
            topic_sol::PoolInit::SIGNATURE_HASH,
            topic_sol::EkuboPoolInitialized::SIGNATURE_HASH,
        ]) {
            topic_to_kind
                .entry(t)
                .or_insert(Channel1LogKind::FactoryPoolCreation);
        }

        // 2. DiamondCut
        topic_to_kind
            .entry(diamond_cut_topic())
            .or_insert(Channel1LogKind::DiamondCut);

        // 3. ProxyAdminEvent
        for t in [
            topic_sol::Upgraded::SIGNATURE_HASH,
            topic_sol::AdminChanged::SIGNATURE_HASH,
            topic_sol::BeaconUpgraded::SIGNATURE_HASH,
            topic_sol::NewImplementation::SIGNATURE_HASH,
            topic_sol::EnabledModule::SIGNATURE_HASH,
            topic_sol::DisabledModule::SIGNATURE_HASH,
            topic_sol::ChangedGuard::SIGNATURE_HASH,
            topic_sol::AddedOwner::SIGNATURE_HASH,
            topic_sol::RemovedOwner::SIGNATURE_HASH,
        ] {
            topic_to_kind
                .entry(t)
                .or_insert(Channel1LogKind::ProxyAdminEvent);
        }

        // 4. GovernanceOrTimelock
        for t in [
            topic_sol::CallScheduled::SIGNATURE_HASH,
            topic_sol::CallExecuted::SIGNATURE_HASH,
            topic_sol::Cancelled::SIGNATURE_HASH,
            topic_sol::MinDelayChange::SIGNATURE_HASH,
            topic_sol::QueueTransaction::SIGNATURE_HASH,
            topic_sol::ExecuteTransaction::SIGNATURE_HASH,
            topic_sol::CancelTransaction::SIGNATURE_HASH,
            topic_sol::RoleGranted::SIGNATURE_HASH,
            topic_sol::RoleRevoked::SIGNATURE_HASH,
            topic_sol::Paused::SIGNATURE_HASH,
            topic_sol::Unpaused::SIGNATURE_HASH,
        ] {
            topic_to_kind
                .entry(t)
                .or_insert(Channel1LogKind::GovernanceOrTimelock);
        }

        // 5. OracleUpdate
        for t in [
            topic_sol::AnswerUpdated::SIGNATURE_HASH,
            topic_sol::PriceFeedUpdate::SIGNATURE_HASH,
            topic_sol::OpPoked::SIGNATURE_HASH,
        ] {
            topic_to_kind
                .entry(t)
                .or_insert(Channel1LogKind::OracleUpdate);
        }

        // 6. BridgeEvent
        for t in hpm_bridge::across_fill_event_topics()
            .into_iter()
            .chain(hpm_bridge::across_refund_event_topics())
            .chain(hpm_bridge::ccip_execution_state_changed_topics())
            .chain(hpm_bridge::everclear_fill_event_topics())
            .chain(hpm_bridge::op_bridge_finalized_topics())
            .chain(hpm_bridge::relay_solver_call_executed_topics())
            .chain([
                hpm_bridge::cctp_message_received_topic(),
                hpm_bridge::cctp_mint_and_withdraw_topic(),
                hpm_bridge::everclear_settled_topic(),
                hpm_bridge::hyperlane_process_id_topic(),
                hpm_bridge::hyperlane_received_transfer_topic(),
                hpm_bridge::op_relayed_message_topic(),
                hpm_bridge::relay_solver_native_transfer_topic(),
                hpm_bridge::stargate_oft_received_topic(),
                hpm_bridge::superchain_relay_erc20_topic(),
                hpm_bridge::superchain_relayed_message_topic(),
                topic_sol::FundsDeposited::SIGNATURE_HASH,
                topic_sol::V3FundsDeposited::SIGNATURE_HASH,
                topic_sol::MessageSent::SIGNATURE_HASH,
                topic_sol::DepositForBurn::SIGNATURE_HASH,
                topic_sol::OFTSent::SIGNATURE_HASH,
                topic_sol::DispatchId::SIGNATURE_HASH,
                topic_sol::SentTransferRemote::SIGNATURE_HASH,
                topic_sol::SendERC20::SIGNATURE_HASH,
                topic_sol::SentMessage::SIGNATURE_HASH,
                topic_sol::TransactionDeposited::SIGNATURE_HASH,
                topic_sol::MessagePassed::SIGNATURE_HASH,
                topic_sol::WithdrawalProven::SIGNATURE_HASH,
                topic_sol::WithdrawalFinalized::SIGNATURE_HASH,
                topic_sol::MessageDelivered::SIGNATURE_HASH,
                topic_sol::OutBoxTransactionExecuted::SIGNATURE_HASH,
                topic_sol::PausedDeposits::SIGNATURE_HASH,
                topic_sol::PausedFills::SIGNATURE_HASH,
                topic_sol::RootBundleDisputed::SIGNATURE_HASH,
                topic_sol::Cursed::SIGNATURE_HASH,
                topic_sol::Uncursed::SIGNATURE_HASH,
                topic_sol::IsmSet::SIGNATURE_HASH,
                topic_sol::PacketSent::SIGNATURE_HASH,
                topic_sol::PacketDelivered::SIGNATURE_HASH,
                topic_sol::LogMessagePublished::SIGNATURE_HASH,
                topic_sol::InboundQueued::SIGNATURE_HASH,
            ])
        {
            topic_to_kind
                .entry(t)
                .or_insert(Channel1LogKind::BridgeEvent);
        }

        // 7. LendingOrVaultOrStaking
        for t in [
            topic_sol::ReserveDataUpdated::SIGNATURE_HASH,
            topic_sol::GaugeCreated::SIGNATURE_HASH,
            topic_sol::GaugeKilled::SIGNATURE_HASH,
        ] {
            topic_to_kind
                .entry(t)
                .or_insert(Channel1LogKind::LendingOrVaultOrStaking);
        }

        // 8. AmmStateMutation
        for t in delta_sync_topic0s()
            .into_iter()
            .chain([topic_sol::Donate::SIGNATURE_HASH])
        {
            topic_to_kind
                .entry(t)
                .or_insert(Channel1LogKind::AmmStateMutation);
        }

        topic_to_kind
    })
}

#[inline]
fn classify_log_with_table(
    topic_to_kind: &HashMap<B256, Channel1LogKind>,
    topic0: B256,
    addr_flags: u16,
) -> Option<Channel1LogKind> {
    if let Some(&kind) = topic_to_kind.get(&topic0) {
        return Some(kind);
    }
    if (addr_flags & WATCH_BRIDGE) != 0 {
        return Some(Channel1LogKind::BridgeEvent);
    }
    if (addr_flags & WATCH_ANY_SECURITY_MASK) != 0 {
        return Some(Channel1LogKind::OtherWatched);
    }
    None
}

#[inline]
fn tx_meta_by_index(txs: &[Ch3TxMeta], tx_idx: u32) -> Option<&Ch3TxMeta> {
    if let Ok(pos) = usize::try_from(tx_idx)
        && let Some(tx) = txs.get(pos)
        && tx.tx_index == tx_idx
    {
        return Some(tx);
    }
    txs.iter().find(|tx| tx.tx_index == tx_idx)
}

/// Computes the exact inclusive maximum transaction index (`0..=max_tx_index`) needed for
/// bit-exact [`ThreeChannelExtractor`] Channel-3 replay (`SPEC-15 §2.1`, `D1-09`).
///
/// Mirrors [`ThreeChannelExtractor::extract_block_with_overlay`]'s exact 5-bucket priority
/// scheduler (`bucket0` `SilentWatchedStorageMutation`, `bucket1` `CustodyOrBridgeDeepWrapper`,
/// `bucket2` `IntraBlockWatchlistContention`, `bucket3` `TransientFlashAccounting`, `bucket4`
/// `UnknownDeepFactoryCreate`) without premature creation-bucket cutoffs:
/// - Returns `None` when zero Channel-3 candidates are admitted (callers encode **0** txs).
/// - Returns `Some(max_tx_index)` when at least one candidate is admitted; callers MUST encode the
///   complete prefix `0..=max_tx_index` (including non-admitted and reverted predecessors so
///   sequential `Evm2ReplaySession` state transitions match full-block encoding bit-for-bit) and
///   may leave transactions strictly after `max_tx_index` unencoded.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "mirrors all five ThreeChannelExtractor priority buckets identically without false negatives"
)]
pub fn channel3_replay_prefix_end(
    block_number: u64,
    txs: &[Ch3TxMeta],
    diff: &BundleDiffView,
    watch: &ExtractionWatchSets,
) -> Option<u32> {
    if txs.is_empty() {
        return None;
    }

    let topic_to_kind = canonical_topic_to_kind();
    let mut watched_logged_txs: HashMap<Address, DedupTxIndices> = HashMap::new();
    let mut factory_logged_txs: HashSet<u32> = HashSet::new();
    let mut bridge_logged_txs: HashSet<u32> = HashSet::new();
    let mut singleton_logged_txs: HashSet<u32> = HashSet::new();

    for log in &diff.receipt_logs {
        if log.block_number != block_number {
            continue;
        }
        let addr_flags = watch.flags_for(log.address);
        if (addr_flags & WATCH_ANY_SECURITY_MASK) != 0 {
            watched_logged_txs
                .entry(log.address)
                .or_default()
                .insert(log.tx_index);
        }
        let Some(&topic0) = log.topics.first() else {
            continue;
        };
        if let Some(kind) = classify_log_with_table(topic_to_kind, topic0, addr_flags) {
            if kind == Channel1LogKind::FactoryPoolCreation {
                factory_logged_txs.insert(log.tx_index);
            }
            if kind == Channel1LogKind::BridgeEvent {
                bridge_logged_txs.insert(log.tx_index);
            }
            if (addr_flags & WATCH_SINGLETON) != 0 {
                singleton_logged_txs.insert(log.tx_index);
            }
        }
    }

    let has_silent_watched_mutation = diff.storage_diffs.iter().any(|slot_diff| {
        slot_diff.prev_value != slot_diff.next_value
            && (watch.flags_for(slot_diff.address) & WATCH_ANY_SECURITY_MASK) != 0
            && (watched_logged_txs.is_empty()
                || !watched_logged_txs.contains_key(&slot_diff.address))
    });

    let mut seen_tx: HashSet<u32> = HashSet::new();
    let mut max_admitted: Option<u32> = None;

    // Trigger 0 (Highest Priority): SilentWatchedStorageMutation.
    // Mirrors `extract_block_with_overlay`: inserts every succeeded tx into `seen_tx` (leaving
    // buckets 1..=4 empty) and admits up to `MAX_CH3_TXS_PER_BLOCK` succeeded txs.
    if has_silent_watched_mutation {
        let mut bucket0_count: usize = 0;
        for tx in txs {
            if !tx.succeeded {
                continue;
            }
            if seen_tx.insert(tx.tx_index) {
                if bucket0_count < MAX_CH3_TXS_PER_BLOCK {
                    bucket0_count = bucket0_count.saturating_add(1);
                    max_admitted = Some(max_admitted.map_or(tx.tx_index, |m| m.max(tx.tx_index)));
                } else {
                    break;
                }
            }
        }
        return max_admitted;
    }

    // Trigger 1: CustodyOrBridgeDeepWrapper (scans ALL txs, cap MAX_CH3_PER_BUCKET).
    let mut bucket1_count: usize = 0;
    for tx in txs {
        if !tx.succeeded || seen_tx.contains(&tx.tx_index) {
            continue;
        }
        let sender_flags = watch.flags_for(tx.sender);
        let to_flags = tx.to.map_or(0, |to| watch.flags_for(to));
        let touches_custody = ((sender_flags | to_flags) & WATCH_CUSTODY) != 0;
        let touches_bridge =
            (to_flags & WATCH_BRIDGE) != 0 || bridge_logged_txs.contains(&tx.tx_index);
        if touches_custody || touches_bridge {
            seen_tx.insert(tx.tx_index);
            if bucket1_count < MAX_CH3_PER_BUCKET {
                bucket1_count = bucket1_count.saturating_add(1);
                max_admitted = Some(max_admitted.map_or(tx.tx_index, |m| m.max(tx.tx_index)));
            }
        }
    }

    // Trigger 2: IntraBlockWatchlistContention (>= 2 txs logging on same watched contract,
    // sorted ascending by tx_index and truncated to MAX_CH3_PER_BUCKET).
    let mut bucket2: Vec<u32> = Vec::new();
    for tx_indices in watched_logged_txs.values() {
        if tx_indices.len() >= 2 {
            for &tx_idx in tx_indices.as_slice() {
                if seen_tx.contains(&tx_idx) {
                    continue;
                }
                if let Some(tx) = tx_meta_by_index(txs, tx_idx)
                    && tx.succeeded
                {
                    seen_tx.insert(tx.tx_index);
                    bucket2.push(tx.tx_index);
                }
            }
        }
    }
    if bucket2.len() > 1 {
        bucket2.sort_unstable();
    }
    bucket2.truncate(MAX_CH3_PER_BUCKET);
    if let Some(&last_b2) = bucket2.last() {
        max_admitted = Some(max_admitted.map_or(last_b2, |m| m.max(last_b2)));
    }

    // Trigger 3: TransientFlashAccounting (EIP-1153 singletons, cap MAX_CH3_PER_BUCKET).
    let mut bucket3_count: usize = 0;
    for tx in txs {
        if !tx.succeeded || seen_tx.contains(&tx.tx_index) {
            continue;
        }
        let touches_singleton = tx
            .to
            .is_some_and(|to| (watch.flags_for(to) & WATCH_SINGLETON) != 0)
            || singleton_logged_txs.contains(&tx.tx_index);
        if touches_singleton {
            seen_tx.insert(tx.tx_index);
            if bucket3_count < MAX_CH3_PER_BUCKET {
                bucket3_count = bucket3_count.saturating_add(1);
                max_admitted = Some(max_admitted.map_or(tx.tx_index, |m| m.max(tx.tx_index)));
            }
        }
    }

    // Trigger 4: UnknownDeepFactoryCreate (non-empty contract created in Channel 2, excluding
    // `factory_logged_txs` and higher-priority `seen_tx`, cap MAX_CH3_PER_BUCKET).
    let has_created_contract = !diff.deployed_codes.is_empty()
        && diff.account_diffs.iter().any(|acct| {
            let is_creation = matches!(
                acct.status,
                AccountTransitionKind::Created | AccountTransitionKind::DestroyedChanged
            ) || (acct.status == AccountTransitionKind::Changed
                && acct.prev_codehash != acct.next_codehash);
            is_creation
                && acct.next_codehash != KECCAK256_EMPTY
                && !acct.next_codehash.is_zero()
                && diff
                    .deployed_codes
                    .iter()
                    .any(|d| d.codehash == acct.next_codehash && !d.bytecode.is_empty())
        });
    if has_created_contract {
        let mut bucket4_count: usize = 0;
        for tx in txs {
            if !tx.succeeded || seen_tx.contains(&tx.tx_index) {
                continue;
            }
            if !factory_logged_txs.contains(&tx.tx_index) && seen_tx.insert(tx.tx_index) {
                bucket4_count = bucket4_count.saturating_add(1);
                max_admitted = Some(max_admitted.map_or(tx.tx_index, |m| m.max(tx.tx_index)));
                if bucket4_count >= MAX_CH3_PER_BUCKET {
                    break;
                }
            }
        }
    }

    max_admitted
}

/// Returns `true` when `diff` may expand [`ExtractionWatchSets`] mid-batch.
///
/// Matches Tier-1 `FactoryPoolCreation` logs and Tier-2 newly created contracts that can cause
/// [`crate::UniversalDiscoveryEngine`] to admit watched entities before later blocks in the same
/// multi-block notification run.
#[must_use]
pub fn diff_may_expand_watch_sets(diff: &BundleDiffView) -> bool {
    if !diff.deployed_codes.is_empty() {
        return true;
    }
    let has_created_contract = diff.account_diffs.iter().any(|acct| {
        let is_creation = matches!(
            acct.status,
            AccountTransitionKind::Created | AccountTransitionKind::DestroyedChanged
        ) || (acct.status == AccountTransitionKind::Changed
            && acct.prev_codehash != acct.next_codehash);
        is_creation && acct.next_codehash != KECCAK256_EMPTY && !acct.next_codehash.is_zero()
    });
    if has_created_contract {
        return true;
    }
    let topic_to_kind = canonical_topic_to_kind();
    diff.receipt_logs.iter().any(|log| {
        log.topics.first().is_some_and(|topic0| {
            topic_to_kind.get(topic0) == Some(&Channel1LogKind::FactoryPoolCreation)
        })
    })
}

/// Reusable 3-channel signal extractor with a single pre-compiled `topic0 -> Channel1LogKind`
/// classification table and a warm reusable Channel-3 [`Evm2ReplaySession`] pool.
#[derive(Clone, Debug)]
pub struct ThreeChannelExtractor {
    chain: Chain,
    max_ch3_txs: usize,
    max_ch3_per_bucket: usize,
    max_ch3_time_budget_ms: u64,
    catchup_fast_mode: bool,
    topic_to_kind: &'static HashMap<B256, Channel1LogKind>,
    ch3_pool: WarmCh3SessionPool,
}

impl ThreeChannelExtractor {
    /// Creates a new [`ThreeChannelExtractor`] configured with chain-specific latency budgets
    /// (`5 ms` on 200 ms Base post-Denim; `15 ms` on Ethereum, Optimism, and Arbitrum One).
    #[must_use]
    pub fn new(chain: Chain) -> Self {
        let default_budget = if chain == Chain::Base {
            MAX_CH3_TIME_BUDGET_MS_BASE_DENIM
        } else {
            MAX_CH3_TIME_BUDGET_MS_STANDARD
        };

        Self {
            chain,
            max_ch3_txs: MAX_CH3_TXS_PER_BLOCK,
            max_ch3_per_bucket: MAX_CH3_PER_BUCKET,
            max_ch3_time_budget_ms: default_budget,
            catchup_fast_mode: false,
            topic_to_kind: canonical_topic_to_kind(),
            ch3_pool: WarmCh3SessionPool::new(),
        }
    }

    /// Overrides the maximum number of Channel-3 transactions replayed per block (clamped to
    /// `<= MAX_CH3_TXS_PER_BLOCK`).
    #[must_use]
    pub fn with_max_ch3_txs(mut self, cap: usize) -> Self {
        self.max_ch3_txs = cap.min(MAX_CH3_TXS_PER_BLOCK);
        self
    }

    /// Overrides the Channel-3 wall-clock millisecond cap per block.
    #[must_use]
    pub const fn with_time_budget_ms(mut self, budget_ms: u64) -> Self {
        self.max_ch3_time_budget_ms = budget_ms;
        self
    }

    /// Enables catch-up fast mode (`SPEC-15 §6.3`): retains only
    /// `SilentWatchedStorageMutation` triggers and sheds lower-priority Channel-3 work.
    pub const fn enable_catchup_fast_mode(&mut self) {
        self.catchup_fast_mode = true;
    }

    /// Disables catch-up fast mode, restoring full Channel-3 selective trigger admission.
    pub const fn disable_catchup_fast_mode(&mut self) {
        self.catchup_fast_mode = false;
    }

    /// Returns the configured maximum Channel-3 transactions per block.
    #[must_use]
    pub const fn max_ch3_txs(&self) -> usize {
        self.max_ch3_txs
    }

    /// Executes full 3-channel extraction for `frame` and `diff`.
    ///
    /// When `parent_state` is `Some`, admitted Channel-3 candidates with non-empty `raw_eip2718`
    /// bytes are replayed sequentially in canonical `tx_index` order via
    /// [`Evm2ReplaySession::execute_raw_eip2718_tx`] (`Commit` mode, `64 MiB` cap) so every
    /// transaction executes against its exact post-predecessor pre-state (`D1-09`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::SelectiveTraceRequiredTargetFailed`] (`E9202`) if constructing
    /// the local [`ChainSimulator`] or replaying a required `SilentWatchedStorageMutation` target
    /// fails.
    pub fn extract_block(
        &self,
        frame: &CanonicalBlockFrame,
        diff: &BundleDiffView,
        watch: &ExtractionWatchSets,
        parent_state: Option<&CanonicalStateReader>,
    ) -> Result<BlockExtractionResult, ExExIndexerError> {
        self.extract_block_with_overlay(frame, diff, watch, parent_state, None)
    }

    /// Executes full 3-channel extraction for `frame` and `diff`, layering an optional prior-block
    /// [`CoWStateDelta`] overlay over `parent_state` (used during multi-block commit batches so
    /// block `N+1` replays against block `N`'s post-state without reopening the database).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::SelectiveTraceRequiredTargetFailed`] (`E9202`) if constructing
    /// the local [`ChainSimulator`] or replaying a required `SilentWatchedStorageMutation` target
    /// fails.
    pub fn extract_block_with_overlay(
        &self,
        frame: &CanonicalBlockFrame,
        diff: &BundleDiffView,
        watch: &ExtractionWatchSets,
        parent_state: Option<&CanonicalStateReader>,
        prior_overlay: Option<&CoWStateDelta>,
    ) -> Result<BlockExtractionResult, ExExIndexerError> {
        let mut provider = prior_overlay;
        self.extract_block_with_lazy_overlay(frame, diff, watch, parent_state, &mut provider)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "linear 3-channel extraction pipeline (Ch1 logs -> Ch2 BundleState -> Ch3 priority scheduler & sequential replay)"
    )]
    pub(crate) fn extract_block_with_lazy_overlay<P: PriorOverlayProvider>(
        &self,
        frame: &CanonicalBlockFrame,
        diff: &BundleDiffView,
        watch: &ExtractionWatchSets,
        parent_state: Option<&CanonicalStateReader>,
        prior_overlay_provider: &mut P,
    ) -> Result<BlockExtractionResult, ExExIndexerError> {
        let mut out = BlockExtractionResult::default();
        let chain_id = self.chain.chain_id().0;
        let block_number = frame.header.number;
        let block_hash_bytes = B256Bytes::from(frame.header.hash);

        // === Channel 1: Committed Receipt Event Logs (arbitrary depth, zero re-exec) ===
        let mut watched_logged_txs: HashMap<Address, DedupTxIndices> = HashMap::new();
        let mut factory_logged_txs: HashSet<u32> = HashSet::new();
        let mut bridge_logged_txs: HashSet<u32> = HashSet::new();
        let mut singleton_logged_txs: HashSet<u32> = HashSet::new();

        for (idx, log) in diff.receipt_logs.iter().enumerate() {
            if log.block_number != block_number {
                continue;
            }
            let addr_flags = watch.flags_for(log.address);
            if (addr_flags & WATCH_ANY_SECURITY_MASK) != 0 {
                watched_logged_txs
                    .entry(log.address)
                    .or_default()
                    .insert(log.tx_index);
            }

            let Some(&topic0) = log.topics.first() else {
                continue;
            };
            let kind = self.classify_log_with_flags(topic0, addr_flags);
            if let Some(kind) = kind {
                if kind == Channel1LogKind::FactoryPoolCreation {
                    factory_logged_txs.insert(log.tx_index);
                }
                if kind == Channel1LogKind::BridgeEvent {
                    bridge_logged_txs.insert(log.tx_index);
                }
                if (addr_flags & WATCH_SINGLETON) != 0 {
                    singleton_logged_txs.insert(log.tx_index);
                }
                out.ch1_signals.push(Channel1Signal {
                    receipt_log_idx: idx,
                    block_number: log.block_number,
                    tx_index: log.tx_index,
                    tx_hash: log.tx_hash,
                    log_index: log.log_index,
                    address: log.address,
                    topic0,
                    kind,
                });
            }
        }

        // === Channel 2: BundleState Account, Storage & Bytecode Diffs (zero re-exec) ===
        if !diff.deployed_codes.is_empty() {
            out.ch2
                .deployed_code_by_hash
                .reserve(diff.deployed_codes.len());
            for deployed in &diff.deployed_codes {
                out.ch2
                    .deployed_code_by_hash
                    .insert(deployed.codehash, Bytes::clone(&deployed.bytecode));
            }
        }

        // Any in-block receipt (even LOG0) defeats silence. Only classified signals
        // can identify the transaction, and a silent address has none of those.
        let storage_count = diff.storage_diffs.len();
        let max_queries = storage_count.saturating_add(diff.account_diffs.len());
        let mut receipt_for = first_by_address(&diff.receipt_logs, storage_count, |log| {
            (log.block_number == block_number).then_some(log.address)
        });
        let mut signal_for =
            first_by_address(&out.ch1_signals, max_queries, |sig| Some(sig.address));
        let mut transaction_to = first_by_address(&frame.transactions, max_queries, |tx| tx.to);
        let mut attribute_tx = |addr: Address, silent: bool| {
            if !silent && let Some(sig) = signal_for(addr) {
                return (sig.tx_hash, sig.tx_index);
            }
            transaction_to(addr)
                .or_else(|| frame.transactions.first())
                .map_or((B256::ZERO, 0), |tx| (tx.tx_hash, tx.tx_index))
        };

        for slot_diff in &diff.storage_diffs {
            if slot_diff.prev_value == slot_diff.next_value {
                continue;
            }
            let addr_flags = watch.flags_for(slot_diff.address);
            if (addr_flags & WATCH_MORPHO_SINGLETON) != 0 {
                out.ch2
                    .storage_by_address
                    .entry(slot_diff.address)
                    .or_default()
                    .push(*slot_diff);
            }

            let is_watched = (addr_flags & WATCH_ANY_SECURITY_MASK) != 0;
            if is_watched
                && (watched_logged_txs.is_empty()
                    || !watched_logged_txs.contains_key(&slot_diff.address))
                && out.ch2.silent_watched_mutations.last() != Some(&slot_diff.address)
            {
                out.ch2.silent_watched_mutations.push(slot_diff.address);
            }

            // Fast-reject ordinary low storage slots (0..2^192) before comparing against the
            // keccak256-derived EIP-1967 / Safe slots. Safe mastercopy (slot 0) and
            // Compound/Moonwell Unitroller implementation (slot 2) are low slots.
            let slot_high_limb = slot_diff.slot.as_limbs()[3];
            let proxy_kind = if slot_high_limb == 0 {
                if (addr_flags & WATCH_CUSTODY) != 0 && slot_diff.slot == SAFE_MASTERCOPY_SLOT_U256
                {
                    Some(ProxySlotMutationKind::SafeMasterCopy)
                } else if (addr_flags & WATCH_UNITROLLER) != 0
                    && slot_diff.slot == UNITROLLER_IMPL_SLOT_U256
                {
                    Some(ProxySlotMutationKind::CompoundUnitrollerImpl)
                } else {
                    None
                }
            } else if slot_diff.slot == EIP1967_IMPL_SLOT_U256 {
                Some(ProxySlotMutationKind::Eip1967Impl)
            } else if slot_diff.slot == EIP1967_ADMIN_SLOT_U256 {
                Some(ProxySlotMutationKind::Eip1967Admin)
            } else if slot_diff.slot == EIP1967_BEACON_SLOT_U256 {
                Some(ProxySlotMutationKind::Eip1967Beacon)
            } else if slot_diff.slot == SAFE_GUARD_SLOT_U256 {
                Some(ProxySlotMutationKind::SafeGuard)
            } else if slot_diff.slot == SAFE_FALLBACK_SLOT_U256 {
                Some(ProxySlotMutationKind::SafeFallbackHandler)
            } else {
                None
            };

            if let Some(kind) = proxy_kind {
                let silent = if is_watched {
                    watched_logged_txs.is_empty()
                        || !watched_logged_txs.contains_key(&slot_diff.address)
                } else {
                    receipt_for(slot_diff.address).is_none()
                };
                let old_target = u256_low_address(slot_diff.prev_value);
                let new_target = u256_low_address(slot_diff.next_value);
                let mutation = ProxySlotMutation {
                    address: slot_diff.address,
                    kind,
                    slot: slot_diff.slot,
                    old_target,
                    new_target,
                    silent_without_logs: silent,
                };
                out.ch2.proxy_slot_mutations.push(mutation);

                let (tx_hash, tx_index) = attribute_tx(slot_diff.address, silent);
                out.risk_signals.push(ProtocolRiskSignal {
                    chain_id,
                    block_number,
                    block_hash: block_hash_bytes,
                    tx_hash: B256Bytes::from(tx_hash),
                    tx_index,
                    severity: RiskSeverity::Critical,
                    kind: ProtocolRiskKind::ProxyImplementationChanged {
                        contract: AddressBytes::from(slot_diff.address),
                        proxy_kind: kind.as_u8(),
                        old_impl: AddressBytes::from(old_target),
                        new_impl: AddressBytes::from(new_target),
                        old_codehash: B256Bytes::default(),
                        new_codehash: B256Bytes::default(),
                    },
                });
            } else if (addr_flags & WATCH_BEACON) != 0
                && let Some(&affected_proxies_count) = watch.watched_beacons.get(&slot_diff.address)
            {
                let old_impl = u256_low_address(slot_diff.prev_value);
                let new_impl = u256_low_address(slot_diff.next_value);
                let (tx_hash, tx_index) = attribute_tx(slot_diff.address, false);
                out.risk_signals.push(ProtocolRiskSignal {
                    chain_id,
                    block_number,
                    block_hash: block_hash_bytes,
                    tx_hash: B256Bytes::from(tx_hash),
                    tx_index,
                    severity: RiskSeverity::Critical,
                    kind: ProtocolRiskKind::BeaconImplementationChanged {
                        beacon: AddressBytes::from(slot_diff.address),
                        affected_proxies_count,
                        old_impl: AddressBytes::from(old_impl),
                        new_impl: AddressBytes::from(new_impl),
                    },
                });
            }
        }

        // Account lifecycle, CREATE/CREATE2, SELFDESTRUCT, EIP-7702, Base B20
        for acct in &diff.account_diffs {
            match acct.status {
                AccountTransitionKind::Destroyed | AccountTransitionKind::DestroyedAgain => {
                    out.ch2.destroyed_accounts.push(acct.address);
                    if watch.is_any_watched(acct.address) {
                        let (tx_hash, tx_index) = attribute_tx(acct.address, false);
                        out.risk_signals.push(ProtocolRiskSignal {
                            chain_id,
                            block_number,
                            block_hash: block_hash_bytes,
                            tx_hash: B256Bytes::from(tx_hash),
                            tx_index,
                            severity: RiskSeverity::Critical,
                            kind: ProtocolRiskKind::MetamorphicOrSelfdestructDetected {
                                contract: AddressBytes::from(acct.address),
                                codehash: B256Bytes::from(acct.prev_codehash),
                            },
                        });
                    }
                }
                AccountTransitionKind::Created
                | AccountTransitionKind::DestroyedChanged
                | AccountTransitionKind::Changed => {
                    if let Some(code) = out.ch2.deployed_code_by_hash.get(&acct.next_codehash) {
                        let eip7702_delegate = extract_eip7702_delegate(code.as_ref());
                        if let Some(delegate) = eip7702_delegate {
                            out.ch2.eip7702_mutations.push((acct.address, delegate));
                            let (tx_hash, tx_index) = attribute_tx(acct.address, false);
                            out.risk_signals.push(ProtocolRiskSignal {
                                chain_id,
                                block_number,
                                block_hash: block_hash_bytes,
                                tx_hash: B256Bytes::from(tx_hash),
                                tx_index,
                                severity: RiskSeverity::Critical,
                                kind: ProtocolRiskKind::UnexpectedEip7702Delegation {
                                    account: AddressBytes::from(acct.address),
                                    delegate: AddressBytes::from(delegate),
                                },
                            });
                        }

                        let is_creation = matches!(
                            acct.status,
                            AccountTransitionKind::Created
                                | AccountTransitionKind::DestroyedChanged
                        ) || acct.prev_codehash != acct.next_codehash;
                        if is_creation && !code.is_empty() {
                            let is_b20 = is_native_b20_precompile(
                                acct.address,
                                acct.next_codehash,
                                code.as_ref(),
                            );
                            let eip1167_target = extract_eip1167_clone_target(code.as_ref());
                            let has_selfdestruct = !is_b20
                                && eip7702_delegate.is_none()
                                && scan_evm_bytecode_for_selfdestruct(code.as_ref());
                            out.ch2.created_contracts.push(CreatedContractSignal {
                                address: acct.address,
                                codehash: acct.next_codehash,
                                bytecode: Bytes::clone(code),
                                eip1167_target,
                                eip7702_delegate,
                                is_base_b20_precompile: is_b20,
                                has_selfdestruct,
                            });
                        }
                    }
                }
            }
        }

        // Release temporary indexes before scheduling or replaying transactions.
        drop((receipt_for, signal_for, transaction_to));
        if out.ch2.silent_watched_mutations.len() > 1 {
            out.ch2.silent_watched_mutations.sort_unstable();
            out.ch2.silent_watched_mutations.dedup();
        }

        // Fast path: when no committed transactions are attached, Channel-3 scheduling is empty.
        if frame.transactions.is_empty() {
            return Ok(out);
        }

        // === Channel 3: Priority-Bucketed Bounded Selective Trigger Scheduling ===
        // Runs triggers strictly in priority order (0..5), deduplicating by tx_index via `seen_tx`
        // and retaining strictly bounded per-bucket slices without sorting all N_tx transactions.
        let mut seen_tx: HashSet<u32> = HashSet::new();
        let mut bucket0: Vec<Channel3Candidate> = Vec::new();
        let mut bucket1: Vec<Channel3Candidate> = Vec::new();
        let mut bucket2: Vec<Channel3Candidate> = Vec::new();
        let mut bucket3: Vec<Channel3Candidate> = Vec::new();
        let mut bucket4: Vec<Channel3Candidate> = Vec::new();
        let mut total_candidates: usize = 0;

        // Trigger 0 (Highest Priority): SilentWatchedStorageMutation
        if !out.ch2.silent_watched_mutations.is_empty() {
            for tx in &frame.transactions {
                if !tx.status_code.is_succeeded() {
                    continue;
                }
                if seen_tx.insert(tx.tx_index) {
                    total_candidates = total_candidates.saturating_add(1);
                    if bucket0.len() < self.max_ch3_txs {
                        let matched_target = tx
                            .to
                            .filter(|to| out.ch2.silent_watched_mutations.binary_search(to).is_ok())
                            .or_else(|| out.ch2.silent_watched_mutations.first().copied());
                        bucket0.push(Channel3Candidate {
                            tx_index: tx.tx_index,
                            tx_hash: tx.tx_hash,
                            reason: Channel3TriggerReason::SilentWatchedStorageMutation,
                            target: matched_target,
                        });
                    }
                }
            }
        }

        // Trigger 1: CustodyOrBridgeDeepWrapper
        for tx in &frame.transactions {
            if !tx.status_code.is_succeeded() || seen_tx.contains(&tx.tx_index) {
                continue;
            }
            let sender_flags = watch.flags_for(tx.sender);
            let to_flags = tx.to.map_or(0, |to| watch.flags_for(to));
            let touches_custody = ((sender_flags | to_flags) & WATCH_CUSTODY) != 0;
            let touches_bridge =
                (to_flags & WATCH_BRIDGE) != 0 || bridge_logged_txs.contains(&tx.tx_index);
            if touches_custody || touches_bridge {
                seen_tx.insert(tx.tx_index);
                total_candidates = total_candidates.saturating_add(1);
                if bucket1.len() < self.max_ch3_per_bucket {
                    bucket1.push(Channel3Candidate {
                        tx_index: tx.tx_index,
                        tx_hash: tx.tx_hash,
                        reason: Channel3TriggerReason::CustodyOrBridgeDeepWrapper,
                        target: tx.to,
                    });
                }
            }
        }

        // Trigger 2: IntraBlockWatchlistContention (>= 2 txs mutating the same watched contract)
        for (addr, tx_indices) in &watched_logged_txs {
            if tx_indices.len() >= 2 {
                for &tx_idx in tx_indices.as_slice() {
                    if seen_tx.contains(&tx_idx) {
                        continue;
                    }
                    if let Some(tx) = tx_by_index(frame, tx_idx)
                        && tx.status_code.is_succeeded()
                    {
                        seen_tx.insert(tx.tx_index);
                        total_candidates = total_candidates.saturating_add(1);
                        bucket2.push(Channel3Candidate {
                            tx_index: tx.tx_index,
                            tx_hash: tx.tx_hash,
                            reason: Channel3TriggerReason::IntraBlockWatchlistContention,
                            target: Some(*addr),
                        });
                    }
                }
            }
        }
        if bucket2.len() > 1 {
            bucket2.sort_unstable_by_key(|c| c.tx_index);
        }
        bucket2.truncate(self.max_ch3_per_bucket);

        // Trigger 3: TransientFlashAccounting (EIP-1153 singletons)
        for tx in &frame.transactions {
            if !tx.status_code.is_succeeded() || seen_tx.contains(&tx.tx_index) {
                continue;
            }
            let touches_singleton = tx
                .to
                .is_some_and(|to| (watch.flags_for(to) & WATCH_SINGLETON) != 0)
                || singleton_logged_txs.contains(&tx.tx_index);
            if touches_singleton {
                seen_tx.insert(tx.tx_index);
                total_candidates = total_candidates.saturating_add(1);
                if bucket3.len() < self.max_ch3_per_bucket {
                    bucket3.push(Channel3Candidate {
                        tx_index: tx.tx_index,
                        tx_hash: tx.tx_hash,
                        reason: Channel3TriggerReason::TransientFlashAccounting,
                        target: tx.to,
                    });
                }
            }
        }

        // Trigger 4: UnknownDeepFactoryCreate (CREATE/CREATE2 without recognized Tier-1 factory log)
        if !out.ch2.created_contracts.is_empty() {
            let first_created = out.ch2.created_contracts.first().map(|c| c.address);
            for tx in &frame.transactions {
                if !tx.status_code.is_succeeded() || seen_tx.contains(&tx.tx_index) {
                    continue;
                }
                if !factory_logged_txs.contains(&tx.tx_index) {
                    seen_tx.insert(tx.tx_index);
                    total_candidates = total_candidates.saturating_add(1);
                    if bucket4.len() < self.max_ch3_per_bucket {
                        bucket4.push(Channel3Candidate {
                            tx_index: tx.tx_index,
                            tx_hash: tx.tx_hash,
                            reason: Channel3TriggerReason::UnknownDeepFactoryCreate,
                            target: first_created,
                        });
                    }
                }
            }
        }

        // Preserve deterministic tx_index ordering inside each bucket if frame.transactions was
        // non-monotonic, then assemble admitted up to `self.max_ch3_txs`.
        let mut admitted: Vec<Channel3Candidate> =
            Vec::with_capacity(self.max_ch3_txs.min(total_candidates));
        let all_buckets = [bucket0, bucket1, bucket2, bucket3, bucket4];
        for (bucket_idx, mut bucket) in all_buckets.into_iter().enumerate() {
            if self.catchup_fast_mode && bucket_idx != 0 {
                break;
            }
            if admitted.len() >= self.max_ch3_txs {
                break;
            }
            if bucket.len() > 1
                && bucket.windows(2).any(|w| {
                    w.first()
                        .zip(w.get(1))
                        .is_some_and(|(a, b)| a.tx_index > b.tx_index)
                })
            {
                bucket.sort_unstable_by_key(|c| c.tx_index);
            }
            let remaining = self.max_ch3_txs.saturating_sub(admitted.len());
            admitted.extend(bucket.into_iter().take(remaining));
        }

        let trimmed = total_candidates.saturating_sub(admitted.len());
        out.ch3_trimmed_count = trimmed;
        if trimmed > 0 {
            out.warnings
                .push(ExExIndexerWarning::SelectiveTraceBudgetTrimmed {
                    block_number,
                    total_candidates,
                    admitted: admitted.len(),
                    trimmed,
                });
        }

        // Execute admitted Channel-3 replays sequentially in canonical `tx_index` order against
        // each transaction's actual in-block pre-state (`D1-09`), carrying forward committed state
        // transitions from earlier transactions in the block (including non-admitted predecessors).
        if let Some(base_state) = parent_state
            && !admitted.is_empty()
        {
            let mut admitted_by_tx_index: HashMap<u32, usize> =
                HashMap::with_capacity(admitted.len());
            let mut max_target_tx_index: Option<u32> = None;
            for (cand_idx, cand) in admitted.iter().enumerate() {
                if tx_by_index(frame, cand.tx_index).is_some_and(|t| !t.raw_eip2718.is_empty()) {
                    admitted_by_tx_index.insert(cand.tx_index, cand_idx);
                    max_target_tx_index = Some(
                        max_target_tx_index.map_or(cand.tx_index, |prev| prev.max(cand.tx_index)),
                    );
                }
            }

            if let Some(max_tx_index) = max_target_tx_index {
                let prior_overlay = prior_overlay_provider.materialize_prior_overlay();
                self.execute_channel3_replays(
                    frame,
                    diff,
                    base_state,
                    prior_overlay,
                    &admitted,
                    &admitted_by_tx_index,
                    max_tx_index,
                    total_candidates,
                    &mut out,
                )?;
            }
        }

        out.ch3_admitted = admitted;
        Ok(out)
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "warm Channel-3 replay coordinator with provably-sound predecessor prefix pruning, optimistic read-set verification, conservative fallback, and wall-clock budget enforcement"
    )]
    fn execute_channel3_replays(
        &self,
        frame: &CanonicalBlockFrame,
        diff: &BundleDiffView,
        base_state: &CanonicalStateReader,
        prior_overlay: Option<&CoWStateDelta>,
        admitted: &[Channel3Candidate],
        admitted_by_tx_index: &HashMap<u32, usize>,
        max_tx_index: u32,
        total_candidates: usize,
        out: &mut BlockExtractionResult,
    ) -> Result<(), ExExIndexerError> {
        let block_number = frame.header.number;
        let chain_sim = ChainSimulator::for_header(
            frame.to_snapshot_header(),
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .map_err(|err| ExExIndexerError::SelectiveTraceRequiredTargetFailed {
            tx_hash: admitted
                .first()
                .map_or(B256::ZERO, |candidate| candidate.tx_hash),
            detail: format!("failed to construct ChainSimulator for Ch3 replay: {err}"),
        })?
        .with_memory_limit_bytes(DEFAULT_SIM_MEMORY_LIMIT_BYTES);

        let mut ordered_tx_positions: Vec<usize> = frame
            .transactions
            .iter()
            .enumerate()
            .filter(|(_, tx)| tx.tx_index <= max_tx_index)
            .map(|(pos, _)| pos)
            .collect();
        let is_sorted = ordered_tx_positions.windows(2).all(|w| {
            w.first()
                .and_then(|&a| frame.transactions.get(a))
                .zip(w.get(1).and_then(|&b| frame.transactions.get(b)))
                .is_none_or(|(a, b)| a.tx_index <= b.tx_index)
        });
        if !is_sorted {
            ordered_tx_positions.sort_unstable_by_key(|&pos| {
                frame
                    .transactions
                    .get(pos)
                    .map_or(u32::MAX, |tx| tx.tx_index)
            });
        }

        let mut lease =
            ActiveCh3Lease::acquire(&self.ch3_pool, chain_sim, base_state, prior_overlay);
        let (session_opt, effects_cache) = lease.split_mut();
        let Some(session) = session_opt else {
            return Err(ExExIndexerError::SelectiveTraceRequiredTargetFailed {
                tx_hash: admitted
                    .first()
                    .map_or(B256::ZERO, |candidate| candidate.tx_hash),
                detail: "warm Channel-3 Evm2ReplaySession missing".to_owned(),
            });
        };

        let pred_opts = ReplayOptions::fast_uninspected(DEFAULT_SIM_MEMORY_LIMIT_BYTES);
        let target_opts = ReplayOptions::candidate_screening(4_096, DEFAULT_SIM_MEMORY_LIMIT_BYTES);
        let replayable_admitted_count = admitted_by_tx_index.len();
        let started = Instant::now();
        let mut replayed_count: usize = 0;
        let mut executed_steps: usize = 0;

        // Classify predecessors 0..=max_tx_index using cached static bytecode analysis so provably
        // disjoint predecessors can be pruned without affecting target execution bit-for-bit.
        let mut block_created_or_code_changed: HashSet<Address> = HashSet::new();
        for acct in &diff.account_diffs {
            if !matches!(acct.status, AccountTransitionKind::Changed)
                || acct.prev_codehash != acct.next_codehash
            {
                block_created_or_code_changed.insert(acct.address);
            }
        }
        let pre_state = LayeredOverlayDb::with_layers(base_state, prior_overlay, None, None);
        let (pred_classes, last_unknown_step) = classify_ch3_predecessors(
            frame,
            &ordered_tx_positions,
            admitted_by_tx_index,
            &block_created_or_code_changed,
            &pre_state,
            effects_cache,
        );

        let prefix_cutoff = last_unknown_step.map_or(0, |s| s.saturating_add(1));

        // Phase 1: Execute mandatory sequential prefix `0..prefix_cutoff` (empty when no
        // `UnknownExternal` predecessor exists; 1 tx when only tx #0 is an OP `0x7e` deposit).
        for &pos in ordered_tx_positions.iter().take(prefix_cutoff) {
            let Some(tx) = frame.transactions.get(pos) else {
                continue;
            };
            if tx.raw_eip2718.is_empty() {
                continue;
            }
            if check_ch3_time_budget(
                self.max_ch3_time_budget_ms,
                started,
                executed_steps,
                replayed_count,
                replayable_admitted_count,
                total_candidates,
                block_number,
                out,
            ) {
                return Ok(());
            }
            execute_ch3_step(
                session,
                tx,
                admitted,
                admitted_by_tx_index,
                pred_opts,
                target_opts,
                block_number,
                &mut replayed_count,
                &mut executed_steps,
                out,
            )?;
        }

        // Phase 2: Suffix `prefix_cutoff..ordered_tx_positions.len()` has ONLY `Bounded`
        // predecessors! Attempt provably-sound optimistic read-set verification to skip provably
        // disjoint predecessors (falling back cleanly to exact backward dependency closure or
        // sequential execution on any conflict).
        let suffix = ordered_tx_positions.get(prefix_cutoff..).unwrap_or(&[]);
        if suffix.is_empty() {
            return Ok(());
        }

        let suffix_targets: Vec<(usize, usize)> = suffix
            .iter()
            .enumerate()
            .filter_map(|(rel_idx, &pos)| {
                let tx = frame.transactions.get(pos)?;
                if tx.raw_eip2718.is_empty() {
                    return None;
                }
                admitted_by_tx_index
                    .contains_key(&tx.tx_index)
                    .then_some((prefix_cutoff.saturating_add(rel_idx), pos))
            })
            .collect();
        let suffix_has_bounded_preds = suffix.len() > suffix_targets.len();

        let all_suffix_targets_optimistic_eligible = suffix_targets.iter().all(|&(_, pos)| {
            frame
                .transactions
                .get(pos)
                .is_some_and(|tx| !matches!(tx.raw_eip2718.first().copied(), Some(0x04 | 0x7e)))
        });

        // Fast path 2a: Single admitted target remaining in suffix with >= 1 bounded predecessor.
        if suffix_has_bounded_preds
            && suffix_targets.len() == 1
            && all_suffix_targets_optimistic_eligible
            && let Some(&(target_step_idx, target_pos)) = suffix_targets.first()
            && let Some(target_tx) = frame.transactions.get(target_pos)
            && let Some(&cand_idx) = admitted_by_tx_index.get(&target_tx.tx_index)
            && let Some(cand) = admitted.get(cand_idx)
        {
            if run_ch3_single_target_fast_path(
                session,
                frame,
                prior_overlay,
                &ordered_tx_positions,
                &pred_classes,
                prefix_cutoff,
                target_step_idx,
                target_tx,
                cand,
                pred_opts,
                self.max_ch3_time_budget_ms,
                started,
                replayable_admitted_count,
                total_candidates,
                block_number,
                &mut replayed_count,
                &mut executed_steps,
                out,
            ) == SingleTargetFastPathOutcome::Finished
            {
                return Ok(());
            }
        } else if suffix_has_bounded_preds
            && prefix_cutoff == 0
            && suffix_targets.len() > 1
            && all_suffix_targets_optimistic_eligible
        {
            // Fast path 2b: Multiple admitted targets with zero UnknownExternal predecessors.
            let opt_commit_opts =
                ReplayOptions::candidate_screening(4_096, DEFAULT_SIM_MEMORY_LIMIT_BYTES)
                    .with_access_list(AccessListMode::Enabled)
                    .with_commit_mode(ReplayCommitMode::Commit);

            let mut union_touched: HashSet<Address> = HashSet::new();
            let mut speculative_traces: Vec<Channel3TraceResult> =
                Vec::with_capacity(suffix_targets.len());
            let mut optimistic_ok = true;
            let mut speculative_timed_out = false;

            for &(_, pos) in &suffix_targets {
                if check_ch3_time_budget(
                    self.max_ch3_time_budget_ms,
                    started,
                    executed_steps,
                    replayed_count,
                    replayable_admitted_count,
                    total_candidates,
                    block_number,
                    out,
                ) {
                    optimistic_ok = false;
                    speculative_timed_out = true;
                    break;
                }
                let Some(tx) = frame.transactions.get(pos) else {
                    optimistic_ok = false;
                    break;
                };
                let Some(&cand_idx) = admitted_by_tx_index.get(&tx.tx_index) else {
                    optimistic_ok = false;
                    break;
                };
                let Some(cand) = admitted.get(cand_idx) else {
                    optimistic_ok = false;
                    break;
                };
                executed_steps = executed_steps.saturating_add(1);
                match session.execute_raw_eip2718_tx(
                    tx.raw_eip2718.as_ref(),
                    Some(tx.sender),
                    opt_commit_opts,
                ) {
                    Ok(outcome) if outcome.is_success() == tx.status_code.is_succeeded() => {
                        let touched = collect_target_touched_addrs(tx, &outcome);
                        if touched.iter().any(|&a| is_ch3_system_or_b20_addr(a)) {
                            optimistic_ok = false;
                            break;
                        }
                        union_touched.extend(touched);
                        speculative_traces.push(outcome_to_trace(tx, cand, outcome));
                    }
                    _ => {
                        optimistic_ok = false;
                        break;
                    }
                }
            }

            if optimistic_ok {
                let any_conflict = ordered_tx_positions
                    .iter()
                    .enumerate()
                    .filter(|(_, pos)| {
                        frame
                            .transactions
                            .get(**pos)
                            .is_some_and(|tx| !admitted_by_tx_index.contains_key(&tx.tx_index))
                    })
                    .any(|(step_idx, _)| {
                        pred_classes
                            .get(step_idx)
                            .is_some_and(|&cls| pred_conflicts_with(cls, &union_touched))
                    });
                if !any_conflict {
                    out.ch3_traces.extend(speculative_traces);
                    return Ok(());
                }
            }

            // Conflict or speculative mismatch: reset overlay cleanly before sequential fallback.
            session.clear_overlay();
            if let Some(overlay) = prior_overlay {
                session.apply_overlay_delta(overlay);
            }
            if speculative_timed_out {
                // Budget actually tripped during the speculative multi-target scan (distinct from
                // pre-existing candidate admission warnings in `out.warnings`).
                return Ok(());
            }
        }

        // Conservative sequential fallback for remaining suffix transactions.
        for &pos in suffix {
            let Some(tx) = frame.transactions.get(pos) else {
                continue;
            };
            if tx.raw_eip2718.is_empty() {
                continue;
            }
            if check_ch3_time_budget(
                self.max_ch3_time_budget_ms,
                started,
                executed_steps,
                replayed_count,
                replayable_admitted_count,
                total_candidates,
                block_number,
                out,
            ) {
                break;
            }
            execute_ch3_step(
                session,
                tx,
                admitted,
                admitted_by_tx_index,
                pred_opts,
                target_opts,
                block_number,
                &mut replayed_count,
                &mut executed_steps,
                out,
            )?;
        }

        Ok(())
    }

    #[inline]
    fn classify_log_with_flags(&self, topic0: B256, addr_flags: u16) -> Option<Channel1LogKind> {
        classify_log_with_table(self.topic_to_kind, topic0, addr_flags)
    }
}

/// O(1) fast-path lookup for a committed transaction by `tx_index` (common monotonic layout),
/// falling back to a linear scan if transactions are sparse or non-monotonic.
#[inline]
fn tx_by_index(frame: &CanonicalBlockFrame, tx_idx: u32) -> Option<&RawCommittedTx> {
    if let Ok(i) = usize::try_from(tx_idx)
        && let Some(tx) = frame.transactions.get(i)
        && tx.tx_index == tx_idx
    {
        return Some(tx);
    }
    frame.transactions.iter().find(|t| t.tx_index == tx_idx)
}

#[inline]
fn is_ch3_system_or_b20_addr(addr: Address) -> bool {
    addr.is_zero()
        || addr == OP_SEQUENCER_FEE_VAULT
        || addr == OP_L1_BLOCK_PREDEPLOY
        || addr == OP_BASE_FEE_VAULT
        || addr == OP_L1_FEE_VAULT
        || addr == OP_OPERATOR_FEE_VAULT
        || PrecompileClass::of_address(addr).is_some()
}

#[inline]
fn is_precompile_or_system_addr(addr: Address) -> bool {
    is_ch3_system_or_b20_addr(addr) || addr.as_slice().get(0..18) == Some(&[0u8; 18])
}

const SWAR_ONES_8: u64 = 0x0101_0101_0101_0101;
const SWAR_HIGHS_8: u64 = 0x8080_8080_8080_8080;
const SWAR_PUSH_MASK_8: u64 = 0xE0E0_E0E0_E0E0_E0E0;
const SWAR_PUSH_VAL_8: u64 = 0x6060_6060_6060_6060;
const SWAR_PUSH17_MASK_8: u64 = 0xF0F0_F0F0_F0F0_F0F0;
const SWAR_PUSH17_VAL_8: u64 = 0x7070_7070_7070_7070;

/// Per-offset minimum `PUSH` opcode in `code[target - 32 .. target]` whose immediate payload
/// extends strictly past `target`: byte at `target - (32 - i)` crosses `target` iff
/// `CROSS_MIN_32[i] <= b <= 0x7F`.
const CROSS_MIN_32: [u8; 32] = [
    0x7f, 0x7e, 0x7d, 0x7c, 0x7b, 0x7a, 0x79, 0x78, 0x77, 0x76, 0x75, 0x74, 0x73, 0x72, 0x71, 0x70,
    0x6f, 0x6e, 0x6d, 0x6c, 0x6b, 0x6a, 0x69, 0x68, 0x67, 0x66, 0x65, 0x64, 0x63, 0x62, 0x61, 0x60,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EffectScanMode {
    ReadOrWrite,
    WriteOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EffectOpcodeKind {
    Read,
    Write,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EffectsConvergeOutcome {
    Hit,
    Skipped(usize),
    SkippedSingleton(usize),
    Ambiguous,
}

#[inline]
const fn swar_zero_bytes_8(x: u64) -> u64 {
    x.wrapping_sub(SWAR_ONES_8) & !x & SWAR_HIGHS_8
}

/// Bit `8*i + 7` is set iff byte `i` of `x` is `PUSH1..=PUSH32` (`0x60..=0x7F`).
#[inline]
const fn swar_push_mask_8(x: u64) -> u64 {
    swar_zero_bytes_8((x & SWAR_PUSH_MASK_8) ^ SWAR_PUSH_VAL_8)
}

/// Bit `8*i + 7` is set iff byte `i` of `x` is `PUSH17..=PUSH32` (`0x70..=0x7F`).
#[inline]
const fn swar_push17_mask_8(x: u64) -> u64 {
    swar_zero_bytes_8((x & SWAR_PUSH17_MASK_8) ^ SWAR_PUSH17_VAL_8)
}

#[inline]
const fn classify_effect_opcode(op: u8, mode: EffectScanMode) -> Option<EffectOpcodeKind> {
    match op {
        0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xff => Some(EffectOpcodeKind::Write),
        0x31 | 0x3b | 0x3c | 0x3f | 0xfa if matches!(mode, EffectScanMode::ReadOrWrite) => {
            Some(EffectOpcodeKind::Read)
        }
        _ => None,
    }
}

#[inline]
fn evm_opcode_step(op: u8) -> usize {
    if (0x60..=0x7f).contains(&op) {
        usize::from(op.wrapping_sub(0x60)).wrapping_add(2)
    } else {
        1
    }
}

#[inline]
fn evm_opcode_step_u32(op: u8) -> u32 {
    if (0x60..=0x7f).contains(&op) {
        u32::from(op.wrapping_sub(0x60)).wrapping_add(2)
    } else {
        1
    }
}

/// Vectorizable candidate predicate for external-write opcodes (`0xF0, 0xF1, 0xF2, 0xF4, 0xF5,
/// 0xFF`), excluding high-frequency `0xFD` (`REVERT`), `0xF3` (`RETURN`), `0xFA`, and `0xFE`.
#[inline]
fn chunk_has_write_cand<const N: usize>(chunk: &[u8; N]) -> bool {
    let mut hit = 0u8;
    for &b in chunk {
        let is_f0_f7 = u8::from((b & 0xf8) == 0xf0);
        let cand = (is_f0_f7 & u8::from(b != 0xf3)) | u8::from(b == 0xff);
        hit |= cand;
    }
    hit != 0
}

/// Vectorizable candidate predicate for external-read and external-write opcodes
/// (`0x31, 0x3B, 0x3C, 0x3F, 0xF0, 0xF1, 0xF2, 0xF4, 0xF5, 0xFA, 0xFF`), excluding
/// high-frequency `0xFD` (`REVERT`), `0xF3` (`RETURN`), and common `0x3x` opcodes.
#[inline]
fn chunk_has_read_or_write_cand<const N: usize>(chunk: &[u8; N]) -> bool {
    let mut hit = 0u8;
    for &b in chunk {
        let w = u8::from((b & 0xf0) == 0xf0) & u8::from(b != 0xf3) & u8::from(b != 0xfd);
        let r = u8::from(b == 0x31) | u8::from(b == 0x3c) | u8::from((b & 0xfb) == 0x3b);
        hit |= w | r;
    }
    hit != 0
}

#[inline]
fn find_in_slice(
    slice: &[u8],
    base: usize,
    mode: EffectScanMode,
) -> Option<(usize, EffectOpcodeKind)> {
    for (idx, &b) in slice.iter().enumerate() {
        if let Some(kind) = classify_effect_opcode(b, mode) {
            return Some((base.wrapping_add(idx), kind));
        }
    }
    None
}

#[inline]
fn find_in_chunk64(
    chunk: &[u8; 64],
    base: usize,
    mode: EffectScanMode,
) -> Option<(usize, EffectOpcodeKind)> {
    let (lanes, _) = chunk.as_chunks::<16>();
    let mut off = base;
    for lane in lanes {
        let has = match mode {
            EffectScanMode::WriteOnly => chunk_has_write_cand(lane),
            EffectScanMode::ReadOrWrite => chunk_has_read_or_write_cand(lane),
        };
        if has && let Some(hit) = find_in_slice(lane, off, mode) {
            return Some(hit);
        }
        off = off.wrapping_add(16);
    }
    None
}

/// Forward 64-byte SIMD-auto-vectorizable scan locating the first byte at or after `cursor`
/// matching an external-write opcode (or external-read opcode in [`EffectScanMode::ReadOrWrite`]).
#[inline(never)]
fn find_next_effect_candidate(
    code: &[u8],
    cursor: usize,
    mode: EffectScanMode,
) -> Option<(usize, EffectOpcodeKind)> {
    let tail = code.get(cursor..)?;
    let (chunks64, rem64) = tail.as_chunks::<64>();
    let (chunks16, rem16) = rem64.as_chunks::<16>();
    let mut base = cursor;

    match mode {
        EffectScanMode::WriteOnly => {
            for chunk in chunks64 {
                if chunk_has_write_cand(chunk)
                    && let Some(hit) = find_in_chunk64(chunk, base, mode)
                {
                    return Some(hit);
                }
                base = base.wrapping_add(64);
            }
            for chunk in chunks16 {
                if chunk_has_write_cand(chunk)
                    && let Some(hit) = find_in_slice(chunk, base, mode)
                {
                    return Some(hit);
                }
                base = base.wrapping_add(16);
            }
        }
        EffectScanMode::ReadOrWrite => {
            for chunk in chunks64 {
                if chunk_has_read_or_write_cand(chunk)
                    && let Some(hit) = find_in_chunk64(chunk, base, mode)
                {
                    return Some(hit);
                }
                base = base.wrapping_add(64);
            }
            for chunk in chunks16 {
                if chunk_has_read_or_write_cand(chunk)
                    && let Some(hit) = find_in_slice(chunk, base, mode)
                {
                    return Some(hit);
                }
                base = base.wrapping_add(16);
            }
        }
    }

    find_in_slice(rem16, base, mode)
}

#[inline]
fn first_crossing_in_word8(
    arr: [u8; 8],
    mut push_mask: u64,
    base_back: usize,
    base_offset: usize,
) -> Option<usize> {
    while push_mask != 0 {
        let tz = push_mask.trailing_zeros();
        push_mask &= push_mask.wrapping_sub(1);
        if let Ok(idx) = usize::try_from(tz.wrapping_shr(3))
            && let Some(&b) = arr.get(idx)
        {
            let back = base_back.wrapping_sub(idx);
            let step = usize::from(b.wrapping_sub(0x60)).wrapping_add(2);
            if step > back {
                return Some(base_offset.wrapping_add(idx));
            }
        }
    }
    None
}

/// Returns the earliest offset `p` in `[target.saturating_sub(32) .. target)` whose byte is a
/// `PUSH1..=PUSH32` (`0x60..=0x7F`) with `p + step(code[p]) > target`, or `None` if no such byte
/// exists. When `None`, `target` is unconditionally a true executable opcode boundary.
#[inline]
fn first_crossing_push(code: &[u8], target: usize) -> Option<usize> {
    if target == 0 {
        return None;
    }
    if target >= 32
        && let Some(win) = code.get(target.wrapping_sub(32)..target)
        && let ([w0, w1, w2, w3], _) = win.as_chunks::<8>()
    {
        let start = target.wrapping_sub(32);
        let m0 = swar_push17_mask_8(u64::from_le_bytes(*w0));
        if m0 != 0
            && let Some(p) = first_crossing_in_word8(*w0, m0, 32, start)
        {
            return Some(p);
        }
        let m1 = swar_push17_mask_8(u64::from_le_bytes(*w1));
        if m1 != 0
            && let Some(p) = first_crossing_in_word8(*w1, m1, 24, start.wrapping_add(8))
        {
            return Some(p);
        }
        let m2 = swar_push_mask_8(u64::from_le_bytes(*w2));
        if m2 != 0
            && let Some(p) = first_crossing_in_word8(*w2, m2, 16, start.wrapping_add(16))
        {
            return Some(p);
        }
        let m3 = swar_push_mask_8(u64::from_le_bytes(*w3));
        if m3 != 0
            && let Some(p) = first_crossing_in_word8(*w3, m3, 8, start.wrapping_add(24))
        {
            return Some(p);
        }
        return None;
    }

    let min_tail = CROSS_MIN_32.get(32usize.saturating_sub(target)..)?;
    let prefix = code.get(..target)?;
    for (idx, (&b, &min)) in prefix.iter().zip(min_tail).enumerate() {
        if b >= min && b <= 0x7f {
            return Some(idx);
        }
    }
    None
}

/// Proves whether `target` (`< code.len()`) is an executable EVM opcode boundary reachable from
/// `pc = 0` by advancing a `u64` superset bitmask of all possible landings across `[target-window, target]`.
fn converge_effect_target(
    code: &[u8],
    target: usize,
    window: usize,
    steps_used: &mut usize,
    step_budget: usize,
) -> EffectsConvergeOutcome {
    let start = target.saturating_sub(window);
    let mut mask: u64 = 1;
    if start >= 32
        && let Some(win) = code.get(start.wrapping_sub(32)..start)
        && let ([arr], _) = win.as_chunks::<32>()
    {
        let mut any = 0u8;
        for (&b, &min) in arr.iter().zip(&CROSS_MIN_32) {
            any |= u8::from(b >= min) & u8::from(b <= 0x7f);
        }
        if any != 0 {
            for (&b, &min) in arr.iter().zip(&CROSS_MIN_32) {
                if b >= min && b <= 0x7f {
                    let shift = u32::from(b.wrapping_sub(min)).wrapping_add(1);
                    mask |= 1u64.wrapping_shl(shift);
                }
            }
        }
    } else if start > 0
        && let Some(min_tail) = CROSS_MIN_32.get(32usize.saturating_sub(start)..)
        && let Some(prefix) = code.get(..start)
    {
        for (&b, &min) in prefix.iter().zip(min_tail) {
            if b >= min && b <= 0x7f {
                let shift = u32::from(b.wrapping_sub(min)).wrapping_add(1);
                mask |= 1u64.wrapping_shl(shift);
            }
        }
    }

    let mut base = start;
    loop {
        let tz_u32 = mask.trailing_zeros();
        let Ok(tz) = usize::try_from(tz_u32) else {
            return EffectsConvergeOutcome::Ambiguous;
        };
        base = base.saturating_add(tz);
        mask = mask.wrapping_shr(tz_u32);

        if base > target {
            return if mask == 1 {
                EffectsConvergeOutcome::SkippedSingleton(base)
            } else {
                EffectsConvergeOutcome::Skipped(base)
            };
        }
        if base == target {
            return if mask == 1 {
                EffectsConvergeOutcome::Hit
            } else {
                EffectsConvergeOutcome::Ambiguous
            };
        }
        if mask == 1 {
            let mut pc = base;
            while pc < target {
                let Some(&op) = code.get(pc) else {
                    return EffectsConvergeOutcome::Ambiguous;
                };
                pc = pc.saturating_add(evm_opcode_step(op));
            }
            return if pc == target {
                EffectsConvergeOutcome::Hit
            } else {
                EffectsConvergeOutcome::SkippedSingleton(pc)
            };
        }
        if *steps_used >= step_budget {
            return EffectsConvergeOutcome::Ambiguous;
        }
        *steps_used = steps_used.saturating_add(1);
        let Some(&op) = code.get(base) else {
            return EffectsConvergeOutcome::Ambiguous;
        };
        let step = evm_opcode_step_u32(op);
        mask = (mask ^ 1) | 1u64.wrapping_shl(step);
    }
}

#[inline]
fn scan_bytecode_effects_scalar_from(code: &[u8], mut pc: usize, mut flags: u8) -> BytecodeEffects {
    while let Some(&op) = code.get(pc) {
        if (0x60..=0x7f).contains(&op) {
            pc = pc.saturating_add(evm_opcode_step(op));
            continue;
        }
        match op {
            0x31 | 0x3b | 0x3c | 0x3f | 0xfa => {
                flags |= BYTECODE_CAN_READ_EXTERNAL;
            }
            0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xff => {
                flags |= BYTECODE_CAN_WRITE_EXTERNAL | BYTECODE_CAN_READ_EXTERNAL;
                break;
            }
            _ => {}
        }
        pc = pc.saturating_add(1);
    }
    BytecodeEffects {
        flags,
        eip1167_target: None,
    }
}

#[inline]
fn resolve_effect_candidate(
    code: &[u8],
    target: usize,
    known_pc: Option<usize>,
    steps_used: &mut usize,
    step_budget: usize,
) -> EffectsConvergeOutcome {
    const KNOWN_PC_WALK_LIMIT: usize = 48;
    const SMALL_WINDOW: usize = 40;
    const LARGE_WINDOW: usize = 192;

    if let Some(kpc) = known_pc
        && kpc <= target
        && target.saturating_sub(kpc) <= KNOWN_PC_WALK_LIMIT
    {
        let mut pc = kpc;
        while pc < target {
            let Some(&op) = code.get(pc) else {
                return EffectsConvergeOutcome::SkippedSingleton(pc);
            };
            pc = pc.saturating_add(evm_opcode_step(op));
        }
        return if pc == target {
            EffectsConvergeOutcome::Hit
        } else {
            EffectsConvergeOutcome::SkippedSingleton(pc)
        };
    }

    // Lemma 1: if no byte in [target - 32 .. target) is a PUSH crossing `target`, then every
    // execution path from `pc = 0` must land on `target`.
    let Some(p_min) = first_crossing_push(code, target) else {
        return EffectsConvergeOutcome::Hit;
    };
    // Lemma 2: if the earliest crossing PUSH `p_min` itself has no crossing PUSH before it, then
    // `p_min` is unconditionally a true opcode boundary and skips directly past `target`.
    if first_crossing_push(code, p_min).is_none()
        && let Some(&op) = code.get(p_min)
    {
        return EffectsConvergeOutcome::SkippedSingleton(p_min.saturating_add(evm_opcode_step(op)));
    }

    match converge_effect_target(code, target, SMALL_WINDOW, steps_used, step_budget) {
        EffectsConvergeOutcome::Ambiguous => {
            converge_effect_target(code, target, LARGE_WINDOW, steps_used, step_budget)
        }
        resolved => resolved,
    }
}

fn scan_bytecode_effects(code: &[u8]) -> BytecodeEffects {
    const TINY_CODE_LINEAR_LIMIT: usize = 128;
    const DENSE_FALSE_POSITIVE_LIMIT: usize = 12;

    if extract_eip7702_delegate(code).is_some() {
        return BytecodeEffects {
            flags: BYTECODE_CAN_WRITE_EXTERNAL | BYTECODE_CAN_READ_EXTERNAL | BYTECODE_IS_EIP7702,
            eip1167_target: None,
        };
    }
    if let Some(target) = extract_eip1167_clone_target(code) {
        return BytecodeEffects {
            flags: BYTECODE_CAN_WRITE_EXTERNAL | BYTECODE_CAN_READ_EXTERNAL,
            eip1167_target: Some(target),
        };
    }
    if code.len() <= TINY_CODE_LINEAR_LIMIT {
        return scan_bytecode_effects_scalar_from(code, 0, 0);
    }

    let step_budget = code.len().wrapping_shr(2).max(256);
    let probe_budget = code.len().wrapping_shr(5).max(64);
    let mut steps_used = 0usize;
    let mut probes_used = 0usize;
    let mut dense_skips = 0usize;
    let mut mode = EffectScanMode::ReadOrWrite;
    let mut cursor = 0usize;
    let mut known_pc: Option<usize> = Some(0);

    while let Some((target, kind)) = find_next_effect_candidate(code, cursor, mode) {
        let cur_flags = match mode {
            EffectScanMode::ReadOrWrite => 0,
            EffectScanMode::WriteOnly => BYTECODE_CAN_READ_EXTERNAL,
        };
        if probes_used >= probe_budget {
            return scan_bytecode_effects_scalar_from(code, known_pc.unwrap_or(0), cur_flags);
        }
        probes_used = probes_used.saturating_add(1);

        match resolve_effect_candidate(code, target, known_pc, &mut steps_used, step_budget) {
            EffectsConvergeOutcome::Hit => match kind {
                EffectOpcodeKind::Write => {
                    return BytecodeEffects {
                        flags: BYTECODE_CAN_WRITE_EXTERNAL | BYTECODE_CAN_READ_EXTERNAL,
                        eip1167_target: None,
                    };
                }
                EffectOpcodeKind::Read => {
                    mode = EffectScanMode::WriteOnly;
                    dense_skips = 0;
                    let next = target.saturating_add(1);
                    cursor = next;
                    known_pc = Some(next);
                }
            },
            EffectsConvergeOutcome::SkippedSingleton(next_pc) => {
                if target.saturating_sub(cursor) <= 64 {
                    dense_skips = dense_skips.saturating_add(1);
                    if dense_skips >= DENSE_FALSE_POSITIVE_LIMIT {
                        return scan_bytecode_effects_scalar_from(code, next_pc, cur_flags);
                    }
                } else {
                    dense_skips = 0;
                }
                cursor = next_pc;
                known_pc = Some(next_pc);
            }
            EffectsConvergeOutcome::Skipped(next_min) => {
                dense_skips = 0;
                cursor = next_min;
                known_pc = None;
            }
            EffectsConvergeOutcome::Ambiguous => {
                return scan_bytecode_effects_scalar_from(code, known_pc.unwrap_or(0), cur_flags);
            }
        }
    }

    BytecodeEffects {
        flags: match mode {
            EffectScanMode::ReadOrWrite => 0,
            EffectScanMode::WriteOnly => BYTECODE_CAN_READ_EXTERNAL,
        },
        eip1167_target: None,
    }
}

fn cached_bytecode_effects<B: SimStateRead>(
    code_hash: B256,
    state: &B,
    cache: &mut HashMap<B256, BytecodeEffects>,
) -> Option<BytecodeEffects> {
    if let Some(&effects) = cache.get(&code_hash) {
        return Some(effects);
    }
    let bytecode = state.code_by_hash(code_hash).ok()?;
    let effects = scan_bytecode_effects(bytecode.original_byte_slice());
    if cache.len() >= MAX_BYTECODE_EFFECTS_CACHE_ENTRIES {
        cache.clear();
    }
    cache.insert(code_hash, effects);
    Some(effects)
}

fn resolve_contract_effects<B: SimStateRead>(
    code_hash: B256,
    state: &B,
    created_or_code_changed: &HashSet<Address>,
    cache: &mut HashMap<B256, BytecodeEffects>,
) -> Option<BytecodeEffects> {
    let effects = cached_bytecode_effects(code_hash, state, cache)?;
    let Some(clone_target) = effects.eip1167_target else {
        return Some(effects);
    };
    if is_precompile_or_system_addr(clone_target) || created_or_code_changed.contains(&clone_target)
    {
        return Some(effects);
    }
    let impl_info = state.basic_account(clone_target).ok()??;
    if impl_info.is_empty_code_hash() {
        return Some(BytecodeEffects {
            flags: 0,
            eip1167_target: Some(clone_target),
        });
    }
    let impl_effects = cached_bytecode_effects(impl_info.normalized_code_hash(), state, cache)?;
    if impl_effects.eip1167_target.is_some() {
        // Limit clone indirection conservatively to 1 hop.
        return Some(effects);
    }
    Some(impl_effects)
}

fn classify_single_predecessor<B: SimStateRead>(
    tx: &RawCommittedTx,
    created_or_code_changed: &HashSet<Address>,
    pre_state: &B,
    effects_cache: &mut HashMap<B256, BytecodeEffects>,
    seen_any_creator: &mut bool,
) -> PredecessorClass {
    let raw_first = tx.raw_eip2718.first().copied();
    if matches!(raw_first, Some(0x04 | 0x7e)) {
        *seen_any_creator = true;
        return PredecessorClass::UnknownExternal;
    }
    if !tx.status_code.is_succeeded() {
        // Reverted non-7702 non-deposit txs roll back all storage/balance/code changes;
        // only sender nonce + gas fee persist. If retained due to sender match, mark
        // `can_read_external = true` so its exact pre-revert gas consumption is preserved.
        return PredecessorClass::Bounded {
            sender: tx.sender,
            dest: None,
            can_read_external: true,
        };
    }
    let Some(dest) = tx.to else {
        *seen_any_creator = true;
        return PredecessorClass::UnknownExternal;
    };
    if is_precompile_or_system_addr(dest) {
        *seen_any_creator = true;
        return PredecessorClass::UnknownExternal;
    }
    // Exact 21,000-gas plain ETH transfer: intrinsic base gas leaves 0 gas for any opcode.
    if tx.gas_used == 21_000 {
        return PredecessorClass::Bounded {
            sender: tx.sender,
            dest: Some(dest),
            can_read_external: false,
        };
    }
    if created_or_code_changed.contains(&dest) {
        *seen_any_creator = true;
        return PredecessorClass::UnknownExternal;
    }
    match pre_state.basic_account(dest) {
        Ok(None) => {
            if *seen_any_creator {
                PredecessorClass::UnknownExternal
            } else {
                PredecessorClass::Bounded {
                    sender: tx.sender,
                    dest: Some(dest),
                    can_read_external: false,
                }
            }
        }
        Ok(Some(info)) if info.is_empty_code_hash() => {
            if *seen_any_creator {
                PredecessorClass::UnknownExternal
            } else {
                PredecessorClass::Bounded {
                    sender: tx.sender,
                    dest: Some(dest),
                    can_read_external: false,
                }
            }
        }
        Ok(Some(info)) => {
            if let Some(effects) = resolve_contract_effects(
                info.normalized_code_hash(),
                pre_state,
                created_or_code_changed,
                effects_cache,
            ) && !effects.can_write_external()
                && !effects.is_eip7702()
            {
                PredecessorClass::Bounded {
                    sender: tx.sender,
                    dest: Some(dest),
                    can_read_external: effects.can_read_external(),
                }
            } else {
                *seen_any_creator = true;
                PredecessorClass::UnknownExternal
            }
        }
        Err(_) => {
            *seen_any_creator = true;
            PredecessorClass::UnknownExternal
        }
    }
}

fn classify_ch3_predecessors<B: SimStateRead>(
    frame: &CanonicalBlockFrame,
    ordered_tx_positions: &[usize],
    admitted_by_tx_index: &HashMap<u32, usize>,
    created_or_code_changed: &HashSet<Address>,
    pre_state: &B,
    effects_cache: &mut HashMap<B256, BytecodeEffects>,
) -> (Vec<PredecessorClass>, Option<usize>) {
    let mut classes = Vec::with_capacity(ordered_tx_positions.len());
    let mut seen_any_creator = false;
    let mut last_unknown_step: Option<usize> = None;

    for (step_idx, &pos) in ordered_tx_positions.iter().enumerate() {
        let Some(tx) = frame.transactions.get(pos) else {
            classes.push(PredecessorClass::UnknownExternal);
            continue;
        };
        if tx.raw_eip2718.is_empty() {
            classes.push(PredecessorClass::Bounded {
                sender: tx.sender,
                dest: None,
                can_read_external: false,
            });
            continue;
        }
        let raw_first = tx.raw_eip2718.first().copied();
        if admitted_by_tx_index.contains_key(&tx.tx_index) {
            if matches!(raw_first, Some(0x04 | 0x7e)) || tx.to.is_none() {
                seen_any_creator = true;
            } else if let Some(dest) = tx.to
                && let Ok(Some(info)) = pre_state.basic_account(dest)
                && !info.is_empty_code_hash()
                && resolve_contract_effects(
                    info.normalized_code_hash(),
                    pre_state,
                    created_or_code_changed,
                    effects_cache,
                )
                .is_none_or(BytecodeEffects::can_write_external)
            {
                seen_any_creator = true;
            }
            classes.push(PredecessorClass::UnknownExternal);
            continue;
        }

        let cls = classify_single_predecessor(
            tx,
            created_or_code_changed,
            pre_state,
            effects_cache,
            &mut seen_any_creator,
        );
        if matches!(cls, PredecessorClass::UnknownExternal) {
            last_unknown_step = Some(step_idx);
        }
        classes.push(cls);
    }

    (classes, last_unknown_step)
}

#[inline]
fn pred_conflicts_with(cls: PredecessorClass, touched: &HashSet<Address>) -> bool {
    match cls {
        PredecessorClass::UnknownExternal => true,
        PredecessorClass::Bounded { sender, dest, .. } => {
            touched.contains(&sender) || dest.is_some_and(|d| touched.contains(&d))
        }
    }
}

fn collect_target_touched_addrs(
    tx: &RawCommittedTx,
    outcome: &ReplayTxOutcome,
) -> HashSet<Address> {
    let mut touched = HashSet::with_capacity(
        outcome
            .access_list
            .0
            .len()
            .saturating_add(outcome.call_frames.len())
            .saturating_add(4),
    );
    touched.insert(tx.sender);
    if let Some(to) = tx.to {
        touched.insert(to);
    }
    for item in &outcome.access_list.0 {
        touched.insert(item.address);
    }
    for frame in &outcome.call_frames {
        touched.insert(frame.caller);
        touched.insert(frame.target);
        touched.insert(frame.bytecode_address);
    }
    for sd in &outcome.selfdestructs {
        touched.insert(sd.contract);
        touched.insert(sd.beneficiary);
    }
    for &addr in outcome.state_delta.storage.keys() {
        touched.insert(addr);
    }
    // Intentionally omit `outcome.state_delta.accounts.keys()`: every EVM tx implicitly credits
    // priority/base/L1 fees to coinbase (`Address::ZERO`) and OP/Base fee vaults without bytecode
    // reading them. Any actual bytecode read/call of coinbase or a fee vault is already captured
    // in `outcome.access_list` / `outcome.call_frames` / `tx.sender` / `tx.to`.
    touched
}

const MAX_CH3_CLOSURE_ROUNDS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SingleTargetFastPathOutcome {
    Finished,
    FallbackToSequential,
}

#[inline]
fn restore_session_to_cutoff(
    session: &mut Evm2ReplaySession<'static, SwappableCh3State>,
    prior_overlay: Option<&CoWStateDelta>,
    phase1_overlay: Option<&CoWStateDelta>,
) {
    session.clear_overlay();
    if let Some(overlay) = phase1_overlay {
        session.apply_overlay_delta(overlay);
    } else if let Some(overlay) = prior_overlay {
        session.apply_overlay_delta(overlay);
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "single-target optimistic replay with bounded fixed-point backward dependency closure and post-replay read-set revalidation"
)]
fn run_ch3_single_target_fast_path(
    session: &mut Evm2ReplaySession<'static, SwappableCh3State>,
    frame: &CanonicalBlockFrame,
    prior_overlay: Option<&CoWStateDelta>,
    ordered_tx_positions: &[usize],
    pred_classes: &[PredecessorClass],
    prefix_cutoff: usize,
    target_step_idx: usize,
    target_tx: &RawCommittedTx,
    cand: &Channel3Candidate,
    pred_opts: ReplayOptions,
    max_ch3_time_budget_ms: u64,
    started: Instant,
    replayable_admitted_count: usize,
    total_candidates: usize,
    block_number: u64,
    replayed_count: &mut usize,
    executed_steps: &mut usize,
    out: &mut BlockExtractionResult,
) -> SingleTargetFastPathOutcome {
    if check_ch3_time_budget(
        max_ch3_time_budget_ms,
        started,
        *executed_steps,
        *replayed_count,
        replayable_admitted_count,
        total_candidates,
        block_number,
        out,
    ) {
        return SingleTargetFastPathOutcome::Finished;
    }

    let opt_al_opts = ReplayOptions::candidate_screening(4_096, DEFAULT_SIM_MEMORY_LIMIT_BYTES)
        .with_access_list(AccessListMode::Enabled)
        .with_commit_mode(ReplayCommitMode::Discard);

    *executed_steps = executed_steps.saturating_add(1);
    let Ok(initial_outcome) = session.execute_raw_eip2718_tx(
        target_tx.raw_eip2718.as_ref(),
        Some(target_tx.sender),
        opt_al_opts,
    ) else {
        return SingleTargetFastPathOutcome::FallbackToSequential;
    };
    if initial_outcome.is_success() != target_tx.status_code.is_succeeded() {
        return SingleTargetFastPathOutcome::FallbackToSequential;
    }

    let mut relevant = collect_target_touched_addrs(target_tx, &initial_outcome);
    if relevant.iter().any(|&a| is_ch3_system_or_b20_addr(a)) {
        return SingleTargetFastPathOutcome::FallbackToSequential;
    }

    let has_conflict = pred_classes
        .get(prefix_cutoff..target_step_idx)
        .is_some_and(|slice| slice.iter().any(|cls| pred_conflicts_with(*cls, &relevant)));
    if !has_conflict {
        *replayed_count = replayed_count.saturating_add(1);
        out.ch3_traces
            .push(outcome_to_trace(target_tx, cand, initial_outcome));
        return SingleTargetFastPathOutcome::Finished;
    }

    // Conflict found among bounded predecessors: iterate bounded fixed-point backward dependency
    // closure and revalidate the target's updated read-set against every skipped predecessor so
    // multi-hop indirection (e.g., registry pointer switching from oracle A to oracle B) never
    // observes stale skipped state. Fall back cleanly to full sequential suffix replay otherwise.
    let mut phase1_overlay: Option<CoWStateDelta> = None;
    let mut session_dirtied = false;
    let mut prev_retained_count: usize = 0;

    for round in 0..MAX_CH3_CLOSURE_ROUNDS {
        let retained =
            build_backward_closure(pred_classes, prefix_cutoff, target_step_idx, &mut relevant);
        let retained_count = retained.iter().filter(|&&r| r).count();
        if retained_count == retained.len() || (round > 0 && retained_count <= prev_retained_count)
        {
            break;
        }
        prev_retained_count = retained_count;

        if prefix_cutoff > 0 && phase1_overlay.is_none() {
            phase1_overlay = Some(session.commit_overlay());
            session_dirtied = true;
        }
        if session_dirtied {
            restore_session_to_cutoff(session, prior_overlay, phase1_overlay.as_ref());
        }
        session_dirtied = true;

        let mut pred_failed = false;
        for (rel_idx, &is_retained) in retained.iter().enumerate() {
            if !is_retained {
                continue;
            }
            let step_idx = prefix_cutoff.saturating_add(rel_idx);
            let Some(&pos) = ordered_tx_positions.get(step_idx) else {
                continue;
            };
            let Some(tx) = frame.transactions.get(pos) else {
                continue;
            };
            if tx.raw_eip2718.is_empty() {
                continue;
            }
            if check_ch3_time_budget(
                max_ch3_time_budget_ms,
                started,
                *executed_steps,
                *replayed_count,
                replayable_admitted_count,
                total_candidates,
                block_number,
                out,
            ) {
                return SingleTargetFastPathOutcome::Finished;
            }
            *executed_steps = executed_steps.saturating_add(1);
            if session
                .execute_raw_eip2718_tx(tx.raw_eip2718.as_ref(), Some(tx.sender), pred_opts)
                .is_err()
            {
                pred_failed = true;
                break;
            }
        }
        if pred_failed {
            break;
        }

        if check_ch3_time_budget(
            max_ch3_time_budget_ms,
            started,
            *executed_steps,
            *replayed_count,
            replayable_admitted_count,
            total_candidates,
            block_number,
            out,
        ) {
            return SingleTargetFastPathOutcome::Finished;
        }

        *executed_steps = executed_steps.saturating_add(1);
        let Ok(outcome) = session.execute_raw_eip2718_tx(
            target_tx.raw_eip2718.as_ref(),
            Some(target_tx.sender),
            opt_al_opts,
        ) else {
            break;
        };
        if outcome.is_success() != target_tx.status_code.is_succeeded() {
            break;
        }
        let new_touched = collect_target_touched_addrs(target_tx, &outcome);
        if new_touched.iter().any(|&a| is_ch3_system_or_b20_addr(a)) {
            break;
        }

        let skipped_conflict = retained.iter().enumerate().any(|(rel_idx, &is_retained)| {
            if is_retained {
                return false;
            }
            let step_idx = prefix_cutoff.saturating_add(rel_idx);
            pred_classes
                .get(step_idx)
                .is_none_or(|&cls| pred_conflicts_with(cls, &new_touched))
        });
        if !skipped_conflict {
            *replayed_count = replayed_count.saturating_add(1);
            out.ch3_traces
                .push(outcome_to_trace(target_tx, cand, outcome));
            return SingleTargetFastPathOutcome::Finished;
        }

        relevant.extend(new_touched);
    }

    if session_dirtied {
        restore_session_to_cutoff(session, prior_overlay, phase1_overlay.as_ref());
    }
    SingleTargetFastPathOutcome::FallbackToSequential
}

fn build_backward_closure(
    pred_classes: &[PredecessorClass],
    prefix_cutoff: usize,
    target_step_idx: usize,
    relevant: &mut HashSet<Address>,
) -> Vec<bool> {
    let len = target_step_idx.saturating_sub(prefix_cutoff);
    let mut retain = vec![false; len];
    let mut cursor = len;
    while cursor > 0 {
        cursor = cursor.saturating_sub(1);
        let step_idx = prefix_cutoff.saturating_add(cursor);
        let Some(&cls) = pred_classes.get(step_idx) else {
            for slot in retain.iter_mut().take(cursor.saturating_add(1)) {
                *slot = true;
            }
            break;
        };
        match cls {
            PredecessorClass::UnknownExternal => {
                for slot in retain.iter_mut().take(cursor.saturating_add(1)) {
                    *slot = true;
                }
                break;
            }
            PredecessorClass::Bounded {
                sender,
                dest,
                can_read_external,
            } => {
                if relevant.contains(&sender) || dest.is_some_and(|d| relevant.contains(&d)) {
                    if let Some(slot) = retain.get_mut(cursor) {
                        *slot = true;
                    }
                    relevant.insert(sender);
                    if let Some(d) = dest {
                        relevant.insert(d);
                    }
                    if can_read_external {
                        for slot in retain.iter_mut().take(cursor) {
                            *slot = true;
                        }
                        break;
                    }
                }
            }
        }
    }
    retain
}

#[inline]
fn outcome_to_trace(
    tx: &RawCommittedTx,
    cand: &Channel3Candidate,
    outcome: ReplayTxOutcome,
) -> Channel3TraceResult {
    Channel3TraceResult {
        tx_index: tx.tx_index,
        tx_hash: tx.tx_hash,
        reason: cand.reason,
        succeeded: outcome.is_success(),
        gas_used: outcome.gas_used,
        call_frames: outcome.call_frames,
        selfdestructs: outcome.selfdestructs,
        safe_module_failures: outcome.safe_module_failures,
        state_delta: outcome.state_delta,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "enforces Channel-3 wall-clock budget across both predecessor and target executions"
)]
fn check_ch3_time_budget(
    max_ch3_time_budget_ms: u64,
    started: Instant,
    executed_steps: usize,
    replayed_count: usize,
    replayable_admitted_count: usize,
    total_candidates: usize,
    block_number: u64,
    out: &mut BlockExtractionResult,
) -> bool {
    if executed_steps == 0 {
        return false;
    }
    if max_ch3_time_budget_ms != 0 && (executed_steps & 3) != 0 {
        return false;
    }
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if elapsed_ms < max_ch3_time_budget_ms {
        return false;
    }
    let newly_trimmed = replayable_admitted_count.saturating_sub(replayed_count);
    out.ch3_trimmed_count = out.ch3_trimmed_count.saturating_add(newly_trimmed);
    out.warnings
        .push(ExExIndexerWarning::SelectiveTraceBudgetTrimmed {
            block_number,
            total_candidates,
            admitted: replayed_count,
            trimmed: out.ch3_trimmed_count,
        });
    true
}

#[expect(
    clippy::too_many_arguments,
    reason = "executes one admitted or predecessor Channel-3 transaction on the warm session"
)]
fn execute_ch3_step(
    session: &mut Evm2ReplaySession<'static, SwappableCh3State>,
    tx: &RawCommittedTx,
    admitted: &[Channel3Candidate],
    admitted_by_tx_index: &HashMap<u32, usize>,
    pred_opts: ReplayOptions,
    target_opts: ReplayOptions,
    block_number: u64,
    replayed_count: &mut usize,
    executed_steps: &mut usize,
    out: &mut BlockExtractionResult,
) -> Result<(), ExExIndexerError> {
    *executed_steps = executed_steps.saturating_add(1);
    if let Some(&cand_idx) = admitted_by_tx_index.get(&tx.tx_index) {
        let Some(cand) = admitted.get(cand_idx) else {
            return Ok(());
        };
        match session.execute_raw_eip2718_tx(tx.raw_eip2718.as_ref(), Some(tx.sender), target_opts)
        {
            Ok(outcome) => {
                *replayed_count = replayed_count.saturating_add(1);
                out.ch3_traces.push(outcome_to_trace(tx, cand, outcome));
            }
            Err(sim_err) => {
                if cand.reason == Channel3TriggerReason::SilentWatchedStorageMutation {
                    return Err(ExExIndexerError::SelectiveTraceRequiredTargetFailed {
                        tx_hash: tx.tx_hash,
                        detail: sim_err.to_string(),
                    });
                }
                tracing::warn!(
                    block_number,
                    tx_hash = %tx.tx_hash,
                    reason = ?cand.reason,
                    err = %sim_err,
                    "non-critical Channel-3 replay skipped; Channel-2 post-block state preserved"
                );
            }
        }
    } else if let Err(sim_err) =
        session.execute_raw_eip2718_tx(tx.raw_eip2718.as_ref(), Some(tx.sender), pred_opts)
    {
        tracing::warn!(
            block_number,
            tx_index = tx.tx_index,
            tx_hash = %tx.tx_hash,
            err = %sim_err,
            "Channel-3 predecessor tx replay failed; continuing sequential block prefix"
        );
    }
    Ok(())
}

/// Returns `true` iff `(address, codehash, code)` identifies a Base B20 native precompile
/// (`ProxyKind::NativePrecompile`).
#[must_use]
pub fn is_native_b20_precompile(address: Address, codehash: B256, code: &[u8]) -> bool {
    PrecompileClass::of_address(address).is_some()
        && (codehash == NATIVE_PRECOMPILE_CODEHASH || code == NATIVE_PRECOMPILE_CODE)
}

/// Classifies a deployed contract's [`ProxyKind`] from its static bytecode and address.
#[must_use]
pub fn classify_static_proxy_kind(address: Address, codehash: B256, code: &[u8]) -> ProxyKind {
    if is_native_b20_precompile(address, codehash, code) {
        return ProxyKind::NativePrecompile;
    }
    if extract_eip1167_clone_target(code).is_some() {
        return ProxyKind::Eip1167Clone;
    }
    ProxyKind::None
}

/// Extracts the low 20 bytes of a 256-bit storage word as an EVM [`Address`].
#[must_use]
pub fn u256_low_address(word: U256) -> Address {
    let bytes = word.to_be_bytes::<32>();
    let mut addr = [0u8; 20];
    if let Some(tail) = bytes.get(12..32) {
        addr.copy_from_slice(tail);
    }
    Address::new(addr)
}

/// Preserve the first matching row in input order. Count rows actually inspected so
/// a few probes or repeated hits near the front don't build an index for the block.
fn first_by_address<'a, T>(
    rows: &'a [T],
    max_queries: usize,
    key: impl Fn(&T) -> Option<Address>,
) -> impl FnMut(Address) -> Option<&'a T> {
    // Avoid paying to index a large input for a short tail of requests.
    let mut remaining = if max_queries < 64 || rows.len() < 16 {
        usize::MAX
    } else {
        rows.len().saturating_mul(16).max(4096)
    };
    let mut first = None;
    move |addr| {
        if remaining > 0 {
            let pos = rows.iter().position(|row| key(row) == Some(addr));
            let scanned = pos.map_or(rows.len(), |p| p.saturating_add(1));
            remaining = remaining.saturating_sub(scanned);
            return pos.and_then(|idx| rows.get(idx));
        }
        let index = first.get_or_insert_with(|| {
            let mut map = HashMap::with_capacity(rows.len());
            for row in rows {
                if let Some(address) = key(row) {
                    map.entry(address).or_insert(row);
                }
            }
            map
        });
        index.get(&addr).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{KECCAK256_EMPTY, keccak256};
    use hpm_domain::BlockRef;
    use hpm_exex_core::{AccountDiff, DeployedCodeDiff, RawCommittedTx, TxExecutionStatus};

    fn sample_block_frame(chain: Chain, num_txs: u32) -> CanonicalBlockFrame {
        let mut transactions = Vec::new();
        for i in 0..num_txs {
            transactions.push(RawCommittedTx {
                tx_index: i,
                tx_hash: B256::from(U256::from(i.saturating_add(1)).to_be_bytes::<32>()),
                sender: Address::repeat_byte(0x10),
                to: Some(Address::repeat_byte(0x20)),
                raw_eip2718: Bytes::new(),
                status_code: TxExecutionStatus::Succeeded,
                gas_used: 50_000,
            });
        }
        CanonicalBlockFrame {
            header: BlockRef {
                chain,
                number: 1_000,
                hash: B256::repeat_byte(0xAA),
                parent_hash: B256::repeat_byte(0x99),
                state_root: B256::repeat_byte(0xBB),
                timestamp: 1_793_901_700,
            },
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: B256::repeat_byte(0xCC),
            timestamp_ms: Some(1_793_901_700_200),
            transactions,
        }
    }

    #[test]
    fn address_search_matches_linear_first_row_at_each_promotion_boundary() {
        for len in [0usize, 1, 15, 16, 17, 64, 511, 512, 513, 1024] {
            let rows: Vec<_> = (0..len)
                .map(|i| {
                    let byte = u8::try_from(i % 101).expect("address byte");
                    (
                        (!i.is_multiple_of(5)).then_some(Address::repeat_byte(byte)),
                        i,
                    )
                })
                .collect();
            let mut find = first_by_address(&rows, 1024, |row| row.0);
            for byte in (0u8..=255).rev().cycle().take(1024) {
                let addr = Address::repeat_byte(byte);
                assert_eq!(find(addr), rows.iter().find(|row| row.0 == Some(addr)),);
            }
        }
    }

    #[test]
    fn proxy_attribution_distinguishes_raw_logs_from_first_classified_signal() {
        use hpm_exex_core::CommittedReceiptLog;

        let chain = Chain::Base;
        let mut frame = sample_block_frame(chain, 128);
        let mut diff = BundleDiffView {
            first_block: frame.header.number,
            ..BundleDiffView::default()
        };
        let watch = ExtractionWatchSets::default();
        for (tx, byte) in frame.transactions.iter_mut().zip(0u8..128) {
            tx.to = Some(Address::repeat_byte(byte % 64));
        }
        for byte in (0u8..192).rev() {
            let address = Address::repeat_byte(byte);
            diff.storage_diffs.push(StorageSlotDiff {
                address,
                slot: EIP1967_ADMIN_SLOT_U256,
                prev_value: U256::ZERO,
                next_value: U256::from(1),
            });
            // Some emitters have only unclassified or out-of-block logs. Others
            // have multiple classified hits whose input order differs from tx order.
            for tx_index in [7u32, 11, 3] {
                let topic = match (byte % 4, tx_index) {
                    (0, _) => None,
                    (1, _) | (_, 7) => Some(B256::ZERO),
                    _ => Some(eip1967_upgraded_topic()),
                };
                diff.receipt_logs.push(CommittedReceiptLog {
                    block_number: frame.header.number.saturating_add(u64::from(byte % 4 == 2)),
                    tx_index,
                    tx_hash: B256::from(U256::from(tx_index.saturating_add(1)).to_be_bytes::<32>()),
                    log_index: u32::try_from(diff.receipt_logs.len()).expect("small fixture"),
                    address,
                    topics: topic.into_iter().collect(),
                    data: Bytes::new(),
                });
            }
        }
        let extractor = ThreeChannelExtractor::new(chain);
        for with_transactions in [true, false] {
            if !with_transactions {
                frame.transactions.clear();
            }
            let out = extractor
                .extract_block(&frame, &diff, &watch, None)
                .expect("extract");
            assert_eq!(out.ch2.proxy_slot_mutations.len(), 192);
            assert_eq!(out.risk_signals.len(), 192);
            for (byte, (mutation, signal)) in (0u8..192)
                .rev()
                .zip(out.ch2.proxy_slot_mutations.iter().zip(&out.risk_signals))
            {
                assert_eq!(mutation.address, Address::repeat_byte(byte));
                assert_eq!(mutation.silent_without_logs, byte % 4 == 2);
                let expected = if byte % 4 == 3 {
                    (B256::from(U256::from(12).to_be_bytes::<32>()), 11)
                } else if with_transactions {
                    let index = if byte < 64 { u32::from(byte) } else { 0 };
                    (
                        B256::from(U256::from(index.saturating_add(1)).to_be_bytes::<32>()),
                        index,
                    )
                } else {
                    (B256::ZERO, 0)
                };
                assert_eq!((signal.tx_hash.to_b256(), signal.tx_index), expected);
            }
        }
    }

    #[test]
    fn silent_proxy_upgrade_with_zero_logs_triggers_ch2_risk_and_ch3_priority() {
        let proxy = Address::repeat_byte(0x20);
        let old_impl = Address::repeat_byte(0x31);
        let new_impl = Address::repeat_byte(0x32);

        let mut watch = ExtractionWatchSets::for_chain(Chain::Base);
        watch.watched_protocols_and_proxies.insert(proxy);

        let frame = sample_block_frame(Chain::Base, 1);
        let diff = BundleDiffView {
            first_block: 1_000,
            account_diffs: Vec::new(),
            storage_diffs: vec![StorageSlotDiff {
                address: proxy,
                slot: U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
                prev_value: U256::from_be_slice(old_impl.as_slice()),
                next_value: U256::from_be_slice(new_impl.as_slice()),
            }],
            deployed_codes: Vec::new(),
            receipt_logs: Vec::new(), // ZERO logs!
        };

        let extractor = ThreeChannelExtractor::new(Chain::Base);
        let res = extractor
            .extract_block(&frame, &diff, &watch, None)
            .expect("extract block");

        assert_eq!(res.ch2.silent_watched_mutations, vec![proxy]);
        assert_eq!(res.ch2.proxy_slot_mutations.len(), 1);
        let first_mut = res
            .ch2
            .proxy_slot_mutations
            .first()
            .expect("proxy mutation");
        assert!(first_mut.silent_without_logs);
        assert_eq!(first_mut.new_target, new_impl);
        assert_eq!(res.risk_signals.len(), 1);
        assert!(matches!(
            res.risk_signals.first().map(|s| &s.kind),
            Some(ProtocolRiskKind::ProxyImplementationChanged { .. })
        ));
        assert_eq!(res.ch3_admitted.len(), 1);
        assert_eq!(
            res.ch3_admitted.first().map(|c| c.reason),
            Some(Channel3TriggerReason::SilentWatchedStorageMutation)
        );
    }

    #[test]
    fn ch3_scheduler_enforces_32_tx_cap_priority_order_and_emits_w9251() {
        let watched_silent = Address::repeat_byte(0x20);
        let mut watch = ExtractionWatchSets::for_chain(Chain::EthereumMainnet);
        watch.watched_pools.insert(watched_silent);

        let frame = sample_block_frame(Chain::EthereumMainnet, 50);
        let diff = BundleDiffView {
            first_block: 1_000,
            account_diffs: Vec::new(),
            storage_diffs: vec![StorageSlotDiff {
                address: watched_silent,
                slot: U256::from(8u64),
                prev_value: U256::from(1u64),
                next_value: U256::from(2u64),
            }],
            deployed_codes: Vec::new(),
            receipt_logs: Vec::new(),
        };

        let extractor = ThreeChannelExtractor::new(Chain::EthereumMainnet);
        let res = extractor
            .extract_block(&frame, &diff, &watch, None)
            .expect("extract");

        assert_eq!(res.ch3_admitted.len(), MAX_CH3_TXS_PER_BLOCK);
        assert_eq!(res.ch3_trimmed_count, 18);
        assert!(
            res.warnings
                .iter()
                .any(|w| w.diag_code() == hpm_domain::DiagCode::W9251),
            "must emit W9251 on Channel-3 budget shedding"
        );
    }

    #[test]
    fn detects_eip7702_delegation_and_selfdestruct_bytecode_in_channel2() {
        let delegated = Address::repeat_byte(0x41);
        let delegate_target = Address::repeat_byte(0x42);
        let mut eip7702_code = vec![0xef, 0x01, 0x00];
        eip7702_code.extend_from_slice(delegate_target.as_slice());
        let eip7702_bytes = Bytes::from(eip7702_code);
        let eip7702_hash = keccak256(&eip7702_bytes);

        let trap_addr = Address::repeat_byte(0x51);
        let trap_bytes = Bytes::from_static(&[0x33, 0xff]); // CALLER SELFDESTRUCT
        let trap_hash = keccak256(&trap_bytes);

        let frame = sample_block_frame(Chain::Base, 1);
        let diff = BundleDiffView {
            first_block: 1_000,
            account_diffs: vec![
                AccountDiff {
                    address: delegated,
                    status: AccountTransitionKind::Changed,
                    prev_nonce: 0,
                    next_nonce: 1,
                    prev_balance: U256::ZERO,
                    next_balance: U256::ZERO,
                    prev_codehash: KECCAK256_EMPTY,
                    next_codehash: eip7702_hash,
                },
                AccountDiff {
                    address: trap_addr,
                    status: AccountTransitionKind::Created,
                    prev_nonce: 0,
                    next_nonce: 1,
                    prev_balance: U256::ZERO,
                    next_balance: U256::ZERO,
                    prev_codehash: KECCAK256_EMPTY,
                    next_codehash: trap_hash,
                },
            ],
            storage_diffs: Vec::new(),
            deployed_codes: vec![
                DeployedCodeDiff {
                    codehash: eip7702_hash,
                    bytecode: Bytes::clone(&eip7702_bytes),
                },
                DeployedCodeDiff {
                    codehash: trap_hash,
                    bytecode: Bytes::clone(&trap_bytes),
                },
            ],
            receipt_logs: Vec::new(),
        };

        let extractor = ThreeChannelExtractor::new(Chain::Base);
        let res = extractor
            .extract_block(
                &frame,
                &diff,
                &ExtractionWatchSets::for_chain(Chain::Base),
                None,
            )
            .expect("extract");

        assert_eq!(
            res.ch2.eip7702_mutations,
            vec![(delegated, delegate_target)]
        );
        assert!(
            res.risk_signals
                .iter()
                .any(|s| matches!(s.kind, ProtocolRiskKind::UnexpectedEip7702Delegation { .. }))
        );
        let trap = res
            .ch2
            .created_contracts
            .iter()
            .find(|c| c.address == trap_addr)
            .expect("trap created");
        assert!(trap.has_selfdestruct);
    }

    #[test]
    fn ch3_live_evm2_replay_executes_raw_eip2718_tx_and_captures_call_frames() {
        use alloy_consensus::{Signed, TxEip1559, TxEnvelope};
        use alloy_eips::eip2718::Encodable2718;
        use alloy_primitives::{Signature, TxKind};
        use hpm_exex_core::{RawCommittedTx, TxExecutionStatus};
        use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        let sender = Address::repeat_byte(0xAA);
        let watched_target = Address::repeat_byte(0xBB);
        // EVM runtime: PUSH1 0x42, PUSH1 0x00, SSTORE, STOP (silent state write with 0 logs!)
        let target_code = [0x60u8, 0x42, 0x60, 0x00, 0x55, 0x00];

        let mut witness = OfflineWitnessSnapshot::new();
        witness.insert_eoa(
            sender,
            U256::from(10u64).saturating_pow(U256::from(18u64)),
            0,
        );
        let _ = witness.insert_contract(watched_target, &target_code, U256::ZERO, 1);
        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            witness,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));

        let tx = TxEip1559 {
            chain_id: Chain::EthereumMainnet.chain_id().0,
            nonce: 0,
            gas_limit: 100_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000,
            to: TxKind::Call(watched_target),
            value: U256::ZERO,
            access_list: alloy_eips::eip2930::AccessList::default(),
            input: Bytes::new(),
        };
        let signed =
            Signed::new_unchecked(tx, Signature::test_signature(), B256::repeat_byte(0x77));
        let envelope = TxEnvelope::Eip1559(signed);
        let raw_bytes = Bytes::from(envelope.encoded_2718());

        let mut frame = sample_block_frame(Chain::EthereumMainnet, 0);
        frame.header.number = 999;
        frame.excess_blob_gas = Some(0);
        frame.transactions.push(RawCommittedTx {
            tx_index: 0,
            tx_hash: B256::repeat_byte(0x77),
            sender,
            to: Some(watched_target),
            raw_eip2718: raw_bytes,
            status_code: TxExecutionStatus::Succeeded,
            gas_used: 45_000,
        });

        let diff = BundleDiffView {
            first_block: 999,
            storage_diffs: vec![StorageSlotDiff {
                address: watched_target,
                slot: U256::ZERO,
                prev_value: U256::ZERO,
                next_value: U256::from(0x42u64),
            }],
            ..BundleDiffView::default()
        };

        let mut watch = ExtractionWatchSets::for_chain(Chain::EthereumMainnet);
        watch.watched_pools.insert(watched_target);

        let extractor = ThreeChannelExtractor::new(Chain::EthereumMainnet);
        let res = extractor
            .extract_block(&frame, &diff, &watch, Some(&reader))
            .expect("extract with live Channel-3 evm2 replay");

        assert_eq!(res.ch3_admitted.len(), 1);
        assert_eq!(res.ch3_traces.len(), 1);
        let trace = res.ch3_traces.first().expect("trace present");
        assert_eq!(trace.tx_hash, B256::repeat_byte(0x77));
        assert_eq!(
            trace.reason,
            Channel3TriggerReason::SilentWatchedStorageMutation
        );
        assert!(trace.succeeded);
        assert!(
            !trace.call_frames.is_empty(),
            "HpmInspector must capture live evm2 call frames"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "full two-transaction EIP-1559 CREATE + Call sequential Channel-3 replay regression test"
    )]
    fn d1_09_ch3_replays_block_prefix_sequentially_carrying_deploy_and_nonce_into_tx1() {
        use alloy_consensus::{Signed, TxEip1559, TxEnvelope};
        use alloy_eips::eip2718::Encodable2718;
        use alloy_primitives::{Signature, TxKind};
        use hpm_exex_core::{RawCommittedTx, TxExecutionStatus};
        use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        let deployer = Address::repeat_byte(0xAA);
        let deployed_addr = deployer.create(0);

        // Init code that deploys 6-byte runtime: PUSH1 0x42, PUSH1 0x00, SSTORE, STOP
        let deploy_init_code = Bytes::from_static(&[
            0x65, 0x60, 0x42, 0x60, 0x00, 0x55, 0x00, // PUSH6 0x604260005500
            0x60, 0x00, // PUSH1 0x00
            0x52, // MSTORE
            0x60, 0x06, // PUSH1 0x06
            0x60, 0x1a, // PUSH1 0x1a
            0xf3, // RETURN
        ]);

        let mut witness = OfflineWitnessSnapshot::new();
        witness.insert_eoa(
            deployer,
            U256::from(10u64).saturating_pow(U256::from(18u64)),
            0,
        );
        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            witness,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));

        // Tx 0 (non-admitted predecessor): CREATE contract at `deployer.create(0)` with nonce 0.
        let tx0 = TxEip1559 {
            chain_id: Chain::EthereumMainnet.chain_id().0,
            nonce: 0,
            gas_limit: 200_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000,
            to: TxKind::Create,
            value: U256::ZERO,
            access_list: alloy_eips::eip2930::AccessList::default(),
            input: deploy_init_code,
        };
        let raw_tx0 = Bytes::from(
            TxEnvelope::Eip1559(Signed::new_unchecked(
                tx0,
                Signature::test_signature(),
                B256::repeat_byte(0x10),
            ))
            .encoded_2718(),
        );

        // Tx 1 (admitted SilentWatchedStorageMutation): nonce 1 calls the contract deployed in tx 0.
        let tx1 = TxEip1559 {
            chain_id: Chain::EthereumMainnet.chain_id().0,
            nonce: 1,
            gas_limit: 100_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000,
            to: TxKind::Call(deployed_addr),
            value: U256::ZERO,
            access_list: alloy_eips::eip2930::AccessList::default(),
            input: Bytes::new(),
        };
        let raw_tx1 = Bytes::from(
            TxEnvelope::Eip1559(Signed::new_unchecked(
                tx1,
                Signature::test_signature(),
                B256::repeat_byte(0x11),
            ))
            .encoded_2718(),
        );

        let mut frame = sample_block_frame(Chain::EthereumMainnet, 0);
        frame.header.number = 1_001;
        frame.excess_blob_gas = Some(0);
        frame.transactions = vec![
            RawCommittedTx {
                tx_index: 0,
                tx_hash: B256::repeat_byte(0x10),
                sender: deployer,
                to: None,
                raw_eip2718: raw_tx0,
                status_code: TxExecutionStatus::Succeeded,
                gas_used: 90_000,
            },
            RawCommittedTx {
                tx_index: 1,
                tx_hash: B256::repeat_byte(0x11),
                sender: deployer,
                to: Some(deployed_addr),
                raw_eip2718: raw_tx1,
                status_code: TxExecutionStatus::Succeeded,
                gas_used: 45_000,
            },
        ];

        let diff = BundleDiffView {
            first_block: 1_001,
            ..BundleDiffView::default()
        };

        let mut watch = ExtractionWatchSets::for_chain(Chain::EthereumMainnet);
        // Watch `deployed_addr` as a bridge target so ONLY tx 1 (calling `deployed_addr`) is
        // admitted in Channel 3 (`CustodyOrBridgeDeepWrapper`), while tx 0 (`CREATE`) is an
        // unadmitted earlier transaction in the same block!
        watch.watched_bridges.insert(deployed_addr);
        watch.rebuild_addr_flags();

        let extractor = ThreeChannelExtractor::new(Chain::EthereumMainnet);
        let res = extractor
            .extract_block(&frame, &diff, &watch, Some(&reader))
            .expect("sequential Channel-3 replay must not fail with E9202");

        assert_eq!(res.ch3_admitted.len(), 1);
        assert_eq!(res.ch3_admitted.first().map(|c| c.tx_index), Some(1));
        assert_eq!(res.ch3_traces.len(), 1);
        let trace = res.ch3_traces.first().expect("tx 1 trace present");
        assert_eq!(trace.tx_index, 1);
        assert_eq!(trace.tx_hash, B256::repeat_byte(0x11));
        assert!(
            trace.succeeded,
            "tx 1 calling tx 0's deployed contract must succeed"
        );
        assert_eq!(
            trace
                .state_delta
                .storage
                .get(&deployed_addr)
                .and_then(|acct| acct.slots.get(&U256::ZERO).copied()),
            Some(U256::from(0x42u64)),
            "tx 1 must execute tx 0's newly deployed bytecode and write slot 0 = 0x42"
        );
    }

    #[test]
    fn compound_unitroller_slot_2_proxy_mutation_fires_risk_signal() {
        let unitroller = Address::repeat_byte(0x44);
        let old_impl = Address::repeat_byte(0x11);
        let new_impl = Address::repeat_byte(0x99);
        let mut old_word = [0u8; 32];
        old_word[12..32].copy_from_slice(old_impl.as_slice());
        let mut new_word = [0u8; 32];
        new_word[12..32].copy_from_slice(new_impl.as_slice());

        let mut frame = sample_block_frame(Chain::Base, 0);
        frame.header.number = 25_000_000;
        let diff = BundleDiffView {
            first_block: 25_000_000,
            storage_diffs: vec![StorageSlotDiff {
                address: unitroller,
                slot: UNITROLLER_IMPL_SLOT_U256,
                prev_value: U256::from_be_bytes(old_word),
                next_value: U256::from_be_bytes(new_word),
            }],
            ..BundleDiffView::default()
        };

        let mut watch = ExtractionWatchSets::for_chain(Chain::Base);
        watch.watched_unitrollers.insert(unitroller);
        watch.rebuild_addr_flags();

        let extractor = ThreeChannelExtractor::new(Chain::Base);
        let res = extractor
            .extract_block(&frame, &diff, &watch, None)
            .expect("extract unitroller slot-2 mutation");

        assert_eq!(res.ch2.proxy_slot_mutations.len(), 1);
        let mutation = res
            .ch2
            .proxy_slot_mutations
            .first()
            .expect("unitroller proxy mutation");
        assert_eq!(mutation.address, unitroller);
        assert_eq!(mutation.kind, ProxySlotMutationKind::CompoundUnitrollerImpl);
        assert_eq!(mutation.slot, U256::from(2u64));
        assert_eq!(mutation.old_target, old_impl);
        assert_eq!(mutation.new_target, new_impl);

        assert_eq!(res.risk_signals.len(), 1);
        let signal = res.risk_signals.first().expect("risk signal");
        assert!(matches!(
            signal.kind,
            ProtocolRiskKind::ProxyImplementationChanged {
                contract,
                old_impl: sig_old,
                new_impl: sig_new,
                ..
            } if contract == AddressBytes::from(unitroller)
                && sig_old == AddressBytes::from(old_impl)
                && sig_new == AddressBytes::from(new_impl)
        ));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies exact prefix parity across zero-candidate, creation+post-32 custody, bridge-topic, and factory-skip scenarios"
    )]
    fn channel3_replay_prefix_end_matches_three_channel_extractor_across_priority_buckets() {
        let block_number = 500;
        let custody_addr = Address::repeat_byte(0xa1);
        let deployed_addr = Address::repeat_byte(0xc2);
        let ordinary_to = Address::repeat_byte(0xbb);
        let code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
        let codehash = keccak256(&code);

        let mut watch = ExtractionWatchSets::for_chain(Chain::Base);
        watch.watched_custody_accounts.insert(custody_addr);
        watch.rebuild_addr_flags();

        // 1. Zero-candidate block -> None.
        let zero_metas: Vec<Ch3TxMeta> = (0..40u32)
            .map(|i| Ch3TxMeta {
                tx_index: i,
                sender: Address::repeat_byte(
                    u8::try_from((i % 200).saturating_add(1)).unwrap_or(1),
                ),
                to: Some(ordinary_to),
                succeeded: true,
            })
            .collect();
        assert_eq!(
            channel3_replay_prefix_end(
                block_number,
                &zero_metas,
                &BundleDiffView::default(),
                &watch
            ),
            None
        );

        // 2. Contract creation at tx 0 + 38 ordinary txs + higher-priority custody tx at index 39
        //    + tail txs 40..55: MUST return Some(39) (NOT cut off at 32 successes!).
        let mut metas: Vec<Ch3TxMeta> = (0..55u32)
            .map(|i| Ch3TxMeta {
                tx_index: i,
                sender: Address::repeat_byte(
                    u8::try_from((i % 200).saturating_add(1)).unwrap_or(1),
                ),
                to: if i == 0 {
                    None
                } else if i == 39 {
                    Some(custody_addr)
                } else {
                    Some(ordinary_to)
                },
                succeeded: true,
            })
            .collect();
        let diff = BundleDiffView {
            first_block: block_number,
            account_diffs: vec![AccountDiff {
                address: deployed_addr,
                status: AccountTransitionKind::Created,
                prev_nonce: 0,
                next_nonce: 1,
                prev_balance: U256::ZERO,
                next_balance: U256::ZERO,
                prev_codehash: KECCAK256_EMPTY,
                next_codehash: codehash,
            }],
            deployed_codes: vec![DeployedCodeDiff {
                codehash,
                bytecode: Bytes::clone(&code),
            }],
            ..BundleDiffView::default()
        };
        assert_eq!(
            channel3_replay_prefix_end(block_number, &metas, &diff, &watch),
            Some(39)
        );

        // Compare directly against ThreeChannelExtractor::extract_block!
        let mut frame = sample_block_frame(Chain::Base, 0);
        frame.header.number = block_number;
        frame.transactions = metas
            .iter()
            .map(|m| RawCommittedTx {
                tx_index: m.tx_index,
                tx_hash: B256::with_last_byte(u8::try_from(m.tx_index).unwrap_or(0)),
                sender: m.sender,
                to: m.to,
                raw_eip2718: Bytes::new(),
                status_code: TxExecutionStatus::Succeeded,
                gas_used: 21_000,
            })
            .collect();
        let res = ThreeChannelExtractor::new(Chain::Base)
            .extract_block(&frame, &diff, &watch, None)
            .expect("extract");
        let expected_max = res.ch3_admitted.iter().map(|c| c.tx_index).max();
        assert_eq!(expected_max, Some(39));

        // 3. Bridge-topic-only log at index 42 (unwatched address!) MUST also be captured in
        //    Bucket 1 even when a contract is created.
        if let Some(tx42) = metas.get_mut(42) {
            tx42.to = Some(ordinary_to);
        }
        let mut diff_bridge = diff;
        diff_bridge
            .receipt_logs
            .push(hpm_exex_core::CommittedReceiptLog {
                block_number,
                tx_index: 42,
                tx_hash: B256::repeat_byte(0x42),
                log_index: 0,
                address: Address::repeat_byte(0x77),
                topics: SmallVec::from_slice(&[topic_sol::MessageSent::SIGNATURE_HASH]),
                data: Bytes::new(),
            });
        assert_eq!(
            channel3_replay_prefix_end(block_number, &metas, &diff_bridge, &watch),
            Some(42)
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity test proving warm Channel-3 + prefix pruning matches cold full-prefix replay across disjoint, conflicting, router-mutating, and multi-block scenarios"
    )]
    fn ch3_prefix_pruning_and_warm_session_match_cold_full_prefix_bit_for_bit() {
        use alloy_consensus::{Signed, TxEip1559, TxEnvelope};
        use alloy_eips::eip2718::Encodable2718;
        use alloy_primitives::{Signature, TxKind};
        use hpm_exex_core::{RawCommittedTx, TxExecutionStatus};
        use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        let encode_tx = |nonce: u64, to: Address, value: U256, input: Bytes, hash_seed: u8| {
            let tx = TxEip1559 {
                chain_id: Chain::EthereumMainnet.chain_id().0,
                nonce,
                gas_limit: 200_000,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 1_000_000,
                to: TxKind::Call(to),
                value,
                access_list: alloy_eips::eip2930::AccessList::default(),
                input,
            };
            Bytes::from(
                TxEnvelope::Eip1559(Signed::new_unchecked(
                    tx,
                    Signature::test_signature(),
                    B256::repeat_byte(hash_seed),
                ))
                .encoded_2718(),
            )
        };

        let cold_replay_target = |frame: &CanonicalBlockFrame,
                                  reader: &CanonicalStateReader,
                                  target_idx: u32| {
            let sim = ChainSimulator::for_header(
                frame.to_snapshot_header(),
                SimulationBlockMode::HistoricalReplay,
                Address::ZERO,
                BaseL1FeeConfig::LoadFromPredeploy,
            )
            .expect("cold sim")
            .with_memory_limit_bytes(DEFAULT_SIM_MEMORY_LIMIT_BYTES);
            let mut sess = Evm2ReplaySession::with_layers(sim, reader, None, None);
            let pred_opts = ReplayOptions::fast_uninspected(DEFAULT_SIM_MEMORY_LIMIT_BYTES);
            let tgt_opts =
                ReplayOptions::candidate_screening(4_096, DEFAULT_SIM_MEMORY_LIMIT_BYTES);
            for tx in &frame.transactions {
                if tx.tx_index < target_idx {
                    let _ = sess
                        .execute_raw_eip2718_tx(tx.raw_eip2718.as_ref(), Some(tx.sender), pred_opts)
                        .expect("cold pred");
                } else if tx.tx_index == target_idx {
                    return Some(
                        sess.execute_raw_eip2718_tx(
                            tx.raw_eip2718.as_ref(),
                            Some(tx.sender),
                            tgt_opts,
                        )
                        .expect("cold target"),
                    );
                }
            }
            None
        };

        // Contract A (Oracle): writes calldata[0..32] into slot 0; if calldata is empty, returns SLOAD(0).
        // CALLDATASIZE ISZERO PUSH1 read_pc JUMPI PUSH1 0 CALLDATALOAD PUSH1 0 SSTORE STOP
        // JUMPDEST PUSH1 0 SLOAD PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
        let oracle_code: &[u8] = &[
            0x36, 0x15, 0x60, 0x0d, 0x57, 0x60, 0x00, 0x35, 0x60, 0x00, 0x55, 0x00, 0x00, 0x5b,
            0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        let oracle_addr = Address::repeat_byte(0xC1);

        // Contract B (Target Pool): STATICCALLs `oracle_addr`, takes returned word, adds 1, stores in slot 8!
        // PUSH1 32 PUSH1 0 PUSH1 0 PUSH1 0 PUSH20 oracle GAS STATICCALL POP
        // PUSH1 0 MLOAD PUSH1 1 ADD PUSH1 8 SSTORE STOP
        let mut target_code = vec![0x60, 0x20, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73];
        target_code.extend_from_slice(oracle_addr.as_slice());
        target_code.extend_from_slice(&[
            0x5a, 0xfa, 0x50, 0x60, 0x00, 0x51, 0x60, 0x01, 0x01, 0x60, 0x08, 0x55, 0x00,
        ]);
        let target_addr = Address::repeat_byte(0xC2);

        // Contract C (Noise): pure SSTORE(0, 7) with zero external calls.
        let noise_code: &[u8] = &[0x60, 0x07, 0x60, 0x00, 0x55, 0x00];
        let noise_addr = Address::repeat_byte(0xC3);

        // Contract D (Router with CALL): forwards calldata to `oracle_addr` via CALL!
        let mut router_code = vec![
            0x36, 0x60, 0x00, 0x60, 0x00, 0x37, 0x60, 0x00, 0x60, 0x00, 0x36, 0x60, 0x00, 0x60,
            0x00, 0x73,
        ];
        router_code.extend_from_slice(oracle_addr.as_slice());
        router_code.extend_from_slice(&[0x5a, 0xf1, 0x50, 0x00]);
        let router_addr = Address::repeat_byte(0xC4);

        let mut witness = OfflineWitnessSnapshot::new();
        let _ = witness.insert_contract(oracle_addr, oracle_code, U256::ZERO, 1);
        witness.insert_storage(oracle_addr, U256::ZERO, U256::from(10u64));
        let _ = witness.insert_contract(target_addr, &target_code, U256::ZERO, 1);
        let _ = witness.insert_contract(noise_addr, noise_code, U256::ZERO, 1);
        let _ = witness.insert_contract(router_addr, &router_code, U256::ZERO, 1);
        for i in 0u32..40u32 {
            let mut sb = [0u8; 20];
            sb[0] = 0x11;
            sb[19] = u8::try_from(i.saturating_add(1)).unwrap_or(1);
            witness.insert_eoa(Address::new(sb), U256::from(10u128.pow(18)), 0);
        }
        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            witness,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));

        let sender_of = |i: u32| {
            let mut sb = [0u8; 20];
            sb[0] = 0x11;
            sb[19] = u8::try_from(i.saturating_add(1)).unwrap_or(1);
            Address::new(sb)
        };

        let mut watch = ExtractionWatchSets::for_chain(Chain::EthereumMainnet);
        watch.watched_bridges.insert(target_addr);
        watch.rebuild_addr_flags();

        let extractor =
            ThreeChannelExtractor::new(Chain::EthereumMainnet).with_time_budget_ms(5_000);

        // --- Scenario 1: 30 disjoint predecessors (ETH transfers + noise SSTORE) + target #30 ---
        let mut frame1 = sample_block_frame(Chain::EthereumMainnet, 0);
        frame1.header.number = 2_001;
        frame1.excess_blob_gas = Some(0);
        for i in 0u32..30u32 {
            let (dest, val, gas) = if i % 2 == 0 {
                (Address::repeat_byte(0xD1), U256::from(100u64), 21_000u64)
            } else {
                (noise_addr, U256::ZERO, 43_000u64)
            };
            frame1.transactions.push(RawCommittedTx {
                tx_index: i,
                tx_hash: B256::from(U256::from(i.saturating_add(1)).to_be_bytes::<32>()),
                sender: sender_of(i),
                to: Some(dest),
                raw_eip2718: encode_tx(
                    0,
                    dest,
                    val,
                    Bytes::new(),
                    u8::try_from(i.saturating_add(1)).unwrap_or(1),
                ),
                status_code: TxExecutionStatus::Succeeded,
                gas_used: gas,
            });
        }
        frame1.transactions.push(RawCommittedTx {
            tx_index: 30,
            tx_hash: B256::repeat_byte(0xEE),
            sender: sender_of(30),
            to: Some(target_addr),
            raw_eip2718: encode_tx(0, target_addr, U256::ZERO, Bytes::new(), 0xEE),
            status_code: TxExecutionStatus::Succeeded,
            gas_used: 60_000,
        });

        let diff1 = BundleDiffView {
            first_block: 2_001,
            ..BundleDiffView::default()
        };
        let cold1 = cold_replay_target(&frame1, &reader, 30).expect("cold1 target");
        let warm1 = extractor
            .extract_block(&frame1, &diff1, &watch, Some(&reader))
            .expect("warm disjoint extract");
        let t1 = warm1.ch3_traces.first().expect("trace 1");
        assert_eq!(t1.succeeded, cold1.is_success());
        assert_eq!(t1.gas_used, cold1.gas_used);
        assert_eq!(t1.call_frames.len(), cold1.call_frames.len());
        assert_eq!(
            t1.state_delta
                .storage
                .get(&target_addr)
                .and_then(|s| s.slots.get(&U256::from(8u64)).copied()),
            Some(U256::from(11u64)) // 10 + 1
        );

        // --- Scenario 2: Conflicting bounded predecessor #10 updates `oracle_addr` to 777! ---
        // Optimistic replay on S0 sees oracle=10, detects `oracle_addr` in R(target) conflicts with
        // tx #10's write set, builds backward closure retaining tx #10, and produces exact 777 + 1 = 778!
        let mut frame2 = frame1.clone();
        frame2.header.number = 2_002;
        frame2.header.hash = B256::repeat_byte(0xB2);
        let oracle_val_777 = Bytes::from(U256::from(777u64).to_be_bytes::<32>().to_vec());
        if let Some(tx10) = frame2.transactions.get_mut(10) {
            tx10.to = Some(oracle_addr);
            tx10.gas_used = 45_000;
            tx10.raw_eip2718 = encode_tx(0, oracle_addr, U256::ZERO, oracle_val_777, 0x55);
        }
        let diff2 = BundleDiffView {
            first_block: 2_002,
            ..BundleDiffView::default()
        };
        let cold2 = cold_replay_target(&frame2, &reader, 30).expect("cold2 target");
        let warm2 = extractor
            .extract_block(&frame2, &diff2, &watch, Some(&reader))
            .expect("warm conflicting extract");
        let t2 = warm2.ch3_traces.first().expect("trace 2");
        assert_eq!(t2.succeeded, cold2.is_success());
        assert_eq!(t2.gas_used, cold2.gas_used);
        assert_eq!(t2.call_frames.len(), cold2.call_frames.len());
        assert_eq!(
            t2.state_delta
                .storage
                .get(&target_addr)
                .and_then(|s| s.slots.get(&U256::from(8u64)).copied()),
            Some(U256::from(778u64)),
            "conflicting bounded predecessor mutating STATICCALLed oracle must be retained"
        );

        // --- Scenario 3: UnknownExternal router predecessor #12 mutates `oracle_addr` to 999! ---
        let mut frame3 = frame1;
        frame3.header.number = 2_003;
        frame3.header.hash = B256::repeat_byte(0xB3);
        let oracle_val_999 = Bytes::from(U256::from(999u64).to_be_bytes::<32>().to_vec());
        if let Some(tx12) = frame3.transactions.get_mut(12) {
            tx12.to = Some(router_addr);
            tx12.gas_used = 60_000;
            tx12.raw_eip2718 = encode_tx(0, router_addr, U256::ZERO, oracle_val_999, 0x66);
        }
        let diff3 = BundleDiffView {
            first_block: 2_003,
            ..BundleDiffView::default()
        };
        let cold3 = cold_replay_target(&frame3, &reader, 30).expect("cold3 target");
        let warm3 = extractor
            .extract_block(&frame3, &diff3, &watch, Some(&reader))
            .expect("warm router extract");
        let t3 = warm3.ch3_traces.first().expect("trace 3");
        assert_eq!(t3.succeeded, cold3.is_success());
        assert_eq!(t3.gas_used, cold3.gas_used);
        assert_eq!(t3.call_frames.len(), cold3.call_frames.len());
        assert_eq!(
            t3.state_delta
                .storage
                .get(&target_addr)
                .and_then(|s| s.slots.get(&U256::from(8u64)).copied()),
            Some(U256::from(1000u64)),
            "UnknownExternal router predecessor mutating oracle via CALL must be retained"
        );
    }

    #[test]
    fn ch3_time_budget_enforced_during_predecessor_prefix_when_replayed_count_is_zero() {
        use alloy_consensus::{Signed, TxEip1559, TxEnvelope};
        use alloy_eips::eip2718::Encodable2718;
        use alloy_primitives::{Signature, TxKind};
        use hpm_exex_core::{RawCommittedTx, TxExecutionStatus};
        use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        let target_addr = Address::repeat_byte(0xE1);
        let router_addr = Address::repeat_byte(0xE2);
        let target_code: &[u8] = &[0x60, 0x01, 0x60, 0x00, 0x55, 0x00];
        // Router with CALL opcode so predecessors classify as UnknownExternal and execute in prefix!
        let mut router_code = vec![
            0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73,
        ];
        router_code.extend_from_slice(target_addr.as_slice());
        router_code.extend_from_slice(&[0x5a, 0xf1, 0x50, 0x00]);

        let mut witness = OfflineWitnessSnapshot::new();
        let _ = witness.insert_contract(target_addr, target_code, U256::ZERO, 1);
        let _ = witness.insert_contract(router_addr, &router_code, U256::ZERO, 1);

        let mut frame = sample_block_frame(Chain::EthereumMainnet, 0);
        frame.header.number = 3_000;
        frame.excess_blob_gas = Some(0);
        for i in 0u32..10u32 {
            let mut sb = [0u8; 20];
            sb[0] = 0x22;
            sb[19] = u8::try_from(i.saturating_add(1)).unwrap_or(1);
            let sender = Address::new(sb);
            witness.insert_eoa(sender, U256::from(10u128.pow(18)), 0);
            let dest = if i == 9 { target_addr } else { router_addr };
            let tx = TxEip1559 {
                chain_id: Chain::EthereumMainnet.chain_id().0,
                nonce: 0,
                gas_limit: 150_000,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 1_000_000,
                to: TxKind::Call(dest),
                value: U256::ZERO,
                access_list: alloy_eips::eip2930::AccessList::default(),
                input: Bytes::new(),
            };
            let raw = Bytes::from(
                TxEnvelope::Eip1559(Signed::new_unchecked(
                    tx,
                    Signature::test_signature(),
                    B256::repeat_byte(u8::try_from(i.saturating_add(1)).unwrap_or(1)),
                ))
                .encoded_2718(),
            );
            frame.transactions.push(RawCommittedTx {
                tx_index: i,
                tx_hash: B256::repeat_byte(u8::try_from(i.saturating_add(1)).unwrap_or(1)),
                sender,
                to: Some(dest),
                raw_eip2718: raw,
                status_code: TxExecutionStatus::Succeeded,
                gas_used: 50_000,
            });
        }

        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            witness,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let mut watch = ExtractionWatchSets::for_chain(Chain::EthereumMainnet);
        watch.watched_bridges.insert(target_addr);
        watch.rebuild_addr_flags();

        // Zero-ms budget must trip during predecessor prefix BEFORE executing target #9!
        let extractor = ThreeChannelExtractor::new(Chain::EthereumMainnet).with_time_budget_ms(0);
        let diff = BundleDiffView {
            first_block: 3_000,
            ..BundleDiffView::default()
        };
        let res = extractor
            .extract_block(&frame, &diff, &watch, Some(&reader))
            .expect("zero-ms budget trims cleanly without error");
        assert_eq!(
            res.ch3_traces.len(),
            0,
            "zero-ms budget must halt during predecessor prefix even when replayed_count == 0"
        );
        assert_eq!(res.ch3_trimmed_count, 1);
        assert!(
            res.warnings
                .iter()
                .any(|w| w.diag_code() == hpm_domain::DiagCode::W9251),
            "must emit W9251 when budget expires during predecessor prefix"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression test verifying two-hop registry->oracle dependency revalidation with both zero and non-zero Phase-1 prefix cutoffs"
    )]
    fn ch3_revalidates_target_dependencies_on_two_hop_registry_oracle_indirection() {
        use alloy_consensus::{Signed, TxEip1559, TxEnvelope};
        use alloy_eips::eip2718::Encodable2718;
        use alloy_primitives::{Signature, TxKind};
        use hpm_exex_core::{RawCommittedTx, TxExecutionStatus};
        use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        let encode_tx = |nonce: u64, to: Address, value: U256, input: Bytes, hash_seed: u8| {
            let tx = TxEip1559 {
                chain_id: Chain::EthereumMainnet.chain_id().0,
                nonce,
                gas_limit: 250_000,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 1_000_000,
                to: TxKind::Call(to),
                value,
                access_list: alloy_eips::eip2930::AccessList::default(),
                input,
            };
            Bytes::from(
                TxEnvelope::Eip1559(Signed::new_unchecked(
                    tx,
                    Signature::test_signature(),
                    B256::repeat_byte(hash_seed),
                ))
                .encoded_2718(),
            )
        };

        let cold_replay_target = |frame: &CanonicalBlockFrame,
                                  reader: &CanonicalStateReader,
                                  target_idx: u32| {
            let sim = ChainSimulator::for_header(
                frame.to_snapshot_header(),
                SimulationBlockMode::HistoricalReplay,
                Address::ZERO,
                BaseL1FeeConfig::LoadFromPredeploy,
            )
            .expect("cold sim")
            .with_memory_limit_bytes(DEFAULT_SIM_MEMORY_LIMIT_BYTES);
            let mut sess = Evm2ReplaySession::with_layers(sim, reader, None, None);
            let pred_opts = ReplayOptions::fast_uninspected(DEFAULT_SIM_MEMORY_LIMIT_BYTES);
            let tgt_opts =
                ReplayOptions::candidate_screening(4_096, DEFAULT_SIM_MEMORY_LIMIT_BYTES);
            for tx in &frame.transactions {
                if tx.tx_index < target_idx {
                    let _ = sess
                        .execute_raw_eip2718_tx(tx.raw_eip2718.as_ref(), Some(tx.sender), pred_opts)
                        .expect("cold pred");
                } else if tx.tx_index == target_idx {
                    return Some(
                        sess.execute_raw_eip2718_tx(
                            tx.raw_eip2718.as_ref(),
                            Some(tx.sender),
                            tgt_opts,
                        )
                        .expect("cold target"),
                    );
                }
            }
            None
        };

        // Bounded cell contract (zero external opcodes): writes calldata[0..32] into slot 0 when
        // calldata is non-empty; otherwise returns SLOAD(0).
        let cell_code: &[u8] = &[
            0x36, 0x15, 0x60, 0x0d, 0x57, 0x60, 0x00, 0x35, 0x60, 0x00, 0x55, 0x00, 0x00, 0x5b,
            0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        let oracle_a = Address::repeat_byte(0xA1);
        let oracle_b = Address::repeat_byte(0xA2);
        let registry = Address::repeat_byte(0xA3);
        let aux_cell = Address::repeat_byte(0xA4);
        let noise_addr = Address::repeat_byte(0xA5);
        let target_addr = Address::repeat_byte(0xA6);
        let router_addr = Address::repeat_byte(0xA7);

        let noise_code: &[u8] = &[0x60, 0x07, 0x60, 0x00, 0x55, 0x00];

        // UnknownExternal router (contains CALL opcode 0xf1): forwards calldata to `aux_cell`.
        let mut router_code = vec![
            0x36, 0x60, 0x00, 0x60, 0x00, 0x37, 0x60, 0x00, 0x60, 0x00, 0x36, 0x60, 0x00, 0x60,
            0x00, 0x73,
        ];
        router_code.extend_from_slice(aux_cell.as_slice());
        router_code.extend_from_slice(&[0x5a, 0xf1, 0x50, 0x00]);

        // Target Pool:
        //   1. STATICCALL(registry) -> selected oracle address at mem[0..32]
        //   2. STATICCALL(MLOAD(0)) -> selected oracle's slot 0 value at mem[0..32]; store at mem[32..64]
        //   3. STATICCALL(aux_cell) -> bonus value at mem[0..32]
        //   4. SSTORE(slot 8, price + bonus + 1)
        let mut target_code = vec![0x60, 0x20, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73];
        target_code.extend_from_slice(registry.as_slice());
        target_code.extend_from_slice(&[
            0x5a, 0xfa, 0x50, // STATICCALL(registry), POP
            0x60, 0x20, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x51, 0x5a, 0xfa,
            0x50, // STATICCALL(MLOAD(0)), POP
            0x60, 0x00, 0x51, 0x60, 0x20, 0x52, // mem[32..64] = price
            0x60, 0x20, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73,
        ]);
        target_code.extend_from_slice(aux_cell.as_slice());
        target_code.extend_from_slice(&[
            0x5a, 0xfa, 0x50, // STATICCALL(aux_cell), POP
            0x60, 0x00, 0x51, // bonus
            0x60, 0x20, 0x51, // price
            0x01, // price + bonus
            0x60, 0x01, 0x01, // price + bonus + 1
            0x60, 0x08, 0x55, 0x00, // SSTORE(8, ...), STOP
        ]);

        let sender_of = |i: u32| {
            let mut sb = [0u8; 20];
            sb[0] = 0x33;
            sb[19] = u8::try_from(i.saturating_add(1)).unwrap_or(1);
            Address::new(sb)
        };

        let mut witness = OfflineWitnessSnapshot::new();
        let _ = witness.insert_contract(oracle_a, cell_code, U256::ZERO, 1);
        witness.insert_storage(oracle_a, U256::ZERO, U256::from(10u64));
        let _ = witness.insert_contract(oracle_b, cell_code, U256::ZERO, 1);
        witness.insert_storage(oracle_b, U256::ZERO, U256::from(20u64));
        let _ = witness.insert_contract(registry, cell_code, U256::ZERO, 1);
        witness.insert_storage(
            registry,
            U256::ZERO,
            U256::from_be_slice(oracle_a.as_slice()),
        );
        let _ = witness.insert_contract(aux_cell, cell_code, U256::ZERO, 1);
        witness.insert_storage(aux_cell, U256::ZERO, U256::ZERO);
        let _ = witness.insert_contract(noise_addr, noise_code, U256::ZERO, 1);
        let _ = witness.insert_contract(target_addr, &target_code, U256::ZERO, 1);
        let _ = witness.insert_contract(router_addr, &router_code, U256::ZERO, 1);
        for i in 0u32..32u32 {
            witness.insert_eoa(sender_of(i), U256::from(10u128.pow(18)), 0);
        }
        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            witness,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));

        let mut watch = ExtractionWatchSets::for_chain(Chain::EthereumMainnet);
        watch.watched_bridges.insert(target_addr);
        watch.rebuild_addr_flags();

        let extractor =
            ThreeChannelExtractor::new(Chain::EthereumMainnet).with_time_budget_ms(5_000);
        let oracle_b_word = Bytes::from(
            U256::from_be_slice(oracle_b.as_slice())
                .to_be_bytes::<32>()
                .to_vec(),
        );

        // --- Subtest A (`prefix_cutoff == 0`): tx0 writes oracle_b = 777, tx11 switches registry
        // from oracle_a -> oracle_b, interspersed with 19 disjoint noise txs, target at tx21. ---
        let mut frame_a = sample_block_frame(Chain::EthereumMainnet, 0);
        frame_a.header.number = 4_001;
        frame_a.excess_blob_gas = Some(0);
        let val_777 = Bytes::from(U256::from(777u64).to_be_bytes::<32>().to_vec());
        for i in 0u32..22u32 {
            let (dest, input, gas) = match i {
                0 => (oracle_b, val_777.clone(), 45_000u64),
                11 => (registry, oracle_b_word.clone(), 45_000u64),
                21 => (target_addr, Bytes::new(), 120_000u64),
                _ => (noise_addr, Bytes::new(), 43_000u64),
            };
            frame_a.transactions.push(RawCommittedTx {
                tx_index: i,
                tx_hash: B256::from(U256::from(i.saturating_add(1)).to_be_bytes::<32>()),
                sender: sender_of(i),
                to: Some(dest),
                raw_eip2718: encode_tx(
                    0,
                    dest,
                    U256::ZERO,
                    input,
                    u8::try_from(i.saturating_add(1)).unwrap_or(1),
                ),
                status_code: TxExecutionStatus::Succeeded,
                gas_used: gas,
            });
        }
        let diff_a = BundleDiffView {
            first_block: 4_001,
            ..BundleDiffView::default()
        };
        let cold_a = cold_replay_target(&frame_a, &reader, 21).expect("cold_a target");
        let warm_a = extractor
            .extract_block(&frame_a, &diff_a, &watch, Some(&reader))
            .expect("warm two-hop extract A");
        let trace_a = warm_a.ch3_traces.first().expect("trace A");
        assert_eq!(trace_a.succeeded, cold_a.is_success());
        assert_eq!(trace_a.gas_used, cold_a.gas_used);
        assert_eq!(trace_a.call_frames, cold_a.call_frames);
        assert_eq!(trace_a.state_delta.storage, cold_a.state_delta.storage);
        assert_eq!(
            trace_a
                .state_delta
                .storage
                .get(&target_addr)
                .and_then(|s| s.slots.get(&U256::from(8u64)).copied()),
            Some(U256::from(778u64)),
            "two-hop registry->oracle B revalidation must read fresh oracle_b (777 + 1 = 778), never stale 20 + 1"
        );

        // --- Subtest B (`prefix_cutoff == 1`): tx0 is UnknownExternal router setting aux_cell =
        // 1000, tx1 writes oracle_b = 888, tx6 switches registry -> oracle_b, target at tx11. ---
        // Verifies Phase-1 overlay save/restore across closure expansion rounds!
        let mut frame_b = sample_block_frame(Chain::EthereumMainnet, 0);
        frame_b.header.number = 4_002;
        frame_b.header.hash = B256::repeat_byte(0xD2);
        frame_b.excess_blob_gas = Some(0);
        let val_1000 = Bytes::from(U256::from(1_000u64).to_be_bytes::<32>().to_vec());
        let val_888 = Bytes::from(U256::from(888u64).to_be_bytes::<32>().to_vec());
        for i in 0u32..12u32 {
            let (dest, input, gas) = match i {
                0 => (router_addr, val_1000.clone(), 80_000u64),
                1 => (oracle_b, val_888.clone(), 45_000u64),
                6 => (registry, oracle_b_word.clone(), 45_000u64),
                11 => (target_addr, Bytes::new(), 120_000u64),
                _ => (noise_addr, Bytes::new(), 43_000u64),
            };
            frame_b.transactions.push(RawCommittedTx {
                tx_index: i,
                tx_hash: B256::from(U256::from(i.saturating_add(100)).to_be_bytes::<32>()),
                sender: sender_of(i),
                to: Some(dest),
                raw_eip2718: encode_tx(
                    0,
                    dest,
                    U256::ZERO,
                    input,
                    u8::try_from(i.saturating_add(100)).unwrap_or(100),
                ),
                status_code: TxExecutionStatus::Succeeded,
                gas_used: gas,
            });
        }
        let diff_b = BundleDiffView {
            first_block: 4_002,
            ..BundleDiffView::default()
        };
        let cold_b = cold_replay_target(&frame_b, &reader, 11).expect("cold_b target");
        let warm_b = extractor
            .extract_block(&frame_b, &diff_b, &watch, Some(&reader))
            .expect("warm two-hop extract B");
        let trace_b = warm_b.ch3_traces.first().expect("trace B");
        assert_eq!(trace_b.succeeded, cold_b.is_success());
        assert_eq!(trace_b.gas_used, cold_b.gas_used);
        assert_eq!(trace_b.call_frames, cold_b.call_frames);
        assert_eq!(trace_b.state_delta.storage, cold_b.state_delta.storage);
        assert_eq!(
            trace_b
                .state_delta
                .storage
                .get(&target_addr)
                .and_then(|s| s.slots.get(&U256::from(8u64)).copied()),
            Some(U256::from(1_889u64)),
            "two-hop revalidation after non-zero Phase-1 prefix must preserve Phase-1 state (888 + 1000 + 1 = 1889)"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression test verifying multi-target conflict fallback still emits traces when candidate admission populated out.warnings"
    )]
    fn ch3_multi_target_conflict_falls_back_sequentially_even_when_candidates_were_trimmed() {
        use alloy_consensus::{Signed, TxEip1559, TxEnvelope};
        use alloy_eips::eip2718::Encodable2718;
        use alloy_primitives::{Signature, TxKind};
        use hpm_exex_core::{RawCommittedTx, TxExecutionStatus};
        use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        let encode_tx = |nonce: u64, to: Address, input: Bytes, hash_seed: u8| {
            let tx = TxEip1559 {
                chain_id: Chain::EthereumMainnet.chain_id().0,
                nonce,
                gas_limit: 200_000,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 1_000_000,
                to: TxKind::Call(to),
                value: U256::ZERO,
                access_list: alloy_eips::eip2930::AccessList::default(),
                input,
            };
            Bytes::from(
                TxEnvelope::Eip1559(Signed::new_unchecked(
                    tx,
                    Signature::test_signature(),
                    B256::repeat_byte(hash_seed),
                ))
                .encoded_2718(),
            )
        };

        let oracle_code: &[u8] = &[
            0x36, 0x15, 0x60, 0x0d, 0x57, 0x60, 0x00, 0x35, 0x60, 0x00, 0x55, 0x00, 0x00, 0x5b,
            0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        let oracle_addr = Address::repeat_byte(0xF1);
        let noise_addr = Address::repeat_byte(0xF2);
        let target_addr = Address::repeat_byte(0xF3);
        let noise_code: &[u8] = &[0x60, 0x07, 0x60, 0x00, 0x55, 0x00];

        // Target Pool: STATICCALL(oracle_addr), adds `price + SLOAD(8)`, stores back in slot 8.
        // Thus tx3 writes 0 + 555 = 555, and tx4 writes 555 + 555 = 1110!
        let mut target_code = vec![0x60, 0x20, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73];
        target_code.extend_from_slice(oracle_addr.as_slice());
        target_code.extend_from_slice(&[
            0x5a, 0xfa, 0x50, 0x60, 0x00, 0x51, 0x60, 0x08, 0x54, 0x01, 0x60, 0x08, 0x55, 0x00,
        ]);

        let sender_of = |i: u32| {
            let mut sb = [0u8; 20];
            sb[0] = 0x44;
            sb[19] = u8::try_from(i.saturating_add(1)).unwrap_or(1);
            Address::new(sb)
        };

        let mut witness = OfflineWitnessSnapshot::new();
        let _ = witness.insert_contract(oracle_addr, oracle_code, U256::ZERO, 1);
        witness.insert_storage(oracle_addr, U256::ZERO, U256::from(10u64));
        let _ = witness.insert_contract(noise_addr, noise_code, U256::ZERO, 1);
        let _ = witness.insert_contract(target_addr, &target_code, U256::ZERO, 1);
        for i in 0u32..10u32 {
            witness.insert_eoa(sender_of(i), U256::from(10u128.pow(18)), 0);
        }
        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            witness,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));

        // Block: tx0 updates oracle to 555 (conflicting bounded predecessor!), tx1..tx2 noise,
        // tx3..tx6 are 4 candidate targets calling `target_addr`.
        // With `max_ch3_txs = 2`, candidate admission trims 2 candidates and populates
        // `out.warnings` BEFORE replay starts. Fast path 2b hits the tx0 conflict and MUST still
        // fall back sequentially to emit exact traces for both admitted targets (tx3 and tx4)!
        let mut frame = sample_block_frame(Chain::EthereumMainnet, 0);
        frame.header.number = 5_001;
        frame.excess_blob_gas = Some(0);
        let val_555 = Bytes::from(U256::from(555u64).to_be_bytes::<32>().to_vec());
        for i in 0u32..7u32 {
            let (dest, input, gas) = match i {
                0 => (oracle_addr, val_555.clone(), 45_000u64),
                1 | 2 => (noise_addr, Bytes::new(), 43_000u64),
                _ => (target_addr, Bytes::new(), 80_000u64),
            };
            frame.transactions.push(RawCommittedTx {
                tx_index: i,
                tx_hash: B256::from(U256::from(i.saturating_add(1)).to_be_bytes::<32>()),
                sender: sender_of(i),
                to: Some(dest),
                raw_eip2718: encode_tx(
                    0,
                    dest,
                    input,
                    u8::try_from(i.saturating_add(1)).unwrap_or(1),
                ),
                status_code: TxExecutionStatus::Succeeded,
                gas_used: gas,
            });
        }

        let mut watch = ExtractionWatchSets::for_chain(Chain::EthereumMainnet);
        watch.watched_bridges.insert(target_addr);
        watch.rebuild_addr_flags();

        let diff = BundleDiffView {
            first_block: 5_001,
            ..BundleDiffView::default()
        };

        let extractor = ThreeChannelExtractor::new(Chain::EthereumMainnet)
            .with_max_ch3_txs(2)
            .with_time_budget_ms(5_000);
        let res = extractor
            .extract_block(&frame, &diff, &watch, Some(&reader))
            .expect("trimmed multi-target conflict fallback must succeed");

        assert_eq!(res.ch3_admitted.len(), 2);
        assert_eq!(
            res.ch3_trimmed_count, 2,
            "admission trimmed 2 of 4 candidates"
        );
        assert_eq!(
            res.warnings.len(),
            1,
            "only the candidate admission trim warning should be emitted (not a time-budget timeout)"
        );
        assert_eq!(
            res.ch3_traces.len(),
            2,
            "sequential fallback MUST emit traces for both admitted targets despite admission warning in out.warnings"
        );
        for ((expected_idx, expected_slot8), trace) in [(3u32, 555u64), (4u32, 1_110u64)]
            .into_iter()
            .zip(&res.ch3_traces)
        {
            assert_eq!(trace.tx_index, expected_idx);
            assert!(trace.succeeded);
            assert_eq!(
                trace
                    .state_delta
                    .storage
                    .get(&target_addr)
                    .and_then(|s| s.slots.get(&U256::from(8u64)).copied()),
                Some(U256::from(expected_slot8)),
                "admitted target tx {expected_idx} must observe tx0's oracle write (555) and cumulative slot-8 state"
            );
        }

        // Verify a genuine 0 ms speculative multi-target timeout DOES still halt without fallback!
        let extractor_zero_budget = ThreeChannelExtractor::new(Chain::EthereumMainnet)
            .with_max_ch3_txs(2)
            .with_time_budget_ms(0);
        let res_timeout = extractor_zero_budget
            .extract_block(&frame, &diff, &watch, Some(&reader))
            .expect("zero-ms multi-target speculative budget halts cleanly");
        assert_eq!(
            res_timeout.ch3_traces.len(),
            0,
            "genuine speculative time-budget expiry must halt without running sequential fallback"
        );
        assert_eq!(res_timeout.ch3_trimmed_count, 4);
        assert_eq!(
            res_timeout.warnings.len(),
            2,
            "both admission trim warning and speculative timeout warning must be recorded"
        );
    }

    #[test]
    fn channel3_replay_prefix_end_watched_only_matches_extractor_on_noisy_block() {
        let mut watch = ExtractionWatchSets::for_chain(Chain::Base);
        let watched_pool = address!("7000000000000000000000000000000000000005");
        let silent_pool = address!("7000000000000000000000000000000000000006");
        watch.watch_pool(watched_pool);
        watch.watch_pool(silent_pool);

        let transfer_topic = keccak256(b"Transfer(address,address,uint256)");
        let txs: Vec<Ch3TxMeta> = (0..120u32)
            .map(|i| Ch3TxMeta {
                tx_index: i,
                sender: Address::from_slice(&[0xA1; 20]),
                to: Some(Address::from_slice(&[0xB2; 20])),
                succeeded: true,
            })
            .collect();

        // 1. Noisy block with 1,200 unwatched logs + 2 logs (one LOG0!) on watched_pool across txs 17 & 63.
        let mut logs = Vec::with_capacity(1_202);
        for i in 0..1_200u32 {
            let mut addr_bytes = [0x99u8; 20];
            addr_bytes[16..20].copy_from_slice(&(i % 250).to_be_bytes());
            logs.push(hpm_exex_core::CommittedReceiptLog {
                block_number: 500,
                tx_index: i % 120,
                tx_hash: B256::repeat_byte(u8::try_from(i % 250).unwrap_or(1)),
                log_index: i,
                address: Address::new(addr_bytes),
                topics: vec![transfer_topic].into(),
                data: Bytes::new(),
            });
        }
        logs.push(hpm_exex_core::CommittedReceiptLog {
            block_number: 500,
            tx_index: 17,
            tx_hash: B256::repeat_byte(0x17),
            log_index: 1_200,
            address: watched_pool,
            topics: SmallVec::new(), // LOG0 on watched address must still count for Trigger 2 & suppress silent write!
            data: Bytes::new(),
        });
        logs.push(hpm_exex_core::CommittedReceiptLog {
            block_number: 500,
            tx_index: 63,
            tx_hash: B256::repeat_byte(0x63),
            log_index: 1_201,
            address: watched_pool,
            topics: vec![transfer_topic].into(),
            data: Bytes::new(),
        });
        let diff_contention = BundleDiffView {
            first_block: 500,
            storage_diffs: vec![StorageSlotDiff {
                address: watched_pool,
                slot: U256::from(8u64),
                prev_value: U256::from(1u64),
                next_value: U256::from(2u64),
            }],
            receipt_logs: logs,
            ..BundleDiffView::default()
        };
        assert_eq!(
            channel3_replay_prefix_end(500, &txs, &diff_contention, &watch),
            Some(63),
            "watched-only LOG0 + Transfer contention must report exact max tx index 63"
        );

        // 2. Adding a silent storage write on `silent_pool` (zero logs) escalates to Trigger 0!
        let mut diff_silent = diff_contention;
        diff_silent.storage_diffs.push(StorageSlotDiff {
            address: silent_pool,
            slot: U256::from(8u64),
            prev_value: U256::from(10u64),
            next_value: U256::from(20u64),
        });
        assert_eq!(
            channel3_replay_prefix_end(500, &txs, &diff_silent, &watch),
            Some(u32::try_from(MAX_CH3_TXS_PER_BLOCK.saturating_sub(1)).expect("cap")),
            "silent watched mutation must trigger bucket 0 prefix cap"
        );
    }

    #[test]
    fn exex_indexer_engine_and_extractor_are_send_for_reth_exex_hosts() {
        const _: fn() = || {
            fn assert_send<T: Send>() {}
            fn assert_sync<T: Sync>() {}
            assert_send::<crate::ExExIndexerEngine>();
            assert_send::<ThreeChannelExtractor>();
            assert_sync::<ThreeChannelExtractor>();
        };

        // Also exercise moving `ThreeChannelExtractor` across a spawned thread boundary.
        let extractor = ThreeChannelExtractor::new(Chain::Base);
        let handle = std::thread::spawn(move || extractor.chain);
        assert_eq!(handle.join().ok(), Some(Chain::Base));
    }

    fn reference_scan_bytecode_effects(code: &[u8]) -> BytecodeEffects {
        if extract_eip7702_delegate(code).is_some() {
            return BytecodeEffects {
                flags: BYTECODE_CAN_WRITE_EXTERNAL
                    | BYTECODE_CAN_READ_EXTERNAL
                    | BYTECODE_IS_EIP7702,
                eip1167_target: None,
            };
        }
        if let Some(target) = extract_eip1167_clone_target(code) {
            return BytecodeEffects {
                flags: BYTECODE_CAN_WRITE_EXTERNAL | BYTECODE_CAN_READ_EXTERNAL,
                eip1167_target: Some(target),
            };
        }
        let mut flags = 0u8;
        let mut i = 0usize;
        while let Some(&op) = code.get(i) {
            if (0x60..=0x7f).contains(&op) {
                let push_len = usize::from(op.saturating_sub(0x5f));
                i = i.saturating_add(1).saturating_add(push_len);
                continue;
            }
            match op {
                0x31 | 0x3b | 0x3c | 0x3f | 0xfa => {
                    flags |= BYTECODE_CAN_READ_EXTERNAL;
                }
                0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xff => {
                    flags |= BYTECODE_CAN_WRITE_EXTERNAL | BYTECODE_CAN_READ_EXTERNAL;
                    break;
                }
                _ => {}
            }
            i = i.saturating_add(1);
        }
        BytecodeEffects {
            flags,
            eip1167_target: None,
        }
    }

    #[test]
    fn swar_scan_bytecode_effects_matches_scalar_exhaustive_and_push32_chains() {
        assert_eq!(
            scan_bytecode_effects(&[]),
            reference_scan_bytecode_effects(&[])
        );
        for op in 0u8..=255 {
            assert_eq!(
                scan_bytecode_effects(&[op]),
                reference_scan_bytecode_effects(&[op]),
                "single-byte parity mismatch for 0x{op:02x}"
            );
        }

        let mut eip7702 = vec![0xef, 0x01, 0x00];
        eip7702.extend_from_slice(&[0x42; 20]);
        assert_eq!(
            scan_bytecode_effects(&eip7702),
            reference_scan_bytecode_effects(&eip7702)
        );
        let mut eip1167 = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
        eip1167.extend_from_slice(&[0x77; 20]);
        eip1167.extend_from_slice(&[
            0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b,
            0xf3,
        ]);
        assert_eq!(
            scan_bytecode_effects(&eip1167),
            reference_scan_bytecode_effects(&eip1167)
        );

        let push32_chunk: [u8; 33] = [
            0x7f, 0x7f, 0xf1, 0x31, 0xfa, 0xff, 0x3f, 0x7f, 0xf1, 0x31, 0xfa, 0xff, 0x3f, 0x7f,
            0xf1, 0x31, 0xfa, 0xff, 0x3f, 0x7f, 0xf1, 0x31, 0xfa, 0xff, 0x3f, 0x7f, 0xf1, 0x31,
            0xfa, 0xff, 0x3f, 0x7f, 0xf1,
        ];
        for prefix_pad in 0..=34usize {
            for &tail_op in &[
                0x00u8, 0x31, 0x3b, 0x3c, 0x3f, 0xfa, 0xf0, 0xf1, 0xf2, 0xf4, 0xf5, 0xff, 0xfd,
            ] {
                let mut code = vec![0x5b; prefix_pad];
                for _ in 0..16 {
                    code.extend_from_slice(&push32_chunk);
                }
                code.extend_from_slice(&[tail_op, 0x00]);
                assert_eq!(
                    scan_bytecode_effects(&code),
                    reference_scan_bytecode_effects(&code),
                    "PUSH32 chain parity mismatch pad={prefix_pad} tail=0x{tail_op:02x}"
                );
            }
        }
    }

    #[test]
    fn swar_scan_bytecode_effects_matches_scalar_realistic_and_prng_fuzz() {
        let mut base_erc20 = Vec::with_capacity(24_576);
        let realistic_ops: &[u8] = &[
            0x60, 0x80, 0x60, 0x40, 0x52, 0x34, 0x80, 0x15, 0x61, 0x00, 0x10, 0x57, 0x60, 0x00,
            0x80, 0xfd, 0x5b, 0x50, 0x60, 0x04, 0x36, 0x10, 0x61, 0x00, 0x40, 0x57, 0x60, 0x00,
            0x35, 0x60, 0xe0, 0x1c, 0x80, 0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x14, 0x61, 0x00, 0x45,
            0x57, 0x54, 0x55, 0x01, 0x02, 0x14, 0x15, 0x56, 0x5b, 0x90, 0x81, 0x52, 0xf3, 0x3d,
        ];
        while base_erc20.len() < 24_576 {
            base_erc20.extend_from_slice(realistic_ops);
        }
        base_erc20.truncate(24_576);
        assert_eq!(
            scan_bytecode_effects(&base_erc20),
            reference_scan_bytecode_effects(&base_erc20)
        );

        let mut read_only = base_erc20.clone();
        read_only.push(0xfa);
        if let Some(tail) = base_erc20.get(..8192) {
            read_only.extend_from_slice(tail);
        }
        assert_eq!(
            scan_bytecode_effects(&read_only),
            reference_scan_bytecode_effects(&read_only)
        );
        let mut read_then_write = read_only;
        read_then_write.extend_from_slice(&[0xf1, 0x00]);
        assert_eq!(
            scan_bytecode_effects(&read_then_write),
            reference_scan_bytecode_effects(&read_then_write)
        );

        let mut disguised_24k = Vec::with_capacity(24_576);
        while disguised_24k.len() < 24_500 {
            disguised_24k.extend_from_slice(realistic_ops);
            disguised_24k.extend_from_slice(realistic_ops);
            disguised_24k.extend_from_slice(realistic_ops);
            disguised_24k.push(0x7f);
            disguised_24k.extend_from_slice(&[0xf1, 0x31, 0xfa, 0xff, 0xaa, 0xbb, 0xcc, 0xdd]);
            disguised_24k.extend_from_slice(&[0x11; 24]);
        }
        assert_eq!(
            scan_bytecode_effects(&disguised_24k),
            reference_scan_bytecode_effects(&disguised_24k)
        );

        let mut chained_push32_24k = Vec::with_capacity(24_576);
        while chained_push32_24k.len() < 24_500 {
            chained_push32_24k.push(0x7f);
            chained_push32_24k.extend_from_slice(&[0x7f, 0xf1, 0x31, 0xfa, 0xff, 0x3f, 0x7f, 0xf1]);
            chained_push32_24k.extend_from_slice(&[0x7f; 24]);
        }
        assert_eq!(
            scan_bytecode_effects(&chained_push32_24k),
            reference_scan_bytecode_effects(&chained_push32_24k)
        );

        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let next_u64 = |s: &mut u64| {
            *s ^= *s << 13;
            *s ^= *s >> 7;
            *s ^= *s << 17;
            *s
        };
        for case_idx in 0..600usize {
            let len = usize::try_from(next_u64(&mut rng) % 4097).unwrap_or(256);
            let mode = case_idx % 4;
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                let r = next_u64(&mut rng);
                let b = match mode {
                    0 => u8::try_from(r & 0xff).unwrap_or(0),
                    1 => {
                        let cand = u8::try_from(r & 0xff).unwrap_or(0);
                        if matches!(cand, 0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xff) {
                            0x5b
                        } else {
                            cand
                        }
                    }
                    2 => match r % 10 {
                        0 => 0x7f,
                        1 => 0x6f,
                        2 => 0xf1,
                        3 => 0x31,
                        4 => 0xfa,
                        5 => 0xfd,
                        _ => u8::try_from((r >> 8) & 0x5f).unwrap_or(0),
                    },
                    _ => u8::try_from(r % 0x30).unwrap_or(0),
                };
                buf.push(b);
            }
            if mode == 3
                && let Some(last) = buf.last_mut()
            {
                *last = if case_idx % 8 == 3 { 0x3f } else { 0xf4 };
            }
            assert_eq!(
                scan_bytecode_effects(&buf),
                reference_scan_bytecode_effects(&buf),
                "PRNG differential mismatch on case {case_idx} (len={len}, mode={mode})"
            );
        }
    }
}
