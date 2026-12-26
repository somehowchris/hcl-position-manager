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

use std::sync::OnceLock;
use std::time::Instant;

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, address, b256};
use alloy_sol_types::SolEvent;
use hashbrown::{HashMap, HashSet};
use hpm_domain::Chain;
use hpm_exex_core::{
    AccountTransitionKind, BundleDiffView, CanonicalBlockFrame, CanonicalStateReader,
    ProtocolRiskKind, ProtocolRiskSignal, RiskSeverity, SentinelWatchlistSync, StorageSlotDiff,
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
    BaseL1FeeConfig, CallFrame, ChainSimulator, CoWStateDelta, DEFAULT_SIM_MEMORY_LIMIT_BYTES,
    Evm2ReplaySession, ReplayOptions, SafeModuleFailure, SelfDestructRecord, SimulationBlockMode,
};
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
    let mut logged_by_addr_txs: HashMap<Address, SmallVec<[u32; 4]>> = HashMap::new();
    let mut factory_logged_txs: HashSet<u32> = HashSet::new();
    let mut bridge_logged_txs: HashSet<u32> = HashSet::new();
    let mut singleton_logged_txs: HashSet<u32> = HashSet::new();

    for log in &diff.receipt_logs {
        if log.block_number != block_number {
            continue;
        }
        let tx_list = logged_by_addr_txs.entry(log.address).or_default();
        if !tx_list.contains(&log.tx_index) {
            tx_list.push(log.tx_index);
        }
        let Some(&topic0) = log.topics.first() else {
            continue;
        };
        let addr_flags = watch.flags_for(log.address);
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
            && (logged_by_addr_txs.is_empty()
                || !logged_by_addr_txs.contains_key(&slot_diff.address))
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
    for (addr, tx_indices) in &logged_by_addr_txs {
        if tx_indices.len() >= 2 && watch.is_any_watched(*addr) {
            for &tx_idx in tx_indices {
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
/// classification table.
#[derive(Clone, Debug)]
pub struct ThreeChannelExtractor {
    chain: Chain,
    max_ch3_txs: usize,
    max_ch3_per_bucket: usize,
    max_ch3_time_budget_ms: u64,
    catchup_fast_mode: bool,
    topic_to_kind: &'static HashMap<B256, Channel1LogKind>,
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
    #[expect(
        clippy::too_many_lines,
        reason = "linear 3-channel extraction pipeline (Ch1 logs -> Ch2 BundleState -> Ch3 priority scheduler & sequential replay)"
    )]
    pub fn extract_block_with_overlay(
        &self,
        frame: &CanonicalBlockFrame,
        diff: &BundleDiffView,
        watch: &ExtractionWatchSets,
        parent_state: Option<&CanonicalStateReader>,
        prior_overlay: Option<&CoWStateDelta>,
    ) -> Result<BlockExtractionResult, ExExIndexerError> {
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
                    !diff
                        .receipt_logs
                        .iter()
                        .any(|l| l.block_number == block_number && l.address == slot_diff.address)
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

                let (tx_hash, tx_index) =
                    attribute_tx_for_address(frame, slot_diff.address, &out.ch1_signals);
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
                let (tx_hash, tx_index) =
                    attribute_tx_for_address(frame, slot_diff.address, &out.ch1_signals);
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
                        let (tx_hash, tx_index) =
                            attribute_tx_for_address(frame, acct.address, &out.ch1_signals);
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
                            let (tx_hash, tx_index) =
                                attribute_tx_for_address(frame, acct.address, &out.ch1_signals);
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

                let mut session =
                    Evm2ReplaySession::with_layers(chain_sim, base_state, prior_overlay, None);
                let pred_opts = ReplayOptions::fast_uninspected(DEFAULT_SIM_MEMORY_LIMIT_BYTES);
                let target_opts =
                    ReplayOptions::candidate_screening(4_096, DEFAULT_SIM_MEMORY_LIMIT_BYTES);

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

                let replayable_admitted_count = admitted_by_tx_index.len();
                let started = Instant::now();
                let mut replayed_count: usize = 0;

                for pos in ordered_tx_positions {
                    let Some(tx) = frame.transactions.get(pos) else {
                        continue;
                    };
                    if tx.raw_eip2718.is_empty() {
                        continue;
                    }

                    if replayed_count > 0
                        && (self.max_ch3_time_budget_ms == 0
                            || replayed_count.trailing_zeros() >= 2)
                    {
                        let elapsed_ms =
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                        if elapsed_ms >= self.max_ch3_time_budget_ms {
                            let newly_trimmed =
                                replayable_admitted_count.saturating_sub(replayed_count);
                            out.ch3_trimmed_count =
                                out.ch3_trimmed_count.saturating_add(newly_trimmed);
                            out.warnings
                                .push(ExExIndexerWarning::SelectiveTraceBudgetTrimmed {
                                    block_number,
                                    total_candidates,
                                    admitted: replayed_count,
                                    trimmed: out.ch3_trimmed_count,
                                });
                            break;
                        }
                    }

                    if let Some(&cand_idx) = admitted_by_tx_index.get(&tx.tx_index) {
                        let Some(cand) = admitted.get(cand_idx) else {
                            continue;
                        };
                        match session.execute_raw_eip2718_tx(
                            tx.raw_eip2718.as_ref(),
                            Some(tx.sender),
                            target_opts,
                        ) {
                            Ok(outcome) => {
                                replayed_count = replayed_count.saturating_add(1);
                                out.ch3_traces.push(Channel3TraceResult {
                                    tx_index: tx.tx_index,
                                    tx_hash: tx.tx_hash,
                                    reason: cand.reason,
                                    succeeded: outcome.is_success(),
                                    gas_used: outcome.gas_used,
                                    call_frames: outcome.call_frames,
                                    selfdestructs: outcome.selfdestructs,
                                    safe_module_failures: outcome.safe_module_failures,
                                    state_delta: outcome.state_delta,
                                });
                            }
                            Err(sim_err) => {
                                if cand.reason
                                    == Channel3TriggerReason::SilentWatchedStorageMutation
                                {
                                    return Err(
                                        ExExIndexerError::SelectiveTraceRequiredTargetFailed {
                                            tx_hash: tx.tx_hash,
                                            detail: sim_err.to_string(),
                                        },
                                    );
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
                    } else if let Err(sim_err) = session.execute_raw_eip2718_tx(
                        tx.raw_eip2718.as_ref(),
                        Some(tx.sender),
                        pred_opts,
                    ) {
                        tracing::warn!(
                            block_number,
                            tx_index = tx.tx_index,
                            tx_hash = %tx.tx_hash,
                            err = %sim_err,
                            "Channel-3 predecessor tx replay failed; continuing sequential block prefix"
                        );
                    }
                }
            }
        }

        out.ch3_admitted = admitted;
        Ok(out)
    }

    #[inline]
    fn classify_log_with_flags(&self, topic0: B256, addr_flags: u16) -> Option<Channel1LogKind> {
        classify_log_with_table(self.topic_to_kind, topic0, addr_flags)
    }
}

/// O(1) fast-path lookup for a committed transaction by `tx_index` (common monotonic layout),
/// falling back to a linear scan if transactions are sparse or non-monotonic.
#[inline]
fn tx_by_index(frame: &CanonicalBlockFrame, tx_idx: u32) -> Option<&hpm_exex_core::RawCommittedTx> {
    if let Ok(i) = usize::try_from(tx_idx)
        && let Some(tx) = frame.transactions.get(i)
        && tx.tx_index == tx_idx
    {
        return Some(tx);
    }
    frame.transactions.iter().find(|t| t.tx_index == tx_idx)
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

fn attribute_tx_for_address(
    frame: &CanonicalBlockFrame,
    addr: Address,
    ch1_signals: &[Channel1Signal],
) -> (B256, u32) {
    if let Some(sig) = ch1_signals.iter().find(|s| s.address == addr) {
        return (sig.tx_hash, sig.tx_index);
    }
    if let Some(tx) = frame.transactions.iter().find(|t| t.to == Some(addr)) {
        return (tx.tx_hash, tx.tx_index);
    }
    frame
        .transactions
        .first()
        .map_or((B256::ZERO, 0), |t| (t.tx_hash, t.tx_index))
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
}
