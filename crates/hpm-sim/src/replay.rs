//! Unified `evm2 1.0.0` transaction replay, subblock overlay derivation, and warm static-view
//! session API ([`Evm2ReplaySession`]).
//!
//! Serves both `hpm-sim`'s 7-step bundle certification pipeline and Phase-7 live `ExEx` crates
//! (`hpm-exex-core`, `hpm-exex-sentinel`, `hpm-exex-indexer`, `hpm-nitro-adapter`) with ZERO
//! `evm2` or `revm` types in public signatures, ZERO first-party `dyn`, and ZERO `unsafe`.
//!
//! Key guarantees:
//! - **Warm pooling:** Retains `evm2`'s `InterpreterPool` and `StoragePool` across transactions
//!   and static view calls (`Evm::call_tx` with `EvmFeatures::LOG_COLLECTION` disabled and zero
//!   Base L1/operator fees).
//! - **Zero-clone layered state:** Reads through [`LayeredOverlayDb`] (`L0 -> L1 -> L2 -> active`)
//!   and streams transaction diffs straight into [`CoWStateDelta`] via `ExecutedTx::commit_with`
//!   or `ExecutedTx::discard_with`.
//! - **Strict `TMPO19-24` cache hygiene:** Flushes internal read caches whenever the session
//!   overlay mutates or the pinned chain/block context changes, ensuring stale reads never survive
//!   block or overlay transitions.
//! - **Transparent Base B20 dispatch:** Runs all Ethereum, Optimism, Arbitrum One, and standard
//!   Base `DeFi` calls 100% natively on `evm2 1.0.0`, transparently routing Base Beryl/Cobalt/Denim
//!   B20 token and native registry precompile calls through the internal `base_b20_fallback`
//!   engine.

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use alloy_consensus::transaction::{Recovered, SignerRecoverable, Transaction};
use alloy_consensus::{EthereumTxEnvelope, TxEip1559, TxEip4844};
use alloy_eips::eip2718::{Decodable2718, Encodable2718, Typed2718};
use alloy_eips::eip2930::AccessList;
use alloy_eips::eip7702::SignedAuthorization;
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, Log, TxKind, U256};
use base_common_consensus::{DEPOSIT_TX_TYPE_ID, TxDeposit};
use base_common_l1_fees::L1FeeParams;
use evm2::bytecode::Bytecode as Evm2Bytecode;
use evm2::ethereum::{TxEnvelope as Evm2TxEnvelope, ethereum_tx_registry};
use evm2::evm::{
    AccountInfo as Evm2AccountInfo, BEACON_ROOTS_ADDRESS, CacheDB, DatabaseRef as Evm2DatabaseRef,
    DbRef, ExecutedTx, HISTORY_STORAGE_ADDRESS, SystemTx, TxResult, TxResultExt,
};
use evm2::interpreter::{InstrStop, Interpreter, Message, MessageResult};
use evm2::registry::TxRegistry;
use evm2::{
    BaseEvmTypes, Evm, EvmFeatures, EvmTypesHost, ExecutionConfig, Inspector, InspectorConfig,
    Precompiles, SpecId, Version,
};
use parking_lot::Mutex;

use crate::access_list::{
    AccessListMode, HpmAccessListInspector, cached_base_precompile_addresses,
};
use crate::base_b20_fallback::{
    B20FallbackTxOutcome, B20FallbackTxRequest, compute_op_base_fork_transition_delta,
    execute_base_b20_fallback_tx, execute_base_b20_fallback_view, execute_base_deposit_tx,
    is_base_native_precompile_address,
};
use crate::chain_rules::{
    BASE_L1_BLOCK_PREDEPLOY, BaseSimContext, BaseUpgradeId, ChainSimulator,
    DEFAULT_SIM_MEMORY_LIMIT_BYTES, EnvelopeFeeInput, MainnetSimContext, build_evm2_eip1559_tx,
    build_evm2_legacy_tx, build_evm2_view_tx, encode_placeholder_eip1559_envelope,
};
use crate::db::{CoWStateDelta, LayeredOverlayDb, SimAccountInfo, SimStateRead, StateDiffSummary};
use crate::error::SimError;
use crate::inspector::{
    BaseB20Detection, CallFrame, Erc20SilentFalseReturn, HpmInspector, InspectorLogCapture,
    SafeModuleFailure, SelfDestructRecord,
};
use crate::op_base_evm::{
    OpBaseChainKind, OpBaseEvmTypes, OpBasePrecompileProvider, OpBaseTx, OpBaseTxResultExt,
    build_op_base_view_tx, cached_op_base_precompile_addresses, op_base_tx_registry,
};

/// Default ephemeral EOA caller used by [`Evm2ReplaySession::static_view_call`].
pub const DEFAULT_VIEW_CALLER: Address = Address::repeat_byte(0xFE);

/// Default gas limit forwarded to [`Evm2ReplaySession::static_view_call`].
pub const DEFAULT_VIEW_GAS_LIMIT: u64 = 2_000_000;

/// Synthetic balance (10 ETH) supplied exclusively to [`DEFAULT_VIEW_CALLER`] during static view
/// calls so strict `FailClosed` witness databases never require pre-seeding the view caller.
pub const DEFAULT_VIEW_CALLER_BALANCE_WEI: U256 =
    U256::from_limbs([10_000_000_000_000_000_000, 0, 0, 0]);

/// Whether [`Evm2ReplaySession`] records full call-frame trees via [`HpmInspector`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-state call-frame collection switch"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ReplayCallFramesMode {
    /// Attach [`HpmInspector`] to record full call frames, Safe failures, ERC-20 silent `false`
    /// returns, `SELFDESTRUCT` records, and `max_call_frames` enforcement.
    #[default]
    Collect,
    /// Skip [`HpmInspector`] attachment for fastest uninspected execution (e.g., OP Flashblock
    /// subblock overlay derivation).
    Skip,
}

/// Whether [`Evm2ReplaySession`] collects emitted EVM logs (`EvmFeatures::LOG_COLLECTION`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-state log-collection switch"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ReplayLogsMode {
    /// Collect committed transaction logs in [`ReplayTxOutcome::logs`].
    #[default]
    Collect,
    /// Disable `EvmFeatures::LOG_COLLECTION` to eliminate log-buffer allocation during fast replay.
    Skip,
}

/// Whether [`Evm2ReplaySession`] commits a transaction's state diff into its session overlay.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-state replay state commitment switch"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ReplayCommitMode {
    /// Commit the executed transaction's writes into the session's overlay so subsequent
    /// transactions and static views observe them.
    #[default]
    Commit,
    /// Execute counterfactually and discard mutations from the session overlay while still
    /// returning the transaction's [`CoWStateDelta`] and [`StateDiffSummary`] in
    /// [`ReplayTxOutcome`].
    Discard,
}

/// Per-transaction telemetry, budget, and commit configuration for [`Evm2ReplaySession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayOptions {
    /// Maximum allowed call/create frames before aborting with [`SimError::ResourceBudgetExceeded`].
    pub max_call_frames: usize,
    /// Per-frame `evm2::Version::memory_limit` in bytes (`0` inherits `ChainSimulator`'s limit).
    pub memory_limit_bytes: u64,
    /// Whether to attach [`HpmInspector`] for call-frame & safety telemetry.
    pub call_frames: ReplayCallFramesMode,
    /// Whether to attach [`HpmAccessListInspector`] (`SparseTable`) for EIP-2930 access lists.
    pub access_list: AccessListMode,
    /// Whether to collect emitted transaction logs (`EvmFeatures::LOG_COLLECTION`).
    pub logs: ReplayLogsMode,
    /// Whether to commit transaction state changes into the session overlay or run counterfactually.
    pub commit_mode: ReplayCommitMode,
}

impl Default for ReplayOptions {
    fn default() -> Self {
        Self {
            max_call_frames: 4_096,
            memory_limit_bytes: DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            call_frames: ReplayCallFramesMode::Collect,
            access_list: AccessListMode::Enabled,
            logs: ReplayLogsMode::Collect,
            commit_mode: ReplayCommitMode::Commit,
        }
    }
}

impl ReplayOptions {
    /// Full certification preset: collects call frames, EIP-2930 access list, and logs, and
    /// commits each sequential transaction into the session overlay.
    #[must_use]
    pub const fn full_certification(max_call_frames: usize, memory_limit_bytes: u64) -> Self {
        Self {
            max_call_frames,
            memory_limit_bytes,
            call_frames: ReplayCallFramesMode::Collect,
            access_list: AccessListMode::Enabled,
            logs: ReplayLogsMode::Collect,
            commit_mode: ReplayCommitMode::Commit,
        }
    }

    /// Top-N candidate screening preset: collects call frames and logs while disabling
    /// `SparseTable` access-list stepping for zero per-opcode overhead.
    #[must_use]
    pub const fn candidate_screening(max_call_frames: usize, memory_limit_bytes: u64) -> Self {
        Self {
            max_call_frames,
            memory_limit_bytes,
            call_frames: ReplayCallFramesMode::Collect,
            access_list: AccessListMode::Disabled,
            logs: ReplayLogsMode::Collect,
            commit_mode: ReplayCommitMode::Commit,
        }
    }

    /// Counterfactual `ExEx` sentinel preset (`SPEC-14`): collects call frames and logs without
    /// stepping access lists and discards writes from the session overlay so multiple pending
    /// transactions can be evaluated against the same L0/L1/L2 state.
    #[must_use]
    pub const fn counterfactual(max_call_frames: usize, memory_limit_bytes: u64) -> Self {
        Self {
            max_call_frames,
            memory_limit_bytes,
            call_frames: ReplayCallFramesMode::Collect,
            access_list: AccessListMode::Disabled,
            logs: ReplayLogsMode::Collect,
            commit_mode: ReplayCommitMode::Discard,
        }
    }

    /// Fastest uninspected sequential replay preset (OP 200ms Flashblock Layer-1 derivation):
    /// disables call-frame inspection, access-list stepping, and log collection, and commits writes.
    #[must_use]
    pub const fn fast_uninspected(memory_limit_bytes: u64) -> Self {
        Self {
            max_call_frames: 4_096,
            memory_limit_bytes,
            call_frames: ReplayCallFramesMode::Skip,
            access_list: AccessListMode::Disabled,
            logs: ReplayLogsMode::Skip,
            commit_mode: ReplayCommitMode::Commit,
        }
    }

    /// Overrides the maximum call-frame budget.
    #[must_use]
    pub const fn with_max_call_frames(mut self, max_call_frames: usize) -> Self {
        self.max_call_frames = max_call_frames;
        self
    }

    /// Overrides the per-frame memory limit in bytes.
    #[must_use]
    pub const fn with_memory_limit_bytes(mut self, memory_limit_bytes: u64) -> Self {
        self.memory_limit_bytes = memory_limit_bytes;
        self
    }

    /// Overrides call-frame inspection mode.
    #[must_use]
    pub const fn with_call_frames(mut self, mode: ReplayCallFramesMode) -> Self {
        self.call_frames = mode;
        self
    }

    /// Overrides EIP-2930 access-list collection mode.
    #[must_use]
    pub const fn with_access_list(mut self, mode: AccessListMode) -> Self {
        self.access_list = mode;
        self
    }

    /// Overrides transaction log collection mode.
    #[must_use]
    pub const fn with_logs(mut self, mode: ReplayLogsMode) -> Self {
        self.logs = mode;
        self
    }

    /// Overrides commit vs counterfactual discard mode.
    #[must_use]
    pub const fn with_commit_mode(mut self, mode: ReplayCommitMode) -> Self {
        self.commit_mode = mode;
        self
    }
}

/// Engine-agnostic classification of an executed transaction's terminal EVM stop condition.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplayStopReason {
    /// Clean `STOP` termination.
    Stop,
    /// Clean `RETURN` termination.
    Return,
    /// Clean `SELFDESTRUCT` termination.
    SelfDestruct,
    /// Explicit `REVERT` opcode.
    Revert,
    /// Out-of-gas halt (regular, memory expansion, precompile, invalid operand, or sentry).
    OutOfGas,
    /// Per-frame memory limit exceeded (`InstrStop::MemoryLimitOOG`).
    MemoryLimitExceeded,
    /// Maximum EVM call depth exceeded.
    CallTooDeep,
    /// Insufficient balance for inner value transfer.
    OutOfFunds,
    /// Creator nonce overflow (`u64::MAX`).
    NonceOverflow,
    /// State mutation or value transfer inside a static call context.
    StaticViolation,
    /// Precompile execution failure.
    PrecompileError,
    /// Other exceptional EVM halt reason (invalid opcode, invalid jump, stack/create error).
    Halt(String),
}

impl ReplayStopReason {
    /// Returns `true` iff execution completed cleanly without reverting or halting.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        matches!(self, Self::Stop | Self::Return | Self::SelfDestruct)
    }

    /// Returns `true` iff execution terminated via the `REVERT` opcode.
    #[must_use]
    pub const fn is_revert(&self) -> bool {
        matches!(self, Self::Revert)
    }

    /// Returns `true` iff execution terminated via an exceptional halt.
    #[must_use]
    pub const fn is_halt(&self) -> bool {
        !self.is_success() && !self.is_revert()
    }

    /// Formats a canonical `HALT:...` diagnostic label for non-revert failures.
    #[must_use]
    pub fn as_halt_label(&self) -> String {
        match self {
            Self::Halt(reason) => format!("HALT:{reason}"),
            other => format!("HALT:{other:?}"),
        }
    }

    pub(crate) fn from_evm2(stop: InstrStop) -> Self {
        match stop {
            InstrStop::Stop => Self::Stop,
            InstrStop::Return => Self::Return,
            InstrStop::SelfDestruct => Self::SelfDestruct,
            InstrStop::Revert => Self::Revert,
            InstrStop::MemoryLimitOOG => Self::MemoryLimitExceeded,
            InstrStop::OutOfGas
            | InstrStop::MemoryOOG
            | InstrStop::PrecompileOOG
            | InstrStop::InvalidOperandOOG
            | InstrStop::ReentrancySentryOOG => Self::OutOfGas,
            InstrStop::CallTooDeep => Self::CallTooDeep,
            InstrStop::OutOfFunds => Self::OutOfFunds,
            InstrStop::NonceOverflow => Self::NonceOverflow,
            InstrStop::CallNotAllowedInsideStatic | InstrStop::StateChangeDuringStaticCall => {
                Self::StaticViolation
            }
            InstrStop::PrecompileError => Self::PrecompileError,
            other => Self::Halt(format!("{other:?}")),
        }
    }
}

/// Cumulative backing-database read counters recorded across an [`Evm2ReplaySession`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplayDbStats {
    /// Total base-state `basic_account` reads.
    pub account_reads: u64,
    /// Total base-state `code_by_hash` reads.
    pub code_reads: u64,
    /// Total base-state `storage_at` reads.
    pub storage_reads: u64,
    /// Total base-state `block_hash` reads.
    pub block_hash_reads: u64,
}

/// Engine-agnostic transaction input for [`Evm2ReplaySession::execute_tx`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayTxRequest {
    /// Transaction sender address (`msg.sender` / `tx.origin`).
    pub caller: Address,
    /// Destination contract (`TxKind::Call`) or contract deployment (`TxKind::Create`).
    pub kind: TxKind,
    /// Native ETH value transferred in wei.
    pub value: U256,
    /// Calldata bytes (or initcode for `TxKind::Create`).
    pub data: Bytes,
    /// Sender transaction nonce.
    pub nonce: u64,
    /// Transaction gas limit.
    pub gas_limit: u64,
    /// EIP-1559 `maxFeePerGas` (or legacy `gasPrice` when [`Self::is_legacy`] is `true`) in wei.
    pub max_fee_per_gas: u128,
    /// EIP-1559 `maxPriorityFeePerGas` in wei (ignored when [`Self::is_legacy`] is `true`).
    pub max_priority_fee_per_gas: u128,
    /// Optional EIP-2930 pre-populated access list.
    pub access_list: AccessList,
    /// Optional raw EIP-2718 enveloped transaction bytes for rollup L1 DA / Nitro posting fees.
    /// When `None`, a deterministic placeholder EIP-1559 envelope is encoded automatically.
    pub enveloped_tx: Option<Bytes>,
    /// When `true`, encodes a legacy transaction using `gas_price = max_fee_per_gas` (`TMPO19-08`).
    pub is_legacy: bool,
}

impl ReplayTxRequest {
    /// Builds a standard EIP-1559 call transaction request.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit Ethereum EIP-1559 call fields"
    )]
    pub fn eip1559_call(
        caller: Address,
        to: Address,
        value: U256,
        data: Bytes,
        nonce: u64,
        gas_limit: u64,
        max_fee_per_gas: u128,
        max_priority_fee_per_gas: u128,
    ) -> Self {
        Self {
            caller,
            kind: TxKind::Call(to),
            value,
            data,
            nonce,
            gas_limit,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            access_list: AccessList::default(),
            enveloped_tx: None,
            is_legacy: false,
        }
    }

    /// Builds a legacy flat-`gas_price` call transaction request (`TMPO19-08`).
    #[must_use]
    pub fn legacy_call(
        caller: Address,
        to: Address,
        value: U256,
        data: Bytes,
        nonce: u64,
        gas_limit: u64,
        gas_price: u128,
    ) -> Self {
        Self {
            caller,
            kind: TxKind::Call(to),
            value,
            data,
            nonce,
            gas_limit,
            max_fee_per_gas: gas_price,
            max_priority_fee_per_gas: 0,
            access_list: AccessList::default(),
            enveloped_tx: None,
            is_legacy: true,
        }
    }

    /// Attaches an explicit pre-populated EIP-2930 [`AccessList`].
    #[must_use]
    pub fn with_access_list(mut self, access_list: AccessList) -> Self {
        self.access_list = access_list;
        self
    }

    /// Attaches explicit raw EIP-2718 enveloped bytes for exact rollup L1 DA / Nitro fee sizing.
    #[must_use]
    pub fn with_enveloped_tx(mut self, enveloped_tx: Bytes) -> Self {
        self.enveloped_tx = Some(enveloped_tx);
        self
    }
}

/// Complete engine-agnostic outcome of a single replayed transaction.
#[derive(Clone, Debug)]
pub struct ReplayTxOutcome {
    /// `true` iff top-level execution succeeded.
    pub status: bool,
    /// Classified EVM stop reason.
    pub stop_reason: ReplayStopReason,
    /// Final receipt gas used (`max(total_gas_spent - refunded, floor_gas)`).
    pub gas_used: u64,
    /// EIP-8037 state gas spent (`0` pre-Amsterdam).
    pub state_gas_spent: u64,
    /// EIP-7623 calldata floor gas (`0` when inactive).
    pub floor_gas: u64,
    /// Effective gas refund after EIP-3529 cap and EIP-7623 floor adjustment.
    pub refunded: u64,
    /// Top-level return bytes (on success) or revert payload (on revert).
    pub output: Bytes,
    /// Deployed contract address for a successful top-level `CREATE` transaction.
    pub created_address: Option<Address>,
    /// Committed transaction logs (empty when reverted or `ReplayLogsMode::Skip`).
    pub logs: Vec<Log>,
    /// Inspected internal call/create frames (empty when `ReplayCallFramesMode::Skip`).
    pub call_frames: Vec<CallFrame>,
    /// Committed runtime `SELFDESTRUCT` records.
    pub selfdestructs: Vec<SelfDestructRecord>,
    /// Committed Gnosis Safe `ExecutionFromModuleFailure` events.
    pub safe_module_failures: Vec<SafeModuleFailure>,
    /// Committed ERC-20 silent `bool(false)` return frames.
    pub erc20_false_returns: Vec<Erc20SilentFalseReturn>,
    /// Deterministically sorted EIP-2930 access list (empty when `AccessListMode::Disabled`).
    pub access_list: AccessList,
    /// Settled L1 DA fee (Base/Optimism) or Nitro posting fee (Arbitrum One) in wei.
    pub l1_fee_wei: U256,
    /// Settled Isthmus/Jovian operator fee in wei (`0` on non-OP-Stack chains).
    pub operator_fee_wei: U256,
    /// Copy-on-write state diff produced by this transaction alone.
    pub state_delta: CoWStateDelta,
    /// Aggregated state-diff telemetry for [`Self::state_delta`] (feeds `SPEC-14` Tier-B ONNX).
    pub diff_summary: StateDiffSummary,
}

impl ReplayTxOutcome {
    /// Returns `true` iff top-level execution succeeded.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.status
    }

    /// Returns `true` iff top-level execution ended with `REVERT`.
    #[must_use]
    pub const fn is_revert(&self) -> bool {
        !self.status && self.stop_reason.is_revert()
    }

    /// Returns `true` iff top-level execution halted exceptionally.
    #[must_use]
    pub const fn is_halt(&self) -> bool {
        !self.status && !self.is_revert()
    }

    /// Returns the deepest failed call frame (if any) for accurate revert attribution.
    #[must_use]
    pub fn deepest_failed_frame(&self) -> Option<&CallFrame> {
        self.call_frames
            .iter()
            .filter(|f| !f.succeeded)
            .max_by_key(|f| f.depth)
    }
}

/// Output of a read-only static view call executed via [`Evm2ReplaySession::static_view_call`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewCallOutput {
    /// Raw ABI-encoded return bytes.
    pub output: Bytes,
    /// Execution gas spent by the view call.
    pub gas_used: u64,
}

#[derive(Debug, Default)]
struct AtomicDbCounters {
    accounts: AtomicU64,
    codes: AtomicU64,
    storage: AtomicU64,
    block_hashes: AtomicU64,
}

impl AtomicDbCounters {
    fn snapshot(&self) -> ReplayDbStats {
        ReplayDbStats {
            account_reads: self.accounts.load(Ordering::Relaxed),
            code_reads: self.codes.load(Ordering::Relaxed),
            storage_reads: self.storage.load(Ordering::Relaxed),
            block_hash_reads: self.block_hashes.load(Ordering::Relaxed),
        }
    }
}

const ETH_TX_REGISTRY_CACHE_LEN: usize = 5;

const fn eth_tx_registry_bucket(spec: SpecId) -> usize {
    if spec.enables(SpecId::PRAGUE) {
        4
    } else if spec.enables(SpecId::CANCUN) {
        3
    } else if spec.enables(SpecId::LONDON) {
        2
    } else if spec.enables(SpecId::BERLIN) {
        1
    } else {
        0
    }
}

fn cached_ethereum_tx_registry(
    spec_id: SpecId,
) -> TxRegistry<BaseEvmTypes, TxResult<BaseEvmTypes>> {
    static CACHE: [OnceLock<TxRegistry<BaseEvmTypes, TxResult<BaseEvmTypes>>>;
        ETH_TX_REGISTRY_CACHE_LEN] = [const { OnceLock::new() }; ETH_TX_REGISTRY_CACHE_LEN];
    let bucket = eth_tx_registry_bucket(spec_id);
    if let Some(slot) = CACHE.get(bucket) {
        return slot
            .get_or_init(|| ethereum_tx_registry::<BaseEvmTypes>(spec_id))
            .clone();
    }
    ethereum_tx_registry::<BaseEvmTypes>(spec_id)
}

/// Lock-free happy-path container for the first fatal/typed [`SimError`] observed by [`SessionDb`].
///
/// Common-case `clear()` and `take()` check an atomic flag and avoid acquiring the mutex completely
/// when no database error has been recorded.
#[derive(Default)]
struct LastDbErrorSlot {
    has_error: AtomicBool,
    error: Mutex<Option<SimError>>,
}

impl LastDbErrorSlot {
    #[inline]
    fn record(&self, err: SimError) -> SimError {
        let mut guard = self.error.lock();
        if guard.is_none() {
            *guard = Some(err.clone());
            self.has_error.store(true, Ordering::Release);
        }
        err
    }

    #[inline]
    fn clear(&self) {
        if self.has_error.load(Ordering::Acquire) {
            *self.error.lock() = None;
            self.has_error.store(false, Ordering::Release);
        }
    }

    #[inline]
    fn take(&self) -> Option<SimError> {
        if self.has_error.load(Ordering::Acquire) {
            self.has_error.store(false, Ordering::Release);
            self.error.lock().take()
        } else {
            None
        }
    }
}

/// Lifetime-clean `evm2::evm::DatabaseRef` adapter backed by any [`SimStateRead`],
/// capturing typed [`SimError`]s and atomic [`ReplayDbStats`] with zero `dyn` / `downcast_ref`.
struct SessionDb<S: SimStateRead> {
    layered: S,
    last_error: Arc<LastDbErrorSlot>,
    stats: Arc<AtomicDbCounters>,
    ephemeral_view_caller: Option<(Address, U256)>,
}

impl<S: SimStateRead> SessionDb<S> {
    fn record_error(&self, err: SimError) -> SimError {
        self.last_error.record(err)
    }
}

impl<S: SimStateRead> Evm2DatabaseRef for SessionDb<S> {
    type Error = SimError;

    #[inline]
    fn is_fatal(error: &Self::Error) -> bool {
        error.is_fatal()
    }

    #[inline]
    fn get_account(&self, address: &Address) -> Result<Option<Evm2AccountInfo>, Self::Error> {
        if let Some((caller, balance)) = self.ephemeral_view_caller
            && *address == caller
        {
            return Ok(Some(Evm2AccountInfo::new(
                balance,
                0,
                KECCAK256_EMPTY,
                None,
            )));
        }
        self.stats.accounts.fetch_add(1, Ordering::Relaxed);
        match self.layered.basic_account(*address) {
            Ok(info) => Ok(info.map(|acc| acc.to_evm2_no_code())),
            Err(err) => Err(self.record_error(err)),
        }
    }

    #[inline]
    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Evm2Bytecode, Self::Error> {
        if *code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(Evm2Bytecode::new());
        }
        self.stats.codes.fetch_add(1, Ordering::Relaxed);
        match self.layered.code_by_hash(*code_hash) {
            Ok(code) => Ok(code.to_evm2()),
            Err(err) => Err(self.record_error(err)),
        }
    }

    #[inline]
    fn get_storage(&self, address: &Address, key: &U256) -> Result<U256, Self::Error> {
        self.stats.storage.fetch_add(1, Ordering::Relaxed);
        self.layered
            .storage_at(*address, *key)
            .map_err(|err| self.record_error(err))
    }

    #[inline]
    fn get_block_hash(&self, number: &U256) -> Result<B256, Self::Error> {
        self.stats.block_hashes.fetch_add(1, Ordering::Relaxed);
        let Ok(block_num) = u64::try_from(*number) else {
            return Ok(B256::ZERO);
        };
        self.layered
            .block_hash(block_num)
            .map_err(|err| self.record_error(err))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArbitrumTipPolicy {
    CollectTips,
    ZeroTips,
}

struct PreparedArbitrumTx {
    tx: Recovered<Evm2TxEnvelope>,
    posting_fee: U256,
    saved_sender: Option<(Address, Option<SimAccountInfo>)>,
}

enum ReplayEngine<'a> {
    Ethereum(Box<Evm<'a, BaseEvmTypes>>),
    OpBase(Box<Evm<'a, OpBaseEvmTypes>>),
}

enum ViewOnlyEngine<'a> {
    Ethereum(Box<Evm<'a, BaseEvmTypes>>),
    OpBase(Box<Evm<'a, OpBaseEvmTypes>>),
}

/// Single-engine warm static-view session over an immutable `L0` [`SimStateRead`] backend.
///
/// Constructs strictly ONE `view_evm` engine (zero unused `tx_evm` / 32 KiB `StackBacking`) and
/// keeps `InterpreterPool`, `StoragePool`, and `cache.contracts` warm across view calls and
/// candidates.
pub(crate) struct ViewOnlyEvmSession<'a, B: SimStateRead> {
    chain_sim: ChainSimulator,
    base: SessionBase<'a, B>,
    engine: ViewOnlyEngine<'a>,
    last_db_error: Arc<LastDbErrorSlot>,
    db_stats: Arc<AtomicDbCounters>,
}

impl<'a, B: SimStateRead + 'a> ViewOnlyEvmSession<'a, B> {
    #[must_use]
    pub(crate) fn new_owned(chain_sim: ChainSimulator, base: Arc<B>) -> Self {
        let last_db_error = Arc::new(LastDbErrorSlot::default());
        let db_stats = Arc::new(AtomicDbCounters::default());
        let engine = build_view_only_engine(
            &chain_sim,
            ArcStateRead(Arc::clone(&base)),
            Arc::clone(&last_db_error),
            Arc::clone(&db_stats),
            chain_sim.memory_limit_bytes(),
        );
        Self {
            chain_sim,
            base: SessionBase::Owned(base),
            engine,
            last_db_error,
            db_stats,
        }
    }
}

#[cfg(test)]
impl<'a, B: SimStateRead> ViewOnlyEvmSession<'a, B> {
    #[must_use]
    pub(crate) fn new(chain_sim: ChainSimulator, base: &'a B) -> Self {
        let last_db_error = Arc::new(LastDbErrorSlot::default());
        let db_stats = Arc::new(AtomicDbCounters::default());
        let layered = LayeredOverlayDb::new(base);
        let engine = build_view_only_engine(
            &chain_sim,
            layered,
            Arc::clone(&last_db_error),
            Arc::clone(&db_stats),
            chain_sim.memory_limit_bytes(),
        );
        Self {
            chain_sim,
            base: SessionBase::Borrowed(base),
            engine,
            last_db_error,
            db_stats,
        }
    }
}

impl<B: SimStateRead> ViewOnlyEvmSession<'_, B> {
    pub(crate) fn invalidate_cached_reads(&mut self) {
        match &mut self.engine {
            ViewOnlyEngine::Ethereum(view_evm) => {
                clear_mutable_cache_keep_contracts(view_evm.overlay_db_mut());
            }
            ViewOnlyEngine::OpBase(view_evm) => {
                clear_mutable_cache_keep_contracts(view_evm.overlay_db_mut());
                clear_op_base_l1_cache(view_evm);
            }
        }
    }

    pub(crate) fn ensure_chain_sim(&mut self, chain_sim: &ChainSimulator) {
        if self.chain_sim.same_execution_env(chain_sim) {
            return;
        }
        let memory_limit = chain_sim.memory_limit_bytes();
        if self.chain_sim.same_engine_spec(chain_sim) {
            match (chain_sim, &mut self.engine) {
                (
                    ChainSimulator::EthereumMainnet(ctx)
                    | ChainSimulator::ArbitrumOne(crate::chain_rules::ArbitrumSimContext {
                        l2: ctx,
                        ..
                    }),
                    ViewOnlyEngine::Ethereum(view_evm),
                ) => {
                    clear_mutable_cache_keep_contracts(view_evm.overlay_db_mut());
                    let exec_cfg =
                        build_eth_execution_config(ctx, memory_limit, ReplayLogsMode::Skip);
                    view_evm.set_block_and_execution_config_within_spec(
                        ctx.build_evm2_block_env(true),
                        exec_cfg,
                    );
                }
                (
                    ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx),
                    ViewOnlyEngine::OpBase(view_evm),
                ) => {
                    clear_mutable_cache_keep_contracts(view_evm.overlay_db_mut());
                    clear_op_base_l1_cache(view_evm);
                    let exec_cfg =
                        build_op_base_execution_config(ctx, memory_limit, ReplayLogsMode::Skip);
                    view_evm.set_block_and_execution_config_within_spec(
                        ctx.build_op_base_block_env(true),
                        exec_cfg,
                    );
                }
                _ => {}
            }
            self.chain_sim = chain_sim.share();
            return;
        }
        self.engine = match &self.base {
            SessionBase::Borrowed(base) => build_view_only_engine(
                chain_sim,
                LayeredOverlayDb::new(*base),
                Arc::clone(&self.last_db_error),
                Arc::clone(&self.db_stats),
                memory_limit,
            ),
            SessionBase::Owned(base) => build_view_only_engine(
                chain_sim,
                ArcStateRead(Arc::clone(base)),
                Arc::clone(&self.last_db_error),
                Arc::clone(&self.db_stats),
                memory_limit,
            ),
        };
        self.chain_sim = chain_sim.share();
    }

    #[expect(
        clippy::too_many_lines,
        reason = "dispatches read-only view across Ethereum, OP/Base, and Base B20 fallback with memory-limit enforcement"
    )]
    pub(crate) fn static_view_bytes(
        &mut self,
        to: Address,
        calldata: &[u8],
    ) -> Result<Bytes, SimError> {
        let calldata = Bytes::copy_from_slice(calldata);
        if let ChainSimulator::BaseMainnet(ref ctx) = self.chain_sim
            && is_base_native_precompile_address(ctx.upgrade, to)
        {
            return execute_base_b20_fallback_view(
                ctx,
                self.base.as_ref(),
                DEFAULT_VIEW_CALLER,
                to,
                calldata,
                DEFAULT_VIEW_GAS_LIMIT,
                ctx.memory_limit_bytes,
                true,
            )
            .map(|out| out.output);
        }

        let chain_id = self.chain_sim.chain().chain_id().0;
        self.last_db_error.clear();
        let mut mem_insp = MemoryLimitOogInspector::default();

        let call_outcome: Result<(ViewCallOutput, bool), SimError> = match &mut self.engine {
            ViewOnlyEngine::Ethereum(view_evm) => {
                let tx = build_view_tx_with_nonce(
                    DEFAULT_VIEW_CALLER,
                    to,
                    Bytes::clone(&calldata),
                    chain_id,
                    DEFAULT_VIEW_GAS_LIMIT,
                    0,
                );
                match view_evm
                    .transact_with_inspector(&tx, &mut mem_insp)
                    .map(ExecutedTx::discard)
                {
                    Ok(res) => {
                        if mem_insp.memory_limit_exceeded {
                            Err(SimError::ResourceBudgetExceeded)
                        } else {
                            classify_view_tx_result(res).map(|out| (out, false))
                        }
                    }
                    Err(err) => {
                        if mem_insp.memory_limit_exceeded {
                            Err(SimError::ResourceBudgetExceeded)
                        } else {
                            Err(SimError::from_evm2_handler_error(
                                err,
                                self.last_db_error.take(),
                            ))
                        }
                    }
                }
            }
            ViewOnlyEngine::OpBase(view_evm) => {
                let tx = build_op_base_view_tx_with_nonce(
                    DEFAULT_VIEW_CALLER,
                    to,
                    Bytes::clone(&calldata),
                    chain_id,
                    DEFAULT_VIEW_GAS_LIMIT,
                    0,
                );
                view_evm.ext_mut().clear_current_tx();
                let res = view_evm
                    .transact_with_inspector(&tx, &mut mem_insp)
                    .map(ExecutedTx::discard);
                let b20_triggered = view_evm.ext().b20_fallback_triggered;
                view_evm.ext_mut().clear_current_tx();
                match res {
                    Ok(res) => {
                        if mem_insp.memory_limit_exceeded {
                            Err(SimError::ResourceBudgetExceeded)
                        } else {
                            classify_view_tx_result(res).map(|out| (out, false))
                        }
                    }
                    Err(err) => {
                        if SimError::is_b20_fallback_handler_error(&err) || b20_triggered {
                            Ok((
                                ViewCallOutput {
                                    output: Bytes::new(),
                                    gas_used: 0,
                                },
                                true,
                            ))
                        } else if mem_insp.memory_limit_exceeded {
                            Err(SimError::ResourceBudgetExceeded)
                        } else {
                            Err(SimError::from_evm2_handler_error(
                                err,
                                self.last_db_error.take(),
                            ))
                        }
                    }
                }
            }
        };

        let (view_out, needs_b20_fallback) = call_outcome?;
        if needs_b20_fallback && let ChainSimulator::BaseMainnet(ref ctx) = self.chain_sim {
            return execute_base_b20_fallback_view(
                ctx,
                self.base.as_ref(),
                DEFAULT_VIEW_CALLER,
                to,
                calldata,
                DEFAULT_VIEW_GAS_LIMIT,
                ctx.memory_limit_bytes,
                true,
            )
            .map(|out| out.output);
        }
        Ok(view_out.output)
    }
}

enum SessionBase<'a, B> {
    Borrowed(&'a B),
    Owned(Arc<B>),
}

impl<B> SessionBase<'_, B> {
    #[inline]
    fn as_ref(&self) -> &B {
        match self {
            Self::Borrowed(b) => b,
            Self::Owned(b) => b.as_ref(),
        }
    }
}

struct ArcStateRead<B>(Arc<B>);

impl<B: SimStateRead> SimStateRead for ArcStateRead<B> {
    #[inline]
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        self.0.basic_account(address)
    }

    #[inline]
    fn code_by_hash(&self, code_hash: B256) -> Result<crate::SimBytecode, SimError> {
        self.0.code_by_hash(code_hash)
    }

    #[inline]
    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        self.0.storage_at(address, slot)
    }

    #[inline]
    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        self.0.block_hash(number)
    }
}

/// Reusable, warm `evm2 1.0.0` replay and static-view session over a layered [`SimStateRead`]
/// state stack (`L0 -> L1 -> L2 -> active`).
///
/// Retains `evm2`'s internal `InterpreterPool`, `StoragePool`, `cache.contracts` (bytecode +
/// jump tables), and reusable inspector buffers across sequential transactions, candidates, and
/// read-only view calls, enforces `TMPO19-24` cache hygiene across overlay/block changes, and
/// transparently routes Base Beryl/Cobalt/Denim B20 calls to the quarantined fallback engine.
pub struct Evm2ReplaySession<'a, B: SimStateRead> {
    chain_sim: ChainSimulator,
    base: SessionBase<'a, B>,
    l1: Option<&'a CoWStateDelta>,
    l2: Option<&'a CoWStateDelta>,
    committed_delta: CoWStateDelta,
    engine: ReplayEngine<'a>,
    hpm_inspector: HpmInspector,
    al_inspector: HpmAccessListInspector,
    last_db_error: Arc<LastDbErrorSlot>,
    db_stats: Arc<AtomicDbCounters>,
    tx_memory_limit: u64,
    tx_logs_mode: ReplayLogsMode,
    overlay_epoch: u64,
}

impl<B: SimStateRead> fmt::Debug for Evm2ReplaySession<'_, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Evm2ReplaySession")
            .field("chain", &self.chain_sim.chain())
            .field("block_number", &self.chain_sim.block_number())
            .field("tx_memory_limit", &self.tx_memory_limit)
            .field("tx_logs_mode", &self.tx_logs_mode)
            .field("overlay_epoch", &self.overlay_epoch)
            .field("db_stats", &self.db_stats.snapshot())
            .finish_non_exhaustive()
    }
}

impl<B: SimStateRead + 'static> Evm2ReplaySession<'static, B> {
    /// Creates an owned `'static` warm [`Evm2ReplaySession`] over an `Arc`-shared `L0` state
    /// backend so long-lived worker threads (e.g., Phase-7 `ExEx` mempool simulation workers) can
    /// retain warm interpreter/storage pools and `cache.contracts` across candidates without
    /// borrowing stack lifetimes.
    #[must_use]
    pub fn new_owned(chain_sim: ChainSimulator, base: Arc<B>) -> Self {
        let last_db_error = Arc::new(LastDbErrorSlot::default());
        let db_stats = Arc::new(AtomicDbCounters::default());
        let tx_memory_limit = chain_sim.memory_limit_bytes();
        let tx_logs_mode = ReplayLogsMode::Collect;
        let engine = build_replay_engine(
            &chain_sim,
            ArcStateRead(Arc::clone(&base)),
            Arc::clone(&last_db_error),
            Arc::clone(&db_stats),
            tx_memory_limit,
            tx_logs_mode,
        );
        Self {
            chain_sim,
            base: SessionBase::Owned(base),
            l1: None,
            l2: None,
            committed_delta: CoWStateDelta::new(),
            engine,
            hpm_inspector: HpmInspector::new(4_096).with_log_capture(InspectorLogCapture::Disabled),
            al_inspector: HpmAccessListInspector::disabled(),
            last_db_error,
            db_stats,
            tx_memory_limit,
            tx_logs_mode,
            overlay_epoch: 0,
        }
    }
}

impl<'a, B: SimStateRead> Evm2ReplaySession<'a, B> {
    /// Creates a new warm [`Evm2ReplaySession`] over base state `base` (`L0`).
    #[must_use]
    pub fn new(chain_sim: ChainSimulator, base: &'a B) -> Self {
        Self::with_layers(chain_sim, base, None, None)
    }

    /// Creates a new warm [`Evm2ReplaySession`] over a layered `L0 -> L1 -> L2` state stack
    /// (zero cloning; ideal for Phase-7 live `ExEx` canonical + preconf + mempool overlays).
    #[must_use]
    pub fn with_layers(
        chain_sim: ChainSimulator,
        base: &'a B,
        l1: Option<&'a CoWStateDelta>,
        l2: Option<&'a CoWStateDelta>,
    ) -> Self {
        let last_db_error = Arc::new(LastDbErrorSlot::default());
        let db_stats = Arc::new(AtomicDbCounters::default());
        let tx_memory_limit = chain_sim.memory_limit_bytes();
        let tx_logs_mode = ReplayLogsMode::Collect;
        let layered = LayeredOverlayDb::with_layers(base, l1, l2, None);
        let engine = build_replay_engine(
            &chain_sim,
            layered,
            Arc::clone(&last_db_error),
            Arc::clone(&db_stats),
            tx_memory_limit,
            tx_logs_mode,
        );
        Self {
            chain_sim,
            base: SessionBase::Borrowed(base),
            l1,
            l2,
            committed_delta: CoWStateDelta::new(),
            engine,
            hpm_inspector: HpmInspector::new(4_096).with_log_capture(InspectorLogCapture::Disabled),
            al_inspector: HpmAccessListInspector::disabled(),
            last_db_error,
            db_stats,
            tx_memory_limit,
            tx_logs_mode,
            overlay_epoch: 0,
        }
    }

    /// Seeds an initial active [`CoWStateDelta`] overlay into this session and syncs its internal
    /// EVM state caches (`TMPO19-24`).
    #[must_use]
    pub fn with_initial_overlay(mut self, overlay: &CoWStateDelta) -> Self {
        if !overlay.is_empty() {
            self.apply_overlay_delta(overlay);
        }
        self
    }

    /// Returns the active [`ChainSimulator`] context.
    #[must_use]
    pub const fn chain_sim(&self) -> &ChainSimulator {
        &self.chain_sim
    }

    /// Returns a zero-clone [`LayeredOverlayDb`] view over `base -> l1 -> l2 -> committed_delta`.
    #[must_use]
    pub fn state_view(&self) -> LayeredOverlayDb<'_, B> {
        LayeredOverlayDb::with_layers(
            self.base.as_ref(),
            self.l1,
            self.l2,
            Some(&self.committed_delta),
        )
    }

    fn state_view_with_prior<'s>(
        &'s self,
        prior_overlay: Option<&'s CoWStateDelta>,
    ) -> LayeredOverlayDb<'s, B> {
        match (self.l1, self.l2, prior_overlay) {
            (None, None, Some(prior)) => LayeredOverlayDb::with_layers(
                self.base.as_ref(),
                Some(prior),
                None,
                Some(&self.committed_delta),
            ),
            (Some(l1), None, Some(prior)) => LayeredOverlayDb::with_layers(
                self.base.as_ref(),
                Some(l1),
                Some(prior),
                Some(&self.committed_delta),
            ),
            _ => self.state_view(),
        }
    }

    /// Returns a reference to the accumulated committed [`CoWStateDelta`] of this session.
    #[must_use]
    pub const fn committed_delta(&self) -> &CoWStateDelta {
        &self.committed_delta
    }

    /// Returns cumulative backing-database read statistics observed by this session.
    #[must_use]
    pub fn db_stats(&self) -> ReplayDbStats {
        self.db_stats.snapshot()
    }

    /// Applies an external [`CoWStateDelta`] on top of the session's active overlay and
    /// incrementally synchronizes the warm unified EVM without clearing `cache.contracts` or
    /// untouched L0 reads (`TMPO19-24`).
    pub fn apply_overlay_delta(&mut self, delta: &CoWStateDelta) {
        if delta.is_empty() {
            return;
        }
        self.committed_delta.merge(delta);
        self.apply_delta_to_evm(delta);
        self.bump_overlay_epoch();
    }

    /// Synchronizes the warm internal `CacheDB` with an externally held [`CoWStateDelta`]
    /// without duplicating entries into [`Self::committed_delta`].
    ///
    /// Used alongside [`Self::replay_subblock_delta`] when the caller owns cumulative Layer-1
    /// state across contiguous Flashblocks and only wants incremental per-subblock deltas.
    pub fn sync_warm_cache_with_overlay(&mut self, delta: &CoWStateDelta) {
        if delta.is_empty() {
            return;
        }
        self.apply_delta_to_evm(delta);
        self.bump_overlay_epoch();
    }

    /// Flushes mutable cached reads (`accounts`, `storage`, `block_hashes`) in the unified EVM
    /// while keeping immutable content-addressed `cache.contracts` (bytecode + jump tables) and
    /// [`Self::committed_delta`] intact (`TMPO19-24`).
    pub fn invalidate_cached_reads(&mut self) {
        match &mut self.engine {
            ReplayEngine::Ethereum(tx_evm) => {
                clear_mutable_cache_keep_contracts(tx_evm.overlay_db_mut());
                apply_cow_delta_to_cache_db(tx_evm.overlay_db_mut(), &self.committed_delta);
            }
            ReplayEngine::OpBase(tx_evm) => {
                clear_mutable_cache_keep_contracts(tx_evm.overlay_db_mut());
                apply_cow_delta_to_cache_db(tx_evm.overlay_db_mut(), &self.committed_delta);
                clear_op_base_l1_cache(tx_evm);
            }
        }
    }

    /// Clears [`Self::committed_delta`] and selectively evicts ONLY the account, storage, and
    /// block-hash keys dirtied by the prior candidate overlay from the unified EVM, while keeping
    /// `InterpreterPool`, `StoragePool`, `TxRegistry`, `Precompiles`, `cache.contracts` (bytecode
    /// + SIMD jump tables), and all untouched L0 reads warm across candidates!
    pub fn reset_candidate_overlay(&mut self) {
        if self.committed_delta.is_empty() {
            return;
        }
        let l1_block_touched = self
            .committed_delta
            .storage
            .contains_key(&BASE_L1_BLOCK_PREDEPLOY);
        match &mut self.engine {
            ReplayEngine::Ethereum(tx_evm) => {
                evict_delta_keys_from_cache_db(tx_evm.overlay_db_mut(), &self.committed_delta);
            }
            ReplayEngine::OpBase(tx_evm) => {
                evict_delta_keys_from_cache_db(tx_evm.overlay_db_mut(), &self.committed_delta);
                if l1_block_touched {
                    clear_op_base_l1_cache(tx_evm);
                }
            }
        }
        self.committed_delta.clear();
        self.bump_overlay_epoch();
    }

    /// Alias for [`Self::reset_candidate_overlay`]: clears the active overlay and evicts only
    /// dirty keys while preserving `cache.contracts` and warm interpreter/storage pools (for
    /// reusable session pooling across counterfactual replays such as `hpm-exex-sentinel`).
    pub fn clear_overlay(&mut self) {
        self.reset_candidate_overlay();
    }

    /// Seeds pre-resolved block-level OP Stack / Base [`L1FeeParams`] into `tx_evm` so parallel
    /// finalists sharing an immutable pinned `L0` block avoid redundant `L1Block` slot reads.
    pub(crate) fn seed_op_base_l1_params(&mut self, params: &L1FeeParams) {
        if let ReplayEngine::OpBase(tx_evm) = &mut self.engine {
            let block_number = tx_evm.block().number;
            let ext = tx_evm.ext_mut();
            if ext.cached_l1_block != Some(block_number) || ext.cached_l1_params.is_none() {
                ext.cached_l1_block = Some(block_number);
                ext.cached_l1_params = Some(*params);
            }
        }
    }

    /// Resets the session for a new pinned block or chain configuration (`TMPO19-24`):
    /// - When `(chain, spec, header, block env, memory_limit, L1/Nitro config)` match identically,
    ///   reuses all warm pools, `cache.contracts`, and untouched L0 reads via
    ///   [`Self::reset_candidate_overlay`].
    /// - When only block env / memory limit changed within the same `(chain, spec)`, clears
    ///   mutable caches while retaining warm `InterpreterPool`, `StoragePool`, `TxRegistry`,
    ///   `Precompiles`, and `cache.contracts`.
    /// - Only rebuilds the underlying `evm2` engine when the chain family or spec/upgrade changes.
    pub fn reset_for_chain_sim(&mut self, chain_sim: ChainSimulator) {
        if self.chain_sim.same_execution_env(&chain_sim) {
            self.reset_candidate_overlay();
            return;
        }
        self.committed_delta.clear();
        self.tx_memory_limit = chain_sim.memory_limit_bytes();
        self.tx_logs_mode = ReplayLogsMode::Collect;
        if self.chain_sim.same_engine_spec(&chain_sim) {
            match (&chain_sim, &mut self.engine) {
                (
                    ChainSimulator::EthereumMainnet(ctx)
                    | ChainSimulator::ArbitrumOne(crate::chain_rules::ArbitrumSimContext {
                        l2: ctx,
                        ..
                    }),
                    ReplayEngine::Ethereum(tx_evm),
                ) => {
                    clear_mutable_cache_keep_contracts(tx_evm.overlay_db_mut());
                    let tx_cfg =
                        build_eth_execution_config(ctx, self.tx_memory_limit, self.tx_logs_mode);
                    tx_evm.set_block_and_execution_config_within_spec(
                        ctx.build_evm2_block_env(false),
                        tx_cfg,
                    );
                }
                (
                    ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx),
                    ReplayEngine::OpBase(tx_evm),
                ) => {
                    clear_mutable_cache_keep_contracts(tx_evm.overlay_db_mut());
                    clear_op_base_l1_cache(tx_evm);
                    let tx_cfg = build_op_base_execution_config(
                        ctx,
                        self.tx_memory_limit,
                        self.tx_logs_mode,
                    );
                    tx_evm.set_block_and_execution_config_within_spec(
                        ctx.build_op_base_block_env(false),
                        tx_cfg,
                    );
                }
                _ => {}
            }
            self.chain_sim = chain_sim;
            self.bump_overlay_epoch();
            return;
        }

        self.engine = match &self.base {
            SessionBase::Borrowed(base) => build_replay_engine(
                &chain_sim,
                LayeredOverlayDb::with_layers(*base, self.l1, self.l2, None),
                Arc::clone(&self.last_db_error),
                Arc::clone(&self.db_stats),
                self.tx_memory_limit,
                self.tx_logs_mode,
            ),
            SessionBase::Owned(base) => build_replay_engine(
                &chain_sim,
                ArcStateRead(Arc::clone(base)),
                Arc::clone(&self.last_db_error),
                Arc::clone(&self.db_stats),
                self.tx_memory_limit,
                self.tx_logs_mode,
            ),
        };
        self.chain_sim = chain_sim;
        self.bump_overlay_epoch();
    }

    /// Extracts the accumulated committed [`CoWStateDelta`] from this session, clearing the
    /// session overlay and selectively evicting only dirty keys while keeping `cache.contracts`
    /// and warm pools intact (`TMPO19-24`).
    #[must_use]
    pub fn commit_overlay(&mut self) -> CoWStateDelta {
        let delta = core::mem::take(&mut self.committed_delta);
        if !delta.is_empty() {
            let l1_block_touched = delta.storage.contains_key(&BASE_L1_BLOCK_PREDEPLOY);
            match &mut self.engine {
                ReplayEngine::Ethereum(tx_evm) => {
                    evict_delta_keys_from_cache_db(tx_evm.overlay_db_mut(), &delta);
                }
                ReplayEngine::OpBase(tx_evm) => {
                    evict_delta_keys_from_cache_db(tx_evm.overlay_db_mut(), &delta);
                    if l1_block_touched {
                        clear_op_base_l1_cache(tx_evm);
                    }
                }
            }
            self.bump_overlay_epoch();
        }
        delta
    }

    /// Consumes this session and returns the accumulated [`CoWStateDelta`] with zero cloning.
    #[must_use]
    pub fn into_delta(self) -> CoWStateDelta {
        self.committed_delta
    }

    /// Executes a structured [`ReplayTxRequest`] using the active [`ChainSimulator`] rules.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ResourceBudgetExceeded`] if `max_call_frames` or `memory_limit_bytes`
    /// is exceeded, [`SimError::InvalidTxEnv`] on invalid transaction fields or insufficient
    /// upfront balance, or the underlying database [`SimError`] (`MissingWitness`, `RpcUnavailable`,
    /// `ReorgDetected`).
    pub fn execute_tx(
        &mut self,
        tx: &ReplayTxRequest,
        opts: ReplayOptions,
    ) -> Result<ReplayTxOutcome, SimError> {
        let chain_id = self.chain_sim.chain().chain_id().0;
        let recovered = if tx.is_legacy {
            build_evm2_legacy_tx(
                tx.caller,
                Some(chain_id),
                tx.nonce,
                tx.gas_limit,
                tx.max_fee_per_gas,
                tx.kind,
                tx.value,
                Bytes::clone(&tx.data),
            )
        } else {
            build_evm2_eip1559_tx(
                tx.caller,
                chain_id,
                tx.nonce,
                tx.gas_limit,
                tx.max_fee_per_gas,
                tx.max_priority_fee_per_gas,
                tx.kind,
                tx.value,
                Bytes::clone(&tx.data),
                tx.access_list.clone(),
            )
        };
        self.execute_recovered_evm2_tx(recovered, tx.enveloped_tx.as_ref(), opts)
    }

    /// Executes a recovered standard Ethereum transaction envelope (`Legacy`, `EIP-2930`,
    /// `EIP-1559`, `EIP-4844`, or `EIP-7702`) directly through `evm2 1.0.0`.
    ///
    /// # Errors
    ///
    /// Returns [`SimError`] on transaction validation failure, database failure, or budget
    /// exhaustion.
    pub fn execute_eth_tx(
        &mut self,
        tx: &Recovered<EthereumTxEnvelope<TxEip4844>>,
        raw_eip2718: Option<Bytes>,
        opts: ReplayOptions,
    ) -> Result<ReplayTxOutcome, SimError> {
        // Price recovered rollup transactions from their exact signed EIP-2718 envelope
        // (preserving signature, tx type, access list, and EIP-7702 authorizations) when raw
        // bytes were not supplied explicitly.
        let encoded_raw = match raw_eip2718 {
            Some(raw) => Some(raw),
            None if !matches!(self.chain_sim, ChainSimulator::EthereumMainnet(_)) => {
                Some(Bytes::from(tx.inner().encoded_2718()))
            }
            None => None,
        };
        let sender = tx.signer();
        let evm2_tx = Evm2TxEnvelope::from(tx.inner().clone());
        let recovered = Recovered::new_unchecked(evm2_tx, sender);
        self.execute_recovered_evm2_tx(recovered, encoded_raw.as_ref(), opts)
    }

    /// Decodes and executes a raw EIP-2718 transaction byte slice (supporting Ethereum types
    /// `0x00..=0x04` and OP Stack / Base `0x7e` deposit transactions).
    ///
    /// When `sender_override` is `None`, recovers the ECDSA signer from the transaction signature
    /// (for deposit transactions, defaults to `deposit.from`). Passes the exact `raw_tx` bytes to
    /// OP Stack / Base L1 DA and Arbitrum Nitro posting-fee calculation without re-encoding.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::InvalidTxEnv`] if `raw_tx` cannot be decoded or signer recovery fails,
    /// or any execution/database/budget [`SimError`].
    pub fn execute_raw_eip2718_tx(
        &mut self,
        raw_tx: &[u8],
        sender_override: Option<Address>,
        opts: ReplayOptions,
    ) -> Result<ReplayTxOutcome, SimError> {
        if raw_tx.first() == Some(&DEPOSIT_TX_TYPE_ID) {
            return self.execute_op_deposit_tx(raw_tx, sender_override, None, opts);
        }
        let envelope = EthereumTxEnvelope::<TxEip4844>::decode_2718_exact(raw_tx)
            .map_err(|err| SimError::InvalidTxEnv(format!("malformed EIP-2718 tx: {err}")))?;
        let sender = match sender_override {
            Some(addr) => addr,
            None => envelope.recover_signer().map_err(|err| {
                SimError::InvalidTxEnv(format!("failed to recover EIP-2718 tx signer: {err}"))
            })?,
        };
        let evm2_tx = Evm2TxEnvelope::from(envelope);
        let recovered = Recovered::new_unchecked(evm2_tx, sender);
        if matches!(self.chain_sim, ChainSimulator::EthereumMainnet(_)) {
            self.execute_recovered_evm2_tx(recovered, None, opts)
        } else {
            let raw_bytes = Bytes::copy_from_slice(raw_tx);
            self.execute_recovered_evm2_tx(recovered, Some(&raw_bytes), opts)
        }
    }

    /// Replays a subblock's transactions on this warm session and returns ONLY this subblock's
    /// incremental [`CoWStateDelta`] while keeping the internal `CacheDB`, analyzed
    /// `cache.contracts`, and warm pools synchronized for the next contiguous subblock.
    ///
    /// Pass `prior_overlay` (the cumulative delta of prior subblocks `0..k`) when this session's
    /// `committed_delta` was already extracted so Arbitrum posting-fee checks, OP `0x7e` deposits,
    /// and Base B20 fallback calls observe the full prior subblock state with zero cloning.
    ///
    /// On any error mid-subblock, atomically clears partial writes and restores the warm
    /// `CacheDB` to `prior_overlay` while preserving `cache.contracts` and pools (`TMPO19-24`).
    ///
    /// # Errors
    ///
    /// Returns [`SimError`] if `pre_recovered_senders` length mismatches `raw_txs`, block-start
    /// system transitions fail, or any transaction fails decode, recovery, validation, resource
    /// limits, or base state reads.
    pub fn replay_subblock_delta(
        &mut self,
        prior_overlay: Option<&CoWStateDelta>,
        raw_txs: &[Bytes],
        pre_recovered_senders: Option<&[Address]>,
        memory_limit_bytes: u64,
        sys_ctx: Option<BlockStartSystemContext>,
    ) -> Result<CoWStateDelta, SimError> {
        if !self.committed_delta.is_empty() {
            self.committed_delta.clear();
        }
        match self.replay_subblock_txs_into_committed(
            prior_overlay,
            raw_txs,
            pre_recovered_senders,
            memory_limit_bytes,
            sys_ctx,
        ) {
            Ok(()) => Ok(core::mem::take(&mut self.committed_delta)),
            Err(err) => {
                self.committed_delta.clear();
                self.invalidate_cached_reads();
                if let Some(prior) = prior_overlay {
                    self.apply_delta_to_evm(prior);
                }
                Err(err)
            }
        }
    }

    fn replay_subblock_txs_into_committed(
        &mut self,
        prior_overlay: Option<&CoWStateDelta>,
        raw_txs: &[Bytes],
        pre_recovered_senders: Option<&[Address]>,
        memory_limit_bytes: u64,
        sys_ctx: Option<BlockStartSystemContext>,
    ) -> Result<(), SimError> {
        if let Some(senders) = pre_recovered_senders
            && senders.len() != raw_txs.len()
        {
            return Err(SimError::InvalidTxEnv(format!(
                "pre_recovered_senders length {} does not match raw_txs length {}",
                senders.len(),
                raw_txs.len()
            )));
        }
        let effective_limit = if memory_limit_bytes == 0 {
            self.chain_sim.memory_limit_bytes()
        } else {
            memory_limit_bytes
        };
        if let Some(ctx) = sys_ctx {
            self.apply_block_start_system_transitions(ctx)?;
        }
        if raw_txs.is_empty() {
            return Ok(());
        }
        let opts = ReplayOptions::fast_uninspected(effective_limit);

        let workers = if pre_recovered_senders.is_none()
            && raw_txs
                .iter()
                .filter(|tx| tx.first() != Some(&DEPOSIT_TX_TYPE_ID))
                .take(PARALLEL_RECOVER_MIN_TXS)
                .count()
                == PARALLEL_RECOVER_MIN_TXS
        {
            std::thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(MAX_RECOVERY_WORKERS)
                .min(raw_txs.len())
        } else {
            1
        };
        let prefetch = self.base.as_ref().replay_account_prefetch();
        if workers <= 1 && prefetch.is_none() {
            for (index, raw_tx) in raw_txs.iter().enumerate() {
                let sender = pre_recovered_senders
                    .and_then(|senders| senders.get(index))
                    .copied();
                let prepared = decode_and_recover_subblock_tx(raw_tx, sender)?;
                self.execute_prepared_subblock_tx_fast_commit(prepared, prior_overlay, opts)?;
            }
            return Ok(());
        }
        // Each account needs three pinned RPC items. Stay below 100 per window even
        // with two distinct addresses per transaction and all three OP fee vaults.
        let width = if matches!(
            self.chain_sim,
            ChainSimulator::BaseMainnet(_) | ChainSimulator::Optimism(_)
        ) {
            14
        } else {
            16
        };
        let mut first_window = true;
        let mut execute = |slots: &mut [Option<Result<PreparedSubblockTx<'_>, SimError>>]| {
            if let Some(reader) = &prefetch {
                prefetch_subblock_accounts(
                    reader,
                    &self.chain_sim,
                    slots,
                    first_window.then(|| self.state_view_with_prior(prior_overlay)),
                )?;
                first_window = false;
            }
            for prepared in slots.iter_mut().filter_map(Option::take) {
                self.execute_prepared_subblock_tx_fast_commit(prepared?, prior_overlay, opts)?;
            }
            Ok::<(), SimError>(())
        };
        if workers > 1 {
            // Keep the original single group of recovery workers, including on warm forks.
            let mut slots = recover_subblock_parallel(raw_txs, workers);
            for window in slots.chunks_mut(width) {
                execute(window)?;
            }
        } else {
            let mut senders = pre_recovered_senders.map(<[Address]>::iter);
            let mut slots = Vec::with_capacity(width.min(raw_txs.len()));
            for txs in raw_txs.chunks(width) {
                slots.clear();
                slots.extend(txs.iter().map(|raw| {
                    let sender = senders.as_mut().and_then(Iterator::next).copied();
                    Some(decode_and_recover_subblock_tx(raw, sender))
                }));
                execute(&mut slots)?;
            }
        }
        Ok(())
    }

    /// Fast-path uninspected prepared transaction execution streaming committed mutations directly
    /// into [`Self::committed_delta`] without constructing a per-tx [`ReplayTxOutcome`],
    /// `diff_summary`, or intermediate [`CoWStateDelta`].
    #[expect(
        clippy::too_many_lines,
        reason = "fast-path direct commit across Ethereum, Arbitrum Nitro, OP/Base, and Base B20 fallback"
    )]
    fn execute_prepared_subblock_tx_fast_commit(
        &mut self,
        prepared: PreparedSubblockTx<'_>,
        prior_overlay: Option<&CoWStateDelta>,
        opts: ReplayOptions,
    ) -> Result<(), SimError> {
        let (recovered, raw_tx) = match prepared {
            PreparedSubblockTx::Deposit {
                raw_slice,
                sender_override,
            } => {
                let _ =
                    self.execute_op_deposit_tx(raw_slice, sender_override, prior_overlay, opts)?;
                return Ok(());
            }
            PreparedSubblockTx::Eip2718 { recovered, raw_tx } => (recovered, raw_tx),
        };

        if matches!(
            self.chain_sim,
            ChainSimulator::BaseMainnet(_) | ChainSimulator::Optimism(_)
        ) && recovered.inner().as_eip4844().is_some()
        {
            return Err(SimError::InvalidTxEnv(format!(
                "EIP-4844 blob transactions (type 3) are unsupported on {}",
                self.chain_sim.chain()
            )));
        }

        self.ensure_tx_evm_config_for_opts(opts);

        if let ChainSimulator::BaseMainnet(ref base_ctx) = self.chain_sim
            && let TxKind::Call(to) = recovered.inner().kind()
            && is_base_native_precompile_address(base_ctx.upgrade, to)
        {
            let _ = self.run_base_b20_fallback(
                recovered,
                Some(Bytes::clone(raw_tx)),
                None,
                prior_overlay,
                opts,
            )?;
            return Ok(());
        }

        let PreparedArbitrumTx {
            tx: active_tx,
            posting_fee: _,
            saved_sender: nitro_saved_sender,
        } = self.prepare_arbitrum_tx(recovered, Some(raw_tx), prior_overlay)?;

        self.clear_last_db_error();
        let mut mem_insp = MemoryLimitOogInspector::default();

        let outcome = match &mut self.engine {
            ReplayEngine::Ethereum(tx_evm) => {
                match tx_evm.transact_with_inspector(&active_tx, &mut mem_insp) {
                    Ok(executed) => {
                        if mem_insp.memory_limit_exceeded
                            || executed.result().stop == InstrStop::MemoryLimitOOG
                        {
                            drop(executed);
                            FastCommitOutcome::BudgetExceeded
                        } else {
                            let Ok(_res) = executed.commit_with(&mut self.committed_delta);
                            FastCommitOutcome::Committed {
                                l1_block_touched: false,
                            }
                        }
                    }
                    Err(err) => {
                        if mem_insp.memory_limit_exceeded {
                            FastCommitOutcome::BudgetExceeded
                        } else {
                            FastCommitOutcome::HandlerErr(err)
                        }
                    }
                }
            }
            ReplayEngine::OpBase(tx_evm) => {
                tx_evm.ext_mut().clear_current_tx();
                let (inner_env, signer) = active_tx.into_parts();
                let op_tx = Recovered::new_unchecked(
                    OpBaseTx::new(inner_env, Bytes::clone(raw_tx)),
                    signer,
                );
                let raw_outcome = match tx_evm.transact_with_inspector(&op_tx, &mut mem_insp) {
                    Ok(executed) => {
                        if mem_insp.memory_limit_exceeded
                            || executed.result().stop == InstrStop::MemoryLimitOOG
                        {
                            drop(executed);
                            FastCommitOutcome::BudgetExceeded
                        } else {
                            let Ok(_res) = executed.commit_with(&mut self.committed_delta);
                            let l1_block_touched = self
                                .committed_delta
                                .storage
                                .contains_key(&BASE_L1_BLOCK_PREDEPLOY);
                            FastCommitOutcome::Committed { l1_block_touched }
                        }
                    }
                    Err(err) => FastCommitOutcome::HandlerErr(err),
                };
                let cached_flz = tx_evm.ext().active_fastlz_size;
                let b20_triggered = tx_evm.ext().b20_fallback_triggered;
                tx_evm.ext_mut().clear_current_tx();
                match raw_outcome {
                    FastCommitOutcome::HandlerErr(err) => {
                        if b20_triggered || SimError::is_b20_fallback_handler_error(&err) {
                            let (op_inner, op_signer) = op_tx.into_parts();
                            let recovered_back =
                                Recovered::new_unchecked(op_inner.envelope, op_signer);
                            FastCommitOutcome::B20Fallback(Box::new(recovered_back), cached_flz)
                        } else if mem_insp.memory_limit_exceeded {
                            FastCommitOutcome::BudgetExceeded
                        } else {
                            FastCommitOutcome::HandlerErr(err)
                        }
                    }
                    other => other,
                }
            }
        };

        if !matches!(outcome, FastCommitOutcome::Committed { .. })
            && let Some((caller, saved)) = nitro_saved_sender
            && let ReplayEngine::Ethereum(tx_evm) = &mut self.engine
        {
            restore_cached_account(tx_evm.overlay_db_mut(), caller, saved);
        }

        match outcome {
            FastCommitOutcome::Committed { l1_block_touched } => {
                if l1_block_touched && let ReplayEngine::OpBase(tx_evm) = &mut self.engine {
                    clear_op_base_l1_cache(tx_evm);
                }
                self.bump_overlay_epoch();
                Ok(())
            }
            FastCommitOutcome::B20Fallback(fallback_tx, fastlz_size) => {
                let _ = self.run_base_b20_fallback(
                    *fallback_tx,
                    Some(Bytes::clone(raw_tx)),
                    fastlz_size,
                    prior_overlay,
                    opts,
                )?;
                Ok(())
            }
            FastCommitOutcome::BudgetExceeded => Err(SimError::ResourceBudgetExceeded),
            FastCommitOutcome::HandlerErr(err) => Err(SimError::from_evm2_handler_error(
                err,
                self.take_last_db_error(),
            )),
        }
    }

    /// Executes a fast, zero-fee read-only static view call against `to` using
    /// [`DEFAULT_VIEW_CALLER`] and [`DEFAULT_VIEW_GAS_LIMIT`].
    ///
    /// Uses the warm reusable `view_evm` (`Evm::call_tx` with `EvmFeatures::LOG_COLLECTION` off
    /// and zero Base L1/operator fees), automatically syncing with the session overlay
    /// (`TMPO19-24`) and transparently dispatching Base B20 views to the quarantined fallback.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ResourceBudgetExceeded`] on memory-limit OOG,
    /// [`SimError::EvmExecutionError`] if the view reverts or halts, or the underlying database
    /// [`SimError`].
    pub fn static_view_call(
        &mut self,
        to: Address,
        calldata: Bytes,
    ) -> Result<ViewCallOutput, SimError> {
        self.static_view_call_with_caller(DEFAULT_VIEW_CALLER, to, calldata, DEFAULT_VIEW_GAS_LIMIT)
    }

    /// Convenience helper returning only the raw output bytes of [`Self::static_view_call`].
    ///
    /// # Errors
    ///
    /// Propagates all errors from [`Self::static_view_call`].
    pub fn static_view_bytes(&mut self, to: Address, calldata: &[u8]) -> Result<Bytes, SimError> {
        self.static_view_call(to, Bytes::copy_from_slice(calldata))
            .map(|out| out.output)
    }

    /// Executes a fast, zero-fee read-only static view call with an explicit `caller` and
    /// `gas_limit`.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ResourceBudgetExceeded`] on memory-limit OOG,
    /// [`SimError::EvmExecutionError`] if the view reverts or halts, or the underlying database
    /// [`SimError`].
    pub fn static_view_call_with_caller(
        &mut self,
        caller: Address,
        to: Address,
        calldata: Bytes,
        gas_limit: u64,
    ) -> Result<ViewCallOutput, SimError> {
        if let ChainSimulator::BaseMainnet(ref ctx) = self.chain_sim
            && is_base_native_precompile_address(ctx.upgrade, to)
        {
            return self.run_b20_fallback_view(caller, to, calldata, gas_limit);
        }

        let caller_nonce = if caller == DEFAULT_VIEW_CALLER {
            0
        } else {
            let cached_nonce = match &self.engine {
                ReplayEngine::Ethereum(tx_evm) => tx_evm
                    .overlay_db()
                    .cache
                    .accounts
                    .get(&caller)
                    .map(|entry| entry.as_ref().map_or(0, |acc| acc.nonce)),
                ReplayEngine::OpBase(tx_evm) => tx_evm
                    .overlay_db()
                    .cache
                    .accounts
                    .get(&caller)
                    .map(|entry| entry.as_ref().map_or(0, |acc| acc.nonce)),
            };
            match cached_nonce {
                Some(nonce) => nonce,
                None => self
                    .state_view()
                    .basic_account(caller)?
                    .map_or(0, |acc| acc.nonce),
            }
        };
        let chain_id = self.chain_sim.chain().chain_id().0;
        self.clear_last_db_error();

        let (view_out, needs_b20_fallback) =
            self.dispatch_view_call(caller, to, &calldata, chain_id, gas_limit, caller_nonce)?;
        if needs_b20_fallback {
            return self.run_b20_fallback_view(caller, to, calldata, gas_limit);
        }
        Ok(view_out)
    }

    fn run_b20_fallback_view(
        &self,
        caller: Address,
        to: Address,
        calldata: Bytes,
        gas_limit: u64,
    ) -> Result<ViewCallOutput, SimError> {
        let ChainSimulator::BaseMainnet(ref ctx) = self.chain_sim else {
            return Err(SimError::EvmExecutionError(
                "Base B20 fallback view invoked on non-Base simulator".to_owned(),
            ));
        };
        let view_out = execute_base_b20_fallback_view(
            ctx,
            &self.state_view(),
            caller,
            to,
            calldata,
            gas_limit,
            self.tx_memory_limit,
            caller == DEFAULT_VIEW_CALLER,
        )?;
        Ok(ViewCallOutput {
            output: view_out.output,
            gas_used: view_out.gas_used,
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "runs read-only view directly on unified tx_evm with zero-basefee and ephemeral caller save/restore"
    )]
    fn dispatch_view_call(
        &mut self,
        caller: Address,
        to: Address,
        calldata: &Bytes,
        chain_id: u64,
        gas_limit: u64,
        caller_nonce: u64,
    ) -> Result<(ViewCallOutput, bool), SimError> {
        let mut mem_insp = MemoryLimitOogInspector::default();
        let is_default_caller = caller == DEFAULT_VIEW_CALLER;
        match &mut self.engine {
            ReplayEngine::Ethereum(tx_evm) => {
                let prev_block = *tx_evm.block();
                let mut view_block = prev_block;
                view_block.basefee = U256::ZERO;
                tx_evm.set_block(view_block);
                let saved_caller = if is_default_caller {
                    Some(install_default_view_caller(tx_evm.overlay_db_mut()))
                } else {
                    None
                };

                let tx = build_view_tx_with_nonce(
                    caller,
                    to,
                    Bytes::clone(calldata),
                    chain_id,
                    gas_limit,
                    caller_nonce,
                );
                let exec_res = tx_evm
                    .transact_with_inspector(&tx, &mut mem_insp)
                    .map(ExecutedTx::discard);

                if let Some(prev_entry) = saved_caller {
                    restore_raw_cache_account_entry(
                        tx_evm.overlay_db_mut(),
                        DEFAULT_VIEW_CALLER,
                        prev_entry,
                    );
                }
                tx_evm.set_block(prev_block);

                match exec_res {
                    Ok(res) => {
                        if mem_insp.memory_limit_exceeded {
                            Err(SimError::ResourceBudgetExceeded)
                        } else {
                            classify_view_tx_result(res).map(|out| (out, false))
                        }
                    }
                    Err(err) => {
                        if mem_insp.memory_limit_exceeded {
                            Err(SimError::ResourceBudgetExceeded)
                        } else {
                            Err(SimError::from_evm2_handler_error(
                                err,
                                self.take_last_db_error(),
                            ))
                        }
                    }
                }
            }
            ReplayEngine::OpBase(tx_evm) => {
                let prev_block = *tx_evm.block();
                let mut view_block = prev_block;
                view_block.basefee = U256::ZERO;
                tx_evm.set_block(view_block);
                let saved_caller = if is_default_caller {
                    Some(install_default_view_caller(tx_evm.overlay_db_mut()))
                } else {
                    None
                };

                let tx = build_op_base_view_tx_with_nonce(
                    caller,
                    to,
                    Bytes::clone(calldata),
                    chain_id,
                    gas_limit,
                    caller_nonce,
                );
                tx_evm.ext_mut().clear_current_tx();
                let res = tx_evm
                    .transact_with_inspector(&tx, &mut mem_insp)
                    .map(ExecutedTx::discard);
                let b20_triggered = tx_evm.ext().b20_fallback_triggered;
                tx_evm.ext_mut().clear_current_tx();

                if let Some(prev_entry) = saved_caller {
                    restore_raw_cache_account_entry(
                        tx_evm.overlay_db_mut(),
                        DEFAULT_VIEW_CALLER,
                        prev_entry,
                    );
                }
                tx_evm.set_block(prev_block);

                match res {
                    Ok(res) => {
                        if mem_insp.memory_limit_exceeded {
                            Err(SimError::ResourceBudgetExceeded)
                        } else {
                            classify_view_tx_result(res).map(|out| (out, false))
                        }
                    }
                    Err(err) => {
                        if SimError::is_b20_fallback_handler_error(&err) || b20_triggered {
                            Ok((
                                ViewCallOutput {
                                    output: Bytes::new(),
                                    gas_used: 0,
                                },
                                true,
                            ))
                        } else if mem_insp.memory_limit_exceeded {
                            Err(SimError::ResourceBudgetExceeded)
                        } else {
                            Err(SimError::from_evm2_handler_error(
                                err,
                                self.take_last_db_error(),
                            ))
                        }
                    }
                }
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "coordinates L2 tx-type validation, warm-engine B20 trigger reset, execution, and fallback dispatch"
    )]
    fn execute_recovered_evm2_tx(
        &mut self,
        tx: Recovered<Evm2TxEnvelope>,
        raw_eip2718: Option<&Bytes>,
        opts: ReplayOptions,
    ) -> Result<ReplayTxOutcome, SimError> {
        // Enforce L2 transaction-type rules before selecting either execution engine:
        // Base and Optimism reject EIP-4844 blob transactions (type 3).
        if matches!(
            self.chain_sim,
            ChainSimulator::BaseMainnet(_) | ChainSimulator::Optimism(_)
        ) && tx.inner().as_eip4844().is_some()
        {
            return Err(SimError::InvalidTxEnv(format!(
                "EIP-4844 blob transactions (type 3) are unsupported on {}",
                self.chain_sim.chain()
            )));
        }

        self.ensure_tx_evm_config_for_opts(opts);

        if let ChainSimulator::BaseMainnet(ref base_ctx) = self.chain_sim
            && let TxKind::Call(to) = tx.inner().kind()
            && is_base_native_precompile_address(base_ctx.upgrade, to)
        {
            let raw_owned = raw_eip2718.map_or_else(
                || placeholder_envelope_for_evm2_tx(&tx, base_ctx.header.chain.chain_id().0),
                Bytes::clone,
            );
            return self.run_base_b20_fallback(tx, Some(raw_owned), None, None, opts);
        }

        let b20_detection = self.base_b20_detection();
        let PreparedArbitrumTx {
            tx: active_tx,
            posting_fee: nitro_posting_fee,
            saved_sender: nitro_saved_sender,
        } = self.prepare_arbitrum_tx(tx, raw_eip2718, None)?;

        let collect_al = matches!(opts.access_list, AccessListMode::Enabled);
        let auth_exclusions = if collect_al {
            collect_eip7702_authorities(active_tx.inner())
        } else {
            Vec::new()
        };
        let precompile_exclusions: &'static [Address] = if collect_al {
            self.cached_precompile_exclusions()
        } else {
            &[]
        };
        self.clear_last_db_error();

        let (run_result, fallback_tx_raw_and_flz) = match &mut self.engine {
            ReplayEngine::Ethereum(tx_evm) => {
                let res = run_single_tx_on_evm(
                    tx_evm,
                    &active_tx,
                    opts,
                    b20_detection,
                    &mut self.hpm_inspector,
                    &mut self.al_inspector,
                    precompile_exclusions,
                    &auth_exclusions,
                    |()| (nitro_posting_fee, U256::ZERO),
                );
                (res, (active_tx, None, None))
            }
            ReplayEngine::OpBase(tx_evm) => {
                // Clear per-tx fallback and FastLZ bookkeeping BEFORE pre-execution validation
                // runs so an early validation error on tx N+1 can never inherit tx N's trigger.
                tx_evm.ext_mut().clear_current_tx();
                let chain_id = self.chain_sim.chain().chain_id().0;
                let enveloped = raw_eip2718.map_or_else(
                    || placeholder_envelope_for_evm2_tx(&active_tx, chain_id),
                    Bytes::clone,
                );
                let (inner_env, signer) = active_tx.into_parts();
                let op_tx = Recovered::new_unchecked(
                    OpBaseTx::new(inner_env, Bytes::clone(&enveloped)),
                    signer,
                );
                let mut res = run_single_tx_on_evm(
                    tx_evm,
                    &op_tx,
                    opts,
                    b20_detection,
                    &mut self.hpm_inspector,
                    &mut self.al_inspector,
                    precompile_exclusions,
                    &auth_exclusions,
                    |ext: OpBaseTxResultExt| (ext.l1_fee_wei, ext.operator_fee_wei),
                );
                let cached_flz = tx_evm.ext().active_fastlz_size;
                let b20_triggered = tx_evm.ext().b20_fallback_triggered;
                tx_evm.ext_mut().clear_current_tx();
                if res.is_err() && b20_triggered {
                    res = Ok(NativeRunOutcome::B20FallbackRequired);
                }
                let (op_inner, op_signer) = op_tx.into_parts();
                let recovered_back = Recovered::new_unchecked(op_inner.envelope, op_signer);
                (res, (recovered_back, Some(enveloped), cached_flz))
            }
        };

        let restore_nitro_sender = matches!(opts.commit_mode, ReplayCommitMode::Discard)
            || !matches!(run_result, Ok(NativeRunOutcome::Executed(_)));
        if restore_nitro_sender
            && let Some((caller, saved)) = nitro_saved_sender
            && let ReplayEngine::Ethereum(tx_evm) = &mut self.engine
        {
            restore_cached_account(tx_evm.overlay_db_mut(), caller, saved);
        }

        match run_result {
            Ok(NativeRunOutcome::Executed(outcome)) => {
                if matches!(opts.commit_mode, ReplayCommitMode::Commit) {
                    self.commit_tx_delta(&outcome.state_delta);
                }
                Ok(*outcome)
            }
            Ok(NativeRunOutcome::B20FallbackRequired) => {
                let (fallback_tx, fallback_raw, fastlz_size) = fallback_tx_raw_and_flz;
                self.run_base_b20_fallback(fallback_tx, fallback_raw, fastlz_size, None, opts)
            }
            Ok(NativeRunOutcome::ResourceBudgetExceeded) => Err(SimError::ResourceBudgetExceeded),
            Err(handler_err) => Err(SimError::from_evm2_handler_error(
                handler_err,
                self.take_last_db_error(),
            )),
        }
    }

    fn prepare_arbitrum_tx(
        &mut self,
        tx: Recovered<Evm2TxEnvelope>,
        raw_eip2718: Option<&Bytes>,
        prior_overlay: Option<&CoWStateDelta>,
    ) -> Result<PreparedArbitrumTx, SimError> {
        let ChainSimulator::ArbitrumOne(ref nitro) = self.chain_sim else {
            return Ok(PreparedArbitrumTx {
                tx,
                posting_fee: U256::ZERO,
                saved_sender: None,
            });
        };
        let envelope = raw_eip2718.map_or_else(
            || placeholder_envelope_for_evm2_tx(&tx, 42161),
            Bytes::clone,
        );
        let max_fee = tx.inner().max_fee_per_gas();
        let max_tip = tx.inner().max_priority_fee_per_gas().unwrap_or(max_fee);
        let gas_price = nitro.effective_gas_price(max_fee, max_tip);
        let (posting_gas, posting_fee) = nitro.posting_charge(&envelope, gas_price)?;
        let remaining_gas = tx
            .inner()
            .gas_limit()
            .checked_sub(posting_gas)
            .ok_or_else(|| {
                SimError::InvalidTxEnv("Nitro posting gas exceeds the transaction limit".to_owned())
            })?;
        let caller = tx.signer();
        let current_sender = self
            .state_view_with_prior(prior_overlay)
            .basic_account(caller)?;
        let current_balance = current_sender.as_ref().map_or(U256::ZERO, |a| a.balance);
        let post_balance = current_balance.checked_sub(posting_fee).ok_or_else(|| {
            SimError::InvalidTxEnv("sender cannot pay the Nitro posting fee".to_owned())
        })?;
        let mut debited = current_sender
            .as_ref()
            .map_or_else(SimAccountInfo::empty, SimAccountInfo::without_code);
        debited.balance = post_balance;
        let tip_policy = if nitro.collects_tips() {
            ArbitrumTipPolicy::CollectTips
        } else {
            ArbitrumTipPolicy::ZeroTips
        };
        let base_fee = u128::from(nitro.l2.base_fee);
        if let ReplayEngine::Ethereum(tx_evm) = &mut self.engine {
            tx_evm
                .overlay_db_mut()
                .insert_account_info(&caller, debited.to_evm2_no_code());
        }
        Ok(PreparedArbitrumTx {
            tx: adjust_tx_for_arbitrum(tx, remaining_gas, tip_policy, base_fee),
            posting_fee,
            saved_sender: Some((caller, current_sender)),
        })
    }

    fn execute_op_deposit_tx(
        &mut self,
        raw_tx: &[u8],
        sender_override: Option<Address>,
        prior_overlay: Option<&CoWStateDelta>,
        opts: ReplayOptions,
    ) -> Result<ReplayTxOutcome, SimError> {
        let ctx = match &self.chain_sim {
            ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx) => ctx,
            other => {
                return Err(SimError::InvalidTxEnv(format!(
                    "OP deposit transaction (0x7e) is unsupported on {}",
                    other.chain()
                )));
            }
        };
        let deposit = TxDeposit::decode_2718_exact(raw_tx)
            .map_err(|err| SimError::InvalidTxEnv(format!("malformed OP deposit tx: {err}")))?;
        let caller = sender_override.unwrap_or(deposit.from);
        let effective_memory_limit = if opts.memory_limit_bytes == 0 {
            ctx.memory_limit_bytes
        } else {
            opts.memory_limit_bytes
        };
        let raw_owned = Bytes::copy_from_slice(raw_tx);
        let b20_outcome = execute_base_deposit_tx(
            ctx,
            &self.state_view_with_prior(prior_overlay),
            &deposit,
            caller,
            raw_owned,
            opts.access_list,
            opts.max_call_frames,
            effective_memory_limit,
        )?;
        let outcome = convert_b20_outcome(b20_outcome, opts);
        if matches!(opts.commit_mode, ReplayCommitMode::Commit) {
            self.committed_delta.merge(&outcome.state_delta);
            self.apply_delta_to_evm(&outcome.state_delta);
            self.bump_overlay_epoch();
        }
        Ok(outcome)
    }

    /// Applies block-start system transitions (`EIP-2935` parent block hash history, `EIP-4788`
    /// parent beacon block root, and OP Stack / Base fork transitions such as Canyon
    /// `Create2Deployer` and Denim `BaseTime`) directly into this session's committed overlay.
    ///
    /// System writes are immediately visible to subsequent transactions and views in this session
    /// and are preserved in [`Self::committed_delta`] / [`Self::into_delta`].
    ///
    /// # Errors
    ///
    /// Returns [`SimError`] if a system contract reverts/halts unexpectedly, if a mandatory fork
    /// transition precondition is violated, or on backing database errors.
    pub fn apply_block_start_system_transitions(
        &mut self,
        sys_ctx: BlockStartSystemContext,
    ) -> Result<(), SimError> {
        let eip2935_active = match &self.chain_sim {
            ChainSimulator::EthereumMainnet(ctx) => ctx.spec_id.to_evm2().enables(SpecId::PRAGUE),
            ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx) => {
                ctx.upgrade.is_enabled_in(BaseUpgradeId::Isthmus)
            }
            ChainSimulator::ArbitrumOne(_) => false,
        };
        if eip2935_active {
            let parent_hash = sys_ctx
                .parent_block_hash
                .unwrap_or_else(|| self.chain_sim.effective_parent_hash());
            let has_code = match self.state_view().basic_account(HISTORY_STORAGE_ADDRESS) {
                Ok(Some(info)) => !info.is_empty_code_hash(),
                Ok(None) => false,
                Err(SimError::MissingWitness { .. }) if sys_ctx.parent_block_hash.is_none() => {
                    false
                }
                Err(err) => return Err(err),
            };
            if has_code {
                self.run_system_call(
                    HISTORY_STORAGE_ADDRESS,
                    Bytes::copy_from_slice(parent_hash.as_slice()),
                )?;
            }
        }

        let eip4788_active = match &self.chain_sim {
            ChainSimulator::EthereumMainnet(ctx) => ctx.spec_id.to_evm2().enables(SpecId::CANCUN),
            ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx) => {
                ctx.upgrade.is_enabled_in(BaseUpgradeId::Ecotone)
            }
            ChainSimulator::ArbitrumOne(_) => false,
        };
        if eip4788_active && let Some(beacon_root) = sys_ctx.parent_beacon_block_root {
            let has_code = match self.state_view().basic_account(BEACON_ROOTS_ADDRESS) {
                Ok(Some(info)) => !info.is_empty_code_hash(),
                Ok(None) => false,
                Err(err) => return Err(err),
            };
            if has_code {
                self.run_system_call(
                    BEACON_ROOTS_ADDRESS,
                    Bytes::copy_from_slice(beacon_root.as_slice()),
                )?;
            }
        }

        if let ChainSimulator::BaseMainnet(ref ctx) | ChainSimulator::Optimism(ref ctx) =
            self.chain_sim
        {
            let fork_delta = compute_op_base_fork_transition_delta(ctx, &self.state_view())?;
            if !fork_delta.is_empty() {
                self.apply_overlay_delta(&fork_delta);
            }
        }

        Ok(())
    }

    fn run_system_call(&mut self, contract: Address, data: Bytes) -> Result<(), SimError> {
        self.clear_last_db_error();
        let sys_tx = SystemTx::new(contract, data);
        let outcome = match &mut self.engine {
            ReplayEngine::Ethereum(tx_evm) => match tx_evm.system_call(sys_tx) {
                Ok(executed) => {
                    let Ok(res) = executed.commit_with(&mut self.committed_delta);
                    Ok((res.status, res.stop))
                }
                Err(err) => Err(err),
            },
            ReplayEngine::OpBase(tx_evm) => {
                tx_evm.ext_mut().clear_current_tx();
                let sys_res = match tx_evm.system_call(sys_tx) {
                    Ok(executed) => {
                        let Ok(res) = executed.commit_with(&mut self.committed_delta);
                        Ok((res.status, res.stop))
                    }
                    Err(err) => Err(err),
                };
                if sys_res.is_ok()
                    && self
                        .committed_delta
                        .storage
                        .contains_key(&BASE_L1_BLOCK_PREDEPLOY)
                {
                    clear_op_base_l1_cache(tx_evm);
                }
                sys_res
            }
        };
        match outcome {
            Ok((status, stop)) => {
                if !status {
                    return Err(SimError::EvmExecutionError(format!(
                        "block-start system call to {contract} failed: {stop:?}"
                    )));
                }
                self.bump_overlay_epoch();
                Ok(())
            }
            Err(err) => Err(SimError::from_evm2_handler_error(
                err,
                self.take_last_db_error(),
            )),
        }
    }

    const fn base_b20_detection(&self) -> BaseB20Detection {
        if matches!(
            &self.chain_sim,
            ChainSimulator::BaseMainnet(ctx) if ctx.upgrade.is_enabled_in(BaseUpgradeId::Beryl)
        ) {
            BaseB20Detection::Enabled
        } else {
            BaseB20Detection::Disabled
        }
    }

    fn cached_precompile_exclusions(&self) -> &'static [Address] {
        match &self.chain_sim {
            ChainSimulator::EthereumMainnet(ctx)
            | ChainSimulator::ArbitrumOne(crate::chain_rules::ArbitrumSimContext {
                l2: ctx, ..
            }) => cached_base_precompile_addresses(ctx.spec_id.to_evm2()),
            ChainSimulator::BaseMainnet(ctx) => {
                cached_op_base_precompile_addresses(ctx.upgrade, OpBaseChainKind::BaseMainnet)
            }
            ChainSimulator::Optimism(ctx) => {
                cached_op_base_precompile_addresses(ctx.upgrade, OpBaseChainKind::Optimism)
            }
        }
    }

    fn ensure_tx_evm_config_for_opts(&mut self, opts: ReplayOptions) {
        let effective_memory_limit = if opts.memory_limit_bytes == 0 {
            self.chain_sim.memory_limit_bytes()
        } else {
            opts.memory_limit_bytes
        };
        self.ensure_tx_evm_config(effective_memory_limit, opts.logs);
    }

    fn commit_tx_delta(&mut self, delta: &CoWStateDelta) {
        let l1_block_touched = delta.storage.contains_key(&BASE_L1_BLOCK_PREDEPLOY);
        self.committed_delta.merge(delta);
        if l1_block_touched && let ReplayEngine::OpBase(tx_evm) = &mut self.engine {
            clear_op_base_l1_cache(tx_evm);
        }
        self.bump_overlay_epoch();
    }

    fn run_base_b20_fallback(
        &mut self,
        tx: Recovered<Evm2TxEnvelope>,
        raw_eip2718: Option<Bytes>,
        fastlz_size: Option<u32>,
        prior_overlay: Option<&CoWStateDelta>,
        opts: ReplayOptions,
    ) -> Result<ReplayTxOutcome, SimError> {
        let ChainSimulator::BaseMainnet(ref ctx) = self.chain_sim else {
            return Err(SimError::EvmExecutionError(
                "Base B20 fallback invoked on non-Base simulator".to_owned(),
            ));
        };
        let chain_id = ctx.header.chain.chain_id().0;
        let enveloped_tx =
            raw_eip2718.unwrap_or_else(|| placeholder_envelope_for_evm2_tx(&tx, chain_id));
        let req = build_b20_fallback_request(
            tx,
            enveloped_tx,
            fastlz_size,
            opts.access_list,
            opts.max_call_frames,
            opts.memory_limit_bytes,
        )?;
        let b20_outcome =
            execute_base_b20_fallback_tx(ctx, &self.state_view_with_prior(prior_overlay), req)?;
        let outcome = convert_b20_outcome(b20_outcome, opts);
        if matches!(opts.commit_mode, ReplayCommitMode::Commit) {
            self.committed_delta.merge(&outcome.state_delta);
            self.apply_delta_to_evm(&outcome.state_delta);
            self.bump_overlay_epoch();
        }
        Ok(outcome)
    }

    fn ensure_tx_evm_config(&mut self, memory_limit_bytes: u64, logs_mode: ReplayLogsMode) {
        if self.tx_memory_limit == memory_limit_bytes && self.tx_logs_mode == logs_mode {
            return;
        }
        match (&self.chain_sim, &mut self.engine) {
            (
                ChainSimulator::EthereumMainnet(ctx)
                | ChainSimulator::ArbitrumOne(crate::chain_rules::ArbitrumSimContext {
                    l2: ctx, ..
                }),
                ReplayEngine::Ethereum(tx_evm),
            ) => {
                let exec_cfg = build_eth_execution_config(ctx, memory_limit_bytes, logs_mode);
                tx_evm.set_block_and_execution_config_within_spec(
                    ctx.build_evm2_block_env(false),
                    exec_cfg,
                );
            }
            (
                ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx),
                ReplayEngine::OpBase(tx_evm),
            ) => {
                let exec_cfg = build_op_base_execution_config(ctx, memory_limit_bytes, logs_mode);
                tx_evm.set_block_and_execution_config_within_spec(
                    ctx.build_op_base_block_env(false),
                    exec_cfg,
                );
            }
            _ => {}
        }
        self.tx_memory_limit = memory_limit_bytes;
        self.tx_logs_mode = logs_mode;
    }

    fn apply_delta_to_evm(&mut self, delta: &CoWStateDelta) {
        let l1_block_touched = delta.storage.contains_key(&BASE_L1_BLOCK_PREDEPLOY);
        match &mut self.engine {
            ReplayEngine::Ethereum(tx_evm) => {
                apply_cow_delta_to_cache_db(tx_evm.overlay_db_mut(), delta);
            }
            ReplayEngine::OpBase(tx_evm) => {
                apply_cow_delta_to_cache_db(tx_evm.overlay_db_mut(), delta);
                if l1_block_touched {
                    clear_op_base_l1_cache(tx_evm);
                }
            }
        }
    }

    const fn bump_overlay_epoch(&mut self) {
        self.overlay_epoch = self.overlay_epoch.wrapping_add(1);
    }

    #[inline]
    fn clear_last_db_error(&self) {
        self.last_db_error.clear();
    }

    #[inline]
    fn take_last_db_error(&self) -> Option<SimError> {
        self.last_db_error.take()
    }
}

/// Inputs for block-start system transitions (`EIP-2935`, `EIP-4788`, and OP Stack / Base fork
/// transitions such as Canyon `Create2Deployer` and Denim `BaseTime`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockStartSystemContext {
    /// Optional `EIP-4788` parent beacon block root written to `BEACON_ROOTS_ADDRESS`.
    pub parent_beacon_block_root: Option<B256>,
    /// Optional explicit parent block hash written to `HISTORY_STORAGE_ADDRESS` (`EIP-2935`).
    /// When `None`, derived automatically from [`ChainSimulator`].
    pub parent_block_hash: Option<B256>,
}

/// Minimum number of non-deposit transactions required to fan out pure-Rust `k256` ECDSA
/// signer recovery across `std::thread::scope` workers.
const PARALLEL_RECOVER_MIN_TXS: usize = 4;

/// Maximum worker threads spawned for parallel batch `k256` signer recovery.
const MAX_RECOVERY_WORKERS: usize = 16;

#[expect(
    clippy::large_enum_variant,
    reason = "Eip2718 is the dominant hot-path variant (>99% of subblock txs) and avoids per-tx Box allocation"
)]
enum PreparedSubblockTx<'a> {
    Deposit {
        raw_slice: &'a [u8],
        sender_override: Option<Address>,
    },
    Eip2718 {
        recovered: Recovered<Evm2TxEnvelope>,
        raw_tx: &'a Bytes,
    },
}

fn prefetch_subblock_accounts<B: SimStateRead>(
    reader: &crate::db::ReplayAccountPrefetch,
    chain: &ChainSimulator,
    slots: &[Option<Result<PreparedSubblockTx<'_>, SimError>>],
    initial_view: Option<LayeredOverlayDb<'_, B>>,
) -> Result<(), SimError> {
    use crate::chain_rules::{BASE_FEE_VAULT, BASE_L1_FEE_VAULT, BASE_OPERATOR_FEE_VAULT};

    // A stale first nonce should not cause reads for the rest of the window.
    // This is only a prefetch gate. The engine still validates the transaction.
    if let Some(view) = initial_view
        && let Some(Some(Ok(PreparedSubblockTx::Eip2718 { recovered, .. }))) = slots.first()
    {
        let sender = recovered.signer();
        match reader.warm(vec![sender]) {
            Err(err @ SimError::ReorgDetected { .. }) => return Err(err),
            Err(_) => return Ok(()),
            Ok(()) => {}
        }
        if view.basic_account(sender)?.map_or(0, |info| info.nonce) != recovered.inner().nonce() {
            return Ok(());
        }
    }
    let mut accounts = Vec::new();
    for slot in slots {
        // Stop at the first decode error, preserving execution and error order.
        let Some(Ok(prepared)) = slot else { break };
        if let PreparedSubblockTx::Eip2718 { recovered, .. } = prepared {
            accounts.push(recovered.signer());
            if let TxKind::Call(to) = recovered.inner().kind() {
                accounts.push(to);
            }
        }
    }
    if !accounts.is_empty() {
        accounts.push(chain.beneficiary());
        if matches!(
            chain,
            ChainSimulator::BaseMainnet(_) | ChainSimulator::Optimism(_)
        ) {
            accounts.extend([BASE_FEE_VAULT, BASE_L1_FEE_VAULT, BASE_OPERATOR_FEE_VAULT]);
        }
        // Transport failures fall back to exact reads in execution order.
        if let Err(err @ SimError::ReorgDetected { .. }) = reader.warm(accounts) {
            return Err(err);
        }
    }
    Ok(())
}

fn recover_subblock_parallel(
    raw_txs: &[Bytes],
    workers: usize,
) -> Vec<Option<Result<PreparedSubblockTx<'_>, SimError>>> {
    let chunk_size = raw_txs.len().div_ceil(workers);
    let mut slots: Vec<Option<Result<PreparedSubblockTx<'_>, SimError>>> =
        (0..raw_txs.len()).map(|_| None).collect();
    std::thread::scope(|scope| {
        let mut tx_chunks = raw_txs.chunks(chunk_size);
        let mut slot_chunks = slots.chunks_mut(chunk_size);
        let first_pair = tx_chunks.next().zip(slot_chunks.next());
        for (tx_chunk, slot_chunk) in tx_chunks.zip(slot_chunks) {
            scope.spawn(move || {
                for (raw_tx, out_slot) in tx_chunk.iter().zip(slot_chunk.iter_mut()) {
                    *out_slot = Some(decode_and_recover_subblock_tx(raw_tx, None));
                }
            });
        }
        if let Some((tx_chunk, slot_chunk)) = first_pair {
            for (raw_tx, out_slot) in tx_chunk.iter().zip(slot_chunk.iter_mut()) {
                *out_slot = Some(decode_and_recover_subblock_tx(raw_tx, None));
            }
        }
    });

    slots
}

fn decode_and_recover_subblock_tx(
    raw_tx: &Bytes,
    sender_override: Option<Address>,
) -> Result<PreparedSubblockTx<'_>, SimError> {
    let raw_slice = raw_tx.as_ref();
    if raw_slice.first() == Some(&DEPOSIT_TX_TYPE_ID) {
        return Ok(PreparedSubblockTx::Deposit {
            raw_slice,
            sender_override,
        });
    }
    let envelope = EthereumTxEnvelope::<TxEip4844>::decode_2718_exact(raw_slice)
        .map_err(|err| SimError::InvalidTxEnv(format!("malformed EIP-2718 tx: {err}")))?;
    let sender = match sender_override {
        Some(addr) => addr,
        None => envelope.recover_signer().map_err(|err| {
            SimError::InvalidTxEnv(format!("failed to recover EIP-2718 tx signer: {err}"))
        })?,
    };
    let evm2_tx = Evm2TxEnvelope::from(envelope);
    Ok(PreparedSubblockTx::Eip2718 {
        recovered: Recovered::new_unchecked(evm2_tx, sender),
        raw_tx,
    })
}

/// Fast-path sequential overlay derivation over raw EIP-2718 transactions (`SPEC-14` / `SPEC-15`,
/// OP 200ms Flashblocks Layer-1 derivation).
///
/// Applies block-start system transitions (`EIP-2935`, `EIP-4788`, and OP Stack / Base fork
/// transitions including Denim `BaseTime`) before replaying `raw_txs` through a single warm
/// uninspected [`Evm2ReplaySession`] with `LOG_COLLECTION` disabled and parallelized `k256` signer
/// recovery (`>= 4` transactions), returning the accumulated [`CoWStateDelta`] with zero cloning.
///
/// # Errors
///
/// Returns [`SimError`] if block-start system transitions or any transaction fail decoding,
/// validation, resource limits, or base state reads.
pub fn derive_subblock_overlay<B: SimStateRead>(
    chain_sim: &ChainSimulator,
    base: &B,
    raw_txs: &[Bytes],
    memory_limit_bytes: u64,
) -> Result<CoWStateDelta, SimError> {
    derive_subblock_overlay_with_system_context(
        chain_sim,
        base,
        raw_txs,
        memory_limit_bytes,
        BlockStartSystemContext::default(),
    )
}

/// Variant of [`derive_subblock_overlay`] accepting an explicit [`BlockStartSystemContext`]
/// (such as the `EIP-4788` parent beacon block root) applied before transaction 0 of the block.
///
/// # Errors
///
/// Returns [`SimError`] if block-start system transitions or any transaction fail decoding,
/// validation, resource limits, or base state reads.
pub fn derive_subblock_overlay_with_system_context<B: SimStateRead>(
    chain_sim: &ChainSimulator,
    base: &B,
    raw_txs: &[Bytes],
    memory_limit_bytes: u64,
    sys_ctx: BlockStartSystemContext,
) -> Result<CoWStateDelta, SimError> {
    derive_subblock_overlay_with_senders(
        chain_sim,
        base,
        raw_txs,
        None,
        memory_limit_bytes,
        sys_ctx,
    )
}

/// Derives a subblock [`CoWStateDelta`] with optional pre-recovered sender addresses.
///
/// When `pre_recovered_senders` is `Some`, skips `k256` ECDSA recovery for upstream-verified
/// senders. When `None`, batches `k256` signer recovery in parallel across `std::thread::scope`
/// workers whenever 4 or more non-deposit transactions are present.
///
/// # Errors
///
/// Returns [`SimError`] if `pre_recovered_senders` length mismatches `raw_txs`, block-start
/// system transitions fail, or any transaction fails decoding, recovery, validation, resource
/// limits, or base state reads.
pub fn derive_subblock_overlay_with_senders<B: SimStateRead>(
    chain_sim: &ChainSimulator,
    base: &B,
    raw_txs: &[Bytes],
    pre_recovered_senders: Option<&[Address]>,
    memory_limit_bytes: u64,
    sys_ctx: BlockStartSystemContext,
) -> Result<CoWStateDelta, SimError> {
    let effective_limit = if memory_limit_bytes == 0 {
        chain_sim.memory_limit_bytes()
    } else {
        memory_limit_bytes
    };
    let sim = chain_sim.share().with_memory_limit_bytes(effective_limit);
    let mut session = Evm2ReplaySession::new(sim, base);
    derive_subblock_overlay_with_session(
        &mut session,
        raw_txs,
        pre_recovered_senders,
        effective_limit,
        Some(sys_ctx),
    )?;
    Ok(session.into_delta())
}

/// Appends a subblock's raw EIP-2718 / OP deposit transactions onto a warm [`Evm2ReplaySession`].
///
/// Preserves `InterpreterPool`, `StoragePool`, `CacheDB`, and analyzed `cache.contracts` across
/// contiguous 200ms Flashblocks (`SPEC-14` / `SPEC-15`). Pass `sys_ctx = Some(...)` on Flashblock
/// 0 to run block-start system transitions (`EIP-2935`, `EIP-4788`, OP/Base fork transitions) and
/// `sys_ctx = None` on subsequent contiguous subblocks `1..10`. Pass
/// `pre_recovered_senders = Some(senders)` to skip `k256` ECDSA signer recovery, or `None` to
/// automatically parallelize `k256` recovery across `std::thread::scope` when `>= 4` non-deposit
/// transactions are present.
///
/// Mutations accumulate directly into [`Evm2ReplaySession::committed_delta`].
///
/// # Errors
///
/// Returns [`SimError`] if `pre_recovered_senders` length mismatches `raw_txs`, block-start
/// system transitions fail, or any transaction fails decoding, recovery, validation, resource
/// limits, or base state reads.
pub fn derive_subblock_overlay_with_session<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    raw_txs: &[Bytes],
    pre_recovered_senders: Option<&[Address]>,
    memory_limit_bytes: u64,
    sys_ctx: Option<BlockStartSystemContext>,
) -> Result<(), SimError> {
    session.replay_subblock_txs_into_committed(
        None,
        raw_txs,
        pre_recovered_senders,
        memory_limit_bytes,
        sys_ctx,
    )
}

/// Zero-step-overhead `evm2` inspector capturing nested `InstrStop::MemoryLimitOOG` halts even
/// when full call-frame inspection is disabled (`ReplayCallFramesMode::Skip` or static views).
#[derive(Clone, Copy, Debug, Default)]
struct MemoryLimitOogInspector {
    memory_limit_exceeded: bool,
}

impl<T: EvmTypesHost> Inspector<T> for MemoryLimitOogInspector {
    #[inline]
    fn inspector_config(&self) -> InspectorConfig {
        InspectorConfig::without_steps()
    }

    #[inline]
    fn call_end(
        &mut self,
        _interp: &mut Interpreter<'_, '_, T>,
        _message: &Message<T>,
        result: &mut MessageResult<T>,
    ) {
        if result.stop == InstrStop::MemoryLimitOOG {
            self.memory_limit_exceeded = true;
        }
    }

    #[inline]
    fn create_end(
        &mut self,
        _interp: &mut Interpreter<'_, '_, T>,
        _message: &Message<T>,
        result: &mut MessageResult<T>,
    ) {
        if result.stop == InstrStop::MemoryLimitOOG {
            self.memory_limit_exceeded = true;
        }
    }
}

enum NativeRunOutcome {
    Executed(Box<ReplayTxOutcome>),
    B20FallbackRequired,
    ResourceBudgetExceeded,
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "internal helper dispatches across inspector combinations while avoiding per-tx heap allocations"
)]
fn run_single_tx_on_evm<T, F>(
    evm: &mut Evm<'_, T>,
    tx: &Recovered<T::Tx>,
    opts: ReplayOptions,
    b20_detection: BaseB20Detection,
    hpm_inspector: &mut HpmInspector,
    al_inspector: &mut HpmAccessListInspector,
    precompile_exclusions: &'static [Address],
    auth_exclusions: &[Address],
    extract_fees: F,
) -> Result<NativeRunOutcome, evm2::registry::HandlerError>
where
    T: evm2::EvmTypes<Tx: Typed2718>,
    F: FnOnce(T::TxResultExt) -> (U256, U256),
{
    let use_hpm = matches!(opts.call_frames, ReplayCallFramesMode::Collect);
    let use_al = matches!(opts.access_list, AccessListMode::Enabled);

    if use_hpm {
        hpm_inspector.reset_with_config(
            opts.max_call_frames,
            b20_detection,
            InspectorLogCapture::Disabled,
        );
    }
    if use_al {
        al_inspector.reset_for_tx(
            AccessListMode::Enabled,
            precompile_exclusions,
            auth_exclusions,
        );
    }

    let mut mem_inspector = MemoryLimitOogInspector::default();
    let exec_result = match (use_hpm, use_al) {
        (true, true) => {
            let mut pair = (&mut *hpm_inspector, &mut *al_inspector);
            evm.transact_with_inspector(tx, &mut pair)
        }
        (true, false) => evm.transact_with_inspector(tx, &mut *hpm_inspector),
        (false, true) => {
            let mut pair = (&mut mem_inspector, &mut *al_inspector);
            evm.transact_with_inspector(tx, &mut pair)
        }
        (false, false) => evm.transact_with_inspector(tx, &mut mem_inspector),
    };

    let b20_triggered = use_hpm && hpm_inspector.b20_fallback_required();
    let budget_exceeded = if use_hpm {
        hpm_inspector.budget_exceeded()
    } else {
        mem_inspector.memory_limit_exceeded
    };

    match exec_result {
        Err(err) => {
            if b20_triggered || SimError::is_b20_fallback_handler_error(&err) {
                return Ok(NativeRunOutcome::B20FallbackRequired);
            }
            if budget_exceeded {
                return Ok(NativeRunOutcome::ResourceBudgetExceeded);
            }
            Err(err)
        }
        Ok(executed) => {
            if budget_exceeded || executed.result().stop == InstrStop::MemoryLimitOOG {
                drop(executed);
                return Ok(NativeRunOutcome::ResourceBudgetExceeded);
            }
            let mut tx_delta = CoWStateDelta::new();
            let tx_result = match opts.commit_mode {
                ReplayCommitMode::Commit => {
                    let Ok(res) = executed.commit_with(&mut tx_delta);
                    res
                }
                ReplayCommitMode::Discard => {
                    let Ok(res) = executed.discard_with(&mut tx_delta);
                    res
                }
            };
            let diff_summary = tx_delta.diff_summary();
            let gas_used = tx_result.tx_gas_used();
            let state_gas_spent = tx_result.state_gas_spent();
            let floor_gas = tx_result.floor_gas;
            let refunded = tx_result.final_refunded();
            let (l1_fee_wei, operator_fee_wei) = extract_fees(tx_result.ext);

            let (call_frames, selfdestructs, safe_module_failures, erc20_false_returns) = if use_hpm
            {
                (
                    hpm_inspector.take_frames(),
                    hpm_inspector.take_selfdestructs(),
                    hpm_inspector.take_safe_module_failures(),
                    hpm_inspector.take_erc20_silent_false_returns(),
                )
            } else {
                (Vec::new(), Vec::new(), Vec::new(), Vec::new())
            };
            let access_list = if use_al {
                al_inspector.take_access_list()
            } else {
                AccessList::default()
            };

            let outcome = ReplayTxOutcome {
                status: tx_result.status,
                stop_reason: ReplayStopReason::from_evm2(tx_result.stop),
                gas_used,
                state_gas_spent,
                floor_gas,
                refunded,
                output: tx_result.output,
                created_address: tx_result.created_address,
                logs: tx_result.logs,
                call_frames,
                selfdestructs,
                safe_module_failures,
                erc20_false_returns,
                access_list,
                l1_fee_wei,
                operator_fee_wei,
                state_delta: tx_delta,
                diff_summary,
            };
            Ok(NativeRunOutcome::Executed(Box::new(outcome)))
        }
    }
}

fn build_b20_fallback_request(
    tx: Recovered<Evm2TxEnvelope>,
    enveloped_tx: Bytes,
    fastlz_size: Option<u32>,
    access_list_mode: AccessListMode,
    max_call_frames: usize,
    memory_limit_bytes: u64,
) -> Result<B20FallbackTxRequest, SimError> {
    let (inner, caller) = tx.into_parts();
    let tx_type = inner.ty();
    let chain_id = inner.chain_id();
    let kind = inner.kind();
    let value = inner.value();
    let nonce = inner.nonce();
    let gas_limit = inner.gas_limit();
    let (gas_price, max_priority_fee_per_gas, data, access_list, authorization_list) = match inner {
        Evm2TxEnvelope::Legacy(t) => (
            t.gas_price,
            None,
            t.input,
            AccessList::default(),
            Vec::new(),
        ),
        Evm2TxEnvelope::Eip2930(t) => (t.gas_price, None, t.input, t.access_list, Vec::new()),
        Evm2TxEnvelope::Eip1559(t) => (
            t.max_fee_per_gas,
            Some(t.max_priority_fee_per_gas),
            t.input,
            t.access_list,
            Vec::new(),
        ),
        Evm2TxEnvelope::Eip4844(_) => {
            return Err(SimError::InvalidTxEnv(
                "EIP-4844 blob transactions (type 3) are unsupported on Base".to_owned(),
            ));
        }
        Evm2TxEnvelope::Eip7702(t) => {
            let auths = t
                .authorization_list()
                .map_or_else(Vec::new, <[SignedAuthorization]>::to_vec);
            (
                t.max_fee_per_gas,
                Some(t.max_priority_fee_per_gas),
                t.input,
                t.access_list,
                auths,
            )
        }
    };
    Ok(B20FallbackTxRequest {
        tx_type,
        chain_id,
        caller,
        kind,
        data,
        value,
        nonce,
        gas_limit,
        gas_price,
        max_priority_fee_per_gas,
        access_list,
        authorization_list,
        enveloped_tx,
        fastlz_size,
        access_list_mode,
        max_call_frames,
        memory_limit_bytes,
    })
}

fn build_replay_engine<'a, S: SimStateRead + 'a>(
    chain_sim: &ChainSimulator,
    layered: S,
    last_error: Arc<LastDbErrorSlot>,
    stats: Arc<AtomicDbCounters>,
    memory_limit_bytes: u64,
    tx_logs_mode: ReplayLogsMode,
) -> ReplayEngine<'a> {
    let tx_db = SessionDb {
        layered,
        last_error,
        stats,
        ephemeral_view_caller: None,
    };

    match chain_sim {
        ChainSimulator::EthereumMainnet(ctx)
        | ChainSimulator::ArbitrumOne(crate::chain_rules::ArbitrumSimContext { l2: ctx, .. }) => {
            let spec_id = ctx.spec_id.to_evm2();
            let tx_cfg = build_eth_execution_config(ctx, memory_limit_bytes, tx_logs_mode);
            let tx_evm = Evm::<BaseEvmTypes>::new_with_execution_config(
                tx_cfg,
                spec_id,
                ctx.build_evm2_block_env(false),
                cached_ethereum_tx_registry(spec_id),
                DbRef::new(tx_db),
                Precompiles::base(spec_id),
            );
            ReplayEngine::Ethereum(Box::new(tx_evm))
        }
        ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx) => {
            let spec_id = ctx.op_base_spec_id();
            let tx_cfg = build_op_base_execution_config(ctx, memory_limit_bytes, tx_logs_mode);
            let tx_evm = Evm::<OpBaseEvmTypes>::new_with_execution_config(
                tx_cfg,
                spec_id,
                ctx.build_op_base_block_env(false),
                op_base_tx_registry(spec_id),
                DbRef::new(tx_db),
                OpBasePrecompileProvider::new(spec_id, ctx.is_base_mainnet()),
            );
            ReplayEngine::OpBase(Box::new(tx_evm))
        }
    }
}

fn build_view_only_engine<'a, S: SimStateRead + 'a>(
    chain_sim: &ChainSimulator,
    layered: S,
    last_error: Arc<LastDbErrorSlot>,
    stats: Arc<AtomicDbCounters>,
    memory_limit_bytes: u64,
) -> ViewOnlyEngine<'a> {
    match chain_sim {
        ChainSimulator::EthereumMainnet(ctx)
        | ChainSimulator::ArbitrumOne(crate::chain_rules::ArbitrumSimContext { l2: ctx, .. }) => {
            ViewOnlyEngine::Ethereum(build_eth_view_evm(
                ctx,
                layered,
                last_error,
                stats,
                memory_limit_bytes,
            ))
        }
        ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx) => ViewOnlyEngine::OpBase(
            build_op_base_view_evm(ctx, layered, last_error, stats, memory_limit_bytes),
        ),
    }
}

fn build_eth_view_evm<'a, S: SimStateRead + 'a>(
    ctx: &MainnetSimContext,
    layered: S,
    last_error: Arc<LastDbErrorSlot>,
    stats: Arc<AtomicDbCounters>,
    memory_limit_bytes: u64,
) -> Box<Evm<'a, BaseEvmTypes>> {
    let view_db = SessionDb {
        layered,
        last_error,
        stats,
        ephemeral_view_caller: Some((DEFAULT_VIEW_CALLER, DEFAULT_VIEW_CALLER_BALANCE_WEI)),
    };
    let spec_id = ctx.spec_id.to_evm2();
    let view_cfg = build_eth_execution_config(ctx, memory_limit_bytes, ReplayLogsMode::Skip);
    Box::new(Evm::<BaseEvmTypes>::new_with_execution_config(
        view_cfg,
        spec_id,
        ctx.build_evm2_block_env(true),
        cached_ethereum_tx_registry(spec_id),
        DbRef::new(view_db),
        Precompiles::base(spec_id),
    ))
}

fn build_op_base_view_evm<'a, S: SimStateRead + 'a>(
    ctx: &BaseSimContext,
    layered: S,
    last_error: Arc<LastDbErrorSlot>,
    stats: Arc<AtomicDbCounters>,
    memory_limit_bytes: u64,
) -> Box<Evm<'a, OpBaseEvmTypes>> {
    let view_db = SessionDb {
        layered,
        last_error,
        stats,
        ephemeral_view_caller: Some((DEFAULT_VIEW_CALLER, DEFAULT_VIEW_CALLER_BALANCE_WEI)),
    };
    let spec_id = ctx.op_base_spec_id();
    let view_cfg = build_op_base_execution_config(ctx, memory_limit_bytes, ReplayLogsMode::Skip);
    Box::new(Evm::<OpBaseEvmTypes>::new_with_execution_config(
        view_cfg,
        spec_id,
        ctx.build_op_base_block_env(true),
        op_base_tx_registry(spec_id),
        DbRef::new(view_db),
        OpBasePrecompileProvider::new(spec_id, ctx.is_base_mainnet()),
    ))
}

fn build_eth_execution_config(
    ctx: &MainnetSimContext,
    memory_limit_bytes: u64,
    logs_mode: ReplayLogsMode,
) -> ExecutionConfig<BaseEvmTypes> {
    let evm2_spec = ctx.spec_id.to_evm2();
    let mut version = Version::new(evm2_spec);
    version.chain_id = ctx.header.chain.chain_id().0;
    version.memory_limit = memory_limit_bytes;
    if ctx.header.chain == hpm_domain::Chain::ArbitrumOne {
        version.tx_gas_limit_cap = ctx.block_gas_limit;
    }
    if matches!(logs_mode, ReplayLogsMode::Skip) {
        version.features.remove(EvmFeatures::LOG_COLLECTION);
    }
    ExecutionConfig::for_spec_and_version(evm2_spec, version)
}

fn build_op_base_execution_config(
    ctx: &BaseSimContext,
    memory_limit_bytes: u64,
    logs_mode: ReplayLogsMode,
) -> ExecutionConfig<OpBaseEvmTypes> {
    let spec = ctx.op_base_spec_id();
    let mut version = Version::new(spec.into());
    version.chain_id = ctx.header.chain.chain_id().0;
    version.memory_limit = memory_limit_bytes;
    if ctx.upgrade.is_enabled_in(BaseUpgradeId::Azul) {
        version.tx_gas_limit_cap = alloy_eips::eip7825::MAX_TX_GAS_LIMIT_OSAKA;
    }
    if matches!(logs_mode, ReplayLogsMode::Skip) {
        version.features.remove(EvmFeatures::LOG_COLLECTION);
    }
    ExecutionConfig::for_spec_and_version(spec, version)
}

fn build_view_tx_with_nonce(
    caller: Address,
    to: Address,
    calldata: Bytes,
    chain_id: u64,
    gas_limit: u64,
    nonce: u64,
) -> Recovered<Evm2TxEnvelope> {
    if nonce == 0 {
        return build_evm2_view_tx(caller, to, calldata, chain_id, gas_limit);
    }
    build_evm2_eip1559_tx(
        caller,
        chain_id,
        nonce,
        gas_limit,
        0,
        0,
        TxKind::Call(to),
        U256::ZERO,
        calldata,
        AccessList::default(),
    )
}

fn build_op_base_view_tx_with_nonce(
    caller: Address,
    to: Address,
    calldata: Bytes,
    chain_id: u64,
    gas_limit: u64,
    nonce: u64,
) -> Recovered<OpBaseTx> {
    if nonce == 0 {
        return build_op_base_view_tx(caller, to, calldata, chain_id, gas_limit);
    }
    let envelope = Evm2TxEnvelope::Eip1559(TxEip1559 {
        chain_id,
        nonce,
        gas_limit,
        max_fee_per_gas: 0,
        max_priority_fee_per_gas: 0,
        to: TxKind::Call(to),
        value: U256::ZERO,
        access_list: AccessList::default(),
        input: calldata,
    });
    Recovered::new_unchecked(OpBaseTx::static_view(envelope), caller)
}

fn classify_view_tx_result<E>(res: TxResultExt<E>) -> Result<ViewCallOutput, SimError> {
    SimError::check_instr_stop_budget(res.stop)?;
    if res.is_success() {
        return Ok(ViewCallOutput {
            gas_used: res.tx_gas_used(),
            output: res.output,
        });
    }
    if res.is_revert() {
        return Err(SimError::EvmExecutionError(format!(
            "static view call reverted: 0x{}",
            hex::encode(&res.output)
        )));
    }
    Err(SimError::EvmExecutionError(format!(
        "static view call halted: {:?}",
        res.stop
    )))
}

fn convert_b20_outcome(b20: B20FallbackTxOutcome, opts: ReplayOptions) -> ReplayTxOutcome {
    let stop_reason = if b20.status {
        ReplayStopReason::Return
    } else if b20.is_revert {
        ReplayStopReason::Revert
    } else {
        ReplayStopReason::Halt(b20.halt_reason.unwrap_or_else(|| "BaseB20Halt".to_owned()))
    };
    let collect_frames = matches!(opts.call_frames, ReplayCallFramesMode::Collect);
    let collect_al = matches!(opts.access_list, AccessListMode::Enabled);
    let collect_logs = matches!(opts.logs, ReplayLogsMode::Collect);

    ReplayTxOutcome {
        status: b20.status,
        stop_reason,
        gas_used: b20.gas_used,
        state_gas_spent: b20.state_gas_spent,
        floor_gas: b20.floor_gas,
        refunded: b20.refunded,
        output: b20.output,
        created_address: b20.created_address,
        logs: if collect_logs { b20.logs } else { Vec::new() },
        call_frames: if collect_frames {
            b20.call_frames
        } else {
            Vec::new()
        },
        selfdestructs: if collect_frames {
            b20.selfdestructs
        } else {
            Vec::new()
        },
        safe_module_failures: if collect_frames {
            b20.safe_module_failures
        } else {
            Vec::new()
        },
        erc20_false_returns: if collect_frames {
            b20.erc20_false_returns
        } else {
            Vec::new()
        },
        access_list: if collect_al {
            b20.access_list
        } else {
            AccessList::default()
        },
        l1_fee_wei: b20.l1_fee_wei,
        operator_fee_wei: b20.operator_fee_wei,
        state_delta: b20.state_delta,
        diff_summary: b20.diff_summary,
    }
}

fn clone_evm2_tx_input(tx: &Evm2TxEnvelope) -> Bytes {
    match tx {
        Evm2TxEnvelope::Legacy(t) => Bytes::clone(&t.input),
        Evm2TxEnvelope::Eip2930(t) => Bytes::clone(&t.input),
        Evm2TxEnvelope::Eip1559(t) => Bytes::clone(&t.input),
        Evm2TxEnvelope::Eip4844(v) => match v {
            alloy_consensus::TxEip4844Variant::TxEip4844(t) => Bytes::clone(&t.input),
            alloy_consensus::TxEip4844Variant::TxEip4844WithSidecar(t) => Bytes::clone(&t.tx.input),
        },
        Evm2TxEnvelope::Eip7702(t) => Bytes::clone(&t.input),
    }
}

fn placeholder_envelope_for_evm2_tx(tx: &Recovered<Evm2TxEnvelope>, chain_id: u64) -> Bytes {
    let to = match tx.inner().kind() {
        TxKind::Call(addr) => addr,
        TxKind::Create => Address::ZERO,
    };
    encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
        chain_id,
        nonce: tx.inner().nonce(),
        gas_limit: tx.inner().gas_limit(),
        max_fee_per_gas: tx.inner().max_fee_per_gas(),
        max_priority_fee_per_gas: tx.inner().max_priority_fee_per_gas().unwrap_or(0),
        to,
        value: tx.inner().value(),
        input: clone_evm2_tx_input(tx.inner()),
    })
}

fn adjust_tx_for_arbitrum(
    tx: Recovered<Evm2TxEnvelope>,
    gas_limit: u64,
    tip_policy: ArbitrumTipPolicy,
    base_fee: u128,
) -> Recovered<Evm2TxEnvelope> {
    let (mut inner, signer) = tx.into_parts();
    let zero_tips = matches!(tip_policy, ArbitrumTipPolicy::ZeroTips);
    match &mut inner {
        Evm2TxEnvelope::Legacy(legacy) => {
            legacy.gas_limit = gas_limit;
            if zero_tips && legacy.gas_price > base_fee {
                legacy.gas_price = base_fee;
            }
        }
        Evm2TxEnvelope::Eip2930(eip2930) => {
            eip2930.gas_limit = gas_limit;
            if zero_tips && eip2930.gas_price > base_fee {
                eip2930.gas_price = base_fee;
            }
        }
        Evm2TxEnvelope::Eip1559(eip1559) => {
            eip1559.gas_limit = gas_limit;
            if zero_tips {
                eip1559.max_priority_fee_per_gas = 0;
            }
        }
        Evm2TxEnvelope::Eip4844(variant) => match variant {
            alloy_consensus::TxEip4844Variant::TxEip4844(t) => {
                t.gas_limit = gas_limit;
                if zero_tips {
                    t.max_priority_fee_per_gas = 0;
                }
            }
            alloy_consensus::TxEip4844Variant::TxEip4844WithSidecar(t) => {
                t.tx.gas_limit = gas_limit;
                if zero_tips {
                    t.tx.max_priority_fee_per_gas = 0;
                }
            }
        },
        Evm2TxEnvelope::Eip7702(eip7702) => {
            eip7702.gas_limit = gas_limit;
            if zero_tips {
                eip7702.max_priority_fee_per_gas = 0;
            }
        }
    }
    Recovered::new_unchecked(inner, signer)
}

fn collect_eip7702_authorities(tx: &Evm2TxEnvelope) -> Vec<Address> {
    tx.as_eip7702().map_or_else(Vec::new, |eip7702| {
        eip7702
            .authorizations()
            .filter_map(|auth| auth.authority())
            .collect()
    })
}

fn apply_cow_delta_to_cache_db<ExtDB>(cache_db: &mut CacheDB<ExtDB>, delta: &CoWStateDelta) {
    for (&hash, code) in &delta.contracts {
        if hash != KECCAK256_EMPTY
            && !hash.is_zero()
            && !cache_db.cache.contracts.contains_key(&hash)
        {
            cache_db.cache.contracts.insert(hash, code.to_evm2());
        }
    }
    for (&addr, opt_info) in &delta.accounts {
        cache_db
            .cache
            .accounts
            .insert(addr, opt_info.as_ref().map(SimAccountInfo::to_evm2_no_code));
        if opt_info.is_none() {
            cache_db.cache.storage.entry(addr).or_default().wipe();
        }
    }
    for (&addr, storage_overlay) in &delta.storage {
        let entry = cache_db.cache.storage.entry(addr).or_default();
        if storage_overlay.wiped {
            entry.wipe();
        }
        for (&slot, &value) in &storage_overlay.slots {
            entry.slots.insert(slot, value);
        }
    }
    for (&num, &hash) in &delta.block_hashes {
        cache_db.cache.block_hashes.insert(U256::from(num), hash);
    }
}

fn evict_delta_keys_from_cache_db<ExtDB>(cache_db: &mut CacheDB<ExtDB>, delta: &CoWStateDelta) {
    for (&addr, opt_info) in &delta.accounts {
        cache_db.cache.accounts.remove(&addr);
        if opt_info.is_none() {
            cache_db.cache.storage.remove(&addr);
        }
    }
    for (&addr, storage_overlay) in &delta.storage {
        if storage_overlay.wiped {
            cache_db.cache.storage.remove(&addr);
        } else if let Some(entry) = cache_db.cache.storage.get_mut(&addr) {
            if entry.wiped {
                cache_db.cache.storage.remove(&addr);
            } else {
                for &slot in storage_overlay.slots.keys() {
                    entry.slots.remove(&slot);
                }
            }
        }
    }
    for &num in delta.block_hashes.keys() {
        cache_db.cache.block_hashes.remove(&U256::from(num));
    }
}

fn clear_mutable_cache_keep_contracts<ExtDB>(cache_db: &mut CacheDB<ExtDB>) {
    cache_db.cache.accounts.clear();
    cache_db.cache.storage.clear();
    cache_db.cache.block_hashes.clear();
}

fn restore_cached_account<ExtDB>(
    cache_db: &mut CacheDB<ExtDB>,
    address: Address,
    saved: Option<SimAccountInfo>,
) {
    match saved {
        Some(info) => {
            cache_db.insert_account_info(&address, info.to_evm2_no_code());
        }
        None => {
            cache_db.cache.accounts.insert(address, None);
        }
    }
}

enum FastCommitOutcome {
    Committed { l1_block_touched: bool },
    B20Fallback(Box<Recovered<Evm2TxEnvelope>>, Option<u32>),
    BudgetExceeded,
    HandlerErr(evm2::registry::HandlerError),
}

enum SavedCacheAccountEntry {
    Absent,
    Empty,
    Present(Evm2AccountInfo),
}

fn install_default_view_caller<ExtDB>(cache_db: &mut CacheDB<ExtDB>) -> SavedCacheAccountEntry {
    match cache_db.cache.accounts.insert(
        DEFAULT_VIEW_CALLER,
        Some(Evm2AccountInfo::new(
            DEFAULT_VIEW_CALLER_BALANCE_WEI,
            0,
            KECCAK256_EMPTY,
            None,
        )),
    ) {
        None => SavedCacheAccountEntry::Absent,
        Some(None) => SavedCacheAccountEntry::Empty,
        Some(Some(info)) => SavedCacheAccountEntry::Present(info),
    }
}

fn restore_raw_cache_account_entry<ExtDB>(
    cache_db: &mut CacheDB<ExtDB>,
    address: Address,
    prev_entry: SavedCacheAccountEntry,
) {
    match prev_entry {
        SavedCacheAccountEntry::Absent => {
            cache_db.cache.accounts.remove(&address);
        }
        SavedCacheAccountEntry::Empty => {
            cache_db.cache.accounts.insert(address, None);
        }
        SavedCacheAccountEntry::Present(info) => {
            cache_db.cache.accounts.insert(address, Some(info));
        }
    }
}

const fn clear_op_base_l1_cache(evm: &mut Evm<'_, OpBaseEvmTypes>) {
    let ext = evm.ext_mut();
    ext.cached_l1_block = None;
    ext.cached_l1_params = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::SignableTransaction;
    use alloy_eips::eip2718::Encodable2718;
    use alloy_primitives::{Signature, address, b256};
    use hpm_domain::Chain;
    use hpm_rpc::SnapshotHeader;

    use crate::chain_rules::{
        BASE_DENIM_TIMESTAMP, BaseL1BlockInfo, BaseL1FeeConfig, MAINNET_BPO2_TIMESTAMP,
        SimulationBlockMode,
    };
    use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

    const SENDER: Address = address!("0x1000000000000000000000000000000000000001");
    const CONTRACT: Address = address!("0x5000000000000000000000000000000000000005");
    const COINBASE: Address = address!("0x3000000000000000000000000000000000000003");

    fn mainnet_header() -> SnapshotHeader {
        SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 24_000_000,
            block_hash: b256!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            parent_hash: b256!(
                "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ),
            state_root: b256!("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
            timestamp: MAINNET_BPO2_TIMESTAMP + 60,
            base_fee_per_gas: 10,
            excess_blob_gas: Some(0),
            prevrandao: Some(b256!(
                "0x1111111111111111111111111111111111111111111111111111111111111111"
            )),
        }
    }

    fn base_denim_header() -> SnapshotHeader {
        SnapshotHeader {
            chain: Chain::Base,
            block_number: 64_000_000,
            block_hash: b256!("0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"),
            parent_hash: b256!(
                "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
            ),
            state_root: b256!("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            timestamp: BASE_DENIM_TIMESTAMP + 3_600,
            base_fee_per_gas: 10,
            excess_blob_gas: Some(0),
            prevrandao: Some(b256!(
                "0x2222222222222222222222222222222222222222222222222222222222222222"
            )),
        }
    }

    // Simple counter contract:
    // If calldata len > 0: SSTORE(0, CALLDATALOAD(0)); STOP
    // Else: MSTORE(0, SLOAD(0)); RETURN(0, 32)
    fn counter_contract_bytecode() -> Vec<u8> {
        vec![
            0x36, // 0: CALLDATASIZE
            0x60, 0x0f, // 1..3: PUSH1 15 (write branch)
            0x57, // 3: JUMPI
            0x60, 0x00, 0x54, // 4..7: PUSH1 0, SLOAD
            0x60, 0x00, 0x52, // 7..10: PUSH1 0, MSTORE
            0x60, 0x20, 0x60, 0x00, 0xF3, // 10..15: RETURN(0, 32)
            0x5B, // 15: JUMPDEST
            0x60, 0x00, 0x35, // CALLDATALOAD(0)
            0x60, 0x00, 0x55, // SSTORE(0, val)
            0x00, // STOP
        ]
    }

    #[test]
    fn replay_session_executes_commits_views_and_respects_tmpo19_24_and_discard() {
        let hdr = mainnet_header();
        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_empty_account(COINBASE);
        snap.insert_contract(CONTRACT, &counter_contract_bytecode(), U256::ZERO, 1);
        snap.insert_storage(CONTRACT, U256::ZERO, U256::from(7u64));

        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed);
        let sim = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            COINBASE,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("mainnet sim")
        .with_prevrandao(hdr.prevrandao.expect("prevrandao"));

        let mut session = Evm2ReplaySession::new(sim, &db);

        // 1. Pre-state warm static view reads initial slot 0 == 7.
        let pre = session
            .static_view_call(CONTRACT, Bytes::new())
            .expect("pre view");
        assert_eq!(
            U256::from_be_slice(pre.output.as_ref()),
            U256::from(7u64),
            "pre-state view must observe initial slot 7"
        );

        // 2. Counterfactual (Discard) tx writing 99 returns diff_summary without mutating session!
        let tx_cf = ReplayTxRequest::eip1559_call(
            SENDER,
            CONTRACT,
            U256::ZERO,
            Bytes::from(U256::from(99u64).to_be_bytes::<32>()),
            0,
            100_000,
            100,
            1,
        );
        let cf_out = session
            .execute_tx(
                &tx_cf,
                ReplayOptions::counterfactual(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES),
            )
            .expect("counterfactual tx");
        assert!(cf_out.is_success(), "counterfactual tx must succeed");
        assert_eq!(
            cf_out.diff_summary.storage_writes, 1,
            "counterfactual diff summary must report 1 storage write"
        );
        let still_pre = session
            .static_view_call(CONTRACT, Bytes::new())
            .expect("post-discard view");
        assert_eq!(
            U256::from_be_slice(still_pre.output.as_ref()),
            U256::from(7u64),
            "discarded counterfactual tx must leave session state untouched"
        );

        // 3. Committed tx writing 42 invalidates cached view reads (`TMPO19-24`)!
        let tx_commit = ReplayTxRequest::eip1559_call(
            SENDER,
            CONTRACT,
            U256::ZERO,
            Bytes::from(U256::from(42u64).to_be_bytes::<32>()),
            0,
            100_000,
            100,
            1,
        );
        let out = session
            .execute_tx(
                &tx_commit,
                ReplayOptions::full_certification(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES),
            )
            .expect("committed tx");
        assert!(out.is_success(), "committed tx must succeed");
        assert!(
            !out.access_list.0.is_empty(),
            "full_certification must collect non-empty EIP-2930 access list"
        );
        let post = session
            .static_view_call(CONTRACT, Bytes::new())
            .expect("post view");
        assert_eq!(
            U256::from_be_slice(post.output.as_ref()),
            U256::from(42u64),
            "post-commit view must observe updated slot 42 (TMPO19-24)"
        );
        assert!(
            session.db_stats().account_reads > 0,
            "session db_stats must record base reads"
        );
    }

    #[test]
    fn memory_limit_oog_maps_cleanly_to_resource_budget_exceeded() {
        let hdr = mainnet_header();
        // Contract executes MSTORE(0x20000, 1) -> expands memory to >128 KiB, exceeding 64 KiB cap!
        let oom_code = vec![
            0x60, 0x01, // PUSH1 1
            0x62, 0x02, 0x00, 0x00, // PUSH3 0x020000 (131_072 bytes)
            0x52, // MSTORE
            0x00, // STOP
        ];
        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_empty_account(COINBASE);
        snap.insert_contract(CONTRACT, &oom_code, U256::ZERO, 1);

        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed);
        let sim = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            COINBASE,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("mainnet sim")
        .with_prevrandao(hdr.prevrandao.expect("prevrandao"))
        .with_memory_limit_bytes(64 * 1024);

        let mut session = Evm2ReplaySession::new(sim, &db);
        let tx = ReplayTxRequest::eip1559_call(
            SENDER,
            CONTRACT,
            U256::ZERO,
            Bytes::new(),
            0,
            1_000_000,
            100,
            1,
        );
        let err = session
            .execute_tx(&tx, ReplayOptions::candidate_screening(64, 64 * 1024))
            .expect_err("exceeding memory_limit_bytes must return ResourceBudgetExceeded");
        assert_eq!(
            err,
            SimError::ResourceBudgetExceeded,
            "MemoryLimitOOG must fail closed with ResourceBudgetExceeded"
        );
    }

    #[test]
    fn derive_subblock_overlay_executes_raw_eip2718_txs_on_base() {
        let hdr = base_denim_header();
        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        // Signer recovered from fixed signature below -> deterministic with zero hardcoded keys.
        let inner_tx = TxEip1559 {
            chain_id: Chain::Base.chain_id().0,
            nonce: 0,
            gas_limit: 200_000,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(CONTRACT),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::from(U256::from(123u64).to_be_bytes::<32>()),
        };
        // Valid low-s secp256k1 point (r = generator G.x, s = 1) -> deterministic recoverable
        // sender with zero hardcoded private keys or real wallets.
        let sig = Signature::new(
            U256::from_be_bytes(
                b256!("0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").0,
            ),
            U256::from(1u64),
            false,
        );
        let signed = inner_tx.into_signed(sig);
        let raw_bytes = Bytes::from(signed.encoded_2718());
        let env = EthereumTxEnvelope::<TxEip4844>::decode_2718_exact(raw_bytes.as_ref())
            .expect("valid signed eip2718");
        let recovered_sender = env.recover_signer().expect("recoverable sender");

        snap.insert_eoa(
            recovered_sender,
            U256::from(10_000_000_000_000_000_000u128),
            0,
        );
        snap.insert_empty_account(COINBASE);
        snap.insert_contract(CONTRACT, &counter_contract_bytecode(), U256::ZERO, 1);
        snap.insert_storage(CONTRACT, U256::ZERO, U256::ZERO);

        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let sim = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            COINBASE,
            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(hdr.block_number)),
        )
        .expect("base denim sim")
        .with_prevrandao(hdr.prevrandao.expect("prevrandao"));

        let overlay = derive_subblock_overlay(&sim, &db, &[raw_bytes], 64 * 1024 * 1024)
            .expect("subblock overlay derivation succeeds");
        let layered = LayeredOverlayDb::with_active(&db, &overlay);
        assert_eq!(
            layered.storage_at(CONTRACT, U256::ZERO).expect("slot read"),
            U256::from(123u64),
            "subblock overlay must reflect raw EIP-2718 tx storage write"
        );
    }

    #[test]
    fn reset_candidate_overlay_and_reset_for_chain_sim_preserve_warm_contracts() {
        let hdr = mainnet_header();
        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_empty_account(COINBASE);
        snap.insert_contract(CONTRACT, &counter_contract_bytecode(), U256::ZERO, 1);
        snap.insert_storage(CONTRACT, U256::ZERO, U256::from(7u64));

        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed);
        let sim = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            COINBASE,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("mainnet sim")
        .with_prevrandao(hdr.prevrandao.expect("prevrandao"));

        let mut session = Evm2ReplaySession::new(sim.share(), &db);

        // Candidate 1 writes slot 0 = 42.
        let tx1 = ReplayTxRequest::eip1559_call(
            SENDER,
            CONTRACT,
            U256::ZERO,
            Bytes::from(U256::from(42u64).to_be_bytes::<32>()),
            0,
            100_000,
            100,
            1,
        );
        let out1 = session
            .execute_tx(
                &tx1,
                ReplayOptions::full_certification(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES),
            )
            .expect("candidate 1 tx");
        assert!(out1.is_success());
        let post1 = session
            .static_view_call(CONTRACT, Bytes::new())
            .expect("post candidate 1 view");
        assert_eq!(
            U256::from_be_slice(post1.output.as_ref()),
            U256::from(42u64)
        );
        let codes_after_first = session.db_stats().code_reads;
        assert!(codes_after_first > 0);

        // Reset overlay for Candidate 2 -> must see clean L0 slot 7 and reuse cached contract code!
        session.reset_candidate_overlay();
        let pre2 = session
            .static_view_call(CONTRACT, Bytes::new())
            .expect("pre candidate 2 view");
        assert_eq!(U256::from_be_slice(pre2.output.as_ref()), U256::from(7u64));

        let tx2 = ReplayTxRequest::eip1559_call(
            SENDER,
            CONTRACT,
            U256::ZERO,
            Bytes::from(U256::from(99u64).to_be_bytes::<32>()),
            0,
            100_000,
            100,
            1,
        );
        let out2 = session
            .execute_tx(
                &tx2,
                ReplayOptions::full_certification(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES),
            )
            .expect("candidate 2 tx");
        assert!(out2.is_success());
        assert_eq!(
            session.db_stats().code_reads,
            codes_after_first,
            "reset_candidate_overlay must keep cache.contracts warm with zero extra code_reads"
        );

        // reset_for_chain_sim with identical env must also keep cache.contracts warm!
        session.reset_for_chain_sim(sim.share());
        let pre3 = session
            .static_view_call(CONTRACT, Bytes::new())
            .expect("pre candidate 3 view");
        assert_eq!(U256::from_be_slice(pre3.output.as_ref()), U256::from(7u64));
        assert_eq!(
            session.db_stats().code_reads,
            codes_after_first,
            "reset_for_chain_sim with same env must keep cache.contracts warm"
        );

        // Single-engine ViewOnlyEvmSession reads L0 slot 7 directly.
        let mut view_only = ViewOnlyEvmSession::new(sim, &db);
        let view_bytes = view_only
            .static_view_bytes(CONTRACT, &[])
            .expect("view-only call");
        assert_eq!(
            U256::from_be_slice(view_bytes.as_ref()),
            U256::from(7u64),
            "ViewOnlyEvmSession must read L0 storage"
        );
    }

    fn deterministic_low_s_sig() -> Signature {
        Signature::new(
            U256::from_be_bytes(
                b256!("0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").0,
            ),
            U256::from(1u64),
            false,
        )
    }

    fn is_activated_calldata() -> Bytes {
        let sel = alloy_primitives::keccak256(b"isActivated(bytes32)");
        let mut out = Vec::with_capacity(36);
        out.extend_from_slice(&sel.0[..4]);
        out.extend_from_slice(&[0u8; 32]);
        Bytes::from(out)
    }

    /// Contract that performs a STATICCALL to `target` with empty calldata (or returns 0),
    /// ignoring failure, then returns 32-byte value `1`.
    fn parent_catching_inner_call_bytecode(inner: Address) -> Vec<u8> {
        let mut code = Vec::new();
        // CALL(gas=0x100000, addr=inner, value=0, argOff=0, argLen=0, retOff=0, retLen=0)
        code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00]);
        code.push(0x73); // PUSH20 inner
        code.extend_from_slice(inner.as_slice());
        code.extend_from_slice(&[0x62, 0x10, 0x00, 0x00]); // PUSH3 0x100000
        code.push(0xf1); // CALL
        code.push(0x50); // POP (catch / swallow inner failure)
        // Return uint256(1)
        code.extend_from_slice(&[0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
        code
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential test covering Legacy, EIP-2930, EIP-7702, and wrong-chain-id B20 fallback"
    )]
    fn b20_fallback_preserves_legacy_eip2930_eip7702_and_rejects_wrong_chain_id() {
        use alloy_consensus::{TxEip2930, TxEip7702, TxLegacy};
        use alloy_eips::eip2930::AccessListItem;
        use alloy_eips::eip7702::Authorization;

        let hdr = base_denim_header(); // base_fee = 10
        let activation_reg = crate::base_b20_fallback::BASE_ACTIVATION_REGISTRY;
        let calldata = is_activated_calldata();
        let delegate = address!("0x6666666666666666666666666666666666666666");

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_empty_account(COINBASE);
        snap.insert_contract(activation_reg, &[0xef], U256::ZERO, 1);
        snap.insert_contract(delegate, &[0x00], U256::ZERO, 1);

        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let sim = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            COINBASE,
            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(hdr.block_number)),
        )
        .expect("base denim sim")
        .with_prevrandao(hdr.prevrandao.expect("prevrandao"));

        let opts = ReplayOptions::full_certification(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES);
        let sig = deterministic_low_s_sig();

        // 1. Legacy tx with fixed gas_price = 50 (base_fee = 10) targeting B20 directly:
        // must pay fixed gas_price = 50, NOT base_fee + 0 = 10!
        let legacy_tx = EthereumTxEnvelope::Legacy(
            TxLegacy {
                chain_id: Some(Chain::Base.chain_id().0),
                nonce: 0,
                gas_price: 50,
                gas_limit: 200_000,
                to: TxKind::Call(activation_reg),
                value: U256::ZERO,
                input: Bytes::clone(&calldata),
            }
            .into_signed(sig),
        );
        let mut sess_legacy = Evm2ReplaySession::new(sim.share(), &db);
        let start_bal = sess_legacy
            .state_view()
            .basic_account(SENDER)
            .expect("read")
            .expect("sender")
            .balance;
        let out_legacy = sess_legacy
            .execute_eth_tx(&Recovered::new_unchecked(legacy_tx, SENDER), None, opts)
            .expect("legacy B20 tx succeeds");
        assert!(out_legacy.is_success());
        let post_bal = sess_legacy
            .state_view()
            .basic_account(SENDER)
            .expect("read")
            .expect("sender")
            .balance;
        assert_eq!(
            start_bal.saturating_sub(post_bal),
            U256::from(out_legacy.gas_used).saturating_mul(U256::from(50u64)),
            "Legacy B20 tx must charge fixed gas_price=50, not EIP-1559 base_fee=10"
        );

        // 2. EIP-2930 tx with fixed gas_price = 50 targeting B20 directly:
        let eip2930_tx = EthereumTxEnvelope::Eip2930(
            TxEip2930 {
                chain_id: Chain::Base.chain_id().0,
                nonce: 0,
                gas_price: 50,
                gas_limit: 200_000,
                to: TxKind::Call(activation_reg),
                value: U256::ZERO,
                access_list: AccessList(vec![AccessListItem {
                    address: delegate,
                    storage_keys: vec![B256::ZERO],
                }]),
                input: Bytes::clone(&calldata),
            }
            .into_signed(sig),
        );
        let mut sess_2930 = Evm2ReplaySession::new(sim.share(), &db);
        let out_2930 = sess_2930
            .execute_eth_tx(&Recovered::new_unchecked(eip2930_tx, SENDER), None, opts)
            .expect("EIP-2930 B20 tx succeeds");
        assert!(out_2930.is_success());
        let post_bal_2930 = sess_2930
            .state_view()
            .basic_account(SENDER)
            .expect("read")
            .expect("sender")
            .balance;
        assert_eq!(
            start_bal.saturating_sub(post_bal_2930),
            U256::from(out_2930.gas_used).saturating_mul(U256::from(50u64)),
            "EIP-2930 B20 tx must charge fixed gas_price=50"
        );

        // 3. EIP-7702 tx targeting B20 directly: must apply authorization_list delegation!
        let auth = Authorization {
            chain_id: U256::from(Chain::Base.chain_id().0),
            address: delegate,
            nonce: 0,
        }
        .into_signed(sig);
        let recovered_authority = auth.recover_authority().expect("valid auth sig");
        let eip7702_tx = EthereumTxEnvelope::Eip7702(
            TxEip7702 {
                chain_id: Chain::Base.chain_id().0,
                nonce: 0,
                gas_limit: 300_000,
                max_fee_per_gas: 50,
                max_priority_fee_per_gas: 1,
                to: activation_reg,
                value: U256::ZERO,
                access_list: AccessList::default(),
                authorization_list: vec![auth],
                input: Bytes::clone(&calldata),
            }
            .into_signed(sig),
        );
        let mut sess_7702 = Evm2ReplaySession::new(sim.share(), &db);
        let out_7702 = sess_7702
            .execute_eth_tx(&Recovered::new_unchecked(eip7702_tx, SENDER), None, opts)
            .expect("EIP-7702 B20 tx succeeds");
        assert!(out_7702.is_success());
        let auth_acct = sess_7702
            .state_view()
            .basic_account(recovered_authority)
            .expect("auth acct read")
            .expect("EIP-7702 authority must exist after delegation");
        let auth_code = sess_7702
            .state_view()
            .code_by_hash(auth_acct.code_hash)
            .expect("EIP-7702 delegation bytecode");
        assert_eq!(
            auth_code.eip7702_address(),
            Some(delegate),
            "EIP-7702 authorization must be applied during B20 fallback"
        );

        // 4. Wrong chain_id targeting B20 directly: must be rejected (NOT overwritten with 8453)!
        let wrong_chain_tx = EthereumTxEnvelope::Eip1559(
            TxEip1559 {
                chain_id: 1, // Mainnet instead of Base 8453
                nonce: 0,
                gas_limit: 200_000,
                max_fee_per_gas: 50,
                max_priority_fee_per_gas: 1,
                to: TxKind::Call(activation_reg),
                value: U256::ZERO,
                access_list: AccessList::default(),
                input: calldata,
            }
            .into_signed(sig),
        );
        let mut sess_wrong = Evm2ReplaySession::new(sim, &db);
        let err = sess_wrong
            .execute_eth_tx(
                &Recovered::new_unchecked(wrong_chain_tx, SENDER),
                None,
                opts,
            )
            .expect_err("wrong chain_id must fail B20 fallback validation");
        assert!(matches!(err, SimError::InvalidTxEnv(_)));
    }

    #[test]
    fn warm_session_clears_b20_fallback_trigger_before_tx_validation() {
        let hdr = base_denim_header();
        let activation_reg = crate::base_b20_fallback::BASE_ACTIVATION_REGISTRY;
        let caller_contract = address!("0x5000000000000000000000000000000000000077");
        // Calls BASE_ACTIVATION_REGISTRY indirectly so evm2 runs before_execution, trips
        // `tx_evm.ext().b20_fallback_triggered = true`, and routes to B20 fallback.
        let indirect_b20_code = parent_catching_inner_call_bytecode(activation_reg);

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_empty_account(COINBASE);
        snap.insert_contract(activation_reg, &[0xef], U256::ZERO, 1);
        snap.insert_contract(caller_contract, &indirect_b20_code, U256::ZERO, 1);
        snap.insert_contract(CONTRACT, &counter_contract_bytecode(), U256::ZERO, 1);

        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let sim = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            COINBASE,
            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(hdr.block_number)),
        )
        .expect("base denim sim")
        .with_prevrandao(hdr.prevrandao.expect("prevrandao"));

        let mut session = Evm2ReplaySession::new(sim, &db);
        let opts = ReplayOptions::fast_uninspected(DEFAULT_SIM_MEMORY_LIMIT_BYTES);

        // Tx 1: trips evm2's B20 precompile interceptor and succeeds via B20 fallback (nonce 0 -> 1).
        let tx1 = ReplayTxRequest::eip1559_call(
            SENDER,
            caller_contract,
            U256::ZERO,
            Bytes::new(),
            0,
            300_000,
            100,
            1,
        );
        let out1 = session
            .execute_tx(&tx1, opts)
            .expect("indirect B20 call succeeds via fallback");
        assert!(out1.is_success());

        // Tx 2 on the SAME warm session: wrong chain_id (1 != 8453) targeting regular CONTRACT.
        // Pre-execution validation MUST fail directly in evm2 without inheriting tx1's B20 trigger!
        let bad_chain_tx = EthereumTxEnvelope::Eip1559(
            TxEip1559 {
                chain_id: 1,
                nonce: 1,
                gas_limit: 200_000,
                max_fee_per_gas: 100,
                max_priority_fee_per_gas: 1,
                to: TxKind::Call(CONTRACT),
                value: U256::ZERO,
                access_list: AccessList::default(),
                input: Bytes::new(),
            }
            .into_signed(deterministic_low_s_sig()),
        );
        let err = session
            .execute_eth_tx(&Recovered::new_unchecked(bad_chain_tx, SENDER), None, opts)
            .expect_err("wrong chain_id tx must fail validation");
        assert!(matches!(err, SimError::InvalidTxEnv(_)));
        assert!(
            !err.to_string().contains("Base B20"),
            "early validation error on tx N+1 must not be misclassified as B20 fallback: {err}"
        );
    }

    #[test]
    fn base_and_optimism_reject_eip4844_blob_transactions() {
        let base_hdr = base_denim_header();
        let op_hdr = SnapshotHeader {
            chain: Chain::Optimism,
            block_number: 135_000_000,
            block_hash: b256!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            parent_hash: b256!(
                "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ),
            state_root: b256!("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
            timestamp: 1_783_526_500, // Optimism Azul/Karst
            base_fee_per_gas: 10,
            excess_blob_gas: Some(0),
            prevrandao: Some(b256!(
                "0x3333333333333333333333333333333333333333333333333333333333333333"
            )),
        };

        let make_blob_tx = |chain_id: u64, to: Address| {
            let mut blob_hash = B256::repeat_byte(0x42);
            blob_hash.0[0] = alloy_eips::eip4844::VERSIONED_HASH_VERSION_KZG;
            EthereumTxEnvelope::Eip4844(
                TxEip4844 {
                    chain_id,
                    nonce: 0,
                    gas_limit: 100_000,
                    max_fee_per_gas: 100,
                    max_priority_fee_per_gas: 1,
                    to,
                    value: U256::ZERO,
                    access_list: AccessList::default(),
                    blob_versioned_hashes: vec![blob_hash],
                    max_fee_per_blob_gas: 100,
                    input: Bytes::new(),
                }
                .into_signed(deterministic_low_s_sig()),
            )
        };

        for (hdr, target) in [
            (base_hdr, CONTRACT),
            (base_hdr, crate::base_b20_fallback::BASE_ACTIVATION_REGISTRY),
            (op_hdr, CONTRACT),
        ] {
            let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
            snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
            snap.insert_empty_account(COINBASE);
            snap.insert_contract(target, &[0x00], U256::ZERO, 1);
            let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
            let sim = ChainSimulator::for_header(
                hdr,
                SimulationBlockMode::HistoricalReplay,
                COINBASE,
                BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(hdr.block_number)),
            )
            .expect("l2 sim")
            .with_prevrandao(hdr.prevrandao.expect("prevrandao"));

            let mut session = Evm2ReplaySession::new(sim, &db);
            let blob_tx = make_blob_tx(hdr.chain.chain_id().0, target);
            let err = session
                .execute_eth_tx(
                    &Recovered::new_unchecked(blob_tx, SENDER),
                    None,
                    ReplayOptions::full_certification(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES),
                )
                .expect_err("EIP-4844 blob tx must be rejected on Base and Optimism");
            assert!(
                matches!(err, SimError::InvalidTxEnv(_)),
                "expected InvalidTxEnv for EIP-4844 on {}, got {err:?}",
                hdr.chain
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression test covers Azul gas cap, reverting deposit mint/nonce, real BASEFEE, and B20 precompile deposit"
    )]
    fn op_deposit_tx_azul_gas_cap_revert_failed_real_basefee_and_b20() {
        let mut hdr = base_denim_header();
        hdr.base_fee_per_gas = 123_456_789;
        let basefee_contract = address!("0x5000000000000000000000000000000000000011");
        let revert_contract = address!("0x5000000000000000000000000000000000000012");
        let halt_contract = address!("0x5000000000000000000000000000000000000013");
        let activation_reg = crate::base_b20_fallback::BASE_ACTIVATION_REGISTRY;
        let unfunded_depositor = address!("0x1000000000000000000000000000000000000088");

        // BASEFEE; PUSH1 0; SSTORE; BASEFEE; PUSH1 0; MSTORE; PUSH1 32; PUSH1 0; RETURN
        let basefee_code = [
            0x48u8, 0x60, 0x00, 0x55, 0x48, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        // PUSH1 99; PUSH1 0; SSTORE; PUSH1 0; PUSH1 0; REVERT
        let revert_code = [0x60u8, 0x63, 0x60, 0x00, 0x55, 0x60, 0x00, 0x60, 0x00, 0xfd];
        // INVALID (0xfe) -> triggers FailedDeposit post-Regolith
        let halt_code = [0xfeu8];

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_eoa(unfunded_depositor, U256::ZERO, 3);
        snap.insert_empty_account(COINBASE);
        snap.insert_contract(basefee_contract, &basefee_code, U256::ZERO, 1);
        snap.insert_contract(revert_contract, &revert_code, U256::ZERO, 1);
        snap.insert_contract(halt_contract, &halt_code, U256::ZERO, 1);
        snap.insert_contract(activation_reg, &[0xef], U256::ZERO, 1);

        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let sim = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            COINBASE,
            BaseL1FeeConfig::realistic_offline_post_jovian(hdr.block_number),
        )
        .expect("base denim sim")
        .with_prevrandao(hdr.prevrandao.expect("prevrandao"));

        let mut session = Evm2ReplaySession::new(sim, &db);
        let opts = ReplayOptions::full_certification(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES);

        // 1. High-gas Azul deposit (> 16_777_216 cap!) + real BASEFEE visibility + zero fee debit.
        let high_gas_deposit = TxDeposit {
            source_hash: B256::repeat_byte(0x01),
            from: unfunded_depositor,
            to: TxKind::Call(basefee_contract),
            mint: 0,
            value: U256::ZERO,
            gas_limit: alloy_eips::eip7825::MAX_TX_GAS_LIMIT_OSAKA + 1_000_000,
            is_system_transaction: false,
            input: Bytes::new(),
        };
        let out1 = session
            .execute_raw_eip2718_tx(&high_gas_deposit.encoded_2718(), None, opts)
            .expect("high-gas Azul deposit must succeed");
        assert!(out1.is_success());
        assert_eq!(
            U256::from_be_slice(out1.output.as_ref()),
            U256::from(123_456_789u64),
            "deposit must observe real positive block BASEFEE, not 0"
        );
        assert_eq!(out1.l1_fee_wei, U256::ZERO);
        assert_eq!(out1.operator_fee_wei, U256::ZERO);
        let acc1 = session
            .state_view()
            .basic_account(unfunded_depositor)
            .expect("read")
            .expect("depositor");
        assert_eq!(acc1.nonce, 4);
        assert_eq!(acc1.balance, U256::ZERO);

        // 2. Reverting deposit preserves mint + nonce increment while reverting inner storage.
        let revert_deposit = TxDeposit {
            source_hash: B256::repeat_byte(0x02),
            from: unfunded_depositor,
            to: TxKind::Call(revert_contract),
            mint: 1_000,
            value: U256::from(500u64),
            gas_limit: 200_000,
            is_system_transaction: false,
            input: Bytes::new(),
        };
        let out2 = session
            .execute_raw_eip2718_tx(&revert_deposit.encoded_2718(), None, opts)
            .expect("reverting deposit settles cleanly");
        assert!(!out2.is_success());
        assert_eq!(out2.stop_reason, ReplayStopReason::Revert);
        let acc2 = session
            .state_view()
            .basic_account(unfunded_depositor)
            .expect("read")
            .expect("depositor");
        assert_eq!(
            acc2.balance,
            U256::from(1_000u64),
            "mint preserved on revert"
        );
        assert_eq!(acc2.nonce, 5, "nonce incremented on revert");
        assert_eq!(
            session
                .state_view()
                .storage_at(revert_contract, U256::ZERO)
                .expect("slot"),
            U256::ZERO,
            "inner storage write reverted"
        );

        // 3. Halted deposit AND is_system_transaction=true post-Regolith settle as FailedDeposit
        // preserving mint + nonce bump.
        let halt_deposit = TxDeposit {
            source_hash: B256::repeat_byte(0x03),
            from: unfunded_depositor,
            to: TxKind::Call(halt_contract),
            mint: 250,
            value: U256::ZERO,
            gas_limit: 200_000,
            is_system_transaction: false,
            input: Bytes::new(),
        };
        let out3 = session
            .execute_raw_eip2718_tx(&halt_deposit.encoded_2718(), None, opts)
            .expect("halted deposit settles as FailedDeposit");
        assert!(!out3.is_success());
        assert_eq!(
            out3.stop_reason,
            ReplayStopReason::Halt("FailedDeposit".to_owned())
        );
        let acc3 = session
            .state_view()
            .basic_account(unfunded_depositor)
            .expect("read")
            .expect("depositor");
        assert_eq!(acc3.balance, U256::from(1_250u64));
        assert_eq!(acc3.nonce, 6);

        let sys_deposit = TxDeposit {
            source_hash: B256::repeat_byte(0x04),
            from: unfunded_depositor,
            to: TxKind::Call(basefee_contract),
            mint: 50,
            value: U256::ZERO,
            gas_limit: 200_000,
            is_system_transaction: true,
            input: Bytes::new(),
        };
        let out4 = session
            .execute_raw_eip2718_tx(&sys_deposit.encoded_2718(), None, opts)
            .expect("post-Regolith system deposit settles as FailedDeposit");
        assert!(!out4.is_success());
        assert_eq!(
            out4.stop_reason,
            ReplayStopReason::Halt("FailedDeposit".to_owned())
        );
        let acc4 = session
            .state_view()
            .basic_account(unfunded_depositor)
            .expect("read")
            .expect("depositor");
        assert_eq!(acc4.balance, U256::from(1_300u64));
        assert_eq!(acc4.nonce, 7);

        // 4. B-12: Deposit directly targeting Base B20 native precompile executes cleanly!
        let b20_deposit = TxDeposit {
            source_hash: B256::repeat_byte(0x05),
            from: unfunded_depositor,
            to: TxKind::Call(activation_reg),
            mint: 700,
            value: U256::ZERO,
            gas_limit: 200_000,
            is_system_transaction: false,
            input: is_activated_calldata(),
        };
        let out5 = session
            .execute_raw_eip2718_tx(&b20_deposit.encoded_2718(), None, opts)
            .expect("deposit reaching Base B20 must execute via deposit-capable fallback");
        assert!(out5.is_success());
        assert_eq!(out5.output.len(), 32);
        let acc5 = session
            .state_view()
            .basic_account(unfunded_depositor)
            .expect("read")
            .expect("depositor");
        assert_eq!(acc5.balance, U256::from(2_000u64));
        assert_eq!(acc5.nonce, 8);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression test verifies EIP-2935, EIP-4788, and Denim BaseTime block-start transitions in Flashblock 0"
    )]
    fn derive_subblock_overlay_applies_block_start_system_transitions_for_flashblock_zero() {
        let hdr = base_denim_header();
        let beacon_root =
            b256!("0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
        let base_time_addr = address!("0x4200000000000000000000000000000000000030");
        let proxy_admin_addr = address!("0x4200000000000000000000000000000000000018");
        let base_time_impl_addr = address!("0xc0D3C0d3C0d3C0D3c0d3C0d3c0D3C0d3c0d30030");
        let impl_slot = U256::from_be_bytes(
            b256!("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc").0,
        );
        let admin_slot = U256::from_be_bytes(
            b256!("0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103").0,
        );

        // Minimal faithful system contracts:
        // If CALLER == SYSTEM_ADDRESS (0xffff...fffe): SSTORE(0, CALLDATALOAD(0)); STOP
        // Else: MSTORE(0, SLOAD(0)); RETURN(0, 32)
        let mut sys_contract_code = Vec::new();
        sys_contract_code.push(0x33); // CALLER
        sys_contract_code.push(0x73); // PUSH20 SYSTEM_ADDRESS
        sys_contract_code.extend_from_slice(evm2::evm::SYSTEM_ADDRESS.as_slice());
        sys_contract_code.push(0x14); // EQ
        sys_contract_code.extend_from_slice(&[0x60, 0x25, 0x57]); // PUSH1 37, JUMPI
        sys_contract_code.extend_from_slice(&[
            0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ]);
        // offset 37: JUMPDEST; CALLDATALOAD(0); SSTORE(0, val); STOP
        assert_eq!(sys_contract_code.len(), 37);
        sys_contract_code.extend_from_slice(&[0x5b, 0x60, 0x00, 0x35, 0x60, 0x00, 0x55, 0x00]);

        // Observer contract in Flashblock 0:
        // 1. STATICCALL(HISTORY_STORAGE_ADDRESS) -> SSTORE(0, ret0)
        // 2. STATICCALL(BEACON_ROOTS_ADDRESS)    -> SSTORE(1, ret1)
        // 3. EXTCODESIZE(base_time_impl_addr)    -> SSTORE(2, size)
        let observer = address!("0x5000000000000000000000000000000000000099");
        let mut obs_code = Vec::new();
        for (slot_idx, sys_addr) in [(0u8, HISTORY_STORAGE_ADDRESS), (1u8, BEACON_ROOTS_ADDRESS)] {
            // STATICCALL(gas=50000, addr=sys_addr, argOff=0, argLen=0, retOff=0, retLen=32)
            obs_code.extend_from_slice(&[0x60, 0x20, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00]);
            obs_code.push(0x73);
            obs_code.extend_from_slice(sys_addr.as_slice());
            obs_code.extend_from_slice(&[0x61, 0xc3, 0x50, 0xfa, 0x50]); // PUSH2 50000, STATICCALL, POP
            obs_code.extend_from_slice(&[0x60, 0x00, 0x51, 0x60, slot_idx, 0x55]); // MLOAD(0), SSTORE(slot_idx)
        }
        obs_code.push(0x73);
        obs_code.extend_from_slice(base_time_impl_addr.as_slice());
        obs_code.extend_from_slice(&[0x3b, 0x60, 0x02, 0x55, 0x00]); // EXTCODESIZE, SSTORE(2), STOP

        let sig = deterministic_low_s_sig();
        let inner_tx = TxEip1559 {
            chain_id: Chain::Base.chain_id().0,
            nonce: 0,
            gas_limit: 500_000,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(observer),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        };
        let raw_tx = Bytes::from(inner_tx.into_signed(sig).encoded_2718());
        let env = EthereumTxEnvelope::<TxEip4844>::decode_2718_exact(raw_tx.as_ref())
            .expect("valid signed tx");
        let signer = env.recover_signer().expect("signer");

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_eoa(signer, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_empty_account(COINBASE);
        snap.insert_contract(HISTORY_STORAGE_ADDRESS, &sys_contract_code, U256::ZERO, 1);
        snap.insert_contract(BEACON_ROOTS_ADDRESS, &sys_contract_code, U256::ZERO, 1);
        snap.insert_contract(base_time_addr, &[0x60, 0x00, 0x00], U256::ZERO, 1);
        snap.insert_storage(base_time_addr, impl_slot, U256::ZERO);
        snap.insert_storage(
            base_time_addr,
            admin_slot,
            U256::from_be_slice(proxy_admin_addr.as_slice()),
        );
        snap.insert_contract(observer, &obs_code, U256::ZERO, 1);

        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let sim = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HypotheticalChildBlock {
                next_block_number: hdr.block_number + 1,
                next_timestamp: hdr.timestamp + 2,
                next_base_fee: None,
            },
            COINBASE,
            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(hdr.block_number + 1)),
        )
        .expect("base denim next child sim")
        .with_prevrandao(hdr.prevrandao.expect("prevrandao"));

        let overlay = derive_subblock_overlay_with_system_context(
            &sim,
            &db,
            &[raw_tx],
            DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            BlockStartSystemContext {
                parent_beacon_block_root: Some(beacon_root),
                parent_block_hash: None, // auto-derives hdr.block_hash for NextChildBlock!
            },
        )
        .expect("flashblock 0 overlay derivation succeeds");

        let layered = LayeredOverlayDb::with_active(&db, &overlay);
        // 1. User tx in Flashblock 0 observed all three updated block-start states!
        assert_eq!(
            layered.storage_at(observer, U256::ZERO).expect("slot 0"),
            U256::from_be_bytes(hdr.block_hash.0),
            "Flashblock 0 tx must observe EIP-2935 parent block hash"
        );
        assert_eq!(
            layered
                .storage_at(observer, U256::from(1u64))
                .expect("slot 1"),
            U256::from_be_bytes(beacon_root.0),
            "Flashblock 0 tx must observe EIP-4788 parent beacon root"
        );
        assert!(
            layered
                .storage_at(observer, U256::from(2u64))
                .expect("slot 2")
                > U256::ZERO,
            "Flashblock 0 tx must observe installed Denim BaseTime implementation code"
        );
        // 2. Returned overlay preserves all system writes!
        assert_eq!(
            layered
                .storage_at(HISTORY_STORAGE_ADDRESS, U256::ZERO)
                .expect("history slot"),
            U256::from_be_bytes(hdr.block_hash.0)
        );
        assert_eq!(
            layered
                .storage_at(BEACON_ROOTS_ADDRESS, U256::ZERO)
                .expect("beacon slot"),
            U256::from_be_bytes(beacon_root.0)
        );
        assert_eq!(
            layered
                .storage_at(base_time_addr, impl_slot)
                .expect("base_time impl slot"),
            U256::from_be_slice(base_time_impl_addr.as_slice())
        );
        assert!(
            overlay.accounts.contains_key(&base_time_impl_addr),
            "overlay must include installed BaseTime implementation account"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression test verifies parallel ECDSA recovery, pre-recovered senders, warm session reuse, error precedence, and atomic rollback"
    )]
    fn derive_subblock_overlay_warm_session_parallel_recovery_and_rollback_match_bit_for_bit() {
        let hdr = base_denim_header();
        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_empty_account(COINBASE);
        snap.insert_contract(CONTRACT, &counter_contract_bytecode(), U256::ZERO, 1);
        snap.insert_storage(CONTRACT, U256::ZERO, U256::ZERO);

        let r_gx = U256::from_be_bytes(
            b256!("0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").0,
        );
        let mut all_txs = Vec::with_capacity(12);
        let mut all_senders = Vec::with_capacity(12);
        for idx in 0u64..12 {
            let inner_tx = TxEip1559 {
                chain_id: Chain::Base.chain_id().0,
                nonce: 0,
                gas_limit: 200_000,
                max_fee_per_gas: 100,
                max_priority_fee_per_gas: 1,
                to: TxKind::Call(CONTRACT),
                value: U256::ZERO,
                access_list: AccessList::default(),
                input: Bytes::from(U256::from(idx + 1).to_be_bytes::<32>()),
            };
            let sig = Signature::new(r_gx, U256::from(idx + 1), false);
            let raw = Bytes::from(inner_tx.into_signed(sig).encoded_2718());
            let env = EthereumTxEnvelope::<TxEip4844>::decode_2718_exact(raw.as_ref())
                .expect("valid signed tx");
            let sender = env.recover_signer().expect("recoverable signer");
            snap.insert_eoa(sender, U256::from(10_000_000_000_000_000_000u128), 0);
            all_txs.push(raw);
            all_senders.push(sender);
        }

        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let sim = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            COINBASE,
            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(hdr.block_number)),
        )
        .expect("base denim sim")
        .with_prevrandao(hdr.prevrandao.expect("prevrandao"));

        // 1. Standalone parallel ECDSA recovery (12 txs >= 4).
        let delta_parallel = derive_subblock_overlay_with_system_context(
            &sim,
            &db,
            &all_txs,
            DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            BlockStartSystemContext::default(),
        )
        .expect("parallel recovery overlay");

        // 2. Standalone pre-recovered senders.
        let delta_pre = derive_subblock_overlay_with_senders(
            &sim,
            &db,
            &all_txs,
            Some(&all_senders),
            DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            BlockStartSystemContext::default(),
        )
        .expect("pre-recovered senders overlay");

        // 3. Warm session across 2 Flashblocks (6 + 6) with pre-recovered senders.
        let (txs_fb0, txs_fb1) = all_txs.split_at(6);
        let (senders_fb0, senders_fb1) = all_senders.split_at(6);
        let mut warm_session = Evm2ReplaySession::new(sim.share(), &db);
        derive_subblock_overlay_with_session(
            &mut warm_session,
            txs_fb0,
            Some(senders_fb0),
            DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            Some(BlockStartSystemContext::default()),
        )
        .expect("flashblock 0");
        derive_subblock_overlay_with_session(
            &mut warm_session,
            txs_fb1,
            Some(senders_fb1),
            DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            None,
        )
        .expect("flashblock 1");
        let delta_warm = warm_session.into_delta();

        // Counter contract writes the last calldata value (12), and every sender nonce == 1.
        for delta in [&delta_parallel, &delta_pre, &delta_warm] {
            let view = LayeredOverlayDb::with_active(&db, delta);
            assert_eq!(
                view.storage_at(CONTRACT, U256::ZERO).expect("slot 0"),
                U256::from(12u64)
            );
            for &sender in &all_senders {
                assert_eq!(
                    view.basic_account(sender)
                        .expect("sender read")
                        .expect("sender exists")
                        .nonce,
                    1
                );
            }
        }
        assert_eq!(delta_parallel.accounts, delta_pre.accounts);
        assert_eq!(delta_parallel.storage, delta_pre.storage);
        assert_eq!(delta_parallel.accounts, delta_warm.accounts);
        assert_eq!(delta_parallel.storage, delta_warm.storage);

        // 4. Mismatched pre_recovered_senders length fails closed with InvalidTxEnv.
        let (short_senders, _) = senders_fb0.split_at(5);
        let mut err_session = Evm2ReplaySession::new(sim.share(), &db);
        let len_err = derive_subblock_overlay_with_session(
            &mut err_session,
            txs_fb0,
            Some(short_senders),
            DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            None,
        )
        .expect_err("mismatched senders slice must fail closed");
        assert!(matches!(len_err, SimError::InvalidTxEnv(_)));

        // 5. Atomic rollback on replay_subblock_delta error mid-subblock:
        // Flashblock 0 succeeds (writes slot 0 = 1), Flashblock 1 has valid tx 1 then malformed tx 2.
        let (tx0_slice, rest_txs) = all_txs.split_at(1);
        let (sender0_slice, rest_senders) = all_senders.split_at(1);
        let (tx1_slice, _) = rest_txs.split_at(1);
        let (sender1_slice, _) = rest_senders.split_at(1);
        let tx1_bytes = tx1_slice.first().expect("tx1");

        let mut inc_session = Evm2ReplaySession::new(sim.share(), &db);
        let fb0 = inc_session
            .replay_subblock_delta(
                None,
                tx0_slice,
                Some(sender0_slice),
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                Some(BlockStartSystemContext::default()),
            )
            .expect("fb0 succeeds");
        let bad_subblock = vec![Bytes::clone(tx1_bytes), Bytes::from_static(&[0x02, 0xff])];
        let fail_err = inc_session
            .replay_subblock_delta(
                Some(&fb0),
                &bad_subblock,
                None,
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                None,
            )
            .expect_err("malformed second tx must fail subblock");
        assert!(matches!(fail_err, SimError::InvalidTxEnv(_)));

        // Warm session CacheDB must NOT have leaked tx 1's mutation (nonce 1 / slot 0 = 2);
        // replaying tx 1 cleanly afterwards must succeed with nonce 0!
        let fb1_retry = inc_session
            .replay_subblock_delta(
                Some(&fb0),
                tx1_slice,
                Some(sender1_slice),
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                None,
            )
            .expect("retry after atomic rollback succeeds cleanly");
        assert_eq!(
            fb1_retry
                .storage
                .get(&CONTRACT)
                .and_then(|s| s.slots.get(&U256::ZERO))
                .copied(),
            Some(U256::from(2u64))
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression test verifies nested caught MemoryLimitOOG across uninspected, inspected, view, and B20 engines"
    )]
    fn nested_memory_limit_oog_caught_by_parent_fails_all_engines() {
        let inner = address!("0x50000000000000000000000000000000000000aa");
        let parent = address!("0x50000000000000000000000000000000000000bb");
        // Inner contract expands memory to 16 KiB (> 4 KiB tight limit), triggering MemoryLimitOOG.
        let inner_oom_code = [0x60u8, 0x01, 0x61, 0x40, 0x00, 0x52, 0x00];
        let parent_catch_code = parent_catching_inner_call_bytecode(inner);

        let tight_limit: u64 = 4_096;

        // 1. Mainnet evm2 (inspected, uninspected, AND static view!)
        let eth_hdr = mainnet_header();
        let mut eth_snap = OfflineWitnessSnapshot::pinned_to(eth_hdr);
        eth_snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
        eth_snap.insert_empty_account(COINBASE);
        eth_snap.insert_contract(inner, &inner_oom_code, U256::ZERO, 1);
        eth_snap.insert_contract(parent, &parent_catch_code, U256::ZERO, 1);
        let eth_db = OfflineWitnessDb::new(eth_snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let eth_sim = ChainSimulator::for_header(
            eth_hdr,
            SimulationBlockMode::HistoricalReplay,
            COINBASE,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("eth sim")
        .with_prevrandao(eth_hdr.prevrandao.expect("prevrandao"))
        .with_memory_limit_bytes(tight_limit);

        let tx = ReplayTxRequest::eip1559_call(
            SENDER,
            parent,
            U256::ZERO,
            Bytes::new(),
            0,
            2_000_000,
            100,
            1,
        );
        let mut sess = Evm2ReplaySession::new(eth_sim.share(), &eth_db);
        assert_eq!(
            sess.execute_tx(&tx, ReplayOptions::full_certification(64, tight_limit))
                .expect_err("inspected evm2 must reject caught nested MemoryLimitOOG"),
            SimError::ResourceBudgetExceeded
        );
        assert_eq!(
            sess.execute_tx(&tx, ReplayOptions::fast_uninspected(tight_limit))
                .expect_err("uninspected evm2 must reject caught nested MemoryLimitOOG"),
            SimError::ResourceBudgetExceeded
        );
        assert_eq!(
            sess.static_view_call(parent, Bytes::new())
                .expect_err("static view must reject caught nested MemoryLimitOOG"),
            SimError::ResourceBudgetExceeded
        );

        // 2. Base REVM fallback (regular B20 fallback tx, deposit tx, AND B20 fallback view!)
        let base_hdr = base_denim_header();
        let mut base_snap = OfflineWitnessSnapshot::pinned_to(base_hdr);
        base_snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
        base_snap.insert_empty_account(COINBASE);
        base_snap.insert_contract(inner, &inner_oom_code, U256::ZERO, 1);
        base_snap.insert_contract(parent, &parent_catch_code, U256::ZERO, 1);
        let base_db = OfflineWitnessDb::new(base_snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let base_sim = ChainSimulator::for_header(
            base_hdr,
            SimulationBlockMode::HistoricalReplay,
            COINBASE,
            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(base_hdr.block_number)),
        )
        .expect("base sim")
        .with_prevrandao(base_hdr.prevrandao.expect("prevrandao"))
        .with_memory_limit_bytes(tight_limit);
        let base_ctx = match &base_sim {
            ChainSimulator::BaseMainnet(ctx) => ctx,
            other => {
                assert!(
                    matches!(other, ChainSimulator::BaseMainnet(_)),
                    "expected BaseMainnet, got {other:?}"
                );
                return;
            }
        };

        assert_eq!(
            execute_base_b20_fallback_tx(
                base_ctx,
                &base_db,
                B20FallbackTxRequest {
                    tx_type: 2,
                    chain_id: Some(8453),
                    caller: SENDER,
                    kind: TxKind::Call(parent),
                    data: Bytes::new(),
                    value: U256::ZERO,
                    nonce: 0,
                    gas_limit: 2_000_000,
                    gas_price: 100,
                    max_priority_fee_per_gas: Some(1),
                    access_list: AccessList::default(),
                    authorization_list: Vec::new(),
                    enveloped_tx: Bytes::from_static(&[0x02, 0xc0]),
                    fastlz_size: None,
                    access_list_mode: AccessListMode::Disabled,
                    max_call_frames: 64,
                    memory_limit_bytes: tight_limit,
                },
            )
            .expect_err("B20 REVM fallback tx must reject caught nested MemoryLimitOOG"),
            SimError::ResourceBudgetExceeded
        );

        let deposit = TxDeposit {
            source_hash: B256::repeat_byte(0x99),
            from: SENDER,
            to: TxKind::Call(parent),
            mint: 0,
            value: U256::ZERO,
            gas_limit: 2_000_000,
            is_system_transaction: false,
            input: Bytes::new(),
        };
        let mut base_sess = Evm2ReplaySession::new(base_sim.share(), &base_db);
        assert_eq!(
            base_sess
                .execute_raw_eip2718_tx(
                    &deposit.encoded_2718(),
                    None,
                    ReplayOptions::full_certification(64, tight_limit),
                )
                .expect_err("OP deposit must reject caught nested MemoryLimitOOG"),
            SimError::ResourceBudgetExceeded
        );

        assert_eq!(
            execute_base_b20_fallback_view(
                base_ctx,
                &base_db,
                SENDER,
                parent,
                Bytes::new(),
                2_000_000,
                tight_limit,
                false,
            )
            .expect_err("B20 fallback view must reject caught nested MemoryLimitOOG"),
            SimError::ResourceBudgetExceeded
        );
    }

    #[test]
    fn execute_eth_tx_prices_rollup_fees_from_actual_signed_envelope() {
        use alloy_consensus::TxEip2930;
        use alloy_eips::eip2930::AccessListItem;

        let hdr = base_denim_header();
        let sig = deterministic_low_s_sig();
        // Rich EIP-2930 envelope with multiple access-list entries + real signature bytes so its
        // FastLZ compressed length differs sharply from a stripped placeholder EIP-1559 envelope.
        let eip2930_signed = TxEip2930 {
            chain_id: Chain::Base.chain_id().0,
            nonce: 0,
            gas_price: 50,
            gas_limit: 300_000,
            to: TxKind::Call(CONTRACT),
            value: U256::ZERO,
            access_list: AccessList(vec![
                AccessListItem {
                    address: CONTRACT,
                    storage_keys: vec![
                        B256::repeat_byte(0x11),
                        B256::repeat_byte(0x22),
                        B256::repeat_byte(0x33),
                    ],
                },
                AccessListItem {
                    address: address!("0x7777777777777777777777777777777777777777"),
                    storage_keys: vec![B256::repeat_byte(0x44), B256::repeat_byte(0x55)],
                },
            ]),
            input: Bytes::from(U256::from(77u64).to_be_bytes::<32>()),
        }
        .into_signed(sig);
        let env = EthereumTxEnvelope::<TxEip4844>::Eip2930(eip2930_signed);
        let exact_raw = Bytes::from(env.encoded_2718());
        let recovered = Recovered::new_unchecked(env, SENDER);

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_empty_account(COINBASE);
        snap.insert_contract(CONTRACT, &counter_contract_bytecode(), U256::ZERO, 1);
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

        let sim = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            COINBASE,
            BaseL1FeeConfig::realistic_offline_post_jovian(hdr.block_number),
        )
        .expect("base sim")
        .with_prevrandao(hdr.prevrandao.expect("prevrandao"));

        let opts = ReplayOptions::full_certification(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES);
        let mut s_none = Evm2ReplaySession::new(sim.share(), &db);
        let out_none = s_none
            .execute_eth_tx(&recovered, None, opts)
            .expect("execute_eth_tx without raw bytes");
        let mut s_raw = Evm2ReplaySession::new(sim, &db);
        let out_raw = s_raw
            .execute_eth_tx(&recovered, Some(exact_raw), opts)
            .expect("execute_eth_tx with exact raw bytes");

        assert!(out_none.l1_fee_wei > U256::ZERO);
        assert_eq!(
            out_none.l1_fee_wei, out_raw.l1_fee_wei,
            "Base L1 DA fee must match exact signed EIP-2718 envelope"
        );
        assert_eq!(
            out_none.operator_fee_wei, out_raw.operator_fee_wei,
            "Base operator fee must match exact signed EIP-2718 envelope"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression test verifies Nitro tip policy across Legacy and EIP-2930 for both collects_tips modes"
    )]
    fn arbitrum_nitro_tip_policy_consistent_for_legacy_and_eip2930() {
        use alloy_consensus::{TxEip2930, TxLegacy};
        use hpm_rpc::RollupDaModel;

        let hdr = SnapshotHeader {
            chain: Chain::ArbitrumOne,
            block_number: 320_000_000,
            block_hash: b256!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            parent_hash: b256!(
                "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ),
            state_root: b256!("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
            timestamp: 1_770_000_000, // post-Dia Osaka
            base_fee_per_gas: 100,
            excess_blob_gas: Some(0),
            prevrandao: Some(b256!(
                "0x4444444444444444444444444444444444444444444444444444444444444444"
            )),
        };
        // GASPRICE; PUSH1 0; MSTORE; PUSH1 32; PUSH1 0; RETURN
        let gasprice_code = [0x3au8, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        let initial_balance = U256::from(10_000_000_000_000_000_000u128);
        snap.insert_eoa(SENDER, initial_balance, 0);
        snap.insert_empty_account(COINBASE);
        snap.insert_contract(CONTRACT, &gasprice_code, U256::ZERO, 1);
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

        let sig = deterministic_low_s_sig();
        let legacy_env = EthereumTxEnvelope::<TxEip4844>::Legacy(
            TxLegacy {
                chain_id: Some(Chain::ArbitrumOne.chain_id().0),
                nonce: 0,
                gas_price: 500,
                gas_limit: 500_000,
                to: TxKind::Call(CONTRACT),
                value: U256::ZERO,
                input: Bytes::from_static(&[1, 2, 3, 4]),
            }
            .into_signed(sig),
        );
        let eip2930_env = EthereumTxEnvelope::<TxEip4844>::Eip2930(
            TxEip2930 {
                chain_id: Chain::ArbitrumOne.chain_id().0,
                nonce: 0,
                gas_price: 500,
                gas_limit: 500_000,
                to: TxKind::Call(CONTRACT),
                value: U256::ZERO,
                access_list: AccessList::default(),
                input: Bytes::from_static(&[1, 2, 3, 4]),
            }
            .into_signed(sig),
        );

        let opts = ReplayOptions::full_certification(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES);

        for collects_tips in [false, true] {
            let expected_price: u128 = if collects_tips { 500 } else { 100 };
            let da_model = RollupDaModel::ArbitrumNitro {
                l1_base_fee_estimate_wei: 100_000,
                per_l1_calldata_byte_wei: 100_000,
                l2_base_fee_wei: 100,
                brotli_level: 1,
                collects_tips,
            };
            let sim = ChainSimulator::for_header(
                hdr,
                SimulationBlockMode::HistoricalReplay,
                COINBASE,
                BaseL1FeeConfig::LoadFromPredeploy,
            )
            .expect("arb sim")
            .with_prevrandao(hdr.prevrandao.expect("prevrandao"))
            .with_arbitrum_da_model(da_model)
            .expect("arb da model");

            for env in [legacy_env.clone(), eip2930_env.clone()] {
                let raw = Bytes::from(env.encoded_2718());
                let expected_posting_gas = da_model.estimate_l1_da_fee_wei(&raw) / expected_price;
                assert!(
                    expected_posting_gas > 0,
                    "test must exercise non-zero Nitro posting gas"
                );
                let expected_posting_fee =
                    U256::from(expected_posting_gas).saturating_mul(U256::from(expected_price));

                let mut session = Evm2ReplaySession::new(sim.share(), &db);
                let out = session
                    .execute_eth_tx(&Recovered::new_unchecked(env, SENDER), None, opts)
                    .expect("arb tx succeeds");
                assert!(out.is_success());
                assert_eq!(
                    U256::from_be_slice(out.output.as_ref()),
                    U256::from(expected_price),
                    "GASPRICE opcode must honor collects_tips={collects_tips}"
                );
                assert_eq!(
                    out.l1_fee_wei, expected_posting_fee,
                    "posting fee must use effective price for collects_tips={collects_tips}"
                );
                let post_bal = session
                    .state_view()
                    .basic_account(SENDER)
                    .expect("read")
                    .expect("sender")
                    .balance;
                let expected_debit = expected_posting_fee.saturating_add(
                    U256::from(out.gas_used).saturating_mul(U256::from(expected_price)),
                );
                assert_eq!(
                    initial_balance.saturating_sub(post_bal),
                    expected_debit,
                    "sender debit must match posting + execution fee at effective price"
                );
            }
        }
    }
}
