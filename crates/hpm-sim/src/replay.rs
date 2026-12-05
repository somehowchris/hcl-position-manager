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
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use alloy_consensus::transaction::{Recovered, SignerRecoverable, Transaction};
use alloy_consensus::{EthereumTxEnvelope, TxEip1559, TxEip4844};
use alloy_eips::eip2718::Decodable2718;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, Log, TxKind, U256};
use base_common_consensus::{DEPOSIT_TX_TYPE_ID, TxDeposit};
use base_common_l1_fees::L1FeeParams;
use evm2::bytecode::Bytecode as Evm2Bytecode;
use evm2::ethereum::{TxEnvelope as Evm2TxEnvelope, ethereum_tx_registry};
use evm2::evm::{
    AccountInfo as Evm2AccountInfo, CacheDB, DatabaseRef as Evm2DatabaseRef, DbRef, TxResultExt,
};
use evm2::interpreter::InstrStop;
use evm2::{BaseEvmTypes, Evm, EvmFeatures, ExecutionConfig, Precompiles, Version};
use parking_lot::Mutex;

use crate::access_list::{
    AccessListMode, HpmAccessListInspector, cached_base_precompile_addresses,
};
use crate::base_b20_fallback::{
    B20FallbackTxOutcome, B20FallbackTxRequest, execute_base_b20_fallback_tx,
    execute_base_b20_fallback_view, is_base_native_precompile_address,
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

/// Lifetime-clean `evm2::evm::DatabaseRef` adapter backed by [`LayeredOverlayDb<'a, B>`],
/// capturing typed [`SimError`]s and atomic [`ReplayDbStats`] with zero `dyn` / `downcast_ref`.
struct SessionDb<'a, B: SimStateRead> {
    layered: LayeredOverlayDb<'a, B>,
    last_error: Arc<Mutex<Option<SimError>>>,
    stats: Arc<AtomicDbCounters>,
    ephemeral_view_caller: Option<(Address, U256)>,
}

impl<B: SimStateRead> SessionDb<'_, B> {
    fn record_error(&self, err: SimError) -> SimError {
        let mut guard = self.last_error.lock();
        if guard.is_none() {
            *guard = Some(err.clone());
        }
        err
    }
}

impl<B: SimStateRead> Evm2DatabaseRef for SessionDb<'_, B> {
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
    Ethereum {
        tx_evm: Box<Evm<'a, BaseEvmTypes>>,
        view_evm: Option<Box<Evm<'a, BaseEvmTypes>>>,
    },
    OpBase {
        tx_evm: Box<Evm<'a, OpBaseEvmTypes>>,
        view_evm: Option<Box<Evm<'a, OpBaseEvmTypes>>>,
    },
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
    base: &'a B,
    engine: ViewOnlyEngine<'a>,
    last_db_error: Arc<Mutex<Option<SimError>>>,
    db_stats: Arc<AtomicDbCounters>,
}

impl<'a, B: SimStateRead> ViewOnlyEvmSession<'a, B> {
    #[must_use]
    pub(crate) fn new(chain_sim: ChainSimulator, base: &'a B) -> Self {
        let last_db_error = Arc::new(Mutex::new(None));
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
            base,
            engine,
            last_db_error,
            db_stats,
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
        let layered = LayeredOverlayDb::new(self.base);
        self.engine = build_view_only_engine(
            chain_sim,
            layered,
            Arc::clone(&self.last_db_error),
            Arc::clone(&self.db_stats),
            memory_limit,
        );
        self.chain_sim = chain_sim.share();
    }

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
                self.base,
                DEFAULT_VIEW_CALLER,
                to,
                calldata,
                DEFAULT_VIEW_GAS_LIMIT,
                true,
            );
        }

        let chain_id = self.chain_sim.chain().chain_id().0;
        *self.last_db_error.lock() = None;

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
                match view_evm.call_tx(&tx) {
                    Ok(res) => classify_view_tx_result(res).map(|out| (out, false)),
                    Err(err) => Err(SimError::from_evm2_handler_error(
                        err,
                        self.last_db_error.lock().take(),
                    )),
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
                match view_evm.call_tx(&tx) {
                    Ok(res) => classify_view_tx_result(res).map(|out| (out, false)),
                    Err(err) => {
                        if SimError::is_b20_fallback_handler_error(&err)
                            || view_evm.ext().b20_fallback_triggered
                        {
                            Ok((
                                ViewCallOutput {
                                    output: Bytes::new(),
                                    gas_used: 0,
                                },
                                true,
                            ))
                        } else {
                            Err(SimError::from_evm2_handler_error(
                                err,
                                self.last_db_error.lock().take(),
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
                self.base,
                DEFAULT_VIEW_CALLER,
                to,
                calldata,
                DEFAULT_VIEW_GAS_LIMIT,
                true,
            );
        }
        Ok(view_out.output)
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
    base: &'a B,
    l1: Option<&'a CoWStateDelta>,
    l2: Option<&'a CoWStateDelta>,
    committed_delta: CoWStateDelta,
    engine: ReplayEngine<'a>,
    hpm_inspector: HpmInspector,
    al_inspector: HpmAccessListInspector,
    last_db_error: Arc<Mutex<Option<SimError>>>,
    db_stats: Arc<AtomicDbCounters>,
    tx_memory_limit: u64,
    tx_logs_mode: ReplayLogsMode,
    overlay_epoch: u64,
    view_synced_epoch: u64,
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
        let last_db_error = Arc::new(Mutex::new(None));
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
            base,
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
            view_synced_epoch: 0,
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
    pub const fn state_view(&self) -> LayeredOverlayDb<'_, B> {
        LayeredOverlayDb::with_layers(self.base, self.l1, self.l2, Some(&self.committed_delta))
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
    /// incrementally synchronizes both the warm transaction EVM and (if initialized) the view EVM
    /// without clearing `cache.contracts` or untouched L0 reads (`TMPO19-24`).
    pub fn apply_overlay_delta(&mut self, delta: &CoWStateDelta) {
        if delta.is_empty() {
            return;
        }
        self.committed_delta.merge(delta);
        self.apply_delta_to_tx_and_view_evm(delta);
        self.bump_overlay_epoch();
        self.view_synced_epoch = self.overlay_epoch;
    }

    /// Flushes mutable cached reads (`accounts`, `storage`, `block_hashes`) in BOTH the
    /// transaction EVM and (if initialized) view EVM while keeping immutable content-addressed
    /// `cache.contracts` (bytecode + jump tables) and [`Self::committed_delta`] intact
    /// (`TMPO19-24`).
    pub fn invalidate_cached_reads(&mut self) {
        match &mut self.engine {
            ReplayEngine::Ethereum { tx_evm, view_evm } => {
                clear_mutable_cache_keep_contracts(tx_evm.overlay_db_mut());
                apply_cow_delta_to_cache_db(tx_evm.overlay_db_mut(), &self.committed_delta);
                if let Some(view) = view_evm.as_mut() {
                    clear_mutable_cache_keep_contracts(view.overlay_db_mut());
                    apply_cow_delta_to_cache_db(view.overlay_db_mut(), &self.committed_delta);
                }
            }
            ReplayEngine::OpBase { tx_evm, view_evm } => {
                clear_mutable_cache_keep_contracts(tx_evm.overlay_db_mut());
                apply_cow_delta_to_cache_db(tx_evm.overlay_db_mut(), &self.committed_delta);
                clear_op_base_l1_cache(tx_evm);
                if let Some(view) = view_evm.as_mut() {
                    clear_mutable_cache_keep_contracts(view.overlay_db_mut());
                    apply_cow_delta_to_cache_db(view.overlay_db_mut(), &self.committed_delta);
                    clear_op_base_l1_cache(view);
                }
            }
        }
        self.view_synced_epoch = self.overlay_epoch;
    }

    /// Clears [`Self::committed_delta`] and selectively evicts ONLY the account, storage, and
    /// block-hash keys dirtied by the prior candidate overlay from `tx_evm` and `view_evm`, while
    /// keeping `InterpreterPool`, `StoragePool`, `TxRegistry`, `Precompiles`, `cache.contracts`
    /// (bytecode + SIMD jump tables), and all untouched L0 reads warm across candidates!
    pub fn reset_candidate_overlay(&mut self) {
        if self.committed_delta.is_empty() {
            return;
        }
        let l1_block_touched = self
            .committed_delta
            .storage
            .contains_key(&BASE_L1_BLOCK_PREDEPLOY);
        match &mut self.engine {
            ReplayEngine::Ethereum { tx_evm, view_evm } => {
                evict_delta_keys_from_cache_db(tx_evm.overlay_db_mut(), &self.committed_delta);
                if let Some(view) = view_evm.as_mut() {
                    evict_delta_keys_from_cache_db(view.overlay_db_mut(), &self.committed_delta);
                }
            }
            ReplayEngine::OpBase { tx_evm, view_evm } => {
                evict_delta_keys_from_cache_db(tx_evm.overlay_db_mut(), &self.committed_delta);
                if l1_block_touched {
                    clear_op_base_l1_cache(tx_evm);
                }
                if let Some(view) = view_evm.as_mut() {
                    evict_delta_keys_from_cache_db(view.overlay_db_mut(), &self.committed_delta);
                    if l1_block_touched {
                        clear_op_base_l1_cache(view);
                    }
                }
            }
        }
        self.committed_delta.clear();
        self.bump_overlay_epoch();
        self.view_synced_epoch = self.overlay_epoch;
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
        if let ReplayEngine::OpBase { tx_evm, .. } = &mut self.engine {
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
    /// - Only rebuilds the underlying `evm2` engines when the chain family or spec/upgrade changes.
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
                    ReplayEngine::Ethereum { tx_evm, view_evm },
                ) => {
                    clear_mutable_cache_keep_contracts(tx_evm.overlay_db_mut());
                    let tx_cfg =
                        build_eth_execution_config(ctx, self.tx_memory_limit, self.tx_logs_mode);
                    tx_evm.set_block_and_execution_config_within_spec(
                        ctx.build_evm2_block_env(false),
                        tx_cfg,
                    );
                    if let Some(view) = view_evm.as_mut() {
                        clear_mutable_cache_keep_contracts(view.overlay_db_mut());
                        let view_cfg = build_eth_execution_config(
                            ctx,
                            self.tx_memory_limit,
                            ReplayLogsMode::Skip,
                        );
                        view.set_block_and_execution_config_within_spec(
                            ctx.build_evm2_block_env(true),
                            view_cfg,
                        );
                    }
                }
                (
                    ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx),
                    ReplayEngine::OpBase { tx_evm, view_evm },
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
                    if let Some(view) = view_evm.as_mut() {
                        clear_mutable_cache_keep_contracts(view.overlay_db_mut());
                        clear_op_base_l1_cache(view);
                        let view_cfg = build_op_base_execution_config(
                            ctx,
                            self.tx_memory_limit,
                            ReplayLogsMode::Skip,
                        );
                        view.set_block_and_execution_config_within_spec(
                            ctx.build_op_base_block_env(true),
                            view_cfg,
                        );
                    }
                }
                _ => {}
            }
            self.chain_sim = chain_sim;
            self.bump_overlay_epoch();
            self.view_synced_epoch = self.overlay_epoch;
            return;
        }

        let layered = LayeredOverlayDb::with_layers(self.base, self.l1, self.l2, None);
        self.engine = build_replay_engine(
            &chain_sim,
            layered,
            Arc::clone(&self.last_db_error),
            Arc::clone(&self.db_stats),
            self.tx_memory_limit,
            self.tx_logs_mode,
        );
        self.chain_sim = chain_sim;
        self.bump_overlay_epoch();
        self.view_synced_epoch = self.overlay_epoch;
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
                ReplayEngine::Ethereum { tx_evm, view_evm } => {
                    evict_delta_keys_from_cache_db(tx_evm.overlay_db_mut(), &delta);
                    if let Some(view) = view_evm.as_mut() {
                        evict_delta_keys_from_cache_db(view.overlay_db_mut(), &delta);
                    }
                }
                ReplayEngine::OpBase { tx_evm, view_evm } => {
                    evict_delta_keys_from_cache_db(tx_evm.overlay_db_mut(), &delta);
                    if l1_block_touched {
                        clear_op_base_l1_cache(tx_evm);
                    }
                    if let Some(view) = view_evm.as_mut() {
                        evict_delta_keys_from_cache_db(view.overlay_db_mut(), &delta);
                        if l1_block_touched {
                            clear_op_base_l1_cache(view);
                        }
                    }
                }
            }
            self.bump_overlay_epoch();
            self.view_synced_epoch = self.overlay_epoch;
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
    #[expect(
        clippy::needless_pass_by_value,
        reason = "public replay API accepts owned Option<Bytes> for backward-compatible caller ergonomics"
    )]
    pub fn execute_eth_tx(
        &mut self,
        tx: &Recovered<EthereumTxEnvelope<TxEip4844>>,
        raw_eip2718: Option<Bytes>,
        opts: ReplayOptions,
    ) -> Result<ReplayTxOutcome, SimError> {
        let sender = tx.signer();
        let evm2_tx = Evm2TxEnvelope::from(tx.inner().clone());
        let recovered = Recovered::new_unchecked(evm2_tx, sender);
        self.execute_recovered_evm2_tx(recovered, raw_eip2718.as_ref(), opts)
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
            return self.execute_op_deposit_tx(raw_tx, sender_override, opts);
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
        let raw_bytes = Bytes::copy_from_slice(raw_tx);
        self.execute_recovered_evm2_tx(recovered, Some(&raw_bytes), opts)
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
            self.state_view()
                .basic_account(caller)?
                .map_or(0, |acc| acc.nonce)
        };
        self.ensure_view_evm_ready();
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
        let output = execute_base_b20_fallback_view(
            ctx,
            &self.state_view(),
            caller,
            to,
            calldata,
            gas_limit,
            caller == DEFAULT_VIEW_CALLER,
        )?;
        Ok(ViewCallOutput {
            output,
            gas_used: 0,
        })
    }

    fn dispatch_view_call(
        &mut self,
        caller: Address,
        to: Address,
        calldata: &Bytes,
        chain_id: u64,
        gas_limit: u64,
        caller_nonce: u64,
    ) -> Result<(ViewCallOutput, bool), SimError> {
        match &mut self.engine {
            ReplayEngine::Ethereum {
                view_evm: Some(view_evm),
                ..
            } => {
                let tx = build_view_tx_with_nonce(
                    caller,
                    to,
                    Bytes::clone(calldata),
                    chain_id,
                    gas_limit,
                    caller_nonce,
                );
                match view_evm.call_tx(&tx) {
                    Ok(res) => classify_view_tx_result(res).map(|out| (out, false)),
                    Err(err) => Err(SimError::from_evm2_handler_error(
                        err,
                        self.take_last_db_error(),
                    )),
                }
            }
            ReplayEngine::OpBase {
                view_evm: Some(view_evm),
                ..
            } => {
                let tx = build_op_base_view_tx_with_nonce(
                    caller,
                    to,
                    Bytes::clone(calldata),
                    chain_id,
                    gas_limit,
                    caller_nonce,
                );
                match view_evm.call_tx(&tx) {
                    Ok(res) => classify_view_tx_result(res).map(|out| (out, false)),
                    Err(err) => {
                        if SimError::is_b20_fallback_handler_error(&err)
                            || view_evm.ext().b20_fallback_triggered
                        {
                            Ok((
                                ViewCallOutput {
                                    output: Bytes::new(),
                                    gas_used: 0,
                                },
                                true,
                            ))
                        } else {
                            Err(SimError::from_evm2_handler_error(
                                err,
                                self.take_last_db_error(),
                            ))
                        }
                    }
                }
            }
            _ => Err(SimError::EvmExecutionError(
                "internal view engine uninitialized".to_owned(),
            )),
        }
    }

    fn execute_recovered_evm2_tx(
        &mut self,
        tx: Recovered<Evm2TxEnvelope>,
        raw_eip2718: Option<&Bytes>,
        opts: ReplayOptions,
    ) -> Result<ReplayTxOutcome, SimError> {
        self.ensure_tx_evm_config_for_opts(opts);

        if let ChainSimulator::BaseMainnet(ref base_ctx) = self.chain_sim
            && let TxKind::Call(to) = tx.inner().kind()
            && is_base_native_precompile_address(base_ctx.upgrade, to)
        {
            let raw_owned = raw_eip2718.map_or_else(
                || placeholder_envelope_for_evm2_tx(&tx, base_ctx.header.chain.chain_id().0),
                Bytes::clone,
            );
            return self.run_base_b20_fallback(tx, Some(raw_owned), None, opts);
        }

        let b20_detection = self.base_b20_detection();
        let PreparedArbitrumTx {
            tx: active_tx,
            posting_fee: nitro_posting_fee,
            saved_sender: nitro_saved_sender,
        } = self.prepare_arbitrum_tx(tx, raw_eip2718)?;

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
            ReplayEngine::Ethereum { tx_evm, .. } => {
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
            ReplayEngine::OpBase { tx_evm, .. } => {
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
                if res.is_err() && tx_evm.ext().b20_fallback_triggered {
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
            && let ReplayEngine::Ethereum { tx_evm, .. } = &mut self.engine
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
                self.run_base_b20_fallback(fallback_tx, fallback_raw, fastlz_size, opts)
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
        let gas_price = nitro.effective_gas_price(
            tx.inner().max_fee_per_gas(),
            tx.inner().max_priority_fee_per_gas().unwrap_or(0),
        );
        let (posting_gas, posting_fee) = nitro.posting_charge(&envelope, gas_price)?;
        let remaining_gas = tx
            .inner()
            .gas_limit()
            .checked_sub(posting_gas)
            .ok_or_else(|| {
                SimError::InvalidTxEnv("Nitro posting gas exceeds the transaction limit".to_owned())
            })?;
        let caller = tx.signer();
        let current_sender = self.state_view().basic_account(caller)?;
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
        if let ReplayEngine::Ethereum { tx_evm, .. } = &mut self.engine {
            tx_evm
                .overlay_db_mut()
                .insert_account_info(&caller, debited.to_evm2_no_code());
        }
        Ok(PreparedArbitrumTx {
            tx: adjust_tx_for_arbitrum(tx, remaining_gas, tip_policy),
            posting_fee,
            saved_sender: Some((caller, current_sender)),
        })
    }

    fn execute_op_deposit_tx(
        &mut self,
        raw_tx: &[u8],
        sender_override: Option<Address>,
        opts: ReplayOptions,
    ) -> Result<ReplayTxOutcome, SimError> {
        let (chain_id, normal_block, zero_fee_block) = match &self.chain_sim {
            ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx) => (
                ctx.header.chain.chain_id().0,
                ctx.build_op_base_block_env(false),
                ctx.build_op_base_block_env(true),
            ),
            other => {
                return Err(SimError::InvalidTxEnv(format!(
                    "OP deposit transaction (0x7e) is unsupported on {}",
                    other.chain()
                )));
            }
        };
        let b20_detection = self.base_b20_detection();
        let deposit = TxDeposit::decode_2718_exact(raw_tx)
            .map_err(|err| SimError::InvalidTxEnv(format!("malformed OP deposit tx: {err}")))?;
        let caller = sender_override.unwrap_or(deposit.from);

        self.ensure_tx_evm_config_for_opts(opts);
        let prior_sender = self.state_view().basic_account(caller)?;
        let sender_nonce = prior_sender.as_ref().map_or(0, |a| a.nonce);
        let mint_wei = U256::from(deposit.mint);
        let op_tx = build_op_deposit_envelope(chain_id, caller, sender_nonce, deposit);
        self.clear_last_db_error();

        let precompiles: &'static [Address] = if matches!(opts.access_list, AccessListMode::Enabled)
        {
            self.cached_precompile_exclusions()
        } else {
            &[]
        };
        let ReplayEngine::OpBase { tx_evm, .. } = &mut self.engine else {
            return Err(SimError::EvmExecutionError(
                "internal engine mismatch for OP deposit tx".to_owned(),
            ));
        };
        if !mint_wei.is_zero() {
            let mut minted = prior_sender
                .as_ref()
                .map_or_else(SimAccountInfo::empty, SimAccountInfo::without_code);
            minted.balance = minted.balance.saturating_add(mint_wei);
            tx_evm
                .overlay_db_mut()
                .insert_account_info(&caller, minted.to_evm2_no_code());
        }
        tx_evm.set_block(zero_fee_block);
        let run_result = run_single_tx_on_evm(
            tx_evm,
            &op_tx,
            opts,
            b20_detection,
            &mut self.hpm_inspector,
            &mut self.al_inspector,
            precompiles,
            &[],
            |_| (U256::ZERO, U256::ZERO),
        );
        tx_evm.set_block(normal_block);
        if !mint_wei.is_zero()
            && (matches!(opts.commit_mode, ReplayCommitMode::Discard)
                || !matches!(run_result, Ok(NativeRunOutcome::Executed(_))))
        {
            restore_cached_account(tx_evm.overlay_db_mut(), caller, prior_sender);
        }

        match run_result {
            Ok(NativeRunOutcome::Executed(outcome)) => {
                if matches!(opts.commit_mode, ReplayCommitMode::Commit) {
                    self.commit_tx_delta(&outcome.state_delta);
                }
                Ok(*outcome)
            }
            Ok(NativeRunOutcome::B20FallbackRequired) => Err(SimError::EvmExecutionError(
                "OP deposit transaction unexpectedly triggered Base B20 fallback".to_owned(),
            )),
            Ok(NativeRunOutcome::ResourceBudgetExceeded) => Err(SimError::ResourceBudgetExceeded),
            Err(handler_err) => Err(SimError::from_evm2_handler_error(
                handler_err,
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
        match &mut self.engine {
            ReplayEngine::Ethereum { view_evm, .. } => {
                if let Some(view) = view_evm.as_mut() {
                    apply_cow_delta_to_cache_db(view.overlay_db_mut(), delta);
                }
            }
            ReplayEngine::OpBase { tx_evm, view_evm } => {
                if l1_block_touched {
                    clear_op_base_l1_cache(tx_evm);
                }
                if let Some(view) = view_evm.as_mut() {
                    apply_cow_delta_to_cache_db(view.overlay_db_mut(), delta);
                    if l1_block_touched {
                        clear_op_base_l1_cache(view);
                    }
                }
            }
        }
        self.bump_overlay_epoch();
        self.view_synced_epoch = self.overlay_epoch;
    }

    fn run_base_b20_fallback(
        &mut self,
        tx: Recovered<Evm2TxEnvelope>,
        raw_eip2718: Option<Bytes>,
        fastlz_size: Option<u32>,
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
        );
        let b20_outcome = execute_base_b20_fallback_tx(ctx, &self.state_view(), req)?;
        let outcome = convert_b20_outcome(b20_outcome, opts);
        if matches!(opts.commit_mode, ReplayCommitMode::Commit) {
            self.committed_delta.merge(&outcome.state_delta);
            self.apply_delta_to_tx_and_view_evm(&outcome.state_delta);
            self.bump_overlay_epoch();
            self.view_synced_epoch = self.overlay_epoch;
        }
        Ok(outcome)
    }

    fn ensure_tx_evm_config(&mut self, memory_limit_bytes: u64, logs_mode: ReplayLogsMode) {
        if self.tx_memory_limit == memory_limit_bytes && self.tx_logs_mode == logs_mode {
            return;
        }
        match (&self.chain_sim, &mut self.engine) {
            (ChainSimulator::EthereumMainnet(ctx), ReplayEngine::Ethereum { tx_evm, .. })
            | (
                ChainSimulator::ArbitrumOne(crate::chain_rules::ArbitrumSimContext {
                    l2: ctx, ..
                }),
                ReplayEngine::Ethereum { tx_evm, .. },
            ) => {
                let exec_cfg = build_eth_execution_config(ctx, memory_limit_bytes, logs_mode);
                tx_evm.set_block_and_execution_config_within_spec(
                    ctx.build_evm2_block_env(false),
                    exec_cfg,
                );
            }
            (
                ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx),
                ReplayEngine::OpBase { tx_evm, .. },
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

    fn apply_delta_to_tx_and_view_evm(&mut self, delta: &CoWStateDelta) {
        let l1_block_touched = delta.storage.contains_key(&BASE_L1_BLOCK_PREDEPLOY);
        match &mut self.engine {
            ReplayEngine::Ethereum { tx_evm, view_evm } => {
                apply_cow_delta_to_cache_db(tx_evm.overlay_db_mut(), delta);
                if let Some(view) = view_evm.as_mut() {
                    apply_cow_delta_to_cache_db(view.overlay_db_mut(), delta);
                }
            }
            ReplayEngine::OpBase { tx_evm, view_evm } => {
                apply_cow_delta_to_cache_db(tx_evm.overlay_db_mut(), delta);
                if l1_block_touched {
                    clear_op_base_l1_cache(tx_evm);
                }
                if let Some(view) = view_evm.as_mut() {
                    apply_cow_delta_to_cache_db(view.overlay_db_mut(), delta);
                    if l1_block_touched {
                        clear_op_base_l1_cache(view);
                    }
                }
            }
        }
    }

    /// Lazily constructs `view_evm` on first `static_view_call` and seeds it with
    /// [`Self::committed_delta`]; subsequent calls reuse the incrementally-synced `view_evm`.
    fn ensure_view_evm_ready(&mut self) {
        let layered = LayeredOverlayDb::with_layers(self.base, self.l1, self.l2, None);
        match (&self.chain_sim, &mut self.engine) {
            (
                ChainSimulator::EthereumMainnet(ctx)
                | ChainSimulator::ArbitrumOne(crate::chain_rules::ArbitrumSimContext {
                    l2: ctx, ..
                }),
                ReplayEngine::Ethereum { view_evm, .. },
            ) if view_evm.is_none() => {
                let mut view = build_eth_view_evm(
                    ctx,
                    layered,
                    Arc::clone(&self.last_db_error),
                    Arc::clone(&self.db_stats),
                    self.tx_memory_limit,
                );
                if !self.committed_delta.is_empty() {
                    apply_cow_delta_to_cache_db(view.overlay_db_mut(), &self.committed_delta);
                }
                *view_evm = Some(view);
                self.view_synced_epoch = self.overlay_epoch;
            }
            (
                ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx),
                ReplayEngine::OpBase { view_evm, .. },
            ) if view_evm.is_none() => {
                let mut view = build_op_base_view_evm(
                    ctx,
                    layered,
                    Arc::clone(&self.last_db_error),
                    Arc::clone(&self.db_stats),
                    self.tx_memory_limit,
                );
                if !self.committed_delta.is_empty() {
                    apply_cow_delta_to_cache_db(view.overlay_db_mut(), &self.committed_delta);
                }
                *view_evm = Some(view);
                self.view_synced_epoch = self.overlay_epoch;
            }
            _ => {}
        }
    }

    const fn bump_overlay_epoch(&mut self) {
        self.overlay_epoch = self.overlay_epoch.wrapping_add(1);
    }

    fn clear_last_db_error(&self) {
        *self.last_db_error.lock() = None;
    }

    fn take_last_db_error(&self) -> Option<SimError> {
        self.last_db_error.lock().take()
    }
}

/// Fast-path sequential overlay derivation over raw EIP-2718 transactions (`SPEC-14` / `SPEC-15`,
/// OP 200ms Flashblocks Layer-1 derivation).
///
/// Runs all transactions through a single warm uninspected [`Evm2ReplaySession`] with
/// `LOG_COLLECTION` disabled and returns the accumulated [`CoWStateDelta`] with zero cloning.
///
/// # Errors
///
/// Returns [`SimError`] if any transaction fails decoding, validation, resource limits, or base
/// state reads.
pub fn derive_subblock_overlay<B: SimStateRead>(
    chain_sim: &ChainSimulator,
    base: &B,
    raw_txs: &[Bytes],
    memory_limit_bytes: u64,
) -> Result<CoWStateDelta, SimError> {
    let effective_limit = if memory_limit_bytes == 0 {
        chain_sim.memory_limit_bytes()
    } else {
        memory_limit_bytes
    };
    let sim = chain_sim.share().with_memory_limit_bytes(effective_limit);
    let mut session = Evm2ReplaySession::new(sim, base);
    let opts = ReplayOptions::fast_uninspected(effective_limit);
    for raw_tx in raw_txs {
        let _ = session.execute_raw_eip2718_tx(raw_tx.as_ref(), None, opts)?;
    }
    Ok(session.into_delta())
}

enum NativeRunOutcome {
    Executed(Box<ReplayTxOutcome>),
    B20FallbackRequired,
    ResourceBudgetExceeded,
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper borrows reusable inspectors and static precompile exclusions to avoid per-tx heap allocations"
)]
fn run_single_tx_on_evm<T, F>(
    evm: &mut Evm<'_, T>,
    tx: &Recovered<T::Tx>,
    opts: ReplayOptions,
    b20_detection: BaseB20Detection,
    hpm_inspector: &mut HpmInspector,
    al_inspector: &mut HpmAccessListInspector,
    precompile_exclusions: &[Address],
    auth_exclusions: &[Address],
    extract_fees: F,
) -> Result<NativeRunOutcome, evm2::registry::HandlerError>
where
    T: evm2::EvmTypes<Tx: alloy_eips::eip2718::Typed2718>,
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

    let exec_result = if use_hpm || use_al {
        let mut pair = (
            use_hpm.then_some(&mut *hpm_inspector),
            use_al.then_some(&mut *al_inspector),
        );
        evm.transact_with_inspector(tx, &mut pair)
    } else {
        evm.transact(tx)
    };

    let b20_triggered = use_hpm && hpm_inspector.b20_fallback_required();
    let budget_exceeded = use_hpm && hpm_inspector.budget_exceeded();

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
) -> B20FallbackTxRequest {
    let (inner, caller) = tx.into_parts();
    let kind = inner.kind();
    let value = inner.value();
    let nonce = inner.nonce();
    let gas_limit = inner.gas_limit();
    let max_fee_per_gas = inner.max_fee_per_gas();
    let max_priority_fee_per_gas = inner.max_priority_fee_per_gas().unwrap_or(0);
    let (data, access_list) = match inner {
        Evm2TxEnvelope::Legacy(t) => (t.input, AccessList::default()),
        Evm2TxEnvelope::Eip2930(t) => (t.input, t.access_list),
        Evm2TxEnvelope::Eip1559(t) => (t.input, t.access_list),
        Evm2TxEnvelope::Eip4844(v) => match v {
            alloy_consensus::TxEip4844Variant::TxEip4844(t) => (t.input, t.access_list),
            alloy_consensus::TxEip4844Variant::TxEip4844WithSidecar(t) => {
                (t.tx.input, t.tx.access_list)
            }
        },
        Evm2TxEnvelope::Eip7702(t) => (t.input, t.access_list),
    };
    B20FallbackTxRequest {
        caller,
        kind,
        data,
        value,
        nonce,
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        access_list,
        enveloped_tx,
        fastlz_size,
        access_list_mode,
        max_call_frames,
    }
}

fn build_replay_engine<'a, B: SimStateRead>(
    chain_sim: &ChainSimulator,
    layered: LayeredOverlayDb<'a, B>,
    last_error: Arc<Mutex<Option<SimError>>>,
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
                ethereum_tx_registry(spec_id),
                DbRef::new(tx_db),
                Precompiles::base(spec_id),
            );
            ReplayEngine::Ethereum {
                tx_evm: Box::new(tx_evm),
                view_evm: None,
            }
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
            ReplayEngine::OpBase {
                tx_evm: Box::new(tx_evm),
                view_evm: None,
            }
        }
    }
}

fn build_view_only_engine<'a, B: SimStateRead>(
    chain_sim: &ChainSimulator,
    layered: LayeredOverlayDb<'a, B>,
    last_error: Arc<Mutex<Option<SimError>>>,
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

fn build_eth_view_evm<'a, B: SimStateRead>(
    ctx: &MainnetSimContext,
    layered: LayeredOverlayDb<'a, B>,
    last_error: Arc<Mutex<Option<SimError>>>,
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
        ethereum_tx_registry(spec_id),
        DbRef::new(view_db),
        Precompiles::base(spec_id),
    ))
}

fn build_op_base_view_evm<'a, B: SimStateRead>(
    ctx: &BaseSimContext,
    layered: LayeredOverlayDb<'a, B>,
    last_error: Arc<Mutex<Option<SimError>>>,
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
        state_gas_spent: 0,
        floor_gas: 0,
        refunded: 0,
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
) -> Recovered<Evm2TxEnvelope> {
    let (mut inner, signer) = tx.into_parts();
    let zero_tips = matches!(tip_policy, ArbitrumTipPolicy::ZeroTips);
    match &mut inner {
        Evm2TxEnvelope::Legacy(legacy) => {
            legacy.gas_limit = gas_limit;
        }
        Evm2TxEnvelope::Eip2930(eip2930) => {
            eip2930.gas_limit = gas_limit;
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

fn build_op_deposit_envelope(
    chain_id: u64,
    caller: Address,
    nonce: u64,
    deposit: TxDeposit,
) -> Recovered<OpBaseTx> {
    let envelope = Evm2TxEnvelope::Eip1559(TxEip1559 {
        chain_id,
        nonce,
        gas_limit: deposit.gas_limit,
        max_fee_per_gas: 0,
        max_priority_fee_per_gas: 0,
        to: deposit.to,
        value: deposit.value,
        access_list: AccessList::default(),
        input: deposit.input,
    });
    Recovered::new_unchecked(OpBaseTx::static_view(envelope), caller)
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
}
