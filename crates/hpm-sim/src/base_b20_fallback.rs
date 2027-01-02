//! Strictly quarantined Base Beryl/Cobalt/Denim B20 & native registry precompile fallback engine.
//!
//! ALL `base-common-evm@990694f`, `base-common-chains@990694f`, `alloy-evm`, and `revm` imports
//! in `hpm-sim` live strictly inside this single `pub(crate)` module with ZERO public type
//! leakage.
//!
//! Standard Base `DeFi` transactions execute 100% natively on `evm2 1.0.0` via
//! [`crate::op_base_evm`]. Only transactions that directly target or internally reach Base's
//! Beryl/Cobalt/Denim native precompiles (`B20_FACTORY`, `ACTIVATION_REGISTRY`,
//! `POLICY_REGISTRY`, `NONCE_MANAGER`, `TX_CONTEXT`, or dynamic `0xb2...` / `[0xef]` B20 tokens)
//! route through this quarantined adapter, preserving byte-for-byte gas and return-data parity
//! with `base-anvil v1.5.1`.

#![expect(
    clippy::redundant_pub_crate,
    reason = "crate-private quarantined module uses pub(crate) to satisfy workspace unreachable_pub lint"
)]

use std::cell::RefCell;
use std::sync::OnceLock;

use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_eips::eip7702::SignedAuthorization;
use alloy_eips::eip7825::MAX_TX_GAS_LIMIT_OSAKA;
use alloy_evm::precompiles::PrecompilesMap;
#[cfg(test)]
use alloy_evm::{Evm as AlloyEvm, EvmFactory};
use alloy_evm::{EvmEnv, FromTxWithEncoded};
use alloy_primitives::{
    Address, B256, Bytes, KECCAK256_EMPTY, Log, TxKind, U256, address, keccak256,
};
use base_common_chains::ChainUpgrades;
use base_common_consensus::{Predeploys, TxDeposit};
#[cfg(test)]
use base_common_evm::BaseEvmFactory;
use base_common_evm::{
    BaseContext, BaseHaltReason, BaseHandler, BasePrecompiles, BaseSpecId, BaseTime,
    BaseTransaction, BaseTransactionError, BaseTxTr, BerylPrecompileMetricsObserver,
    L1BlockInfo as RevmL1BlockInfo, ensure_create2_deployer,
};
use hashbrown::HashSet;
use revm::context::{
    BlockEnv, CfgEnv, DBErrorMarker, Evm as RevmEvm, FrameStack, JournalInner, LocalContext, TxEnv,
};
use revm::context_interface::block::BlobExcessGasAndPrice;
use revm::context_interface::journaled_state::entry::JournalEntry;
use revm::context_interface::result::{
    EVMError, ExecutionResult, HaltReason, OutOfGasError, Output,
};
use revm::context_interface::{Cfg, ContextSetters, ContextTr, JournalTr};
use revm::handler::evm::{ContextDbError, FrameInitResult, FrameTr};
use revm::handler::instructions::InstructionProvider;
use revm::handler::{EthFrame, EvmTr, FrameInitOrResult, FrameResult, ItemOrResult};
use revm::inspector::{InspectorEvmTr, InspectorHandler};
use revm::interpreter::instructions::{GasTable, InstructionTable, gas_table_spec};
use revm::interpreter::interpreter::EthInterpreter;
use revm::interpreter::{
    CallInputs, CallOutcome, CallScheme, CreateInputs, CreateOutcome, CreateScheme, FrameInput,
    Gas, InstructionResult, InterpreterAction, InterpreterResult,
};
use revm::primitives::hardfork::SpecId as RevmSpecId;
use revm::state::{
    AccountInfo as RevmAccountInfo, Bytecode as RevmBytecode, EvmState, TransactionId,
};
use revm::{
    Context as RevmContext, Database as RevmDatabase, DatabaseCommit as RevmDatabaseCommit,
    DatabaseRef as RevmDatabaseRef, Inspector, Journal,
};
use smallvec::SmallVec;

use crate::access_list::AccessListMode;
use crate::chain_rules::{BaseL1BlockInfo, BaseL1FeeConfig, BaseSimContext, BaseUpgradeId};
use crate::db::{
    AccountTransitionLifecycle, CoWStateDelta, SimAccountInfo, SimBytecode, SimStateRead,
    StateDiffSummary,
};
use crate::error::SimError;
use crate::inspector::{
    CallFrame, CallFrameKind, ERC20_APPROVE_SELECTOR, ERC20_TRANSFER_FROM_SELECTOR,
    ERC20_TRANSFER_SELECTOR, Erc20SilentFalseReturn, SAFE_MODULE_FAILURE_TOPIC, SafeModuleFailure,
    SelfDestructRecord,
};

/// Base B20 factory precompile (`B20FactoryStorage::ADDRESS`, active `>= Beryl`).
pub(crate) const BASE_B20_FACTORY: Address = address!("0xB20F000000000000000000000000000000000000");

/// Base activation registry precompile (`ActivationRegistryStorage::ADDRESS`, active `>= Beryl`).
pub(crate) const BASE_ACTIVATION_REGISTRY: Address =
    address!("0x8453000000000000000000000000000000000001");

/// Base policy registry precompile (`PolicyRegistryStorage::ADDRESS`, active `>= Beryl`).
pub(crate) const BASE_POLICY_REGISTRY: Address =
    address!("0x8453000000000000000000000000000000000002");

/// Base 2D nonce manager precompile (`NonceManagerSlots::ADDRESS`, active `>= Cobalt`).
pub(crate) const BASE_NONCE_MANAGER: Address =
    address!("0x813000000000000000000000000000000000aa01");

/// Base transaction-context precompile (`TxContextStorage::ADDRESS`, active `>= Cobalt`).
pub(crate) const BASE_TX_CONTEXT: Address = address!("0x813000000000000000000000000000000000aa02");

/// Single-byte sentinel runtime code Base stores at native precompile accounts (registries and
/// B20 tokens alike).
#[cfg(test)]
pub(crate) const BASE_NATIVE_PRECOMPILE_CODE: [u8; 1] = [0xef];

/// Returns `true` iff `address` falls in Base's dynamic B20 token address namespace
/// (`0xb2` + 9 zero bytes + variant discriminant `0 | 1`).
#[must_use]
pub(crate) fn is_b20_token_address(address: Address) -> bool {
    let bytes = address.as_slice();
    bytes.first() == Some(&0xb2)
        && bytes
            .get(1..10)
            .is_some_and(|zeros| zeros.iter().all(|&b| b == 0))
        && matches!(bytes.get(10).copied(), Some(0 | 1))
}

/// Returns `true` iff `address` is a Base native precompile (static registry/factory or dynamic
/// B20 token) active at `upgrade`.
#[must_use]
pub(crate) fn is_base_native_precompile_address(upgrade: BaseUpgradeId, address: Address) -> bool {
    if !upgrade.is_enabled_in(BaseUpgradeId::Beryl) {
        return false;
    }
    if matches!(
        address,
        BASE_B20_FACTORY | BASE_ACTIVATION_REGISTRY | BASE_POLICY_REGISTRY
    ) || is_b20_token_address(address)
    {
        return true;
    }
    upgrade.is_enabled_in(BaseUpgradeId::Cobalt)
        && matches!(address, BASE_NONCE_MANAGER | BASE_TX_CONTEXT)
}

/// Crisp pre-execution detector determining whether a Base transaction should route immediately to
/// the quarantined B20 fallback engine instead of first starting on native `evm2 1.0.0`.
///
/// Returns `false` for all pre-Beryl upgrades and all standard `DeFi` calls whose `to`, stored
/// bytecode, and known touched addresses do not reference a B20 token or Base registry precompile.
/// Indirect inner calls discovered dynamically during `evm2` execution are caught separately by
/// [`crate::op_base_evm::OpBasePrecompileProvider`] and [`crate::inspector::HpmInspector`].
#[cfg(test)]
#[must_use]
pub(crate) fn requires_base_b20_fallback(
    upgrade: BaseUpgradeId,
    to: Address,
    target_code: Option<&[u8]>,
    touched_addresses: &[Address],
) -> bool {
    if !upgrade.is_enabled_in(BaseUpgradeId::Beryl) {
        return false;
    }
    if is_base_native_precompile_address(upgrade, to) {
        return true;
    }
    if target_code == Some(BASE_NATIVE_PRECOMPILE_CODE.as_slice()) {
        return true;
    }
    touched_addresses
        .iter()
        .any(|addr| is_base_native_precompile_address(upgrade, *addr))
}

/// Transaction inputs for executing a single Base transaction through the quarantined B20 fallback
/// engine.
#[derive(Clone, Debug)]
pub(crate) struct B20FallbackTxRequest {
    /// EIP-2718 transaction type (`0` = Legacy, `1` = EIP-2930, `2` = EIP-1559, `4` = EIP-7702).
    pub(crate) tx_type: u8,
    /// Original transaction chain ID (`None` for pre-EIP-155 legacy transactions, `Some(id)`
    /// otherwise); preserved verbatim so wrong-chain-ID transactions fail validation.
    pub(crate) chain_id: Option<u64>,
    /// Transaction sender address.
    pub(crate) caller: Address,
    /// Target contract or call destination (`TxKind::Call` or `TxKind::Create`).
    pub(crate) kind: TxKind,
    /// Calldata (or initcode for `TxKind::Create`).
    pub(crate) data: Bytes,
    /// Native ETH value in wei.
    pub(crate) value: U256,
    /// Sender transaction nonce.
    pub(crate) nonce: u64,
    /// Transaction gas limit.
    pub(crate) gas_limit: u64,
    /// Fixed `gasPrice` (Legacy / EIP-2930) or `maxFeePerGas` (EIP-1559 / EIP-7702) in wei.
    pub(crate) gas_price: u128,
    /// EIP-1559 / EIP-7702 `maxPriorityFeePerGas` in wei (`None` for Legacy & EIP-2930).
    pub(crate) max_priority_fee_per_gas: Option<u128>,
    /// Optional EIP-2930 pre-populated access list.
    pub(crate) access_list: AccessList,
    /// Optional EIP-7702 signed authorization list.
    pub(crate) authorization_list: Vec<SignedAuthorization>,
    /// Raw EIP-2718 enveloped transaction bytes for Fjord/Ecotone L1 DA & operator fee accounting.
    pub(crate) enveloped_tx: Bytes,
    /// Optional precomputed `FastLZ` compressed length of `enveloped_tx` to skip redundant
    /// re-compression after `evm.transact()`.
    pub(crate) fastlz_size: Option<u32>,
    /// Whether to collect an EIP-2930 access list (`Disabled` skips `accessed_addresses` tracking
    /// and `build_access_list` construction completely).
    pub(crate) access_list_mode: AccessListMode,
    /// Maximum inspected call/create frames before aborting with
    /// [`SimError::ResourceBudgetExceeded`].
    pub(crate) max_call_frames: usize,
    /// Effective per-transaction EVM memory limit in bytes (`0` inherits `ctx.memory_limit_bytes`).
    pub(crate) memory_limit_bytes: u64,
}

/// Output bytes and gas telemetry returned by [`execute_base_b20_fallback_view`].
#[derive(Clone, Debug)]
pub(crate) struct B20FallbackViewOutput {
    /// Raw ABI return bytes.
    pub(crate) output: Bytes,
    /// Transaction gas used by the static view call.
    pub(crate) gas_used: u64,
}

/// Complete engine-agnostic outcome returned by [`execute_base_b20_fallback_tx`] and
/// [`execute_base_deposit_tx`].
#[derive(Clone, Debug)]
pub(crate) struct B20FallbackTxOutcome {
    /// `true` iff top-level execution succeeded.
    pub(crate) status: bool,
    /// `true` iff top-level execution ended with `REVERT` (rather than an exceptional halt).
    pub(crate) is_revert: bool,
    /// Human-readable halt description when `!status && !is_revert`.
    pub(crate) halt_reason: Option<String>,
    /// Final transaction receipt gas used.
    pub(crate) gas_used: u64,
    /// Final EIP-8037 state gas spent (0 when inactive).
    pub(crate) state_gas_spent: u64,
    /// EIP-7623 calldata floor gas (0 when inactive).
    pub(crate) floor_gas: u64,
    /// Effective gas refunded after EIP-3529 and EIP-7623 floor adjustment.
    pub(crate) refunded: u64,
    /// Top-level return or revert bytes.
    pub(crate) output: Bytes,
    /// Newly deployed contract address if top-level transaction was `CREATE` and succeeded.
    pub(crate) created_address: Option<Address>,
    /// Committed logs emitted by the transaction.
    pub(crate) logs: Vec<Log>,
    /// Complete inspected call/create frame tree.
    pub(crate) call_frames: Vec<CallFrame>,
    /// Committed runtime `SELFDESTRUCT` records.
    pub(crate) selfdestructs: Vec<SelfDestructRecord>,
    /// Committed Gnosis Safe `ExecutionFromModuleFailure` detections.
    pub(crate) safe_module_failures: Vec<SafeModuleFailure>,
    /// Committed ERC-20 silent `bool(false)` return detections.
    pub(crate) erc20_false_returns: Vec<Erc20SilentFalseReturn>,
    /// Deterministically sorted EIP-2930 access list observed during execution.
    pub(crate) access_list: AccessList,
    /// Settled L1 data-availability fee in wei.
    pub(crate) l1_fee_wei: U256,
    /// Settled Isthmus/Jovian operator fee in wei.
    pub(crate) operator_fee_wei: U256,
    /// Normalized copy-on-write state delta produced by the transaction.
    pub(crate) state_delta: CoWStateDelta,
    /// Aggregated state-diff telemetry for [`Self::state_delta`].
    pub(crate) diff_summary: StateDiffSummary,
}

/// Local wrapper implementing `revm::context::DBErrorMarker` strictly inside this quarantined
/// module so [`SimError`] itself remains 100% `revm`-free.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
struct RevmSimError(#[from] SimError);

impl DBErrorMarker for RevmSimError {}

const B20_BYTECODE_CACHE_SETS: usize = 128;
const B20_BYTECODE_CACHE_WAYS: usize = 4;
const B20_BYTECODE_CACHE_MASK: usize = B20_BYTECODE_CACHE_SETS - 1;
const MAX_CACHED_BYTECODE_LEN: usize = 64 * 1024;

const B20_SPEC_CACHE_SLOTS: usize = 6;

const MAX_POOLED_LOCAL_MEMORY_CAPACITY: usize = 64 * 1024;
const MAX_POOLED_STATE_CAPACITY: usize = 512;
const MAX_POOLED_JOURNAL_CAPACITY: usize = 1024;
const MAX_POOLED_LOGS_CAPACITY: usize = 512;
const MAX_POOLED_TRANSIENT_CAPACITY: usize = 64;
const MAX_POOLED_SELFDESTRUCT_CAPACITY: usize = 32;
const MAX_POOLED_ACCESS_LIST_CAPACITY: usize = 128;
const MAX_POOLED_CALL_DEPTH: usize = 16;

struct CachedB20Bytecode {
    code_hash: B256,
    original_len: usize,
    revm_code: RevmBytecode,
    sim_code: SimBytecode,
}

struct B20BytecodeCacheSet {
    ways: [Option<CachedB20Bytecode>; B20_BYTECODE_CACHE_WAYS],
    next_victim: u8,
}

impl B20BytecodeCacheSet {
    const fn empty() -> Self {
        Self {
            ways: [const { None }; B20_BYTECODE_CACHE_WAYS],
            next_victim: 0,
        }
    }
}

struct B20BytecodeCache {
    sets: Box<[B20BytecodeCacheSet]>,
}

impl B20BytecodeCache {
    fn new() -> Self {
        let mut sets = Vec::with_capacity(B20_BYTECODE_CACHE_SETS);
        sets.resize_with(B20_BYTECODE_CACHE_SETS, B20BytecodeCacheSet::empty);
        Self {
            sets: sets.into_boxed_slice(),
        }
    }

    #[inline]
    fn set_index(code_hash: B256) -> usize {
        let [
            b0,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            b8,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            b16,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            b24,
            _,
            _,
            _,
            _,
            _,
            _,
            b31,
        ] = code_hash.0;
        usize::from(b0 ^ b8 ^ b16 ^ b24 ^ b31) & B20_BYTECODE_CACHE_MASK
    }

    #[inline]
    fn lookup_revm(&mut self, code_hash: B256, raw_slice: &[u8]) -> Option<RevmBytecode> {
        let set = self.sets.get_mut(Self::set_index(code_hash))?;
        for (way_idx, slot) in set.ways.iter().enumerate() {
            if let Some(entry) = slot
                && entry.code_hash == code_hash
                && entry.original_len == raw_slice.len()
            {
                let cached_slice = entry.sim_code.original_byte_slice();
                if core::ptr::eq(cached_slice.as_ptr(), raw_slice.as_ptr())
                    || cached_slice == raw_slice
                {
                    if usize::from(set.next_victim & 3) == way_idx {
                        set.next_victim = set.next_victim.wrapping_add(1) & 3;
                    }
                    return Some(share_revm_bytecode(&entry.revm_code));
                }
            }
        }
        None
    }

    #[inline]
    fn insert(
        &mut self,
        code_hash: B256,
        original_len: usize,
        revm_code: &RevmBytecode,
        sim_code: SimBytecode,
    ) {
        let Some(set) = self.sets.get_mut(Self::set_index(code_hash)) else {
            return;
        };
        let mut empty_way = None;
        for (way_idx, slot) in set.ways.iter_mut().enumerate() {
            if let Some(entry) = slot {
                if entry.code_hash == code_hash && entry.original_len == original_len {
                    *slot = Some(CachedB20Bytecode {
                        code_hash,
                        original_len,
                        revm_code: share_revm_bytecode(revm_code),
                        sim_code,
                    });
                    if usize::from(set.next_victim & 3) == way_idx {
                        set.next_victim = set.next_victim.wrapping_add(1) & 3;
                    }
                    return;
                }
            } else if empty_way.is_none() {
                empty_way = Some(way_idx);
            }
        }
        let target_way = empty_way.unwrap_or_else(|| usize::from(set.next_victim & 3));
        if let Some(slot) = set.ways.get_mut(target_way) {
            *slot = Some(CachedB20Bytecode {
                code_hash,
                original_len,
                revm_code: share_revm_bytecode(revm_code),
                sim_code,
            });
            if empty_way.is_none() {
                set.next_victim = set.next_victim.wrapping_add(1) & 3;
            }
        }
    }

    #[inline]
    fn lookup_sim_by_revm(
        &self,
        code_hash: B256,
        revm_code: &RevmBytecode,
    ) -> Option<(B256, SimBytecode)> {
        let slice = revm_code.original_byte_slice();
        let set = self.sets.get(Self::set_index(code_hash))?;
        for entry in set.ways.iter().flatten() {
            if entry.code_hash == code_hash && entry.original_len == slice.len() {
                let cached_revm_slice = entry.revm_code.original_byte_slice();
                if core::ptr::eq(cached_revm_slice.as_ptr(), slice.as_ptr()) {
                    return Some((entry.code_hash, entry.sim_code.share()));
                }
            }
        }
        None
    }
}

/// O(1) atomic reference-count share of `revm::state::Bytecode` (`Arc<BytecodeInner>`).
#[inline]
fn share_revm_bytecode(code: &RevmBytecode) -> RevmBytecode {
    RevmBytecode::clone(code)
}

struct SpecMatchedB20Cache {
    spec_id: BaseSpecId,
    precompiles: PrecompilesMap,
    journal_inner: JournalInner<JournalEntry>,
}

struct B20RevmPool {
    frame_stack: Option<FrameStack<EthFrame<EthInterpreter>>>,
    local: Option<LocalContext>,
    spec_caches: [Option<SpecMatchedB20Cache>; B20_SPEC_CACHE_SLOTS],
    accessed_addresses: Option<HashSet<Address>>,
}

impl B20RevmPool {
    const fn new() -> Self {
        Self {
            frame_stack: None,
            local: None,
            spec_caches: [const { None }; B20_SPEC_CACHE_SLOTS],
            accessed_addresses: None,
        }
    }

    #[inline]
    fn take_spec_cache(&mut self, spec_id: BaseSpecId) -> Option<SpecMatchedB20Cache> {
        for slot in &mut self.spec_caches {
            if slot.as_ref().is_some_and(|c| c.spec_id == spec_id) {
                return slot.take();
            }
        }
        None
    }

    #[inline]
    fn return_spec_cache(&mut self, entry: SpecMatchedB20Cache) {
        // Avoid duplicating an existing entry for the same spec (possible under re-entrancy).
        if self
            .spec_caches
            .iter()
            .any(|slot| slot.as_ref().is_some_and(|c| c.spec_id == entry.spec_id))
        {
            return;
        }
        // Prefer an empty slot; otherwise evict the tail slot and rotate MRU to slot 0.
        if let Some(empty) = self.spec_caches.iter_mut().find(|s| s.is_none()) {
            *empty = Some(entry);
        } else {
            self.spec_caches.rotate_right(1);
            self.spec_caches[0] = Some(entry);
        }
    }
}

thread_local! {
    static B20_BYTECODE_CACHE: RefCell<Option<B20BytecodeCache>> =
        const { RefCell::new(None) };
    static B20_REVM_POOL: RefCell<B20RevmPool> =
        const { RefCell::new(B20RevmPool::new()) };
}

#[inline]
fn lookup_cached_b20_bytecode(code_hash: B256, raw_slice: &[u8]) -> Option<RevmBytecode> {
    B20_BYTECODE_CACHE
        .try_with(|cell| {
            cell.try_borrow_mut()
                .ok()
                .and_then(|mut opt| opt.as_mut()?.lookup_revm(code_hash, raw_slice))
        })
        .ok()
        .flatten()
}

#[inline]
fn insert_cached_b20_bytecode(
    code_hash: B256,
    original_len: usize,
    revm_code: &RevmBytecode,
    sim_code: SimBytecode,
) {
    let _ = B20_BYTECODE_CACHE.try_with(|cell| {
        if let Ok(mut opt) = cell.try_borrow_mut() {
            opt.get_or_insert_with(B20BytecodeCache::new).insert(
                code_hash,
                original_len,
                revm_code,
                sim_code,
            );
        }
    });
}

#[inline]
fn lookup_cached_sim_bytecode(
    code_hash: B256,
    revm_code: &RevmBytecode,
) -> Option<(B256, SimBytecode)> {
    B20_BYTECODE_CACHE
        .try_with(|cell| {
            cell.try_borrow()
                .ok()
                .and_then(|opt| opt.as_ref()?.lookup_sim_by_revm(code_hash, revm_code))
        })
        .ok()
        .flatten()
}

#[inline]
fn take_pooled_accessed_addresses() -> HashSet<Address> {
    B20_REVM_POOL
        .try_with(|cell| {
            cell.try_borrow_mut()
                .ok()
                .and_then(|mut pool| pool.accessed_addresses.take())
        })
        .ok()
        .flatten()
        .unwrap_or_default()
}

#[inline]
fn return_pooled_accessed_addresses(mut set: HashSet<Address>) {
    set.clear();
    if set.capacity() == 0 || set.capacity() > MAX_POOLED_ACCESS_LIST_CAPACITY {
        return;
    }
    let _ = B20_REVM_POOL.try_with(|cell| {
        if let Ok(mut pool) = cell.try_borrow_mut()
            && pool.accessed_addresses.is_none()
        {
            pool.accessed_addresses = Some(set);
        }
    });
}

const GAS_TABLE_FRONTIER: GasTable = gas_table_spec(RevmSpecId::FRONTIER);
const GAS_TABLE_HOMESTEAD: GasTable = gas_table_spec(RevmSpecId::HOMESTEAD);
const GAS_TABLE_TANGERINE: GasTable = gas_table_spec(RevmSpecId::TANGERINE);
const GAS_TABLE_SPURIOUS_DRAGON: GasTable = gas_table_spec(RevmSpecId::SPURIOUS_DRAGON);
const GAS_TABLE_BYZANTIUM: GasTable = gas_table_spec(RevmSpecId::BYZANTIUM);
const GAS_TABLE_PETERSBURG: GasTable = gas_table_spec(RevmSpecId::PETERSBURG);
const GAS_TABLE_ISTANBUL: GasTable = gas_table_spec(RevmSpecId::ISTANBUL);
const GAS_TABLE_BERLIN: GasTable = gas_table_spec(RevmSpecId::BERLIN);
const GAS_TABLE_LONDON: GasTable = gas_table_spec(RevmSpecId::LONDON);
const GAS_TABLE_MERGE: GasTable = gas_table_spec(RevmSpecId::MERGE);
const GAS_TABLE_SHANGHAI: GasTable = gas_table_spec(RevmSpecId::SHANGHAI);
const GAS_TABLE_CANCUN: GasTable = gas_table_spec(RevmSpecId::CANCUN);
const GAS_TABLE_PRAGUE: GasTable = gas_table_spec(RevmSpecId::PRAGUE);
const GAS_TABLE_OSAKA: GasTable = gas_table_spec(RevmSpecId::OSAKA);
const GAS_TABLE_AMSTERDAM: GasTable = gas_table_spec(RevmSpecId::AMSTERDAM);

#[inline]
const fn static_gas_table_for_spec(spec: RevmSpecId) -> &'static GasTable {
    match spec {
        RevmSpecId::FRONTIER => &GAS_TABLE_FRONTIER,
        RevmSpecId::HOMESTEAD => &GAS_TABLE_HOMESTEAD,
        RevmSpecId::TANGERINE => &GAS_TABLE_TANGERINE,
        RevmSpecId::SPURIOUS_DRAGON => &GAS_TABLE_SPURIOUS_DRAGON,
        RevmSpecId::BYZANTIUM => &GAS_TABLE_BYZANTIUM,
        RevmSpecId::PETERSBURG => &GAS_TABLE_PETERSBURG,
        RevmSpecId::ISTANBUL => &GAS_TABLE_ISTANBUL,
        RevmSpecId::BERLIN => &GAS_TABLE_BERLIN,
        RevmSpecId::LONDON => &GAS_TABLE_LONDON,
        RevmSpecId::MERGE => &GAS_TABLE_MERGE,
        RevmSpecId::SHANGHAI => &GAS_TABLE_SHANGHAI,
        RevmSpecId::CANCUN => &GAS_TABLE_CANCUN,
        RevmSpecId::PRAGUE => &GAS_TABLE_PRAGUE,
        RevmSpecId::OSAKA => &GAS_TABLE_OSAKA,
        RevmSpecId::AMSTERDAM => &GAS_TABLE_AMSTERDAM,
    }
}

/// Zero-allocation static instruction provider backed by compile-time `revm` tables, eliminating
/// per-call `Box<EthInstructionsInner>` heap allocations.
struct StaticBaseInstructions<DB> {
    gas_table: &'static GasTable,
    _db: core::marker::PhantomData<fn() -> DB>,
}

impl<DB: RevmDatabase> StaticBaseInstructions<DB> {
    const INSTRUCTION_TABLE: InstructionTable<EthInterpreter, BaseContext<DB>> =
        revm::interpreter::instruction_table::<EthInterpreter, BaseContext<DB>>();

    #[inline]
    const fn new(spec: RevmSpecId) -> Self {
        Self {
            gas_table: static_gas_table_for_spec(spec),
            _db: core::marker::PhantomData,
        }
    }
}

impl<DB: RevmDatabase> InstructionProvider for StaticBaseInstructions<DB> {
    type Context = BaseContext<DB>;
    type InterpreterTypes = EthInterpreter;

    #[inline]
    fn instruction_table(&self) -> &InstructionTable<Self::InterpreterTypes, Self::Context> {
        &Self::INSTRUCTION_TABLE
    }

    #[inline]
    fn gas_table(&self) -> &GasTable {
        self.gas_table
    }
}

trait B20PoolDepth {
    fn max_call_depth(&self) -> usize;

    /// Finishes an inspected call frame without requiring cloned `CallInputs`.
    #[inline]
    fn on_call_end(&mut self, _outcome: &CallOutcome) {}

    /// Finishes an inspected create frame without requiring cloned `CreateInputs`.
    #[inline]
    fn on_create_end(&mut self, _outcome: &CreateOutcome) {}

    /// Scans newly emitted logs strictly by reference without cloning `Vec<Log>`.
    #[inline]
    fn observe_logs(&mut self, _logs: &[Log]) {}

    /// Records a committed-in-frame `SELFDESTRUCT` when a frame exits with
    /// [`InstructionResult::SelfDestruct`].
    #[inline]
    fn observe_selfdestruct(&mut self, _contract: Address, _target: Address, _value: U256) {}

    /// Returns any pooled scratch buffers owned by this inspector to TLS when safe.
    #[inline]
    fn recycle_scratch(&mut self) {}
}

type PooledInnerEvm<'a, D, I> = RevmEvm<
    BaseContext<RevmStateReadBridge<'a, D>>,
    I,
    StaticBaseInstructions<RevmStateReadBridge<'a, D>>,
    PrecompilesMap,
    EthFrame<EthInterpreter>,
>;

/// Fast `InspectorEvmTr` wrapper for our quarantined B20 inspectors (which never override `step`,
/// `step_end`, or `initialize_interp`).
///
/// Replaces `revm-inspector`'s per-opcode `inspect_instructions` dispatch loop, per-LOG
/// `logs[logs_i..].to_vec()` deep clones, and per-call/create `FrameInput::clone` (`Box` heap
/// allocations) with direct `Interpreter::run_plain` execution plus zero-clone slice log scans
/// and exact `SelfDestruct` journal-tail inspection.
struct FastInspectedB20Evm<'b, 'a, D: SimStateRead, I>(&'b mut PooledInnerEvm<'a, D, I>);

impl<'a, D, I> EvmTr for FastInspectedB20Evm<'_, 'a, D, I>
where
    D: SimStateRead,
{
    type Context = BaseContext<RevmStateReadBridge<'a, D>>;
    type Instructions = StaticBaseInstructions<RevmStateReadBridge<'a, D>>;
    type Precompiles = PrecompilesMap;
    type Frame = EthFrame<EthInterpreter>;

    #[inline]
    fn all(
        &self,
    ) -> (
        &Self::Context,
        &Self::Instructions,
        &Self::Precompiles,
        &FrameStack<Self::Frame>,
    ) {
        self.0.all()
    }

    #[inline]
    fn all_mut(
        &mut self,
    ) -> (
        &mut Self::Context,
        &mut Self::Instructions,
        &mut Self::Precompiles,
        &mut FrameStack<Self::Frame>,
    ) {
        self.0.all_mut()
    }

    #[inline]
    fn frame_init(
        &mut self,
        frame_input: <Self::Frame as FrameTr>::FrameInit,
    ) -> Result<FrameInitResult<'_, Self::Frame>, ContextDbError<Self::Context>> {
        self.0.frame_init(frame_input)
    }

    #[inline]
    fn frame_run(
        &mut self,
    ) -> Result<FrameInitOrResult<Self::Frame>, ContextDbError<Self::Context>> {
        self.0.frame_run()
    }

    #[inline]
    fn frame_return_result(
        &mut self,
        result: <Self::Frame as FrameTr>::FrameResult,
    ) -> Result<Option<<Self::Frame as FrameTr>::FrameResult>, ContextDbError<Self::Context>> {
        self.0.frame_return_result(result)
    }
}

#[inline]
fn dispatch_fast_frame_end<I: B20PoolDepth>(inspector: &mut I, frame_result: &FrameResult) {
    match frame_result {
        FrameResult::Call(outcome) => inspector.on_call_end(outcome),
        FrameResult::Create(outcome) => inspector.on_create_end(outcome),
    }
}

impl<'a, D, I> InspectorEvmTr for FastInspectedB20Evm<'_, 'a, D, I>
where
    D: SimStateRead,
    I: B20PoolDepth + Inspector<BaseContext<RevmStateReadBridge<'a, D>>, EthInterpreter>,
{
    type Inspector = I;

    #[inline]
    fn all_inspector(
        &self,
    ) -> (
        &Self::Context,
        &Self::Instructions,
        &Self::Precompiles,
        &FrameStack<Self::Frame>,
        &Self::Inspector,
    ) {
        (
            &self.0.ctx,
            &self.0.instruction,
            &self.0.precompiles,
            &self.0.frame_stack,
            &self.0.inspector,
        )
    }

    #[inline]
    fn all_mut_inspector(
        &mut self,
    ) -> (
        &mut Self::Context,
        &mut Self::Instructions,
        &mut Self::Precompiles,
        &mut FrameStack<Self::Frame>,
        &mut Self::Inspector,
    ) {
        (
            &mut self.0.ctx,
            &mut self.0.instruction,
            &mut self.0.precompiles,
            &mut self.0.frame_stack,
            &mut self.0.inspector,
        )
    }

    #[inline]
    fn inspect_frame_init(
        &mut self,
        mut frame_init: <Self::Frame as FrameTr>::FrameInit,
    ) -> Result<FrameInitResult<'_, Self::Frame>, ContextDbError<Self::Context>> {
        let short_circuit = match &mut frame_init.frame_input {
            FrameInput::Call(inputs) => self
                .0
                .inspector
                .call(&mut self.0.ctx, inputs)
                .map(FrameResult::Call),
            FrameInput::Create(inputs) => self
                .0
                .inspector
                .create(&mut self.0.ctx, inputs)
                .map(FrameResult::Create),
            FrameInput::Empty => None,
        };
        if let Some(output) = short_circuit {
            dispatch_fast_frame_end(&mut self.0.inspector, &output);
            return Ok(ItemOrResult::Result(output));
        }

        let logs_i = self.0.ctx.journal().logs().len();
        if let ItemOrResult::Result(output) = self.0.frame_init(frame_init)? {
            let logs = self.0.ctx.journal().logs();
            if logs.len() != logs_i
                && let Some(new_logs) = logs.get(logs_i..)
            {
                self.0.inspector.observe_logs(new_logs);
            }
            if let FrameResult::Call(CallOutcome {
                was_precompile_called: true,
                precompile_call_logs,
                ..
            }) = &output
                && !precompile_call_logs.is_empty()
            {
                self.0.inspector.observe_logs(precompile_call_logs);
            }
            dispatch_fast_frame_end(&mut self.0.inspector, &output);
            return Ok(ItemOrResult::Result(output));
        }

        let logs = self.0.ctx.journal().logs();
        if logs.len() != logs_i
            && let Some(new_logs) = logs.get(logs_i..)
        {
            self.0.inspector.observe_logs(new_logs);
        }
        Ok(ItemOrResult::Item(self.0.frame_stack.get()))
    }

    #[inline]
    fn inspect_frame_run(
        &mut self,
    ) -> Result<FrameInitOrResult<Self::Frame>, ContextDbError<Self::Context>> {
        let evm = &mut *self.0;
        let ctx = &mut evm.ctx;
        let inspector = &mut evm.inspector;
        let frame = evm.frame_stack.get();
        let instructions = &evm.instruction;

        let logs_i = ctx.journal().logs().len();
        let journal_i = ctx.journal().journal.len();
        let next_action = frame.interpreter.run_plain(
            instructions.instruction_table(),
            instructions.gas_table(),
            ctx,
        );

        let logs = ctx.journal().logs();
        if logs.len() != logs_i
            && let Some(new_logs) = logs.get(logs_i..)
        {
            inspector.observe_logs(new_logs);
        }

        if let InterpreterAction::Return(res) = &next_action
            && res.result == InstructionResult::SelfDestruct
            && let Some(
                JournalEntry::AccountDestroyed {
                    address: contract,
                    target: to,
                    had_balance: balance,
                    ..
                }
                | JournalEntry::BalanceTransfer {
                    from: contract,
                    to,
                    balance,
                    ..
                },
            ) = ctx
                .journal()
                .journal
                .get(journal_i..)
                .and_then(|entries| entries.last())
        {
            inspector.observe_selfdestruct(*contract, *to, *balance);
        }

        let result = frame.process_next_action(ctx, next_action);
        if let Ok(ItemOrResult::Result(ref frame_result)) = result {
            dispatch_fast_frame_end(inspector, frame_result);
            frame.set_finished(true);
        }
        result
    }
}

#[inline]
fn journal_exceeds_pool_cap(journal: &JournalInner<JournalEntry>) -> bool {
    journal.state.capacity() > MAX_POOLED_STATE_CAPACITY
        || journal.journal.capacity() > MAX_POOLED_JOURNAL_CAPACITY
        || journal.logs.capacity() > MAX_POOLED_LOGS_CAPACITY
        || journal.transient_storage.capacity() > MAX_POOLED_TRANSIENT_CAPACITY
        || journal.selfdestructed_addresses.capacity() > MAX_POOLED_SELFDESTRUCT_CAPACITY
        || journal.warm_addresses.access_list().capacity() > MAX_POOLED_ACCESS_LIST_CAPACITY
}

#[inline]
fn reset_journal_in_place(journal_inner: &mut JournalInner<JournalEntry>) {
    let JournalInner {
        state,
        transient_storage,
        logs,
        depth,
        journal,
        transaction_id,
        cfg: _,
        warm_addresses,
        selfdestructed_addresses,
    } = journal_inner;
    warm_addresses.clear_coinbase_and_access_list();
    selfdestructed_addresses.clear();
    state.clear();
    logs.clear();
    transient_storage.clear();
    journal.clear();
    *depth = 0;
    *transaction_id = TransactionId::ZERO;
}

/// RAII wrapper pooling `FrameStack` (lazy `new()`), `LocalContext`, and up to 6 spec-matched
/// `(BaseSpecId, PrecompilesMap, JournalInner)` entries in thread-local storage.
///
/// On [`Drop`], every transient tx/block/journal/local-context field is strictly cleared in place
/// (preserving bounded `EvmState` `HashMap` bucket capacity across calls without `mem::take` churn)
/// even across errors, early returns, and panic unwinds; panicked or oversized instances are
/// discarded rather than returned to TLS so cross-call state leakage is impossible.
struct PooledB20Evm<'a, D: SimStateRead, I: B20PoolDepth> {
    spec_id: BaseSpecId,
    evm: Option<PooledInnerEvm<'a, D, I>>,
}

impl<'a, D: SimStateRead, I: B20PoolDepth> PooledB20Evm<'a, D, I> {
    fn acquire(bridge: RevmStateReadBridge<'a, D>, env: EvmEnv<BaseSpecId>, inspector: I) -> Self {
        let spec_id = env.cfg_env.spec;
        let eth_spec: RevmSpecId = spec_id.into();

        let (pooled_frames, pooled_local, pooled_spec) = B20_REVM_POOL
            .try_with(|cell| {
                if let Ok(mut pool) = cell.try_borrow_mut() {
                    let frames = pool.frame_stack.take();
                    let local = pool.local.take();
                    let spec_match = pool.take_spec_cache(spec_id);
                    (frames, local, spec_match)
                } else {
                    (None, None, None)
                }
            })
            .unwrap_or((None, None, None));

        let mut frame_stack =
            pooled_frames.unwrap_or_else(FrameStack::<EthFrame<EthInterpreter>>::new);
        frame_stack.clear();

        let mut local = pooled_local.unwrap_or_else(LocalContext::new);
        if let Ok(mut buf) = local.shared_memory_buffer.try_borrow_mut() {
            buf.clear();
        } else {
            local = LocalContext::new();
        }
        local.precompile_error_message = None;

        let (precompiles, mut journal_inner) = match pooled_spec {
            Some(cached) => (cached.precompiles, cached.journal_inner),
            None => (
                BasePrecompiles::new_with_spec(spec_id)
                    .with_activation_admin_address(None)
                    .install_with_observer(BerylPrecompileMetricsObserver),
                JournalInner::new(),
            ),
        };

        // Belt-and-suspenders cleanliness guard before syncing cfg into the pooled journal.
        if !journal_inner.state.is_empty()
            || !journal_inner.transient_storage.is_empty()
            || !journal_inner.logs.is_empty()
            || !journal_inner.journal.is_empty()
            || !journal_inner.selfdestructed_addresses.is_empty()
            || journal_inner.depth != 0
            || journal_inner.transaction_id != TransactionId::ZERO
            || journal_inner.warm_addresses.coinbase().is_some()
            || !journal_inner.warm_addresses.access_list().is_empty()
        {
            reset_journal_in_place(&mut journal_inner);
        }
        journal_inner.set_spec_id(eth_spec);
        journal_inner.set_eip7708_config(
            env.cfg_env.is_eip7708_disabled(),
            env.cfg_env.is_eip8246_delayed_clear_disabled(),
        );

        let ctx = RevmContext {
            block: env.block_env,
            tx: BaseTransaction::new(TxEnv::default()),
            cfg: env.cfg_env,
            journaled_state: Journal::new_with_inner(bridge, journal_inner),
            chain: RevmL1BlockInfo::default(),
            local,
            error: Ok(()),
        };

        let evm = RevmEvm {
            ctx,
            inspector,
            instruction: StaticBaseInstructions::new(eth_spec),
            precompiles,
            frame_stack,
        };

        Self {
            spec_id,
            evm: Some(evm),
        }
    }

    #[inline]
    const fn set_chain(&mut self, chain: RevmL1BlockInfo) {
        if let Some(evm) = self.evm.as_mut() {
            evm.ctx.chain = chain;
        }
    }

    #[inline]
    fn chain_mut(&mut self) -> Option<&mut RevmL1BlockInfo> {
        self.evm.as_mut().map(|evm| &mut evm.ctx.chain)
    }

    #[inline]
    fn inspector(&self) -> Option<&I> {
        self.evm.as_ref().map(|evm| &evm.inspector)
    }

    #[inline]
    fn state_and_inspector_mut(&mut self) -> Option<(&EvmState, &mut I)> {
        self.evm
            .as_mut()
            .map(|evm| (&evm.ctx.journaled_state.inner.state, &mut evm.inspector))
    }
}

impl<'a, D, I> PooledB20Evm<'a, D, I>
where
    D: SimStateRead,
    I: B20PoolDepth + Inspector<BaseContext<RevmStateReadBridge<'a, D>>, EthInterpreter>,
{
    fn transact_in_place(
        &mut self,
        tx: BaseTransaction<TxEnv>,
    ) -> Result<ExecutionResult<BaseHaltReason>, EVMError<RevmSimError, BaseTransactionError>> {
        let Some(evm) = self.evm.as_mut() else {
            return Err(EVMError::Custom(
                "pooled B20 EVM already dropped".to_owned(),
            ));
        };
        if tx.is_eip8130() {
            return Err(EVMError::Transaction(BaseTransactionError::eip8130(
                "EIP-8130 transactions are unsupported by the B20 fallback adapter",
            )));
        }
        evm.ctx.set_tx(tx);
        let mut handler = BaseHandler::<
            _,
            EVMError<RevmSimError, BaseTransactionError>,
            EthFrame<EthInterpreter>,
        >::new();
        let result = handler.inspect_run(&mut FastInspectedB20Evm(evm))?;
        let journal_inner = &mut evm.ctx.journaled_state.inner;
        if !journal_inner
            .cfg
            .spec
            .is_enabled_in(RevmSpecId::SPURIOUS_DRAGON)
        {
            for acc in journal_inner.state.values_mut() {
                if acc.is_touched()
                    && acc.is_empty()
                    && !acc.is_selfdestructed()
                    && !acc.is_created()
                {
                    if acc.is_loaded_as_not_existing() {
                        acc.mark_created();
                    } else {
                        acc.unmark_touch();
                    }
                }
            }
        }
        Ok(result)
    }
}

impl<D: SimStateRead, I: B20PoolDepth> Drop for PooledB20Evm<'_, D, I> {
    fn drop(&mut self) {
        let Some(evm) = self.evm.take() else {
            return;
        };
        let RevmEvm {
            ctx,
            mut inspector,
            precompiles,
            mut frame_stack,
            ..
        } = evm;
        let max_depth = inspector.max_call_depth();
        let RevmContext {
            journaled_state,
            mut local,
            ..
        } = ctx;
        let mut journal_inner = journaled_state.inner;

        // Strictly clear ALL transient state even on error, early return, or panic unwind.
        reset_journal_in_place(&mut journal_inner);
        frame_stack.clear();
        local.precompile_error_message = None;
        let local_clean_and_bounded =
            local
                .shared_memory_buffer
                .try_borrow_mut()
                .is_ok_and(|mut buf| {
                    buf.clear();
                    buf.capacity() <= MAX_POOLED_LOCAL_MEMORY_CAPACITY
                });

        // Discard everything on panic unwind so a panicking execution can never poison TLS.
        if std::thread::panicking() {
            return;
        }

        inspector.recycle_scratch();

        // Retain `frame_stack` ONLY together with `local` (so oversized shared memory buffers are
        // never pinned alive by Rc clones held inside cached `EthFrame`s) and bounded call depth.
        let retain_frames_and_local = local_clean_and_bounded && max_depth <= MAX_POOLED_CALL_DEPTH;

        if journal_exceeds_pool_cap(&journal_inner) {
            journal_inner = JournalInner::new();
        }

        let spec_id = self.spec_id;
        let _ = B20_REVM_POOL.try_with(|cell| {
            if let Ok(mut pool) = cell.try_borrow_mut() {
                if retain_frames_and_local {
                    if pool.frame_stack.is_none() {
                        pool.frame_stack = Some(frame_stack);
                    }
                    if pool.local.is_none() {
                        pool.local = Some(local);
                    }
                }
                pool.return_spec_cache(SpecMatchedB20Cache {
                    spec_id,
                    precompiles,
                    journal_inner,
                });
            }
        });
    }
}

/// Zero-copy bridge adapting any [`SimStateRead`] into `revm::Database` & `revm::DatabaseRef`.
struct RevmStateReadBridge<'a, D: SimStateRead> {
    inner: &'a D,
    ephemeral_caller: Option<(Address, U256)>,
}

impl<D: SimStateRead> core::fmt::Debug for RevmStateReadBridge<'_, D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RevmStateReadBridge")
            .field("has_ephemeral_caller", &self.ephemeral_caller.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a, D: SimStateRead> RevmStateReadBridge<'a, D> {
    const fn new(inner: &'a D) -> Self {
        Self {
            inner,
            ephemeral_caller: None,
        }
    }

    const fn with_ephemeral_caller(inner: &'a D, caller: Address, balance: U256) -> Self {
        Self {
            inner,
            ephemeral_caller: Some((caller, balance)),
        }
    }
}

impl<D: SimStateRead> RevmDatabaseRef for RevmStateReadBridge<'_, D> {
    type Error = RevmSimError;

    fn basic_ref(&self, address: Address) -> Result<Option<RevmAccountInfo>, Self::Error> {
        if let Some((caller, balance)) = self.ephemeral_caller
            && address == caller
        {
            return Ok(Some(RevmAccountInfo {
                balance,
                nonce: 0,
                code_hash: KECCAK256_EMPTY,
                code: None,
                ..RevmAccountInfo::default()
            }));
        }
        let info = self.inner.basic_account(address).map_err(RevmSimError)?;
        Ok(info.map(|acc| RevmAccountInfo {
            balance: acc.balance,
            nonce: acc.nonce,
            code_hash: acc.normalized_code_hash(),
            code: None,
            ..RevmAccountInfo::default()
        }))
    }

    fn code_by_hash_ref(&self, code_hash: B256) -> Result<RevmBytecode, Self::Error> {
        if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(RevmBytecode::default());
        }
        // Always query the underlying DB first so `WitnessMissPolicy::FailClosed` and custom DB
        // overrides are never bypassed by the thread-local decode cache.
        let code = self.inner.code_by_hash(code_hash).map_err(RevmSimError)?;
        let raw_slice = code.original_byte_slice();
        let is_hash_verified =
            raw_slice.len() <= MAX_CACHED_BYTECODE_LEN && code.code_hash() == code_hash;

        if is_hash_verified && let Some(cached) = lookup_cached_b20_bytecode(code_hash, raw_slice) {
            return Ok(cached);
        }

        let raw = code.original_bytes();
        let revm_code = RevmBytecode::new_raw_checked(Bytes::clone(&raw))
            .unwrap_or_else(|_| RevmBytecode::new_legacy(raw));

        if is_hash_verified {
            insert_cached_b20_bytecode(code_hash, raw_slice.len(), &revm_code, code);
        }
        Ok(revm_code)
    }

    fn storage_ref(&self, address: Address, index: U256) -> Result<U256, Self::Error> {
        self.inner.storage_at(address, index).map_err(RevmSimError)
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        self.inner.block_hash(number).map_err(RevmSimError)
    }
}

impl<D: SimStateRead> RevmDatabase for RevmStateReadBridge<'_, D> {
    type Error = RevmSimError;

    fn basic(&mut self, address: Address) -> Result<Option<RevmAccountInfo>, Self::Error> {
        self.basic_ref(address)
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<RevmBytecode, Self::Error> {
        self.code_by_hash_ref(code_hash)
    }

    fn storage(&mut self, address: Address, index: U256) -> Result<U256, Self::Error> {
        self.storage_ref(address, index)
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, Self::Error> {
        self.block_hash_ref(number)
    }
}

/// Per-frame rollback checkpoint so reverted/halted call or create frames discard speculative
/// Safe failures, selfdestructs, ERC-20 silent `false` returns, and committed descendants in
/// O(1) amortized time (`O(F)` total across the transaction).
#[derive(Clone, Copy)]
struct B20FrameCheckpoint {
    safe_failures: usize,
    selfdestructs: usize,
    erc20_false_returns: usize,
    committed_indices: usize,
}

/// Private `revm::Inspector` implementation capturing the exact same call frames, Safe module
/// failures, ERC-20 silent `false` returns, `SELFDESTRUCT` records, and touched addresses as
/// `HpmInspector` with ZERO `revm-inspectors` dependency.
struct B20RevmInspector {
    max_frames: usize,
    access_list_mode: AccessListMode,
    frames: Vec<CallFrame>,
    active_stack: SmallVec<[usize; 16]>,
    frame_checkpoints: SmallVec<[B20FrameCheckpoint; 16]>,
    committed_indices: SmallVec<[usize; 64]>,
    safe_module_failures: Vec<SafeModuleFailure>,
    selfdestructs: Vec<SelfDestructRecord>,
    erc20_false_returns: Vec<Erc20SilentFalseReturn>,
    accessed_addresses: HashSet<Address>,
    budget_exceeded: bool,
    untracked_depth: usize,
    max_observed_depth: usize,
}

impl B20RevmInspector {
    fn new(max_frames: usize, access_list_mode: AccessListMode) -> Self {
        let accessed_addresses = if matches!(access_list_mode, AccessListMode::Enabled) {
            take_pooled_accessed_addresses()
        } else {
            HashSet::new()
        };
        Self {
            max_frames,
            access_list_mode,
            frames: Vec::new(),
            active_stack: SmallVec::new_const(),
            frame_checkpoints: SmallVec::new_const(),
            committed_indices: SmallVec::new_const(),
            safe_module_failures: Vec::new(),
            selfdestructs: Vec::new(),
            erc20_false_returns: Vec::new(),
            accessed_addresses,
            budget_exceeded: false,
            untracked_depth: 0,
            max_observed_depth: 0,
        }
    }

    #[inline]
    fn current_checkpoint(&self) -> B20FrameCheckpoint {
        B20FrameCheckpoint {
            safe_failures: self.safe_module_failures.len(),
            selfdestructs: self.selfdestructs.len(),
            erc20_false_returns: self.erc20_false_returns.len(),
            committed_indices: self.committed_indices.len(),
        }
    }

    #[inline]
    fn rollback_to(&mut self, mark: B20FrameCheckpoint) {
        self.safe_module_failures.truncate(mark.safe_failures);
        self.selfdestructs.truncate(mark.selfdestructs);
        self.erc20_false_returns.truncate(mark.erc20_false_returns);
        if let Some(tail) = self.committed_indices.get(mark.committed_indices..) {
            for &idx in tail {
                if let Some(frame) = self.frames.get_mut(idx) {
                    frame.committed = false;
                }
            }
            self.committed_indices.truncate(mark.committed_indices);
        }
    }

    #[inline]
    fn record_log_ref(&mut self, log: &Log) {
        if log.topics().first().copied() == Some(SAFE_MODULE_FAILURE_TOPIC) {
            let module_address = extract_safe_module_address(log);
            self.safe_module_failures.push(SafeModuleFailure {
                safe_address: log.address,
                module_address,
            });
        }
    }

    #[inline]
    fn finish_call(&mut self, outcome: &CallOutcome) {
        if outcome.result.result == InstructionResult::MemoryLimitOOG {
            self.budget_exceeded = true;
        }
        if self.untracked_depth > 0 {
            self.untracked_depth = self.untracked_depth.saturating_sub(1);
            return;
        }
        let succeeded = outcome.result.result.is_ok();
        let checkpoint = self.frame_checkpoints.pop();
        if let Some(frame_idx) = self.active_stack.pop() {
            if let Some(frame) = self.frames.get_mut(frame_idx) {
                frame.gas_used = outcome.result.gas.total_gas_spent();
                frame.output = Bytes::clone(&outcome.result.output);
                frame.succeeded = succeeded;
                frame.committed = succeeded;
                if succeeded
                    && !frame.kind.is_read_only()
                    && let Some(selector) = maybe_erc20_false_selector(&frame.input, &frame.output)
                {
                    self.erc20_false_returns.push(Erc20SilentFalseReturn {
                        frame_index: frame_idx,
                        token: frame.target,
                        caller: frame.caller,
                        selector,
                    });
                }
            }
            if succeeded {
                self.committed_indices.push(frame_idx);
            }
        }
        if !succeeded && let Some(mark) = checkpoint {
            self.rollback_to(mark);
        }
    }

    #[inline]
    fn finish_create(&mut self, outcome: &CreateOutcome) {
        if outcome.result.result == InstructionResult::MemoryLimitOOG {
            self.budget_exceeded = true;
        }
        if self.untracked_depth > 0 {
            self.untracked_depth = self.untracked_depth.saturating_sub(1);
            return;
        }
        let succeeded = outcome.result.result.is_ok();
        let checkpoint = self.frame_checkpoints.pop();
        if let Some(frame_idx) = self.active_stack.pop() {
            if let Some(frame) = self.frames.get_mut(frame_idx) {
                if let Some(deployed) = outcome.address {
                    frame.target = deployed;
                    frame.bytecode_address = deployed;
                    if matches!(self.access_list_mode, AccessListMode::Enabled) {
                        self.accessed_addresses.insert(deployed);
                    }
                }
                frame.gas_used = outcome.result.gas.total_gas_spent();
                frame.output = Bytes::clone(&outcome.result.output);
                frame.succeeded = succeeded;
                frame.committed = succeeded;
            }
            if succeeded {
                self.committed_indices.push(frame_idx);
            }
        }
        if !succeeded && let Some(mark) = checkpoint {
            self.rollback_to(mark);
        }
    }

    #[inline]
    fn record_selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        if matches!(self.access_list_mode, AccessListMode::Enabled) {
            self.accessed_addresses.insert(contract);
            if target != contract {
                self.accessed_addresses.insert(target);
            }
        }
        self.selfdestructs.push(SelfDestructRecord {
            contract,
            beneficiary: target,
            value,
        });
    }
}

impl B20PoolDepth for B20RevmInspector {
    #[inline]
    fn max_call_depth(&self) -> usize {
        self.max_observed_depth
    }

    #[inline]
    fn on_call_end(&mut self, outcome: &CallOutcome) {
        self.finish_call(outcome);
    }

    #[inline]
    fn on_create_end(&mut self, outcome: &CreateOutcome) {
        self.finish_create(outcome);
    }

    #[inline]
    fn observe_logs(&mut self, logs: &[Log]) {
        for log in logs {
            self.record_log_ref(log);
        }
    }

    #[inline]
    fn observe_selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        self.record_selfdestruct(contract, target, value);
    }

    #[inline]
    fn recycle_scratch(&mut self) {
        if matches!(self.access_list_mode, AccessListMode::Enabled) {
            return_pooled_accessed_addresses(core::mem::take(&mut self.accessed_addresses));
        }
    }
}

fn extract_safe_module_address(log: &Log) -> Address {
    if let Some(topic1) = log.topics().get(1) {
        return Address::from_word(*topic1);
    }
    if let Some(slice) = log.data.data.get(12..32) {
        return Address::from_slice(slice);
    }
    Address::ZERO
}

fn maybe_erc20_false_selector(input: &[u8], output: &[u8]) -> Option<[u8; 4]> {
    let sel_slice = input.get(0..4)?;
    let selector = <[u8; 4]>::try_from(sel_slice).ok()?;
    if selector != ERC20_TRANSFER_SELECTOR
        && selector != ERC20_TRANSFER_FROM_SELECTOR
        && selector != ERC20_APPROVE_SELECTOR
    {
        return None;
    }
    if output.len() == 32 && output.iter().all(|&b| b == 0) {
        Some(selector)
    } else {
        None
    }
}

impl<CTX: ContextTr> Inspector<CTX> for B20RevmInspector {
    fn log(&mut self, _context: &mut CTX, log: Log) {
        self.record_log_ref(&log);
    }

    fn call(&mut self, context: &mut CTX, inputs: &mut CallInputs) -> Option<CallOutcome> {
        if self.frames.len() >= self.max_frames {
            self.budget_exceeded = true;
            self.untracked_depth = self.untracked_depth.saturating_add(1);
            return Some(CallOutcome::new(
                InterpreterResult::new(
                    InstructionResult::OutOfGas,
                    Bytes::new(),
                    Gas::new(inputs.gas_limit),
                ),
                inputs.return_memory_offset.start..inputs.return_memory_offset.end,
            ));
        }

        if matches!(self.access_list_mode, AccessListMode::Enabled) {
            self.accessed_addresses.insert(inputs.target_address);
            if inputs.bytecode_address != inputs.target_address {
                self.accessed_addresses.insert(inputs.bytecode_address);
            }
        }

        let kind = match inputs.scheme {
            CallScheme::Call => CallFrameKind::Call,
            CallScheme::StaticCall => CallFrameKind::StaticCall,
            CallScheme::DelegateCall => CallFrameKind::DelegateCall,
            CallScheme::CallCode => CallFrameKind::CallCode,
        };
        let depth = u32::try_from(self.active_stack.len()).unwrap_or(u32::MAX);
        let value = inputs.transfer_value().unwrap_or(U256::ZERO);
        let input_bytes = inputs.input.bytes(context);
        let frame_idx = self.frames.len();
        self.frames.push(CallFrame {
            depth,
            kind,
            caller: inputs.caller,
            target: inputs.target_address,
            bytecode_address: inputs.bytecode_address,
            codehash: inputs.known_bytecode.0,
            value,
            gas_limit: inputs.gas_limit,
            gas_used: 0,
            input: input_bytes,
            output: Bytes::new(),
            succeeded: false,
            committed: false,
        });
        self.active_stack.push(frame_idx);
        if self.active_stack.len() > self.max_observed_depth {
            self.max_observed_depth = self.active_stack.len();
        }
        self.frame_checkpoints.push(self.current_checkpoint());
        None
    }

    fn call_end(&mut self, _context: &mut CTX, _inputs: &CallInputs, outcome: &mut CallOutcome) {
        self.finish_call(outcome);
    }

    fn create(&mut self, _context: &mut CTX, inputs: &mut CreateInputs) -> Option<CreateOutcome> {
        if self.frames.len() >= self.max_frames {
            self.budget_exceeded = true;
            self.untracked_depth = self.untracked_depth.saturating_add(1);
            return Some(CreateOutcome::new(
                InterpreterResult::new(
                    InstructionResult::OutOfGas,
                    Bytes::new(),
                    Gas::new(inputs.gas_limit()),
                ),
                None,
            ));
        }
        let kind = match inputs.scheme() {
            CreateScheme::Create => CallFrameKind::Create,
            CreateScheme::Create2 { .. } | CreateScheme::Custom { .. } => CallFrameKind::Create2,
        };
        let depth = u32::try_from(self.active_stack.len()).unwrap_or(u32::MAX);
        let frame_idx = self.frames.len();
        self.frames.push(CallFrame {
            depth,
            kind,
            caller: inputs.caller(),
            target: Address::ZERO,
            bytecode_address: Address::ZERO,
            codehash: B256::ZERO,
            value: inputs.value(),
            gas_limit: inputs.gas_limit(),
            gas_used: 0,
            input: Bytes::clone(inputs.init_code()),
            output: Bytes::new(),
            succeeded: false,
            committed: false,
        });
        self.active_stack.push(frame_idx);
        if self.active_stack.len() > self.max_observed_depth {
            self.max_observed_depth = self.active_stack.len();
        }
        self.frame_checkpoints.push(self.current_checkpoint());
        None
    }

    fn create_end(
        &mut self,
        _context: &mut CTX,
        _inputs: &CreateInputs,
        outcome: &mut CreateOutcome,
    ) {
        self.finish_create(outcome);
    }

    fn selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        self.record_selfdestruct(contract, target, value);
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct B20MemoryLimitInspector {
    memory_limit_exceeded: bool,
    current_depth: usize,
    max_observed_depth: usize,
}

impl B20MemoryLimitInspector {
    #[inline]
    fn finish_frame(&mut self, result: InstructionResult) {
        self.current_depth = self.current_depth.saturating_sub(1);
        if result == InstructionResult::MemoryLimitOOG {
            self.memory_limit_exceeded = true;
        }
    }
}

impl B20PoolDepth for B20MemoryLimitInspector {
    #[inline]
    fn max_call_depth(&self) -> usize {
        self.max_observed_depth
    }

    #[inline]
    fn on_call_end(&mut self, outcome: &CallOutcome) {
        self.finish_frame(outcome.result.result);
    }

    #[inline]
    fn on_create_end(&mut self, outcome: &CreateOutcome) {
        self.finish_frame(outcome.result.result);
    }
}

impl<CTX: ContextTr> Inspector<CTX> for B20MemoryLimitInspector {
    fn call(&mut self, _context: &mut CTX, _inputs: &mut CallInputs) -> Option<CallOutcome> {
        self.current_depth = self.current_depth.saturating_add(1);
        if self.current_depth > self.max_observed_depth {
            self.max_observed_depth = self.current_depth;
        }
        None
    }

    fn call_end(&mut self, _context: &mut CTX, _inputs: &CallInputs, outcome: &mut CallOutcome) {
        self.finish_frame(outcome.result.result);
    }

    fn create(&mut self, _context: &mut CTX, _inputs: &mut CreateInputs) -> Option<CreateOutcome> {
        self.current_depth = self.current_depth.saturating_add(1);
        if self.current_depth > self.max_observed_depth {
            self.max_observed_depth = self.current_depth;
        }
        None
    }

    fn create_end(
        &mut self,
        _context: &mut CTX,
        _inputs: &CreateInputs,
        outcome: &mut CreateOutcome,
    ) {
        self.finish_frame(outcome.result.result);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RevmBaseFeeMode {
    Active,
    Zero,
}

fn build_revm_base_env(
    ctx: &BaseSimContext,
    base_fee_mode: RevmBaseFeeMode,
    memory_limit_bytes: u64,
) -> EvmEnv<BaseSpecId> {
    let spec_id = BaseSpecId::new(ctx.upgrade.to_base_upgrade());
    let mut cfg = CfgEnv::new_with_spec(spec_id).with_chain_id(ctx.header.chain.chain_id().0);
    if ctx.upgrade.is_enabled_in(BaseUpgradeId::Azul) {
        cfg.tx_gas_limit_cap = Some(MAX_TX_GAS_LIMIT_OSAKA);
    }
    cfg.memory_limit = if memory_limit_bytes == 0 {
        ctx.memory_limit_bytes
    } else {
        memory_limit_bytes
    };

    let basefee = match base_fee_mode {
        RevmBaseFeeMode::Active => ctx.base_fee,
        RevmBaseFeeMode::Zero => 0,
    };

    let block = BlockEnv {
        number: U256::from(ctx.block_number),
        beneficiary: ctx.beneficiary,
        timestamp: U256::from(ctx.timestamp),
        gas_limit: ctx.block_gas_limit,
        basefee,
        difficulty: U256::ZERO,
        prevrandao: Some(ctx.prevrandao),
        blob_excess_gas_and_price: Some(BlobExcessGasAndPrice {
            excess_blob_gas: 0,
            blob_gasprice: 1,
        }),
        slot_num: 0,
    };
    EvmEnv::new(cfg, block)
}

fn zero_l1_block_info(block_number: u64) -> RevmL1BlockInfo {
    RevmL1BlockInfo {
        l2_block: Some(U256::from(block_number)),
        l1_base_fee: U256::ZERO,
        l1_fee_overhead: Some(U256::ZERO),
        l1_base_fee_scalar: U256::ZERO,
        l1_blob_base_fee: Some(U256::ZERO),
        l1_blob_base_fee_scalar: Some(U256::ZERO),
        operator_fee_scalar: Some(U256::ZERO),
        operator_fee_constant: Some(U256::ZERO),
        da_footprint_gas_scalar: Some(0u16),
        empty_ecotone_scalars: false,
        tx_l1_cost: Some(U256::ZERO),
    }
}

fn l1_block_info_to_revm(info: &BaseL1BlockInfo) -> RevmL1BlockInfo {
    RevmL1BlockInfo {
        l2_block: info.l2_block.map(U256::from),
        l1_base_fee: info.l1_base_fee,
        l1_fee_overhead: info.l1_fee_overhead,
        l1_base_fee_scalar: info.l1_base_fee_scalar,
        l1_blob_base_fee: info.l1_blob_base_fee,
        l1_blob_base_fee_scalar: info.l1_blob_base_fee_scalar,
        operator_fee_scalar: info.operator_fee_scalar,
        operator_fee_constant: info.operator_fee_constant,
        da_footprint_gas_scalar: info.da_footprint_gas_scalar,
        empty_ecotone_scalars: info.empty_ecotone_scalars,
        tx_l1_cost: None,
    }
}

fn build_access_list(
    state: &EvmState,
    inspected_addresses: &HashSet<Address>,
    caller: Address,
    to: Option<Address>,
    beneficiary: Address,
) -> AccessList {
    // Warm EIP-2929 addresses (`caller`, `to`, `beneficiary`, precompiles) only suppress
    // redundant bare-address entries; accessed storage keys on those addresses are preserved.
    let is_warm_excluded = |addr: Address| {
        addr == caller || to == Some(addr) || addr == beneficiary || is_low_eth_precompile(addr)
    };

    // `state` and `account.storage` are hash maps with strictly unique keys, and
    // `inspected_addresses` is a deduplicated `HashSet`, so direct exact-capacity `Vec` assembly
    // plus `sort_unstable` produces the exact canonical `(address, storage_keys)` order without
    // intermediate `BTreeMap`/`BTreeSet` heap-node allocations.
    let mut items = Vec::with_capacity(state.len().saturating_add(inspected_addresses.len()));
    for (&address, account) in state {
        if account.storage.is_empty() {
            if !is_warm_excluded(address) {
                items.push(AccessListItem {
                    address,
                    storage_keys: Vec::new(),
                });
            }
            continue;
        }
        let mut storage_keys = Vec::with_capacity(account.storage.len());
        for &slot in account.storage.keys() {
            storage_keys.push(B256::from(slot));
        }
        storage_keys.sort_unstable();
        items.push(AccessListItem {
            address,
            storage_keys,
        });
    }
    for &address in inspected_addresses {
        if !state.contains_key(&address) && !is_warm_excluded(address) {
            items.push(AccessListItem {
                address,
                storage_keys: Vec::new(),
            });
        }
    }
    items.sort_unstable_by_key(|item| item.address);
    AccessList(items)
}

fn is_low_eth_precompile(address: Address) -> bool {
    let bytes = address.as_slice();
    if bytes.get(0..18) != Some(&[0u8; 18][..]) {
        return false;
    }
    let hi = bytes.get(18).copied().unwrap_or(0);
    let lo = bytes.get(19).copied().unwrap_or(0);
    let val = u16::from_be_bytes([hi, lo]);
    (1..=0x11).contains(&val) || val == 0x100
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeltaCodeCapture {
    ChangedOrCreatedOnly,
    IncludeUnchanged,
}

fn revm_state_to_cow_delta(state: &EvmState, code_capture: DeltaCodeCapture) -> CoWStateDelta {
    let mut delta = CoWStateDelta::new();
    if state.len() > 8 {
        delta.accounts.reserve(state.len());
    }

    for (&address, account) in state {
        if !account.is_touched()
            && !account
                .storage
                .values()
                .any(revm::state::EvmStorageSlot::is_changed)
        {
            continue;
        }

        let original_info = account.original_info();
        let original_balance = original_info.balance;
        let is_created = account.is_created();
        let is_selfdestructed = account.is_selfdestructed();
        let lifecycle = match (is_created, is_selfdestructed) {
            (false, false) => AccountTransitionLifecycle::Existing,
            (true, false) => AccountTransitionLifecycle::Created,
            (false, true) => AccountTransitionLifecycle::SelfDestructed,
            (true, true) => AccountTransitionLifecycle::CreatedAndSelfDestructed,
        };

        if is_selfdestructed || (account.is_touched() && account.is_empty()) {
            delta.record_account_transition(address, original_balance, None, lifecycle);
            if is_selfdestructed {
                delta.wipe_storage(address);
            }
            continue;
        }

        // Only newly created or code-changed accounts (CREATE/CREATE2, EIP-7702 delegation, B20
        // factory `[0xef]`, or explicit fork-transition installs) need their bytecode attached to
        // `delta.contracts`; existing unchanged contracts are already served by the base layer
        // (matching native `evm2` `StateChangeSink::bytecode`).
        let code_changed = matches!(code_capture, DeltaCodeCapture::IncludeUnchanged)
            || is_created
            || account.info.code_hash != original_info.code_hash;
        if code_changed
            && let Some(ref code) = account.info.code
            && !code.is_empty()
        {
            if let Some((verified_hash, sim_code)) =
                lookup_cached_sim_bytecode(account.info.code_hash, code)
            {
                delta.insert_contract(verified_hash, sim_code);
            } else {
                let raw = code.original_bytes();
                let hash = keccak256(&raw);
                let sim_code = SimBytecode::from_stored(raw);
                sim_code.seed_verified_hash(hash);
                delta.insert_contract(hash, sim_code);
            }
        }

        let sim_info = SimAccountInfo::new(
            account.info.balance,
            account.info.nonce,
            account.info.code_hash,
            None,
        );
        delta.record_account_transition(address, original_balance, Some(sim_info), lifecycle);

        if is_created {
            delta.wipe_storage(address);
        }
        for (&slot, storage_slot) in &account.storage {
            if storage_slot.is_changed() {
                delta.insert_storage(address, slot, storage_slot.present_value);
            }
        }
    }

    delta
}

struct ClassifiedB20Result {
    status: bool,
    is_revert: bool,
    halt_reason: Option<String>,
    gas_used: u64,
    state_gas_spent: u64,
    floor_gas: u64,
    refunded: u64,
    output: Bytes,
    created_address: Option<Address>,
    logs: Vec<Log>,
}

fn classify_b20_exec_result(
    exec_result: ExecutionResult<BaseHaltReason>,
) -> Result<ClassifiedB20Result, SimError> {
    if matches!(
        exec_result,
        ExecutionResult::Halt {
            reason: BaseHaltReason::Base(HaltReason::OutOfGas(OutOfGasError::MemoryLimit)),
            ..
        }
    ) {
        return Err(SimError::ResourceBudgetExceeded);
    }

    let gas = *exec_result.gas();
    let gas_used = gas.tx_gas_used();
    let state_gas_spent = gas.state_gas_spent_final();
    let floor_gas = gas.floor_gas();
    let refunded = gas.final_refunded();
    let (status, is_revert, halt_reason, output, created_address, logs) = match exec_result {
        ExecutionResult::Success { logs, output, .. } => {
            let (out_bytes, created) = match output {
                Output::Call(bytes) => (bytes, None),
                Output::Create(bytes, addr) => (bytes, addr),
            };
            (true, false, None, out_bytes, created, logs)
        }
        ExecutionResult::Revert { output, .. } => (false, true, None, output, None, Vec::new()),
        ExecutionResult::Halt { reason, .. } => (
            false,
            false,
            Some(format!("{reason:?}")),
            Bytes::new(),
            None,
            Vec::new(),
        ),
    };
    Ok(ClassifiedB20Result {
        status,
        is_revert,
        halt_reason,
        gas_used,
        state_gas_spent,
        floor_gas,
        refunded,
        output,
        created_address,
        logs,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "private helper consolidates identical post-execution extraction for B20 and deposit paths"
)]
fn finalize_b20_outcome<D: SimStateRead>(
    evm: &mut PooledB20Evm<'_, D, B20RevmInspector>,
    classified: ClassifiedB20Result,
    access_list_mode: AccessListMode,
    caller: Address,
    kind: TxKind,
    beneficiary: Address,
    l1_fee_wei: U256,
    operator_fee_wei: U256,
) -> B20FallbackTxOutcome {
    let (
        access_list,
        state_delta,
        diff_summary,
        call_frames,
        selfdestructs,
        safe_module_failures,
        erc20_false_returns,
    ) = if let Some((state, insp)) = evm.state_and_inspector_mut() {
        let access_list = if matches!(access_list_mode, AccessListMode::Enabled) {
            let to_addr = match kind {
                TxKind::Call(addr) => Some(addr),
                TxKind::Create => None,
            };
            build_access_list(
                state,
                &insp.accessed_addresses,
                caller,
                to_addr,
                beneficiary,
            )
        } else {
            AccessList::default()
        };
        let state_delta = revm_state_to_cow_delta(state, DeltaCodeCapture::ChangedOrCreatedOnly);
        let diff_summary = state_delta.diff_summary();
        (
            access_list,
            state_delta,
            diff_summary,
            core::mem::take(&mut insp.frames),
            core::mem::take(&mut insp.selfdestructs),
            core::mem::take(&mut insp.safe_module_failures),
            core::mem::take(&mut insp.erc20_false_returns),
        )
    } else {
        (
            AccessList::default(),
            CoWStateDelta::new(),
            StateDiffSummary::default(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
    };

    B20FallbackTxOutcome {
        status: classified.status,
        is_revert: classified.is_revert,
        halt_reason: classified.halt_reason,
        gas_used: classified.gas_used,
        state_gas_spent: classified.state_gas_spent,
        floor_gas: classified.floor_gas,
        refunded: classified.refunded,
        output: classified.output,
        created_address: classified.created_address,
        logs: classified.logs,
        call_frames,
        selfdestructs,
        safe_module_failures,
        erc20_false_returns,
        access_list,
        l1_fee_wei,
        operator_fee_wei,
        state_delta,
        diff_summary,
    }
}

/// Executes a single Base Beryl/Cobalt/Denim transaction through the quarantined
/// `BaseEvmFactory::new(None)` engine (`base-common-evm@990694f`), preserving exact
/// `base-anvil v1.5.1` gas, return-data, and state-diff parity while adapting cleanly between
/// [`SimStateRead`] and [`CoWStateDelta`].
///
/// # Errors
///
/// Returns [`SimError::ResourceBudgetExceeded`] on `max_call_frames` or `memory_limit` exhaustion,
/// recovers the exact database [`SimError`] (`MissingWitness`/`RpcUnavailable`/`ReorgDetected`),
/// or returns [`SimError::InvalidTxEnv`] / [`SimError::EvmExecutionError`].
pub(crate) fn execute_base_b20_fallback_tx<D: SimStateRead>(
    ctx: &BaseSimContext,
    db: &D,
    req: B20FallbackTxRequest,
) -> Result<B20FallbackTxOutcome, SimError> {
    if req.tx_type == 3 {
        return Err(SimError::InvalidTxEnv(format!(
            "EIP-4844 blob transactions (type 3) are unsupported on {}",
            ctx.header.chain
        )));
    }
    let spec_id = BaseSpecId::new(ctx.upgrade.to_base_upgrade());
    let env = build_revm_base_env(ctx, RevmBaseFeeMode::Active, req.memory_limit_bytes);
    let bridge = RevmStateReadBridge::new(db);
    let inspector = B20RevmInspector::new(req.max_call_frames, req.access_list_mode);
    let mut evm = PooledB20Evm::acquire(bridge, env, inspector);

    if let BaseL1FeeConfig::Explicit(ref l1_info) = ctx.l1_fee_config {
        evm.set_chain(l1_block_info_to_revm(l1_info));
    }

    let mut tx_env = TxEnv {
        tx_type: req.tx_type,
        caller: req.caller,
        gas_limit: req.gas_limit,
        gas_price: req.gas_price,
        kind: req.kind,
        value: req.value,
        data: req.data,
        nonce: req.nonce,
        chain_id: req.chain_id,
        access_list: req.access_list,
        gas_priority_fee: req.max_priority_fee_per_gas,
        blob_hashes: Vec::new(),
        max_fee_per_blob_gas: 0,
        authorization_list: Vec::new(),
    };
    if !req.authorization_list.is_empty() {
        tx_env.set_signed_authorization(req.authorization_list);
    }

    let enveloped_tx = req.enveloped_tx;
    let mut base_tx = BaseTransaction::new(tx_env);
    base_tx.enveloped_tx = Some(Bytes::clone(&enveloped_tx));
    base_tx.enveloped_tx_fastlz_size = req.fastlz_size;

    let exec_result = evm.transact_in_place(base_tx).map_err(|err| match err {
        EVMError::Database(RevmSimError(sim_err)) => sim_err,
        EVMError::Transaction(tx_err) => {
            SimError::InvalidTxEnv(format!("Base B20 transaction validation failed: {tx_err}"))
        }
        other => SimError::EvmExecutionError(format!("Base B20 execution failed: {other}")),
    })?;

    if evm.inspector().is_some_and(|insp| insp.budget_exceeded) {
        return Err(SimError::ResourceBudgetExceeded);
    }

    let classified = classify_b20_exec_result(exec_result)?;

    let (l1_fee_wei, operator_fee_wei) =
        evm.chain_mut().map_or((U256::ZERO, U256::ZERO), |l1_info| {
            let l1_fee = l1_info.calculate_tx_l1_cost_with_fastlz_size(
                &enveloped_tx,
                req.fastlz_size,
                spec_id,
            );
            let op_fee = if spec_id.is_enabled_in(base_common_genesis::BaseUpgrade::Isthmus) {
                l1_info.operator_fee_charge(&enveloped_tx, U256::from(classified.gas_used), spec_id)
            } else {
                U256::ZERO
            };
            (l1_fee, op_fee)
        });

    Ok(finalize_b20_outcome(
        &mut evm,
        classified,
        req.access_list_mode,
        req.caller,
        req.kind,
        ctx.beneficiary,
        l1_fee_wei,
        operator_fee_wei,
    ))
}

/// Executes an OP Stack / Base `0x7e` deposit transaction through Base's consensus REVM deposit
/// handler (`BaseEvmFactory::new(None)`), preserving real block `BASEFEE`, `is_system_transaction`,
/// Azul gas-cap exemption, pre-execution balance minting, nonce bumping, failed-deposit mint +
/// nonce settlement, and Base B20 / native precompile support.
///
/// # Errors
///
/// Returns [`SimError::ResourceBudgetExceeded`] on `max_call_frames` or `memory_limit` exhaustion,
/// recovers the exact database [`SimError`], or returns [`SimError::InvalidTxEnv`] /
/// [`SimError::EvmExecutionError`].
#[expect(
    clippy::too_many_arguments,
    reason = "crate-private deposit execution adapter avoids intermediate allocation structs"
)]
pub(crate) fn execute_base_deposit_tx<D: SimStateRead>(
    ctx: &BaseSimContext,
    db: &D,
    deposit: &TxDeposit,
    caller: Address,
    raw_tx: Bytes,
    access_list_mode: AccessListMode,
    max_call_frames: usize,
    memory_limit_bytes: u64,
) -> Result<B20FallbackTxOutcome, SimError> {
    let env = build_revm_base_env(ctx, RevmBaseFeeMode::Active, memory_limit_bytes);
    let bridge = RevmStateReadBridge::new(db);
    let inspector = B20RevmInspector::new(max_call_frames, access_list_mode);
    let mut evm = PooledB20Evm::acquire(bridge, env, inspector);

    if let BaseL1FeeConfig::Explicit(ref l1_info) = ctx.l1_fee_config {
        evm.set_chain(l1_block_info_to_revm(l1_info));
    }

    let base_tx = BaseTransaction::from_encoded_tx(deposit, caller, raw_tx);
    let exec_result = evm.transact_in_place(base_tx).map_err(|err| match err {
        EVMError::Database(RevmSimError(sim_err)) => sim_err,
        EVMError::Transaction(tx_err) => SimError::InvalidTxEnv(format!(
            "OP deposit transaction validation failed: {tx_err}"
        )),
        other => SimError::EvmExecutionError(format!("OP deposit execution failed: {other}")),
    })?;

    if evm.inspector().is_some_and(|insp| insp.budget_exceeded) {
        return Err(SimError::ResourceBudgetExceeded);
    }

    let classified = classify_b20_exec_result(exec_result)?;
    Ok(finalize_b20_outcome(
        &mut evm,
        classified,
        access_list_mode,
        caller,
        deposit.to,
        ctx.beneficiary,
        U256::ZERO,
        U256::ZERO,
    ))
}

/// Captures `revm::DatabaseCommit` writes produced by Base fork-transition helpers (e.g. Canyon
/// `Create2Deployer`) into a [`CoWStateDelta`].
struct ForkTransitionCaptureDb<'a, D: SimStateRead> {
    bridge: RevmStateReadBridge<'a, D>,
    delta: CoWStateDelta,
}

impl<D: SimStateRead> core::fmt::Debug for ForkTransitionCaptureDb<'_, D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ForkTransitionCaptureDb")
            .field("bridge", &self.bridge)
            .finish_non_exhaustive()
    }
}

impl<D: SimStateRead> RevmDatabase for ForkTransitionCaptureDb<'_, D> {
    type Error = RevmSimError;

    fn basic(&mut self, address: Address) -> Result<Option<RevmAccountInfo>, Self::Error> {
        match self.bridge.basic_ref(address) {
            Ok(val) => Ok(val),
            Err(RevmSimError(SimError::MissingWitness { .. })) => Ok(None),
            Err(other) => Err(other),
        }
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<RevmBytecode, Self::Error> {
        self.bridge.code_by_hash_ref(code_hash)
    }

    fn storage(&mut self, address: Address, index: U256) -> Result<U256, Self::Error> {
        match self.bridge.storage_ref(address, index) {
            Ok(val) => Ok(val),
            Err(RevmSimError(SimError::MissingWitness { .. })) => Ok(U256::ZERO),
            Err(other) => Err(other),
        }
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, Self::Error> {
        self.bridge.block_hash_ref(number)
    }
}

impl<D: SimStateRead> RevmDatabaseCommit for ForkTransitionCaptureDb<'_, D> {
    fn commit(&mut self, changes: EvmState) {
        let converted = revm_state_to_cow_delta(&changes, DeltaCodeCapture::IncludeUnchanged);
        self.delta.merge_owned(converted);
    }
}

static BASE_TIME_IMPL_CACHE: OnceLock<(B256, SimBytecode)> = OnceLock::new();

/// Computes OP Stack / Base block-start irregular fork transitions (Canyon `Create2Deployer`
/// force-deployment and Denim `BaseTime` predeploy installation) as a [`CoWStateDelta`].
///
/// Idempotent across Flashblocks `0..10`: once installed, subsequent calls return an empty delta.
pub(crate) fn compute_op_base_fork_transition_delta<D: SimStateRead>(
    ctx: &BaseSimContext,
    db: &D,
) -> Result<CoWStateDelta, SimError> {
    let mut delta = CoWStateDelta::new();

    // 1. Canyon irregular Create2Deployer force-deployment at activation boundary.
    if ctx.upgrade == BaseUpgradeId::Canyon && ctx.is_base_mainnet() {
        let mut capture = ForkTransitionCaptureDb {
            bridge: RevmStateReadBridge::new(db),
            delta: CoWStateDelta::new(),
        };
        ensure_create2_deployer(ChainUpgrades::mainnet(), ctx.timestamp, &mut capture)
            .map_err(|RevmSimError(err)| err)?;
        delta.merge_owned(capture.delta);
    }

    // 2. Base Denim `BaseTime` predeploy installation (`Predeploys::BASE_TIME`).
    if ctx.is_base_mainnet() && ctx.upgrade.is_enabled_in(BaseUpgradeId::Denim) {
        let current_impl = match db.storage_at(Predeploys::BASE_TIME, BaseTime::IMPLEMENTATION_SLOT)
        {
            Ok(slot) => slot,
            Err(SimError::MissingWitness { .. }) => return Ok(delta),
            Err(err) => return Err(err),
        };
        if current_impl == U256::ZERO {
            let proxy_info = match db.basic_account(Predeploys::BASE_TIME) {
                Ok(Some(info)) => info,
                Ok(None) | Err(SimError::MissingWitness { .. }) => return Ok(delta),
                Err(err) => return Err(err),
            };
            if proxy_info.is_empty_code_hash() {
                return Err(SimError::EvmExecutionError(
                    "BaseTime activation requires existing proxy code".to_owned(),
                ));
            }
            let current_admin = db.storage_at(Predeploys::BASE_TIME, BaseTime::ADMIN_SLOT)?;
            let expected_admin = U256::from_be_slice(Predeploys::PROXY_ADMIN.as_slice());
            if current_admin != expected_admin {
                return Err(SimError::EvmExecutionError(format!(
                    "BaseTime activation requires canonical proxy admin, found {current_admin:#x}"
                )));
            }
            let existing_impl = match db.basic_account(BaseTime::IMPLEMENTATION_ADDRESS) {
                Ok(Some(info)) => info,
                Ok(None) | Err(SimError::MissingWitness { .. }) => SimAccountInfo::empty(),
                Err(err) => return Err(err),
            };
            let &(impl_hash, ref impl_code) = BASE_TIME_IMPL_CACHE.get_or_init(|| {
                let impl_bytes = BaseTime::implementation_bytecode();
                let impl_hash = keccak256(&impl_bytes);
                let impl_code = SimBytecode::from_stored(impl_bytes);
                impl_code.seed_verified_hash(impl_hash);
                (impl_hash, impl_code)
            });
            delta.insert_contract(impl_hash, impl_code.share());
            delta.insert_account(
                BaseTime::IMPLEMENTATION_ADDRESS,
                SimAccountInfo::new(existing_impl.balance, existing_impl.nonce, impl_hash, None),
            );
            delta.insert_account(Predeploys::BASE_TIME, proxy_info.without_code());
            delta.insert_storage(
                Predeploys::BASE_TIME,
                BaseTime::IMPLEMENTATION_SLOT,
                U256::from_be_slice(BaseTime::IMPLEMENTATION_ADDRESS.as_slice()),
            );
        }
    }

    Ok(delta)
}

/// Executes a read-only static view call against a Base B20 token or native registry precompile
/// through the quarantined `BaseEvmFactory::new(None)` engine using zero-fee view semantics
/// (zero block base fee, zero L1/operator fees, zero gas price, actual caller nonce from DB,
/// zero state mutations persisted).
///
/// # Errors
///
/// Returns [`SimError::ResourceBudgetExceeded`] on memory-limit OOG, the underlying database
/// [`SimError`], or [`SimError::EvmExecutionError`] if the view call reverts, halts, or fails.
#[expect(
    clippy::fn_params_excessive_bools,
    clippy::too_many_arguments,
    reason = "pub(crate) helper synced with replay.rs; fund_ephemeral_caller toggles synthetic view caller lookup"
)]
pub(crate) fn execute_base_b20_fallback_view<D: SimStateRead>(
    ctx: &BaseSimContext,
    db: &D,
    caller: Address,
    to: Address,
    calldata: Bytes,
    gas_limit: u64,
    memory_limit_bytes: u64,
    fund_ephemeral_caller: bool,
) -> Result<B20FallbackViewOutput, SimError> {
    let caller_nonce = if fund_ephemeral_caller {
        0
    } else {
        db.basic_account(caller)?.map_or(0, |acc| acc.nonce)
    };
    let env = build_revm_base_env(ctx, RevmBaseFeeMode::Zero, memory_limit_bytes);
    let bridge = if fund_ephemeral_caller {
        RevmStateReadBridge::with_ephemeral_caller(
            db,
            caller,
            U256::from(10_000_000_000_000_000_000u128),
        )
    } else {
        RevmStateReadBridge::new(db)
    };

    let mut evm = PooledB20Evm::acquire(bridge, env, B20MemoryLimitInspector::default());
    // Zero-fee view semantics: skip L1 DA and operator fee charges without touching global
    // REVM safety check toggles (`TM-22`).
    evm.set_chain(zero_l1_block_info(ctx.block_number));

    let chain_id = ctx.header.chain.chain_id().0;
    let tx_env = TxEnv {
        tx_type: 2,
        caller,
        gas_limit,
        gas_price: 0,
        kind: TxKind::Call(to),
        value: U256::ZERO,
        data: calldata,
        nonce: caller_nonce,
        chain_id: Some(chain_id),
        access_list: AccessList::default(),
        gas_priority_fee: Some(0),
        blob_hashes: Vec::new(),
        max_fee_per_blob_gas: 0,
        authorization_list: Vec::new(),
    };

    let mut base_tx = BaseTransaction::new(tx_env);
    // Zero-fee view semantics: `zero_l1_block_info` pre-seeds `tx_l1_cost = Some(U256::ZERO)`
    // and zero operator-fee scalars, so `BaseHandler` only checks `enveloped_tx.is_some()` and
    // non-deposit type (`!= 0x7e`) without RLP-encoding or FastLZ-compressing `calldata`.
    base_tx.enveloped_tx = Some(Bytes::from_static(&[0x02]));

    let exec_result = evm.transact_in_place(base_tx).map_err(|err| match err {
        EVMError::Database(RevmSimError(sim_err)) => sim_err,
        other => SimError::EvmExecutionError(format!("Base B20 view call failed: {other}")),
    })?;

    if evm
        .inspector()
        .is_some_and(|insp| insp.memory_limit_exceeded)
    {
        return Err(SimError::ResourceBudgetExceeded);
    }

    let gas_used = exec_result.gas().tx_gas_used();
    match exec_result {
        ExecutionResult::Success { output, .. } => match output {
            Output::Call(bytes) | Output::Create(bytes, _) => Ok(B20FallbackViewOutput {
                output: bytes,
                gas_used,
            }),
        },
        ExecutionResult::Revert { output, .. } => Err(SimError::EvmExecutionError(format!(
            "Base B20 view call reverted: 0x{}",
            hex::encode(&output)
        ))),
        ExecutionResult::Halt { reason, .. } => {
            if matches!(
                reason,
                BaseHaltReason::Base(HaltReason::OutOfGas(OutOfGasError::MemoryLimit))
            ) {
                Err(SimError::ResourceBudgetExceeded)
            } else {
                Err(SimError::EvmExecutionError(format!(
                    "Base B20 view call halted: {reason:?}"
                )))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use base_common_chains::ChainConfig;

    use super::*;

    #[test]
    fn b20_detector_is_crisp_and_upgrade_gated() {
        let standard_router = address!("0x1111111111111111111111111111111111111111");
        let b20_asset = address!("0xb20000000000000000000000aabbccddeeff0011");
        let b20_stable = address!("0xb20000000000000000000100aabbccddeeff0011");
        let b20_bad_variant = address!("0xb20000000000000000000200aabbccddeeff0011");

        assert!(is_b20_token_address(b20_asset));
        assert!(is_b20_token_address(b20_stable));
        assert!(!is_b20_token_address(b20_bad_variant));
        assert!(!is_b20_token_address(standard_router));

        // Pre-Beryl never triggers fallback.
        assert!(!requires_base_b20_fallback(
            BaseUpgradeId::Azul,
            BASE_B20_FACTORY,
            Some(&BASE_NATIVE_PRECOMPILE_CODE),
            &[b20_asset]
        ));

        // Standard DeFi call on Denim runs natively on evm2.
        assert!(!requires_base_b20_fallback(
            BaseUpgradeId::Denim,
            standard_router,
            Some(&[0x60, 0x80, 0x60, 0x40, 0x52]),
            &[standard_router]
        ));

        // Direct factory / registry / B20 token / [0xef] code triggers fallback.
        assert!(requires_base_b20_fallback(
            BaseUpgradeId::Beryl,
            BASE_B20_FACTORY,
            None,
            &[]
        ));
        assert!(requires_base_b20_fallback(
            BaseUpgradeId::Beryl,
            standard_router,
            Some(&BASE_NATIVE_PRECOMPILE_CODE),
            &[]
        ));
        assert!(requires_base_b20_fallback(
            BaseUpgradeId::Cobalt,
            BASE_TX_CONTEXT,
            None,
            &[]
        ));
        assert!(!requires_base_b20_fallback(
            BaseUpgradeId::Beryl,
            BASE_TX_CONTEXT,
            None,
            &[]
        ));
        assert!(requires_base_b20_fallback(
            BaseUpgradeId::Denim,
            standard_router,
            None,
            &[b20_stable]
        ));
    }

    #[test]
    fn quarantined_factory_omits_static_activation_admin_matching_default() {
        assert_eq!(BaseEvmFactory::new(None).activation_admin_address(), None);
        assert_eq!(
            BaseEvmFactory::new(None).activation_admin_address(),
            BaseEvmFactory::default().activation_admin_address()
        );
        assert!(ChainConfig::beryl_activation_admin_address_by_chain_id(8453).is_some());
    }

    fn base_denim_ctx(base_fee: u64, l1_cfg: BaseL1FeeConfig) -> BaseSimContext {
        let hdr = hpm_rpc::SnapshotHeader {
            chain: hpm_domain::Chain::Base,
            block_number: 64_000_000,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0xBB),
            state_root: B256::repeat_byte(0xCC),
            timestamp: crate::chain_rules::BASE_DENIM_TIMESTAMP + 3_600,
            base_fee_per_gas: u128::from(base_fee),
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x22)),
        };
        BaseSimContext::from_header(
            hdr,
            crate::chain_rules::SimulationBlockMode::HistoricalReplay,
            address!("0x3000000000000000000000000000000000000003"),
            l1_cfg,
        )
        .expect("base denim ctx")
        .with_prevrandao(B256::repeat_byte(0x22))
    }

    #[test]
    fn b20_fallback_honors_per_tx_memory_limit_bytes() {
        use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        let ctx = base_denim_ctx(
            10,
            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(64_000_000)),
        );
        let sender = address!("0x1000000000000000000000000000000000000001");
        let target = address!("0x5000000000000000000000000000000000000005");
        // MSTORE(0x2000, 1); STOP -> expands memory to > 8 KiB.
        let mem_code = [0x60u8, 0x01, 0x61, 0x20, 0x00, 0x52, 0x00];

        let mut snap = OfflineWitnessSnapshot::pinned_to(ctx.header);
        snap.insert_eoa(sender, U256::from(10_000_000_000_000_000u128), 0);
        snap.insert_empty_account(ctx.beneficiary);
        snap.insert_contract(target, &mem_code, U256::ZERO, 1);
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

        let mk_req = |memory_limit_bytes: u64| B20FallbackTxRequest {
            tx_type: 2,
            chain_id: Some(8453),
            caller: sender,
            kind: TxKind::Call(target),
            data: Bytes::new(),
            value: U256::ZERO,
            nonce: 0,
            gas_limit: 500_000,
            gas_price: 100,
            max_priority_fee_per_gas: Some(1),
            access_list: AccessList::default(),
            authorization_list: Vec::new(),
            enveloped_tx: Bytes::from_static(&[0x02, 0xc0]),
            fastlz_size: None,
            access_list_mode: AccessListMode::Disabled,
            max_call_frames: 64,
            memory_limit_bytes,
        };

        // Context default is 64 MiB, but per-tx limit is 4 KiB -> must fail with ResourceBudgetExceeded.
        let err = execute_base_b20_fallback_tx(&ctx, &db, mk_req(4_096))
            .expect_err("per-tx 4 KiB memory limit must trigger ResourceBudgetExceeded");
        assert_eq!(err, SimError::ResourceBudgetExceeded);

        // With 64 KiB per-tx limit, the same tx succeeds.
        let ok = execute_base_b20_fallback_tx(&ctx, &db, mk_req(65_536))
            .expect("64 KiB memory limit must allow 8 KiB allocation");
        assert!(ok.status);
    }

    #[test]
    fn b20_fallback_view_uses_actual_caller_nonce_and_zero_fee_semantics() {
        use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        // Positive base_fee AND realistic non-zero L1/operator fees; caller has 0 ETH balance and nonce = 7!
        let ctx = base_denim_ctx(
            1_000_000_000,
            BaseL1FeeConfig::realistic_offline_post_jovian(64_000_000),
        );
        let unfunded_caller = address!("0x1000000000000000000000000000000000000099");
        let mut snap = OfflineWitnessSnapshot::pinned_to(ctx.header);
        snap.insert_eoa(unfunded_caller, U256::ZERO, 7);
        snap.insert_contract(
            BASE_ACTIVATION_REGISTRY,
            &BASE_NATIVE_PRECOMPILE_CODE,
            U256::ZERO,
            1,
        );
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

        // `isActivated(bytes32)` selector = keccak256("isActivated(bytes32)")[..4]
        let selector = keccak256(b"isActivated(bytes32)");
        let mut calldata = Vec::with_capacity(36);
        calldata.extend_from_slice(&selector.0[..4]);
        calldata.extend_from_slice(&[0u8; 32]);

        let view = execute_base_b20_fallback_view(
            &ctx,
            &db,
            unfunded_caller,
            BASE_ACTIVATION_REGISTRY,
            Bytes::from(calldata),
            2_000_000,
            0,
            false,
        )
        .expect("B20 view must succeed for unfunded caller with nonzero nonce");
        assert_eq!(view.output.len(), 32);
        assert!(
            view.gas_used > 0,
            "B20 view must preserve non-zero gas_used telemetry"
        );
    }

    #[test]
    fn b20_fallback_access_list_keeps_storage_keys_on_warm_addresses_and_drops_bare_entries() {
        use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        let ctx = base_denim_ctx(
            10,
            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(64_000_000)),
        );
        let sender = address!("0x1000000000000000000000000000000000000001");
        let target = address!("0x5000000000000000000000000000000000000005");
        let slot_read = U256::from(3u64);
        let slot_write = U256::from(7u64);
        // SLOAD(3), POP, PUSH1 99, PUSH1 7, SSTORE, STOP
        let code = [0x60u8, 0x03, 0x54, 0x50, 0x60, 0x63, 0x60, 0x07, 0x55, 0x00];

        let mut snap = OfflineWitnessSnapshot::pinned_to(ctx.header);
        snap.insert_eoa(sender, U256::from(10_000_000_000_000_000u128), 0);
        snap.insert_empty_account(ctx.beneficiary);
        snap.insert_contract(target, &code, U256::ZERO, 1);
        snap.insert_storage(target, slot_read, U256::from(11u64));
        snap.insert_storage(target, slot_write, U256::ZERO);
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

        let out = execute_base_b20_fallback_tx(
            &ctx,
            &db,
            B20FallbackTxRequest {
                tx_type: 2,
                chain_id: Some(8453),
                caller: sender,
                kind: TxKind::Call(target),
                data: Bytes::new(),
                value: U256::ZERO,
                nonce: 0,
                gas_limit: 200_000,
                gas_price: 100,
                max_priority_fee_per_gas: Some(1),
                access_list: AccessList::default(),
                authorization_list: Vec::new(),
                enveloped_tx: Bytes::from_static(&[0x02, 0xc0]),
                fastlz_size: None,
                access_list_mode: AccessListMode::Enabled,
                max_call_frames: 64,
                memory_limit_bytes: 0,
            },
        )
        .expect("b20 fallback tx succeeds");
        assert!(out.status);

        let target_item = out
            .access_list
            .0
            .iter()
            .find(|item| item.address == target)
            .expect("warm target with accessed storage keys must be kept in access list");
        assert!(target_item.storage_keys.contains(&B256::from(slot_read)));
        assert!(target_item.storage_keys.contains(&B256::from(slot_write)));
        assert!(
            !out.access_list.0.iter().any(|item| item.address == sender),
            "bare warm caller without storage keys must be suppressed"
        );
        assert!(
            !out.access_list
                .0
                .iter()
                .any(|item| item.address == ctx.beneficiary),
            "bare warm beneficiary without storage keys must be suppressed"
        );
    }

    #[test]
    fn b20_fallback_preserves_floor_gas_and_refunded_telemetry() {
        use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        let ctx = base_denim_ctx(
            10,
            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(64_000_000)),
        );
        let sender = address!("0x1000000000000000000000000000000000000001");
        let target = address!("0x5000000000000000000000000000000000000005");
        // SSTORE(0, 0); STOP -> clears a non-zero slot, earning an EIP-3529 gas refund.
        let clear_code = [0x60u8, 0x00, 0x60, 0x00, 0x55, 0x00];

        let mut snap = OfflineWitnessSnapshot::pinned_to(ctx.header);
        snap.insert_eoa(sender, U256::from(10_000_000_000_000_000u128), 0);
        snap.insert_empty_account(ctx.beneficiary);
        snap.insert_contract(target, &clear_code, U256::ZERO, 1);
        snap.insert_storage(target, U256::ZERO, U256::from(42u64));
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

        // 1. Short calldata -> clearing storage yields positive `refunded` and positive EIP-7623 `floor_gas`.
        let out_refund = execute_base_b20_fallback_tx(
            &ctx,
            &db,
            B20FallbackTxRequest {
                tx_type: 2,
                chain_id: Some(8453),
                caller: sender,
                kind: TxKind::Call(target),
                data: Bytes::new(),
                value: U256::ZERO,
                nonce: 0,
                gas_limit: 200_000,
                gas_price: 100,
                max_priority_fee_per_gas: Some(1),
                access_list: AccessList::default(),
                authorization_list: Vec::new(),
                enveloped_tx: Bytes::from_static(&[0x02, 0xc0]),
                fastlz_size: None,
                access_list_mode: AccessListMode::Disabled,
                max_call_frames: 64,
                memory_limit_bytes: 0,
            },
        )
        .expect("slot clear succeeds");
        assert!(out_refund.status);
        assert!(out_refund.refunded > 0, "refunded must be preserved");
        assert!(
            out_refund.floor_gas >= 21_000,
            "EIP-7623 floor_gas must be preserved"
        );

        // 2. Large non-zero calldata -> EIP-7623 calldata floor binds (`floor_gas > 21_000`).
        let big_data = Bytes::from(vec![0xaa; 512]);
        let out_floor = execute_base_b20_fallback_tx(
            &ctx,
            &db,
            B20FallbackTxRequest {
                tx_type: 2,
                chain_id: Some(8453),
                caller: sender,
                kind: TxKind::Call(target),
                data: big_data,
                value: U256::ZERO,
                nonce: 0,
                gas_limit: 500_000,
                gas_price: 100,
                max_priority_fee_per_gas: Some(1),
                access_list: AccessList::default(),
                authorization_list: Vec::new(),
                enveloped_tx: Bytes::from_static(&[0x02, 0xc0]),
                fastlz_size: None,
                access_list_mode: AccessListMode::Disabled,
                max_call_frames: 64,
                memory_limit_bytes: 0,
            },
        )
        .expect("large calldata succeeds");
        assert!(out_floor.status);
        assert!(
            out_floor.floor_gas > 40_000,
            "large calldata must produce non-trivial EIP-7623 floor_gas"
        );
        assert!(out_floor.gas_used >= out_floor.floor_gas);
    }

    /// Reference unpooled execution helper using fresh `BaseEvmFactory::new(None)` directly for
    /// bit-exact differential parity verification against `PooledB20Evm`.
    fn run_unpooled_b20_tx<D: SimStateRead>(
        ctx: &BaseSimContext,
        db: &D,
        req: B20FallbackTxRequest,
    ) -> Result<B20FallbackTxOutcome, SimError> {
        let spec_id = BaseSpecId::new(ctx.upgrade.to_base_upgrade());
        let env = build_revm_base_env(ctx, RevmBaseFeeMode::Active, req.memory_limit_bytes);
        let bridge = RevmStateReadBridge::new(db);
        let inspector = B20RevmInspector::new(req.max_call_frames, req.access_list_mode);
        let mut evm = BaseEvmFactory::new(None).create_evm_with_inspector(bridge, env, inspector);

        if let BaseL1FeeConfig::Explicit(ref l1_info) = ctx.l1_fee_config {
            evm.ctx_mut().chain = l1_block_info_to_revm(l1_info);
        }

        let mut tx_env = TxEnv {
            tx_type: req.tx_type,
            caller: req.caller,
            gas_limit: req.gas_limit,
            gas_price: req.gas_price,
            kind: req.kind,
            value: req.value,
            data: req.data,
            nonce: req.nonce,
            chain_id: req.chain_id,
            access_list: req.access_list,
            gas_priority_fee: req.max_priority_fee_per_gas,
            blob_hashes: Vec::new(),
            max_fee_per_blob_gas: 0,
            authorization_list: Vec::new(),
        };
        if !req.authorization_list.is_empty() {
            tx_env.set_signed_authorization(req.authorization_list);
        }

        let enveloped_tx = req.enveloped_tx;
        let mut base_tx = BaseTransaction::new(tx_env);
        base_tx.enveloped_tx = Some(Bytes::clone(&enveloped_tx));
        base_tx.enveloped_tx_fastlz_size = req.fastlz_size;

        let result_and_state = evm.transact(base_tx).map_err(|err| match err {
            EVMError::Database(RevmSimError(sim_err)) => sim_err,
            EVMError::Transaction(tx_err) => {
                SimError::InvalidTxEnv(format!("Base B20 transaction validation failed: {tx_err}"))
            }
            other => SimError::EvmExecutionError(format!("Base B20 execution failed: {other}")),
        })?;
        if evm.inspector().budget_exceeded {
            return Err(SimError::ResourceBudgetExceeded);
        }

        let classified = classify_b20_exec_result(result_and_state.result)?;
        let state = result_and_state.state;
        let l1_info = &mut evm.ctx_mut().chain;
        let l1_fee_wei =
            l1_info.calculate_tx_l1_cost_with_fastlz_size(&enveloped_tx, req.fastlz_size, spec_id);
        let operator_fee_wei = if spec_id.is_enabled_in(base_common_genesis::BaseUpgrade::Isthmus) {
            l1_info.operator_fee_charge(&enveloped_tx, U256::from(classified.gas_used), spec_id)
        } else {
            U256::ZERO
        };
        let access_list = if matches!(req.access_list_mode, AccessListMode::Enabled) {
            let to_addr = match req.kind {
                TxKind::Call(addr) => Some(addr),
                TxKind::Create => None,
            };
            build_access_list(
                &state,
                &evm.inspector().accessed_addresses,
                req.caller,
                to_addr,
                ctx.beneficiary,
            )
        } else {
            AccessList::default()
        };
        let state_delta = revm_state_to_cow_delta(&state, DeltaCodeCapture::ChangedOrCreatedOnly);
        let diff_summary = state_delta.diff_summary();
        let insp = evm.inspector_mut();
        Ok(B20FallbackTxOutcome {
            status: classified.status,
            is_revert: classified.is_revert,
            halt_reason: classified.halt_reason,
            gas_used: classified.gas_used,
            state_gas_spent: classified.state_gas_spent,
            floor_gas: classified.floor_gas,
            refunded: classified.refunded,
            output: classified.output,
            created_address: classified.created_address,
            logs: classified.logs,
            call_frames: core::mem::take(&mut insp.frames),
            selfdestructs: core::mem::take(&mut insp.selfdestructs),
            safe_module_failures: core::mem::take(&mut insp.safe_module_failures),
            erc20_false_returns: core::mem::take(&mut insp.erc20_false_returns),
            access_list,
            l1_fee_wei,
            operator_fee_wei,
            state_delta,
            diff_summary,
        })
    }

    fn base_ctx_at(
        block_number: u64,
        timestamp: u64,
        base_fee: u64,
        beneficiary: Address,
        l1_cfg: BaseL1FeeConfig,
    ) -> BaseSimContext {
        let hdr = hpm_rpc::SnapshotHeader {
            chain: hpm_domain::Chain::Base,
            block_number,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0xBB),
            state_root: B256::repeat_byte(0xCC),
            timestamp,
            base_fee_per_gas: u128::from(base_fee),
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x22)),
        };
        BaseSimContext::from_header(
            hdr,
            crate::chain_rules::SimulationBlockMode::HistoricalReplay,
            beneficiary,
            l1_cfg,
        )
        .expect("base ctx")
        .with_prevrandao(B256::repeat_byte(0x22))
    }

    fn assert_outcomes_bit_exact(pooled: &B20FallbackTxOutcome, reference: &B20FallbackTxOutcome) {
        assert_eq!(pooled.status, reference.status, "status mismatch");
        assert_eq!(pooled.is_revert, reference.is_revert, "is_revert mismatch");
        assert_eq!(
            pooled.halt_reason, reference.halt_reason,
            "halt_reason mismatch"
        );
        assert_eq!(pooled.gas_used, reference.gas_used, "gas_used mismatch");
        assert_eq!(
            pooled.state_gas_spent, reference.state_gas_spent,
            "state_gas_spent mismatch"
        );
        assert_eq!(pooled.floor_gas, reference.floor_gas, "floor_gas mismatch");
        assert_eq!(pooled.refunded, reference.refunded, "refunded mismatch");
        assert_eq!(pooled.output, reference.output, "output mismatch");
        assert_eq!(
            pooled.created_address, reference.created_address,
            "created_address mismatch"
        );
        assert_eq!(pooled.logs, reference.logs, "logs mismatch");
        assert_eq!(
            pooled.call_frames, reference.call_frames,
            "call_frames mismatch"
        );
        assert_eq!(
            pooled.selfdestructs, reference.selfdestructs,
            "selfdestructs mismatch"
        );
        assert_eq!(
            pooled.safe_module_failures, reference.safe_module_failures,
            "safe_module_failures mismatch"
        );
        assert_eq!(
            pooled.erc20_false_returns, reference.erc20_false_returns,
            "erc20_false_returns mismatch"
        );
        assert_eq!(
            pooled.access_list, reference.access_list,
            "access_list mismatch"
        );
        assert_eq!(
            pooled.l1_fee_wei, reference.l1_fee_wei,
            "l1_fee_wei mismatch"
        );
        assert_eq!(
            pooled.operator_fee_wei, reference.operator_fee_wei,
            "operator_fee_wei mismatch"
        );
        assert_eq!(
            pooled.diff_summary, reference.diff_summary,
            "diff_summary mismatch"
        );
    }

    fn build_tstore_revert_halt_probe_db(
        ctx: &BaseSimContext,
        sender_a: Address,
        sender_b: Address,
        step_idx: usize,
        block_num: u64,
        ben: Address,
    ) -> (crate::db::OfflineWitnessDb, [Address; 5]) {
        use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        let tstore_contract = address!("0x5000000000000000000000000000000000000011");
        let tstore_code = [
            0x60u8, 0x00, 0x5c, // TLOAD(0) -> must always be 0
            0x60, 0x00, 0x52, // MSTORE(0, old_val)
            0x61, 0xca, 0xfe, 0x60, 0x00, 0x5d, // TSTORE(0, 0xcafe)
            0x60, 0x07, 0x60, 0x01, 0x55, // SSTORE(1, 7)
            0x60, 0x00, 0x60, 0x02, 0x55, // SSTORE(2, 0) -> refund
            0x60, 0x20, 0x60, 0x00, 0xa0, // LOG0(0, 32)
            0x60, 0x20, 0x60, 0x00, 0xf3, // RETURN(0, 32)
        ];

        let revert_contract = address!("0x5000000000000000000000000000000000000012");
        let revert_code = [
            0x60u8, 0x99, 0x60, 0x00, 0x5d, // TSTORE(0, 0x99)
            0x60, 0x55, 0x60, 0x01, 0x55, // SSTORE(1, 0x55)
            0x60, 0x00, 0x60, 0x00, 0xa0, // LOG0
            0x63, 0xde, 0xad, 0xbe, 0xef, 0x60, 0x00, 0x52, // MSTORE(0, 0xdeadbeef)
            0x60, 0x04, 0x60, 0x1c, 0xfd, // REVERT(28, 4)
        ];

        let halt_contract = address!("0x5000000000000000000000000000000000000013");
        let halt_code = [
            0x60u8, 0x77, 0x60, 0x00, 0x5d, // TSTORE(0, 0x77)
            0x60, 0x88, 0x60, 0x01, 0x55, // SSTORE(1, 0x88)
            0xfe, // INVALID
        ];

        let warm_probe = address!("0x5000000000000000000000000000000000000014");
        let warm_probe_code = [
            0x60u8, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];

        let cobalt_probe = address!("0x5000000000000000000000000000000000000015");
        let mut cobalt_probe_code = vec![0x60u8, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73];
        cobalt_probe_code.extend_from_slice(BASE_TX_CONTEXT.as_slice());
        cobalt_probe_code.extend_from_slice(&[
            0x5a, 0xfa, 0x60, 0x00, 0x52, 0x3d, 0x60, 0x20, 0x52, 0x60, 0x40, 0x60, 0x00, 0xf3,
        ]);

        let mut snap = OfflineWitnessSnapshot::pinned_to(ctx.header);
        snap.insert_eoa(
            sender_a,
            U256::from(10_000_000_000_000_000u128),
            u64::try_from(step_idx).unwrap_or(0),
        );
        snap.insert_eoa(sender_b, U256::from(10_000_000_000_000_000u128), 3);
        snap.insert_empty_account(ben);
        snap.insert_contract(tstore_contract, &tstore_code, U256::ZERO, 1);
        snap.insert_storage(tstore_contract, U256::from(2u64), U256::from(99u64));
        snap.insert_contract(revert_contract, &revert_code, U256::ZERO, 1);
        snap.insert_contract(halt_contract, &halt_code, U256::ZERO, 1);
        snap.insert_contract(warm_probe, &warm_probe_code, U256::ZERO, 1);
        snap.insert_storage(warm_probe, U256::ZERO, U256::from(block_num));
        snap.insert_contract(cobalt_probe, &cobalt_probe_code, U256::ZERO, 1);
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        (
            db,
            [
                revert_contract,
                halt_contract,
                tstore_contract,
                warm_probe,
                cobalt_probe,
            ],
        )
    }

    fn make_test_b20_req(
        caller: Address,
        target: Address,
        nonce: u64,
        access_list_mode: AccessListMode,
    ) -> B20FallbackTxRequest {
        B20FallbackTxRequest {
            tx_type: 2,
            chain_id: Some(8453),
            caller,
            kind: TxKind::Call(target),
            data: Bytes::new(),
            value: U256::ZERO,
            nonce,
            gas_limit: 500_000,
            gas_price: 200,
            max_priority_fee_per_gas: Some(1),
            access_list: AccessList::default(),
            authorization_list: Vec::new(),
            enveloped_tx: Bytes::from_static(&[0x02, 0xc0]),
            fastlz_size: None,
            access_list_mode,
            max_call_frames: 64,
            memory_limit_bytes: 0,
        }
    }

    #[test]
    fn pooled_b20_evm_zero_leakage_across_specs_tstore_reverts_halts_and_errors() {
        use crate::chain_rules::{
            BASE_AZUL_TIMESTAMP, BASE_BERYL_TIMESTAMP, BASE_COBALT_TIMESTAMP, BASE_DENIM_TIMESTAMP,
            BASE_FJORD_TIMESTAMP, BASE_JOVIAN_TIMESTAMP,
        };

        let sender_a = address!("0x1000000000000000000000000000000000000001");
        let sender_b = address!("0x1000000000000000000000000000000000000002");
        let ben_a = address!("0x3000000000000000000000000000000000000003");
        let ben_b = address!("0x3000000000000000000000000000000000000004");

        let spec_schedule = [
            (60_000_000u64, BASE_FJORD_TIMESTAMP + 60, 10u64, ben_a),
            (61_000_000, BASE_JOVIAN_TIMESTAMP + 60, 20, ben_b),
            (62_000_000, BASE_AZUL_TIMESTAMP + 60, 30, ben_a),
            (63_000_000, BASE_BERYL_TIMESTAMP + 60, 40, ben_b),
            (64_000_000, BASE_COBALT_TIMESTAMP + 60, 50, ben_a),
            (65_000_000, BASE_DENIM_TIMESTAMP + 60, 60, ben_b),
            (62_500_000, BASE_AZUL_TIMESTAMP + 120, 15, ben_a),
            (65_100_000, BASE_DENIM_TIMESTAMP + 120, 25, ben_b),
        ];

        for (step_idx, &(block_num, ts, base_fee, ben)) in spec_schedule.iter().enumerate() {
            let ctx = base_ctx_at(
                block_num,
                ts,
                base_fee,
                ben,
                BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(block_num)),
            );
            let (db, [revert_c, halt_c, tstore_c, warm_c, cobalt_c]) =
                build_tstore_revert_halt_probe_db(
                    &ctx, sender_a, sender_b, step_idx, block_num, ben,
                );

            let bad_nonce_req = make_test_b20_req(sender_a, tstore_c, 999, AccessListMode::Enabled);
            let err_pooled = execute_base_b20_fallback_tx(&ctx, &db, bad_nonce_req.clone());
            let err_ref = run_unpooled_b20_tx(&ctx, &db, bad_nonce_req);
            assert!(err_pooled.is_err(), "bad nonce must fail in pooled path");
            assert_eq!(err_pooled.unwrap_err(), err_ref.unwrap_err());

            let step_nonce = u64::try_from(step_idx).unwrap_or(0);
            let cases = [
                (sender_a, step_nonce, revert_c),
                (sender_a, step_nonce, halt_c),
                (sender_a, step_nonce, tstore_c),
                (sender_b, 3, warm_c),
                (sender_b, 3, cobalt_c),
            ];
            for (caller, nonce, target) in cases {
                let req = make_test_b20_req(caller, target, nonce, AccessListMode::Enabled);
                let pooled = execute_base_b20_fallback_tx(&ctx, &db, req.clone())
                    .expect("pooled tx succeeds");
                let reference = run_unpooled_b20_tx(&ctx, &db, req).expect("reference tx succeeds");
                assert_outcomes_bit_exact(&pooled, &reference);
                if target == tstore_c {
                    assert_eq!(
                        pooled.output,
                        Bytes::from([0u8; 32]),
                        "TLOAD(0) must observe 0 on every call (zero transient storage leak)"
                    );
                }
            }
        }
    }

    struct ReentrantOrPanickingDb<'a> {
        ctx: &'a BaseSimContext,
        inner: &'a crate::db::OfflineWitnessDb,
        target: Address,
        caller: Address,
        did_recurse: std::sync::atomic::AtomicBool,
        inner_output: parking_lot::Mutex<Option<Bytes>>,
        should_panic: bool,
    }

    impl SimStateRead for ReentrantOrPanickingDb<'_> {
        fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
            if self.should_panic && address == self.target {
                std::panic::resume_unwind(Box::new("simulated DB panic during B20 execution"));
            }
            if !self.should_panic
                && address == self.target
                && !self
                    .did_recurse
                    .swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                let inner_view = execute_base_b20_fallback_view(
                    self.ctx,
                    self.inner,
                    self.caller,
                    self.target,
                    Bytes::new(),
                    200_000,
                    0,
                    true,
                )?;
                *self.inner_output.lock() = Some(inner_view.output);
            }
            self.inner.basic_account(address)
        }

        fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
            self.inner.code_by_hash(code_hash)
        }

        fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
            self.inner.storage_at(address, slot)
        }

        fn block_hash(&self, block_number: u64) -> Result<B256, SimError> {
            self.inner.block_hash(block_number)
        }
    }

    #[test]
    fn pooled_b20_evm_handles_reentrant_nested_calls_and_panic_unwind_without_poisoning() {
        use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};
        use std::sync::atomic::{AtomicBool, Ordering};

        let ctx = base_denim_ctx(
            10,
            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(64_000_000)),
        );
        let sender = address!("0x1000000000000000000000000000000000000001");
        let target = address!("0x5000000000000000000000000000000000000077");
        let code = [
            0x60u8, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];

        let mut snap = OfflineWitnessSnapshot::pinned_to(ctx.header);
        snap.insert_eoa(sender, U256::from(10_000_000_000_000_000u128), 0);
        snap.insert_empty_account(ctx.beneficiary);
        snap.insert_contract(target, &code, U256::ZERO, 1);
        snap.insert_storage(target, U256::ZERO, U256::from(42u64));
        let base_db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

        let reentrant_db = ReentrantOrPanickingDb {
            ctx: &ctx,
            inner: &base_db,
            target,
            caller: sender,
            did_recurse: AtomicBool::new(false),
            inner_output: parking_lot::Mutex::new(None),
            should_panic: false,
        };
        let req = make_test_b20_req(sender, target, 0, AccessListMode::Disabled);
        let outer = execute_base_b20_fallback_tx(&ctx, &reentrant_db, req.clone())
            .expect("outer tx with nested re-entrant call succeeds");
        assert!(
            reentrant_db.did_recurse.load(Ordering::SeqCst),
            "re-entrant inner call must have executed"
        );
        assert_eq!(
            *reentrant_db.inner_output.lock(),
            Some(Bytes::from(U256::from(42u64).to_be_bytes::<32>())),
            "re-entrant inner view must return exact slot value"
        );
        let reference = run_unpooled_b20_tx(&ctx, &base_db, req.clone()).expect("ref tx");
        assert_outcomes_bit_exact(&outer, &reference);

        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let panicking_db = ReentrantOrPanickingDb {
                ctx: &ctx,
                inner: &base_db,
                target,
                caller: sender,
                did_recurse: AtomicBool::new(false),
                inner_output: parking_lot::Mutex::new(None),
                should_panic: true,
            };
            let _ = execute_base_b20_fallback_tx(&ctx, &panicking_db, req.clone());
        }));
        assert!(panic_res.is_err(), "simulated DB panic must unwind");

        let after_panic = execute_base_b20_fallback_tx(&ctx, &base_db, req)
            .expect("post-panic tx must succeed cleanly");
        assert_outcomes_bit_exact(&after_panic, &reference);
    }

    struct MissingCodeWitnessDb {
        target: Address,
        warm_hash: B256,
    }

    impl SimStateRead for MissingCodeWitnessDb {
        fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
            if address == self.target {
                return Ok(Some(SimAccountInfo::new(
                    U256::ZERO,
                    1,
                    self.warm_hash,
                    None,
                )));
            }
            Ok(None)
        }

        fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
            Err(SimError::MissingWitness {
                key: format!("code:{code_hash}"),
            })
        }

        fn storage_at(&self, _address: Address, _slot: U256) -> Result<U256, SimError> {
            Ok(U256::ZERO)
        }

        fn block_hash(&self, _block_number: u64) -> Result<B256, SimError> {
            Ok(B256::ZERO)
        }
    }

    struct ForgedCodeWitnessDb {
        target: Address,
        claimed_hash: B256,
        forged_code: SimBytecode,
    }

    impl SimStateRead for ForgedCodeWitnessDb {
        fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
            if address == self.target {
                return Ok(Some(SimAccountInfo::new(
                    U256::ZERO,
                    1,
                    self.claimed_hash,
                    None,
                )));
            }
            Ok(None)
        }

        fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
            if code_hash == self.claimed_hash {
                return Ok(self.forged_code.share());
            }
            Ok(SimBytecode::empty())
        }

        fn storage_at(&self, _address: Address, _slot: U256) -> Result<U256, SimError> {
            Ok(U256::ZERO)
        }

        fn block_hash(&self, _block_number: u64) -> Result<B256, SimError> {
            Ok(B256::ZERO)
        }
    }

    #[test]
    fn b20_bytecode_cache_handles_hits_evictions_same_len_variants_forged_hash_and_fail_closed() {
        use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        let ctx = base_denim_ctx(
            10,
            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(64_000_000)),
        );
        let sender = address!("0x1000000000000000000000000000000000000001");
        let mut snap = OfflineWitnessSnapshot::pinned_to(ctx.header);
        snap.insert_eoa(sender, U256::from(10_000_000_000_000_000u128), 0);
        snap.insert_empty_account(ctx.beneficiary);

        let mut contracts = Vec::with_capacity(96);
        for i in 0u8..96u8 {
            let mut addr_bytes = [0u8; 20];
            addr_bytes[0] = 0x5a;
            addr_bytes[19] = i;
            let addr = Address::from(addr_bytes);
            let code = [0x60u8, i, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
            snap.insert_contract(addr, &code, U256::ZERO, 1);
            contracts.push((addr, i, keccak256(code)));
        }
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

        for _pass in 0..2 {
            for &(addr, expected_val, _) in &contracts {
                let view = execute_base_b20_fallback_view(
                    &ctx,
                    &db,
                    sender,
                    addr,
                    Bytes::new(),
                    200_000,
                    0,
                    true,
                )
                .expect("view must return exact bytecode output");
                assert_eq!(
                    view.output,
                    Bytes::from(U256::from(expected_val).to_be_bytes::<32>()),
                    "same-length bytecode #{expected_val} must never collide in cache"
                );
            }
        }

        let &(warm_addr, _, warm_hash) = contracts.last().expect("96 contracts present");
        let missing_db = MissingCodeWitnessDb {
            target: warm_addr,
            warm_hash,
        };
        let err = execute_base_b20_fallback_view(
            &ctx,
            &missing_db,
            sender,
            warm_addr,
            Bytes::new(),
            200_000,
            0,
            true,
        )
        .expect_err("FailClosed DB must reject missing code witness even when TLS cache is warm");
        assert!(
            matches!(err, SimError::MissingWitness { .. }),
            "expected MissingWitness, got {err:?}"
        );

        let forged_raw = [0x60u8, 0xee, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        let forged_db = ForgedCodeWitnessDb {
            target: warm_addr,
            claimed_hash: warm_hash,
            forged_code: SimBytecode::from_stored(Bytes::copy_from_slice(&forged_raw)),
        };
        let forged_out = execute_base_b20_fallback_view(
            &ctx,
            &forged_db,
            sender,
            warm_addr,
            Bytes::new(),
            200_000,
            0,
            true,
        )
        .expect("forged DB executes its own bytes without crashing");
        assert_eq!(
            forged_out.output,
            Bytes::from(U256::from(0xeeu64).to_be_bytes::<32>())
        );

        let legit_out = execute_base_b20_fallback_view(
            &ctx,
            &db,
            sender,
            warm_addr,
            Bytes::new(),
            200_000,
            0,
            true,
        )
        .expect("legit DB must remain unpoisoned");
        assert_eq!(
            legit_out.output,
            Bytes::from(U256::from(95u64).to_be_bytes::<32>()),
            "forged bytecode must NEVER poison B20BytecodeCache"
        );
    }

    #[test]
    fn pooled_b20_evm_is_thread_safe_under_concurrent_multi_spec_load() {
        use crate::chain_rules::{
            BASE_AZUL_TIMESTAMP, BASE_BERYL_TIMESTAMP, BASE_COBALT_TIMESTAMP, BASE_DENIM_TIMESTAMP,
        };
        use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        let timestamps = [
            BASE_AZUL_TIMESTAMP + 60,
            BASE_BERYL_TIMESTAMP + 60,
            BASE_COBALT_TIMESTAMP + 60,
            BASE_DENIM_TIMESTAMP + 60,
        ];
        let handles: Vec<_> = (0usize..4)
            .map(|tid| {
                std::thread::spawn(move || {
                    let sender = address!("0x1000000000000000000000000000000000000001");
                    let target = address!("0x50000000000000000000000000000000000000aa");
                    let ben = address!("0x3000000000000000000000000000000000000003");
                    let val = u8::try_from(tid + 10).unwrap_or(10);
                    let code = [0x60u8, val, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];

                    for iter in 0usize..8 {
                        let ts = timestamps
                            .get((tid + iter) % timestamps.len())
                            .copied()
                            .expect("valid timestamp index");
                        let block_num = 64_000_000 + u64::try_from(iter).unwrap_or(0);
                        let ctx = base_ctx_at(
                            block_num,
                            ts,
                            10,
                            ben,
                            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(block_num)),
                        );
                        let mut snap = OfflineWitnessSnapshot::pinned_to(ctx.header);
                        snap.insert_eoa(sender, U256::from(10_000_000_000_000_000u128), 0);
                        snap.insert_empty_account(ben);
                        snap.insert_contract(target, &code, U256::ZERO, 1);
                        let db =
                            OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

                        let req = make_test_b20_req(sender, target, 0, AccessListMode::Enabled);
                        let pooled = execute_base_b20_fallback_tx(&ctx, &db, req.clone())
                            .expect("concurrent pooled tx succeeds");
                        let reference =
                            run_unpooled_b20_tx(&ctx, &db, req).expect("concurrent ref tx");
                        assert_outcomes_bit_exact(&pooled, &reference);
                    }
                })
            })
            .collect();

        for handle in handles {
            handle.join().expect("worker thread completed cleanly");
        }
    }

    #[test]
    fn b20_inspector_committed_rollback_parity_across_mixed_call_and_create_trees() {
        use revm::interpreter::{CallInput, CallValue};

        fn addr(id: u64) -> Address {
            let mut b = [0u8; 20];
            b[12..20].copy_from_slice(&id.to_be_bytes());
            Address::from(b)
        }

        let mut ctx: revm::Context<BlockEnv, TxEnv, CfgEnv, revm::database::EmptyDB> =
            revm::Context::new(revm::database::EmptyDB::default(), RevmSpecId::OSAKA);
        let mut insp = B20RevmInspector::new(256, AccessListMode::Enabled);

        let mk_call = |target: Address, input: Bytes| CallInputs {
            input: CallInput::Bytes(input),
            return_memory_offset: 0..0,
            gas_limit: 500_000,
            reservoir: 0,
            bytecode_address: target,
            known_bytecode: (KECCAK256_EMPTY, RevmBytecode::default()),
            target_address: target,
            caller: addr(1),
            value: CallValue::Transfer(U256::ZERO),
            scheme: CallScheme::Call,
            is_static: false,
            charged_new_account_state_gas: false,
        };
        let mut ok_out = CallOutcome::new(
            InterpreterResult::new(InstructionResult::Return, Bytes::new(), Gas::new(100)),
            0..0,
        );
        let mut false_erc20_out = CallOutcome::new(
            InterpreterResult::new(
                InstructionResult::Return,
                Bytes::from_static(&[0u8; 32]),
                Gas::new(100),
            ),
            0..0,
        );
        let mut rev_out = CallOutcome::new(
            InterpreterResult::new(InstructionResult::Revert, Bytes::new(), Gas::new(100)),
            0..0,
        );

        // Root frame (0) succeeds at end.
        let mut root_in = mk_call(addr(10), Bytes::new());
        assert!(insp.call(&mut ctx, &mut root_in).is_none());

        // Child A (1): succeeds with committed ERC-20 silent false return (2).
        let mut child_a = mk_call(addr(11), Bytes::new());
        assert!(insp.call(&mut ctx, &mut child_a).is_none());
        let mut erc20_a = mk_call(addr(12), Bytes::copy_from_slice(&ERC20_TRANSFER_SELECTOR));
        assert!(insp.call(&mut ctx, &mut erc20_a).is_none());
        insp.call_end(&mut ctx, &erc20_a, &mut false_erc20_out);
        insp.call_end(&mut ctx, &child_a, &mut ok_out);

        // Child B (3): contains committed child (4), CREATE (5), Safe failure, selfdestruct,
        // and ERC-20 silent false (6) — then Child B reverts, rolling back ALL of (3..=6)
        // while keeping Child A (1, 2) committed.
        let mut child_b = mk_call(addr(20), Bytes::new());
        assert!(insp.call(&mut ctx, &mut child_b).is_none());
        let mut b_sub = mk_call(addr(21), Bytes::new());
        assert!(insp.call(&mut ctx, &mut b_sub).is_none());
        insp.call_end(&mut ctx, &b_sub, &mut ok_out);

        let mut create_in = CreateInputs::new(
            addr(20),
            CreateScheme::Create,
            U256::ZERO,
            Bytes::from_static(&[0x60, 0x00]),
            100_000,
            0,
        );
        assert!(insp.create(&mut ctx, &mut create_in).is_none());
        let mut create_ok = CreateOutcome::new(
            InterpreterResult::new(InstructionResult::Return, Bytes::new(), Gas::new(50)),
            Some(addr(22)),
        );
        insp.create_end(&mut ctx, &create_in, &mut create_ok);

        <B20RevmInspector as Inspector<
            revm::Context<BlockEnv, TxEnv, CfgEnv, revm::database::EmptyDB>,
        >>::selfdestruct(&mut insp, addr(22), addr(23), U256::from(1u64));
        let mut erc20_b = mk_call(addr(24), Bytes::copy_from_slice(&ERC20_APPROVE_SELECTOR));
        assert!(insp.call(&mut ctx, &mut erc20_b).is_none());
        insp.call_end(&mut ctx, &erc20_b, &mut false_erc20_out);

        // Revert Child B!
        insp.call_end(&mut ctx, &child_b, &mut rev_out);

        // Commit Root (0).
        insp.call_end(&mut ctx, &root_in, &mut ok_out);

        let committed_flags: Vec<bool> = insp.frames.iter().map(|f| f.committed).collect();
        let succeeded_flags: Vec<bool> = insp.frames.iter().map(|f| f.succeeded).collect();
        assert_eq!(
            succeeded_flags,
            vec![true, true, true, false, true, true, true]
        );
        assert_eq!(
            committed_flags,
            vec![true, true, true, false, false, false, false]
        );
        assert_eq!(insp.selfdestructs.len(), 0);
        assert_eq!(insp.erc20_false_returns.len(), 1);
        assert_eq!(
            insp.erc20_false_returns.first().map(|r| r.frame_index),
            Some(2)
        );
        assert!(insp.accessed_addresses.contains(&addr(22)));
        assert!(insp.accessed_addresses.contains(&addr(23)));
    }

    #[test]
    fn b20_build_access_list_matches_btree_reference_across_warm_and_storage_entries() {
        use std::collections::{BTreeMap, BTreeSet};

        use revm::state::{Account, EvmStorageSlot, TransactionId};

        fn addr(id: u64) -> Address {
            let mut b = [0u8; 20];
            b[12..20].copy_from_slice(&id.to_be_bytes());
            Address::from(b)
        }

        let caller = addr(100);
        let to = addr(101);
        let beneficiary = addr(102);

        let mut state = EvmState::default();
        let mut inspected = HashSet::new();

        // Warm caller with storage keys -> must be preserved with sorted keys.
        let mut caller_acc = Account::from(RevmAccountInfo::default());
        caller_acc.storage.insert(
            U256::from(99u64),
            EvmStorageSlot::new(U256::ZERO, TransactionId::default()),
        );
        caller_acc.storage.insert(
            U256::from(3u64),
            EvmStorageSlot::new(U256::ZERO, TransactionId::default()),
        );
        state.insert(caller, caller_acc);

        // Warm `to` without storage keys -> must be suppressed.
        state.insert(to, Account::from(RevmAccountInfo::default()));
        inspected.insert(to);

        // Warm precompiles without storage keys -> must be suppressed.
        inspected.insert(addr(0x01));
        inspected.insert(addr(0x11));
        inspected.insert(addr(0x100));
        // Non-precompile 0x12 -> must be included.
        inspected.insert(addr(0x12));
        // Beneficiary without storage -> must be suppressed.
        inspected.insert(beneficiary);

        // Cold contracts with multiple scrambled storage slots + bare inspected addresses.
        for a in 0u64..16 {
            let address = addr(500 + (a.wrapping_mul(7) % 16));
            let mut acc = Account::from(RevmAccountInfo::default());
            if a % 3 != 0 {
                for s in 0u64..12 {
                    let slot = U256::from(s.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ a);
                    acc.storage.insert(
                        slot,
                        EvmStorageSlot::new(U256::from(1u64), TransactionId::default()),
                    );
                }
            }
            state.insert(address, acc);
            if a % 2 == 0 {
                inspected.insert(address);
            }
        }
        for extra in 0u64..8 {
            inspected.insert(addr(900 + extra));
        }

        let fast = build_access_list(&state, &inspected, caller, Some(to), beneficiary);

        // Exact BTreeMap<Address, BTreeSet<B256>> reference implementation.
        let mut ref_map: BTreeMap<Address, BTreeSet<B256>> = BTreeMap::new();
        for (&a, acc) in &state {
            let slots = ref_map.entry(a).or_default();
            for &slot in acc.storage.keys() {
                slots.insert(B256::from(slot));
            }
        }
        for &a in &inspected {
            ref_map.entry(a).or_default();
        }
        let is_warm =
            |a: Address| a == caller || a == to || a == beneficiary || is_low_eth_precompile(a);
        let reference = AccessList(
            ref_map
                .into_iter()
                .filter(|(a, slots)| !slots.is_empty() || !is_warm(*a))
                .map(|(address, slots)| AccessListItem {
                    address,
                    storage_keys: slots.into_iter().collect(),
                })
                .collect(),
        );

        assert_eq!(fast, reference);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises multi-level nested call/create commit-and-revert rollback parity in one trace"
    )]
    fn b20_inspector_nested_revert_commit_revert_and_create_end_truncation() {
        use alloy_primitives::LogData;
        use revm::interpreter::{CallInput, CallValue};

        fn test_addr(id: u64) -> Address {
            let mut b = [0u8; 20];
            b[12..20].copy_from_slice(&id.to_be_bytes());
            Address::from(b)
        }

        let mut ctx: revm::Context<BlockEnv, TxEnv, CfgEnv, revm::database::EmptyDB> =
            revm::Context::new(revm::database::EmptyDB::default(), RevmSpecId::OSAKA);
        let mut insp = B20RevmInspector::new(256, AccessListMode::Enabled);

        let mk_call = |target: Address, input: Bytes| CallInputs {
            input: CallInput::Bytes(input),
            return_memory_offset: 0..0,
            gas_limit: 500_000,
            reservoir: 0,
            bytecode_address: target,
            known_bytecode: (KECCAK256_EMPTY, RevmBytecode::default()),
            target_address: target,
            caller: test_addr(1),
            value: CallValue::Transfer(U256::ZERO),
            scheme: CallScheme::Call,
            is_static: false,
            charged_new_account_state_gas: false,
        };
        let mk_create = |caller: Address| {
            CreateInputs::new(
                caller,
                CreateScheme::Create,
                U256::ZERO,
                Bytes::from_static(&[0x60, 0x00]),
                100_000,
                0,
            )
        };
        let mut ok_call = CallOutcome::new(
            InterpreterResult::new(InstructionResult::Return, Bytes::new(), Gas::new(10)),
            0..0,
        );
        let mut rev_call = CallOutcome::new(
            InterpreterResult::new(InstructionResult::Revert, Bytes::new(), Gas::new(10)),
            0..0,
        );
        let mut false_erc20 = CallOutcome::new(
            InterpreterResult::new(
                InstructionResult::Return,
                Bytes::from_static(&[0u8; 32]),
                Gas::new(10),
            ),
            0..0,
        );
        let safe_log = |safe: Address, module: Address| {
            let mut topic1 = [0u8; 32];
            topic1[12..32].copy_from_slice(module.as_slice());
            Log {
                address: safe,
                data: LogData::new_unchecked(
                    vec![SAFE_MODULE_FAILURE_TOPIC, B256::from(topic1)],
                    Bytes::new(),
                ),
            }
        };

        // Frame 0 (root): commits at end.
        let mut f0 = mk_call(test_addr(10), Bytes::new());
        assert!(insp.call(&mut ctx, &mut f0).is_none());

        // Frame 1 (commit): emits kept Safe failure; contains reverted Frame 2 -> committed leaf 3.
        let mut f1 = mk_call(test_addr(11), Bytes::new());
        assert!(insp.call(&mut ctx, &mut f1).is_none());
        insp.log(&mut ctx, safe_log(test_addr(11), test_addr(90)));
        let mut f2 = mk_call(test_addr(12), Bytes::new());
        assert!(insp.call(&mut ctx, &mut f2).is_none());
        let mut f3 = mk_call(test_addr(13), Bytes::new());
        assert!(insp.call(&mut ctx, &mut f3).is_none());
        insp.call_end(&mut ctx, &f3, &mut ok_call);
        insp.call_end(&mut ctx, &f2, &mut rev_call);
        insp.call_end(&mut ctx, &f1, &mut ok_call);

        // Frame 4 (revert): nested revert-inside-commit-inside-revert (Frame 5 commits after
        // inner Frame 6 reverts and inner Frame 7 commits; then outer Frame 4 reverts all!).
        let mut f4 = mk_call(test_addr(20), Bytes::new());
        assert!(insp.call(&mut ctx, &mut f4).is_none());
        let mut f5 = mk_call(test_addr(21), Bytes::new());
        assert!(insp.call(&mut ctx, &mut f5).is_none());
        let mut f6 = mk_call(test_addr(22), Bytes::new());
        assert!(insp.call(&mut ctx, &mut f6).is_none());
        insp.call_end(&mut ctx, &f6, &mut rev_call);
        let mut f7 = mk_call(test_addr(23), Bytes::new());
        assert!(insp.call(&mut ctx, &mut f7).is_none());
        insp.call_end(&mut ctx, &f7, &mut ok_call);
        insp.call_end(&mut ctx, &f5, &mut ok_call);
        insp.call_end(&mut ctx, &f4, &mut rev_call);

        // Frame 8 (`CREATE` revert): constructor runs committed sub-call (9), sub-create (10),
        // Safe log, selfdestruct, and ERC-20 false (11), then `create_end` reverts!
        let mut f8 = mk_create(test_addr(30));
        assert!(insp.create(&mut ctx, &mut f8).is_none());
        let mut f9 = mk_call(test_addr(31), Bytes::new());
        assert!(insp.call(&mut ctx, &mut f9).is_none());
        insp.call_end(&mut ctx, &f9, &mut ok_call);
        let mut f10 = mk_create(test_addr(31));
        assert!(insp.create(&mut ctx, &mut f10).is_none());
        let mut create_ok = CreateOutcome::new(
            InterpreterResult::new(InstructionResult::Return, Bytes::new(), Gas::new(10)),
            Some(test_addr(32)),
        );
        insp.create_end(&mut ctx, &f10, &mut create_ok);
        insp.log(&mut ctx, safe_log(test_addr(32), test_addr(91)));
        <B20RevmInspector as Inspector<
            revm::Context<BlockEnv, TxEnv, CfgEnv, revm::database::EmptyDB>,
        >>::selfdestruct(&mut insp, test_addr(32), test_addr(33), U256::from(5u64));
        let mut f11 = mk_call(
            test_addr(34),
            Bytes::copy_from_slice(&ERC20_TRANSFER_SELECTOR),
        );
        assert!(insp.call(&mut ctx, &mut f11).is_none());
        insp.call_end(&mut ctx, &f11, &mut false_erc20);
        let mut create_rev = CreateOutcome::new(
            InterpreterResult::new(InstructionResult::Revert, Bytes::new(), Gas::new(10)),
            None,
        );
        insp.create_end(&mut ctx, &f8, &mut create_rev);

        insp.call_end(&mut ctx, &f0, &mut ok_call);

        let committed: Vec<bool> = insp.frames.iter().map(|f| f.committed).collect();
        assert_eq!(
            committed,
            vec![
                true, true, false, false, false, false, false, false, false, false, false, false,
            ]
        );
        assert_eq!(insp.safe_module_failures.len(), 1);
        assert_eq!(
            insp.safe_module_failures.first().map(|f| f.module_address),
            Some(test_addr(90))
        );
        assert_eq!(insp.selfdestructs.len(), 0);
        assert_eq!(insp.erc20_false_returns.len(), 0);
    }

    #[test]
    fn b20_inspector_max_frames_boundary_zero_and_exact_limit() {
        use revm::interpreter::{CallInput, CallValue};

        fn test_addr(id: u64) -> Address {
            let mut b = [0u8; 20];
            b[12..20].copy_from_slice(&id.to_be_bytes());
            Address::from(b)
        }

        let mut ctx: revm::Context<BlockEnv, TxEnv, CfgEnv, revm::database::EmptyDB> =
            revm::Context::new(revm::database::EmptyDB::default(), RevmSpecId::OSAKA);
        let mk_call = |target: Address| CallInputs {
            input: CallInput::Bytes(Bytes::new()),
            return_memory_offset: 0..0,
            gas_limit: 50_000,
            reservoir: 0,
            bytecode_address: target,
            known_bytecode: (KECCAK256_EMPTY, RevmBytecode::default()),
            target_address: target,
            caller: test_addr(1),
            value: CallValue::Transfer(U256::ZERO),
            scheme: CallScheme::Call,
            is_static: false,
            charged_new_account_state_gas: false,
        };
        let mut ok_out = CallOutcome::new(
            InterpreterResult::new(InstructionResult::Return, Bytes::new(), Gas::new(10)),
            0..0,
        );
        let mut rev_out = CallOutcome::new(
            InterpreterResult::new(InstructionResult::Revert, Bytes::new(), Gas::new(10)),
            0..0,
        );

        // `max_frames == 0`: every call/create immediately returns OutOfGas and unwinds cleanly.
        let mut zero_insp = B20RevmInspector::new(0, AccessListMode::Disabled);
        let mut zero_call = mk_call(test_addr(10));
        let mut zero_oog = zero_insp
            .call(&mut ctx, &mut zero_call)
            .expect("max_frames=0 must short-circuit");
        assert_eq!(zero_oog.result.result, InstructionResult::OutOfGas);
        assert!(zero_insp.budget_exceeded);
        assert_eq!(zero_insp.untracked_depth, 1);
        zero_insp.call_end(&mut ctx, &zero_call, &mut zero_oog);
        assert_eq!(zero_insp.untracked_depth, 0);
        assert_eq!(zero_insp.frames.len(), 0);

        // `max_frames == 3`: frames 0, 1, 2 tracked; excess call & create short-circuit without
        // corrupting `active_stack` or `committed_indices`; then frame 1 reverts frame 2!
        let mut lim_insp = B20RevmInspector::new(3, AccessListMode::Disabled);
        let mut c0 = mk_call(test_addr(20));
        let mut c1 = mk_call(test_addr(21));
        let mut c2 = mk_call(test_addr(22));
        let mut extra_call = mk_call(test_addr(23));
        let mut extra_create = CreateInputs::new(
            test_addr(22),
            CreateScheme::Create,
            U256::ZERO,
            Bytes::from_static(&[0x60, 0x00]),
            50_000,
            0,
        );
        assert!(lim_insp.call(&mut ctx, &mut c0).is_none());
        assert!(lim_insp.call(&mut ctx, &mut c1).is_none());
        assert!(lim_insp.call(&mut ctx, &mut c2).is_none());
        assert!(!lim_insp.budget_exceeded);

        let mut call_oog = lim_insp
            .call(&mut ctx, &mut extra_call)
            .expect("4th frame call must short-circuit");
        let mut create_oog = lim_insp
            .create(&mut ctx, &mut extra_create)
            .expect("excess create must short-circuit");
        assert!(lim_insp.budget_exceeded);
        assert_eq!(lim_insp.untracked_depth, 2);
        lim_insp.create_end(&mut ctx, &extra_create, &mut create_oog);
        lim_insp.call_end(&mut ctx, &extra_call, &mut call_oog);
        assert_eq!(lim_insp.untracked_depth, 0);
        assert_eq!(lim_insp.frames.len(), 3);

        lim_insp.call_end(&mut ctx, &c2, &mut ok_out);
        lim_insp.call_end(&mut ctx, &c1, &mut rev_out);
        lim_insp.call_end(&mut ctx, &c0, &mut ok_out);
        assert_eq!(
            lim_insp
                .frames
                .iter()
                .map(|f| f.committed)
                .collect::<Vec<_>>(),
            vec![true, false, false]
        );
    }

    #[test]
    fn b20_build_access_list_create_tx_duplicates_and_precompile_edges() {
        use std::collections::{BTreeMap, BTreeSet};

        use revm::state::{Account, EvmStorageSlot, TransactionId};

        fn test_addr(id: u64) -> Address {
            let mut b = [0u8; 20];
            b[12..20].copy_from_slice(&id.to_be_bytes());
            Address::from(b)
        }

        let caller = test_addr(1000);
        let beneficiary = test_addr(2000);
        let mut state = EvmState::default();
        let mut inspected = HashSet::new();

        // Warm precompile 0x100 WITH storage keys (must be preserved) and 0x09 WITHOUT (suppressed).
        let mut p100 = Account::from(RevmAccountInfo::default());
        p100.storage.insert(
            U256::MAX,
            EvmStorageSlot::new(U256::from(1u64), TransactionId::default()),
        );
        p100.storage.insert(
            U256::ZERO,
            EvmStorageSlot::new(U256::from(2u64), TransactionId::default()),
        );
        state.insert(test_addr(0x100), p100);
        inspected.insert(test_addr(0x100)); // duplicate across state + inspected!
        inspected.insert(test_addr(0x09));
        // Boundary non-precompiles: 0x00, 0x12, 0xff, 0x101 -> all included.
        for non_pre in [0x00u64, 0x12, 0xff, 0x101] {
            inspected.insert(test_addr(non_pre));
        }
        // Beneficiary present in both state (no storage) and inspected -> suppressed.
        state.insert(beneficiary, Account::from(RevmAccountInfo::default()));
        inspected.insert(beneficiary);

        let fast = build_access_list(&state, &inspected, caller, None, beneficiary);

        let mut ref_map: BTreeMap<Address, BTreeSet<B256>> = BTreeMap::new();
        for (&a, acc) in &state {
            let slots = ref_map.entry(a).or_default();
            for &slot in acc.storage.keys() {
                slots.insert(B256::from(slot));
            }
        }
        for &a in &inspected {
            ref_map.entry(a).or_default();
        }
        let is_warm = |a: Address| a == caller || a == beneficiary || is_low_eth_precompile(a);
        let reference = AccessList(
            ref_map
                .into_iter()
                .filter(|(a, slots)| !slots.is_empty() || !is_warm(*a))
                .map(|(address, slots)| AccessListItem {
                    address,
                    storage_keys: slots.into_iter().collect(),
                })
                .collect(),
        );
        assert_eq!(fast, reference);
        assert!(
            fast.0
                .windows(2)
                .all(|w| matches!(w, [a, b] if a.address < b.address))
        );
        assert!(fast.0.iter().all(|item| {
            item.storage_keys
                .windows(2)
                .all(|w| matches!(w, [a, b] if a < b))
        }));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity test across Safe logs, SELFDESTRUCT variants, and inner MemoryLimitOOG"
    )]
    fn fast_inspected_b20_evm_matches_reference_on_safe_logs_selfdestruct_and_inner_oog() {
        use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        let ctx = base_denim_ctx(
            10,
            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(64_000_000)),
        );
        let sender = address!("0x1000000000000000000000000000000000000001");
        let beneficiary = address!("0x9000000000000000000000000000000000000009");
        let module_ok = address!("0x8000000000000000000000000000000000000001");
        let module_rev = address!("0x8000000000000000000000000000000000000002");

        // Contract A: emits Safe ExecutionFromModuleFailure(module_ok), then calls reverting
        // child that emits ExecutionFromModuleFailure(module_rev) and reverts.
        let child_rev_addr = address!("0x50000000000000000000000000000000000000c1");
        let mut child_rev_code = Vec::new();
        child_rev_code.push(0x7f); // PUSH32 module_rev word
        child_rev_code.extend_from_slice(module_rev.into_word().as_slice());
        child_rev_code.push(0x7f); // PUSH32 SAFE_MODULE_FAILURE_TOPIC
        child_rev_code.extend_from_slice(SAFE_MODULE_FAILURE_TOPIC.as_slice());
        child_rev_code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xa2]); // LOG2(0, 0, topic0, topic1)
        child_rev_code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]); // REVERT(0, 0)

        let safe_caller_addr = address!("0x50000000000000000000000000000000000000c2");
        let mut safe_caller_code = Vec::new();
        // Emit non-Safe LOG1 first
        safe_caller_code.extend_from_slice(&[0x60, 0x42, 0x60, 0x00, 0x60, 0x00, 0xa1]);
        // Emit committed Safe failure log for module_ok
        safe_caller_code.push(0x7f);
        safe_caller_code.extend_from_slice(module_ok.into_word().as_slice());
        safe_caller_code.push(0x7f);
        safe_caller_code.extend_from_slice(SAFE_MODULE_FAILURE_TOPIC.as_slice());
        safe_caller_code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xa2]);
        // CALL child_rev_addr and ignore its revert
        safe_caller_code.extend_from_slice(&[
            0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73,
        ]);
        safe_caller_code.extend_from_slice(child_rev_addr.as_slice());
        safe_caller_code.extend_from_slice(&[0x5a, 0xf1, 0x50, 0x00]); // CALL; POP; STOP

        // Contract B: existing contract calling SELFDESTRUCT(beneficiary) (BalanceTransfer journal entry on Cancun+)
        let sd_other_addr = address!("0x50000000000000000000000000000000000000c3");
        let mut sd_other_code = vec![0x73];
        sd_other_code.extend_from_slice(beneficiary.as_slice());
        sd_other_code.push(0xff); // SELFDESTRUCT

        // Contract C: existing contract calling SELFDESTRUCT(address(this)) (no journal entry on Cancun+)
        let sd_self_addr = address!("0x50000000000000000000000000000000000000c4");
        let sd_self_code = [0x30u8, 0xff]; // ADDRESS; SELFDESTRUCT

        // Contract D: outer catches inner child that triggers MemoryLimitOOG (MSTORE at 0x2000)
        let inner_oog_addr = address!("0x50000000000000000000000000000000000000c5");
        let inner_oog_code = [0x60u8, 0x01, 0x61, 0x20, 0x00, 0x52, 0x00];
        let outer_catch_addr = address!("0x50000000000000000000000000000000000000c6");
        let mut outer_catch_code = vec![
            0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73,
        ];
        outer_catch_code.extend_from_slice(inner_oog_addr.as_slice());
        outer_catch_code.extend_from_slice(&[0x5a, 0xf1, 0x50, 0x00]); // CALL; POP; STOP

        let mut snap = OfflineWitnessSnapshot::pinned_to(ctx.header);
        snap.insert_eoa(sender, U256::from(10_000_000_000_000_000u128), 0);
        snap.insert_empty_account(ctx.beneficiary);
        snap.insert_empty_account(beneficiary);
        snap.insert_contract(child_rev_addr, &child_rev_code, U256::ZERO, 1);
        snap.insert_contract(safe_caller_addr, &safe_caller_code, U256::ZERO, 1);
        snap.insert_contract(sd_other_addr, &sd_other_code, U256::from(777u64), 1);
        snap.insert_contract(sd_self_addr, &sd_self_code, U256::from(555u64), 1);
        snap.insert_contract(inner_oog_addr, &inner_oog_code, U256::ZERO, 1);
        snap.insert_contract(outer_catch_addr, &outer_catch_code, U256::ZERO, 1);
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

        for target in [safe_caller_addr, sd_other_addr, sd_self_addr] {
            let req = make_test_b20_req(sender, target, 0, AccessListMode::Enabled);
            let fast = execute_base_b20_fallback_tx(&ctx, &db, req.clone())
                .expect("fast inspected tx succeeds");
            let reference = run_unpooled_b20_tx(&ctx, &db, req).expect("reference tx succeeds");
            assert_outcomes_bit_exact(&fast, &reference);
        }

        // Verify Safe failure detected exactly once (reverted child rolled back).
        let safe_out = execute_base_b20_fallback_tx(
            &ctx,
            &db,
            make_test_b20_req(sender, safe_caller_addr, 0, AccessListMode::Enabled),
        )
        .expect("safe log tx succeeds");
        assert_eq!(safe_out.safe_module_failures.len(), 1);
        assert_eq!(
            safe_out
                .safe_module_failures
                .first()
                .map(|f| f.module_address),
            Some(module_ok)
        );

        // Verify SELFDESTRUCT(beneficiary) recorded with exact value & beneficiary.
        let sd_out = execute_base_b20_fallback_tx(
            &ctx,
            &db,
            make_test_b20_req(sender, sd_other_addr, 0, AccessListMode::Enabled),
        )
        .expect("selfdestruct tx succeeds");
        assert_eq!(sd_out.selfdestructs.len(), 1);
        assert_eq!(
            sd_out
                .selfdestructs
                .first()
                .map(|r| (r.beneficiary, r.value)),
            Some((beneficiary, U256::from(777u64)))
        );

        // Verify inner-frame MemoryLimitOOG triggers ResourceBudgetExceeded in BOTH tx & view!
        let mut oog_req = make_test_b20_req(sender, outer_catch_addr, 0, AccessListMode::Disabled);
        oog_req.memory_limit_bytes = 4_096;
        assert_eq!(
            execute_base_b20_fallback_tx(&ctx, &db, oog_req).unwrap_err(),
            SimError::ResourceBudgetExceeded
        );
        assert_eq!(
            execute_base_b20_fallback_view(
                &ctx,
                &db,
                sender,
                outer_catch_addr,
                Bytes::new(),
                500_000,
                4_096,
                true,
            )
            .unwrap_err(),
            SimError::ResourceBudgetExceeded
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises 560-contract 4-way cache eviction plus unchanged-code and CREATE delta parity"
    )]
    fn b20_bytecode_cache_512_eviction_and_unchanged_code_delta_parity() {
        use crate::db::{
            LayeredOverlayDb, OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy,
        };

        let ctx = base_denim_ctx(
            10,
            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(64_000_000)),
        );
        let sender = address!("0x1000000000000000000000000000000000000001");
        let mut snap = OfflineWitnessSnapshot::pinned_to(ctx.header);
        snap.insert_eoa(sender, U256::from(10_000_000_000_000_000u128), 0);
        snap.insert_empty_account(ctx.beneficiary);

        // 560 distinct contracts (> 512 cache slots) to exercise 4-way eviction cleanly.
        let mut contracts = Vec::with_capacity(560);
        for i in 0u16..560u16 {
            let mut addr_bytes = [0u8; 20];
            addr_bytes[0] = 0x6b;
            addr_bytes[18..20].copy_from_slice(&i.to_be_bytes());
            let addr = Address::from(addr_bytes);
            let [hi, lo] = i.to_be_bytes();
            let code = [
                0x61u8, hi, lo, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
            ];
            snap.insert_contract(addr, &code, U256::ZERO, 1);
            contracts.push((addr, i, keccak256(code)));
        }

        // Single tx calling an existing contract that mutates storage (unchanged code) and
        // a CREATE tx deploying new runtime bytecode (changed code -> MUST appear in delta.contracts).
        let existing_addr = address!("0x6c00000000000000000000000000000000000001");
        let existing_code = [0x60u8, 0x09, 0x60, 0x00, 0x55, 0x00];
        let existing_hash = keccak256(existing_code);
        snap.insert_contract(existing_addr, &existing_code, U256::ZERO, 1);
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

        for &(addr, expected, _) in &contracts {
            let view = execute_base_b20_fallback_view(
                &ctx,
                &db,
                sender,
                addr,
                Bytes::new(),
                200_000,
                0,
                true,
            )
            .expect("view succeeds across 560-contract eviction sweep");
            assert_eq!(
                view.output,
                Bytes::from(U256::from(expected).to_be_bytes::<32>())
            );
        }

        // Existing unchanged contract: NOT duplicated into `state_delta.contracts`, yet
        // `LayeredStateDb` still resolves its bytecode transparently from the base layer.
        let existing_out = execute_base_b20_fallback_tx(
            &ctx,
            &db,
            make_test_b20_req(sender, existing_addr, 0, AccessListMode::Disabled),
        )
        .expect("existing contract tx succeeds");
        assert!(existing_out.status);
        assert!(
            !existing_out
                .state_delta
                .contracts
                .contains_key(&existing_hash),
            "unchanged existing bytecode should not bloat delta.contracts"
        );
        let layered = LayeredOverlayDb::with_active(&db, &existing_out.state_delta);
        assert_eq!(
            layered
                .code_by_hash(existing_hash)
                .expect("base fallback")
                .original_byte_slice(),
            existing_code
        );

        // CREATE tx deploying `[0x60, 0x2a, 0x00]`: MUST populate `state_delta.contracts`!
        let initcode = Bytes::from_static(&[
            0x62, 0x60, 0x2a, 0x00, 0x60, 0x00, 0x52, 0x60, 0x03, 0x60, 0x1d, 0xf3,
        ]);
        let deployed_runtime = [0x60u8, 0x2a, 0x00];
        let deployed_hash = keccak256(deployed_runtime);
        let create_req = B20FallbackTxRequest {
            tx_type: 2,
            chain_id: Some(8453),
            caller: sender,
            kind: TxKind::Create,
            data: initcode,
            value: U256::ZERO,
            nonce: 0,
            gas_limit: 500_000,
            gas_price: 200,
            max_priority_fee_per_gas: Some(1),
            access_list: AccessList::default(),
            authorization_list: Vec::new(),
            enveloped_tx: Bytes::from_static(&[0x02, 0xc0]),
            fastlz_size: None,
            access_list_mode: AccessListMode::Disabled,
            max_call_frames: 64,
            memory_limit_bytes: 0,
        };
        let create_out = execute_base_b20_fallback_tx(&ctx, &db, create_req.clone())
            .expect("create tx succeeds");
        assert!(create_out.status);
        assert!(create_out.created_address.is_some());
        assert!(
            create_out
                .state_delta
                .contracts
                .contains_key(&deployed_hash),
            "newly created contract bytecode MUST be stored in state_delta.contracts"
        );
        let reference_create =
            run_unpooled_b20_tx(&ctx, &db, create_req).expect("ref create succeeds");
        assert_outcomes_bit_exact(&create_out, &reference_create);
    }

    #[test]
    fn b20_view_static_envelope_handles_large_calldata_across_all_base_upgrades() {
        use crate::chain_rules::{
            BASE_AZUL_TIMESTAMP, BASE_BERYL_TIMESTAMP, BASE_COBALT_TIMESTAMP, BASE_DENIM_TIMESTAMP,
            BASE_FJORD_TIMESTAMP, BASE_JOVIAN_TIMESTAMP,
        };
        use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

        let sender = address!("0x1000000000000000000000000000000000000001");
        let target = address!("0x50000000000000000000000000000000000000d1");
        let ben = address!("0x3000000000000000000000000000000000000003");
        // CALLDATASIZE; PUSH1 0; MSTORE; PUSH1 32; PUSH1 0; RETURN
        let code = [0x36u8, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        let payload = Bytes::from(vec![0xabu8; 8 * 1024]);

        for (idx, ts) in [
            BASE_FJORD_TIMESTAMP + 60,
            BASE_JOVIAN_TIMESTAMP + 60,
            BASE_AZUL_TIMESTAMP + 60,
            BASE_BERYL_TIMESTAMP + 60,
            BASE_COBALT_TIMESTAMP + 60,
            BASE_DENIM_TIMESTAMP + 60,
        ]
        .into_iter()
        .enumerate()
        {
            let bn = 60_000_000 + u64::try_from(idx).unwrap_or(0);
            let ctx = base_ctx_at(
                bn,
                ts,
                1_000_000_000,
                ben,
                BaseL1FeeConfig::realistic_offline_post_jovian(bn),
            );
            let mut snap = OfflineWitnessSnapshot::pinned_to(ctx.header);
            snap.insert_eoa(sender, U256::ZERO, 5);
            snap.insert_contract(target, &code, U256::ZERO, 1);
            let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

            let out = execute_base_b20_fallback_view(
                &ctx,
                &db,
                sender,
                target,
                Bytes::clone(&payload),
                2_000_000,
                0,
                false,
            )
            .expect("8 KiB view call succeeds with static envelope");
            assert_eq!(
                out.output,
                Bytes::from(U256::from(8 * 1024u64).to_be_bytes::<32>())
            );
            assert!(out.gas_used > 100_000);
        }
    }
}
