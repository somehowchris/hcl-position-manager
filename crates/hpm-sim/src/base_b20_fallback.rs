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

use std::collections::{BTreeMap, BTreeSet};

use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_eips::eip7825::MAX_TX_GAS_LIMIT_OSAKA;
use alloy_evm::{Evm as AlloyEvm, EvmEnv, EvmFactory};
use alloy_primitives::{
    Address, B256, Bytes, KECCAK256_EMPTY, Log, TxKind, U256, address, keccak256,
};
use base_common_evm::{
    BaseEvmFactory, BaseHaltReason, BaseSpecId, BaseTransaction, L1BlockInfo as RevmL1BlockInfo,
};
use revm::context::{BlockEnv, CfgEnv, DBErrorMarker, TxEnv};
use revm::context_interface::ContextTr;
use revm::context_interface::block::BlobExcessGasAndPrice;
use revm::context_interface::result::{
    EVMError, ExecutionResult, HaltReason, OutOfGasError, Output,
};
use revm::interpreter::{
    CallInputs, CallOutcome, CallScheme, CreateInputs, CreateOutcome, CreateScheme, Gas,
    InstructionResult, InterpreterResult,
};
use revm::state::{AccountInfo as RevmAccountInfo, Bytecode as RevmBytecode, EvmState};
use revm::{Database as RevmDatabase, DatabaseRef as RevmDatabaseRef, Inspector};

use crate::access_list::AccessListMode;
use crate::chain_rules::{
    BaseL1BlockInfo, BaseL1FeeConfig, BaseSimContext, BaseUpgradeId, EnvelopeFeeInput,
    encode_placeholder_eip1559_envelope,
};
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
    /// EIP-1559 `maxFeePerGas` (or legacy `gasPrice`) in wei.
    pub(crate) max_fee_per_gas: u128,
    /// EIP-1559 `maxPriorityFeePerGas` in wei.
    pub(crate) max_priority_fee_per_gas: u128,
    /// Optional EIP-2930 pre-populated access list.
    pub(crate) access_list: AccessList,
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
}

/// Complete engine-agnostic outcome returned by [`execute_base_b20_fallback_tx`].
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
        let code = self.inner.code_by_hash(code_hash).map_err(RevmSimError)?;
        let raw = code.original_bytes();
        let revm_code = RevmBytecode::new_raw_checked(Bytes::clone(&raw))
            .unwrap_or_else(|_| RevmBytecode::new_legacy(raw));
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

/// Private `revm::Inspector` implementation capturing the exact same call frames, Safe module
/// failures, ERC-20 silent `false` returns, `SELFDESTRUCT` records, and touched addresses as
/// `HpmInspector` with ZERO `revm-inspectors` dependency.
struct B20RevmInspector {
    max_frames: usize,
    access_list_mode: AccessListMode,
    frames: Vec<CallFrame>,
    active_stack: Vec<usize>,
    frame_checkpoints: Vec<(usize, usize, usize)>,
    safe_module_failures: Vec<SafeModuleFailure>,
    selfdestructs: Vec<SelfDestructRecord>,
    erc20_false_returns: Vec<Erc20SilentFalseReturn>,
    accessed_addresses: BTreeSet<Address>,
    budget_exceeded: bool,
    untracked_depth: usize,
}

impl B20RevmInspector {
    const fn new(max_frames: usize, access_list_mode: AccessListMode) -> Self {
        Self {
            max_frames,
            access_list_mode,
            frames: Vec::new(),
            active_stack: Vec::new(),
            frame_checkpoints: Vec::new(),
            safe_module_failures: Vec::new(),
            selfdestructs: Vec::new(),
            erc20_false_returns: Vec::new(),
            accessed_addresses: BTreeSet::new(),
            budget_exceeded: false,
            untracked_depth: 0,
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
        if log.topics().first().copied() == Some(SAFE_MODULE_FAILURE_TOPIC) {
            let module_address = extract_safe_module_address(&log);
            self.safe_module_failures.push(SafeModuleFailure {
                safe_address: log.address,
                module_address,
            });
        }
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
            self.accessed_addresses.insert(inputs.bytecode_address);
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
        self.frame_checkpoints.push((
            self.safe_module_failures.len(),
            self.selfdestructs.len(),
            self.erc20_false_returns.len(),
        ));
        None
    }

    fn call_end(&mut self, _context: &mut CTX, _inputs: &CallInputs, outcome: &mut CallOutcome) {
        if self.untracked_depth > 0 {
            self.untracked_depth = self.untracked_depth.saturating_sub(1);
            return;
        }
        let succeeded = outcome.result.result.is_ok();
        if let Some((safe_mark, sd_mark, erc20_mark)) = self.frame_checkpoints.pop()
            && !succeeded
        {
            self.safe_module_failures.truncate(safe_mark);
            self.selfdestructs.truncate(sd_mark);
            self.erc20_false_returns.truncate(erc20_mark);
        }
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
            if !succeeded && let Some(descendants) = self.frames.get_mut(frame_idx..) {
                for desc in descendants {
                    desc.committed = false;
                }
            }
        }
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
        self.frame_checkpoints.push((
            self.safe_module_failures.len(),
            self.selfdestructs.len(),
            self.erc20_false_returns.len(),
        ));
        None
    }

    fn create_end(
        &mut self,
        _context: &mut CTX,
        _inputs: &CreateInputs,
        outcome: &mut CreateOutcome,
    ) {
        if self.untracked_depth > 0 {
            self.untracked_depth = self.untracked_depth.saturating_sub(1);
            return;
        }
        let succeeded = outcome.result.result.is_ok();
        if let Some((safe_mark, sd_mark, erc20_mark)) = self.frame_checkpoints.pop()
            && !succeeded
        {
            self.safe_module_failures.truncate(safe_mark);
            self.selfdestructs.truncate(sd_mark);
            self.erc20_false_returns.truncate(erc20_mark);
        }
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
            if !succeeded && let Some(descendants) = self.frames.get_mut(frame_idx..) {
                for desc in descendants {
                    desc.committed = false;
                }
            }
        }
    }

    fn selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        if matches!(self.access_list_mode, AccessListMode::Enabled) {
            self.accessed_addresses.insert(contract);
            self.accessed_addresses.insert(target);
        }
        self.selfdestructs.push(SelfDestructRecord {
            contract,
            beneficiary: target,
            value,
        });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RevmBaseFeeMode {
    Active,
    Zero,
}

fn build_revm_base_env(ctx: &BaseSimContext, base_fee_mode: RevmBaseFeeMode) -> EvmEnv<BaseSpecId> {
    let spec_id = BaseSpecId::new(ctx.upgrade.to_base_upgrade());
    let mut cfg = CfgEnv::new_with_spec(spec_id).with_chain_id(ctx.header.chain.chain_id().0);
    if ctx.upgrade.is_enabled_in(BaseUpgradeId::Azul) {
        cfg.tx_gas_limit_cap = Some(MAX_TX_GAS_LIMIT_OSAKA);
    }
    cfg.memory_limit = ctx.memory_limit_bytes;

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
    inspected_addresses: &BTreeSet<Address>,
    caller: Address,
    to: Option<Address>,
    beneficiary: Address,
) -> AccessList {
    let mut map: BTreeMap<Address, BTreeSet<B256>> = BTreeMap::new();
    for (&addr, account) in state {
        let slots = map.entry(addr).or_default();
        for &slot in account.storage.keys() {
            slots.insert(B256::from(slot));
        }
    }
    for &addr in inspected_addresses {
        map.entry(addr).or_default();
    }
    map.remove(&caller);
    if let Some(target) = to {
        map.remove(&target);
    }
    map.remove(&beneficiary);

    let items = map
        .into_iter()
        .filter(|(addr, slots)| !slots.is_empty() || !is_low_eth_precompile(*addr))
        .map(|(address, slots)| AccessListItem {
            address,
            storage_keys: slots.into_iter().collect(),
        })
        .collect();
    AccessList(items)
}

fn is_low_eth_precompile(address: Address) -> bool {
    let bytes = address.as_slice();
    let prefix_zero = bytes
        .get(0..18)
        .is_some_and(|prefix| prefix.iter().all(|&b| b == 0));
    if !prefix_zero {
        return false;
    }
    let hi = bytes.get(18).copied().unwrap_or(0);
    let lo = bytes.get(19).copied().unwrap_or(0);
    let val = u16::from_be_bytes([hi, lo]);
    (1..=0x11).contains(&val) || val == 0x100
}

fn revm_state_to_cow_delta(state: &EvmState) -> CoWStateDelta {
    let mut delta = CoWStateDelta::new();

    for (&address, account) in state {
        let has_storage_changes = account
            .storage
            .values()
            .any(revm::state::EvmStorageSlot::is_changed);
        if !account.is_touched() && !has_storage_changes {
            continue;
        }

        let original_balance = account.original_info().balance;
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

        if let Some(ref code) = account.info.code
            && !code.is_empty()
        {
            let raw = code.original_bytes();
            let sim_code = SimBytecode::from_stored(Bytes::clone(&raw));
            let hash = if account.info.code_hash.is_zero() {
                keccak256(&raw)
            } else {
                account.info.code_hash
            };
            sim_code.seed_hash(hash);
            delta.insert_contract(hash, sim_code);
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

    let gas_used = exec_result.tx_gas_used();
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
        output,
        created_address,
        logs,
    })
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
    let spec_id = BaseSpecId::new(ctx.upgrade.to_base_upgrade());
    let env = build_revm_base_env(ctx, RevmBaseFeeMode::Active);
    let bridge = RevmStateReadBridge::new(db);
    let inspector = B20RevmInspector::new(req.max_call_frames, req.access_list_mode);
    let mut evm = BaseEvmFactory::new(None).create_evm_with_inspector(bridge, env, inspector);

    if let BaseL1FeeConfig::Explicit(ref l1_info) = ctx.l1_fee_config {
        evm.ctx_mut().chain = l1_block_info_to_revm(l1_info);
    }

    let tx_env = TxEnv::builder()
        .caller(req.caller)
        .kind(req.kind)
        .data(req.data)
        .value(req.value)
        .nonce(req.nonce)
        .gas_limit(req.gas_limit)
        .gas_price(req.max_fee_per_gas)
        .max_fee_per_gas(req.max_fee_per_gas)
        .gas_priority_fee(Some(req.max_priority_fee_per_gas))
        .access_list(req.access_list)
        .chain_id(Some(ctx.header.chain.chain_id().0))
        .build()
        .map_err(|err| {
            SimError::InvalidTxEnv(format!("Base B20 fallback tx build failed: {err:?}"))
        })?;

    let enveloped_tx = req.enveloped_tx;
    let mut base_tx = BaseTransaction::new(tx_env);
    base_tx.enveloped_tx = Some(Bytes::clone(&enveloped_tx));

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
    let state_delta = revm_state_to_cow_delta(&state);
    let diff_summary = state_delta.diff_summary();

    let insp = evm.inspector_mut();
    let call_frames = core::mem::take(&mut insp.frames);
    let selfdestructs = core::mem::take(&mut insp.selfdestructs);
    let safe_module_failures = core::mem::take(&mut insp.safe_module_failures);
    let erc20_false_returns = core::mem::take(&mut insp.erc20_false_returns);

    Ok(B20FallbackTxOutcome {
        status: classified.status,
        is_revert: classified.is_revert,
        halt_reason: classified.halt_reason,
        gas_used: classified.gas_used,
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
    })
}

/// Executes a read-only static view call against a Base B20 token or native registry precompile
/// through the quarantined `BaseEvmFactory::new(None)` engine (`zero_basefee = true`, zero state
/// mutations persisted).
///
/// # Errors
///
/// Returns the underlying database [`SimError`] or [`SimError::EvmExecutionError`] if the view call
/// reverts, halts, or fails execution.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "pub(crate) helper synced with replay.rs; fund_ephemeral_caller toggles synthetic view caller balance"
)]
pub(crate) fn execute_base_b20_fallback_view<D: SimStateRead>(
    ctx: &BaseSimContext,
    db: &D,
    caller: Address,
    to: Address,
    calldata: Bytes,
    gas_limit: u64,
    fund_ephemeral_caller: bool,
) -> Result<Bytes, SimError> {
    let env = build_revm_base_env(ctx, RevmBaseFeeMode::Zero);
    let bridge = if fund_ephemeral_caller {
        RevmStateReadBridge::with_ephemeral_caller(
            db,
            caller,
            U256::from(10_000_000_000_000_000_000u128),
        )
    } else {
        RevmStateReadBridge::new(db)
    };

    let mut evm = BaseEvmFactory::new(None).create_evm(bridge, env);
    if let BaseL1FeeConfig::Explicit(ref l1_info) = ctx.l1_fee_config {
        evm.ctx_mut().chain = l1_block_info_to_revm(l1_info);
    }

    let chain_id = ctx.header.chain.chain_id().0;
    let max_fee = if fund_ephemeral_caller {
        u128::from(ctx.base_fee).saturating_add(1)
    } else {
        0
    };
    let tx_env = TxEnv::builder()
        .caller(caller)
        .kind(TxKind::Call(to))
        .data(Bytes::clone(&calldata))
        .value(U256::ZERO)
        .gas_limit(gas_limit)
        .gas_price(0)
        .max_fee_per_gas(max_fee)
        .gas_priority_fee(Some(0))
        .nonce(0)
        .chain_id(Some(chain_id))
        .build()
        .map_err(|err| SimError::InvalidTxEnv(format!("Base B20 view tx build failed: {err:?}")))?;

    let envelope = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
        chain_id,
        nonce: 0,
        gas_limit,
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: 0,
        to,
        value: U256::ZERO,
        input: calldata,
    });
    let mut base_tx = BaseTransaction::new(tx_env);
    base_tx.enveloped_tx = Some(envelope);

    let res = evm.transact(base_tx).map_err(|err| match err {
        EVMError::Database(RevmSimError(sim_err)) => sim_err,
        other => SimError::EvmExecutionError(format!("Base B20 view call failed: {other}")),
    })?;

    match res.result {
        ExecutionResult::Success { output, .. } => match output {
            Output::Call(bytes) | Output::Create(bytes, _) => Ok(bytes),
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
}
