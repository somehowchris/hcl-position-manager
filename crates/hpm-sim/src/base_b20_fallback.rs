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
use alloy_eips::eip7702::SignedAuthorization;
use alloy_eips::eip7825::MAX_TX_GAS_LIMIT_OSAKA;
use alloy_evm::{Evm as AlloyEvm, EvmEnv, EvmFactory, FromTxWithEncoded};
use alloy_primitives::{
    Address, B256, Bytes, KECCAK256_EMPTY, Log, TxKind, U256, address, keccak256,
};
use base_common_chains::ChainUpgrades;
use base_common_consensus::{Predeploys, TxDeposit};
use base_common_evm::{
    BaseEvmFactory, BaseHaltReason, BaseSpecId, BaseTime, BaseTransaction,
    L1BlockInfo as RevmL1BlockInfo, ensure_create2_deployer,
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
use revm::{
    Database as RevmDatabase, DatabaseCommit as RevmDatabaseCommit, DatabaseRef as RevmDatabaseRef,
    Inspector,
};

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
        if outcome.result.result == InstructionResult::MemoryLimitOOG {
            self.budget_exceeded = true;
        }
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
        if outcome.result.result == InstructionResult::MemoryLimitOOG {
            self.budget_exceeded = true;
        }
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

#[derive(Clone, Copy, Debug, Default)]
struct B20MemoryLimitInspector {
    memory_limit_exceeded: bool,
}

impl<CTX: ContextTr> Inspector<CTX> for B20MemoryLimitInspector {
    fn call_end(&mut self, _context: &mut CTX, _inputs: &CallInputs, outcome: &mut CallOutcome) {
        if outcome.result.result == InstructionResult::MemoryLimitOOG {
            self.memory_limit_exceeded = true;
        }
    }

    fn create_end(
        &mut self,
        _context: &mut CTX,
        _inputs: &CreateInputs,
        outcome: &mut CreateOutcome,
    ) {
        if outcome.result.result == InstructionResult::MemoryLimitOOG {
            self.memory_limit_exceeded = true;
        }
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

    // Warm EIP-2929 addresses (`caller`, `to`, `beneficiary`, precompiles) only suppress
    // redundant bare-address entries; accessed storage keys on those addresses are preserved.
    let is_warm_excluded = |addr: Address| {
        addr == caller || to == Some(addr) || addr == beneficiary || is_low_eth_precompile(addr)
    };

    let items = map
        .into_iter()
        .filter(|(addr, slots)| !slots.is_empty() || !is_warm_excluded(*addr))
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
            let hash = keccak256(&raw);
            let sim_code = SimBytecode::from_stored(raw);
            sim_code.seed_verified_hash(hash);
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
    })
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
    let mut evm = BaseEvmFactory::new(None).create_evm_with_inspector(bridge, env, inspector);

    if let BaseL1FeeConfig::Explicit(ref l1_info) = ctx.l1_fee_config {
        evm.ctx_mut().chain = l1_block_info_to_revm(l1_info);
    }

    let base_tx = BaseTransaction::from_encoded_tx(deposit, caller, raw_tx);
    let result_and_state = evm.transact(base_tx).map_err(|err| match err {
        EVMError::Database(RevmSimError(sim_err)) => sim_err,
        EVMError::Transaction(tx_err) => SimError::InvalidTxEnv(format!(
            "OP deposit transaction validation failed: {tx_err}"
        )),
        other => SimError::EvmExecutionError(format!("OP deposit execution failed: {other}")),
    })?;

    if evm.inspector().budget_exceeded {
        return Err(SimError::ResourceBudgetExceeded);
    }

    let classified = classify_b20_exec_result(result_and_state.result)?;
    let state = result_and_state.state;

    let access_list = if matches!(access_list_mode, AccessListMode::Enabled) {
        let to_addr = match deposit.to {
            TxKind::Call(addr) => Some(addr),
            TxKind::Create => None,
        };
        build_access_list(
            &state,
            &evm.inspector().accessed_addresses,
            caller,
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
        l1_fee_wei: U256::ZERO,
        operator_fee_wei: U256::ZERO,
        state_delta,
        diff_summary,
    })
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
        let converted = revm_state_to_cow_delta(&changes);
        self.delta.merge_owned(converted);
    }
}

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
            let impl_bytes = BaseTime::implementation_bytecode();
            let impl_hash = keccak256(&impl_bytes);
            let impl_code = SimBytecode::from_stored(impl_bytes);
            impl_code.seed_verified_hash(impl_hash);
            delta.insert_contract(impl_hash, impl_code);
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

    let mut evm = BaseEvmFactory::new(None).create_evm_with_inspector(
        bridge,
        env,
        B20MemoryLimitInspector::default(),
    );
    // Zero-fee view semantics: skip L1 DA and operator fee charges without touching global
    // REVM safety check toggles (`TM-22`).
    evm.ctx_mut().chain = zero_l1_block_info(ctx.block_number);

    let chain_id = ctx.header.chain.chain_id().0;
    let tx_env = TxEnv {
        tx_type: 2,
        caller,
        gas_limit,
        gas_price: 0,
        kind: TxKind::Call(to),
        value: U256::ZERO,
        data: Bytes::clone(&calldata),
        nonce: caller_nonce,
        chain_id: Some(chain_id),
        access_list: AccessList::default(),
        gas_priority_fee: Some(0),
        blob_hashes: Vec::new(),
        max_fee_per_blob_gas: 0,
        authorization_list: Vec::new(),
    };

    let envelope = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
        chain_id,
        nonce: caller_nonce,
        gas_limit,
        max_fee_per_gas: 0,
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

    if evm.inspector().memory_limit_exceeded {
        return Err(SimError::ResourceBudgetExceeded);
    }

    let gas_used = res.result.gas().tx_gas_used();
    match res.result {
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
}
