//! Concrete static-dispatch `evm2` inspector ([`HpmInspector`]).
//!
//! Captures call frames, emitted logs, Gnosis Safe `ExecutionFromModuleFailure` events, ERC-20
//! silent `false` returns, `DELEGATECALL` and EIP-7702 codehashes, Base B20 fallback triggers, and
//! `SELFDESTRUCT` traces.
//!
//! Uses [`InspectorConfig::without_steps`] for zero per-opcode stepping overhead and composes with
//! [`crate::access_list::HpmAccessListInspector`] via `evm2`'s tuple [`Inspector`] combinator with
//! zero first-party `dyn`, zero downcasting, and zero inspector cloning.

use std::collections::BTreeSet;

use alloy_primitives::{Address, B256, Bytes, Log, U256, address, b256};
use evm2::interpreter::{
    GasTracker, Host, InstrStop, Interpreter, Message, MessageKind, MessageResult, MessageResultExt,
};
use evm2::{EvmTypesHost, ExecutionError, Inspector, InspectorConfig};
use hashbrown::HashSet;
use smallvec::SmallVec;

/// Canonical fatal abort message emitted when execution exceeds `max_call_frames`.
pub const HPM_MAX_CALL_FRAMES_ERROR: &str = "hpm:max_call_frames";

/// Canonical fatal abort message emitted on Base `>= Beryl` when execution touches a Base B20
/// precompile or `[0xef]` dynamic B20 token requiring dispatch to the quarantined Base B20
/// fallback engine.
pub const HPM_B20_FALLBACK_ERROR: &str = "hpm:b20_fallback_required";

/// 4-byte ERC-20 `transfer(address,uint256)` function selector.
pub const ERC20_TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];

/// 4-byte ERC-20 `transferFrom(address,address,uint256)` function selector.
pub const ERC20_TRANSFER_FROM_SELECTOR: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];

/// 4-byte ERC-20 `approve(address,uint256)` function selector.
pub const ERC20_APPROVE_SELECTOR: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];

/// Base B20 factory precompile address (`B20FactoryStorage::ADDRESS`).
const BASE_B20_FACTORY: Address = address!("0xB20F000000000000000000000000000000000000");

/// Base activation registry precompile address (`ActivationRegistryStorage::ADDRESS`).
const BASE_ACTIVATION_REGISTRY: Address = address!("0x8453000000000000000000000000000000000001");

/// Base policy registry precompile address (`PolicyRegistryStorage::ADDRESS`).
const BASE_POLICY_REGISTRY: Address = address!("0x8453000000000000000000000000000000000002");

/// Base 2D nonce manager precompile address (`NonceManagerSlots::ADDRESS`).
const BASE_NONCE_MANAGER: Address = address!("0x813000000000000000000000000000000000aa01");

/// Base transaction-context precompile address (`TxContextStorage::ADDRESS`).
const BASE_TX_CONTEXT: Address = address!("0x813000000000000000000000000000000000aa02");

/// Single-byte sentinel stored as bytecode on Base B20 native tokens and registries.
const BASE_B20_SENTINEL_CODE: [u8; 1] = [0xef];

/// Canonical compile-time topic0 for Gnosis Safe `ExecutionFromModuleFailure(address)`.
pub const SAFE_MODULE_FAILURE_TOPIC: B256 =
    b256!("acd2c8702804128fdb0db2bb49f6d127dd0181c13fd45dbfe16de0930e2bd375");

/// Canonical compile-time topic0 for Gnosis Safe `ExecutionFromModuleSuccess(address)`.
pub const SAFE_MODULE_SUCCESS_TOPIC: B256 =
    b256!("6895c13664aa4f67288b25d7a21d7aaa34916e355fb9b6fae0a139a9085becb8");

/// Canonical event topic0 for Gnosis Safe `ExecutionFromModuleFailure(address)`.
#[must_use]
pub const fn safe_module_failure_topic() -> B256 {
    SAFE_MODULE_FAILURE_TOPIC
}

/// Canonical event topic0 for Gnosis Safe `ExecutionFromModuleSuccess(address)`.
#[must_use]
pub const fn safe_module_success_topic() -> B256 {
    SAFE_MODULE_SUCCESS_TOPIC
}

/// Returns `true` if `call_target` or its runtime `code` belongs to Base's native B20 precompiles.
///
/// Matches Base Beryl/Cobalt/Denim static registries (`B20Factory`, `ActivationRegistry`,
/// `PolicyRegistry`, `NonceManager`, `TxContext`), the `0xb2...` B20 token namespace, and the
/// single-byte `[0xef]` sentinel bytecode.
#[must_use]
pub fn is_base_b20_target(call_target: Address, code: &[u8]) -> bool {
    if code == BASE_B20_SENTINEL_CODE {
        return true;
    }
    if matches!(
        call_target,
        BASE_B20_FACTORY
            | BASE_ACTIVATION_REGISTRY
            | BASE_POLICY_REGISTRY
            | BASE_NONCE_MANAGER
            | BASE_TX_CONTEXT
    ) {
        return true;
    }
    let bytes = call_target.as_slice();
    bytes.first() == Some(&0xb2)
        && bytes
            .get(1..10)
            .is_some_and(|zeros| zeros.iter().all(|&b| b == 0))
        && matches!(bytes.get(10).copied(), Some(0 | 1))
}

/// Closed call-frame opcode classification.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed EVM call/create frame opcode ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CallFrameKind {
    /// Standard `CALL`.
    Call,
    /// Read-only `STATICCALL`.
    StaticCall,
    /// Storage-sharing `DELEGATECALL`.
    DelegateCall,
    /// Legacy `CALLCODE`.
    CallCode,
    /// `CREATE` contract deployment.
    Create,
    /// `CREATE2` deterministic contract deployment.
    Create2,
}

impl CallFrameKind {
    /// Canonical uppercase EVM opcode name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Call => "CALL",
            Self::StaticCall => "STATICCALL",
            Self::DelegateCall => "DELEGATECALL",
            Self::CallCode => "CALLCODE",
            Self::Create => "CREATE",
            Self::Create2 => "CREATE2",
        }
    }

    /// Returns `true` iff this frame opcode is strictly read-only (`STATICCALL`).
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::StaticCall)
    }
}

/// Enforcement behavior when [`HpmInspector`] observes more than `max_frames` calls/creates.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed frame-budget enforcement ontology"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FrameBudgetMode {
    /// Immediately abort execution with fatal [`HPM_MAX_CALL_FRAMES_ERROR`] so adversarial callers
    /// cannot keep spinning in a catch-loop after exhausting the frame budget (default).
    #[default]
    FatalAbort,
    /// Short-circuit each excess child frame with `InstrStop::OutOfGas` while preserving parent
    /// frame stack accounting and marking [`HpmInspector::budget_exceeded`].
    SoftOutOfGas,
}

/// Whether [`HpmInspector`] aborts with [`HPM_B20_FALLBACK_ERROR`] upon encountering a Base
/// Beryl/Cobalt/Denim B20 precompile or `[0xef]` dynamic token.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-state Base B20 fallback detection switch"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BaseB20Detection {
    /// Standard `evm2` execution without Base B20 interception (Ethereum, Optimism, Arbitrum,
    /// pre-Beryl Base).
    #[default]
    Disabled,
    /// Active on Base `>= Beryl`: triggers fatal fallback marker if any call touches a B20
    /// precompile or `[0xef]` dynamic token.
    Enabled,
}

/// Whether [`HpmInspector`] clones every emitted EVM log into [`HpmInspector::observed_logs`].
///
/// [`crate::replay::Evm2ReplaySession`] already receives committed logs directly from `evm2`'s
/// `TxResult`, so it runs with [`Self::Disabled`] to avoid dead per-`LOG` heap cloning while still
/// detecting Gnosis Safe `ExecutionFromModuleFailure` events in O(1).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-state inspector log-capture switch"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum InspectorLogCapture {
    /// Skip cloning emitted logs into `observed_logs` (Safe failure detection remains active).
    #[default]
    Disabled,
    /// Clone every emitted log into `observed_logs` for direct standalone inspector callers.
    Enabled,
}

/// Captured internal call frame recorded during local `evm2` execution (`SPEC-03 §3.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallFrame {
    /// Zero-based call stack depth (`0` = top-level transaction frame).
    pub depth: u32,
    /// Call or creation opcode kind.
    pub kind: CallFrameKind,
    /// Immediate caller address.
    pub caller: Address,
    /// Storage-context target address (`message.destination`).
    pub target: Address,
    /// Address from which runtime bytecode was loaded (`message.code_address`, which differs from
    /// `target` on `DELEGATECALL`, `CALLCODE`, and EIP-7702 delegated calls).
    pub bytecode_address: Address,
    /// Observed runtime codehash of `bytecode_address` (`message.code.hash_slow()`).
    pub codehash: B256,
    /// Native ETH value transferred in wei (`0` for `DELEGATECALL` and `STATICCALL`).
    pub value: U256,
    /// Gas limit forwarded to this frame.
    pub gas_limit: u64,
    /// Gas spent inside this frame.
    pub gas_used: u64,
    /// Call input bytes (or initcode for `CREATE` / `CREATE2`).
    pub input: Bytes,
    /// Return or revert bytes.
    pub output: Bytes,
    /// `true` iff this frame itself returned cleanly without revert or halt.
    pub succeeded: bool,
    /// `true` iff this frame AND every enclosing ancestor frame succeeded so its state effects
    /// were committed rather than rolled back by an ancestor revert.
    pub committed: bool,
}

/// Recorded Gnosis Safe `ExecutionFromModuleFailure(address)` event proving a silent inner module
/// failure even when the outer transaction returned `success = true` (`SPEC-03 §3.1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SafeModuleFailure {
    /// Safe proxy address that emitted `ExecutionFromModuleFailure`.
    pub safe_address: Address,
    /// Failing module address extracted from topic1 or log data.
    pub module_address: Address,
}

/// Recorded `SELFDESTRUCT` execution observed inside `evm2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SelfDestructRecord {
    /// Contract executing `SELFDESTRUCT`.
    pub contract: Address,
    /// Beneficiary receiving remaining native balance.
    pub beneficiary: Address,
    /// Transferred native value in wei.
    pub value: U256,
}

/// Recorded committed ERC-20 `transfer`, `transferFrom`, or `approve` call frame that returned
/// ABI `bool(false)` (32 zero bytes) without reverting (`SPEC-03 §3.1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Erc20SilentFalseReturn {
    /// Zero-based index into [`HpmInspector::frames`] of the committed call frame.
    pub frame_index: usize,
    /// Target token contract address.
    pub token: Address,
    /// Immediate caller of the token contract.
    pub caller: Address,
    /// 4-byte ERC-20 function selector (`transfer`, `transferFrom`, or `approve`).
    pub selector: [u8; 4],
}

/// Per-frame rollback checkpoint so reverted/halted call or create frames discard speculative
/// logs, Safe failures, selfdestructs, and ERC-20 silent `false` returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FrameCheckpoint {
    observed_logs: usize,
    safe_failures: usize,
    selfdestructs: usize,
    erc20_false_returns: usize,
    committed_indices: usize,
}

/// Static-dispatch `evm2` inspector with zero `dyn` and zero per-opcode step overhead.
///
/// Records the complete call tree, emitted logs, Gnosis Safe silent module failures, ERC-20
/// silent `false` returns, `SELFDESTRUCT` records, Base B20 fallback triggers, and
/// `max_frames` resource-budget enforcement.
#[derive(Clone, Debug)]
pub struct HpmInspector {
    /// Maximum allowed call/create frames before tripping resource exhaustion.
    max_frames: usize,
    /// How `max_frames` exhaustion is enforced (`FatalAbort` vs `SoftOutOfGas`).
    budget_mode: FrameBudgetMode,
    /// Whether calls to Base B20 precompiles / `[0xef]` dynamic tokens trigger fallback abort.
    base_b20_detection: BaseB20Detection,
    /// Whether emitted logs are cloned into `observed_logs` (`Disabled` in `Evm2ReplaySession`).
    log_capture: InspectorLogCapture,
    /// Completed or active frames in call-start order.
    frames: Vec<CallFrame>,
    /// Stack of open frame indices into `frames`.
    active_stack: Vec<usize>,
    /// Per-frame checkpoints so reverted/halted frames roll back speculative observations.
    frame_checkpoints: Vec<FrameCheckpoint>,
    /// Indices into `frames` whose `committed` flag is currently `true`, checkpointed per frame
    /// so ancestor reverts roll back only actually committed descendants in O(N) total time.
    committed_indices: SmallVec<[usize; 64]>,
    /// Committed (non-reverted) logs observed during execution (populated only when
    /// `log_capture == InspectorLogCapture::Enabled`).
    observed_logs: Vec<Log>,
    /// Detected Gnosis Safe `ExecutionFromModuleFailure` logs from non-reverted frames only.
    safe_module_failures: Vec<SafeModuleFailure>,
    /// Detected runtime `SELFDESTRUCT` executions from non-reverted frames only.
    selfdestructs: Vec<SelfDestructRecord>,
    /// Detected committed ERC-20 `transfer`/`transferFrom`/`approve` frames returning `bool(false)`.
    erc20_silent_false_returns: Vec<Erc20SilentFalseReturn>,
    /// Set if the frame budget was exceeded.
    budget_exceeded: bool,
    /// Set if a Base B20 precompile or `[0xef]` dynamic token call triggered fallback abort.
    b20_fallback_required: bool,
    /// Number of currently open frames short-circuited in [`FrameBudgetMode::SoftOutOfGas`] so
    /// their matching `call_end`/`create_end` callbacks do not pop parent checkpoints.
    untracked_depth: usize,
}

impl Default for HpmInspector {
    fn default() -> Self {
        Self::new(4_096)
    }
}

impl HpmInspector {
    /// Creates a new [`HpmInspector`] with an explicit call-frame cap and default
    /// [`FrameBudgetMode::FatalAbort`] / [`BaseB20Detection::Disabled`] /
    /// [`InspectorLogCapture::Enabled`] policy.
    #[must_use]
    pub const fn new(max_frames: usize) -> Self {
        Self {
            max_frames,
            budget_mode: FrameBudgetMode::FatalAbort,
            base_b20_detection: BaseB20Detection::Disabled,
            log_capture: InspectorLogCapture::Enabled,
            frames: Vec::new(),
            active_stack: Vec::new(),
            frame_checkpoints: Vec::new(),
            committed_indices: SmallVec::new_const(),
            observed_logs: Vec::new(),
            safe_module_failures: Vec::new(),
            selfdestructs: Vec::new(),
            erc20_silent_false_returns: Vec::new(),
            budget_exceeded: false,
            b20_fallback_required: false,
            untracked_depth: 0,
        }
    }

    /// Configures how `max_frames` exhaustion is handled.
    #[must_use]
    pub const fn with_budget_mode(mut self, mode: FrameBudgetMode) -> Self {
        self.budget_mode = mode;
        self
    }

    /// Configures Base Beryl/Cobalt/Denim B20 precompile & `[0xef]` dynamic token detection.
    #[must_use]
    pub const fn with_base_b20_detection(mut self, mode: BaseB20Detection) -> Self {
        self.base_b20_detection = mode;
        self
    }

    /// Configures whether emitted logs are cloned into [`Self::observed_logs`].
    #[must_use]
    pub const fn with_log_capture(mut self, mode: InspectorLogCapture) -> Self {
        self.log_capture = mode;
        self
    }

    /// Resets per-transaction buffers and updates configuration in place for zero-allocation
    /// inspector reuse across sequential transactions.
    pub(crate) fn reset_with_config(
        &mut self,
        max_frames: usize,
        b20_detection: BaseB20Detection,
        log_capture: InspectorLogCapture,
    ) {
        self.reset();
        self.max_frames = max_frames;
        self.budget_mode = FrameBudgetMode::FatalAbort;
        self.base_b20_detection = b20_detection;
        self.log_capture = log_capture;
    }

    /// Clears all per-transaction buffers and status flags while preserving allocated capacity
    /// and configuration (`max_frames`, `budget_mode`, `base_b20_detection`).
    pub fn reset(&mut self) {
        self.frames.clear();
        self.active_stack.clear();
        self.frame_checkpoints.clear();
        self.committed_indices.clear();
        self.observed_logs.clear();
        self.safe_module_failures.clear();
        self.selfdestructs.clear();
        self.erc20_silent_false_returns.clear();
        self.budget_exceeded = false;
        self.b20_fallback_required = false;
        self.untracked_depth = 0;
    }

    /// Configured maximum call-frame budget.
    #[must_use]
    pub const fn max_frames(&self) -> usize {
        self.max_frames
    }

    /// Recorded call frames in execution order.
    #[must_use]
    pub fn frames(&self) -> &[CallFrame] {
        &self.frames
    }

    /// Consumes the inspector and returns recorded call frames without cloning.
    #[must_use]
    pub fn into_frames(self) -> Vec<CallFrame> {
        self.frames
    }

    /// Takes recorded call frames out of the inspector without cloning.
    #[must_use]
    pub fn take_frames(&mut self) -> Vec<CallFrame> {
        self.committed_indices.clear();
        std::mem::take(&mut self.frames)
    }

    /// All committed logs observed by the inspector.
    #[must_use]
    pub fn observed_logs(&self) -> &[Log] {
        &self.observed_logs
    }

    /// Takes observed committed logs out of the inspector without cloning.
    #[must_use]
    pub fn take_observed_logs(&mut self) -> Vec<Log> {
        std::mem::take(&mut self.observed_logs)
    }

    /// Detected Gnosis Safe silent module failures from committed frames.
    #[must_use]
    pub fn safe_module_failures(&self) -> &[SafeModuleFailure] {
        &self.safe_module_failures
    }

    /// Takes detected Gnosis Safe silent module failures without cloning.
    #[must_use]
    pub fn take_safe_module_failures(&mut self) -> Vec<SafeModuleFailure> {
        std::mem::take(&mut self.safe_module_failures)
    }

    /// Detected runtime `SELFDESTRUCT` records from committed frames.
    #[must_use]
    pub fn selfdestructs(&self) -> &[SelfDestructRecord] {
        &self.selfdestructs
    }

    /// Takes detected `SELFDESTRUCT` records without cloning.
    #[must_use]
    pub fn take_selfdestructs(&mut self) -> Vec<SelfDestructRecord> {
        std::mem::take(&mut self.selfdestructs)
    }

    /// Detected committed ERC-20 `transfer`/`transferFrom`/`approve` frames that returned
    /// ABI `bool(false)` without reverting.
    #[must_use]
    pub fn erc20_silent_false_returns(&self) -> &[Erc20SilentFalseReturn] {
        &self.erc20_silent_false_returns
    }

    /// Takes detected ERC-20 silent `false` returns without cloning.
    #[must_use]
    pub fn take_erc20_silent_false_returns(&mut self) -> Vec<Erc20SilentFalseReturn> {
        std::mem::take(&mut self.erc20_silent_false_returns)
    }

    /// Returns `true` if execution exceeded the configured `max_frames` resource budget.
    #[must_use]
    pub const fn budget_exceeded(&self) -> bool {
        self.budget_exceeded
    }

    /// Returns `true` if execution intercepted a Base B20 precompile or `[0xef]` dynamic token
    /// and aborted for fallback replay.
    #[must_use]
    pub const fn b20_fallback_required(&self) -> bool {
        self.b20_fallback_required
    }

    /// Returns the deepest failed call frame (if any) for accurate revert attribution.
    #[must_use]
    pub fn deepest_failed_frame(&self) -> Option<&CallFrame> {
        self.frames
            .iter()
            .filter(|f| !f.succeeded)
            .max_by_key(|f| f.depth)
    }

    /// Returns `true` if any committed call frame transfers native ETH (`value > 0`), deploys a
    /// contract (`CREATE` / `CREATE2`), or if any committed `SELFDESTRUCT` occurred (`FC-10` / `B3`).
    #[must_use]
    pub fn has_committed_state_changing_frames(
        frames: &[CallFrame],
        selfdestructs: &[SelfDestructRecord],
    ) -> bool {
        !selfdestructs.is_empty()
            || frames.iter().any(|f| {
                f.committed
                    && (!f.value.is_zero()
                        || matches!(f.kind, CallFrameKind::Create | CallFrameKind::Create2))
            })
    }

    /// Scans a committed transaction's final log slice for Gnosis Safe
    /// `ExecutionFromModuleFailure(address)` events.
    #[must_use]
    pub fn detect_safe_failures_in_logs(logs: &[Log]) -> Vec<SafeModuleFailure> {
        let failure_topic = safe_module_failure_topic();
        let mut out = Vec::new();
        for log in logs {
            if log.topics().first().copied() == Some(failure_topic) {
                let module_addr = extract_safe_module_address(log);
                out.push(SafeModuleFailure {
                    safe_address: log.address,
                    module_address: module_addr,
                });
            }
        }
        out
    }

    /// Scans committed logs for Gnosis Safe `ExecutionFromModuleFailure(address)` events emitted
    /// specifically by verified Safe addresses (and optionally matching `expected_module`), plus
    /// checks committed top-level/internal calls to verified Safes invoking
    /// `execTransactionFromModule` (`0x468721a7`) or `execTransactionFromModuleReturnData`
    /// (`0x5229073f`) that returned ABI `bool(false)` without reverting!
    #[must_use]
    pub fn detect_verified_safe_failures(
        committed_logs: &[Log],
        frames: &[CallFrame],
        verified_safes: &BTreeSet<Address>,
        expected_module: Option<Address>,
    ) -> Vec<SafeModuleFailure> {
        const EXEC_FROM_MODULE_SEL: [u8; 4] = [0x46, 0x87, 0x21, 0xa7];
        const EXEC_FROM_MODULE_RET_SEL: [u8; 4] = [0x52, 0x29, 0x07, 0x3f];

        if verified_safes.is_empty() || (committed_logs.is_empty() && frames.is_empty()) {
            return Vec::new();
        }

        let failure_topic = safe_module_failure_topic();
        let mut dedup = SafeFailureDedup::new();

        for log in committed_logs {
            if log.topics().first().copied() != Some(failure_topic) {
                continue;
            }
            let module_address = extract_safe_module_address(log);
            if let Some(exp_mod) = expected_module
                && module_address != exp_mod
            {
                continue;
            }
            if !verified_safes.contains(&log.address) {
                continue;
            }
            dedup.push_unique(SafeModuleFailure {
                safe_address: log.address,
                module_address,
            });
        }

        // Also check the actual return value of committed Safe module calls: if a verified Safe
        // committed at the EVM level (no enclosing ancestor reverted) but returned `bool(false)` in
        // word 0, record a failure attributed strictly to the actual `frame.caller` (filtering by
        // `expected_module` when provided so a different caller is never misattributed!).
        //
        // Apply O(1) structural prefilters (`committed`, output/input lengths, `expected_module`,
        // 4-byte Safe selector, and 32-byte zero word0) BEFORE querying `verified_safes`.
        for frame in frames {
            if !frame.committed || frame.output.len() < 32 || frame.input.len() < 4 {
                continue;
            }
            if let Some(exp_mod) = expected_module
                && frame.caller != exp_mod
            {
                continue;
            }
            let Some(sel) = frame.input.get(0..4) else {
                continue;
            };
            if sel != EXEC_FROM_MODULE_SEL && sel != EXEC_FROM_MODULE_RET_SEL {
                continue;
            }
            if frame.output.get(0..32) != Some([0u8; 32].as_slice()) {
                continue;
            }
            if !verified_safes.contains(&frame.target) {
                continue;
            }
            dedup.push_unique(SafeModuleFailure {
                safe_address: frame.target,
                module_address: frame.caller,
            });
        }

        dedup.into_vec()
    }

    /// Scans recorded call frames for committed non-read-only ERC-20 `transfer`, `transferFrom`,
    /// or `approve` calls that silently returned ABI `bool(false)` (32 zero bytes).
    ///
    /// Empty return data is intentionally NOT flagged here because ERC-721 `approve`/`transferFrom`
    /// and legacy void-returning tokens (e.g., Mainnet USDT) return 0 bytes; allowlist enforcement
    /// for empty returns is evaluated separately on `Multicall3` outputs.
    #[must_use]
    pub fn detect_erc20_silent_false_returns(frames: &[CallFrame]) -> Vec<Erc20SilentFalseReturn> {
        frames
            .iter()
            .enumerate()
            .filter_map(|(frame_index, frame)| check_frame_erc20_silent_false(frame_index, frame))
            .collect()
    }

    fn current_checkpoint(&self) -> FrameCheckpoint {
        FrameCheckpoint {
            observed_logs: self.observed_logs.len(),
            safe_failures: self.safe_module_failures.len(),
            selfdestructs: self.selfdestructs.len(),
            erc20_false_returns: self.erc20_silent_false_returns.len(),
            committed_indices: self.committed_indices.len(),
        }
    }

    fn rollback_to(&mut self, mark: FrameCheckpoint) {
        self.observed_logs.truncate(mark.observed_logs);
        self.safe_module_failures.truncate(mark.safe_failures);
        self.selfdestructs.truncate(mark.selfdestructs);
        self.erc20_silent_false_returns
            .truncate(mark.erc20_false_returns);
        if let Some(tail) = self.committed_indices.get(mark.committed_indices..) {
            for &idx in tail {
                if let Some(frame) = self.frames.get_mut(idx) {
                    frame.committed = false;
                }
            }
            self.committed_indices.truncate(mark.committed_indices);
        }
    }

    fn handle_budget_exceeded<T: EvmTypesHost>(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        message: &Message<T>,
    ) -> Option<MessageResult<T>> {
        self.budget_exceeded = true;
        match self.budget_mode {
            FrameBudgetMode::FatalAbort => {
                // `evm2`'s `execute_message_inspected` checks `frame.take_error()` BEFORE `halted`
                // and skips `call_end`/`create_end` on `Err`, so `untracked_depth` stays 0 and
                // execution unwinds immediately even on a top-level OOG halted frame!
                let _ = interp.fail(ExecutionError::Fatal(HPM_MAX_CALL_FRAMES_ERROR.into()));
                None
            }
            FrameBudgetMode::SoftOutOfGas => {
                // `evm2` always invokes `call_end`/`create_end` whenever `result` is `Ok(...)`
                // (both when our override applies and when a top-level runtime-OOG `halted` result
                // supersedes the override). Track the skipped frame only on this non-fatal path.
                let is_top_level = message.depth == interp.host().initial_call_depth();
                if !is_top_level || !self.active_stack.is_empty() || self.max_frames == 0 {
                    self.untracked_depth = self.untracked_depth.saturating_add(1);
                }
                Some(MessageResultExt {
                    stop: InstrStop::OutOfGas,
                    gas: GasTracker::new_spent_with_reservoir(message.gas_limit, message.reservoir),
                    ..MessageResultExt::default()
                })
            }
        }
    }

    fn finish_frame<E>(&mut self, result: &MessageResultExt<E>, deployed_address: Option<Address>) {
        if result.stop == InstrStop::MemoryLimitOOG {
            self.budget_exceeded = true;
        }
        if self.untracked_depth > 0 {
            self.untracked_depth = self.untracked_depth.saturating_sub(1);
            return;
        }
        let succeeded = result.is_success();
        if let Some(mark) = self.frame_checkpoints.pop()
            && !succeeded
        {
            self.rollback_to(mark);
        }
        if let Some(frame_idx) = self.active_stack.pop()
            && let Some(frame) = self.frames.get_mut(frame_idx)
        {
            if let Some(deployed) = deployed_address {
                frame.target = deployed;
                frame.bytecode_address = deployed;
            }
            frame.gas_used = result.gas.spent();
            frame.output = Bytes::clone(&result.output);
            frame.succeeded = succeeded;
            frame.committed = succeeded;
            if succeeded {
                self.committed_indices.push(frame_idx);
                if let Some(silent_false) = check_frame_erc20_silent_false(frame_idx, frame) {
                    self.erc20_silent_false_returns.push(silent_false);
                }
            }
        }
    }
}

/// Order-preserving deduplicator for [`SafeModuleFailure`] that avoids heap-allocating a dedup
/// set for the common `<= 8` failure case and spills to `HashSet` above 8 unique entries.
struct SafeFailureDedup {
    out: Vec<SafeModuleFailure>,
    seen_large: Option<HashSet<(Address, Address)>>,
}

impl SafeFailureDedup {
    #[inline]
    const fn new() -> Self {
        Self {
            out: Vec::new(),
            seen_large: None,
        }
    }

    #[inline]
    fn push_unique(&mut self, failure: SafeModuleFailure) {
        let key = (failure.safe_address, failure.module_address);
        if let Some(set) = &mut self.seen_large {
            if set.insert(key) {
                self.out.push(failure);
            }
            return;
        }
        if self
            .out
            .iter()
            .any(|f| f.safe_address == key.0 && f.module_address == key.1)
        {
            return;
        }
        self.out.push(failure);
        if self.out.len() > 8 {
            let mut set = HashSet::with_capacity(64);
            for existing in &self.out {
                set.insert((existing.safe_address, existing.module_address));
            }
            self.seen_large = Some(set);
        }
    }

    #[inline]
    fn into_vec(self) -> Vec<SafeModuleFailure> {
        self.out
    }
}

fn extract_erc20_bool_selector(input: &[u8]) -> Option<[u8; 4]> {
    let sel = <[u8; 4]>::try_from(input.get(0..4)?).ok()?;
    matches!(
        sel,
        ERC20_TRANSFER_SELECTOR | ERC20_TRANSFER_FROM_SELECTOR | ERC20_APPROVE_SELECTOR
    )
    .then_some(sel)
}

fn check_frame_erc20_silent_false(
    frame_index: usize,
    frame: &CallFrame,
) -> Option<Erc20SilentFalseReturn> {
    if !frame.committed
        || frame.output.len() != 32
        || frame.kind.is_read_only()
        || matches!(frame.kind, CallFrameKind::Create | CallFrameKind::Create2)
        || frame.output.as_ref() != [0u8; 32]
    {
        return None;
    }
    let selector = extract_erc20_bool_selector(frame.input.as_ref())?;
    Some(Erc20SilentFalseReturn {
        frame_index,
        token: frame.target,
        caller: frame.caller,
        selector,
    })
}

fn extract_safe_module_address(log: &Log) -> Address {
    // Indexed variant: ExecutionFromModuleFailure(address indexed module) -> topic[1]
    if let Some(topic1) = log.topics().get(1) {
        return Address::from_word(*topic1);
    }
    // Unindexed variant: ExecutionFromModuleFailure(address module) -> data[12..32]
    if let Some(slice) = log.data.data.get(12..32) {
        return Address::from_slice(slice);
    }
    Address::ZERO
}

impl<T: EvmTypesHost> Inspector<T> for HpmInspector {
    #[inline]
    fn inspector_config(&self) -> InspectorConfig {
        InspectorConfig::without_steps()
    }

    fn log(&mut self, log: &Log, _host: &mut T::Host<'_>) {
        if log.topics().first().copied() == Some(SAFE_MODULE_FAILURE_TOPIC) {
            let module_address = extract_safe_module_address(log);
            self.safe_module_failures.push(SafeModuleFailure {
                safe_address: log.address,
                module_address,
            });
        }
        if self.log_capture == InspectorLogCapture::Enabled {
            self.observed_logs.push(log.clone());
        }
    }

    fn call(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        message: &mut Message<T>,
    ) -> Option<MessageResult<T>> {
        if self.base_b20_detection == BaseB20Detection::Enabled
            && is_base_b20_target(message.call_target, message.code.original_byte_slice())
        {
            self.b20_fallback_required = true;
            let _ = interp.fail(ExecutionError::Fatal(HPM_B20_FALLBACK_ERROR.into()));
            return None;
        }
        if self.frames.len() >= self.max_frames {
            return self.handle_budget_exceeded(interp, message);
        }
        let kind = match message.kind {
            MessageKind::StaticCall => CallFrameKind::StaticCall,
            MessageKind::DelegateCall => CallFrameKind::DelegateCall,
            MessageKind::CallCode => CallFrameKind::CallCode,
            _ => CallFrameKind::Call,
        };
        let depth = u32::try_from(self.active_stack.len()).unwrap_or(u32::MAX);
        // `DELEGATECALL` carries the parent's apparent `msg.value` in `message.value` without
        // transferring ETH, whereas `CALL` and `CALLCODE` transfer `message.value`.
        let value = match message.kind {
            MessageKind::Call | MessageKind::CallCode => message.value,
            _ => U256::ZERO,
        };
        let input_bytes = message.input.to_bytes(interp.memory());
        let codehash = message.code.hash_slow();
        let frame_idx = self.frames.len();
        self.frames.push(CallFrame {
            depth,
            kind,
            caller: message.caller,
            target: message.destination,
            bytecode_address: message.code_address,
            codehash,
            value,
            gas_limit: message.gas_limit,
            gas_used: 0,
            input: input_bytes,
            output: Bytes::new(),
            succeeded: false,
            committed: false,
        });
        self.active_stack.push(frame_idx);
        let mark = self.current_checkpoint();
        self.frame_checkpoints.push(mark);
        None
    }

    fn call_end(
        &mut self,
        _interp: &mut Interpreter<'_, '_, T>,
        _message: &Message<T>,
        result: &mut MessageResult<T>,
    ) {
        self.finish_frame(result, None);
    }

    fn create(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        message: &mut Message<T>,
    ) -> Option<MessageResult<T>> {
        if self.frames.len() >= self.max_frames {
            return self.handle_budget_exceeded(interp, message);
        }
        let kind = match message.kind {
            MessageKind::Create => CallFrameKind::Create,
            _ => CallFrameKind::Create2,
        };
        let depth = u32::try_from(self.active_stack.len()).unwrap_or(u32::MAX);
        let input_bytes = message.input.to_bytes(interp.memory());
        let frame_idx = self.frames.len();
        self.frames.push(CallFrame {
            depth,
            kind,
            caller: message.caller,
            target: message.destination,
            bytecode_address: message.destination,
            codehash: B256::ZERO,
            value: message.value,
            gas_limit: message.gas_limit,
            gas_used: 0,
            input: input_bytes,
            output: Bytes::new(),
            succeeded: false,
            committed: false,
        });
        self.active_stack.push(frame_idx);
        let mark = self.current_checkpoint();
        self.frame_checkpoints.push(mark);
        None
    }

    fn create_end(
        &mut self,
        _interp: &mut Interpreter<'_, '_, T>,
        _message: &Message<T>,
        result: &mut MessageResult<T>,
    ) {
        let deployed = result.created_address;
        self.finish_frame(result, deployed);
    }

    fn selfdestruct(
        &mut self,
        contract: &Address,
        target: &Address,
        value: &U256,
        _host: &mut T::Host<'_>,
    ) {
        self.selfdestructs.push(SelfDestructRecord {
            contract: *contract,
            beneficiary: *target,
            value: *value,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_list::HpmAccessListInspector;
    use alloy_consensus::TxEip1559;
    use alloy_consensus::transaction::Recovered;
    use alloy_eips::eip2930::AccessList;
    use alloy_primitives::{TxKind, address, keccak256};
    use evm2::bytecode::Bytecode;
    use evm2::env::BlockEnvExt;
    use evm2::ethereum::{TxEnvelope, ethereum_tx_registry};
    use evm2::evm::{AccountInfo, InMemoryDB};
    use evm2::registry::HandlerError;
    use evm2::{BaseEvmTypes, Evm, Precompiles, SpecId};

    fn make_evm(db: InMemoryDB) -> Evm<'static, BaseEvmTypes> {
        let block = BlockEnvExt {
            gas_limit: U256::from(30_000_000u64),
            basefee: U256::from(1u64),
            ..BlockEnvExt::default()
        };
        Evm::<BaseEvmTypes>::new(
            SpecId::OSAKA,
            block,
            ethereum_tx_registry(SpecId::OSAKA),
            db,
            Precompiles::base(SpecId::OSAKA),
        )
    }

    fn make_tx(
        sender: Address,
        to: Address,
        value: U256,
        input: Bytes,
        gas_limit: u64,
    ) -> Recovered<TxEnvelope> {
        let tx = TxEip1559 {
            chain_id: 1,
            nonce: 0,
            gas_limit,
            max_fee_per_gas: 10,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(to),
            value,
            input,
            access_list: AccessList::default(),
        };
        Recovered::new_unchecked(TxEnvelope::Eip1559(tx), sender)
    }

    fn recursive_fixture_db(sender: Address, outer: Address, recursive: Address) -> InMemoryDB {
        // Recursive contract unconditionally calls itself and ignores failure.
        let recursive_code: Vec<u8> = vec![
            0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x30, 0x5A, 0xF1, 0x50,
            0x00,
        ];
        // Outer contract calls `recursive`, pops success flag, and finishes with STOP.
        let mut outer_code: Vec<u8> = vec![
            0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73,
        ];
        outer_code.extend_from_slice(recursive.as_slice());
        outer_code.extend_from_slice(&[0x5A, 0xF1, 0x50, 0x00]);

        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &sender,
            AccountInfo::default().with_balance(U256::from(10_000_000_000_000_000_000u128)),
        );
        db.insert_account_info(
            &outer,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(outer_code))),
        );
        db.insert_account_info(
            &recursive,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(recursive_code))),
        );
        db
    }

    #[test]
    fn max_frames_fatal_abort_halts_immediately_with_budget_flag() {
        let sender = address!("0x1000000000000000000000000000000000000001");
        let outer = address!("0x5000000000000000000000000000000000000005");
        let recursive = address!("0x4000000000000000000000000000000000000004");

        let mut evm = make_evm(recursive_fixture_db(sender, outer, recursive));
        let tx = make_tx(sender, outer, U256::ZERO, Bytes::new(), 500_000);
        let mut insp = HpmInspector::new(3);

        let err = evm
            .transact_with_inspector(&tx, &mut insp)
            .expect_err("fatal budget abort must return HandlerError::Fatal");
        assert!(
            matches!(err, HandlerError::Fatal(_)),
            "expected fatal handler error, got {err:?}"
        );
        assert!(
            insp.budget_exceeded(),
            "budget_exceeded must be set on fatal frame cap"
        );
        assert_eq!(
            insp.frames().len(),
            3,
            "inspector must stop recording once max_frames is reached"
        );
        assert_eq!(
            insp.untracked_depth, 0,
            "fatal abort must never leave dangling untracked_depth"
        );
    }

    #[test]
    fn max_frames_soft_cap_halts_subcalls_without_corrupting_parent_stack() {
        let sender = address!("0x1000000000000000000000000000000000000001");
        let outer = address!("0x5000000000000000000000000000000000000005");
        let recursive = address!("0x4000000000000000000000000000000000000004");

        let mut evm = make_evm(recursive_fixture_db(sender, outer, recursive));
        let tx = make_tx(sender, outer, U256::ZERO, Bytes::new(), 500_000);
        let mut insp = HpmInspector::new(3).with_budget_mode(FrameBudgetMode::SoftOutOfGas);

        let result = evm
            .transact_with_inspector(&tx, &mut insp)
            .expect("soft cap execution succeeds")
            .discard();
        assert!(
            result.is_success(),
            "outer caller catching inner OOG must still succeed"
        );
        assert!(
            insp.budget_exceeded(),
            "budget_exceeded must be set in soft cap mode"
        );
        assert_eq!(insp.frames().len(), 3, "exact max_frames recorded");
        assert_eq!(insp.untracked_depth, 0, "untracked_depth must balance to 0");
        assert!(
            insp.active_stack.is_empty(),
            "active_stack must balance to empty"
        );
        assert!(
            insp.frame_checkpoints.is_empty(),
            "frame_checkpoints must balance to empty"
        );
        assert!(
            insp.frames()
                .first()
                .is_some_and(|f| f.depth == 0 && f.target == outer && f.succeeded && f.committed),
            "depth-0 parent frame must remain succeeded & committed: {:?}",
            insp.frames()
        );
    }

    #[test]
    fn delegatecall_and_eip7702_capture_code_address_codehash_and_zero_apparent_value() {
        let sender = address!("0x1000000000000000000000000000000000000001");
        let proxy = address!("0x2000000000000000000000000000000000000002");
        let impl_addr = address!("0x3000000000000000000000000000000000000003");
        let eoa_7702 = address!("0x7700000000000000000000000000000000000077");

        // Implementation: STOP (1 byte)
        let impl_bytes = Bytes::from_static(&[0x00]);
        let impl_hash = keccak256(&impl_bytes);

        // Proxy: DELEGATECALL(gas=GAS, addr=impl_addr, argOff=0, argSize=0, retOff=0, retSize=0), POP, STOP
        let mut proxy_code = vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73];
        proxy_code.extend_from_slice(impl_addr.as_slice());
        proxy_code.extend_from_slice(&[0x5A, 0xF4, 0x50, 0x00]);

        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &sender,
            AccountInfo::default().with_balance(U256::from(10_000_000_000_000_000_000u128)),
        );
        db.insert_account_info(
            &proxy,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(proxy_code))),
        );
        db.insert_account_info(
            &impl_addr,
            AccountInfo::default().with_code(Bytecode::new_legacy(impl_bytes)),
        );
        db.insert_account_info(
            &eoa_7702,
            AccountInfo::default().with_code(Bytecode::new_eip7702(impl_addr)),
        );

        let mut evm = make_evm(db);

        // 1. Value-bearing CALL into proxy -> DELEGATECALL into impl_addr
        let tx = make_tx(sender, proxy, U256::from(1_000u64), Bytes::new(), 200_000);
        let mut insp = HpmInspector::default();
        let res = evm
            .transact_with_inspector(&tx, &mut insp)
            .expect("proxy tx succeeds")
            .discard();
        assert!(res.is_success(), "proxy tx must succeed");
        assert_eq!(insp.frames().len(), 2, "must record outer + delegatecall");
        let dc = insp.frames().get(1).expect("delegatecall frame");
        assert_eq!(dc.kind, CallFrameKind::DelegateCall, "kind is DELEGATECALL");
        assert_eq!(dc.target, proxy, "DELEGATECALL storage target is proxy");
        assert_eq!(
            dc.bytecode_address, impl_addr,
            "DELEGATECALL bytecode_address is impl_addr"
        );
        assert_eq!(dc.codehash, impl_hash, "DELEGATECALL codehash matches impl");
        assert_eq!(
            dc.value,
            U256::ZERO,
            "DELEGATECALL must NOT report parent apparent msg.value as ETH transfer"
        );

        // 2. Direct CALL into EIP-7702 delegated EOA -> resolves bytecode_address = impl_addr
        insp.reset();
        let tx_7702 = make_tx(sender, eoa_7702, U256::ZERO, Bytes::new(), 200_000);
        let res_7702 = evm
            .transact_with_inspector(&tx_7702, &mut insp)
            .expect("7702 tx succeeds")
            .discard();
        assert!(res_7702.is_success(), "7702 tx must succeed");
        let f0 = insp.frames().first().expect("7702 top frame");
        assert_eq!(f0.target, eoa_7702, "7702 storage target is delegated EOA");
        assert_eq!(
            f0.bytecode_address, impl_addr,
            "7702 bytecode_address is resolved delegate"
        );
        assert_eq!(
            f0.codehash, impl_hash,
            "7702 codehash is delegate runtime codehash"
        );
    }

    #[test]
    fn erc20_silent_false_return_detected_and_rolled_back_on_parent_revert() {
        let sender = address!("0x1000000000000000000000000000000000000001");
        let bad_token = address!("0x2000000000000000000000000000000000000002");
        let reverting_caller = address!("0x3000000000000000000000000000000000000003");

        // Token contract: RETURN(0, 32) -> returns 32 zero bytes (ABI bool(false)) cleanly!
        let bad_token_code = vec![0x60, 0x20, 0x60, 0x00, 0xF3];

        // Reverting caller: copies 4-byte transfer selector to memory[0..4], CALLs bad_token,
        // then REVERT(0, 0)!
        let mut rev_code = vec![
            0x63, 0xa9, 0x05, 0x9c, 0xbb, // PUSH4 transfer selector
            0x60, 0xE0, 0x1B, // SHL 224 -> left-aligned
            0x60, 0x00, 0x52, // MSTORE at 0
            0x60, 0x20, 0x60, 0x20, // retSize=32, retOff=32
            0x60, 0x04, 0x60, 0x00, // argSize=4, argOff=0
            0x60, 0x00, // value=0
            0x73, // PUSH20 bad_token
        ];
        rev_code.extend_from_slice(bad_token.as_slice());
        rev_code.extend_from_slice(&[
            0x5A, 0xF1, 0x50, // GAS, CALL, POP
            0x60, 0x00, 0x60, 0x00, 0xFD, // REVERT(0, 0)
        ]);

        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &sender,
            AccountInfo::default().with_balance(U256::from(10_000_000_000_000_000_000u128)),
        );
        db.insert_account_info(
            &bad_token,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(bad_token_code))),
        );
        db.insert_account_info(
            &reverting_caller,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(rev_code))),
        );

        let mut evm = make_evm(db);

        // 1. Committed direct transfer returning bool(false) -> MUST be detected!
        let mut insp = HpmInspector::default();
        let tx_ok = make_tx(
            sender,
            bad_token,
            U256::ZERO,
            Bytes::from_static(&ERC20_TRANSFER_SELECTOR),
            100_000,
        );
        let res_ok = evm
            .transact_with_inspector(&tx_ok, &mut insp)
            .expect("direct call executes")
            .discard();
        assert!(res_ok.is_success(), "bad token returns without reverting");
        assert_eq!(
            insp.erc20_silent_false_returns().len(),
            1,
            "committed ERC-20 false return must be captured"
        );
        assert_eq!(
            insp.erc20_silent_false_returns()
                .first()
                .map(|r| (r.token, r.selector)),
            Some((bad_token, ERC20_TRANSFER_SELECTOR)),
            "captured token and selector must match"
        );

        // 2. Inner transfer returning bool(false) inside REVERTED parent -> MUST roll back!
        insp.reset();
        let tx_rev = make_tx(sender, reverting_caller, U256::ZERO, Bytes::new(), 200_000);
        let res_rev = evm
            .transact_with_inspector(&tx_rev, &mut insp)
            .expect("reverting caller executes")
            .discard();
        assert!(res_rev.is_revert(), "outer caller must revert");
        assert!(
            insp.erc20_silent_false_returns().is_empty(),
            "rolled-back child ERC-20 false return must not remain committed"
        );
        assert!(
            HpmInspector::detect_erc20_silent_false_returns(insp.frames()).is_empty(),
            "static frame scan must agree on rolled-back frames"
        );
    }

    #[test]
    fn base_b20_detection_aborts_cleanly_for_fallback_and_composes_with_access_list() {
        let sender = address!("0x1000000000000000000000000000000000000001");
        let b20_token = address!("0xb200000000000000000000000000000000001234");
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &sender,
            AccountInfo::default().with_balance(U256::from(10_000_000_000_000_000_000u128)),
        );
        db.insert_account_info(
            &b20_token,
            AccountInfo::default().with_code(Bytecode::from_stored(Bytes::from_static(&[0xef]))),
        );

        let mut evm = make_evm(db);
        let tx = make_tx(sender, b20_token, U256::ZERO, Bytes::new(), 100_000);
        let mut pair = (
            HpmInspector::new(64).with_base_b20_detection(BaseB20Detection::Enabled),
            HpmAccessListInspector::new(),
        );
        let err = evm
            .transact_with_inspector(&tx, &mut pair)
            .expect_err("Base B20 token call must trigger fatal fallback marker");
        assert!(
            matches!(err, HandlerError::Fatal(_)),
            "expected fatal fallback abort, got {err:?}"
        );
        assert!(
            pair.0.b20_fallback_required(),
            "b20_fallback_required flag must be set"
        );
    }

    #[test]
    fn top_level_runtime_oog_balances_inspector_stacks_cleanly() {
        let sender = address!("0x1000000000000000000000000000000000000001");
        let empty_recipient = address!("0x9900000000000000000000000000000000000099");

        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &sender,
            AccountInfo::default().with_balance(U256::from(10_000_000_000_000_000_000u128)),
        );
        let block = BlockEnvExt {
            gas_limit: U256::from(30_000_000u64),
            basefee: U256::from(1u64),
            ..BlockEnvExt::default()
        };
        let mut evm = Evm::<BaseEvmTypes>::new(
            SpecId::AMSTERDAM,
            block,
            ethereum_tx_registry(SpecId::AMSTERDAM),
            db,
            Precompiles::base(SpecId::AMSTERDAM),
        );

        // Under Amsterdam (EIP-2780/EIP-8037), 21_000 gas covers the intrinsic cost of a
        // value transfer to an empty account, then halts OOG in the runtime gas phase before
        // executing bytecode — exercising `execute_halted_message` (`#849 §3.2`).
        let tx = make_tx(
            sender,
            empty_recipient,
            U256::from(1u64),
            Bytes::new(),
            21_000,
        );

        // 1. Tracked top-level frame (`max_frames = 4`): must record failed frame & balance stacks.
        let mut insp = HpmInspector::new(4);
        let res = evm
            .transact_with_inspector(&tx, &mut insp)
            .expect("top-level runtime OOG completes as halted tx")
            .discard();
        assert!(!res.is_success(), "runtime-phase OOG tx must not succeed");
        assert_eq!(insp.frames().len(), 1, "top-level halted frame recorded");
        assert!(
            insp.frames()
                .first()
                .is_some_and(|f| !f.succeeded && !f.committed && f.target == empty_recipient),
            "halted top-level frame must be marked failed & uncommitted"
        );
        assert_eq!(insp.untracked_depth, 0, "untracked_depth stays 0");
        assert!(insp.active_stack.is_empty(), "active_stack balances");
        assert!(insp.frame_checkpoints.is_empty(), "checkpoints balance");

        // 2. Soft cap at `max_frames = 0`: override ignored by `halted`, `call_end` still balances.
        let mut insp_soft = HpmInspector::new(0).with_budget_mode(FrameBudgetMode::SoftOutOfGas);
        let _ = evm
            .transact_with_inspector(&tx, &mut insp_soft)
            .expect("soft cap runtime OOG completes")
            .discard();
        assert!(insp_soft.budget_exceeded(), "budget_exceeded set at cap 0");
        assert_eq!(
            insp_soft.untracked_depth, 0,
            "top-level OOG call_end must still balance untracked_depth to 0"
        );
        assert!(
            insp_soft.active_stack.is_empty(),
            "active_stack stays empty"
        );

        // 3. Fatal cap at `max_frames = 0`: `frame.take_error()` takes precedence over `halted`.
        let mut insp_fatal = HpmInspector::new(0);
        let err = evm
            .transact_with_inspector(&tx, &mut insp_fatal)
            .expect_err("fatal cap at 0 must return HandlerError::Fatal");
        assert!(
            matches!(err, HandlerError::Fatal(_)),
            "expected fatal error, got {err:?}"
        );
        assert!(insp_fatal.budget_exceeded(), "budget_exceeded set");
        assert_eq!(insp_fatal.untracked_depth, 0, "untracked_depth stays 0");
    }

    #[test]
    fn safe_module_const_topics_match_keccak256() {
        assert_eq!(
            safe_module_failure_topic(),
            keccak256(b"ExecutionFromModuleFailure(address)"),
            "SAFE_MODULE_FAILURE_TOPIC must match runtime keccak256"
        );
        assert_eq!(
            safe_module_success_topic(),
            keccak256(b"ExecutionFromModuleSuccess(address)"),
            "SAFE_MODULE_SUCCESS_TOPIC must match runtime keccak256"
        );
    }

    fn call_seq_bytecode(targets: &[Address], end_stop: InstrStop) -> Vec<u8> {
        let mut code = Vec::new();
        for target in targets {
            code.extend_from_slice(&[
                0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73,
            ]);
            code.extend_from_slice(target.as_slice());
            code.extend_from_slice(&[0x5A, 0xF1, 0x50]);
        }
        if end_stop == InstrStop::Revert {
            code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xFD]);
        } else {
            code.push(0x00);
        }
        code
    }

    fn nested_tree_fixture_db(
        sender: Address,
        leaf_ok: Address,
        leaf_rev: Address,
        child_ok_mixed: Address,
        child_rev_with_ok_leaves: Address,
        root_ok: Address,
        root_rev: Address,
    ) -> InMemoryDB {
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &sender,
            AccountInfo::default().with_balance(U256::from(10_000_000_000_000_000_000u128)),
        );
        db.insert_account_info(
            &leaf_ok,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from_static(&[0x00]))),
        );
        db.insert_account_info(
            &leaf_rev,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from_static(&[
                0x60, 0x00, 0x60, 0x00, 0xFD,
            ]))),
        );
        db.insert_account_info(
            &child_ok_mixed,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(call_seq_bytecode(
                &[leaf_ok, leaf_rev, leaf_ok],
                InstrStop::Stop,
            )))),
        );
        db.insert_account_info(
            &child_rev_with_ok_leaves,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(call_seq_bytecode(
                &[leaf_ok, leaf_ok],
                InstrStop::Revert,
            )))),
        );
        db.insert_account_info(
            &root_ok,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(call_seq_bytecode(
                &[child_ok_mixed, child_rev_with_ok_leaves, leaf_ok],
                InstrStop::Stop,
            )))),
        );
        db.insert_account_info(
            &root_rev,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(call_seq_bytecode(
                &[child_ok_mixed, child_rev_with_ok_leaves, leaf_ok],
                InstrStop::Revert,
            )))),
        );
        db
    }

    #[test]
    fn nested_call_trees_partial_reverts_and_parent_rollback_clear_grandchildren() {
        let sender = address!("0x1000000000000000000000000000000000000001");
        let leaf_ok = address!("0x2000000000000000000000000000000000000002");
        let leaf_rev = address!("0x2000000000000000000000000000000000000003");
        let child_ok_mixed = address!("0x3000000000000000000000000000000000000004");
        let child_rev_with_ok_leaves = address!("0x3000000000000000000000000000000000000005");
        let root_ok = address!("0x4000000000000000000000000000000000000006");
        let root_rev = address!("0x4000000000000000000000000000000000000007");

        let db = nested_tree_fixture_db(
            sender,
            leaf_ok,
            leaf_rev,
            child_ok_mixed,
            child_rev_with_ok_leaves,
            root_ok,
            root_rev,
        );
        let mut evm = make_evm(db);
        let mut insp = HpmInspector::new(256);

        let tx_ok = make_tx(sender, root_ok, U256::ZERO, Bytes::new(), 1_000_000);
        let res_ok = evm
            .transact_with_inspector(&tx_ok, &mut insp)
            .expect("root_ok executes")
            .discard();
        assert!(res_ok.is_success(), "root_ok succeeds");
        let summary_ok: Vec<(Address, bool, bool)> = insp
            .frames()
            .iter()
            .map(|f| (f.target, f.succeeded, f.committed))
            .collect();
        assert_eq!(
            summary_ok,
            vec![
                (root_ok, true, true),
                (child_ok_mixed, true, true),
                (leaf_ok, true, true),
                (leaf_rev, false, false),
                (leaf_ok, true, true),
                (child_rev_with_ok_leaves, false, false),
                (leaf_ok, true, false),
                (leaf_ok, true, false),
                (leaf_ok, true, true),
            ],
            "partial child reverts must roll back only reverted subtrees"
        );

        insp.reset();
        let tx_rev = make_tx(sender, root_rev, U256::ZERO, Bytes::new(), 1_000_000);
        let res_rev = evm
            .transact_with_inspector(&tx_rev, &mut insp)
            .expect("root_rev executes")
            .discard();
        assert!(res_rev.is_revert(), "root_rev reverts");
        let summary_rev: Vec<(Address, bool, bool)> = insp
            .frames()
            .iter()
            .map(|f| (f.target, f.succeeded, f.committed))
            .collect();
        assert_eq!(
            summary_rev,
            vec![
                (root_rev, false, false),
                (child_ok_mixed, true, false),
                (leaf_ok, true, false),
                (leaf_rev, false, false),
                (leaf_ok, true, false),
                (child_rev_with_ok_leaves, false, false),
                (leaf_ok, true, false),
                (leaf_ok, true, false),
                (leaf_ok, true, false),
            ],
            "parent revert must roll back all previously committed children and grandchildren"
        );
        assert!(
            insp.committed_indices.is_empty(),
            "committed_indices must drain completely on top-level revert"
        );
    }

    #[derive(Clone, Copy)]
    enum FrameEvent {
        Enter(u32),
        Exit(InstrStop),
    }

    fn build_spill_parity_events() -> Vec<FrameEvent> {
        let mut events = vec![FrameEvent::Enter(0)];
        for branch in 0u32..5 {
            events.push(FrameEvent::Enter(1));
            for leaf in 0u32..25 {
                events.push(FrameEvent::Enter(2));
                let stop = if leaf % 7 == 0 {
                    InstrStop::Revert
                } else {
                    InstrStop::Stop
                };
                events.push(FrameEvent::Exit(stop));
            }
            let branch_stop = if branch == 1 || branch == 3 {
                InstrStop::Revert
            } else {
                InstrStop::Stop
            };
            events.push(FrameEvent::Exit(branch_stop));
        }
        for d in 1u32..=20 {
            events.push(FrameEvent::Enter(d));
        }
        for d in (1u32..=20).rev() {
            let stop = if d == 5 {
                InstrStop::Revert
            } else {
                InstrStop::Stop
            };
            events.push(FrameEvent::Exit(stop));
        }
        events.push(FrameEvent::Exit(InstrStop::Stop));
        events
    }

    fn assert_rollback_parity(events: &[FrameEvent], root_stop: InstrStop) {
        let mut insp = HpmInspector::new(1_024);
        let mut naive_frames: Vec<(u32, bool, bool)> = Vec::new();
        let mut naive_stack: Vec<usize> = Vec::new();

        let mut run_events = events.to_vec();
        if let Some(last) = run_events.last_mut() {
            *last = FrameEvent::Exit(root_stop);
        }

        for ev in run_events {
            match ev {
                FrameEvent::Enter(depth) => {
                    let idx = insp.frames.len();
                    insp.frames.push(CallFrame {
                        depth,
                        kind: CallFrameKind::Call,
                        caller: Address::ZERO,
                        target: Address::ZERO,
                        bytecode_address: Address::ZERO,
                        codehash: B256::ZERO,
                        value: U256::ZERO,
                        gas_limit: 100_000,
                        gas_used: 0,
                        input: Bytes::new(),
                        output: Bytes::new(),
                        succeeded: false,
                        committed: false,
                    });
                    insp.active_stack.push(idx);
                    let mark = insp.current_checkpoint();
                    insp.frame_checkpoints.push(mark);

                    naive_stack.push(naive_frames.len());
                    naive_frames.push((depth, false, false));
                }
                FrameEvent::Exit(stop) => {
                    let res: MessageResultExt<()> = MessageResultExt {
                        stop,
                        ..MessageResultExt::default()
                    };
                    insp.finish_frame(&res, None);

                    let succeeded = res.is_success();
                    if let Some(idx) = naive_stack.pop() {
                        if let Some(entry) = naive_frames.get_mut(idx) {
                            entry.1 = succeeded;
                            entry.2 = succeeded;
                        }
                        if !succeeded && let Some(descendants) = naive_frames.get_mut(idx..) {
                            for desc in descendants {
                                desc.2 = false;
                            }
                        }
                    }
                }
            }
        }

        assert!(
            insp.frames.len() > 140,
            "test tree must exceed 64-element SmallVec inline capacity"
        );
        let actual: Vec<(u32, bool, bool)> = insp
            .frames
            .iter()
            .map(|f| (f.depth, f.succeeded, f.committed))
            .collect();
        assert_eq!(
            actual, naive_frames,
            "committed_indices rollback must match naive slice rollback bit-for-bit"
        );
        let committed_count = actual.iter().filter(|(_, _, c)| *c).count();
        assert_eq!(
            insp.committed_indices.len(),
            committed_count,
            "committed_indices length must equal count of committed frames"
        );
        if root_stop == InstrStop::Stop {
            assert!(
                insp.committed_indices.spilled(),
                "committed_indices must spill past 64 inline entries on succeeding run"
            );
        } else {
            assert!(
                insp.committed_indices.is_empty(),
                "committed_indices must be empty after root revert"
            );
        }
    }

    #[test]
    fn committed_indices_spills_past_64_frames_and_matches_naive_slice_rollback_bit_for_bit() {
        let events = build_spill_parity_events();
        assert_rollback_parity(&events, InstrStop::Stop);
        assert_rollback_parity(&events, InstrStop::Revert);
    }

    fn reference_detect_verified_safe_failures(
        committed_logs: &[Log],
        frames: &[CallFrame],
        verified_safes: &BTreeSet<Address>,
        expected_module: Option<Address>,
    ) -> Vec<SafeModuleFailure> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for failure in HpmInspector::detect_safe_failures_in_logs(committed_logs) {
            if !verified_safes.contains(&failure.safe_address) {
                continue;
            }
            if expected_module.is_some_and(|exp| failure.module_address != exp) {
                continue;
            }
            if seen.insert((failure.safe_address, failure.module_address)) {
                out.push(failure);
            }
        }
        for frame in frames {
            if !frame.committed || !verified_safes.contains(&frame.target) {
                continue;
            }
            if expected_module.is_some_and(|exp| frame.caller != exp) {
                continue;
            }
            let Some(sel) = frame.input.get(0..4) else {
                continue;
            };
            if sel != [0x46, 0x87, 0x21, 0xa7] && sel != [0x52, 0x29, 0x07, 0x3f] {
                continue;
            }
            if frame
                .output
                .get(0..32)
                .is_some_and(|w| w.iter().all(|&b| b == 0))
                && seen.insert((frame.target, frame.caller))
            {
                out.push(SafeModuleFailure {
                    safe_address: frame.target,
                    module_address: frame.caller,
                });
            }
        }
        out
    }

    fn synthetic_safe_addr(n: u64) -> Address {
        let mut a = [0u8; 20];
        a[12..20].copy_from_slice(&n.to_be_bytes());
        Address::from(a)
    }

    fn build_safe_prefilter_logs(mod_a: Address, mod_b: Address) -> Vec<Log> {
        use alloy_primitives::LogData;

        let mut unindexed_data = vec![0u8; 32];
        unindexed_data
            .get_mut(12..32)
            .expect("32-byte ABI word")
            .copy_from_slice(mod_b.as_slice());

        let mut logs = vec![
            Log {
                address: synthetic_safe_addr(1),
                data: LogData::new_unchecked(vec![B256::repeat_byte(0x11)], Bytes::new()),
            },
            Log {
                address: synthetic_safe_addr(999),
                data: LogData::new_unchecked(
                    vec![SAFE_MODULE_FAILURE_TOPIC, mod_a.into_word()],
                    Bytes::new(),
                ),
            },
            Log {
                address: synthetic_safe_addr(2),
                data: LogData::new_unchecked(
                    vec![SAFE_MODULE_FAILURE_TOPIC],
                    Bytes::from(unindexed_data),
                ),
            },
            Log {
                address: synthetic_safe_addr(3),
                data: LogData::new_unchecked(vec![SAFE_MODULE_FAILURE_TOPIC], Bytes::new()),
            },
        ];
        for i in 1..=12u64 {
            logs.push(Log {
                address: synthetic_safe_addr(i),
                data: LogData::new_unchecked(
                    vec![SAFE_MODULE_FAILURE_TOPIC, mod_a.into_word()],
                    Bytes::new(),
                ),
            });
        }
        logs
    }

    fn build_safe_prefilter_frames(mod_a: Address, mod_b: Address) -> Vec<CallFrame> {
        let mut ret_data_false = vec![0u8; 96];
        if let Some(last) = ret_data_false.last_mut() {
            *last = 0xAA;
        }
        let mut true_word = [0u8; 32];
        if let Some(last) = true_word.last_mut() {
            *last = 1;
        }
        let make_frame =
            |target: Address, caller: Address, input: &[u8], output: &[u8], committed: bool| {
                CallFrame {
                    depth: 1,
                    kind: CallFrameKind::Call,
                    caller,
                    target,
                    bytecode_address: target,
                    codehash: B256::repeat_byte(0x33),
                    value: U256::ZERO,
                    gas_limit: 100_000,
                    gas_used: 5_000,
                    input: Bytes::copy_from_slice(input),
                    output: Bytes::copy_from_slice(output),
                    succeeded: committed,
                    committed,
                }
            };
        let mut frames = vec![
            make_frame(
                synthetic_safe_addr(1),
                mod_a,
                &[0x46, 0x87, 0x21, 0xa7],
                &[0u8; 32],
                true,
            ),
            make_frame(
                synthetic_safe_addr(13),
                mod_a,
                &[0x46, 0x87, 0x21, 0xa7],
                &[0u8; 32],
                false,
            ),
            make_frame(
                synthetic_safe_addr(14),
                mod_a,
                &[0x46, 0x87, 0x21, 0xa7],
                &[0u8; 31],
                true,
            ),
            make_frame(
                synthetic_safe_addr(15),
                mod_a,
                &[0x46, 0x87, 0x21, 0xa7],
                &true_word,
                true,
            ),
            make_frame(
                synthetic_safe_addr(16),
                mod_b,
                &[0x52, 0x29, 0x07, 0x3f],
                &ret_data_false,
                true,
            ),
        ];
        for i in 10..=20u64 {
            frames.push(make_frame(
                synthetic_safe_addr(i),
                mod_b,
                &[0x46, 0x87, 0x21, 0xa7],
                &[0u8; 32],
                true,
            ));
        }
        frames
    }

    #[test]
    fn detect_verified_safe_failures_prefilter_matches_reference_oracle_across_edge_cases() {
        let safes: BTreeSet<Address> = (1..=20u64).map(synthetic_safe_addr).collect();
        let mod_a = synthetic_safe_addr(900);
        let mod_b = synthetic_safe_addr(901);
        let logs = build_safe_prefilter_logs(mod_a, mod_b);
        let frames = build_safe_prefilter_frames(mod_a, mod_b);

        let empty_safes = BTreeSet::new();
        assert_eq!(
            HpmInspector::detect_verified_safe_failures(&logs, &frames, &empty_safes, None),
            Vec::new()
        );
        let unmatched_mod = Address::repeat_byte(0xEE);
        for exp_mod in [None, Some(mod_a), Some(mod_b), Some(unmatched_mod)] {
            let actual =
                HpmInspector::detect_verified_safe_failures(&logs, &frames, &safes, exp_mod);
            let expected = reference_detect_verified_safe_failures(&logs, &frames, &safes, exp_mod);
            assert_eq!(
                actual, expected,
                "detect_verified_safe_failures mismatch for expected_module={exp_mod:?}"
            );
        }
    }
}
