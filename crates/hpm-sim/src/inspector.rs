//! Concrete static-dispatch REVM inspector (`HpmInspector`) capturing call frames, emitted logs,
//! Safe `ExecutionFromModuleFailure` events, `DELEGATECALL` codehashes, and `SELFDESTRUCT` traces.

use std::collections::BTreeSet;

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, Log, U256, keccak256};
use revm::Inspector;
use revm::context_interface::ContextTr;
use revm::interpreter::{
    CallInputs, CallOutcome, CallScheme, CreateInputs, CreateOutcome, CreateScheme, Gas,
    InstructionResult, InterpreterResult,
};

/// Canonical event topic0 for Gnosis Safe `ExecutionFromModuleFailure(address)`.
#[must_use]
pub fn safe_module_failure_topic() -> B256 {
    keccak256(b"ExecutionFromModuleFailure(address)")
}

/// Canonical event topic0 for Gnosis Safe `ExecutionFromModuleSuccess(address)`.
#[must_use]
pub fn safe_module_success_topic() -> B256 {
    keccak256(b"ExecutionFromModuleSuccess(address)")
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

/// Captured internal call frame recorded during local REVM execution (`SPEC-03 §3.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallFrame {
    /// Zero-based call stack depth (`0` = top-level transaction frame).
    pub depth: u32,
    /// Call or creation opcode kind.
    pub kind: CallFrameKind,
    /// Immediate caller address.
    pub caller: Address,
    /// Storage-context target address.
    pub target: Address,
    /// Address from which runtime bytecode was loaded (differs from `target` on `DELEGATECALL`).
    pub bytecode_address: Address,
    /// Observed runtime codehash of `bytecode_address`.
    pub codehash: B256,
    /// Native ETH value transferred in wei.
    pub value: U256,
    /// Gas limit forwarded to this frame.
    pub gas_limit: u64,
    /// Gas spent inside this frame.
    pub gas_used: u64,
    /// Call input bytes (or initcode for CREATE).
    pub input: AlloyBytes,
    /// Return or revert bytes.
    pub output: AlloyBytes,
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

/// Recorded `SELFDESTRUCT` execution observed inside REVM.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SelfDestructRecord {
    /// Contract executing `SELFDESTRUCT`.
    pub contract: Address,
    /// Beneficiary receiving remaining native balance.
    pub beneficiary: Address,
    /// Transferred native value in wei.
    pub value: U256,
}

/// Static-dispatch REVM inspector recording the complete call tree, emitted logs, Safe silent
/// module failures, and resource-budget enforcement (ZERO `dyn`).
#[derive(Clone, Debug)]
pub struct HpmInspector {
    /// Maximum allowed call/create frames before flagging resource exhaustion.
    max_frames: usize,
    /// Completed or active frames in call-start order.
    frames: Vec<CallFrame>,
    /// Stack of open frame indices into `frames`.
    active_stack: Vec<usize>,
    /// Per-frame `(observed_logs_len, safe_failures_len, selfdestructs_len)` checkpoints so any
    /// reverted/halted call or create frame rolls back its speculative logs and selfdestructs!
    frame_checkpoints: Vec<(usize, usize, usize)>,
    /// Committed (non-reverted) logs observed during execution.
    observed_logs: Vec<Log>,
    /// Detected Gnosis Safe `ExecutionFromModuleFailure` logs from non-reverted frames only.
    safe_module_failures: Vec<SafeModuleFailure>,
    /// Detected runtime `SELFDESTRUCT` executions from non-reverted frames only.
    selfdestructs: Vec<SelfDestructRecord>,
    /// Set if the frame budget was exceeded.
    budget_exceeded: bool,
    /// Number of currently open call/create frames rejected due to `max_frames` exhaustion so
    /// their corresponding `call_end` / `create_end` callbacks do not pop parent checkpoints.
    untracked_depth: usize,
    /// Precomputed topic0 for `ExecutionFromModuleFailure(address)`.
    safe_failure_topic: B256,
}

impl Default for HpmInspector {
    fn default() -> Self {
        Self::new(4_096)
    }
}

impl HpmInspector {
    /// Creates a new [`HpmInspector`] with an explicit call-frame cap.
    #[must_use]
    pub fn new(max_frames: usize) -> Self {
        Self {
            max_frames,
            frames: Vec::new(),
            active_stack: Vec::new(),
            frame_checkpoints: Vec::new(),
            observed_logs: Vec::new(),
            safe_module_failures: Vec::new(),
            selfdestructs: Vec::new(),
            budget_exceeded: false,
            untracked_depth: 0,
            safe_failure_topic: safe_module_failure_topic(),
        }
    }

    /// Recorded call frames in execution order.
    #[must_use]
    pub fn frames(&self) -> &[CallFrame] {
        &self.frames
    }

    /// All logs observed by the inspector.
    #[must_use]
    pub fn observed_logs(&self) -> &[Log] {
        &self.observed_logs
    }

    /// Detected Gnosis Safe silent module failures.
    #[must_use]
    pub fn safe_module_failures(&self) -> &[SafeModuleFailure] {
        &self.safe_module_failures
    }

    /// Detected runtime `SELFDESTRUCT` records.
    #[must_use]
    pub fn selfdestructs(&self) -> &[SelfDestructRecord] {
        &self.selfdestructs
    }

    /// Returns `true` if execution exceeded the configured `max_frames` resource budget.
    #[must_use]
    pub const fn budget_exceeded(&self) -> bool {
        self.budget_exceeded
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

        let mut out = Vec::new();
        let mut seen = BTreeSet::new();

        for failure in Self::detect_safe_failures_in_logs(committed_logs) {
            if !verified_safes.contains(&failure.safe_address) {
                continue;
            }
            if let Some(exp_mod) = expected_module
                && failure.module_address != exp_mod
            {
                continue;
            }
            if seen.insert((failure.safe_address, failure.module_address)) {
                out.push(failure);
            }
        }

        // Also check the actual return value of committed Safe module calls: if a verified Safe
        // committed at the EVM level (no enclosing ancestor reverted) but returned `bool(false)` in
        // word 0, record a failure attributed strictly to the actual `frame.caller` (filtering by
        // `expected_module` when provided so a different caller is never misattributed!).
        for frame in frames {
            if !frame.committed || !verified_safes.contains(&frame.target) {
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
            if let Some(word0) = frame.output.get(0..32)
                && word0.iter().all(|&b| b == 0)
            {
                let module_addr = frame.caller;
                if seen.insert((frame.target, module_addr)) {
                    out.push(SafeModuleFailure {
                        safe_address: frame.target,
                        module_address: module_addr,
                    });
                }
            }
        }

        out
    }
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

impl<CTX: ContextTr> Inspector<CTX> for HpmInspector {
    fn log(&mut self, _context: &mut CTX, log: Log) {
        if log.topics().first().copied() == Some(self.safe_failure_topic) {
            let module_address = extract_safe_module_address(&log);
            self.safe_module_failures.push(SafeModuleFailure {
                safe_address: log.address,
                module_address,
            });
        }
        self.observed_logs.push(log);
    }

    fn call(&mut self, context: &mut CTX, inputs: &mut CallInputs) -> Option<CallOutcome> {
        if self.frames.len() >= self.max_frames {
            self.budget_exceeded = true;
            self.untracked_depth = self.untracked_depth.saturating_add(1);
            return Some(CallOutcome::new(
                InterpreterResult::new(
                    InstructionResult::OutOfGas,
                    AlloyBytes::new(),
                    Gas::new(inputs.gas_limit),
                ),
                inputs.return_memory_offset.start..inputs.return_memory_offset.end,
            ));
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
            output: AlloyBytes::new(),
            succeeded: false,
            committed: false,
        });
        self.active_stack.push(frame_idx);
        self.frame_checkpoints.push((
            self.observed_logs.len(),
            self.safe_module_failures.len(),
            self.selfdestructs.len(),
        ));
        None
    }

    fn call_end(&mut self, _context: &mut CTX, _inputs: &CallInputs, outcome: &mut CallOutcome) {
        if self.untracked_depth > 0 {
            self.untracked_depth = self.untracked_depth.saturating_sub(1);
            return;
        }
        let succeeded = outcome.result.result.is_ok();
        if let Some((log_mark, safe_mark, sd_mark)) = self.frame_checkpoints.pop()
            && !succeeded
        {
            self.observed_logs.truncate(log_mark);
            self.safe_module_failures.truncate(safe_mark);
            self.selfdestructs.truncate(sd_mark);
        }
        if let Some(frame_idx) = self.active_stack.pop() {
            if let Some(frame) = self.frames.get_mut(frame_idx) {
                frame.gas_used = outcome.result.gas.total_gas_spent();
                frame.output = outcome.result.output.clone();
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

    fn create(&mut self, _context: &mut CTX, inputs: &mut CreateInputs) -> Option<CreateOutcome> {
        if self.frames.len() >= self.max_frames {
            self.budget_exceeded = true;
            self.untracked_depth = self.untracked_depth.saturating_add(1);
            return Some(CreateOutcome::new(
                InterpreterResult::new(
                    InstructionResult::OutOfGas,
                    AlloyBytes::new(),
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
            input: inputs.init_code().clone(),
            output: AlloyBytes::new(),
            succeeded: false,
            committed: false,
        });
        self.active_stack.push(frame_idx);
        self.frame_checkpoints.push((
            self.observed_logs.len(),
            self.safe_module_failures.len(),
            self.selfdestructs.len(),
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
        if let Some((log_mark, safe_mark, sd_mark)) = self.frame_checkpoints.pop()
            && !succeeded
        {
            self.observed_logs.truncate(log_mark);
            self.safe_module_failures.truncate(safe_mark);
            self.selfdestructs.truncate(sd_mark);
        }
        if let Some(frame_idx) = self.active_stack.pop() {
            if let Some(frame) = self.frames.get_mut(frame_idx) {
                if let Some(deployed) = outcome.address {
                    frame.target = deployed;
                    frame.bytecode_address = deployed;
                }
                frame.gas_used = outcome.result.gas.total_gas_spent();
                frame.output = outcome.result.output.clone();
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
        self.selfdestructs.push(SelfDestructRecord {
            contract,
            beneficiary: target,
            value,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_evm::{EthEvmFactory, Evm, EvmEnv, EvmFactory};
    use revm::context::TxEnv;
    use revm::database::InMemoryDB;
    use revm::primitives::{TxKind, address};
    use revm::state::{AccountInfo, Bytecode};

    #[test]
    fn max_frames_budget_halts_subcalls_without_corrupting_parent_stack() {
        let sender = address!("0x1000000000000000000000000000000000000001");
        let outer = address!("0x5000000000000000000000000000000000000005");
        let recursive = address!("0x4000000000000000000000000000000000000004");

        // Recursive contract unconditionally calls itself and catches failure.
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
            sender,
            AccountInfo::from_balance(U256::from(10_000_000_000_000_000_000u128)),
        );
        db.insert_account_info(
            outer,
            AccountInfo::default().with_code(Bytecode::new_raw(AlloyBytes::from(outer_code))),
        );
        db.insert_account_info(
            recursive,
            AccountInfo::default().with_code(Bytecode::new_raw(AlloyBytes::from(recursive_code))),
        );

        let inspector = HpmInspector::new(3);
        let mut evm =
            EthEvmFactory::default().create_evm_with_inspector(db, EvmEnv::default(), inspector);
        let tx = TxEnv::builder()
            .caller(sender)
            .kind(TxKind::Call(outer))
            .gas_limit(500_000)
            .build()
            .expect("valid tx");
        let out = evm.transact(tx).expect("evm execution");
        assert!(out.result.is_success());

        let insp = evm.inspector();
        assert!(insp.budget_exceeded());
        assert_eq!(insp.frames().len(), 3);
        assert_eq!(insp.untracked_depth, 0);
        assert_eq!(insp.active_stack.len(), 0);
        assert_eq!(insp.frame_checkpoints.len(), 0);
        assert!(
            insp.frames()
                .first()
                .is_some_and(|f| f.depth == 0 && f.target == outer && f.succeeded && f.committed),
            "depth-0 parent frame must remain succeeded & committed: {:?}",
            insp.frames()
        );
    }
}
