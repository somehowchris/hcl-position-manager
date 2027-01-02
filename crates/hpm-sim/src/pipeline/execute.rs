//! Step 3: the sealed transactions executed verbatim on the candidate overlay via
//! [`Evm2ReplaySession`], and the `Multicall3` sub-call return checks.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, Log, U256};
use alloy_sol_types::{SolCall, sol};
use hpm_domain::ExecutionTarget;
use hpm_execution_ir::{
    LoweredBundle, LoweredDispatch, LoweredPayload, MakinaCaliberDispatch, MakinaCaliberEntrypoint,
    Multicall3Call,
};

use super::observe::observe_erc20_balances;
use super::request::TrackedBalanceQuery;
use super::{aggregate3Call, aggregate3ValueCall, executeAndReturnData11818653Call, executeCall};
use crate::db::SimBackendDb;
use crate::error::SimError;
use crate::guards::Multicall3SubcallFailure;
use crate::inspector::{
    CallFrame, ERC20_APPROVE_SELECTOR, ERC20_TRANSFER_FROM_SELECTOR, ERC20_TRANSFER_SELECTOR,
    Erc20SilentFalseReturn, SelfDestructRecord,
};
use crate::replay::{Evm2ReplaySession, ReplayOptions, ReplayTxRequest};

/// Concrete transaction call derived verbatim from `LoweredBundle::transactions` (`FC-01`).
pub(super) struct ConcreteCall {
    pub(super) to: Address,
    pub(super) value: U256,
    pub(super) nonce: u64,
    pub(super) data: AlloyBytes,
}

/// Aggregated execution telemetry across 1..=N transactions in a [`LoweredBundle`].
pub(super) struct ExecutedBundle {
    pub(super) top_level_success: bool,
    pub(super) reverted_target: Address,
    pub(super) revert_bytes: AlloyBytes,
    pub(super) tx_return_bytes: Vec<AlloyBytes>,
    pub(super) total_gas_used: u64,
    pub(super) total_l1_data_fee: U256,
    pub(super) total_operator_fee: U256,
    pub(super) committed_logs: Vec<Log>,
    pub(super) call_frames: Vec<CallFrame>,
    pub(super) selfdestructs: Vec<SelfDestructRecord>,
    pub(super) erc20_false_returns: Vec<Erc20SilentFalseReturn>,
    pub(super) touched_accounts_count: u32,
    pub(super) storage_writes: u32,
    pub(super) access_list: AccessList,
    pub(super) tx_range_balances: Option<TxRangeBalances>,
}

pub(super) type TxRangeBalances = (
    BTreeMap<TrackedBalanceQuery, U256>,
    BTreeMap<TrackedBalanceQuery, U256>,
);

pub(super) fn materialize_exact_lowered_calls(
    bundle: &LoweredBundle,
) -> Result<Vec<ConcreteCall>, SimError> {
    let matches_canonical = match (bundle.payload.dispatch(), &bundle.payload) {
        (LoweredDispatch::RawCalldata, LoweredPayload::RawCalldata { txs }) => {
            !txs.is_empty()
                && txs.len() == bundle.transactions.len()
                && !txs.iter().zip(&bundle.transactions).any(|(raw, sealed)| {
                    let same_calldata = raw.call_data == sealed.data;
                    raw.to != sealed.to || raw.value != sealed.value || !same_calldata
                })
        }
        (
            LoweredDispatch::Multicall3Aggregate3 | LoweredDispatch::Multicall3Aggregate3Value,
            LoweredPayload::Multicall3 { calls },
        ) if !calls.is_empty() => {
            let [single] = bundle.transactions.as_slice() else {
                return Err(calldata_mismatch());
            };
            let value = calls
                .iter()
                .try_fold(U256::ZERO, |sum, call| sum.checked_add(call.value));
            Some(single.value) == value && matches_multicall3_calldata(single.data.as_ref(), calls)
        }
        (LoweredDispatch::WeirollExecute, LoweredPayload::Weiroll { commands, state })
            if !commands.is_empty() =>
        {
            let [single] = bundle.transactions.as_slice() else {
                return Err(calldata_mismatch());
            };
            matches_weiroll_calldata(single.data.as_ref(), commands, state)
        }
        (
            LoweredDispatch::MediciV1,
            LoweredPayload::Makina {
                commands,
                state,
                checked_bitmap,
                merkle_proof,
                ..
            },
        ) if !commands.is_empty() => {
            let [single] = bundle.transactions.as_slice() else {
                return Err(calldata_mismatch());
            };
            matches_makina_medici_v1_calldata(
                single.data.as_ref(),
                commands,
                state,
                *checked_bitmap,
                merkle_proof,
            )
        }
        (
            LoweredDispatch::MakinaCaliber {
                dispatch: Some(dispatch),
                ..
            },
            LoweredPayload::Makina {
                commands,
                state,
                checked_bitmap,
                merkle_proof,
                ..
            },
        ) if !commands.is_empty() => {
            let [single] = bundle.transactions.as_slice() else {
                return Err(calldata_mismatch());
            };
            matches_makina_caliber_calldata(
                single.data.as_ref(),
                dispatch,
                commands,
                state,
                *checked_bitmap,
                merkle_proof,
            )
        }
        _ => false,
    };

    if !matches_canonical {
        return Err(calldata_mismatch());
    }

    Ok(bundle
        .transactions
        .iter()
        .map(|tx| ConcreteCall {
            to: tx.to,
            value: tx.value,
            nonce: tx.nonce,
            data: AlloyBytes::from(bytes::Bytes::clone(&tx.data)),
        })
        .collect())
}

fn calldata_mismatch() -> SimError {
    SimError::InvalidTxEnv(
        "sealed transactions diverge from the canonical lowered payload (FC-01)".to_owned(),
    )
}

sol! {
    #[derive(Default)]
    struct CaliberInstruction {
        uint256 positionId;
        bool isDebt;
        uint256 groupId;
        uint8 instructionType;
        address[] affectedTokens;
        address[] positionTokens;
        bytes32[] commands;
        bytes[] state;
        uint128 stateBitmap;
        bytes32[] merkleProof;
    }

    struct CaliberSwapOrder {
        uint16 swapperId;
        bytes data;
        address inputToken;
        address outputToken;
        uint256 inputAmount;
        uint256 minOutputAmount;
    }

    function accountForPosition(CaliberInstruction instruction) external;
    function managePosition(CaliberInstruction mgmtInstruction, CaliberInstruction acctInstruction) external;
    function harvest(CaliberInstruction instruction, CaliberSwapOrder[] swapOrders) external;
}

/// Zero-allocation streaming ABI verifier checking `buf` byte-for-byte against canonical
/// Solidity ABI encoding without allocating intermediate `Call3`/`Vec<u8>` buffers.
struct AbiMatchCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> AbiMatchCursor<'a> {
    #[inline]
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn expect_slice(&mut self, expected: &[u8]) -> bool {
        let Some(end) = self.pos.checked_add(expected.len()) else {
            return false;
        };
        if self.buf.get(self.pos..end) != Some(expected) {
            return false;
        }
        self.pos = end;
        true
    }

    #[inline]
    fn expect_zeros(&mut self, len: usize) -> bool {
        const ZERO_32: [u8; 32] = [0u8; 32];
        let Some(end) = self.pos.checked_add(len) else {
            return false;
        };
        let Some(mut slice) = self.buf.get(self.pos..end) else {
            return false;
        };
        while !slice.is_empty() {
            let take = slice.len().min(32);
            let Some((head, tail)) = slice.split_at_checked(take) else {
                return false;
            };
            if ZERO_32.get(..take) != Some(head) {
                return false;
            }
            slice = tail;
        }
        self.pos = end;
        true
    }

    #[inline]
    fn expect_u256(&mut self, val: U256) -> bool {
        self.expect_slice(&val.to_be_bytes::<32>())
    }

    #[inline]
    fn expect_u64(&mut self, val: u64) -> bool {
        self.expect_zeros(24) && self.expect_slice(&val.to_be_bytes())
    }

    #[inline]
    fn expect_usize(&mut self, val: usize) -> bool {
        let Ok(v) = u64::try_from(val) else {
            return false;
        };
        self.expect_u64(v)
    }

    #[inline]
    fn expect_u128(&mut self, val: u128) -> bool {
        self.expect_zeros(16) && self.expect_slice(&val.to_be_bytes())
    }

    #[inline]
    fn expect_u16(&mut self, val: u16) -> bool {
        self.expect_zeros(30) && self.expect_slice(&val.to_be_bytes())
    }

    #[inline]
    fn expect_u8(&mut self, val: u8) -> bool {
        self.expect_zeros(31) && self.expect_slice(&[val])
    }

    #[inline]
    fn expect_address(&mut self, addr: Address) -> bool {
        self.expect_zeros(12) && self.expect_slice(addr.as_slice())
    }

    #[inline]
    fn expect_b256(&mut self, word: B256) -> bool {
        self.expect_slice(word.as_slice())
    }

    #[inline]
    fn expect_abi_bytes(&mut self, data: &[u8]) -> bool {
        if !self.expect_usize(data.len()) || !self.expect_slice(data) {
            return false;
        }
        let rem = data.len() & 31;
        if rem != 0 {
            self.expect_zeros(32usize.saturating_sub(rem))
        } else {
            true
        }
    }

    fn expect_b256_array(&mut self, items: &[B256]) -> bool {
        if !self.expect_usize(items.len()) {
            return false;
        }
        items.iter().all(|w| self.expect_b256(*w))
    }

    fn expect_address_array(&mut self, items: &[Address]) -> bool {
        if !self.expect_usize(items.len()) {
            return false;
        }
        items.iter().all(|&a| self.expect_address(a))
    }

    fn expect_bytes_array(&mut self, items: &[bytes::Bytes]) -> bool {
        if !self.expect_usize(items.len()) {
            return false;
        }
        let Some(mut offset) = items.len().checked_mul(32) else {
            return false;
        };
        for item in items {
            if !self.expect_usize(offset) {
                return false;
            }
            let Some(sz) = abi_bytes_encoded_len(item.len()) else {
                return false;
            };
            let Some(next) = offset.checked_add(sz) else {
                return false;
            };
            offset = next;
        }
        items
            .iter()
            .all(|item| self.expect_abi_bytes(item.as_ref()))
    }

    #[inline]
    const fn is_exhausted(&self) -> bool {
        self.pos == self.buf.len()
    }
}

#[inline]
fn abi_bytes_encoded_len(len: usize) -> Option<usize> {
    let padded = len.checked_add(31)? & !31usize;
    padded.checked_add(32)
}

#[inline]
fn abi_static_array_encoded_len(count: usize) -> Option<usize> {
    count.checked_mul(32)?.checked_add(32)
}

fn abi_bytes_array_encoded_len(items: &[bytes::Bytes]) -> Option<usize> {
    let mut total = abi_static_array_encoded_len(items.len())?;
    for item in items {
        total = total.checked_add(abi_bytes_encoded_len(item.len())?)?;
    }
    Some(total)
}

fn matches_multicall3_calldata(buf: &[u8], calls: &[Multicall3Call]) -> bool {
    let mut cur = AbiMatchCursor::new(buf);
    if calls.iter().all(|c| c.value.is_zero()) {
        if !cur.expect_slice(&aggregate3Call::SELECTOR)
            || !cur.expect_usize(32)
            || !cur.expect_usize(calls.len())
        {
            return false;
        }
        let Some(mut offset) = calls.len().checked_mul(32) else {
            return false;
        };
        for call in calls {
            if !cur.expect_usize(offset) {
                return false;
            }
            let Some(cd_len) = abi_bytes_encoded_len(call.call_data.len()) else {
                return false;
            };
            let Some(elem_len) = 96usize.checked_add(cd_len) else {
                return false;
            };
            let Some(next) = offset.checked_add(elem_len) else {
                return false;
            };
            offset = next;
        }
        for call in calls {
            if !cur.expect_address(call.target)
                || !cur.expect_u8(u8::from(call.allow_failure))
                || !cur.expect_usize(96)
                || !cur.expect_abi_bytes(call.call_data.as_ref())
            {
                return false;
            }
        }
    } else {
        if !cur.expect_slice(&aggregate3ValueCall::SELECTOR)
            || !cur.expect_usize(32)
            || !cur.expect_usize(calls.len())
        {
            return false;
        }
        let Some(mut offset) = calls.len().checked_mul(32) else {
            return false;
        };
        for call in calls {
            if !cur.expect_usize(offset) {
                return false;
            }
            let Some(cd_len) = abi_bytes_encoded_len(call.call_data.len()) else {
                return false;
            };
            let Some(elem_len) = 128usize.checked_add(cd_len) else {
                return false;
            };
            let Some(next) = offset.checked_add(elem_len) else {
                return false;
            };
            offset = next;
        }
        for call in calls {
            if !cur.expect_address(call.target)
                || !cur.expect_u8(u8::from(call.allow_failure))
                || !cur.expect_u256(call.value)
                || !cur.expect_usize(128)
                || !cur.expect_abi_bytes(call.call_data.as_ref())
            {
                return false;
            }
        }
    }
    cur.is_exhausted()
}

fn matches_weiroll_calldata(buf: &[u8], commands: &[B256], state: &[bytes::Bytes]) -> bool {
    let mut cur = AbiMatchCursor::new(buf);
    let Some(cmd_len) = abi_static_array_encoded_len(commands.len()) else {
        return false;
    };
    let Some(state_off) = 64usize.checked_add(cmd_len) else {
        return false;
    };
    cur.expect_slice(&executeCall::SELECTOR)
        && cur.expect_usize(64)
        && cur.expect_usize(state_off)
        && cur.expect_b256_array(commands)
        && cur.expect_bytes_array(state)
        && cur.is_exhausted()
}

fn matches_makina_medici_v1_calldata(
    buf: &[u8],
    commands: &[B256],
    state: &[bytes::Bytes],
    checked_bitmap: u128,
    merkle_proof: &[B256],
) -> bool {
    let mut cur = AbiMatchCursor::new(buf);
    let Some(cmd_len) = abi_static_array_encoded_len(commands.len()) else {
        return false;
    };
    let Some(state_off) = 128usize.checked_add(cmd_len) else {
        return false;
    };
    let Some(state_len) = abi_bytes_array_encoded_len(state) else {
        return false;
    };
    let Some(proof_off) = state_off.checked_add(state_len) else {
        return false;
    };
    cur.expect_slice(&executeAndReturnData11818653Call::SELECTOR)
        && cur.expect_usize(128)
        && cur.expect_usize(state_off)
        && cur.expect_u128(checked_bitmap)
        && cur.expect_usize(proof_off)
        && cur.expect_b256_array(commands)
        && cur.expect_bytes_array(state)
        && cur.expect_b256_array(merkle_proof)
        && cur.is_exhausted()
}

struct CaliberInstructionRef<'a> {
    position_id: U256,
    is_debt: bool,
    group_id: U256,
    instruction_type: u8,
    affected_tokens: &'a [Address],
    position_tokens: &'a [Address],
    commands: &'a [B256],
    state: &'a [bytes::Bytes],
    state_bitmap: u128,
    merkle_proof: &'a [B256],
}

impl CaliberInstructionRef<'_> {
    fn encoded_len(&self) -> Option<usize> {
        let mut total = 320usize;
        total = total.checked_add(abi_static_array_encoded_len(self.affected_tokens.len())?)?;
        total = total.checked_add(abi_static_array_encoded_len(self.position_tokens.len())?)?;
        total = total.checked_add(abi_static_array_encoded_len(self.commands.len())?)?;
        total = total.checked_add(abi_bytes_array_encoded_len(self.state)?)?;
        total = total.checked_add(abi_static_array_encoded_len(self.merkle_proof.len())?)?;
        Some(total)
    }

    fn expect_on(&self, cur: &mut AbiMatchCursor<'_>) -> bool {
        let off_affected = 320usize;
        let Some(off_position) = abi_static_array_encoded_len(self.affected_tokens.len())
            .and_then(|n| off_affected.checked_add(n))
        else {
            return false;
        };
        let Some(off_commands) = abi_static_array_encoded_len(self.position_tokens.len())
            .and_then(|n| off_position.checked_add(n))
        else {
            return false;
        };
        let Some(off_state) = abi_static_array_encoded_len(self.commands.len())
            .and_then(|n| off_commands.checked_add(n))
        else {
            return false;
        };
        let Some(off_proof) =
            abi_bytes_array_encoded_len(self.state).and_then(|n| off_state.checked_add(n))
        else {
            return false;
        };
        cur.expect_u256(self.position_id)
            && cur.expect_u8(u8::from(self.is_debt))
            && cur.expect_u256(self.group_id)
            && cur.expect_u8(self.instruction_type)
            && cur.expect_usize(off_affected)
            && cur.expect_usize(off_position)
            && cur.expect_usize(off_commands)
            && cur.expect_usize(off_state)
            && cur.expect_u128(self.state_bitmap)
            && cur.expect_usize(off_proof)
            && cur.expect_address_array(self.affected_tokens)
            && cur.expect_address_array(self.position_tokens)
            && cur.expect_b256_array(self.commands)
            && cur.expect_bytes_array(self.state)
            && cur.expect_b256_array(self.merkle_proof)
    }
}

fn matches_makina_caliber_calldata(
    buf: &[u8],
    dispatch: &MakinaCaliberDispatch,
    commands: &[B256],
    state: &[bytes::Bytes],
    checked_bitmap: u128,
    merkle_proof: &[B256],
) -> bool {
    let instruction = CaliberInstructionRef {
        position_id: dispatch.position_id,
        is_debt: dispatch.is_debt,
        group_id: dispatch.group_id,
        instruction_type: dispatch.entrypoint.instruction_type(),
        affected_tokens: &dispatch.affected_tokens,
        position_tokens: &dispatch.position_tokens,
        commands,
        state,
        state_bitmap: checked_bitmap,
        merkle_proof,
    };
    let mut cur = AbiMatchCursor::new(buf);
    match &dispatch.entrypoint {
        MakinaCaliberEntrypoint::AccountForPosition => {
            cur.expect_slice(&accountForPositionCall::SELECTOR)
                && cur.expect_usize(32)
                && instruction.expect_on(&mut cur)
                && cur.is_exhausted()
        }
        MakinaCaliberEntrypoint::ManagePosition { paired_accounting } => {
            let Some(mgmt_len) = instruction.encoded_len() else {
                return false;
            };
            let Some(acct_off) = 64usize.checked_add(mgmt_len) else {
                return false;
            };
            let accounting = paired_accounting.as_ref().map_or(
                CaliberInstructionRef {
                    position_id: U256::ZERO,
                    is_debt: false,
                    group_id: U256::ZERO,
                    instruction_type: 0,
                    affected_tokens: &[],
                    position_tokens: &[],
                    commands: &[],
                    state: &[],
                    state_bitmap: 0,
                    merkle_proof: &[],
                },
                |paired| CaliberInstructionRef {
                    position_id: dispatch.position_id,
                    is_debt: dispatch.is_debt,
                    group_id: paired.group_id,
                    instruction_type: 1,
                    affected_tokens: &paired.affected_tokens,
                    position_tokens: &paired.position_tokens,
                    commands: &paired.commands,
                    state: &paired.state,
                    state_bitmap: paired.state_bitmap,
                    merkle_proof: &paired.merkle_proof,
                },
            );
            cur.expect_slice(&managePositionCall::SELECTOR)
                && cur.expect_usize(64)
                && cur.expect_usize(acct_off)
                && instruction.expect_on(&mut cur)
                && accounting.expect_on(&mut cur)
                && cur.is_exhausted()
        }
        MakinaCaliberEntrypoint::Harvest { swap_orders } => {
            matches_harvest_calldata(&mut cur, &instruction, swap_orders)
        }
    }
}

fn matches_harvest_calldata(
    cur: &mut AbiMatchCursor<'_>,
    instruction: &CaliberInstructionRef<'_>,
    swap_orders: &[hpm_execution_ir::MakinaDispatchSwapOrder],
) -> bool {
    let Some(instr_len) = instruction.encoded_len() else {
        return false;
    };
    let Some(orders_off) = 64usize.checked_add(instr_len) else {
        return false;
    };
    if !cur.expect_slice(&harvestCall::SELECTOR)
        || !cur.expect_usize(64)
        || !cur.expect_usize(orders_off)
        || !instruction.expect_on(cur)
        || !cur.expect_usize(swap_orders.len())
    {
        return false;
    }
    let Some(mut offset) = swap_orders.len().checked_mul(32) else {
        return false;
    };
    for order in swap_orders {
        if !cur.expect_usize(offset) {
            return false;
        }
        let Some(data_len) = abi_bytes_encoded_len(order.data.len()) else {
            return false;
        };
        let Some(elem_len) = 192usize.checked_add(data_len) else {
            return false;
        };
        let Some(next) = offset.checked_add(elem_len) else {
            return false;
        };
        offset = next;
    }
    for order in swap_orders {
        if !cur.expect_u16(order.swapper_id)
            || !cur.expect_usize(192)
            || !cur.expect_address(order.input_token)
            || !cur.expect_address(order.output_token)
            || !cur.expect_u256(order.input_amount)
            || !cur.expect_u256(order.min_output_amount)
            || !cur.expect_abi_bytes(order.data.as_ref())
        {
            return false;
        }
    }
    cur.is_exhausted()
}

struct ExecutedAccumulator {
    total_gas_used: u64,
    total_l1_data_fee: U256,
    total_operator_fee: U256,
    tx_return_bytes: Vec<AlloyBytes>,
    committed_logs: Vec<Log>,
    call_frames: Vec<CallFrame>,
    selfdestructs: Vec<SelfDestructRecord>,
    erc20_false_returns: Vec<Erc20SilentFalseReturn>,
    single_tx_touched_accounts: Option<u32>,
    touched_accounts: BTreeSet<Address>,
    storage_writes: u32,
    merged_access_items: Vec<alloy_eips::eip2930::AccessListItem>,
}

impl ExecutedAccumulator {
    fn with_capacity(tx_count: usize) -> Self {
        Self {
            total_gas_used: 0,
            total_l1_data_fee: U256::ZERO,
            total_operator_fee: U256::ZERO,
            tx_return_bytes: Vec::with_capacity(tx_count),
            committed_logs: Vec::new(),
            call_frames: Vec::new(),
            selfdestructs: Vec::new(),
            erc20_false_returns: Vec::new(),
            single_tx_touched_accounts: None,
            touched_accounts: BTreeSet::new(),
            storage_writes: 0,
            merged_access_items: Vec::new(),
        }
    }

    fn resolved_touched_accounts_count(&self) -> u32 {
        self.single_tx_touched_accounts
            .unwrap_or_else(|| u32::try_from(self.touched_accounts.len()).unwrap_or(u32::MAX))
    }

    fn finish_failed(self, reverted_target: Address, revert_bytes: AlloyBytes) -> ExecutedBundle {
        let touched_accounts_count = self.resolved_touched_accounts_count();
        ExecutedBundle {
            top_level_success: false,
            reverted_target,
            revert_bytes,
            tx_return_bytes: self.tx_return_bytes,
            total_gas_used: self.total_gas_used,
            total_l1_data_fee: self.total_l1_data_fee,
            total_operator_fee: self.total_operator_fee,
            committed_logs: self.committed_logs,
            call_frames: self.call_frames,
            selfdestructs: self.selfdestructs,
            erc20_false_returns: self.erc20_false_returns,
            touched_accounts_count,
            storage_writes: self.storage_writes,
            access_list: AccessList(self.merged_access_items),
            tx_range_balances: None,
        }
    }

    fn finish_succeeded(self, tx_range_balances: Option<TxRangeBalances>) -> ExecutedBundle {
        let touched_accounts_count = self.resolved_touched_accounts_count();
        ExecutedBundle {
            top_level_success: true,
            reverted_target: Address::ZERO,
            revert_bytes: AlloyBytes::new(),
            tx_return_bytes: self.tx_return_bytes,
            total_gas_used: self.total_gas_used,
            total_l1_data_fee: self.total_l1_data_fee,
            total_operator_fee: self.total_operator_fee,
            committed_logs: self.committed_logs,
            call_frames: self.call_frames,
            selfdestructs: self.selfdestructs,
            erc20_false_returns: self.erc20_false_returns,
            touched_accounts_count,
            storage_writes: self.storage_writes,
            access_list: AccessList(self.merged_access_items),
            tx_range_balances,
        }
    }
}

#[inline]
fn move_or_extend_vec<T>(dst: &mut Vec<T>, src: Vec<T>) {
    if dst.is_empty() {
        *dst = src;
    } else {
        dst.extend(src);
    }
}

pub(super) fn execute_calls_on_overlay(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    bundle: &LoweredBundle,
    calls: &[ConcreteCall],
    replay_opts: ReplayOptions,
    balance_range: Option<(&Range<usize>, &[TrackedBalanceQuery])>,
    pre_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
) -> Result<ExecutedBundle, SimError> {
    if balance_range.is_some_and(|(range, _)| range.is_empty() || range.end > calls.len()) {
        return Err(SimError::InvalidTxEnv(
            "balance observation range must contain sealed transactions".to_owned(),
        ));
    }
    let mut pre_range = None;
    let mut tx_range_balances = None;
    let mut acc = ExecutedAccumulator::with_capacity(calls.len());

    for (index, call) in calls.iter().enumerate() {
        if let Some((range, queries)) = balance_range
            && index == range.start
        {
            // When the measured range starts at tx 0, Step 2 already observed pre-execution
            // balances (backed by `L0ObservationCache`), so reuse them without duplicate views.
            let reused = if range.start == 0 && queries.iter().all(|q| pre_erc20.contains_key(q)) {
                let mut map = BTreeMap::new();
                for &q in queries {
                    if let Some(&val) = pre_erc20.get(&q) {
                        map.insert(q, val);
                    }
                }
                Some(map)
            } else {
                None
            };
            pre_range = Some(match reused {
                Some(map) => map,
                None => observe_erc20_balances(session, queries)?,
            });
        }
        let tx_req = ReplayTxRequest::eip1559_call(
            bundle.sender,
            call.to,
            call.value,
            AlloyBytes::clone(&call.data),
            call.nonce,
            bundle.gas_limit,
            bundle.max_fee_per_gas,
            bundle.max_priority_fee_per_gas,
        );
        let outcome = session.execute_tx(&tx_req, replay_opts)?;

        acc.total_gas_used = acc.total_gas_used.saturating_add(outcome.gas_used);
        acc.total_l1_data_fee = acc.total_l1_data_fee.saturating_add(outcome.l1_fee_wei);
        acc.total_operator_fee = acc
            .total_operator_fee
            .saturating_add(outcome.operator_fee_wei);
        if calls.len() == 1 {
            acc.single_tx_touched_accounts =
                Some(u32::try_from(outcome.diff_summary.touched_accounts).unwrap_or(u32::MAX));
        } else {
            acc.touched_accounts
                .extend(outcome.state_delta.touched_addresses().copied());
        }
        let tx_writes = u32::try_from(outcome.diff_summary.storage_writes).unwrap_or(u32::MAX);
        acc.storage_writes = acc.storage_writes.saturating_add(tx_writes);

        let succeeded = outcome.is_success();
        let is_revert = outcome.is_revert();
        let reverted_target = if succeeded {
            Address::ZERO
        } else {
            outcome.deepest_failed_frame().map_or(call.to, |f| f.target)
        };
        let frame_base_offset = acc.call_frames.len();
        move_or_extend_vec(&mut acc.merged_access_items, outcome.access_list.0);
        move_or_extend_vec(&mut acc.call_frames, outcome.call_frames);
        move_or_extend_vec(&mut acc.selfdestructs, outcome.selfdestructs);
        if frame_base_offset == 0 && acc.erc20_false_returns.is_empty() {
            acc.erc20_false_returns = outcome.erc20_false_returns;
        } else {
            acc.erc20_false_returns
                .extend(outcome.erc20_false_returns.into_iter().map(|mut r| {
                    r.frame_index = frame_base_offset.saturating_add(r.frame_index);
                    r
                }));
        }
        move_or_extend_vec(&mut acc.committed_logs, outcome.logs);

        if succeeded {
            acc.tx_return_bytes.push(outcome.output);
        } else {
            acc.tx_return_bytes.push(AlloyBytes::new());
            let revert_bytes = if is_revert {
                outcome.output
            } else {
                AlloyBytes::from(outcome.stop_reason.as_halt_label().into_bytes())
            };
            return Ok(acc.finish_failed(reverted_target, revert_bytes));
        }
        if let Some((range, queries)) = balance_range
            && index.saturating_add(1) == range.end
            && let Some(before) = pre_range.take()
        {
            let after = observe_erc20_balances(session, queries)?;
            tx_range_balances = Some((before, after));
        }
    }

    Ok(acc.finish_succeeded(tx_range_balances))
}

struct ExpectedMc3Subcall {
    target: Address,
    allow_failure: bool,
    selector: Option<[u8; 4]>,
}

fn decode_mc3_subcalls(
    bundle: &LoweredBundle,
    call: &ConcreteCall,
) -> Option<Vec<ExpectedMc3Subcall>> {
    // Fast path: `materialize_exact_lowered_calls` already verified byte-for-byte that
    // `bundle.transactions[0].data` equals the ABI encoding of `LoweredPayload::Multicall3 { calls }`,
    // so skip full ABI decoding of `aggregate3Call`/`aggregate3ValueCall`!
    if let LoweredPayload::Multicall3 { calls } = &bundle.payload {
        return Some(
            calls
                .iter()
                .map(|c| ExpectedMc3Subcall {
                    target: c.target,
                    allow_failure: c.allow_failure,
                    selector: extract_selector(&c.call_data),
                })
                .collect(),
        );
    }

    let sel = extract_selector(call.data.as_ref())?;
    if sel == aggregate3Call::SELECTOR {
        if let Ok(decoded) = aggregate3Call::abi_decode(&call.data) {
            return Some(
                decoded
                    .calls
                    .into_iter()
                    .map(|c| ExpectedMc3Subcall {
                        target: c.target,
                        allow_failure: c.allowFailure,
                        selector: extract_selector(c.callData.as_ref()),
                    })
                    .collect(),
            );
        }
    } else if sel == aggregate3ValueCall::SELECTOR
        && let Ok(decoded) = aggregate3ValueCall::abi_decode(&call.data)
    {
        return Some(
            decoded
                .calls
                .into_iter()
                .map(|c| ExpectedMc3Subcall {
                    target: c.target,
                    allow_failure: c.allowFailure,
                    selector: extract_selector(c.callData.as_ref()),
                })
                .collect(),
        );
    }
    None
}

pub(super) fn extract_selector(data: &[u8]) -> Option<[u8; 4]> {
    <[u8; 4]>::try_from(data.get(0..4)?).ok()
}

fn is_valid_erc20_bool_return(
    token: Address,
    return_data: &[u8],
    void_return_allowlist: &BTreeSet<Address>,
) -> bool {
    if return_data.is_empty() {
        // Empty return bytes are ONLY accepted for explicitly allowlisted legacy void-returning
        // tokens (e.g., Mainnet USDT) — never for arbitrary ERC-20 contracts!
        return void_return_allowlist.contains(&token);
    }
    if return_data.len() != 32 {
        return false;
    }
    let Some(word) = return_data.first_chunk::<32>() else {
        return false;
    };
    let ([w0, w1, w2, w3], []) = word.as_chunks::<8>() else {
        return false;
    };
    (u64::from_ne_bytes(*w0) | u64::from_ne_bytes(*w1) | u64::from_ne_bytes(*w2)) == 0
        && u64::from_be_bytes(*w3) == 1
}

#[inline]
fn abi_read_usize(buf: &[u8], offset: usize) -> Option<usize> {
    let word = buf.get(offset..)?.first_chunk::<32>()?;
    let ([w0, w1, w2, w3], []) = word.as_chunks::<8>() else {
        return None;
    };
    if (u64::from_ne_bytes(*w0) | u64::from_ne_bytes(*w1) | u64::from_ne_bytes(*w2)) != 0 {
        return None;
    }
    usize::try_from(u64::from_be_bytes(*w3)).ok()
}

#[inline]
fn abi_read_bool(buf: &[u8], offset: usize) -> Option<bool> {
    let word = buf.get(offset..)?.first_chunk::<32>()?;
    let ([w0, w1, w2, w3], []) = word.as_chunks::<8>() else {
        return None;
    };
    let last = u64::from_be_bytes(*w3);
    if (u64::from_ne_bytes(*w0)
        | u64::from_ne_bytes(*w1)
        | u64::from_ne_bytes(*w2)
        | (last & !1u64))
        != 0
    {
        return None;
    }
    Some(last == 1)
}

#[inline]
fn abi_read_address(buf: &[u8], offset: usize) -> Option<Address> {
    let w = buf.get(offset..)?.first_chunk::<32>()?;
    let (pad, addr_slice) = w.split_at(12);
    let (p8, p4) = pad.split_at(8);
    let hi8: &[u8; 8] = p8.try_into().ok()?;
    let hi4: &[u8; 4] = p4.try_into().ok()?;
    if (u64::from_ne_bytes(*hi8) | u64::from(u32::from_ne_bytes(*hi4))) != 0 {
        return None;
    }
    let addr_bytes: &[u8; 20] = addr_slice.try_into().ok()?;
    Some(Address::from(*addr_bytes))
}

#[inline]
fn abi_read_bytes_slice(buf: &[u8], pos: usize) -> Option<&[u8]> {
    let len = abi_read_usize(buf, pos)?;
    let start = pos.checked_add(32)?;
    let end = start.checked_add(len)?;
    let padded_len = len.checked_add(31)? & !31usize;
    let padded_end = start.checked_add(padded_len)?;
    if padded_end > buf.len() {
        return None;
    }
    buf.get(start..end)
}

#[inline]
fn parse_mc3_returns_header(ret: &[u8]) -> Option<(usize, usize)> {
    let arr_off = abi_read_usize(ret, 0)?;
    let count = abi_read_usize(ret, arr_off)?;
    let elems_base = arr_off.checked_add(32)?;
    let heads_end = elems_base.checked_add(count.checked_mul(32)?)?;
    (heads_end <= ret.len()).then_some((elems_base, count))
}

#[inline]
fn decode_mc3_return_at(ret: &[u8], elems_base: usize, idx: usize) -> Option<Mc3SubcallReturn<'_>> {
    let elem_rel = abi_read_usize(ret, elems_base.checked_add(idx.checked_mul(32)?)?)?;
    let elem = elems_base.checked_add(elem_rel)?;
    let success = abi_read_bool(ret, elem)?;
    let data_rel = abi_read_usize(ret, elem.checked_add(32)?)?;
    let data_pos = elem.checked_add(data_rel)?;
    let return_data = abi_read_bytes_slice(ret, data_pos)?;
    Some(Mc3SubcallReturn {
        success,
        return_data,
    })
}

/// Zero-allocation borrowed header over ABI-encoded `aggregate3(Call3[])` or
/// `aggregate3Value(Call3Value[])` calldata.
#[derive(Clone, Copy)]
struct Mc3CalldataHeader<'a> {
    body: &'a [u8],
    elems_base: usize,
    count: usize,
    cd_field_off: usize,
}

impl<'a> Mc3CalldataHeader<'a> {
    #[inline]
    fn parse(data: &'a [u8]) -> Option<Self> {
        let sel = extract_selector(data)?;
        let cd_field_off = if sel == aggregate3Call::SELECTOR {
            64usize
        } else if sel == aggregate3ValueCall::SELECTOR {
            96usize
        } else {
            return None;
        };
        let body = data.get(4..)?;
        let arr_off = abi_read_usize(body, 0)?;
        let count = abi_read_usize(body, arr_off)?;
        let elems_base = arr_off.checked_add(32)?;
        let heads_end = elems_base.checked_add(count.checked_mul(32)?)?;
        (heads_end <= body.len()).then_some(Self {
            body,
            elems_base,
            count,
            cd_field_off,
        })
    }

    #[inline]
    fn decode_at(&self, idx: usize) -> Option<ExpectedMc3Subcall> {
        let elem_rel = abi_read_usize(
            self.body,
            self.elems_base.checked_add(idx.checked_mul(32)?)?,
        )?;
        let elem = self.elems_base.checked_add(elem_rel)?;
        let target = abi_read_address(self.body, elem)?;
        let allow_failure = abi_read_bool(self.body, elem.checked_add(32)?)?;
        let cd_rel = abi_read_usize(self.body, elem.checked_add(self.cd_field_off)?)?;
        if cd_rel < self.cd_field_off.checked_add(32)? {
            return None;
        }
        let cd_pos = elem.checked_add(cd_rel)?;
        let cd = abi_read_bytes_slice(self.body, cd_pos)?;
        Some(ExpectedMc3Subcall {
            target,
            allow_failure,
            selector: extract_selector(cd),
        })
    }
}

/// Validates canonical ABI-encoded `Multicall3Result[]` return bytes in-place in a single pass
/// with zero heap allocation, invoking `inspect` on every entry when `result_count == expected_len`.
/// Callers MUST roll back any partial side effects when `None` is returned before falling back to
/// `aggregate3Call::abi_decode_returns` for exact error parity.
fn try_inspect_mc3_returns_zero_alloc(
    ret: &[u8],
    expected_len: usize,
    mut inspect: impl FnMut(usize, bool, &[u8]),
) -> Option<usize> {
    let (elems_base, count) = parse_mc3_returns_header(ret)?;
    if count == expected_len {
        for idx in 0..count {
            let r = decode_mc3_return_at(ret, elems_base, idx)?;
            inspect(idx, r.success, r.return_data);
        }
    } else {
        for idx in 0..count {
            let _ = decode_mc3_return_at(ret, elems_base, idx)?;
        }
    }
    Some(count)
}

/// Single-pass zero-allocation lockstep verifier for raw `aggregate3`/`aggregate3Value` calldata
/// and `Multicall3Result[]` return bytes. Avoids allocating `Vec<Call3>`, per-subcall `Bytes`
/// copies, and `Vec<ExpectedMc3Subcall>`. Rolls back partial `failures` and returns `None` on any
/// non-canonical layout so the caller falls back to Alloy's ABI decoders for exact error parity.
fn try_inspect_mc3_raw_zero_alloc(
    call: &ConcreteCall,
    ret: &[u8],
    void_return_allowlist: &BTreeSet<Address>,
    failures: &mut Vec<Multicall3SubcallFailure>,
) -> Option<()> {
    let header = Mc3CalldataHeader::parse(call.data.as_ref())?;
    let (ret_base, ret_count) = parse_mc3_returns_header(ret)?;
    let saved_failures = failures.len();
    if ret_count == header.count {
        for idx in 0..header.count {
            let Some(sub) = header.decode_at(idx) else {
                failures.truncate(saved_failures);
                return None;
            };
            let Some(r) = decode_mc3_return_at(ret, ret_base, idx) else {
                failures.truncate(saved_failures);
                return None;
            };
            check_single_mc3_subcall_result(idx, &sub, r, void_return_allowlist, failures);
        }
        return Some(());
    }
    for idx in 0..header.count {
        let _ = header.decode_at(idx)?;
    }
    for idx in 0..ret_count {
        let _ = decode_mc3_return_at(ret, ret_base, idx)?;
    }
    failures.push(Multicall3SubcallFailure {
        call_index: 0,
        target: call.to,
        selector: extract_selector(call.data.as_ref()),
        reason: format!(
            "Multicall3 returned {ret_count} results for {} sub-calls",
            header.count
        ),
    });
    Some(())
}

#[derive(Clone, Copy)]
struct Mc3SubcallReturn<'a> {
    success: bool,
    return_data: &'a [u8],
}

fn check_single_mc3_subcall_result(
    idx: usize,
    sub: &ExpectedMc3Subcall,
    ret: Mc3SubcallReturn<'_>,
    void_return_allowlist: &BTreeSet<Address>,
    failures: &mut Vec<Multicall3SubcallFailure>,
) {
    if !ret.success {
        // Respect explicitly optional sub-calls (e.g., optional reward claims with
        // `allow_failure: true`) while still blocking every mandatory sub-call failure!
        if !sub.allow_failure {
            failures.push(Multicall3SubcallFailure {
                call_index: idx,
                target: sub.target,
                selector: sub.selector,
                reason: format!(
                    "Multicall3 mandatory sub-call #{idx} to {} returned success=false",
                    sub.target
                ),
            });
        }
        return;
    }
    if let Some(sel) = sub.selector
        && matches!(
            sel,
            ERC20_TRANSFER_SELECTOR | ERC20_TRANSFER_FROM_SELECTOR | ERC20_APPROVE_SELECTOR
        )
        && !is_valid_erc20_bool_return(sub.target, ret.return_data, void_return_allowlist)
    {
        failures.push(Multicall3SubcallFailure {
            call_index: idx,
            target: sub.target,
            selector: Some(sel),
            reason: format!(
                "Multicall3 ERC-20 sub-call #{idx} (0x{}) on {} silently returned false, non-allowlisted empty bytes, or malformed boolean",
                hex::encode(sel),
                sub.target
            ),
        });
    }
}

fn inspect_mc3_return_against_subcalls(
    call: &ConcreteCall,
    ret: &AlloyBytes,
    expected_len: usize,
    get_subcall: impl Fn(usize) -> Option<ExpectedMc3Subcall>,
    void_return_allowlist: &BTreeSet<Address>,
    failures: &mut Vec<Multicall3SubcallFailure>,
) {
    let saved_failures = failures.len();
    if let Some(count) =
        try_inspect_mc3_returns_zero_alloc(ret.as_ref(), expected_len, |idx, ok, data| {
            if let Some(sub) = get_subcall(idx) {
                check_single_mc3_subcall_result(
                    idx,
                    &sub,
                    Mc3SubcallReturn {
                        success: ok,
                        return_data: data,
                    },
                    void_return_allowlist,
                    failures,
                );
            }
        })
    {
        if count != expected_len {
            failures.push(Multicall3SubcallFailure {
                call_index: 0,
                target: call.to,
                selector: extract_selector(call.data.as_ref()),
                reason: format!("Multicall3 returned {count} results for {expected_len} sub-calls"),
            });
        }
        return;
    }
    failures.truncate(saved_failures);
    let Ok(results) = aggregate3Call::abi_decode_returns(ret) else {
        failures.push(Multicall3SubcallFailure {
            call_index: 0,
            target: call.to,
            selector: extract_selector(call.data.as_ref()),
            reason: "Multicall3 return payload failed Result[] ABI decoding".to_owned(),
        });
        return;
    };
    if results.len() != expected_len {
        failures.push(Multicall3SubcallFailure {
            call_index: 0,
            target: call.to,
            selector: extract_selector(call.data.as_ref()),
            reason: format!(
                "Multicall3 returned {} results for {expected_len} sub-calls",
                results.len()
            ),
        });
        return;
    }
    for (idx, res) in results.iter().enumerate() {
        if let Some(sub) = get_subcall(idx) {
            check_single_mc3_subcall_result(
                idx,
                &sub,
                Mc3SubcallReturn {
                    success: res.success,
                    return_data: res.returnData.as_ref(),
                },
                void_return_allowlist,
                failures,
            );
        }
    }
}

/// Inspects `Multicall3` `aggregate3`/`aggregate3Value` return bytes on BOTH Mainnet and Base,
/// rejecting any sub-call with `success == false` OR any ERC-20 `transfer`/`transferFrom`/`approve`
/// sub-call that silently returns `false` (or empty bytes on a non-allowlisted token)!
pub(super) fn inspect_multicall3_returns(
    bundle: &LoweredBundle,
    concrete_calls: &[ConcreteCall],
    tx_return_bytes: &[AlloyBytes],
    void_return_allowlist: &BTreeSet<Address>,
) -> Vec<Multicall3SubcallFailure> {
    let mut failures = Vec::new();
    for (call, ret) in concrete_calls.iter().zip(tx_return_bytes.iter()) {
        let is_mc3_call = bundle.target == ExecutionTarget::Multicall3
            || extract_selector(call.data.as_ref()).is_some_and(|s| {
                s == aggregate3Call::SELECTOR || s == aggregate3ValueCall::SELECTOR
            });
        if !is_mc3_call {
            continue;
        }
        if let LoweredPayload::Multicall3 { calls } = &bundle.payload {
            inspect_mc3_return_against_subcalls(
                call,
                ret,
                calls.len(),
                |idx| {
                    calls.get(idx).map(|c| ExpectedMc3Subcall {
                        target: c.target,
                        allow_failure: c.allow_failure,
                        selector: extract_selector(c.call_data.as_ref()),
                    })
                },
                void_return_allowlist,
                &mut failures,
            );
            continue;
        }
        if try_inspect_mc3_raw_zero_alloc(call, ret.as_ref(), void_return_allowlist, &mut failures)
            .is_some()
        {
            continue;
        }
        let Some(subcalls) = decode_mc3_subcalls(bundle, call) else {
            failures.push(Multicall3SubcallFailure {
                call_index: 0,
                target: call.to,
                selector: extract_selector(call.data.as_ref()),
                reason: "unable to decode Multicall3 sub-call list for return verification"
                    .to_owned(),
            });
            continue;
        };
        inspect_mc3_return_against_subcalls(
            call,
            ret,
            subcalls.len(),
            |idx| {
                subcalls.get(idx).map(|s| ExpectedMc3Subcall {
                    target: s.target,
                    allow_failure: s.allow_failure,
                    selector: s.selector,
                })
            },
            void_return_allowlist,
            &mut failures,
        );
    }
    failures
}

/// Converts pre-collected committed ERC-20 silent `false` returns from [`HpmInspector`] into
/// [`Multicall3SubcallFailure`] entries without re-scanning all `call_frames`.
pub(super) fn erc20_false_returns_to_subcall_failures(
    erc20_false_returns: &[Erc20SilentFalseReturn],
) -> impl Iterator<Item = Multicall3SubcallFailure> + '_ {
    erc20_false_returns
        .iter()
        .map(|r| Multicall3SubcallFailure {
            call_index: r.frame_index,
            target: r.token,
            selector: Some(r.selector),
            reason: format!("ERC-20 call to {} silently returned false", r.token),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{Call3, Call3Value, Multicall3Result};
    use alloy_primitives::address;
    use hpm_domain::{BlockRef, Chain, MakinaDialect, ProgramId};
    use hpm_execution_ir::{MakinaAccountingDispatch, MakinaDispatchSwapOrder, SealedTxEnvelope};

    fn base_bundle(
        target: ExecutionTarget,
        to: Address,
        value: U256,
        data: Vec<u8>,
        payload: LoweredPayload,
    ) -> LoweredBundle {
        LoweredBundle {
            bundle_id: 1,
            program_id: ProgramId(B256::repeat_byte(0x11)),
            wave: 0,
            chain: Chain::EthereumMainnet,
            target,
            sender: address!("0x1000000000000000000000000000000000000001"),
            executor: to,
            target_address: to,
            native_value: value,
            nonce: 0,
            max_fee_per_gas: 10_000_000,
            max_priority_fee_per_gas: 1_000_000,
            gas_limit: 500_000,
            block_ref: BlockRef {
                chain: Chain::EthereumMainnet,
                number: 24_000_000,
                hash: B256::repeat_byte(0xAA),
                parent_hash: B256::repeat_byte(0xA9),
                state_root: B256::repeat_byte(0xAB),
                timestamp: 1_780_000_000,
            },
            verified_codehashes: BTreeMap::new(),
            verified_impl_codehashes: BTreeMap::new(),
            mandate_hash: B256::repeat_byte(0x22),
            expires_at_unix_secs: 1_780_000_600,
            transactions: vec![SealedTxEnvelope {
                to,
                value,
                nonce: 0,
                data: bytes::Bytes::from(data),
            }],
            required_boundaries: Vec::new(),
            sealed_code_pins: Vec::new(),
            postcondition_commitment: None,
            payload,
        }
    }

    fn assert_accepts_and_rejects_every_byte_mutation(bundle: &LoweredBundle) {
        assert!(
            materialize_exact_lowered_calls(bundle).is_ok(),
            "canonical calldata must match"
        );
        let orig = bundle.transactions.first().expect("tx0").data.as_ref();
        // Flip selector, middle word, and last byte; also test truncation and trailing byte.
        for pos in [0usize, orig.len() / 2, orig.len().saturating_sub(1)] {
            let mut mutated = orig.to_vec();
            if let Some(b) = mutated.get_mut(pos) {
                *b ^= 0x01;
            }
            let mut bad = bundle.clone();
            if let Some(tx) = bad.transactions.first_mut() {
                tx.data = bytes::Bytes::from(mutated);
            }
            assert!(
                materialize_exact_lowered_calls(&bad).is_err(),
                "byte flip at offset {pos} must be rejected"
            );
        }
        let mut extra = orig.to_vec();
        extra.push(0x00);
        let mut bad_extra = bundle.clone();
        if let Some(tx) = bad_extra.transactions.first_mut() {
            tx.data = bytes::Bytes::from(extra);
        }
        assert!(materialize_exact_lowered_calls(&bad_extra).is_err());
    }

    #[test]
    fn streaming_abi_verifier_matches_multicall3() {
        let exec = address!("0x4000000000000000000000000000000000000004");
        let tok_a = address!("0x5000000000000000000000000000000000000001");
        let tok_b = address!("0x5000000000000000000000000000000000000002");

        let mc3_calls = vec![
            Multicall3Call {
                target: tok_a,
                allow_failure: false,
                value: U256::ZERO,
                call_data: bytes::Bytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd, 0x01]),
            },
            Multicall3Call {
                target: tok_b,
                allow_failure: true,
                value: U256::ZERO,
                call_data: bytes::Bytes::new(),
            },
        ];
        let mc3_data = aggregate3Call {
            calls: mc3_calls
                .iter()
                .map(|c| Call3 {
                    target: c.target,
                    allowFailure: c.allow_failure,
                    callData: AlloyBytes::from(bytes::Bytes::clone(&c.call_data)),
                })
                .collect(),
        }
        .abi_encode();
        assert_accepts_and_rejects_every_byte_mutation(&base_bundle(
            ExecutionTarget::Multicall3,
            exec,
            U256::ZERO,
            mc3_data,
            LoweredPayload::Multicall3 { calls: mc3_calls },
        ));

        let value_calls = vec![Multicall3Call {
            target: tok_a,
            allow_failure: false,
            value: U256::from(123_456u64),
            call_data: bytes::Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
        }];
        let value_data = aggregate3ValueCall {
            calls: value_calls
                .iter()
                .map(|c| Call3Value {
                    target: c.target,
                    allowFailure: c.allow_failure,
                    value: c.value,
                    callData: AlloyBytes::from(bytes::Bytes::clone(&c.call_data)),
                })
                .collect(),
        }
        .abi_encode();
        assert_accepts_and_rejects_every_byte_mutation(&base_bundle(
            ExecutionTarget::Multicall3,
            exec,
            U256::from(123_456u64),
            value_data,
            LoweredPayload::Multicall3 { calls: value_calls },
        ));
    }

    #[test]
    fn streaming_abi_verifier_matches_weiroll_and_medici() {
        let exec = address!("0x4000000000000000000000000000000000000004");
        let cmds = vec![B256::repeat_byte(0x31), B256::repeat_byte(0x32)];
        let state = vec![
            bytes::Bytes::from_static(&[0x01, 0x02, 0x03]),
            bytes::Bytes::from(vec![0xab; 32]),
        ];
        let weiroll_data = executeCall {
            commands: cmds.clone(),
            state: state
                .iter()
                .map(|b| AlloyBytes::from(bytes::Bytes::clone(b)))
                .collect(),
        }
        .abi_encode();
        assert_accepts_and_rejects_every_byte_mutation(&base_bundle(
            ExecutionTarget::Weiroll,
            exec,
            U256::ZERO,
            weiroll_data,
            LoweredPayload::Weiroll {
                commands: cmds.clone(),
                state: state.clone(),
            },
        ));

        let proof = vec![B256::repeat_byte(0x71)];
        let medici_data = executeAndReturnData11818653Call {
            commands: cmds.clone(),
            state: state
                .iter()
                .map(|b| AlloyBytes::from(bytes::Bytes::clone(b)))
                .collect(),
            bitmap: 0x0102_0304_0506_0708u128,
            proof: proof.clone(),
        }
        .abi_encode();
        assert_accepts_and_rejects_every_byte_mutation(&base_bundle(
            ExecutionTarget::Makina {
                dialect: MakinaDialect::MediciV1,
            },
            exec,
            U256::ZERO,
            medici_data,
            LoweredPayload::Makina {
                dialect: MakinaDialect::MediciV1,
                commands: cmds,
                state,
                checked_bitmap: 0x0102_0304_0506_0708u128,
                merkle_leaf: B256::repeat_byte(0x81),
                expected_root: B256::repeat_byte(0x82),
                merkle_proof: proof,
                dispatch: None,
            },
        ));
    }

    fn test_caliber_instruction(
        tok_a: Address,
        tok_b: Address,
        cmds: &[B256],
        state: &[bytes::Bytes],
        proof: &[B256],
        itype: u8,
    ) -> CaliberInstruction {
        CaliberInstruction {
            positionId: U256::from(7u64),
            isDebt: true,
            groupId: U256::from(9u64),
            instructionType: itype,
            affectedTokens: vec![tok_a],
            positionTokens: vec![tok_a, tok_b],
            commands: cmds.to_vec(),
            state: state
                .iter()
                .map(|b| AlloyBytes::from(bytes::Bytes::clone(b)))
                .collect(),
            stateBitmap: 0x00ff,
            merkleProof: proof.to_vec(),
        }
    }

    #[test]
    fn streaming_abi_verifier_matches_makina_caliber_account_and_manage() {
        let exec = address!("0x4000000000000000000000000000000000000004");
        let tok_a = address!("0x5000000000000000000000000000000000000001");
        let tok_b = address!("0x5000000000000000000000000000000000000002");
        let cmds = vec![B256::repeat_byte(0x31), B256::repeat_byte(0x32)];
        let state = vec![
            bytes::Bytes::from_static(&[0x01, 0x02, 0x03]),
            bytes::Bytes::from(vec![0xab; 32]),
        ];
        let proof = vec![B256::repeat_byte(0x71)];

        let acct_data = accountForPositionCall {
            instruction: test_caliber_instruction(tok_a, tok_b, &cmds, &state, &proof, 1),
        }
        .abi_encode();
        assert_accepts_and_rejects_every_byte_mutation(&base_bundle(
            ExecutionTarget::Makina {
                dialect: MakinaDialect::MakinaCoreV2,
            },
            exec,
            U256::ZERO,
            acct_data,
            LoweredPayload::Makina {
                dialect: MakinaDialect::MakinaCoreV2,
                commands: cmds.clone(),
                state: state.clone(),
                checked_bitmap: 0x00ff,
                merkle_leaf: B256::repeat_byte(0x83),
                expected_root: B256::repeat_byte(0x84),
                merkle_proof: proof.clone(),
                dispatch: Some(Box::new(MakinaCaliberDispatch {
                    position_id: U256::from(7u64),
                    is_debt: true,
                    group_id: U256::from(9u64),
                    affected_tokens: vec![tok_a],
                    position_tokens: vec![tok_a, tok_b],
                    entrypoint: MakinaCaliberEntrypoint::AccountForPosition,
                })),
            },
        ));

        let mgmt_none_data = managePositionCall {
            mgmtInstruction: test_caliber_instruction(tok_a, tok_b, &cmds, &state, &proof, 0),
            acctInstruction: CaliberInstruction::default(),
        }
        .abi_encode();
        assert_accepts_and_rejects_every_byte_mutation(&base_bundle(
            ExecutionTarget::Makina {
                dialect: MakinaDialect::MakinaCoreV2,
            },
            exec,
            U256::ZERO,
            mgmt_none_data,
            LoweredPayload::Makina {
                dialect: MakinaDialect::MakinaCoreV2,
                commands: cmds,
                state,
                checked_bitmap: 0x00ff,
                merkle_leaf: B256::repeat_byte(0x85),
                expected_root: B256::repeat_byte(0x86),
                merkle_proof: proof,
                dispatch: Some(Box::new(MakinaCaliberDispatch {
                    position_id: U256::from(7u64),
                    is_debt: true,
                    group_id: U256::from(9u64),
                    affected_tokens: vec![tok_a],
                    position_tokens: vec![tok_a, tok_b],
                    entrypoint: MakinaCaliberEntrypoint::ManagePosition {
                        paired_accounting: None,
                    },
                })),
            },
        ));
    }

    #[test]
    fn streaming_abi_verifier_matches_makina_caliber_paired_manage() {
        let exec = address!("0x4000000000000000000000000000000000000004");
        let tok_a = address!("0x5000000000000000000000000000000000000001");
        let tok_b = address!("0x5000000000000000000000000000000000000002");
        let cmds = vec![B256::repeat_byte(0x31), B256::repeat_byte(0x32)];
        let state = vec![
            bytes::Bytes::from_static(&[0x01, 0x02, 0x03]),
            bytes::Bytes::from(vec![0xab; 32]),
        ];
        let proof = vec![B256::repeat_byte(0x71)];

        let paired_sol = CaliberInstruction {
            positionId: U256::from(7u64),
            isDebt: true,
            groupId: U256::from(11u64),
            instructionType: 1,
            affectedTokens: vec![tok_b],
            positionTokens: vec![tok_a],
            commands: cmds.clone(),
            state: state
                .iter()
                .map(|b| AlloyBytes::from(bytes::Bytes::clone(b)))
                .collect(),
            stateBitmap: 0x00aa,
            merkleProof: proof.clone(),
        };
        let mgmt_some_data = managePositionCall {
            mgmtInstruction: test_caliber_instruction(tok_a, tok_b, &cmds, &state, &proof, 0),
            acctInstruction: paired_sol,
        }
        .abi_encode();
        assert_accepts_and_rejects_every_byte_mutation(&base_bundle(
            ExecutionTarget::Makina {
                dialect: MakinaDialect::MakinaCoreV2,
            },
            exec,
            U256::ZERO,
            mgmt_some_data,
            LoweredPayload::Makina {
                dialect: MakinaDialect::MakinaCoreV2,
                commands: cmds.clone(),
                state: state.clone(),
                checked_bitmap: 0x00ff,
                merkle_leaf: B256::repeat_byte(0x87),
                expected_root: B256::repeat_byte(0x88),
                merkle_proof: proof.clone(),
                dispatch: Some(Box::new(MakinaCaliberDispatch {
                    position_id: U256::from(7u64),
                    is_debt: true,
                    group_id: U256::from(9u64),
                    affected_tokens: vec![tok_a],
                    position_tokens: vec![tok_a, tok_b],
                    entrypoint: MakinaCaliberEntrypoint::ManagePosition {
                        paired_accounting: Some(Box::new(MakinaAccountingDispatch {
                            group_id: U256::from(11u64),
                            affected_tokens: vec![tok_b],
                            position_tokens: vec![tok_a],
                            commands: cmds,
                            state,
                            state_bitmap: 0x00aa,
                            merkle_proof: proof,
                        })),
                    },
                })),
            },
        ));
    }

    #[test]
    fn streaming_abi_verifier_matches_makina_caliber_harvest() {
        let exec = address!("0x4000000000000000000000000000000000000004");
        let tok_a = address!("0x5000000000000000000000000000000000000001");
        let tok_b = address!("0x5000000000000000000000000000000000000002");
        let cmds = vec![B256::repeat_byte(0x31), B256::repeat_byte(0x32)];
        let state = vec![
            bytes::Bytes::from_static(&[0x01, 0x02, 0x03]),
            bytes::Bytes::from(vec![0xab; 32]),
        ];
        let proof = vec![B256::repeat_byte(0x71)];

        let orders = vec![MakinaDispatchSwapOrder {
            swapper_id: 42,
            data: bytes::Bytes::from_static(&[0x12, 0x34, 0x56]),
            input_token: tok_a,
            output_token: tok_b,
            input_amount: U256::from(1000u64),
            min_output_amount: U256::from(990u64),
        }];
        let harvest_data = harvestCall {
            instruction: test_caliber_instruction(tok_a, tok_b, &cmds, &state, &proof, 2),
            swapOrders: orders
                .iter()
                .map(|o| CaliberSwapOrder {
                    swapperId: o.swapper_id,
                    data: AlloyBytes::from(bytes::Bytes::clone(&o.data)),
                    inputToken: o.input_token,
                    outputToken: o.output_token,
                    inputAmount: o.input_amount,
                    minOutputAmount: o.min_output_amount,
                })
                .collect(),
        }
        .abi_encode();
        assert_accepts_and_rejects_every_byte_mutation(&base_bundle(
            ExecutionTarget::Makina {
                dialect: MakinaDialect::MakinaCoreV2,
            },
            exec,
            U256::ZERO,
            harvest_data,
            LoweredPayload::Makina {
                dialect: MakinaDialect::MakinaCoreV2,
                commands: cmds,
                state,
                checked_bitmap: 0x00ff,
                merkle_leaf: B256::repeat_byte(0x89),
                expected_root: B256::repeat_byte(0x8a),
                merkle_proof: proof,
                dispatch: Some(Box::new(MakinaCaliberDispatch {
                    position_id: U256::from(7u64),
                    is_debt: true,
                    group_id: U256::from(9u64),
                    affected_tokens: vec![tok_a],
                    position_tokens: vec![tok_a, tok_b],
                    entrypoint: MakinaCaliberEntrypoint::Harvest {
                        swap_orders: orders,
                    },
                })),
            },
        ));
    }

    #[test]
    fn mc3_return_inspector_handles_canonical_and_non_canonical_fallback() {
        let mc3 = address!("0x4000000000000000000000000000000000000004");
        let tok = address!("0x5000000000000000000000000000000000000001");
        let mut transfer_cd = ERC20_TRANSFER_SELECTOR.to_vec();
        transfer_cd.resize(68, 0);
        let calls = vec![
            Multicall3Call {
                target: tok,
                allow_failure: false,
                value: U256::ZERO,
                call_data: bytes::Bytes::from(transfer_cd),
            },
            Multicall3Call {
                target: address!("0x5000000000000000000000000000000000000002"),
                allow_failure: true,
                value: U256::ZERO,
                call_data: bytes::Bytes::from_static(&[0x12, 0x34, 0x56, 0x78]),
            },
        ];
        let calldata = aggregate3Call {
            calls: calls
                .iter()
                .map(|c| Call3 {
                    target: c.target,
                    allowFailure: c.allow_failure,
                    callData: AlloyBytes::from(bytes::Bytes::clone(&c.call_data)),
                })
                .collect(),
        }
        .abi_encode();
        let bundle = base_bundle(
            ExecutionTarget::Multicall3,
            mc3,
            U256::ZERO,
            calldata.clone(),
            LoweredPayload::Multicall3 { calls },
        );
        let concrete = vec![ConcreteCall {
            to: mc3,
            value: U256::ZERO,
            nonce: 0,
            data: AlloyBytes::from(calldata),
        }];
        let allowlist = BTreeSet::new();
        let run = |raw: Vec<u8>| {
            inspect_multicall3_returns(&bundle, &concrete, &[AlloyBytes::from(raw)], &allowlist)
        };

        let mk_ret = |a_ok: bool, a_data: &[u8], b_ok: bool| {
            aggregate3Call::abi_encode_returns(&vec![
                Multicall3Result {
                    success: a_ok,
                    returnData: AlloyBytes::copy_from_slice(a_data),
                },
                Multicall3Result {
                    success: b_ok,
                    returnData: AlloyBytes::new(),
                },
            ])
        };

        // 1. Canonical valid return: ERC-20 returns true, optional subcall returns success=false.
        let canonical_ret = mk_ret(true, &U256::from(1u64).to_be_bytes::<32>(), false);
        assert!(try_inspect_mc3_returns_zero_alloc(&canonical_ret, 2, |_, _, _| {}).is_some());
        assert_eq!(run(canonical_ret.clone()), Vec::new());

        // 2. Canonical ERC-20 silent `false` detected via zero-alloc fast path.
        let failures = run(mk_ret(true, &[0u8; 32], true));
        assert_eq!(failures.len(), 1);
        assert_eq!(failures.first().map(|f| f.call_index), Some(0));

        // 3. Non-canonical dirty upper byte in `bool success` forces fallback to `abi_decode_returns`.
        let mut non_canonical = canonical_ret;
        if let Some(b) = non_canonical.get_mut(128) {
            *b = 0x01;
        }
        assert!(try_inspect_mc3_returns_zero_alloc(&non_canonical, 2, |_, _, _| {}).is_none());
        let alloy_ok = aggregate3Call::abi_decode_returns(&non_canonical).is_ok();
        assert_eq!(run(non_canonical).is_empty(), alloy_ok);

        // 4. Truncated return payload fails closed identically.
        assert_eq!(run(vec![0x00, 0x01, 0x02]).len(), 1);
    }

    fn sample_raw_mc3_calldatas() -> (Address, Address, Address, Vec<u8>, Vec<u8>) {
        let mc3 = address!("0x4000000000000000000000000000000000000004");
        let tok_a = address!("0x5000000000000000000000000000000000000001");
        let tok_b = address!("0x5000000000000000000000000000000000000002");
        let mut transfer_cd = ERC20_TRANSFER_SELECTOR.to_vec();
        transfer_cd.resize(68, 0);
        let mut approve_cd = ERC20_APPROVE_SELECTOR.to_vec();
        approve_cd.resize(68, 0);
        let agg3_data = aggregate3Call {
            calls: vec![
                Call3 {
                    target: tok_a,
                    allowFailure: false,
                    callData: AlloyBytes::from(transfer_cd.clone()),
                },
                Call3 {
                    target: tok_b,
                    allowFailure: true,
                    callData: AlloyBytes::from(approve_cd.clone()),
                },
            ],
        }
        .abi_encode();
        let agg3_val_data = aggregate3ValueCall {
            calls: vec![
                Call3Value {
                    target: tok_a,
                    allowFailure: false,
                    value: U256::from(100u64),
                    callData: AlloyBytes::from(transfer_cd),
                },
                Call3Value {
                    target: tok_b,
                    allowFailure: false,
                    value: U256::ZERO,
                    callData: AlloyBytes::from(approve_cd),
                },
            ],
        }
        .abi_encode();
        (mc3, tok_a, tok_b, agg3_data, agg3_val_data)
    }

    fn encode_mc3_results(items: &[(bool, &[u8])]) -> AlloyBytes {
        AlloyBytes::from(aggregate3Call::abi_encode_returns(
            &items
                .iter()
                .map(|&(ok, data)| Multicall3Result {
                    success: ok,
                    returnData: AlloyBytes::copy_from_slice(data),
                })
                .collect::<Vec<_>>(),
        ))
    }

    #[test]
    fn mc3_raw_calldata_zero_alloc_matches_alloy_on_canonical_cases() {
        let (mc3, _tok_a, tok_b, agg3_data, agg3_val_data) = sample_raw_mc3_calldatas();
        let true_word = U256::from(1u64).to_be_bytes::<32>();
        let false_word = [0u8; 32];
        let allowlist = BTreeSet::from([tok_b]);

        for (cd, expected_err_on_fail) in [(&agg3_data, 1usize), (&agg3_val_data, 2usize)] {
            let raw_bundle = base_bundle(
                ExecutionTarget::RawCalldata,
                mc3,
                U256::ZERO,
                cd.clone(),
                LoweredPayload::RawCalldata { txs: Vec::new() },
            );
            let mk_call = |data: Vec<u8>| ConcreteCall {
                to: mc3,
                value: U256::ZERO,
                nonce: 0,
                data: AlloyBytes::from(data),
            };
            let ok_ret = encode_mc3_results(&[(true, &true_word), (true, &[])]);
            let mut fast_f = Vec::new();
            assert!(
                try_inspect_mc3_raw_zero_alloc(
                    &mk_call(cd.clone()),
                    ok_ret.as_ref(),
                    &allowlist,
                    &mut fast_f,
                )
                .is_some()
            );
            assert_eq!(fast_f, Vec::new());
            assert_eq!(
                inspect_multicall3_returns(
                    &raw_bundle,
                    &[mk_call(cd.clone())],
                    &[ok_ret],
                    &allowlist
                ),
                Vec::new()
            );

            let bad_ret = encode_mc3_results(&[(true, &false_word), (false, &[])]);
            let got = inspect_multicall3_returns(
                &raw_bundle,
                &[mk_call(cd.clone())],
                &[bad_ret],
                &allowlist,
            );
            assert_eq!(got.len(), expected_err_on_fail);

            let short_ret = encode_mc3_results(&[(true, &true_word)]);
            let mut mm_f = Vec::new();
            assert!(
                try_inspect_mc3_raw_zero_alloc(
                    &mk_call(cd.clone()),
                    short_ret.as_ref(),
                    &allowlist,
                    &mut mm_f,
                )
                .is_some()
            );
            assert_eq!(mm_f.len(), 1);
            assert!(
                mm_f.first()
                    .is_some_and(|f| f.reason.contains("returned 1 results for 2 sub-calls"))
            );
        }
    }

    #[test]
    fn mc3_raw_calldata_zero_alloc_rolls_back_and_falls_back_on_malformed_inputs() {
        let (mc3, _tok_a, tok_b, agg3_data, agg3_val_data) = sample_raw_mc3_calldatas();
        let true_word = U256::from(1u64).to_be_bytes::<32>();
        let allowlist = BTreeSet::from([tok_b]);

        for cd in [&agg3_data, &agg3_val_data] {
            let raw_bundle = base_bundle(
                ExecutionTarget::RawCalldata,
                mc3,
                U256::ZERO,
                cd.clone(),
                LoweredPayload::RawCalldata { txs: Vec::new() },
            );
            let mk_call = |data: Vec<u8>| ConcreteCall {
                to: mc3,
                value: U256::ZERO,
                nonce: 0,
                data: AlloyBytes::from(data),
            };

            let mut dirty_ret = encode_mc3_results(&[(false, &[]), (true, &true_word)]).to_vec();
            if let Some(elem1_off) = abi_read_usize(&dirty_ret, 64)
                && let Some(pos) = elem1_off.checked_add(32)
                && let Some(b) = dirty_ret.get_mut(pos)
            {
                *b = 0x01;
            }
            let mut rb_f = Vec::new();
            assert!(
                try_inspect_mc3_raw_zero_alloc(
                    &mk_call(cd.clone()),
                    &dirty_ret,
                    &allowlist,
                    &mut rb_f,
                )
                .is_none()
            );
            assert_eq!(rb_f, Vec::new());
            let fallback_f = inspect_multicall3_returns(
                &raw_bundle,
                &[mk_call(cd.clone())],
                &[AlloyBytes::from(dirty_ret)],
                &allowlist,
            );
            assert_eq!(fallback_f.len(), 1);

            let mut dirty_cd = cd.clone();
            if let Some(b) = dirty_cd.get_mut(132) {
                *b = 0xff;
            }
            let ok_ret = encode_mc3_results(&[(true, &true_word), (true, &[])]);
            let mut dc_f = Vec::new();
            assert!(
                try_inspect_mc3_raw_zero_alloc(
                    &mk_call(dirty_cd),
                    ok_ret.as_ref(),
                    &allowlist,
                    &mut dc_f,
                )
                .is_none()
            );
            assert_eq!(dc_f, Vec::new());
        }
    }
}
