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
use super::{
    Call3, Call3Value, aggregate3Call, aggregate3ValueCall, executeAndReturnData11818653Call,
    executeCall,
};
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
    pub(super) touched_accounts: BTreeSet<Address>,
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
    let expected_calldata = match (bundle.payload.dispatch(), &bundle.payload) {
        (LoweredDispatch::RawCalldata, LoweredPayload::RawCalldata { txs }) => {
            if txs.is_empty()
                || txs.len() != bundle.transactions.len()
                || txs.iter().zip(&bundle.transactions).any(|(raw, sealed)| {
                    let same_calldata = raw.call_data == sealed.data;
                    raw.to != sealed.to || raw.value != sealed.value || !same_calldata
                })
            {
                return Err(calldata_mismatch());
            }
            None
        }
        (
            LoweredDispatch::Multicall3Aggregate3 | LoweredDispatch::Multicall3Aggregate3Value,
            LoweredPayload::Multicall3 { calls },
        ) if !calls.is_empty() => {
            let value = calls
                .iter()
                .try_fold(U256::ZERO, |sum, call| sum.checked_add(call.value));
            if bundle.transactions.first().map(|tx| tx.value) != value {
                return Err(calldata_mismatch());
            }
            Some(encode_multicall3_calldata(calls).to_vec())
        }
        (LoweredDispatch::WeirollExecute, LoweredPayload::Weiroll { commands, state })
            if !commands.is_empty() =>
        {
            Some(
                executeCall {
                    commands: commands.clone(),
                    state: abi_state(state),
                }
                .abi_encode(),
            )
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
        ) if !commands.is_empty() => Some(encode_makina_medici_v1(
            commands,
            state,
            *checked_bitmap,
            merkle_proof,
        )),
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
        ) if !commands.is_empty() => Some(encode_makina_caliber(
            dispatch,
            commands,
            state,
            *checked_bitmap,
            merkle_proof,
        )),
        _ => return Err(calldata_mismatch()),
    };

    if let Some(expected) = expected_calldata {
        let [single] = bundle.transactions.as_slice() else {
            return Err(calldata_mismatch());
        };
        if single.data.as_ref() != expected.as_slice() {
            return Err(calldata_mismatch());
        }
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

fn abi_state(state: &[bytes::Bytes]) -> Vec<AlloyBytes> {
    state
        .iter()
        .map(|slot| AlloyBytes::from(slot.slice(..)))
        .collect()
}

fn encode_makina_caliber(
    dispatch: &MakinaCaliberDispatch,
    commands: &[B256],
    state: &[bytes::Bytes],
    checked_bitmap: u128,
    merkle_proof: &[B256],
) -> Vec<u8> {
    let instruction = CaliberInstruction {
        positionId: dispatch.position_id,
        isDebt: dispatch.is_debt,
        groupId: dispatch.group_id,
        instructionType: dispatch.entrypoint.instruction_type(),
        affectedTokens: dispatch.affected_tokens.clone(),
        positionTokens: dispatch.position_tokens.clone(),
        commands: commands.to_vec(),
        state: abi_state(state),
        stateBitmap: checked_bitmap,
        merkleProof: merkle_proof.to_vec(),
    };
    match &dispatch.entrypoint {
        MakinaCaliberEntrypoint::AccountForPosition => {
            accountForPositionCall { instruction }.abi_encode()
        }
        MakinaCaliberEntrypoint::ManagePosition { paired_accounting } => {
            let accounting =
                paired_accounting
                    .as_ref()
                    .map_or_else(CaliberInstruction::default, |paired| CaliberInstruction {
                        positionId: dispatch.position_id,
                        isDebt: dispatch.is_debt,
                        groupId: paired.group_id,
                        instructionType: 1,
                        affectedTokens: paired.affected_tokens.clone(),
                        positionTokens: paired.position_tokens.clone(),
                        commands: paired.commands.clone(),
                        state: abi_state(&paired.state),
                        stateBitmap: paired.state_bitmap,
                        merkleProof: paired.merkle_proof.clone(),
                    });
            managePositionCall {
                mgmtInstruction: instruction,
                acctInstruction: accounting,
            }
            .abi_encode()
        }
        MakinaCaliberEntrypoint::Harvest { swap_orders } => harvestCall {
            instruction,
            swapOrders: swap_orders
                .iter()
                .map(|order| CaliberSwapOrder {
                    swapperId: order.swapper_id,
                    data: AlloyBytes::from(order.data.slice(..)),
                    inputToken: order.input_token,
                    outputToken: order.output_token,
                    inputAmount: order.input_amount,
                    minOutputAmount: order.min_output_amount,
                })
                .collect(),
        }
        .abi_encode(),
    }
}

fn encode_makina_medici_v1(
    commands: &[B256],
    state: &[bytes::Bytes],
    checked_bitmap: u128,
    merkle_proof: &[B256],
) -> Vec<u8> {
    let state_alloy: Vec<AlloyBytes> = state
        .iter()
        .map(|b| AlloyBytes::from(bytes::Bytes::clone(b)))
        .collect();
    executeAndReturnData11818653Call {
        commands: commands.to_vec(),
        state: state_alloy,
        bitmap: checked_bitmap,
        proof: merkle_proof.to_vec(),
    }
    .abi_encode()
}

fn encode_multicall3_calldata(calls: &[Multicall3Call]) -> AlloyBytes {
    if calls.iter().all(|c| c.value.is_zero()) {
        let encoded_calls: Vec<Call3> = calls
            .iter()
            .map(|c| Call3 {
                target: c.target,
                allowFailure: c.allow_failure,
                callData: AlloyBytes::from(bytes::Bytes::clone(&c.call_data)),
            })
            .collect();
        AlloyBytes::from(
            aggregate3Call {
                calls: encoded_calls,
            }
            .abi_encode(),
        )
    } else {
        let encoded_calls: Vec<Call3Value> = calls
            .iter()
            .map(|c| Call3Value {
                target: c.target,
                allowFailure: c.allow_failure,
                value: c.value,
                callData: AlloyBytes::from(bytes::Bytes::clone(&c.call_data)),
            })
            .collect();
        AlloyBytes::from(
            aggregate3ValueCall {
                calls: encoded_calls,
            }
            .abi_encode(),
        )
    }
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
            touched_accounts: BTreeSet::new(),
            storage_writes: 0,
            merged_access_items: Vec::new(),
        }
    }

    fn finish_failed(self, reverted_target: Address, revert_bytes: AlloyBytes) -> ExecutedBundle {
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
            touched_accounts: self.touched_accounts,
            storage_writes: self.storage_writes,
            access_list: AccessList(self.merged_access_items),
            tx_range_balances: None,
        }
    }

    fn finish_succeeded(self, tx_range_balances: Option<TxRangeBalances>) -> ExecutedBundle {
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
            touched_accounts: self.touched_accounts,
            storage_writes: self.storage_writes,
            access_list: AccessList(self.merged_access_items),
            tx_range_balances,
        }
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
        acc.touched_accounts
            .extend(outcome.state_delta.touched_addresses().copied());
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
        acc.merged_access_items.extend(outcome.access_list.0);
        acc.call_frames.extend(outcome.call_frames);
        acc.selfdestructs.extend(outcome.selfdestructs);
        acc.erc20_false_returns
            .extend(outcome.erc20_false_returns.into_iter().map(|mut r| {
                r.frame_index = frame_base_offset.saturating_add(r.frame_index);
                r
            }));
        acc.committed_logs.extend(outcome.logs);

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
    if return_data.len() == 32 {
        let prefix_zero = return_data
            .get(0..31)
            .is_some_and(|p| p.iter().all(|&b| b == 0));
        let last_one = return_data.get(31).copied() == Some(1);
        return prefix_zero && last_one;
    }
    false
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
        let Ok(results) = aggregate3Call::abi_decode_returns(ret) else {
            failures.push(Multicall3SubcallFailure {
                call_index: 0,
                target: call.to,
                selector: extract_selector(call.data.as_ref()),
                reason: "Multicall3 return payload failed Result[] ABI decoding".to_owned(),
            });
            continue;
        };
        if results.len() != subcalls.len() {
            failures.push(Multicall3SubcallFailure {
                call_index: 0,
                target: call.to,
                selector: extract_selector(call.data.as_ref()),
                reason: format!(
                    "Multicall3 returned {} results for {} sub-calls",
                    results.len(),
                    subcalls.len()
                ),
            });
            continue;
        }
        for (idx, (sub, res)) in subcalls.iter().zip(results.iter()).enumerate() {
            if !res.success {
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
                continue;
            }
            if let Some(sel) = sub.selector
                && matches!(
                    sel,
                    ERC20_TRANSFER_SELECTOR | ERC20_TRANSFER_FROM_SELECTOR | ERC20_APPROVE_SELECTOR
                )
                && !is_valid_erc20_bool_return(
                    sub.target,
                    res.returnData.as_ref(),
                    void_return_allowlist,
                )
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
