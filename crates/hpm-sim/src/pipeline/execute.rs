//! Step 3: the sealed transactions executed verbatim on the candidate overlay, and the
//! `Multicall3` sub-call return checks.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use alloy_eips::eip2930::AccessList;
use alloy_evm::{EthEvmFactory, Evm, EvmFactory};
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, Log, TxKind, U256};
use alloy_sol_types::{SolCall, sol};
use base_common_evm::{BaseEvmFactory, BaseHaltReason};
use hpm_domain::ExecutionTarget;
use hpm_execution_ir::{
    LoweredBundle, LoweredDispatch, LoweredPayload, MakinaCaliberDispatch, MakinaCaliberEntrypoint,
    Multicall3Call,
};
use revm::DatabaseCommit;
use revm::context::TxEnv;
use revm::context::result::{ExecutionResult, Output};
use revm::database::CacheDB;
use revm::state::EvmState;
use revm_inspectors::access_list::AccessListInspector;

use super::observe::observe_erc20_balances;
use super::request::TrackedBalanceQuery;
use super::{
    Call3, Call3Value, aggregate3Call, aggregate3ValueCall, executeAndReturnData11818653Call,
    executeCall,
};
use crate::chain_rules::{
    BaseL1FeeConfig, ChainSimulator, EnvelopeFeeInput, build_base_transaction,
    encode_placeholder_eip1559_envelope,
};
use crate::db::SimBackendDb;
use crate::error::SimError;
use crate::guards::Multicall3SubcallFailure;
use crate::inspector::{CallFrame, HpmInspector, SelfDestructRecord};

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
            data: AlloyBytes::copy_from_slice(&tx.data),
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
        .map(|b| AlloyBytes::copy_from_slice(b))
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
                callData: AlloyBytes::copy_from_slice(&c.call_data),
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
                callData: AlloyBytes::copy_from_slice(&c.call_data),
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

struct SingleTxExec {
    outcome: TxOutcome,
    state: EvmState,
    hpm_insp: HpmInspector,
    al_insp: AccessListInspector,
    l1_fee: U256,
    op_fee: U256,
}

fn prepare_nitro_posting(
    nitro: &crate::chain_rules::ArbitrumSimContext,
    candidate: &mut CacheDB<SimBackendDb>,
    bundle: &LoweredBundle,
    tx_env: &mut TxEnv,
    call: &ConcreteCall,
) -> Result<U256, SimError> {
    let envelope = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
        chain_id: bundle.chain.chain_id().0,
        nonce: tx_env.nonce,
        gas_limit: bundle.gas_limit,
        max_fee_per_gas: bundle.max_fee_per_gas,
        max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
        to: call.to,
        value: call.value,
        input: call.data.clone(),
    });
    let gas_price =
        nitro.effective_gas_price(bundle.max_fee_per_gas, bundle.max_priority_fee_per_gas);
    let (posting_gas, posting_fee) = nitro.posting_charge(&envelope, gas_price)?;
    tx_env.gas_limit = tx_env.gas_limit.checked_sub(posting_gas).ok_or_else(|| {
        SimError::InvalidTxEnv("Nitro posting gas exceeds the transaction limit".to_owned())
    })?;
    let account = candidate.load_account(bundle.sender)?;
    account.info.balance = account
        .info
        .balance
        .checked_sub(posting_fee)
        .ok_or_else(|| {
            SimError::InvalidTxEnv("sender cannot pay the Nitro posting fee".to_owned())
        })?;
    if !nitro.collects_tips() {
        tx_env.gas_priority_fee = Some(0);
    }
    Ok(posting_fee)
}

fn execute_single_tx(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    bundle: &LoweredBundle,
    call: &ConcreteCall,
    tx_nonce: u64,
    max_call_frames: usize,
) -> Result<SingleTxExec, SimError> {
    let mut tx_env = TxEnv::builder()
        .caller(bundle.sender)
        .kind(TxKind::Call(call.to))
        .value(call.value)
        .data(call.data.clone())
        .gas_limit(bundle.gas_limit)
        .max_fee_per_gas(bundle.max_fee_per_gas)
        .gas_priority_fee(Some(bundle.max_priority_fee_per_gas))
        .nonce(tx_nonce)
        .chain_id(Some(chain_sim.chain().chain_id().0))
        .build()
        .map_err(|e| SimError::InvalidTxEnv(format!("failed building TxEnv: {e:?}")))?;

    let inspector = (
        HpmInspector::new(max_call_frames),
        AccessListInspector::default(),
    );

    match chain_sim {
        ChainSimulator::EthereumMainnet(ctx)
        | ChainSimulator::ArbitrumOne(crate::chain_rules::ArbitrumSimContext { l2: ctx, .. }) => {
            let env = ctx.build_evm_env();
            let mut candidate = overlay.clone();
            let l1_fee = if let ChainSimulator::ArbitrumOne(nitro) = chain_sim {
                prepare_nitro_posting(nitro, &mut candidate, bundle, &mut tx_env, call)?
            } else {
                U256::ZERO
            };
            let mut evm =
                EthEvmFactory::default().create_evm_with_inspector(candidate, env, inspector);
            let result_and_state = evm
                .transact(tx_env)
                .map_err(|e| SimError::EvmExecutionError(format!("Mainnet REVM error: {e}")))?;
            let (hpm_insp, al_insp) = evm.inspector().clone_parts();
            Ok(SingleTxExec {
                outcome: classify_eth_result(result_and_state.result),
                state: result_and_state.state,
                hpm_insp,
                al_insp,
                l1_fee,
                op_fee: U256::ZERO,
            })
        }
        ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx) => {
            let env = ctx.build_evm_env();
            let mut evm = BaseEvmFactory::default().create_evm_with_inspector(
                overlay.clone(),
                env,
                inspector,
            );
            if let BaseL1FeeConfig::Explicit(ref l1_info) = ctx.l1_fee_config {
                evm.ctx_mut().chain = l1_info.as_ref().clone();
            }
            let envelope = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
                chain_id: chain_sim.chain().chain_id().0,
                nonce: tx_nonce,
                gas_limit: bundle.gas_limit,
                max_fee_per_gas: bundle.max_fee_per_gas,
                max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
                to: call.to,
                value: call.value,
                input: call.data.clone(),
            });
            let base_tx = build_base_transaction(tx_env, envelope.clone())?;
            let result_and_state = evm
                .transact(base_tx)
                .map_err(|e| SimError::EvmExecutionError(format!("Base REVM error: {e}")))?;
            let active_l1_info = evm.ctx().chain.clone();
            let (hpm_insp, al_insp) = evm.inspector().clone_parts();
            let outcome = classify_base_result(result_and_state.result);
            let (l1_fee, op_fee) =
                ctx.compute_l1_and_operator_fees(&active_l1_info, &envelope, outcome.gas_used);
            Ok(SingleTxExec {
                outcome,
                state: result_and_state.state,
                hpm_insp,
                al_insp,
                l1_fee,
                op_fee,
            })
        }
    }
}

pub(super) fn execute_calls_on_overlay(
    chain_sim: &ChainSimulator,
    overlay: &mut CacheDB<SimBackendDb>,
    bundle: &LoweredBundle,
    calls: &[ConcreteCall],
    max_call_frames: usize,
    balance_range: Option<(&Range<usize>, &[TrackedBalanceQuery])>,
) -> Result<ExecutedBundle, SimError> {
    if balance_range.is_some_and(|(range, _)| range.is_empty() || range.end > calls.len()) {
        return Err(SimError::InvalidTxEnv(
            "balance observation range must contain sealed transactions".to_owned(),
        ));
    }
    let mut pre_range = None;
    let mut tx_range_balances = None;
    let mut total_gas_used: u64 = 0;
    let mut total_l1_data_fee = U256::ZERO;
    let mut total_operator_fee = U256::ZERO;
    let mut tx_return_bytes = Vec::with_capacity(calls.len());
    let mut committed_logs = Vec::new();
    let mut all_frames = Vec::new();
    let mut all_selfdestructs = Vec::new();
    let mut touched_accounts = BTreeSet::new();
    let mut storage_writes: u32 = 0;
    let mut merged_access_items = Vec::new();

    for (index, call) in calls.iter().enumerate() {
        if let Some((range, queries)) = balance_range
            && index == range.start
        {
            pre_range = Some(observe_erc20_balances(chain_sim, overlay, queries)?);
        }
        let exec = execute_single_tx(
            chain_sim,
            overlay,
            bundle,
            call,
            call.nonce,
            max_call_frames,
        )?;
        if exec.hpm_insp.budget_exceeded() {
            return Err(SimError::ResourceBudgetExceeded);
        }

        total_gas_used = total_gas_used.saturating_add(exec.outcome.gas_used);
        total_l1_data_fee = total_l1_data_fee.saturating_add(exec.l1_fee);
        total_operator_fee = total_operator_fee.saturating_add(exec.op_fee);
        accumulate_state_diff(&exec.state, &mut touched_accounts, &mut storage_writes);
        overlay.commit(exec.state);

        let mut al = exec.al_insp.into_access_list();
        merged_access_items.append(&mut al.0);
        all_frames.extend_from_slice(exec.hpm_insp.frames());
        all_selfdestructs.extend_from_slice(exec.hpm_insp.selfdestructs());
        committed_logs.extend(exec.outcome.logs);
        tx_return_bytes.push(exec.outcome.return_bytes);

        if !exec.outcome.succeeded {
            let reverted_target = exec
                .hpm_insp
                .deepest_failed_frame()
                .map_or(call.to, |f| f.target);
            return Ok(ExecutedBundle {
                top_level_success: false,
                reverted_target,
                revert_bytes: exec.outcome.revert_bytes,
                tx_return_bytes,
                total_gas_used,
                total_l1_data_fee,
                total_operator_fee,
                committed_logs,
                call_frames: all_frames,
                selfdestructs: all_selfdestructs,
                touched_accounts,
                storage_writes,
                access_list: AccessList(merged_access_items),
                tx_range_balances: None,
            });
        }
        if let Some((range, queries)) = balance_range
            && index.saturating_add(1) == range.end
            && let Some(before) = pre_range.take()
        {
            let after = observe_erc20_balances(chain_sim, overlay, queries)?;
            tx_range_balances = Some((before, after));
        }
    }

    Ok(ExecutedBundle {
        top_level_success: true,
        reverted_target: Address::ZERO,
        revert_bytes: AlloyBytes::new(),
        tx_return_bytes,
        total_gas_used,
        total_l1_data_fee,
        total_operator_fee,
        committed_logs,
        call_frames: all_frames,
        selfdestructs: all_selfdestructs,
        touched_accounts,
        storage_writes,
        access_list: AccessList(merged_access_items),
        tx_range_balances,
    })
}

/// Helper trait extracting our static `(HpmInspector, AccessListInspector)` tuple cleanly.
trait InspectorPairExtract {
    fn clone_parts(&self) -> (HpmInspector, AccessListInspector);
}

impl InspectorPairExtract for (HpmInspector, AccessListInspector) {
    fn clone_parts(&self) -> (HpmInspector, AccessListInspector) {
        (
            self.0.clone(),
            AccessListInspector::new(self.1.access_list()),
        )
    }
}

struct TxOutcome {
    succeeded: bool,
    gas_used: u64,
    logs: Vec<Log>,
    return_bytes: AlloyBytes,
    revert_bytes: AlloyBytes,
}

fn classify_eth_result(res: ExecutionResult<revm::context::result::HaltReason>) -> TxOutcome {
    let gas_used = res.tx_gas_used();
    match res {
        ExecutionResult::Success { logs, output, .. } => TxOutcome {
            succeeded: true,
            gas_used,
            logs,
            return_bytes: match output {
                Output::Call(b) | Output::Create(b, _) => b,
            },
            revert_bytes: AlloyBytes::new(),
        },
        ExecutionResult::Revert { output, .. } => TxOutcome {
            succeeded: false,
            gas_used,
            logs: Vec::new(),
            return_bytes: AlloyBytes::new(),
            revert_bytes: output,
        },
        ExecutionResult::Halt { reason, .. } => TxOutcome {
            succeeded: false,
            gas_used,
            logs: Vec::new(),
            return_bytes: AlloyBytes::new(),
            revert_bytes: AlloyBytes::from(format!("HALT:{reason:?}").into_bytes()),
        },
    }
}

fn classify_base_result(res: ExecutionResult<BaseHaltReason>) -> TxOutcome {
    let gas_used = res.tx_gas_used();
    match res {
        ExecutionResult::Success { logs, output, .. } => TxOutcome {
            succeeded: true,
            gas_used,
            logs,
            return_bytes: match output {
                Output::Call(b) | Output::Create(b, _) => b,
            },
            revert_bytes: AlloyBytes::new(),
        },
        ExecutionResult::Revert { output, .. } => TxOutcome {
            succeeded: false,
            gas_used,
            logs: Vec::new(),
            return_bytes: AlloyBytes::new(),
            revert_bytes: output,
        },
        ExecutionResult::Halt { reason, .. } => TxOutcome {
            succeeded: false,
            gas_used,
            logs: Vec::new(),
            return_bytes: AlloyBytes::new(),
            revert_bytes: AlloyBytes::from(format!("HALT:{reason:?}").into_bytes()),
        },
    }
}

/// 4-byte ERC-20 `transfer`, `transferFrom`, and `approve` selectors that may return `bool(false)`
/// without reverting inside a `Multicall3` batch.
const ERC20_TRANSFER_SEL: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const ERC20_TRANSFER_FROM_SEL: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const ERC20_APPROVE_SEL: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];

struct ExpectedMc3Subcall {
    target: Address,
    allow_failure: bool,
    selector: Option<[u8; 4]>,
}

fn decode_mc3_subcalls(
    bundle: &LoweredBundle,
    call: &ConcreteCall,
) -> Option<Vec<ExpectedMc3Subcall>> {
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
                    ERC20_TRANSFER_SEL | ERC20_TRANSFER_FROM_SEL | ERC20_APPROVE_SEL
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

/// Observes token calls even when a VM discards the return slot.
pub(super) fn inspect_silent_token_failures(
    frames: &[CallFrame],
) -> impl Iterator<Item = Multicall3SubcallFailure> + '_ {
    frames.iter().enumerate().filter_map(|(call_index, frame)| {
        let selector = extract_selector(frame.input.as_ref())?;
        // NFT approvals and transfers share these selectors but return no bytes.
        (frame.committed
            && matches!(
                selector,
                ERC20_TRANSFER_SEL | ERC20_TRANSFER_FROM_SEL | ERC20_APPROVE_SEL
            )
            && frame.output.as_ref() == [0; 32])
            .then(|| Multicall3SubcallFailure {
                call_index,
                target: frame.target,
                selector: Some(selector),
                reason: format!("ERC-20 call to {} silently returned false", frame.target),
            })
    })
}

fn accumulate_state_diff(
    state: &EvmState,
    touched_accounts: &mut BTreeSet<Address>,
    storage_writes: &mut u32,
) {
    for (&addr, account) in state {
        if account.is_touched() {
            touched_accounts.insert(addr);
        }
        for slot in account.storage.values() {
            if slot.is_changed() {
                *storage_writes = storage_writes.saturating_add(1);
            }
        }
    }
}
