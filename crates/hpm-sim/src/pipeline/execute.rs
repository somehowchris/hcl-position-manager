//! Step 3: the sealed transactions executed verbatim on the candidate overlay, and the
//! `Multicall3` sub-call return checks.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use alloy_eips::eip2930::AccessList;
use alloy_evm::{EthEvmFactory, Evm, EvmFactory};
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, Log, TxKind, U256};
use alloy_sol_types::SolCall;
use base_common_evm::{BaseEvmFactory, BaseHaltReason};
use hpm_domain::{Chain, ExecutionTarget};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, Multicall3Call};
use revm::DatabaseCommit;
use revm::context::TxEnv;
use revm::context::result::{ExecutionResult, Output};
use revm::database::CacheDB;
use revm::state::EvmState;
use revm_inspectors::access_list::AccessListInspector;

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
}

pub(super) fn materialize_exact_lowered_calls(
    bundle: &LoweredBundle,
) -> Result<Vec<ConcreteCall>, SimError> {
    // FC-01: Execute the SINGLE immutable sealed `bundle.transactions` list verbatim (zero
    // external envelope override!), while cross-checking deterministically encodable payload
    // variants byte-for-byte against `bundle.transactions` so payload and envelope NEVER diverge!
    let expected_single_calldata: Option<Vec<u8>> = match &bundle.payload {
        LoweredPayload::RawCalldata { txs } => {
            if txs.is_empty() {
                return Err(SimError::InvalidTxEnv(
                    "RawCalldata bundle contains zero transactions".to_owned(),
                ));
            }
            None
        }
        LoweredPayload::Multicall3 { calls } => {
            if calls.is_empty() {
                return Err(SimError::InvalidTxEnv(
                    "Multicall3 bundle contains zero calls".to_owned(),
                ));
            }
            Some(encode_multicall3_calldata(calls).to_vec())
        }
        LoweredPayload::Weiroll { commands, state } => {
            if commands.is_empty() {
                return Err(SimError::InvalidTxEnv(
                    "Weiroll bundle contains zero commands".to_owned(),
                ));
            }
            let state_alloy: Vec<AlloyBytes> = state
                .iter()
                .map(|b| AlloyBytes::copy_from_slice(b))
                .collect();
            Some(
                executeCall {
                    commands: commands.clone(),
                    state: state_alloy,
                }
                .abi_encode(),
            )
        }
        LoweredPayload::Makina {
            dialect,
            commands,
            state,
            checked_bitmap,
            merkle_proof,
            ..
        } => {
            if commands.is_empty() {
                return Err(SimError::InvalidTxEnv(
                    "Makina bundle contains zero commands".to_owned(),
                ));
            }
            match dialect {
                hpm_domain::MakinaDialect::MediciV1 => Some(encode_makina_medici_v1(
                    commands,
                    state,
                    *checked_bitmap,
                    merkle_proof,
                )),
                hpm_domain::MakinaDialect::MakinaCoreV2 | hpm_domain::MakinaDialect::MakinaX => {
                    // Sealed verbatim inside `bundle.transactions[0].data` by `hpm-lowering`!
                    if let Some(first) = bundle.transactions.first()
                        && first.data.len() < 4
                    {
                        return Err(SimError::InvalidTxEnv(
                            "MakinaCoreV2/MakinaX sealed transaction calldata must contain at least a 4-byte selector"
                                .to_owned(),
                        ));
                    }
                    None
                }
            }
        }
    };

    if let Some(expected_bytes) = expected_single_calldata {
        let [single] = bundle.transactions.as_slice() else {
            return Err(SimError::InvalidTxEnv(
                "atomic lowered bundle must seal exactly one transaction".to_owned(),
            ));
        };
        if single.data.as_ref() != expected_bytes.as_slice() {
            return Err(SimError::InvalidTxEnv(
                "sealed transaction calldata bytes diverge from canonical encoding of bundle.payload (FC-01)"
                    .to_owned(),
            ));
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

fn execute_single_tx(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    bundle: &LoweredBundle,
    call: &ConcreteCall,
    tx_nonce: u64,
    max_call_frames: usize,
) -> Result<SingleTxExec, SimError> {
    let tx_env = TxEnv::builder()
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
        ChainSimulator::EthereumMainnet(ctx) => {
            let env = ctx.build_evm_env();
            let mut evm =
                EthEvmFactory::default().create_evm_with_inspector(overlay.clone(), env, inspector);
            let result_and_state = evm
                .transact(tx_env)
                .map_err(|e| SimError::EvmExecutionError(format!("Mainnet REVM error: {e}")))?;
            let (hpm_insp, al_insp) = evm.inspector().clone_parts();
            Ok(SingleTxExec {
                outcome: classify_eth_result(result_and_state.result),
                state: result_and_state.state,
                hpm_insp,
                al_insp,
                l1_fee: U256::ZERO,
                op_fee: U256::ZERO,
            })
        }
        ChainSimulator::BaseMainnet(ctx) => {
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
                chain_id: Chain::Base.chain_id().0,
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
) -> Result<ExecutedBundle, SimError> {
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

    for call in calls {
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
            });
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
