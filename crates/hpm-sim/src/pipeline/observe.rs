//! Steps 2 and 4: native balances, ERC-20 balances and allowances, and lending health read
//! through static view calls on a state overlay.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_evm::{EthEvmFactory, Evm, EvmFactory};
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, TxKind, U256};
use alloy_sol_types::SolCall;
use base_common_evm::BaseEvmFactory;
use hpm_execution_ir::LoweredBundle;
use hpm_kernel::BPS_DENOMINATOR;
use revm::context::TxEnv;
use revm::context::result::{ExecutionResult, Output};
use revm::database::CacheDB;
use revm::state::{AccountInfo, Bytecode};
use revm::{Database, DatabaseRef};

use super::request::{
    ProtocolHealthProbe, SimulationRequest, TrackedAllowanceQuery, TrackedBalanceQuery,
};
use super::{allowanceCall, balanceOfCall, getAccountLiquidityCall, getUserAccountDataCall};
use crate::chain_rules::{
    BaseL1FeeConfig, ChainSimulator, EnvelopeFeeInput, build_base_transaction,
    encode_placeholder_eip1559_envelope,
};
use crate::db::SimBackendDb;
use crate::error::SimError;
use crate::guards::{HealthCheckStage, HealthReading};

pub(super) fn discover_custody_erc20_balances(
    chain_sim: &ChainSimulator,
    pre_overlay: &CacheDB<SimBackendDb>,
    post_overlay: &CacheDB<SimBackendDb>,
    custody_accounts: &BTreeSet<Address>,
    committed_transfers: &[crate::decode::DecodedErc20Transfer],
    pre_erc20: &mut BTreeMap<TrackedBalanceQuery, U256>,
    post_erc20: &mut BTreeMap<TrackedBalanceQuery, U256>,
) -> Vec<(Address, Address, String)> {
    let mut discovered: BTreeSet<TrackedBalanceQuery> = BTreeSet::new();

    for xfer in committed_transfers {
        if xfer.amount.is_zero() {
            continue;
        }
        if custody_accounts.contains(&xfer.from) {
            let q = TrackedBalanceQuery {
                account: xfer.from,
                token: xfer.token,
            };
            if !pre_erc20.contains_key(&q) {
                discovered.insert(q);
            }
        }
        if custody_accounts.contains(&xfer.to) {
            let q = TrackedBalanceQuery {
                account: xfer.to,
                token: xfer.token,
            };
            if !pre_erc20.contains_key(&q) {
                discovered.insert(q);
            }
        }
    }

    // M14: NEVER substitute `Transfer` log totals when `balanceOf` fails! Record a blocking
    // `E5010-BALANCEOF-FAILED` failure whenever pre- or post-state `balanceOf` reverts or returns
    // invalid data on any custody `(account, token)` touched by a committed `Transfer` log.
    let mut failures = Vec::new();
    for q in discovered {
        let calldata = balanceOfCall { account: q.account }.abi_encode();
        let pre_q = static_view_u256(chain_sim, pre_overlay, q.token, &calldata);
        let post_q = static_view_u256(chain_sim, post_overlay, q.token, &calldata);
        match (pre_q, post_q) {
            (Ok(pre_v), Ok(post_v)) => {
                pre_erc20.insert(q, pre_v);
                post_erc20.insert(q, post_v);
            }
            (Err(pre_err), _) => {
                failures.push((q.account, q.token, format!("pre-state: {pre_err}")));
            }
            (_, Err(post_err)) => {
                failures.push((q.account, q.token, format!("post-state: {post_err}")));
            }
        }
    }
    failures
}

pub(super) struct ObservedState {
    pub(super) eth: BTreeMap<Address, U256>,
    pub(super) erc20: BTreeMap<TrackedBalanceQuery, U256>,
    pub(super) allowances: BTreeMap<TrackedAllowanceQuery, U256>,
}

pub(super) struct ObservedStates {
    pub(super) pre: ObservedState,
    pub(super) post: ObservedState,
}

pub(super) fn observe_state_snapshot(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    tracked_accounts: &BTreeSet<Address>,
    req: &SimulationRequest<'_>,
) -> Result<ObservedState, SimError> {
    Ok(ObservedState {
        eth: observe_eth_balances(overlay, tracked_accounts)?,
        erc20: observe_erc20_balances(chain_sim, overlay, &req.tracked_balances)?,
        allowances: observe_erc20_allowances(chain_sim, overlay, &req.tracked_allowances)?,
    })
}

/// Zero-clone read-only view wrapper borrowing `&CacheDB<SimBackendDb>` while supplying an
/// ephemeral funded `view_caller` EOA for `eth_call` observations (eliminates cloning the entire
/// overlay hash map on every `balanceOf` / `allowance` / proxy / health view!).
#[derive(Debug)]
struct ViewCallerOverlay<'a> {
    inner: &'a CacheDB<SimBackendDb>,
    caller: Address,
    caller_info: AccountInfo,
}

impl Database for ViewCallerOverlay<'_> {
    type Error = SimError;

    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        if address == self.caller {
            return Ok(Some(self.caller_info.clone()));
        }
        self.inner.basic_ref(address)
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        self.inner.code_by_hash_ref(code_hash)
    }

    fn storage(&mut self, address: Address, index: U256) -> Result<U256, Self::Error> {
        self.inner.storage_ref(address, index)
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, Self::Error> {
        self.inner.block_hash_ref(number)
    }
}

fn static_view_call(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    target: Address,
    calldata: &[u8],
) -> Result<AlloyBytes, SimError> {
    let view_caller = Address::repeat_byte(0xFE);
    let view_db = ViewCallerOverlay {
        inner: overlay,
        caller: view_caller,
        caller_info: AccountInfo::from_balance(U256::from(10_000_000_000_000_000_000u128)),
    };

    let tx = TxEnv::builder()
        .caller(view_caller)
        .kind(TxKind::Call(target))
        .data(AlloyBytes::copy_from_slice(calldata))
        .value(U256::ZERO)
        .gas_limit(2_000_000)
        .gas_price(u128::from(chain_sim.base_fee()))
        .max_fee_per_gas(u128::from(chain_sim.base_fee()).saturating_add(1))
        .gas_priority_fee(Some(0))
        .nonce(0)
        .chain_id(Some(chain_sim.chain().chain_id().0))
        .build()
        .map_err(|e| SimError::InvalidTxEnv(format!("view tx build failed: {e:?}")))?;

    match chain_sim {
        ChainSimulator::EthereumMainnet(ctx)
        | ChainSimulator::ArbitrumOne(crate::chain_rules::ArbitrumSimContext { l2: ctx, .. }) => {
            let mut env = ctx.build_evm_env();
            env.block_env.basefee = 0;
            let mut evm = EthEvmFactory::default().create_evm(view_db, env);
            let res = evm
                .transact(tx)
                .map_err(|e| SimError::EvmExecutionError(format!("view call failed: {e}")))?;
            extract_output_bytes(res.result)
        }
        ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx) => {
            let mut env = ctx.build_evm_env();
            env.block_env.basefee = 0;
            let mut evm = BaseEvmFactory::default().create_evm(view_db, env);
            if let BaseL1FeeConfig::Explicit(ref l1_info) = ctx.l1_fee_config {
                evm.ctx_mut().chain = l1_info.as_ref().clone();
            }
            let envelope = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
                chain_id: chain_sim.chain().chain_id().0,
                nonce: 0,
                gas_limit: 2_000_000,
                max_fee_per_gas: u128::from(ctx.base_fee).saturating_add(1),
                max_priority_fee_per_gas: 0,
                to: target,
                value: U256::ZERO,
                input: AlloyBytes::copy_from_slice(calldata),
            });
            let base_tx = build_base_transaction(tx, envelope)?;
            let res = evm
                .transact(base_tx)
                .map_err(|e| SimError::EvmExecutionError(format!("base view call failed: {e}")))?;
            extract_output_bytes(res.result)
        }
    }
}

pub(super) fn run_protocol_health_probes(
    chain_sim: &ChainSimulator,
    post_overlay: &CacheDB<SimBackendDb>,
    probes: &[ProtocolHealthProbe],
    readings: &mut Vec<HealthReading>,
    failures: &mut Vec<(String, String)>,
) {
    for probe in probes {
        match probe {
            ProtocolHealthProbe::AaveV3 {
                protocol,
                pool,
                account,
            } => {
                let calldata = getUserAccountDataCall { user: *account }.abi_encode();
                match static_view_call(chain_sim, post_overlay, *pool, &calldata).and_then(|raw| {
                    getUserAccountDataCall::abi_decode_returns(&raw).map_err(|e| {
                        SimError::EvmExecutionError(format!(
                            "failed decoding Aave v3 getUserAccountData: {e}"
                        ))
                    })
                }) {
                    Ok(ret) => {
                        let collat = u128::try_from(ret.totalCollateralBase).ok();
                        let debt = u128::try_from(ret.totalDebtBase).ok();
                        let lt_bps = u32::try_from(ret.currentLiquidationThreshold).ok();
                        match (collat, debt, lt_bps) {
                            (Some(c), Some(d), Some(lt)) if lt <= BPS_DENOMINATOR => {
                                readings.push(HealthReading {
                                    protocol: protocol.clone(),
                                    collateral_base: c,
                                    debt_base: d,
                                    liquidation_threshold_bps: lt,
                                    stage: HealthCheckStage::Final,
                                });
                            }
                            _ => {
                                failures.push((
                                    protocol.clone(),
                                    format!(
                                        "Aave v3 getUserAccountData returned out-of-range values (collat={}, debt={}, lt={})",
                                        ret.totalCollateralBase,
                                        ret.totalDebtBase,
                                        ret.currentLiquidationThreshold
                                    ),
                                ));
                            }
                        }
                    }
                    Err(err) => {
                        failures.push((protocol.clone(), err.to_string()));
                    }
                }
            }
            ProtocolHealthProbe::CompoundV2 {
                protocol,
                comptroller,
                account,
            } => {
                let calldata = getAccountLiquidityCall { account: *account }.abi_encode();
                match static_view_call(chain_sim, post_overlay, *comptroller, &calldata).and_then(
                    |raw| {
                        getAccountLiquidityCall::abi_decode_returns(&raw).map_err(|e| {
                            SimError::EvmExecutionError(format!(
                                "failed decoding Compound v2 getAccountLiquidity: {e}"
                            ))
                        })
                    },
                ) {
                    Ok(ret) => {
                        if !ret.error.is_zero() {
                            failures.push((
                                protocol.clone(),
                                format!(
                                    "Comptroller.getAccountLiquidity({account}) returned error code {}",
                                    ret.error
                                ),
                            ));
                        } else if !ret.shortfall.is_zero() {
                            failures.push((
                                protocol.clone(),
                                format!(
                                    "Comptroller.getAccountLiquidity({account}) reported underwater shortfall={}",
                                    ret.shortfall
                                ),
                            ));
                        }
                    }
                    Err(err) => {
                        failures.push((protocol.clone(), err.to_string()));
                    }
                }
            }
        }
    }
}

fn extract_output_bytes<H: core::fmt::Debug>(
    result: ExecutionResult<H>,
) -> Result<AlloyBytes, SimError> {
    match result {
        ExecutionResult::Success {
            output: Output::Call(bytes) | Output::Create(bytes, _),
            ..
        } => Ok(bytes),
        ExecutionResult::Revert { output, .. } => Err(SimError::EvmExecutionError(format!(
            "view call reverted: 0x{}",
            hex::encode(output)
        ))),
        ExecutionResult::Halt { reason, .. } => Err(SimError::EvmExecutionError(format!(
            "view call halted: {reason:?}"
        ))),
    }
}

pub(super) fn static_view_address(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    target: Address,
    calldata: &[u8],
) -> Result<Address, SimError> {
    let out = static_view_call(chain_sim, overlay, target, calldata)?;
    let slice = out
        .get(12..32)
        .ok_or_else(|| SimError::EvmExecutionError("view call returned < 32 bytes".to_owned()))?;
    Ok(Address::from_slice(slice))
}

pub(super) fn static_view_u256(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    target: Address,
    calldata: &[u8],
) -> Result<U256, SimError> {
    let out = static_view_call(chain_sim, overlay, target, calldata)?;
    let slice = out
        .get(0..32)
        .ok_or_else(|| SimError::EvmExecutionError("view call returned < 32 bytes".to_owned()))?;
    Ok(U256::from_be_slice(slice))
}

pub(super) fn collect_managed_custody_accounts(
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
) -> BTreeSet<Address> {
    let mut set = BTreeSet::new();
    set.insert(bundle.sender);
    set.insert(bundle.executor);
    for &addr in &req.managed_accounts {
        set.insert(addr);
    }
    set
}

pub(super) fn collect_tracked_accounts(
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
) -> BTreeSet<Address> {
    let mut set = collect_managed_custody_accounts(bundle, req);
    set.insert(bundle.target_address);
    for &addr in &req.allowed_recipients {
        set.insert(addr);
    }
    for q in &req.tracked_balances {
        set.insert(q.account);
    }
    set
}

fn observe_eth_balances(
    overlay: &CacheDB<SimBackendDb>,
    accounts: &BTreeSet<Address>,
) -> Result<BTreeMap<Address, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &addr in accounts {
        let bal = overlay
            .basic_ref(addr)?
            .map_or(U256::ZERO, |info| info.balance);
        out.insert(addr, bal);
    }
    Ok(out)
}

pub(super) fn observe_erc20_balances(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    queries: &[TrackedBalanceQuery],
) -> Result<BTreeMap<TrackedBalanceQuery, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &q in queries {
        let calldata = balanceOfCall { account: q.account }.abi_encode();
        let bal = static_view_u256(chain_sim, overlay, q.token, &calldata)?;
        out.insert(q, bal);
    }
    Ok(out)
}

fn observe_erc20_allowances(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    queries: &[TrackedAllowanceQuery],
) -> Result<BTreeMap<TrackedAllowanceQuery, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &q in queries {
        let calldata = allowanceCall {
            owner: q.owner,
            spender: q.spender,
        }
        .abi_encode();
        let allow = static_view_u256(chain_sim, overlay, q.token, &calldata)?;
        out.insert(q, allow);
    }
    Ok(out)
}
