use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, keccak256};
use alloy_sol_types::{SolCall, SolValue, sol};
use hpm_domain::{AccountStack, AssetId, AssetKind, EoaCode, ExecutableId};
use hpm_execution_ir::model::{
    AbiShape, ArgPath, BoundCall, BoundKind, BoundSource, CodeIdentity, CommandField,
    CommandLayout, DeclaredBound, EnforcementMode, Envelope, EoaTx, GuardCheckRef, GuardSection,
    IntentIndex, LegKind, MultiSendCall, SafeExecutable, SafeTx, SealedExecutable, SimOnlyReason,
    StepBound, SwapBatchSpec, VenueKind, YieldClassMap,
};
use hpm_execution_ir::{Multicall3Call, SealedCodePin, SealedProxyExpectation};

use super::{
    Layering, LoweredRound, RoundLoweringError, RoundLoweringRequest, assign_balance_check,
    compute_executable_id,
};
use crate::eoa::{AssignedRound, assign_ordered_round, seal_step};
use crate::guard::{assertSnapshotPostConditionsCall, snapshotBalancesCall};
use crate::{
    AERO_METAROUTER_CMD_CL_SWAP_EXACT_IN, AERO_METAROUTER_CMD_V2_SWAP_EXACT_IN,
    AERO_METAROUTER_EXECUTE_SELECTOR, MULTICALL3_ADDRESS, assertDeadlineCall,
    encode_multicall3_envelope,
};

sol! {
    struct AeroExactSpend {
        uint8 mode;
        uint256 amount;
    }
    struct AeroSwap {
        address[] pools;
        address tokenIn;
        AeroExactSpend spend;
        bool payerIsUser;
        uint256 minOut;
        address recipient;
    }
    function execute(bytes commands, bytes[] inputs, uint256 deadline) external payable;
    function multiSend(bytes transactions) external payable;
    function aggregate3((address,bool,bytes)[] calls) external payable;
    function aggregate3Value((address,bool,uint256,bytes)[] calls) external payable;
}

/// One index into the bound round's call or swap-batch table, in binder order.
#[expect(clippy::exhaustive_enums, reason = "mirrors the two binder unit kinds")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RoundUnit {
    /// A bound call.
    Call(u16),
    /// A packed routed swap batch.
    SwapBatch(u16),
}

/// Observed and projected information used while lowering packed swap units.
#[derive(Clone, Copy, Debug)]
pub struct RoundSwapContext<'a> {
    /// Pinned code identities of the verified command routers.
    pub code_pins: &'a BTreeMap<Address, CodeIdentity>,
    /// Holder balances immediately preceding a batch, keyed by batch index and asset.
    pub pre_balances: &'a BTreeMap<(u16, AssetId), U256>,
    /// Intent indices covered by each packed batch, in binder order.
    pub intents: &'a BTreeMap<u16, Vec<IntentIndex>>,
}

/// Verified holder-context atomic execution context.
#[expect(
    clippy::exhaustive_enums,
    reason = "Safe and holder-context EIP-7702 batching"
)]
#[derive(Clone, Copy, Debug)]
pub enum AtomicRoundContext<'a> {
    /// Safe v1.4.1 with pinned `MultiSendCallOnly`.
    Safe {
        /// Verified `MultiSendCallOnly` code and selector.
        multisend: &'a SealedCodePin,
        /// Verified postcondition guard.
        guard: &'a SealedCodePin,
    },
    /// The holder's observed, authorized EIP-7702 Multicall ABI, invoked at the holder address.
    PrivateExecutor {
        /// The holder's sealed EIP-7702 delegation and verified batch entrypoint selectors.
        executor: &'a SealedCodePin,
        /// Verified postcondition guard.
        guard: &'a SealedCodePin,
    },
}

#[derive(Default)]
struct PreparedRound {
    calls: Vec<BoundCall>,
    shapes: BTreeMap<u16, AbiShape>,
    classes: YieldClassMap,
    routed_bounds: BTreeMap<u16, Vec<StepBound>>,
    routed_intents: BTreeMap<u16, Vec<IntentIndex>>,
}

pub(super) fn lower_ordered(
    req: &RoundLoweringRequest<'_>,
) -> Result<LoweredRound, RoundLoweringError> {
    let holder = req.stack.holder();
    if holder.is_zero() || holder == MULTICALL3_ADDRESS {
        return Err(unauthorized());
    }
    let mut staged = prepare_round(req)?;
    let ordered = RoundLoweringRequest {
        calls: &staged.calls,
        call_shapes: &staged.shapes,
        classes: &staged.classes,
        ..*req
    };
    let assigned = assign_ordered_round(&ordered, holder, staged.routed_bounds)?;
    if let Some(atomic) = req.atomic {
        return lower_atomic(&ordered, assigned, &mut staged.routed_intents, atomic);
    }
    if !matches!(req.stack, AccountStack::Eoa(_)) {
        return Err(RoundLoweringError::UnsupportedLayering(
            Layering::SafeHolder,
        ));
    }
    let steps = staged
        .calls
        .iter()
        .zip(assigned.bounds)
        .map(|(call, bounds)| {
            let mut step = seal_step(&ordered, holder, call, bounds)?;
            if let Some(intents) = staged.routed_intents.remove(&call.index) {
                step.intents = intents;
                step.id = compute_executable_id(&step, req.plan_block);
            }
            Ok(step)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(LoweredRound::Eoa(steps))
}

fn prepare_round(req: &RoundLoweringRequest<'_>) -> Result<PreparedRound, RoundLoweringError> {
    let implicit: Vec<_>;
    let order = if req.order.is_empty() && req.swap_batches.is_empty() {
        implicit = (0..req.calls.len())
            .map(|i| index(i).map(RoundUnit::Call))
            .collect::<Result<_, _>>()?;
        implicit.as_slice()
    } else {
        req.order
    };
    if order.len() != req.calls.len().saturating_add(req.swap_batches.len()) {
        return Err(RoundLoweringError::InvalidUnitOrder);
    }
    let mut positions = BTreeMap::new();
    for (position, &unit) in order.iter().enumerate() {
        if positions.insert(unit, index(position)?).is_some() {
            return Err(RoundLoweringError::InvalidUnitOrder);
        }
    }

    let mut prepared = PreparedRound::default();
    for (position, unit) in order.iter().enumerate() {
        let step = index(position)?;
        let call = match *unit {
            RoundUnit::Call(original) => {
                let iter_index = usize::from(original);
                let call = req
                    .calls
                    .get(iter_index)
                    .ok_or(RoundLoweringError::InvalidUnitOrder)?;
                crate::eoa::check_call_shape(req, iter_index, call)?;
                if let Some(shape) = req.call_shapes.get(&original) {
                    prepared.shapes.insert(step, shape.clone());
                }
                for (&(call, asset), &class) in &req.classes.by_call {
                    if call == original {
                        prepared.classes.by_call.insert((step, asset), class);
                    }
                }
                let mut call = call.clone();
                call.index = step;
                for bound in &mut call.bounds {
                    if let BoundSource::Allowance { approval_call } = &mut bound.by {
                        *approval_call = *positions
                            .get(&RoundUnit::Call(*approval_call))
                            .ok_or(RoundLoweringError::InvalidUnitOrder)?;
                    }
                }
                call
            }
            RoundUnit::SwapBatch(batch) => {
                let spec = req
                    .swap_batches
                    .get(usize::from(batch))
                    .ok_or(RoundLoweringError::InvalidUnitOrder)?;
                let (call, bounds, intents) =
                    bind_packed_swap(req, batch, step, spec, &prepared.calls)?;
                prepared.routed_bounds.insert(step, bounds);
                prepared.routed_intents.insert(step, intents);
                call
            }
        };
        prepared.calls.push(call);
    }
    Ok(prepared)
}

const fn batch_error(batch: u16, reason: &'static str) -> RoundLoweringError {
    RoundLoweringError::InvalidSwapBatch { batch, reason }
}

fn index(position: usize) -> Result<u16, RoundLoweringError> {
    u16::try_from(position).map_err(|_| RoundLoweringError::InvalidUnitOrder)
}

const fn addr(asset: AssetId) -> Address {
    match asset.kind {
        AssetKind::Erc20(token) => token,
        AssetKind::Native => Address::ZERO,
    }
}

struct PackedCommands {
    commands: Vec<u8>,
    inputs: Vec<Bytes>,
    spends: BTreeMap<AssetId, U256>,
    productions: BTreeMap<AssetId, U256>,
}

impl PackedCommands {
    fn add(&mut self, id: u8, input: Vec<u8>) -> Result<u16, RoundLoweringError> {
        let command = index(self.commands.len())?;
        self.commands.push(id);
        self.inputs.push(Bytes::from(input));
        Ok(command)
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "validates settlement and binds packed calldata and bounds together"
)]
fn bind_packed_swap(
    req: &RoundLoweringRequest<'_>,
    batch: u16,
    step: u16,
    spec: &SwapBatchSpec,
    earlier: &[BoundCall],
) -> Result<(BoundCall, Vec<StepBound>, Vec<IntentIndex>), RoundLoweringError> {
    let invalid = |why| batch_error(batch, why);
    let VenueKind::CommandBatch(venue) = &spec.venue.kind else {
        return Err(invalid("packed swaps require a command-batch venue"));
    };
    let context = req
        .swap_context
        .ok_or_else(|| invalid("missing routed balance or code observations"))?;
    let holder = req.stack.holder();
    if spec.holder != holder
        || spec.venue.chain != req.chain
        || spec.deadline != req.deadline
        || spec.deadline == 0
        || spec.legs.is_empty()
        || venue.target.is_zero()
        || venue.target == MULTICALL3_ADDRESS
        || venue.selector != AERO_METAROUTER_EXECUTE_SELECTOR
        || venue.forbidden_flags & 0x80 == 0
    {
        return Err(invalid(
            "inconsistent holder, chain, deadline or unsupported router ABI",
        ));
    }
    let pin = context
        .code_pins
        .get(&venue.target)
        .filter(
            |pin| matches!(pin, CodeIdentity::Manifest { codehash, .. } if valid_hash(*codehash)),
        )
        .ok_or(RoundLoweringError::UnpinnedTarget {
            call: step,
            target: venue.target,
        })?;
    let intents = context
        .intents
        .get(&batch)
        .filter(|items| !items.is_empty())
        .ok_or_else(|| invalid("packed batch has no bound intents"))?;
    let intent = *intents
        .first()
        .ok_or_else(|| invalid("packed batch has no bound intents"))?;

    let mut packed = pack_legs(req, batch, spec, venue)?;
    let mut bounds = Vec::new();
    for (&asset, &amount) in &packed.spends {
        let approval = earlier
            .iter()
            .rev()
            .find(|call| {
                call.approval.as_ref().is_some_and(|approval| {
                    approval.token == addr(asset) && approval.spender == venue.target
                })
            })
            .ok_or_else(|| invalid("an ERC-20 input requires its preceding exact approval"))?;
        bounds.push(StepBound {
            bound: BoundKind::MaxSpent { asset, amount },
            mode: EnforcementMode::Allowance {
                approval_call: approval.index,
            },
        });
    }
    if !layout_is(
        &venue.balance_check,
        0x0e,
        "(address,address,uint256)",
        &[
            CommandField::Asset,
            CommandField::Owner,
            CommandField::MinBalance,
        ],
    ) || venue.balance_check.id & venue.forbidden_flags != 0
    {
        return Err(invalid("invalid router balance-check command"));
    }

    let mut checked = BTreeSet::new();
    for check in &spec.checks {
        if check.asset.chain != req.chain || check.owner != holder || !checked.insert(check.asset) {
            return Err(invalid("duplicate or foreign settlement balance check"));
        }
        let produced = packed
            .productions
            .get(&check.asset)
            .copied()
            .unwrap_or_default();
        let consumed = packed.spends.get(&check.asset).copied().unwrap_or_default();
        let min = produced.saturating_sub(consumed);
        let pre = context
            .pre_balances
            .get(&(batch, check.asset))
            .copied()
            .ok_or_else(|| invalid("missing pre-batch balance observation"))?;
        let command = packed.add(
            venue.balance_check.id,
            (addr(check.asset), check.owner, check.min_balance).abi_encode_params(),
        )?;
        bounds.push(assign_balance_check(
            step, command, holder, check, pre, min,
        )?);
    }
    for (&asset, &total) in &packed.productions {
        let spent = packed.spends.get(&asset).copied().unwrap_or_default();
        if total > spent && !checked.contains(&asset) {
            return Err(invalid(
                "positive net output has no closing router balance check",
            ));
        }
    }
    let deadline_path =
        ArgPath::new("deadline").map_err(|_| invalid("invalid deadline argument path"))?;
    bounds.push(StepBound {
        bound: BoundKind::Deadline {
            unix: spec.deadline,
        },
        mode: EnforcementMode::NativeArg {
            call: step,
            path: deadline_path,
        },
    });
    let code_bound = BoundKind::CodeIdentity {
        address: venue.target,
        pin: pin.clone(),
    };
    bounds.push(StepBound {
        bound: code_bound,
        mode: EnforcementMode::SimulationGateOnly(SimOnlyReason::CodeIdentityOnEoa),
    });
    let declared = bounds
        .iter()
        .map(|bound| DeclaredBound {
            call: step,
            kind: bound.bound.clone(),
            by: match bound.mode {
                EnforcementMode::Allowance { approval_call } => {
                    BoundSource::Allowance { approval_call }
                }
                _ => BoundSource::None,
            },
        })
        .collect();
    let data = executeCall {
        commands: Bytes::from(packed.commands),
        inputs: packed.inputs,
        deadline: U256::from(spec.deadline),
    }
    .abi_encode();
    Ok((
        BoundCall {
            index: step,
            chain: req.chain,
            intent,
            target: venue.target,
            value: U256::ZERO,
            calldata: Bytes::from(data),
            bounds: declared,
            pins: vec![(venue.target, pin.clone())],
            approval: None,
            verify: Vec::new(),
        },
        bounds,
        intents.as_slice().to_vec(),
    ))
}

fn pack_legs(
    req: &RoundLoweringRequest<'_>,
    batch: u16,
    spec: &SwapBatchSpec,
    venue: &hpm_execution_ir::model::CommandBatchSpec,
) -> Result<PackedCommands, RoundLoweringError> {
    let invalid = |why| batch_error(batch, why);
    let mut packed = PackedCommands {
        commands: Vec::new(),
        inputs: Vec::new(),
        spends: BTreeMap::new(),
        productions: BTreeMap::new(),
    };
    let fields = [
        CommandField::Pools,
        CommandField::TokenIn,
        CommandField::AmountSpend,
        CommandField::PayerIsUser,
        CommandField::MinOut,
        CommandField::Recipient,
    ];
    for leg in &spec.legs {
        let LegKind::Pool { pool_kind, pools } = &leg.kind else {
            return Err(invalid("command router has no verified native wrap layout"));
        };
        let layout = venue
            .exact_in
            .get(pool_kind)
            .ok_or_else(|| invalid("pool kind has no router command"))?;
        let cl = AERO_METAROUTER_CMD_CL_SWAP_EXACT_IN;
        let v2 = AERO_METAROUTER_CMD_V2_SWAP_EXACT_IN;
        let expected = match pool_kind.as_str() {
            "aero_cl" => cl,
            "aero_v2" => v2,
            _ => return Err(invalid("unknown MetaRouter pool kind")),
        };
        if !layout_is(
            layout,
            expected,
            "(address[],address,(uint8,uint256),bool,uint256,address)",
            &fields,
        ) || layout.id & venue.forbidden_flags != 0
            || !spec.venue.pool_kinds.contains(pool_kind)
            || pools.is_empty()
            || pools
                .iter()
                .any(|pool| pool.is_zero() || *pool == MULTICALL3_ADDRESS)
            || leg.token_in.chain != req.chain
            || leg.token_out.chain != req.chain
            || leg.token_in == leg.token_out
            || addr(leg.token_in).is_zero()
            || addr(leg.token_out).is_zero()
            || leg.amount_in.is_zero()
            || leg.min_out.is_zero()
        {
            return Err(invalid("invalid MetaRouter command or leg"));
        }
        let spent = packed.spends.entry(leg.token_in).or_default();
        *spent = spent
            .checked_add(leg.amount_in)
            .filter(|x| *x != U256::MAX)
            .ok_or_else(|| invalid("invalid aggregate spend"))?;
        let produced = packed.productions.entry(leg.token_out).or_default();
        *produced = produced
            .checked_add(leg.min_out)
            .ok_or_else(|| invalid("invalid aggregate production"))?;
        packed.add(
            layout.id,
            AeroSwap {
                pools: pools.as_slice().to_vec(),
                tokenIn: addr(leg.token_in),
                spend: AeroExactSpend {
                    mode: 0,
                    amount: leg.amount_in,
                },
                payerIsUser: true,
                minOut: leg.min_out,
                recipient: spec.holder,
            }
            .abi_encode(),
        )?;
    }
    Ok(packed)
}

fn layout_is(layout: &CommandLayout, id: u8, input: &str, fields: &[CommandField]) -> bool {
    layout.id == id && layout.input == input && layout.fields == fields
}

fn valid_hash(hash: B256) -> bool {
    !hash.is_zero() && hash != KECCAK256_EMPTY
}

const fn unauthorized() -> RoundLoweringError {
    RoundLoweringError::UnsupportedLayering(Layering::UnauthorizedExecutor)
}

fn verify_pin(pin: &SealedCodePin, selector: [u8; 4]) -> Result<(), RoundLoweringError> {
    if pin.address.is_zero()
        || pin.address == MULTICALL3_ADDRESS
        || !valid_hash(pin.expected_runtime_codehash)
        || !pin.invoked_selectors.contains(&selector)
    {
        return Err(unauthorized());
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "orders guard calls, retargets enforcement indices and seals one transaction"
)]
fn lower_atomic(
    req: &RoundLoweringRequest<'_>,
    mut assigned: AssignedRound,
    routed_intents: &mut BTreeMap<u16, Vec<IntentIndex>>,
    atomic: AtomicRoundContext<'_>,
) -> Result<LoweredRound, RoundLoweringError> {
    let (guard, executor) = match atomic {
        AtomicRoundContext::Safe { multisend, guard } => (guard, multisend),
        AtomicRoundContext::PrivateExecutor { executor, guard } => (guard, executor),
    };
    verify_pin(guard, assertDeadlineCall::SELECTOR)?;
    if guard.proxy != SealedProxyExpectation::None || req.deadline == 0 || req.calls.is_empty() {
        return Err(unauthorized());
    }
    if req
        .policy
        .allowed_selectors
        .as_ref()
        .is_some_and(|allowed| !allowed.contains(&assertDeadlineCall::SELECTOR))
    {
        return Err(RoundLoweringError::PolicyRefused {
            call: index(req.calls.len())?,
            rule: super::PolicyRule::Selector,
        });
    }
    let mut bounds: Vec<_> = assigned.bounds.into_iter().flatten().collect();
    let mut calls = Vec::with_capacity(req.calls.len().saturating_add(1));
    let mut call_indices = BTreeMap::new();
    let mut guard_indices = BTreeMap::new();
    for call in req.calls {
        let local = assigned.guards.remove(&call.index);
        if let Some(checks) = local.as_ref() {
            require_atomic_selector(req, guard, calls.len(), snapshotBalancesCall::SELECTOR)?;
            let tokens: BTreeSet<_> = checks
                .snapshotMaxSpends
                .iter()
                .map(|check| check.token)
                .chain(checks.snapshotBalanceDeltas.iter().map(|check| check.token))
                .collect();
            calls.push(MultiSendCall {
                to: guard.address,
                value: U256::ZERO,
                data: Bytes::from(
                    snapshotBalancesCall {
                        account: req.stack.holder(),
                        tokens: tokens.into_iter().collect(),
                    }
                    .abi_encode(),
                ),
            });
        }
        call_indices.insert(call.index, index(calls.len())?);
        calls.push(MultiSendCall {
            to: call.target,
            value: call.value,
            data: Bytes::clone(&call.calldata),
        });
        if let Some(bundle) = local {
            require_atomic_selector(
                req,
                guard,
                calls.len(),
                assertSnapshotPostConditionsCall::SELECTOR,
            )?;
            guard_indices.insert(call.index, index(calls.len())?);
            calls.push(MultiSendCall {
                to: guard.address,
                value: U256::ZERO,
                data: Bytes::from(assertSnapshotPostConditionsCall { bundle }.abi_encode()),
            });
        }
    }
    let guard_call = index(calls.len())?;
    for bound in &mut bounds {
        if matches!(bound.bound, BoundKind::Deadline { .. }) {
            bound.mode = EnforcementMode::BatchGuard {
                guard_call,
                check: GuardCheckRef {
                    section: GuardSection::Deadline,
                    index: 0,
                },
            };
        } else {
            reindex_bound(bound, &call_indices, &guard_indices)?;
        }
    }
    calls.push(MultiSendCall {
        to: guard.address,
        value: U256::ZERO,
        data: Bytes::from(
            assertDeadlineCall {
                deadline: U256::from(req.deadline),
            }
            .abi_encode(),
        ),
    });
    let envelope = atomic_envelope(req, atomic, calls)?;
    let intents = req
        .calls
        .iter()
        .flat_map(|call| {
            routed_intents
                .remove(&call.index)
                .unwrap_or_else(|| vec![call.intent])
        })
        .collect();
    let mut executable = SealedExecutable {
        id: ExecutableId(B256::ZERO),
        step: 0,
        chain: req.chain,
        envelope,
        bounds,
        code_pins: vec![guard.clone(), executor.clone()],
        gas_ceiling: 0,
        deadline: req.deadline,
        verify: req
            .calls
            .iter()
            .flat_map(|call| call.verify.iter().cloned())
            .collect(),
        intents,
    };
    executable.id = compute_executable_id(&executable, req.plan_block);
    Ok(match &executable.envelope {
        Envelope::Safe(_) => LoweredRound::Safe(Box::new(executable)),
        Envelope::Eoa(_) => LoweredRound::Eoa(vec![executable]),
    })
}

fn require_atomic_selector(
    req: &RoundLoweringRequest<'_>,
    guard: &SealedCodePin,
    call: usize,
    selector: [u8; 4],
) -> Result<(), RoundLoweringError> {
    verify_pin(guard, selector)?;
    if req
        .policy
        .allowed_selectors
        .as_ref()
        .is_some_and(|allowed| !allowed.contains(&selector))
    {
        return Err(RoundLoweringError::PolicyRefused {
            call: index(call)?,
            rule: super::PolicyRule::Selector,
        });
    }
    Ok(())
}

fn reindex_bound(
    bound: &mut StepBound,
    calls: &BTreeMap<u16, u16>,
    guards: &BTreeMap<u16, u16>,
) -> Result<(), RoundLoweringError> {
    let (value, indices) = match &mut bound.mode {
        EnforcementMode::BatchGuard { guard_call, .. } => (guard_call, guards),
        EnforcementMode::NativeArg { call, .. } | EnforcementMode::NativeCheck { call, .. } => {
            (call, calls)
        }
        EnforcementMode::Allowance { approval_call } => (approval_call, calls),
        EnforcementMode::SimulationGateOnly(_) => return Ok(()),
    };
    *value = *indices
        .get(value)
        .ok_or(RoundLoweringError::InvalidUnitOrder)?;
    Ok(())
}

fn atomic_envelope(
    req: &RoundLoweringRequest<'_>,
    atomic: AtomicRoundContext<'_>,
    calls: Vec<MultiSendCall>,
) -> Result<Envelope, RoundLoweringError> {
    match (req.stack, atomic) {
        (AccountStack::Safe(account), AtomicRoundContext::Safe { multisend, .. }) => {
            verify_pin(multisend, multiSendCall::SELECTOR)?;
            let pin = account.safe();
            if multisend.proxy != SealedProxyExpectation::None
                || !pin.tx_guard.is_zero()
                || !pin.modules.is_empty()
                || pin.threshold == 0
                || usize::from(pin.threshold) > pin.owners.len()
                || !valid_hash(pin.singleton_codehash)
                || !valid_hash(pin.proxy_codehash)
            {
                return Err(unauthorized());
            }
            let data = multisend_calldata(&calls);
            let safe_tx_hash = safe_tx_hash(req, multisend.address, &data, pin.nonce);
            Ok(Envelope::Safe(Box::new(SafeExecutable {
                safe: pin.clone(),
                submitter: account.submitter().address,
                safe_tx_hash,
                tx: SafeTx::Batch {
                    multisend: multisend.address,
                    data,
                },
                inner: calls,
            })))
        }
        (AccountStack::Eoa(eoa), AtomicRoundContext::PrivateExecutor { executor, .. }) => {
            let EoaCode::Delegated7702(delegate) = eoa.code else {
                return Err(unauthorized());
            };
            let SealedProxyExpectation::Eip7702DelegatedEoa {
                expected_delegate_address,
                expected_delegate_codehash,
            } = executor.proxy
            else {
                return Err(unauthorized());
            };
            let mut designator = vec![0xef, 0x01, 0x00];
            designator.extend_from_slice(delegate.as_slice());
            if executor.address != eoa.address
                || delegate.is_zero()
                || delegate == MULTICALL3_ADDRESS
                || expected_delegate_address != delegate
                || !valid_hash(expected_delegate_codehash)
                || executor.expected_runtime_codehash != keccak256(designator)
            {
                return Err(unauthorized());
            }
            let inners: Vec<_> = calls
                .into_iter()
                .map(|call| Multicall3Call {
                    target: call.to,
                    allow_failure: false,
                    value: call.value,
                    call_data: call.data.0,
                })
                .collect();
            let value = inners
                .iter()
                .try_fold(U256::ZERO, |sum, call| sum.checked_add(call.value))
                .ok_or_else(unauthorized)?;
            let selector = if value.is_zero() {
                aggregate3Call::SELECTOR
            } else {
                aggregate3ValueCall::SELECTOR
            };
            verify_pin(executor, selector)?;
            Ok(Envelope::Eoa(EoaTx {
                from: eoa.address,
                to: eoa.address,
                nonce: req.first_nonce,
                value,
                data: Bytes::from(encode_multicall3_envelope(&inners)),
            }))
        }
        _ => Err(unauthorized()),
    }
}

fn multisend_calldata(calls: &[MultiSendCall]) -> Bytes {
    let mut transactions = Vec::new();
    for call in calls {
        transactions.push(0); // CALL
        transactions.extend_from_slice(call.to.as_slice());
        transactions.extend_from_slice(&call.value.to_be_bytes::<32>());
        transactions.extend_from_slice(&U256::from(call.data.len()).to_be_bytes::<32>());
        transactions.extend_from_slice(&call.data);
    }
    Bytes::from(
        multiSendCall {
            transactions: Bytes::from(transactions),
        }
        .abi_encode(),
    )
}

fn safe_tx_hash(req: &RoundLoweringRequest<'_>, to: Address, data: &[u8], nonce: U256) -> B256 {
    let domain_type = keccak256(b"EIP712Domain(uint256 chainId,address verifyingContract)");
    let domain = keccak256(
        (
            domain_type,
            U256::from(req.chain.chain_id().0),
            req.stack.holder(),
        )
            .abi_encode_params(),
    );
    let tx_type = keccak256(b"SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)");
    let call = keccak256(
        (
            tx_type,
            to,
            U256::ZERO,
            keccak256(data),
            U256::from(1u8),
            U256::ZERO,
            U256::ZERO,
            U256::ZERO,
            Address::ZERO,
            Address::ZERO,
            nonce,
        )
            .abi_encode_params(),
    );
    let mut preimage = [0u8; 66];
    for (dest, value) in preimage
        .iter_mut()
        .zip([0x19, 0x01].into_iter().chain(domain.0).chain(call.0))
    {
        *dest = value;
    }
    keccak256(preimage)
}
