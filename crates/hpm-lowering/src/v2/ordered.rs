use std::collections::{BTreeMap, BTreeSet, HashMap};

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, Keccak256, U256, b256, keccak256};
use alloy_sol_types::{SolCall, sol};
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
use crate::eoa::{AssignedRound, assign_ordered_round, seal_step_with_intents};
use crate::guard::{assertSnapshotPostConditionsCall, snapshotBalancesCall};
use crate::makina::{abi_padded_len, write_abi_bytes_padded, write_abi_usize};
use crate::{
    AERO_METAROUTER_CMD_CL_SWAP_EXACT_IN, AERO_METAROUTER_CMD_V2_SWAP_EXACT_IN,
    AERO_METAROUTER_EXECUTE_SELECTOR, MULTICALL3_ADDRESS, assertDeadlineCall,
    encode_multicall3_envelope,
};

sol! {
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
    if try_validate_identity_order(req)? {
        let assigned = assign_ordered_round(req, holder, BTreeMap::new())?;
        if let Some(atomic) = req.atomic {
            let mut routed_intents = BTreeMap::new();
            return lower_atomic(req, assigned, &mut routed_intents, atomic);
        }
        if !matches!(req.stack, AccountStack::Eoa(_)) {
            return Err(RoundLoweringError::UnsupportedLayering(
                Layering::SafeHolder,
            ));
        }
        let steps = req
            .calls
            .iter()
            .zip(assigned.bounds)
            .map(|(call, bounds)| {
                seal_step_with_intents(req, holder, call, bounds, vec![call.intent])
            })
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(LoweredRound::Eoa(steps));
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
            let intents = staged
                .routed_intents
                .remove(&call.index)
                .unwrap_or_else(|| vec![call.intent]);
            seal_step_with_intents(&ordered, holder, call, bounds, intents)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(LoweredRound::Eoa(steps))
}

/// Fast-path check for identity-ordered call rounds without swap batches: when `req` is already
/// canonically indexed (`0..n`), all `approval_call` references are in range, and no extra keys
/// exist in `call_shapes` or `classes`, validates every call shape in place so [`lower_ordered`]
/// can borrow `req` directly with zero deep clones or re-indexing maps.
fn try_validate_identity_order(req: &RoundLoweringRequest<'_>) -> Result<bool, RoundLoweringError> {
    if !req.swap_batches.is_empty() {
        return Ok(false);
    }
    let n = req.calls.len();
    if req.order.is_empty() {
        if let Some(last) = n.checked_sub(1) {
            let _ = index(last)?;
        }
    } else {
        if req.order.len() != n {
            return Ok(false);
        }
        for (pos, &unit) in req.order.iter().enumerate() {
            let step = index(pos)?;
            if unit != RoundUnit::Call(step) {
                return Ok(false);
            }
        }
    }
    if req
        .call_shapes
        .last_key_value()
        .is_some_and(|(&k, _)| usize::from(k) >= n)
        || req
            .classes
            .by_call
            .last_key_value()
            .is_some_and(|(&(k, _), _)| usize::from(k) >= n)
    {
        return Ok(false);
    }
    for (pos, call) in req.calls.iter().enumerate() {
        let step = index(pos)?;
        if call.index != step {
            return Ok(false);
        }
        for bound in &call.bounds {
            if let BoundSource::Allowance { approval_call } = bound.by
                && usize::from(approval_call) >= n
            {
                return Ok(false);
            }
        }
    }
    for (pos, call) in req.calls.iter().enumerate() {
        crate::eoa::check_call_shape(req, pos, call)?;
    }
    Ok(true)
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

    let mut prepared = PreparedRound {
        calls: Vec::with_capacity(order.len()),
        ..PreparedRound::default()
    };
    let mut latest_approvals: HashMap<(Address, Address), u16> = HashMap::new();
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
                let mut call = call.clone();
                call.index = step;
                for bound in &mut call.bounds {
                    if let BoundSource::Allowance { approval_call } = &mut bound.by {
                        *approval_call = *positions
                            .get(&RoundUnit::Call(*approval_call))
                            .ok_or(RoundLoweringError::InvalidUnitOrder)?;
                    }
                }
                if let Some(spec) = &call.approval {
                    latest_approvals.insert((spec.token, spec.spender), call.index);
                }
                call
            }
            RoundUnit::SwapBatch(batch) => {
                let spec = req
                    .swap_batches
                    .get(usize::from(batch))
                    .ok_or(RoundLoweringError::InvalidUnitOrder)?;
                let (call, bounds, intents) =
                    bind_packed_swap(req, batch, step, spec, &latest_approvals)?;
                prepared.routed_bounds.insert(step, bounds);
                prepared.routed_intents.insert(step, intents);
                call
            }
        };
        prepared.calls.push(call);
    }
    for (&(original, asset), &class) in &req.classes.by_call {
        if let Some(&step) = positions.get(&RoundUnit::Call(original)) {
            prepared.classes.by_call.insert((step, asset), class);
        }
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

enum AssetTotals {
    Empty,
    Single(AssetId, U256),
    Map(BTreeMap<AssetId, U256>),
}

#[derive(Clone, Copy)]
enum SumBound {
    AllowMax,
    RejectMax,
}

impl AssetTotals {
    fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Single(_, _) => 1,
            Self::Map(map) => map.len(),
        }
    }

    fn get(&self, asset: &AssetId) -> U256 {
        match self {
            Self::Single(k, v) if k == asset => *v,
            Self::Empty | Self::Single(_, _) => U256::ZERO,
            Self::Map(map) => map.get(asset).copied().unwrap_or_default(),
        }
    }

    fn add_checked(&mut self, asset: AssetId, amount: U256, bound: SumBound) -> Option<()> {
        let reject_max = matches!(bound, SumBound::RejectMax);
        match self {
            Self::Empty => {
                if reject_max && amount == U256::MAX {
                    return None;
                }
                *self = Self::Single(asset, amount);
            }
            Self::Single(k, v) if *k == asset => {
                let next = v.checked_add(amount)?;
                if reject_max && next == U256::MAX {
                    return None;
                }
                *v = next;
            }
            Self::Single(k, v) => {
                if reject_max && amount == U256::MAX {
                    return None;
                }
                let mut map = BTreeMap::new();
                map.insert(*k, *v);
                map.insert(asset, amount);
                *self = Self::Map(map);
            }
            Self::Map(map) => {
                let entry = map.entry(asset).or_default();
                let next = entry.checked_add(amount)?;
                if reject_max && next == U256::MAX {
                    return None;
                }
                *entry = next;
            }
        }
        Some(())
    }

    fn try_for_each<E>(&self, mut f: impl FnMut(AssetId, U256) -> Result<(), E>) -> Result<(), E> {
        match self {
            Self::Empty => Ok(()),
            Self::Single(asset, amount) => f(*asset, *amount),
            Self::Map(map) => {
                for (&asset, &amount) in map {
                    f(asset, amount)?;
                }
                Ok(())
            }
        }
    }
}

struct PackedCommands {
    commands: Vec<u8>,
    inputs_tail_bytes: usize,
    spends: AssetTotals,
    productions: AssetTotals,
}

impl PackedCommands {
    fn push_command(
        &mut self,
        id: u8,
        payload_bytes: usize,
        batch: u16,
    ) -> Result<u16, RoundLoweringError> {
        let command = index(self.commands.len())?;
        self.commands.push(id);
        self.inputs_tail_bytes = self
            .inputs_tail_bytes
            .checked_add(32)
            .and_then(|total| total.checked_add(payload_bytes))
            .ok_or_else(|| batch_error(batch, "packed swap calldata length overflow"))?;
        Ok(command)
    }
}

#[derive(Clone, Copy)]
enum MetaRouterLayoutStatus {
    Missing,
    Invalid,
    Valid(u8),
}

fn check_metarouter_layout(
    spec: &SwapBatchSpec,
    venue: &hpm_execution_ir::model::CommandBatchSpec,
    slug: &str,
    expected_id: u8,
    fields: &[CommandField],
) -> MetaRouterLayoutStatus {
    let Some((key, layout)) = venue
        .exact_in
        .iter()
        .find(|(kind, _)| kind.as_str() == slug)
    else {
        return MetaRouterLayoutStatus::Missing;
    };
    if !layout_is(
        layout,
        expected_id,
        "(address[],address,(uint8,uint256),bool,uint256,address)",
        fields,
    ) || layout.id & venue.forbidden_flags != 0
        || !spec.venue.pool_kinds.contains(key)
    {
        return MetaRouterLayoutStatus::Invalid;
    }
    MetaRouterLayoutStatus::Valid(layout.id)
}

#[inline]
fn write_usize_word(dst: &mut [u8; 32], value: usize) {
    const USIZE_BYTES: usize = size_of::<usize>();
    const PREFIX: usize = 32usize.saturating_sub(USIZE_BYTES);
    if let Some(head) = dst.get_mut(..PREFIX) {
        head.fill(0);
    }
    if let Some(tail) = dst.get_mut(PREFIX..) {
        tail.copy_from_slice(&value.to_be_bytes());
    }
}

#[inline]
fn write_addr_word(dst: &mut [u8; 32], address: Address) {
    if let Some(tail) = dst.get_mut(12..32) {
        tail.copy_from_slice(address.as_slice());
    }
}

fn write_packed_leg_inputs(out: &mut Vec<u8>, spec: &SwapBatchSpec) {
    // Dynamic tuple `AeroSwap::abi_encode()` prefixed by its `bytes` length word:
    // [payload_len, outer_off=32, pools_off=224, tokenIn, spend.mode=0, spend.amount,
    //  payerIsUser=1, minOut, recipient=spec.holder, pools.len] + pools[..].
    let mut leg_header = [[0u8; 32]; 10];
    {
        let [_, w_outer, w_pools_off, _, _, _, w_payer, _, w_holder, _] = &mut leg_header;
        if let Some(last) = w_outer.last_mut() {
            *last = 32;
        }
        if let Some(last) = w_pools_off.last_mut() {
            *last = 224;
        }
        if let Some(last) = w_payer.last_mut() {
            *last = 1;
        }
        write_addr_word(w_holder, spec.holder);
    }
    let mut pool_word = [0u8; 32];
    for leg in &spec.legs {
        if let LegKind::Pool { pools, .. } = &leg.kind {
            let payload_len = 288usize.saturating_add(pools.len().saturating_mul(32));
            {
                let [
                    w_len,
                    _,
                    _,
                    w_token,
                    _,
                    w_amount,
                    _,
                    w_min_out,
                    _,
                    w_pools_len,
                ] = &mut leg_header;
                write_usize_word(w_len, payload_len);
                write_addr_word(w_token, addr(leg.token_in));
                *w_amount = leg.amount_in.to_be_bytes::<32>();
                *w_min_out = leg.min_out.to_be_bytes::<32>();
                write_usize_word(w_pools_len, pools.len());
            }
            out.extend_from_slice(leg_header.as_flattened());
            for &pool in pools {
                write_addr_word(&mut pool_word, pool);
                out.extend_from_slice(&pool_word);
            }
        }
    }
}

fn encode_packed_execute_calldata(
    batch: u16,
    spec: &SwapBatchSpec,
    commands: &[u8],
    inputs_tail_bytes: usize,
) -> Result<Bytes, RoundLoweringError> {
    let invalid = |why| batch_error(batch, why);
    let cmd_count = commands.len();
    let commands_section_len = 32usize
        .checked_add(abi_padded_len(cmd_count))
        .ok_or_else(|| invalid("packed swap calldata length overflow"))?;
    let inputs_head_bytes = cmd_count
        .checked_mul(32)
        .ok_or_else(|| invalid("packed swap calldata length overflow"))?;
    let inputs_section_len = 32usize
        .checked_add(inputs_head_bytes)
        .and_then(|total| total.checked_add(inputs_tail_bytes))
        .ok_or_else(|| invalid("packed swap calldata length overflow"))?;
    let inputs_offset = 96usize
        .checked_add(commands_section_len)
        .ok_or_else(|| invalid("packed swap calldata length overflow"))?;
    let total_len = 100usize
        .checked_add(commands_section_len)
        .and_then(|total| total.checked_add(inputs_section_len))
        .ok_or_else(|| invalid("packed swap calldata length overflow"))?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&AERO_METAROUTER_EXECUTE_SELECTOR);
    write_abi_usize(&mut out, 96);
    write_abi_usize(&mut out, inputs_offset);
    out.extend_from_slice(&U256::from(spec.deadline).to_be_bytes::<32>());
    write_abi_bytes_padded(&mut out, commands);

    write_abi_usize(&mut out, cmd_count);
    let mut cursor = inputs_head_bytes;
    let mut offset_word = [0u8; 32];
    for leg in &spec.legs {
        if let LegKind::Pool { pools, .. } = &leg.kind {
            write_usize_word(&mut offset_word, cursor);
            out.extend_from_slice(&offset_word);
            let payload_len = 288usize.saturating_add(pools.len().saturating_mul(32));
            cursor = cursor.saturating_add(32).saturating_add(payload_len);
        }
    }
    for _ in &spec.checks {
        write_usize_word(&mut offset_word, cursor);
        out.extend_from_slice(&offset_word);
        cursor = cursor.saturating_add(128);
    }

    write_packed_leg_inputs(&mut out, spec);

    let mut check_block = [[0u8; 32]; 4];
    {
        let [w_len, ..] = &mut check_block;
        if let Some(last) = w_len.last_mut() {
            *last = 96;
        }
    }
    for check in &spec.checks {
        {
            let [_, w_asset, w_owner, w_min] = &mut check_block;
            write_addr_word(w_asset, addr(check.asset));
            write_addr_word(w_owner, check.owner);
            *w_min = check.min_balance.to_be_bytes::<32>();
        }
        out.extend_from_slice(check_block.as_flattened());
    }

    Ok(Bytes::from(out))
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
    latest_approvals: &HashMap<(Address, Address), u16>,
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
    let mut bounds = Vec::with_capacity(
        packed
            .spends
            .len()
            .saturating_add(spec.checks.len())
            .saturating_add(2),
    );
    packed.spends.try_for_each(|asset, amount| {
        let approval_call = *latest_approvals
            .get(&(addr(asset), venue.target))
            .ok_or_else(|| invalid("an ERC-20 input requires its preceding exact approval"))?;
        bounds.push(StepBound {
            bound: BoundKind::MaxSpent { asset, amount },
            mode: EnforcementMode::Allowance { approval_call },
        });
        Ok(())
    })?;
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
        let produced = packed.productions.get(&check.asset);
        let consumed = packed.spends.get(&check.asset);
        let min = produced.saturating_sub(consumed);
        let pre = context
            .pre_balances
            .get(&(batch, check.asset))
            .copied()
            .ok_or_else(|| invalid("missing pre-batch balance observation"))?;
        let command = packed.push_command(venue.balance_check.id, 96, batch)?;
        bounds.push(assign_balance_check(
            step, command, holder, check, pre, min,
        )?);
    }
    packed.productions.try_for_each(|asset, total| {
        let spent = packed.spends.get(&asset);
        if total > spent && !checked.contains(&asset) {
            return Err(invalid(
                "positive net output has no closing router balance check",
            ));
        }
        Ok(())
    })?;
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
    let calldata =
        encode_packed_execute_calldata(batch, spec, &packed.commands, packed.inputs_tail_bytes)?;
    Ok((
        BoundCall {
            index: step,
            chain: req.chain,
            intent,
            target: venue.target,
            value: U256::ZERO,
            calldata,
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
        commands: Vec::with_capacity(spec.legs.len().saturating_add(spec.checks.len())),
        inputs_tail_bytes: 0,
        spends: AssetTotals::Empty,
        productions: AssetTotals::Empty,
    };
    let fields = [
        CommandField::Pools,
        CommandField::TokenIn,
        CommandField::AmountSpend,
        CommandField::PayerIsUser,
        CommandField::MinOut,
        CommandField::Recipient,
    ];
    let cl_status = check_metarouter_layout(
        spec,
        venue,
        "aero_cl",
        AERO_METAROUTER_CMD_CL_SWAP_EXACT_IN,
        &fields,
    );
    let v2_status = check_metarouter_layout(
        spec,
        venue,
        "aero_v2",
        AERO_METAROUTER_CMD_V2_SWAP_EXACT_IN,
        &fields,
    );

    for leg in &spec.legs {
        let LegKind::Pool { pool_kind, pools } = &leg.kind else {
            return Err(invalid("command router has no verified native wrap layout"));
        };
        let status = match pool_kind.as_str() {
            "aero_cl" => cl_status,
            "aero_v2" => v2_status,
            _ => {
                if !venue.exact_in.contains_key(pool_kind) {
                    return Err(invalid("pool kind has no router command"));
                }
                return Err(invalid("unknown MetaRouter pool kind"));
            }
        };
        let cmd_id = match status {
            MetaRouterLayoutStatus::Missing => {
                return Err(invalid("pool kind has no router command"));
            }
            MetaRouterLayoutStatus::Invalid => {
                return Err(invalid("invalid MetaRouter command or leg"));
            }
            MetaRouterLayoutStatus::Valid(id) => id,
        };
        if pools.is_empty()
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
        packed
            .spends
            .add_checked(leg.token_in, leg.amount_in, SumBound::RejectMax)
            .ok_or_else(|| invalid("invalid aggregate spend"))?;
        packed
            .productions
            .add_checked(leg.token_out, leg.min_out, SumBound::AllowMax)
            .ok_or_else(|| invalid("invalid aggregate production"))?;
        let payload_len = pools
            .len()
            .checked_mul(32)
            .and_then(|pool_bytes| 288usize.checked_add(pool_bytes))
            .ok_or_else(|| invalid("packed swap calldata length overflow"))?;
        packed.push_command(cmd_id, payload_len, batch)?;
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
            let mut designator = [0u8; 23];
            if let Some((prefix, body)) = designator.split_at_mut_checked(3) {
                prefix.copy_from_slice(&[0xef, 0x01, 0x00]);
                body.copy_from_slice(delegate.as_slice());
            }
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

/// `keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")` for Safe v1.3+/v1.4.
const SAFE_DOMAIN_TYPEHASH: B256 =
    b256!("47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218");

/// `keccak256("SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)")`.
const SAFE_TX_TYPEHASH: B256 =
    b256!("bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8");

fn multisend_calldata(calls: &[MultiSendCall]) -> Bytes {
    let packed_len = calls.iter().fold(0usize, |acc, call| {
        acc.saturating_add(85).saturating_add(call.data.len())
    });
    let padded_len = abi_padded_len(packed_len);
    // 4B multiSend selector + 32B bytes offset (0x20) + 32B bytes len + packed payload + zero pad.
    let mut out = Vec::with_capacity(68usize.saturating_add(padded_len));
    out.extend_from_slice(&multiSendCall::SELECTOR);
    write_abi_usize(&mut out, 32);
    write_abi_usize(&mut out, packed_len);
    for call in calls {
        out.push(0); // CALL
        out.extend_from_slice(call.to.as_slice());
        out.extend_from_slice(&call.value.to_be_bytes::<32>());
        write_abi_usize(&mut out, call.data.len());
        out.extend_from_slice(&call.data);
    }
    let pad = padded_len.saturating_sub(packed_len);
    if let Some(zeros) = [0u8; 32].get(..pad) {
        out.extend_from_slice(zeros);
    }
    Bytes::from(out)
}

fn safe_tx_hash(req: &RoundLoweringRequest<'_>, to: Address, data: &[u8], nonce: U256) -> B256 {
    let mut domain_hasher = Keccak256::new();
    domain_hasher.update(SAFE_DOMAIN_TYPEHASH.as_slice());
    domain_hasher.update([0u8; 24]);
    domain_hasher.update(req.chain.chain_id().0.to_be_bytes());
    domain_hasher.update([0u8; 12]);
    domain_hasher.update(req.stack.holder().as_slice());
    let domain = domain_hasher.finalize();

    let data_hash = keccak256(data);
    let mut tx_hasher = Keccak256::new();
    tx_hasher.update(SAFE_TX_TYPEHASH.as_slice());
    tx_hasher.update([0u8; 12]);
    tx_hasher.update(to.as_slice());
    tx_hasher.update([0u8; 32]); // value = 0
    tx_hasher.update(data_hash.as_slice());
    tx_hasher.update([0u8; 31]);
    tx_hasher.update([1u8]); // operation = DelegateCall (1)
    tx_hasher.update([0u8; 32]); // safeTxGas = 0
    tx_hasher.update([0u8; 32]); // baseGas = 0
    tx_hasher.update([0u8; 32]); // gasPrice = 0
    tx_hasher.update([0u8; 32]); // gasToken = Address::ZERO
    tx_hasher.update([0u8; 32]); // refundReceiver = Address::ZERO
    tx_hasher.update(nonce.to_be_bytes::<32>());
    let call = tx_hasher.finalize();

    let mut eip712 = Keccak256::new();
    eip712.update([0x19, 0x01]);
    eip712.update(domain.as_slice());
    eip712.update(call.as_slice());
    eip712.finalize()
}

#[cfg(test)]
mod zero_alloc_parity_tests {
    use alloy_primitives::{Address, Bytes, U256, keccak256};
    use alloy_sol_types::{SolCall, SolValue};
    use hpm_execution_ir::model::MultiSendCall;

    use super::{SAFE_DOMAIN_TYPEHASH, SAFE_TX_TYPEHASH, multiSendCall, multisend_calldata};

    #[test]
    fn hoisted_safe_eip712_typehashes_match_runtime_keccak() {
        assert_eq!(
            SAFE_DOMAIN_TYPEHASH,
            keccak256(b"EIP712Domain(uint256 chainId,address verifyingContract)"),
            "SAFE_DOMAIN_TYPEHASH must match EIP712Domain"
        );
        assert_eq!(
            SAFE_TX_TYPEHASH,
            keccak256(
                b"SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)"
            ),
            "SAFE_TX_TYPEHASH must match SafeTx"
        );

        // Verify streaming domain + SafeTx struct hashes match tuple `abi_encode_params`.
        let chain_id: u64 = 8453;
        let holder = Address::repeat_byte(0x42);
        let to = Address::repeat_byte(0x77);
        let data = [0xde, 0xad, 0xbe, 0xef];
        let nonce = U256::from(19u64);
        let expected_domain =
            keccak256((SAFE_DOMAIN_TYPEHASH, U256::from(chain_id), holder).abi_encode_params());
        let expected_tx = keccak256(
            (
                SAFE_TX_TYPEHASH,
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
        let mut expected_pre = [0u8; 66];
        if let Some((prefix, rest)) = expected_pre.split_at_mut_checked(2)
            && let Some((dom, tx)) = rest.split_at_mut_checked(32)
        {
            prefix.copy_from_slice(&[0x19, 0x01]);
            dom.copy_from_slice(expected_domain.as_slice());
            tx.copy_from_slice(expected_tx.as_slice());
        }
        let expected_hash = keccak256(expected_pre);

        let mut dh = alloy_primitives::Keccak256::new();
        dh.update(SAFE_DOMAIN_TYPEHASH.as_slice());
        dh.update([0u8; 24]);
        dh.update(chain_id.to_be_bytes());
        dh.update([0u8; 12]);
        dh.update(holder.as_slice());
        let got_domain = dh.finalize();
        assert_eq!(
            got_domain, expected_domain,
            "streaming domain hash mismatch"
        );

        let mut th = alloy_primitives::Keccak256::new();
        th.update(SAFE_TX_TYPEHASH.as_slice());
        th.update([0u8; 12]);
        th.update(to.as_slice());
        th.update([0u8; 32]);
        th.update(keccak256(data).as_slice());
        th.update([0u8; 31]);
        th.update([1u8]);
        th.update([0u8; 32]);
        th.update([0u8; 32]);
        th.update([0u8; 32]);
        th.update([0u8; 32]);
        th.update([0u8; 32]);
        th.update(nonce.to_be_bytes::<32>());
        let got_tx = th.finalize();
        assert_eq!(got_tx, expected_tx, "streaming SafeTx hash mismatch");

        let mut eh = alloy_primitives::Keccak256::new();
        eh.update([0x19, 0x01]);
        eh.update(got_domain.as_slice());
        eh.update(got_tx.as_slice());
        assert_eq!(
            eh.finalize(),
            expected_hash,
            "streaming EIP-712 hash mismatch"
        );
    }

    #[test]
    fn single_alloc_multisend_calldata_matches_sol_call() {
        let calls = [
            MultiSendCall {
                to: Address::repeat_byte(0x11),
                value: U256::ZERO,
                data: Bytes::new(),
            },
            MultiSendCall {
                to: Address::repeat_byte(0x22),
                value: U256::from(1000u64),
                data: Bytes::from_static(&[0xaa, 0xbb, 0xcc]),
            },
            MultiSendCall {
                to: Address::repeat_byte(0x33),
                value: U256::from(7u64),
                data: Bytes::from_static(&[0xdd; 37]),
            },
        ];
        for count in 0..=calls.len() {
            let slice = calls.get(..count).unwrap_or(&[]);
            let got = multisend_calldata(slice);
            let mut packed = Vec::new();
            for call in slice {
                packed.push(0u8);
                packed.extend_from_slice(call.to.as_slice());
                packed.extend_from_slice(&call.value.to_be_bytes::<32>());
                packed.extend_from_slice(&U256::from(call.data.len()).to_be_bytes::<32>());
                packed.extend_from_slice(&call.data);
            }
            let expected = multiSendCall {
                transactions: Bytes::from(packed),
            }
            .abi_encode();
            assert_eq!(
                got.as_ref(),
                expected.as_slice(),
                "multisend_calldata mismatch for count={count}"
            );
        }
    }
}
