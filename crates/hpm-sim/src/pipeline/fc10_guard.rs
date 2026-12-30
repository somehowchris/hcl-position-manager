//! `FC-10`: the executed `HpmPostConditionGuard` call checked against the sealed
//! [`PostConditionCommitment`], the request's expected outputs and its health probes.
#![deny(clippy::arithmetic_side_effects)]

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
use alloy_sol_types::SolCall;
use hashbrown::{HashMap, HashSet};
use hpm_domain::{AssetId, ProtocolArchetype};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, PostConditionCommitment};
use hpm_kernel::{BPS_DENOMINATOR, Rounding, checked_mul_div_u256};
use hpm_registry::ContractRegistry;

use super::execute::extract_selector;
use super::observe::{L0ObservationCache, LazyPreViewSession, ObservedStates};
use super::report::{EconomicsInput, EffectiveOutcome};
use super::request::{
    PostConditionEnforcement, ProtocolHealthProbe, SimulationRequest, TrackedBalanceQuery,
};
use crate::chain_rules::ChainSimulator;
use crate::db::SimStateRead;
use crate::inspector::{CallFrame, CallFrameKind, HpmInspector};

/// Exact canonical Solidity ABI definitions for `contracts/src/HpmPostConditionGuard.sol:114-286`
/// used to verify actual executed guard calldata against `PostConditionCommitment` (`FC-10`).
mod guard_abi {
    use alloy_sol_types::sol;

    sol! {
        struct CodehashCheck {
            address target;
            bytes32 expectedHash;
        }
        struct BeaconCodehashCheck {
            address proxy;
            bytes32 expectedProxyHash;
            bytes4 beaconLookupSelector;
            address expectedBeacon;
            bytes32 expectedBeaconHash;
            bytes32 expectedImplHash;
        }
        struct DiamondFacetCheck {
            address diamond;
            bytes4 selector;
            bytes32 expectedFacetHash;
        }
        struct BalanceFloorCheck {
            address token;
            address account;
            uint256 minPostBal;
        }
        struct MaxSpendCheck {
            address token;
            address account;
            uint256 preBalance;
            uint256 maxSpend;
        }
        struct BalanceDeltaCheck {
            address token;
            address account;
            uint256 preBalance;
            uint256 minIncrease;
            uint256 maxDecrease;
        }
        struct ZeroAllowanceCheck {
            address token;
            address owner;
            address spender;
        }
        struct AaveHealthCheck {
            address pool;
            address account;
            uint256 minHealthFactor;
            uint256 maxTotalDebtBase;
        }
        struct CompoundLiquidityCheck {
            address comptroller;
            address account;
            uint256 minLiquidity;
            uint256 maxShortfall;
        }
        struct DebtTokenCapCheck {
            address debtToken;
            address account;
            uint256 maxDebtBalance;
        }
        struct SnapshotMaxSpendCheck {
            address token;
            address account;
            uint256 maxSpend;
        }
        struct SnapshotBalanceDeltaCheck {
            address token;
            address account;
            uint256 minIncrease;
            uint256 maxDecrease;
        }
        struct PostConditionBundle {
            uint256 deadline;
            CodehashCheck[] codeChecks;
            BeaconCodehashCheck[] beaconChecks;
            DiamondFacetCheck[] diamondChecks;
            BalanceFloorCheck[] balanceFloors;
            MaxSpendCheck[] maxSpends;
            BalanceDeltaCheck[] balanceDeltas;
            ZeroAllowanceCheck[] zeroAllowances;
            AaveHealthCheck[] aaveHealthChecks;
            CompoundLiquidityCheck[] compoundLiquidityChecks;
            DebtTokenCapCheck[] debtTokenCaps;
        }
        struct SnapshotPostConditionBundle {
            uint256 deadline;
            CodehashCheck[] codeChecks;
            BeaconCodehashCheck[] beaconChecks;
            DiamondFacetCheck[] diamondChecks;
            BalanceFloorCheck[] balanceFloors;
            SnapshotMaxSpendCheck[] snapshotMaxSpends;
            SnapshotBalanceDeltaCheck[] snapshotBalanceDeltas;
            ZeroAllowanceCheck[] zeroAllowances;
            AaveHealthCheck[] aaveHealthChecks;
            CompoundLiquidityCheck[] compoundLiquidityChecks;
            DebtTokenCapCheck[] debtTokenCaps;
        }

        function snapshotBalances(address account, address[] calldata tokens) external;
        function assertDeadline(uint256 deadline) external view;
        function assertCodehashes(
            CodehashCheck[] calldata codeChecks,
            BeaconCodehashCheck[] calldata beaconChecks,
            DiamondFacetCheck[] calldata diamondChecks
        ) external view;
        function assertBalanceFloors(BalanceFloorCheck[] calldata checks) external view;
        function assertMaxSpends(MaxSpendCheck[] calldata checks) external view;
        function assertBalanceDeltas(BalanceDeltaCheck[] calldata checks) external view;
        function assertSnapshotMaxSpends(SnapshotMaxSpendCheck[] calldata checks) external view;
        function assertSnapshotBalanceDeltas(SnapshotBalanceDeltaCheck[] calldata checks) external view;
        function assertZeroAllowances(ZeroAllowanceCheck[] calldata checks) external view;
        function assertLendingInvariants(
            AaveHealthCheck[] calldata aaveChecks,
            CompoundLiquidityCheck[] calldata compoundChecks,
            DebtTokenCapCheck[] calldata debtCaps
        ) external view;
        function assertPostConditions(PostConditionBundle calldata bundle) external view;
        function assertSnapshotPostConditions(SnapshotPostConditionBundle calldata bundle) external view;
    }
}

/// Exact 4-byte selector for `HpmPostConditionGuard.assertPostConditions(PostConditionBundle)`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`external_quote` imports it through the `pipeline` re-export; `pub` trips unreachable_pub"
)]
pub(crate) const ASSERT_POST_CONDITIONS_SELECTOR: [u8; 4] =
    guard_abi::assertPostConditionsCall::SELECTOR;

/// Canonical runtime bytecode `keccak256` of the compiled `contracts/src/HpmPostConditionGuard.sol`
/// contract (`FC-10` / `B3`): a re-export of
/// `hpm_execution_ir::guard_artifact::CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH`, the one guard
/// artifact (design §11.5), kept for existing `hpm_sim::` users.
///
/// Used as the default trusted guard bytecode pin whenever `req.registry` pins no non-proxy
/// `ProtocolArchetype::PostConditionGuard` entry at `(chain, pc.guard_address)` (see
/// `resolve_trusted_guard_codehash`), preventing arbitrary bundle-supplied dummy contracts from
/// spoofing post-condition verification.
pub use hpm_execution_ir::guard_artifact::CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH;

/// Upper bound on cumulative decoded array bytes accepted on the zero-allocation ABI fast path
/// (well below `alloy-sol-types`'s 1 GiB decoder memory limit; any larger or malformed payload
/// falls back directly to `SolCall::abi_decode`).
const MAX_FAST_DECODED_BYTES: usize = 256 * 1024 * 1024;

/// Zero-allocation borrowed view over an ABI-encoded array of fixed-size `WORDS`-word tuples.
#[derive(Clone, Copy, Debug)]
struct AbiStaticSlice<'a, const WORDS: usize> {
    data: &'a [u8],
    len: usize,
}

impl<'a, const WORDS: usize> AbiStaticSlice<'a, WORDS> {
    const fn empty() -> Self {
        Self { data: &[], len: 0 }
    }

    const fn len(self) -> usize {
        self.len
    }

    const fn is_empty(self) -> bool {
        self.len == 0
    }

    #[inline]
    fn chunks(self) -> core::slice::ChunksExact<'a, u8> {
        self.data.chunks_exact(WORDS.saturating_mul(32))
    }
}

#[inline]
fn abi_word_address(chunk: &[u8], word_idx: usize) -> Address {
    let start = word_idx.saturating_mul(32).saturating_add(12);
    let end = start.saturating_add(20);
    chunk
        .get(start..end)
        .map_or(Address::ZERO, Address::from_slice)
}

#[inline]
fn abi_word_u256(chunk: &[u8], word_idx: usize) -> U256 {
    let start = word_idx.saturating_mul(32);
    let end = start.saturating_add(32);
    chunk
        .get(start..end)
        .map_or(U256::ZERO, U256::from_be_slice)
}

#[inline]
fn abi_word_address_matches(chunk: &[u8], word_idx: usize, expected: Address) -> bool {
    let start = word_idx.saturating_mul(32).saturating_add(12);
    let end = start.saturating_add(20);
    chunk.get(start..end) == Some(expected.as_slice())
}

#[inline]
fn abi_word_is_zero(chunk: &[u8], word_idx: usize) -> bool {
    let start = word_idx.saturating_mul(32);
    let end = start.saturating_add(32);
    chunk
        .get(start..end)
        .is_some_and(|w| w.iter().all(|&b| b == 0))
}

#[inline]
fn read_abi_usize(buf: &[u8], offset: usize) -> Option<usize> {
    let end = offset.checked_add(32)?;
    let word = buf.get(offset..end)?;
    if word.get(..24)?.iter().any(|&b| b != 0) {
        return None;
    }
    let tail = <[u8; 8]>::try_from(word.get(24..32)?).ok()?;
    usize::try_from(u64::from_be_bytes(tail)).ok()
}

#[inline]
fn read_abi_static_slice<'a, const WORDS: usize>(
    base: &'a [u8],
    head_word_idx: usize,
    total_decoded_bytes: &mut usize,
) -> Option<AbiStaticSlice<'a, WORDS>> {
    let head_off = head_word_idx.checked_mul(32)?;
    let arr_off = read_abi_usize(base, head_off)?;
    let len = read_abi_usize(base, arr_off)?;
    let stride = WORDS.checked_mul(32)?;
    let elem_bytes = len.checked_mul(stride)?;
    let data_start = arr_off.checked_add(32)?;
    let data_end = data_start.checked_add(elem_bytes)?;
    let data = base.get(data_start..data_end)?;
    let next_total = total_decoded_bytes.checked_add(elem_bytes)?;
    if next_total > MAX_FAST_DECODED_BYTES {
        return None;
    }
    *total_decoded_bytes = next_total;
    Some(AbiStaticSlice { data, len })
}

#[cold]
#[inline(never)]
fn fallback_abi_decode_error<C: SolCall>(calldata: &[u8], label: &str) -> String {
    match C::abi_decode(calldata) {
        Err(e) => format!("FC-10: failed to ABI-decode {label}: {e}"),
        Ok(_) => format!("FC-10: failed to ABI-decode {label}: payload exceeds fast-path limit"),
    }
}

#[derive(Clone, Copy, Debug)]
struct DecodedGuardCall<'a> {
    min_output_check_count: u32,
    health_check_count: u32,
    codehash_pin_count: u32,
    deadline: Option<U256>,
    /// Borrowed `BalanceFloorCheck[]` (`token, account, minPostBal`, 3 words each).
    balance_floors: AbiStaticSlice<'a, 3>,
    /// Borrowed `BalanceDeltaCheck[]` (`token, account, preBalance, minIncrease, maxDecrease`, 5 words each).
    balance_deltas: AbiStaticSlice<'a, 5>,
    /// Borrowed `SnapshotMaxSpendCheck[]` (`token, account, maxSpend`, 3 words each).
    snapshot_max_spends: AbiStaticSlice<'a, 3>,
    /// Borrowed `SnapshotBalanceDeltaCheck[]` (`token, account, minIncrease, maxDecrease`, 4 words each).
    snapshot_balance_deltas: AbiStaticSlice<'a, 4>,
    /// Whether this guard call relies on EIP-1153 `snapshotBalances` transient state.
    uses_snapshot: bool,
    /// Borrowed `AaveHealthCheck[]` (`pool, account, minHealthFactor, maxTotalDebtBase`, 4 words each).
    aave_checks: AbiStaticSlice<'a, 4>,
    /// Borrowed `CompoundLiquidityCheck[]` (`comptroller, account, minLiquidity, maxShortfall`, 4 words each).
    compound_checks: AbiStaticSlice<'a, 4>,
}

impl DecodedGuardCall<'_> {
    const fn empty() -> Self {
        Self {
            min_output_check_count: 0,
            health_check_count: 0,
            codehash_pin_count: 0,
            deadline: None,
            balance_floors: AbiStaticSlice::empty(),
            balance_deltas: AbiStaticSlice::empty(),
            snapshot_max_spends: AbiStaticSlice::empty(),
            snapshot_balance_deltas: AbiStaticSlice::empty(),
            uses_snapshot: false,
            aave_checks: AbiStaticSlice::empty(),
            compound_checks: AbiStaticSlice::empty(),
        }
    }
}

fn len_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn parse_assert_postconditions_fast(calldata: &[u8]) -> Option<DecodedGuardCall<'_>> {
    let args = calldata.get(4..)?;
    let bundle_off = read_abi_usize(args, 0)?;
    let base = args.get(bundle_off..)?;
    let deadline = U256::from_be_slice(base.get(..32)?);
    let mut total_bytes = 0usize;
    let code_checks = read_abi_static_slice::<2>(base, 1, &mut total_bytes)?;
    let beacon_checks = read_abi_static_slice::<6>(base, 2, &mut total_bytes)?;
    let diamond_checks = read_abi_static_slice::<3>(base, 3, &mut total_bytes)?;
    let balance_floors = read_abi_static_slice::<3>(base, 4, &mut total_bytes)?;
    let max_spends = read_abi_static_slice::<4>(base, 5, &mut total_bytes)?;
    let balance_deltas = read_abi_static_slice::<5>(base, 6, &mut total_bytes)?;
    let _zero_allowances = read_abi_static_slice::<3>(base, 7, &mut total_bytes)?;
    let aave_checks = read_abi_static_slice::<4>(base, 8, &mut total_bytes)?;
    let compound_checks = read_abi_static_slice::<4>(base, 9, &mut total_bytes)?;
    let debt_caps = read_abi_static_slice::<3>(base, 10, &mut total_bytes)?;
    Some(DecodedGuardCall {
        min_output_check_count: len_u32(balance_floors.len())
            .saturating_add(len_u32(max_spends.len()))
            .saturating_add(len_u32(balance_deltas.len())),
        health_check_count: len_u32(aave_checks.len())
            .saturating_add(len_u32(compound_checks.len()))
            .saturating_add(len_u32(debt_caps.len())),
        codehash_pin_count: len_u32(code_checks.len())
            .saturating_add(len_u32(beacon_checks.len()))
            .saturating_add(len_u32(diamond_checks.len())),
        deadline: Some(deadline),
        balance_floors,
        balance_deltas,
        snapshot_max_spends: AbiStaticSlice::empty(),
        snapshot_balance_deltas: AbiStaticSlice::empty(),
        uses_snapshot: false,
        aave_checks,
        compound_checks,
    })
}

fn decode_assert_postconditions_bundle(calldata: &[u8]) -> Result<DecodedGuardCall<'_>, String> {
    parse_assert_postconditions_fast(calldata).ok_or_else(|| {
        fallback_abi_decode_error::<guard_abi::assertPostConditionsCall>(
            calldata,
            "assertPostConditions",
        )
    })
}

fn parse_assert_snapshot_postconditions_fast(calldata: &[u8]) -> Option<DecodedGuardCall<'_>> {
    let args = calldata.get(4..)?;
    let bundle_off = read_abi_usize(args, 0)?;
    let base = args.get(bundle_off..)?;
    let deadline = U256::from_be_slice(base.get(..32)?);
    let mut total_bytes = 0usize;
    let code_checks = read_abi_static_slice::<2>(base, 1, &mut total_bytes)?;
    let beacon_checks = read_abi_static_slice::<6>(base, 2, &mut total_bytes)?;
    let diamond_checks = read_abi_static_slice::<3>(base, 3, &mut total_bytes)?;
    let balance_floors = read_abi_static_slice::<3>(base, 4, &mut total_bytes)?;
    let snapshot_max_spends = read_abi_static_slice::<3>(base, 5, &mut total_bytes)?;
    let snapshot_balance_deltas = read_abi_static_slice::<4>(base, 6, &mut total_bytes)?;
    let _zero_allowances = read_abi_static_slice::<3>(base, 7, &mut total_bytes)?;
    let aave_checks = read_abi_static_slice::<4>(base, 8, &mut total_bytes)?;
    let compound_checks = read_abi_static_slice::<4>(base, 9, &mut total_bytes)?;
    let debt_caps = read_abi_static_slice::<3>(base, 10, &mut total_bytes)?;
    let uses_snapshot = !snapshot_max_spends.is_empty() || !snapshot_balance_deltas.is_empty();
    Some(DecodedGuardCall {
        min_output_check_count: len_u32(balance_floors.len())
            .saturating_add(len_u32(snapshot_max_spends.len()))
            .saturating_add(len_u32(snapshot_balance_deltas.len())),
        health_check_count: len_u32(aave_checks.len())
            .saturating_add(len_u32(compound_checks.len()))
            .saturating_add(len_u32(debt_caps.len())),
        codehash_pin_count: len_u32(code_checks.len())
            .saturating_add(len_u32(beacon_checks.len()))
            .saturating_add(len_u32(diamond_checks.len())),
        deadline: Some(deadline),
        balance_floors,
        balance_deltas: AbiStaticSlice::empty(),
        snapshot_max_spends,
        snapshot_balance_deltas,
        uses_snapshot,
        aave_checks,
        compound_checks,
    })
}

fn decode_assert_snapshot_postconditions_bundle(
    calldata: &[u8],
) -> Result<DecodedGuardCall<'_>, String> {
    parse_assert_snapshot_postconditions_fast(calldata).ok_or_else(|| {
        fallback_abi_decode_error::<guard_abi::assertSnapshotPostConditionsCall>(
            calldata,
            "assertSnapshotPostConditions",
        )
    })
}

fn decode_single_array_guard<'a, C: SolCall, const WORDS: usize>(
    calldata: &'a [u8],
    label: &str,
) -> Result<AbiStaticSlice<'a, WORDS>, String> {
    let mut total_bytes = 0usize;
    calldata
        .get(4..)
        .and_then(|args| read_abi_static_slice::<WORDS>(args, 0, &mut total_bytes))
        .ok_or_else(|| fallback_abi_decode_error::<C>(calldata, label))
}

fn decode_modular_balance_guard<'a>(
    sel: [u8; 4],
    calldata: &'a [u8],
    decoded: &mut DecodedGuardCall<'a>,
) -> Result<bool, String> {
    if sel == guard_abi::assertBalanceFloorsCall::SELECTOR {
        let checks = decode_single_array_guard::<guard_abi::assertBalanceFloorsCall, 3>(
            calldata,
            "assertBalanceFloors",
        )?;
        decoded.min_output_check_count = len_u32(checks.len());
        decoded.balance_floors = checks;
        return Ok(true);
    }
    if sel == guard_abi::assertMaxSpendsCall::SELECTOR {
        let checks = decode_single_array_guard::<guard_abi::assertMaxSpendsCall, 4>(
            calldata,
            "assertMaxSpends",
        )?;
        decoded.min_output_check_count = len_u32(checks.len());
        return Ok(true);
    }
    if sel == guard_abi::assertBalanceDeltasCall::SELECTOR {
        let checks = decode_single_array_guard::<guard_abi::assertBalanceDeltasCall, 5>(
            calldata,
            "assertBalanceDeltas",
        )?;
        decoded.min_output_check_count = len_u32(checks.len());
        decoded.balance_deltas = checks;
        return Ok(true);
    }
    if sel == guard_abi::assertSnapshotMaxSpendsCall::SELECTOR {
        let checks = decode_single_array_guard::<guard_abi::assertSnapshotMaxSpendsCall, 3>(
            calldata,
            "assertSnapshotMaxSpends",
        )?;
        decoded.min_output_check_count = len_u32(checks.len());
        decoded.uses_snapshot = !checks.is_empty();
        decoded.snapshot_max_spends = checks;
        return Ok(true);
    }
    if sel == guard_abi::assertSnapshotBalanceDeltasCall::SELECTOR {
        let checks = decode_single_array_guard::<guard_abi::assertSnapshotBalanceDeltasCall, 4>(
            calldata,
            "assertSnapshotBalanceDeltas",
        )?;
        decoded.min_output_check_count = len_u32(checks.len());
        decoded.uses_snapshot = !checks.is_empty();
        decoded.snapshot_balance_deltas = checks;
        return Ok(true);
    }
    Ok(false)
}

fn decode_guard_calldata(calldata: &[u8]) -> Result<DecodedGuardCall<'_>, String> {
    let sel = extract_selector(calldata)
        .ok_or_else(|| "FC-10: guard calldata shorter than 4-byte selector".to_owned())?;
    if sel == guard_abi::assertPostConditionsCall::SELECTOR {
        return decode_assert_postconditions_bundle(calldata);
    }
    if sel == guard_abi::assertSnapshotPostConditionsCall::SELECTOR {
        return decode_assert_snapshot_postconditions_bundle(calldata);
    }
    let mut decoded = DecodedGuardCall::empty();
    if decode_modular_balance_guard(sel, calldata, &mut decoded)? {
        return Ok(decoded);
    }
    if sel == guard_abi::assertLendingInvariantsCall::SELECTOR {
        let parsed = calldata.get(4..).and_then(|args| {
            let mut total_bytes = 0usize;
            let aave = read_abi_static_slice::<4>(args, 0, &mut total_bytes)?;
            let compound = read_abi_static_slice::<4>(args, 1, &mut total_bytes)?;
            let debt = read_abi_static_slice::<3>(args, 2, &mut total_bytes)?;
            Some((aave, compound, debt))
        });
        let (aave, compound, debt) = parsed.ok_or_else(|| {
            fallback_abi_decode_error::<guard_abi::assertLendingInvariantsCall>(
                calldata,
                "assertLendingInvariants",
            )
        })?;
        decoded.health_check_count = len_u32(aave.len())
            .saturating_add(len_u32(compound.len()))
            .saturating_add(len_u32(debt.len()));
        decoded.aave_checks = aave;
        decoded.compound_checks = compound;
        return Ok(decoded);
    }
    if sel == guard_abi::assertCodehashesCall::SELECTOR {
        let parsed = calldata.get(4..).and_then(|args| {
            let mut total_bytes = 0usize;
            let code = read_abi_static_slice::<2>(args, 0, &mut total_bytes)?;
            let beacon = read_abi_static_slice::<6>(args, 1, &mut total_bytes)?;
            let diamond = read_abi_static_slice::<3>(args, 2, &mut total_bytes)?;
            Some((code, beacon, diamond))
        });
        let (code, beacon, diamond) = parsed.ok_or_else(|| {
            fallback_abi_decode_error::<guard_abi::assertCodehashesCall>(
                calldata,
                "assertCodehashes",
            )
        })?;
        decoded.codehash_pin_count = len_u32(code.len())
            .saturating_add(len_u32(beacon.len()))
            .saturating_add(len_u32(diamond.len()));
        return Ok(decoded);
    }
    if sel == guard_abi::assertDeadlineCall::SELECTOR {
        let deadline = calldata
            .get(4..36)
            .map(U256::from_be_slice)
            .ok_or_else(|| {
                fallback_abi_decode_error::<guard_abi::assertDeadlineCall>(
                    calldata,
                    "assertDeadline",
                )
            })?;
        decoded.deadline = Some(deadline);
        return Ok(decoded);
    }
    if sel == guard_abi::assertZeroAllowancesCall::SELECTOR {
        let _checks = decode_single_array_guard::<guard_abi::assertZeroAllowancesCall, 3>(
            calldata,
            "assertZeroAllowances",
        )?;
        return Ok(decoded);
    }

    Err(format!(
        "FC-10: executed guard selector 0x{} is not an allowlisted HpmPostConditionGuard entrypoint",
        hex::encode(sel)
    ))
}

fn parse_snapshot_balances_fast(calldata: &[u8]) -> Option<(Address, AbiStaticSlice<'_, 1>)> {
    let args = calldata.get(4..)?;
    let account = Address::from_slice(args.get(12..32)?);
    let mut total_bytes = 0usize;
    let tokens = read_abi_static_slice::<1>(args, 1, &mut total_bytes)?;
    Some((account, tokens))
}

const fn asset_to_guard_token_address(asset: AssetId) -> Address {
    match asset.kind {
        hpm_domain::AssetKind::Native => Address::ZERO,
        hpm_domain::AssetKind::Erc20(address) => address,
    }
}

/// Collects every `(token, account)` pair snapshotted by a committed batch-start
/// `snapshotBalances(account, tokens)` frame preceding `guard_pos` from the same `caller`
/// targeting canonical `pc.guard_address` (`DD-19`).
fn collect_valid_preceding_snapshots(
    call_frames: &[CallFrame],
    guard_pos: usize,
    guard_frame: &CallFrame,
    guard_address: Address,
    trusted_guard_hash: B256,
) -> HashSet<(Address, Address)> {
    let mut valid_snapshots = HashSet::new();
    let Some(preceding) = call_frames.get(..guard_pos) else {
        return valid_snapshots;
    };
    // Single O(F) forward pass: `max_mutated_depth` tracks the maximum depth of any committed
    // non-guard state-changing frame seen strictly earlier in `preceding`. An earlier mutating
    // frame has `earlier.depth >= frame.depth` iff `max_mutated_depth >= Some(frame.depth)`
    // (enclosing ancestors at strictly lower depth remain permitted).
    let mut max_mutated_depth: Option<u32> = None;
    for frame in preceding {
        let is_matching_snapshot = frame.committed
            && frame.kind == CallFrameKind::Call
            && frame.target == guard_address
            && frame.bytecode_address == guard_address
            && frame.codehash == trusted_guard_hash
            && frame.caller == guard_frame.caller
            && extract_selector(frame.input.as_ref())
                == Some(guard_abi::snapshotBalancesCall::SELECTOR);
        if is_matching_snapshot {
            let mutated_before = max_mutated_depth.is_some_and(|max_d| max_d >= frame.depth);
            if let Some((account, tokens)) = parse_snapshot_balances_fast(frame.input.as_ref()) {
                for chunk in tokens.chunks() {
                    let token = abi_word_address(chunk, 0);
                    if mutated_before {
                        valid_snapshots.remove(&(token, account));
                    } else {
                        valid_snapshots.insert((token, account));
                    }
                }
            } else if let Ok(call) =
                guard_abi::snapshotBalancesCall::abi_decode(frame.input.as_ref())
            {
                if mutated_before {
                    for token in call.tokens {
                        valid_snapshots.remove(&(token, call.account));
                    }
                } else {
                    for token in call.tokens {
                        valid_snapshots.insert((token, call.account));
                    }
                }
            }
        }
        if frame.committed && frame.target != guard_address && !frame.kind.is_read_only() {
            max_mutated_depth =
                Some(max_mutated_depth.map_or(frame.depth, |prev| prev.max(frame.depth)));
        }
    }
    valid_snapshots
}

fn verify_guard_frame_calldata(
    guard_pos: usize,
    guard_frame: &CallFrame,
    trusted_guard_hash: B256,
    input: &EconomicsInput<'_>,
    pre_views: &mut LazyPreViewSession<'_>,
    pc: &PostConditionCommitment,
    failures: &mut Vec<String>,
) {
    let bundle = input.bundle;
    let req = input.req;
    // 1. Cryptographically verify executed guard calldata matches `pc.checks_digest` using the
    //    canonical `PostConditionCommitment::compute_checks_digest` shared with `hpm-lowering`.
    let observed_digest =
        PostConditionCommitment::compute_checks_digest(guard_frame.input.as_ref());
    if observed_digest != pc.checks_digest {
        failures.push(format!(
            "FC-10: executed guard calldata digest {observed_digest} != sealed checks_digest {}",
            pc.checks_digest
        ));
    }

    // 2. For Multicall3 payloads, confirm the executed guard frame bytes equal the sealed terminal call.
    if let LoweredPayload::Multicall3 { calls } = &bundle.payload
        && calls
            .last()
            .is_none_or(|c| c.call_data.as_ref() != guard_frame.input.as_ref())
    {
        failures.push(
            "FC-10: executed guard frame calldata diverges from sealed Multicall3 terminal call_data"
                .to_owned(),
        );
    }

    // 3. Decode actual HpmPostConditionGuard selector & arguments and reconcile exact check counts.
    let decoded = match decode_guard_calldata(guard_frame.input.as_ref()) {
        Ok(d) => d,
        Err(msg) => {
            failures.push(msg);
            return;
        }
    };
    let counts_match = decoded.min_output_check_count == pc.min_output_check_count
        && decoded.health_check_count == pc.health_check_count
        && decoded.codehash_pin_count == pc.codehash_pin_count;
    if !counts_match {
        failures.push(format!(
            "FC-10: executed guard check counts (output={}, health={}, codehash={}) != sealed commitment ({}, {}, {})",
            decoded.min_output_check_count,
            decoded.health_check_count,
            decoded.codehash_pin_count,
            pc.min_output_check_count,
            pc.health_check_count,
            pc.codehash_pin_count
        ));
    }
    if let Some(dl) = decoded.deadline
        && dl > U256::from(bundle.expires_at_unix_secs)
    {
        failures.push(format!(
            "FC-10: executed guard deadline {dl} exceeds bundle expiry {}",
            bundle.expires_at_unix_secs
        ));
    }

    // 3b. When the terminal guard uses EIP-1153 snapshot checks (`DD-19`), verify a committed
    //     batch-start `snapshotBalances` frame from the same caller captured every checked pair.
    let valid_snapshots = if decoded.uses_snapshot {
        let snaps = collect_valid_preceding_snapshots(
            &input.executed.call_frames,
            guard_pos,
            guard_frame,
            pc.guard_address,
            trusted_guard_hash,
        );
        for chunk in decoded.snapshot_max_spends.chunks() {
            let token = abi_word_address(chunk, 0);
            let account = abi_word_address(chunk, 1);
            if !snaps.contains(&(token, account)) {
                failures.push(format!(
                    "FC-10: SnapshotMaxSpendCheck for (token={token}, account={account}) lacks a valid preceding batch-start snapshotBalances frame from {}",
                    guard_frame.caller
                ));
            }
        }
        for chunk in decoded.snapshot_balance_deltas.chunks() {
            let token = abi_word_address(chunk, 0);
            let account = abi_word_address(chunk, 1);
            if !snaps.contains(&(token, account)) {
                failures.push(format!(
                    "FC-10: SnapshotBalanceDeltaCheck for (token={token}, account={account}) lacks a valid preceding batch-start snapshotBalances frame from {}",
                    guard_frame.caller
                ));
            }
        }
        snaps
    } else {
        HashSet::new()
    };

    // 4. Reconcile executed guard assertions against required expected outputs (using actual
    //    pre-state balances!) & live lending probes (`FC-10` / `B3`).
    verify_guard_coverage(
        &decoded,
        &valid_snapshots,
        req,
        input.chain_sim,
        pre_views,
        input.observed,
        input.l0_cache,
        failures,
    );
}

fn lookup_pre_execution_balance(
    chain_sim: &ChainSimulator,
    block_hash: B256,
    pre_views: &mut LazyPreViewSession<'_>,
    observed: &ObservedStates,
    l0_cache: Option<&L0ObservationCache>,
    account: Address,
    asset: AssetId,
) -> Result<U256, String> {
    match asset.kind {
        hpm_domain::AssetKind::Native => {
            if let Some(&bal) = observed.pre.eth.get(&account) {
                return Ok(bal);
            }
            if let Some(cache) = l0_cache
                && let Some(cached) = cache.get_native_eth(block_hash, account)
            {
                return Ok(cached);
            }
            let bal = pre_views
                .backend()
                .basic_account(account)
                .map(|opt| opt.map_or(U256::ZERO, |info| info.balance))
                .map_err(|e| {
                    format!("pre-state native balance lookup failed for {account}: {e}")
                })?;
            if let Some(cache) = l0_cache {
                cache.insert_native_eth(block_hash, account, bal);
            }
            Ok(bal)
        }
        hpm_domain::AssetKind::Erc20(token) => {
            let query = TrackedBalanceQuery { account, token };
            if let Some(&bal) = observed.pre.erc20.get(&query) {
                return Ok(bal);
            }
            pre_views
                .observe_pre_erc20_balance(chain_sim, block_hash, query, l0_cache)
                .map_err(|e| {
                    format!("pre-state ERC-20 balanceOf failed for ({account}, {token}): {e}")
                })
        }
    }
}

/// Fast-path cutoff for `FC-10` guard coverage checks: small bundles (`<= 8` expected outputs /
/// health probes or decoded checks) use zero-allocation linear scans; larger multi-leg batches
/// pre-index checks in `O(C)` for `O(E + C)` (or `O((E + C) log K)` for multi-delta Pareto
/// frontiers) verification.
const FC10_INDEX_THRESHOLD: usize = 8;

/// Compact `entries` in-place to its exact Pareto-optimal suffix-maximum frontier:
/// strictly increasing `baseline`, strictly decreasing `bound`.
///
/// For any `pre_balance`, `max { bound : (b, bound) in entries, b >= pre_balance }` equals the
/// `bound` of the first element with `b >= pre_balance` in the compacted frontier.
fn compact_pareto_frontier_in_place(entries: &mut Vec<(U256, U256)>) {
    entries.sort_unstable();
    let len = entries.len();
    if len <= 1 {
        return;
    }
    let mut write = len;
    let mut running_max_bound = U256::ZERO;
    let mut has_max = false;
    for read in (0..len).rev() {
        let Some(&(baseline, bound)) = entries.get(read) else {
            break;
        };
        if !has_max || bound > running_max_bound {
            write = write.saturating_sub(1);
            if let Some(slot) = entries.get_mut(write) {
                *slot = (baseline, bound);
            }
            running_max_bound = bound;
            has_max = true;
        }
    }
    if write > 0 {
        entries.copy_within(write..len, 0);
        entries.truncate(len.saturating_sub(write));
    }
}

#[inline]
fn frontier_covers(slice: &[(U256, U256)], pre_balance: U256, required_post: U256) -> bool {
    if slice.len() == 1 {
        return slice
            .first()
            .is_some_and(|&(b, m)| b >= pre_balance && m >= required_post);
    }
    let pos = slice.partition_point(|&(b, _)| b < pre_balance);
    slice
        .get(pos)
        .is_some_and(|&(_, max_bound)| max_bound >= required_post)
}

/// Pre-indexed `(token, account)` delta coverage index backed by Pareto-optimal suffix-maximum
/// frontiers queried in `O(1)` (single-delta pairs) or `O(log K)` (`partition_point` on multi-delta
/// pairs), eliminating worst-case `O(E * C)` linked-list walks on same-pair delta chains.
enum DeltaIndex {
    Empty,
    SingleKey {
        key: (Address, Address),
        frontier: Vec<(U256, U256)>,
    },
    MultiKey {
        buckets: HashMap<(Address, Address), (usize, usize)>,
        frontier: Vec<(U256, U256)>,
    },
}

impl DeltaIndex {
    fn build(balance_deltas: AbiStaticSlice<'_, 5>) -> Self {
        let mut valid_count = 0usize;
        let mut first_key: Option<(Address, Address)> = None;
        let mut all_same_key = true;

        for chunk in balance_deltas.chunks() {
            if !abi_word_is_zero(chunk, 4) || abi_word_is_zero(chunk, 3) {
                continue;
            }
            let baseline = abi_word_u256(chunk, 2);
            let min_inc = abi_word_u256(chunk, 3);
            if baseline.checked_add(min_inc).is_none() {
                continue;
            }
            let key = (abi_word_address(chunk, 0), abi_word_address(chunk, 1));
            match first_key {
                None => {
                    first_key = Some(key);
                    valid_count = valid_count.saturating_add(1);
                }
                Some(prev) if prev != key => {
                    all_same_key = false;
                    break;
                }
                Some(_) => {
                    valid_count = valid_count.saturating_add(1);
                }
            }
        }

        let Some(single_key) = first_key else {
            return Self::Empty;
        };

        if all_same_key {
            let mut frontier = Vec::with_capacity(valid_count);
            for chunk in balance_deltas.chunks() {
                if !abi_word_is_zero(chunk, 4) || abi_word_is_zero(chunk, 3) {
                    continue;
                }
                let baseline = abi_word_u256(chunk, 2);
                let min_inc = abi_word_u256(chunk, 3);
                if let Some(bound) = baseline.checked_add(min_inc) {
                    frontier.push((baseline, bound));
                }
            }
            compact_pareto_frontier_in_place(&mut frontier);
            return Self::SingleKey {
                key: single_key,
                frontier,
            };
        }

        Self::build_multi_key(balance_deltas)
    }

    fn build_multi_key(balance_deltas: AbiStaticSlice<'_, 5>) -> Self {
        let total_deltas = balance_deltas.len();
        let mut buckets: HashMap<(Address, Address), (usize, usize)> =
            HashMap::with_capacity(total_deltas);
        let mut frontier: Vec<(U256, U256)> = Vec::with_capacity(total_deltas);
        let mut group_keys: Vec<(Address, Address)> = Vec::new();
        let mut overflow: Vec<(usize, U256, U256)> = Vec::new();

        for chunk in balance_deltas.chunks() {
            if !abi_word_is_zero(chunk, 4) || abi_word_is_zero(chunk, 3) {
                continue;
            }
            let baseline = abi_word_u256(chunk, 2);
            let min_inc = abi_word_u256(chunk, 3);
            let Some(bound) = baseline.checked_add(min_inc) else {
                continue;
            };
            let key = (abi_word_address(chunk, 0), abi_word_address(chunk, 1));
            match buckets.entry(key) {
                hashbrown::hash_map::Entry::Vacant(vacant) => {
                    let pos = frontier.len();
                    frontier.push((baseline, bound));
                    vacant.insert((pos, 1));
                }
                hashbrown::hash_map::Entry::Occupied(mut occupied) => {
                    let (idx, len) = *occupied.get();
                    if len == 1 {
                        if let Some(slot) = frontier.get_mut(idx) {
                            let (first_b, first_m) = *slot;
                            if baseline >= first_b && bound >= first_m {
                                *slot = (baseline, bound);
                            } else if first_b >= baseline && first_m >= bound {
                                // Strictly dominated by the existing single entry.
                            } else {
                                if overflow.is_empty() {
                                    overflow.reserve(
                                        total_deltas
                                            .saturating_sub(frontier.len())
                                            .saturating_add(2),
                                    );
                                }
                                let gid = group_keys.len();
                                group_keys.push(key);
                                overflow.push((gid, first_b, first_m));
                                overflow.push((gid, baseline, bound));
                                *occupied.get_mut() = (gid, 0);
                            }
                        }
                    } else {
                        overflow.push((idx, baseline, bound));
                    }
                }
            }
        }

        if !overflow.is_empty() {
            Self::finalize_multi_key_overflow(
                &mut buckets,
                &mut frontier,
                &group_keys,
                &mut overflow,
            );
        }

        Self::MultiKey { buckets, frontier }
    }

    fn finalize_multi_key_overflow(
        buckets: &mut HashMap<(Address, Address), (usize, usize)>,
        frontier: &mut Vec<(U256, U256)>,
        group_keys: &[(Address, Address)],
        overflow: &mut [(usize, U256, U256)],
    ) {
        // Sort by `(gid, baseline, bound)` ascending so each multi-delta key forms a contiguous
        // run with equal baselines ordered ascending by `bound`.
        overflow.sort_unstable();
        let mut end = overflow.len();
        while end > 0 {
            let Some(&(gid, _, _)) = overflow.get(end.saturating_sub(1)) else {
                break;
            };
            let mut start_run = end.saturating_sub(1);
            while start_run > 0 {
                if overflow
                    .get(start_run.saturating_sub(1))
                    .is_some_and(|&(g, _, _)| g == gid)
                {
                    start_run = start_run.saturating_sub(1);
                } else {
                    break;
                }
            }
            let f_start = frontier.len();
            let mut running_max_bound = U256::ZERO;
            let mut has_max = false;
            if let Some(run) = overflow.get(start_run..end) {
                for &(_, baseline, bound) in run.iter().rev() {
                    if !has_max || bound > running_max_bound {
                        frontier.push((baseline, bound));
                        running_max_bound = bound;
                        has_max = true;
                    }
                }
            }
            let f_len = frontier.len().saturating_sub(f_start);
            if let Some(slice) = frontier.get_mut(f_start..) {
                slice.reverse();
            }
            if let Some(&key) = group_keys.get(gid) {
                buckets.insert(key, (f_start, f_len));
            }
            end = start_run;
        }
    }

    #[inline]
    fn covers(
        &self,
        token_addr: Address,
        recipient: Address,
        pre_balance: U256,
        required_post: U256,
    ) -> bool {
        match self {
            Self::Empty => false,
            Self::SingleKey { key, frontier } => {
                *key == (token_addr, recipient)
                    && frontier_covers(frontier, pre_balance, required_post)
            }
            Self::MultiKey { buckets, frontier } => {
                let Some(&(start, len)) = buckets.get(&(token_addr, recipient)) else {
                    return false;
                };
                let end = start.saturating_add(len);
                let Some(slice) = frontier.get(start..end) else {
                    return false;
                };
                frontier_covers(slice, pre_balance, required_post)
            }
        }
    }
}

/// Pre-indexed view over [`DecodedGuardCall`] output checks for `O(1)` / `O(log K)` coverage
/// queries when both `expected_outputs` and the corresponding guard check slice exceed
/// [`FC10_INDEX_THRESHOLD`].
struct GuardOutputIndex {
    max_floor: Option<HashMap<(Address, Address), U256>>,
    deltas: Option<DeltaIndex>,
    max_snap_inc: Option<HashMap<(Address, Address), U256>>,
}

impl GuardOutputIndex {
    fn build(decoded: &DecodedGuardCall<'_>, expected_count: usize) -> Self {
        let max_floor = (expected_count > FC10_INDEX_THRESHOLD
            && decoded.balance_floors.len() > FC10_INDEX_THRESHOLD)
            .then(|| {
                let mut map: HashMap<(Address, Address), U256> =
                    HashMap::with_capacity(decoded.balance_floors.len());
                for chunk in decoded.balance_floors.chunks() {
                    if !abi_word_is_zero(chunk, 2) {
                        let tok = abi_word_address(chunk, 0);
                        let acct = abi_word_address(chunk, 1);
                        let min_bal = abi_word_u256(chunk, 2);
                        map.entry((tok, acct))
                            .and_modify(|prev| {
                                if min_bal > *prev {
                                    *prev = min_bal;
                                }
                            })
                            .or_insert(min_bal);
                    }
                }
                map
            });

        let deltas = (expected_count > FC10_INDEX_THRESHOLD
            && decoded.balance_deltas.len() > FC10_INDEX_THRESHOLD)
            .then(|| DeltaIndex::build(decoded.balance_deltas));

        let max_snap_inc = (expected_count > FC10_INDEX_THRESHOLD
            && decoded.snapshot_balance_deltas.len() > FC10_INDEX_THRESHOLD)
            .then(|| {
                let mut map: HashMap<(Address, Address), U256> =
                    HashMap::with_capacity(decoded.snapshot_balance_deltas.len());
                for chunk in decoded.snapshot_balance_deltas.chunks() {
                    if abi_word_is_zero(chunk, 3) && !abi_word_is_zero(chunk, 2) {
                        let tok = abi_word_address(chunk, 0);
                        let acct = abi_word_address(chunk, 1);
                        let min_inc = abi_word_u256(chunk, 2);
                        map.entry((tok, acct))
                            .and_modify(|prev| {
                                if min_inc > *prev {
                                    *prev = min_inc;
                                }
                            })
                            .or_insert(min_inc);
                    }
                }
                map
            });

        Self {
            max_floor,
            deltas,
            max_snap_inc,
        }
    }

    fn floor_covers(
        &self,
        decoded: &DecodedGuardCall<'_>,
        token_addr: Address,
        recipient: Address,
        required_post: U256,
    ) -> bool {
        self.max_floor.as_ref().map_or_else(
            || {
                decoded.balance_floors.chunks().any(|chunk| {
                    abi_word_address_matches(chunk, 0, token_addr)
                        && abi_word_address_matches(chunk, 1, recipient)
                        && !abi_word_is_zero(chunk, 2)
                        && abi_word_u256(chunk, 2) >= required_post
                })
            },
            |map| {
                map.get(&(token_addr, recipient))
                    .is_some_and(|&max_bal| max_bal >= required_post)
            },
        )
    }

    fn delta_covers(
        &self,
        decoded: &DecodedGuardCall<'_>,
        token_addr: Address,
        recipient: Address,
        pre_balance: U256,
        required_post: U256,
    ) -> bool {
        self.deltas.as_ref().map_or_else(
            || {
                decoded.balance_deltas.chunks().any(|chunk| {
                    if !abi_word_address_matches(chunk, 0, token_addr)
                        || !abi_word_address_matches(chunk, 1, recipient)
                        || !abi_word_is_zero(chunk, 4)
                        || abi_word_is_zero(chunk, 3)
                    {
                        return false;
                    }
                    let baseline = abi_word_u256(chunk, 2);
                    let min_inc = abi_word_u256(chunk, 3);
                    baseline >= pre_balance
                        && baseline
                            .checked_add(min_inc)
                            .is_some_and(|bound| bound >= required_post)
                })
            },
            |delta_idx| delta_idx.covers(token_addr, recipient, pre_balance, required_post),
        )
    }

    fn snapshot_delta_covers(
        &self,
        decoded: &DecodedGuardCall<'_>,
        valid_snapshots: &HashSet<(Address, Address)>,
        token_addr: Address,
        recipient: Address,
        min_gain: U256,
    ) -> bool {
        if !valid_snapshots.contains(&(token_addr, recipient)) {
            return false;
        }
        self.max_snap_inc.as_ref().map_or_else(
            || {
                decoded.snapshot_balance_deltas.chunks().any(|chunk| {
                    abi_word_address_matches(chunk, 0, token_addr)
                        && abi_word_address_matches(chunk, 1, recipient)
                        && abi_word_is_zero(chunk, 3)
                        && !abi_word_is_zero(chunk, 2)
                        && abi_word_u256(chunk, 2) >= min_gain
                })
            },
            |map| {
                map.get(&(token_addr, recipient))
                    .is_some_and(|&max_inc| max_inc >= min_gain)
            },
        )
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal FC-10 helper reconciling expected outputs and health probes against decoded guard calls"
)]
fn verify_guard_coverage(
    decoded: &DecodedGuardCall<'_>,
    valid_snapshots: &HashSet<(Address, Address)>,
    req: &SimulationRequest<'_>,
    chain_sim: &ChainSimulator,
    pre_views: &mut LazyPreViewSession<'_>,
    observed: &ObservedStates,
    l0_cache: Option<&L0ObservationCache>,
    failures: &mut Vec<String>,
) {
    let block_hash = req.header.block_hash;
    let slip_num_u128 =
        u128::from(BPS_DENOMINATOR.saturating_sub(req.mandate.max_slippage_bps.raw()));
    let bps_den_u128 = u128::from(BPS_DENOMINATOR);
    let output_index = GuardOutputIndex::build(decoded, req.expected_outputs.len());
    for exp in &req.expected_outputs {
        let token_addr = asset_to_guard_token_address(exp.asset);
        let min_gain = exp
            .expected_output
            .checked_mul(slip_num_u128)
            .and_then(|prod| prod.checked_div(bps_den_u128))
            .map_or_else(
                || {
                    checked_mul_div_u256(
                        *U256::from(exp.expected_output).as_limbs(),
                        *U256::from(slip_num_u128).as_limbs(),
                        *U256::from(bps_den_u128).as_limbs(),
                        Rounding::Down,
                    )
                    .map_or(U256::MAX, U256::from_limbs)
                },
                U256::from,
            );
        let pre_balance = match lookup_pre_execution_balance(
            chain_sim,
            block_hash,
            pre_views,
            observed,
            l0_cache,
            exp.recipient,
            exp.asset,
        ) {
            Ok(bal) => bal,
            Err(err) => {
                failures.push(format!("FC-10: {err}"));
                continue;
            }
        };
        let Some(required_post) = pre_balance.checked_add(min_gain) else {
            failures.push(format!(
                "FC-10: pre_balance + min_gain overflows U256 for asset {} on recipient {}",
                exp.asset, exp.recipient
            ));
            continue;
        };
        let covered = output_index.floor_covers(decoded, token_addr, exp.recipient, required_post)
            || output_index.delta_covers(
                decoded,
                token_addr,
                exp.recipient,
                pre_balance,
                required_post,
            )
            || output_index.snapshot_delta_covers(
                decoded,
                valid_snapshots,
                token_addr,
                exp.recipient,
                min_gain,
            );
        if !covered {
            failures.push(format!(
                "FC-10: executed guard does not enforce non-vacuous post-balance >= {required_post} (pre={pre_balance}, min_gain={min_gain}) for asset {} on recipient {}",
                exp.asset, exp.recipient
            ));
        }
    }
    verify_guard_health_coverage(decoded, req, failures);
}

fn verify_guard_health_coverage(
    decoded: &DecodedGuardCall<'_>,
    req: &SimulationRequest<'_>,
    failures: &mut Vec<String>,
) {
    let final_floor_bps = req
        .mandate
        .health
        .target_bps()
        .saturating_sub(req.mandate.health.tolerance_bps())
        .max(req.mandate.health.intermediate_floor_bps());
    let required_hf_wad =
        U256::from(final_floor_bps).saturating_mul(U256::from(100_000_000_000_000u64));

    let probe_count = req.health_probes.len();
    let max_aave_hf = (probe_count > FC10_INDEX_THRESHOLD
        && decoded.aave_checks.len() > FC10_INDEX_THRESHOLD)
        .then(|| {
            let mut map: HashMap<(Address, Address), U256> =
                HashMap::with_capacity(decoded.aave_checks.len());
            for chunk in decoded.aave_checks.chunks() {
                let pool = abi_word_address(chunk, 0);
                let account = abi_word_address(chunk, 1);
                let min_hf = abi_word_u256(chunk, 2);
                map.entry((pool, account))
                    .and_modify(|prev| {
                        if min_hf > *prev {
                            *prev = min_hf;
                        }
                    })
                    .or_insert(min_hf);
            }
            map
        });
    let valid_compound = (probe_count > FC10_INDEX_THRESHOLD
        && decoded.compound_checks.len() > FC10_INDEX_THRESHOLD)
        .then(|| {
            let mut set: HashSet<(Address, Address)> =
                HashSet::with_capacity(decoded.compound_checks.len());
            for chunk in decoded.compound_checks.chunks() {
                if abi_word_is_zero(chunk, 3) {
                    set.insert((abi_word_address(chunk, 0), abi_word_address(chunk, 1)));
                }
            }
            set
        });

    for probe in &req.health_probes {
        match probe {
            ProtocolHealthProbe::AaveV3 { pool, account, .. } => {
                let covered = max_aave_hf.as_ref().map_or_else(
                    || {
                        decoded.aave_checks.chunks().any(|chunk| {
                            abi_word_address_matches(chunk, 0, *pool)
                                && abi_word_address_matches(chunk, 1, *account)
                                && abi_word_u256(chunk, 2) >= required_hf_wad
                        })
                    },
                    |map| {
                        map.get(&(*pool, *account))
                            .is_some_and(|&min_hf| min_hf >= required_hf_wad)
                    },
                );
                if !covered {
                    failures.push(format!(
                        "FC-10: executed guard lacks AaveHealthCheck for pool {pool} account {account} with minHealthFactor >= {required_hf_wad} ({final_floor_bps} bps)"
                    ));
                }
            }
            ProtocolHealthProbe::CompoundV2 {
                comptroller,
                account,
                ..
            } => {
                let covered = valid_compound.as_ref().map_or_else(
                    || {
                        decoded.compound_checks.chunks().any(|chunk| {
                            abi_word_address_matches(chunk, 0, *comptroller)
                                && abi_word_address_matches(chunk, 1, *account)
                                && abi_word_is_zero(chunk, 3)
                        })
                    },
                    |set| set.contains(&(*comptroller, *account)),
                );
                if !covered {
                    failures.push(format!(
                        "FC-10: executed guard lacks CompoundLiquidityCheck (maxShortfall == 0) for comptroller {comptroller} account {account}"
                    ));
                }
            }
        }
    }
}

fn verify_postcondition_terminal_index(
    bundle: &LoweredBundle,
    pc: &PostConditionCommitment,
) -> Option<String> {
    const WEIROLL_EXTENDED_FLAG: u8 = 0x40;
    const WEIROLL_CALLTYPE_MASK: u8 = 0x03;
    const WEIROLL_STATICCALL_FLAG: u8 = 0x02;

    let guard_idx = usize::try_from(pc.mandatory_guard_call_index).unwrap_or(usize::MAX);
    match &bundle.payload {
        LoweredPayload::Multicall3 { calls } => {
            let is_terminal = !calls.is_empty() && guard_idx.checked_add(1) == Some(calls.len());
            let last_targets_guard = calls
                .last()
                .is_some_and(|c| c.target == pc.guard_address && !c.allow_failure);
            if !is_terminal || !last_targets_guard {
                return Some(format!(
                    "FC-10: Multicall3 mandatory_guard_call_index {} must be the terminal non-allowFailure call targeting guard {} (calls.len() = {})",
                    pc.mandatory_guard_call_index,
                    pc.guard_address,
                    calls.len()
                ));
            }
        }
        LoweredPayload::Weiroll { commands, .. } | LoweredPayload::Makina { commands, .. } => {
            let Some(cmd) = commands.get(guard_idx) else {
                return Some(format!(
                    "FC-10: Weiroll/Makina mandatory_guard_call_index {} out of bounds (commands.len() = {})",
                    pc.mandatory_guard_call_index,
                    commands.len()
                ));
            };
            let flags = cmd.as_slice().get(4).copied().unwrap_or(0);
            let is_extended = (flags & WEIROLL_EXTENDED_FLAG) != 0;
            let expected_len = if is_extended {
                guard_idx.checked_add(2)
            } else {
                guard_idx.checked_add(1)
            };
            let call_type = flags & WEIROLL_CALLTYPE_MASK;
            let target_addr = cmd.as_slice().get(12..32).map(Address::from_slice);
            if expected_len != Some(commands.len())
                || call_type != WEIROLL_STATICCALL_FLAG
                || target_addr != Some(pc.guard_address)
            {
                return Some(format!(
                    "FC-10: Weiroll/Makina mandatory_guard_call_index {} must be a terminal STATICCALL command targeting guard {} (extended={is_extended}, call_type={call_type}, target={target_addr:?}, commands.len()={})",
                    pc.mandatory_guard_call_index,
                    pc.guard_address,
                    commands.len()
                ));
            }
        }
        LoweredPayload::RawCalldata { txs } => {
            let is_terminal = txs.len() == 1
                && guard_idx == 0
                && txs.first().is_some_and(|tx| tx.to == pc.guard_address);
            if !is_terminal {
                return Some(format!(
                    "FC-10: RawCalldata mandatory_guard_call_index {} must be a single terminal call targeting guard {} (txs.len() = {})",
                    pc.mandatory_guard_call_index,
                    pc.guard_address,
                    txs.len()
                ));
            }
        }
    }
    None
}

/// Resolves the canonical trusted `HpmPostConditionGuard` runtime codehash (`FC-10` / `B3`).
///
/// Prefers the manifest's non-proxy `ProtocolArchetype::PostConditionGuard` entry at
/// `(chain_id, guard_address)` (matched by archetype, never by id, design §5.9), falling back to
/// [`CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH`]. Never trusts an arbitrary bundle-supplied
/// dummy bytecode hash!
fn resolve_trusted_guard_codehash(
    registry: Option<&ContractRegistry>,
    chain_id: hpm_domain::ChainId,
    guard_address: Address,
) -> B256 {
    registry
        .and_then(|r| r.get_by_address(chain_id, guard_address))
        .filter(|entry| {
            entry.archetype == ProtocolArchetype::PostConditionGuard
                && entry.proxy_kind == hpm_registry::ProxyKind::None
                && !entry.codehash.is_zero()
                && entry.codehash != KECCAK256_EMPTY
        })
        .map_or(CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, |entry| {
            entry.codehash
        })
}

pub(super) fn verify_mandatory_postcondition_guard(
    input: &EconomicsInput<'_>,
    pre_views: &mut LazyPreViewSession<'_>,
    outcome: EffectiveOutcome,
) -> Vec<String> {
    let bundle = input.bundle;
    let req = input.req;
    let executed = input.executed;
    let mut failures = Vec::new();
    let is_state_changing = executed.storage_writes > 0
        || bundle.transactions.iter().any(|tx| !tx.value.is_zero())
        || !executed.committed_logs.is_empty()
        || HpmInspector::has_committed_state_changing_frames(
            &executed.call_frames,
            &executed.selfdestructs,
        );

    let Some(pc) = &bundle.postcondition_commitment else {
        if req.postcondition_enforcement == PostConditionEnforcement::MandatoryForStateChanging
            && is_state_changing
        {
            failures.push(
                "FC-10: state-changing bundle lacks mandatory sealed postcondition_commitment (terminal reverting HpmPostConditionGuard required)"
                    .to_owned(),
            );
        }
        return failures;
    };

    if bundle.transactions.len() != 1 {
        failures.push(format!(
            "FC-10: sealed postcondition_commitment requires a single atomic reverting transaction, found {} transactions",
            bundle.transactions.len()
        ));
    }
    let total_checks = pc
        .min_output_check_count
        .saturating_add(pc.health_check_count)
        .saturating_add(pc.codehash_pin_count);
    if total_checks == 0 {
        failures.push(
            "FC-10: sealed postcondition_commitment declares zero enforced checks (min_output/health/codehash)"
                .to_owned(),
        );
    }
    let trusted_guard_hash =
        resolve_trusted_guard_codehash(req.registry, bundle.chain.chain_id(), pc.guard_address);
    let expected_guard_hash = bundle
        .verified_codehashes
        .get(&pc.guard_address)
        .copied()
        .or_else(|| {
            bundle
                .sealed_code_pins
                .iter()
                .find(|p| p.address == pc.guard_address)
                .map(|p| p.expected_runtime_codehash)
        });
    if expected_guard_hash != Some(trusted_guard_hash) {
        failures.push(format!(
            "FC-10: postcondition guard {} pin {:?} must match trusted canonical HpmPostConditionGuard runtime codehash {trusted_guard_hash}",
            pc.guard_address, expected_guard_hash
        ));
    }
    if let Some(idx_err) = verify_postcondition_terminal_index(bundle, pc) {
        failures.push(idx_err);
    }
    if outcome == EffectiveOutcome::Succeeded {
        verify_executed_guard_frame(
            input,
            pre_views,
            pc,
            trusted_guard_hash,
            expected_guard_hash,
            &mut failures,
        );
    }

    failures
}

fn verify_executed_guard_frame(
    input: &EconomicsInput<'_>,
    pre_views: &mut LazyPreViewSession<'_>,
    pc: &PostConditionCommitment,
    trusted_guard_hash: B256,
    expected_guard_hash: Option<B256>,
    failures: &mut Vec<String>,
) {
    let executed = input.executed;
    let last_guard_pos = executed.call_frames.iter().rposition(|f| {
        f.committed
            && f.target == pc.guard_address
            && f.bytecode_address == pc.guard_address
            && f.codehash == trusted_guard_hash
            && expected_guard_hash == Some(trusted_guard_hash)
    });
    match last_guard_pos {
        None => {
            failures.push(format!(
                "FC-10: sealed postcondition guard {} did not execute committed canonical HpmPostConditionGuard bytecode ({trusted_guard_hash}) inside the atomic transaction",
                pc.guard_address
            ));
        }
        Some(guard_pos) => {
            if let Some(guard_frame) = executed.call_frames.get(guard_pos) {
                verify_guard_frame_calldata(
                    guard_pos,
                    guard_frame,
                    trusted_guard_hash,
                    input,
                    pre_views,
                    pc,
                    failures,
                );
            }
            let post_guard_mut = executed
                .call_frames
                .get(guard_pos.saturating_add(1)..)
                .into_iter()
                .flatten()
                .find(|f| f.committed && !f.kind.is_read_only());
            if let Some(mut_frame) = post_guard_mut {
                failures.push(format!(
                    "FC-10: committed non-read-only {} frame to {} started after terminal postcondition guard {}",
                    mut_frame.kind.as_str(),
                    mut_frame.target,
                    pc.guard_address
                ));
            }
        }
    }
}

#[cfg(test)]
mod trusted_guard_tests {
    use std::path::Path;

    use alloy_primitives::{Address, B256, address, b256};
    use hpm_domain::{Chain, ChainId};
    use hpm_registry::{ContractRegistry, ManifestFile};

    use super::{CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, resolve_trusted_guard_codehash};

    const GUARD: Address = address!("1000000000000000000000000000000000000001");
    const LOOKALIKE: Address = address!("2000000000000000000000000000000000000002");
    const GUARD_HASH: B256 =
        b256!("1111111111111111111111111111111111111111111111111111111111111111");
    const LOOKALIKE_HASH: B256 =
        b256!("2222222222222222222222222222222222222222222222222222222222222222");

    fn entry(id: &str, archetype: &str, address: Address, codehash: B256) -> String {
        format!(
            r#"
[[contracts]]
id = "{id}"
protocol = "test"
version = "1"
tier = 1
archetype = "{archetype}"
chain_id = 8453
chain_name = "base"
address = "{address}"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "fe2b039dbbc74093efa0b46b7d1d9826e4db2ba0a3c9f1645b63db218ae16d4a"
abi_entries = 11
abi_source = "test"
codehash = "{codehash}"
proxy_kind = "None"
verified_at_block = 1
verified_rpc = "test"
source_repo = "test"
"#,
            address = address.to_checksum(None),
        )
    }

    /// A guard whose id says nothing about guards, and a batcher whose id looks like one.
    fn registry() -> ContractRegistry {
        let toml = format!(
            "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\
             codehash_algorithm = \"keccak256\"\n\
             verification_policy = \"rpc-only-codehash-plus-sourcify-abi\"\n\
             standards = []\nverified_blocks = {{}}\n{}{}",
            entry(
                "first_party_assertions_base",
                "PostConditionGuard",
                GUARD,
                GUARD_HASH
            ),
            entry(
                "hpm_post_condition_guard_lookalike_base",
                "ExecutionBatcher",
                LOOKALIKE,
                LOOKALIKE_HASH
            ),
        );
        let contracts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        ContractRegistry::from_manifest(&contracts, &ManifestFile::from_toml_str(&toml).unwrap())
            .unwrap()
    }

    #[test]
    fn trusted_guard_codehash_is_resolved_by_archetype_not_by_id() {
        let registry = registry();
        let base = Chain::Base.chain_id();
        assert_eq!(
            resolve_trusted_guard_codehash(Some(&registry), base, GUARD),
            GUARD_HASH,
            "a PostConditionGuard entry is trusted whatever its id"
        );
        assert_eq!(
            resolve_trusted_guard_codehash(Some(&registry), base, LOOKALIKE),
            CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
            "an id that names a guard does not make an entry one"
        );
    }

    #[test]
    fn trusted_guard_codehash_falls_back_to_the_artifact() {
        let registry = registry();
        assert_eq!(
            resolve_trusted_guard_codehash(Some(&registry), ChainId(1), GUARD),
            CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
            "no entry on that chain"
        );
        assert_eq!(
            resolve_trusted_guard_codehash(None, Chain::Base.chain_id(), GUARD),
            CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
            "no registry"
        );
    }

    #[test]
    fn trusted_guard_codehash_of_the_workspace_manifest_is_the_artifact() {
        let contracts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let registry = ContractRegistry::load_from_dir(&contracts).unwrap();
        let guards: Vec<_> = registry
            .iter_contracts()
            .filter(|c| c.archetype == hpm_domain::ProtocolArchetype::PostConditionGuard)
            .collect();
        assert!(!guards.is_empty(), "the manifest pins the guard");
        for guard in guards {
            assert_eq!(
                resolve_trusted_guard_codehash(Some(&registry), guard.chain_id, guard.address),
                CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
                "{}",
                guard.id
            );
        }
    }

    #[derive(Clone, Copy)]
    enum TestFrameCommit {
        Committed,
        Reverted,
    }

    fn make_test_frame(
        depth: u32,
        kind: crate::inspector::CallFrameKind,
        caller: Address,
        target: Address,
        codehash: B256,
        input: Vec<u8>,
        status: TestFrameCommit,
    ) -> crate::inspector::CallFrame {
        let committed = matches!(status, TestFrameCommit::Committed);
        crate::inspector::CallFrame {
            depth,
            kind,
            caller,
            target,
            bytecode_address: target,
            codehash,
            value: alloy_primitives::U256::ZERO,
            gas_limit: 100_000,
            gas_used: 10_000,
            input: alloy_primitives::Bytes::from(input),
            output: alloy_primitives::Bytes::new(),
            succeeded: committed,
            committed,
        }
    }

    #[test]
    fn linear_preceding_snapshot_invalidation_matches_depth_semantics() {
        use alloy_sol_types::SolCall;

        use super::{collect_valid_preceding_snapshots, guard_abi};
        use crate::inspector::CallFrameKind;

        let batcher = address!("0x3000000000000000000000000000000000000003");
        let account = address!("0x4000000000000000000000000000000000000004");
        let token_a = address!("0x5000000000000000000000000000000000000005");
        let token_b = address!("0x6000000000000000000000000000000000000006");
        let pool = address!("0x7000000000000000000000000000000000000007");

        let snap_a_b = guard_abi::snapshotBalancesCall {
            account,
            tokens: vec![token_a, token_b],
        }
        .abi_encode();
        let resnap_b = guard_abi::snapshotBalancesCall {
            account,
            tokens: vec![token_b],
        }
        .abi_encode();

        let frames = vec![
            make_test_frame(
                0,
                CallFrameKind::Call,
                account,
                batcher,
                LOOKALIKE_HASH,
                vec![],
                TestFrameCommit::Committed,
            ),
            make_test_frame(
                1,
                CallFrameKind::StaticCall,
                batcher,
                pool,
                LOOKALIKE_HASH,
                vec![],
                TestFrameCommit::Committed,
            ),
            make_test_frame(
                1,
                CallFrameKind::Call,
                batcher,
                pool,
                LOOKALIKE_HASH,
                vec![],
                TestFrameCommit::Reverted,
            ),
            make_test_frame(
                1,
                CallFrameKind::Call,
                batcher,
                GUARD,
                GUARD_HASH,
                snap_a_b,
                TestFrameCommit::Committed,
            ),
            make_test_frame(
                1,
                CallFrameKind::Call,
                batcher,
                pool,
                LOOKALIKE_HASH,
                vec![],
                TestFrameCommit::Committed,
            ),
            make_test_frame(
                2,
                CallFrameKind::Call,
                pool,
                token_a,
                LOOKALIKE_HASH,
                vec![],
                TestFrameCommit::Committed,
            ),
            make_test_frame(
                1,
                CallFrameKind::Call,
                batcher,
                GUARD,
                GUARD_HASH,
                resnap_b,
                TestFrameCommit::Committed,
            ),
            make_test_frame(
                1,
                CallFrameKind::Call,
                batcher,
                GUARD,
                GUARD_HASH,
                vec![],
                TestFrameCommit::Committed,
            ),
        ];

        let guard_frame = frames.get(7).expect("guard frame");
        let valid = collect_valid_preceding_snapshots(&frames, 7, guard_frame, GUARD, GUARD_HASH);
        assert!(valid.contains(&(token_a, account)));
        assert!(!valid.contains(&(token_b, account)));
    }

    fn synthetic_addr(seed: u64) -> Address {
        let mut bytes = [0u8; 20];
        if let Some(slot) = bytes.get_mut(12..20) {
            slot.copy_from_slice(&seed.to_be_bytes());
        }
        Address::from(bytes)
    }

    fn push_abi_addr(buf: &mut Vec<u8>, addr: Address) {
        buf.extend_from_slice(&[0u8; 12]);
        buf.extend_from_slice(addr.as_slice());
    }

    fn push_abi_u256(buf: &mut Vec<u8>, val: alloy_primitives::U256) {
        buf.extend_from_slice(&val.to_be_bytes::<32>());
    }

    fn encode_floors(items: &[(Address, Address, alloy_primitives::U256)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(items.len().saturating_mul(96));
        for &(tok, acct, bal) in items {
            push_abi_addr(&mut out, tok);
            push_abi_addr(&mut out, acct);
            push_abi_u256(&mut out, bal);
        }
        out
    }

    fn encode_deltas(
        items: &[(
            Address,
            Address,
            alloy_primitives::U256,
            alloy_primitives::U256,
            alloy_primitives::U256,
        )],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(items.len().saturating_mul(160));
        for &(tok, acct, pre, inc, dec) in items {
            push_abi_addr(&mut out, tok);
            push_abi_addr(&mut out, acct);
            push_abi_u256(&mut out, pre);
            push_abi_u256(&mut out, inc);
            push_abi_u256(&mut out, dec);
        }
        out
    }

    fn encode_snap_deltas(
        items: &[(
            Address,
            Address,
            alloy_primitives::U256,
            alloy_primitives::U256,
        )],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(items.len().saturating_mul(128));
        for &(tok, acct, inc, dec) in items {
            push_abi_addr(&mut out, tok);
            push_abi_addr(&mut out, acct);
            push_abi_u256(&mut out, inc);
            push_abi_u256(&mut out, dec);
        }
        out
    }

    fn encode_aave(items: &[(Address, Address, alloy_primitives::U256)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(items.len().saturating_mul(128));
        for &(pool, acct, hf) in items {
            push_abi_addr(&mut out, pool);
            push_abi_addr(&mut out, acct);
            push_abi_u256(&mut out, hf);
            push_abi_u256(&mut out, alloy_primitives::U256::ZERO);
        }
        out
    }

    fn encode_compound(items: &[(Address, Address, alloy_primitives::U256)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(items.len().saturating_mul(128));
        for &(comp, acct, sf) in items {
            push_abi_addr(&mut out, comp);
            push_abi_addr(&mut out, acct);
            push_abi_u256(&mut out, alloy_primitives::U256::ZERO);
            push_abi_u256(&mut out, sf);
        }
        out
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exact linear reference oracle mirroring e892d2de verify_guard_coverage + verify_guard_health_coverage"
    )]
    fn reference_verify_guard_coverage(
        decoded: &super::DecodedGuardCall<'_>,
        valid_snapshots: &hashbrown::HashSet<(Address, Address)>,
        req: &super::SimulationRequest<'_>,
        observed: &super::ObservedStates,
    ) -> Vec<String> {
        let mut failures = Vec::new();
        let slip_num = alloy_primitives::U256::from(
            hpm_kernel::BPS_DENOMINATOR.saturating_sub(req.mandate.max_slippage_bps.raw()),
        );
        let bps_den = alloy_primitives::U256::from(hpm_kernel::BPS_DENOMINATOR);
        for exp in &req.expected_outputs {
            let token_addr = super::asset_to_guard_token_address(exp.asset);
            let min_gain = hpm_kernel::checked_mul_div_u256(
                *alloy_primitives::U256::from(exp.expected_output).as_limbs(),
                *slip_num.as_limbs(),
                *bps_den.as_limbs(),
                hpm_kernel::Rounding::Down,
            )
            .map_or(
                alloy_primitives::U256::MAX,
                alloy_primitives::U256::from_limbs,
            );
            let pre_balance = match exp.asset.kind {
                hpm_domain::AssetKind::Native => observed
                    .pre
                    .eth
                    .get(&exp.recipient)
                    .copied()
                    .unwrap_or(alloy_primitives::U256::ZERO),
                hpm_domain::AssetKind::Erc20(token) => observed
                    .pre
                    .erc20
                    .get(&super::TrackedBalanceQuery {
                        account: exp.recipient,
                        token,
                    })
                    .copied()
                    .unwrap_or(alloy_primitives::U256::ZERO),
            };
            let Some(required_post) = pre_balance.checked_add(min_gain) else {
                failures.push(format!(
                    "FC-10: pre_balance + min_gain overflows U256 for asset {} on recipient {}",
                    exp.asset, exp.recipient
                ));
                continue;
            };
            let floor_covers = decoded.balance_floors.chunks().any(|chunk| {
                super::abi_word_address(chunk, 0) == token_addr
                    && super::abi_word_address(chunk, 1) == exp.recipient
                    && !super::abi_word_u256(chunk, 2).is_zero()
                    && super::abi_word_u256(chunk, 2) >= required_post
            });
            let delta_covers = decoded.balance_deltas.chunks().any(|chunk| {
                let tok = super::abi_word_address(chunk, 0);
                let acct = super::abi_word_address(chunk, 1);
                let baseline = super::abi_word_u256(chunk, 2);
                let min_inc = super::abi_word_u256(chunk, 3);
                let max_dec = super::abi_word_u256(chunk, 4);
                tok == token_addr
                    && acct == exp.recipient
                    && max_dec.is_zero()
                    && !min_inc.is_zero()
                    && baseline >= pre_balance
                    && baseline
                        .checked_add(min_inc)
                        .is_some_and(|bound| bound >= required_post)
            });
            let snapshot_delta_covers = valid_snapshots.contains(&(token_addr, exp.recipient))
                && decoded.snapshot_balance_deltas.chunks().any(|chunk| {
                    let tok = super::abi_word_address(chunk, 0);
                    let acct = super::abi_word_address(chunk, 1);
                    let min_inc = super::abi_word_u256(chunk, 2);
                    let max_dec = super::abi_word_u256(chunk, 3);
                    tok == token_addr
                        && acct == exp.recipient
                        && max_dec.is_zero()
                        && !min_inc.is_zero()
                        && min_inc >= min_gain
                });
            if !floor_covers && !delta_covers && !snapshot_delta_covers {
                failures.push(format!(
                    "FC-10: executed guard does not enforce non-vacuous post-balance >= {required_post} (pre={pre_balance}, min_gain={min_gain}) for asset {} on recipient {}",
                    exp.asset, exp.recipient
                ));
            }
        }
        let final_floor_bps = req
            .mandate
            .health
            .target_bps()
            .saturating_sub(req.mandate.health.tolerance_bps())
            .max(req.mandate.health.intermediate_floor_bps());
        let required_hf_wad = alloy_primitives::U256::from(final_floor_bps)
            .saturating_mul(alloy_primitives::U256::from(100_000_000_000_000u64));
        for probe in &req.health_probes {
            match probe {
                super::ProtocolHealthProbe::AaveV3 { pool, account, .. } => {
                    let covered = decoded.aave_checks.chunks().any(|chunk| {
                        super::abi_word_address(chunk, 0) == *pool
                            && super::abi_word_address(chunk, 1) == *account
                            && super::abi_word_u256(chunk, 2) >= required_hf_wad
                    });
                    if !covered {
                        failures.push(format!(
                            "FC-10: executed guard lacks AaveHealthCheck for pool {pool} account {account} with minHealthFactor >= {required_hf_wad} ({final_floor_bps} bps)"
                        ));
                    }
                }
                super::ProtocolHealthProbe::CompoundV2 {
                    comptroller,
                    account,
                    ..
                } => {
                    let covered = decoded.compound_checks.chunks().any(|chunk| {
                        super::abi_word_address(chunk, 0) == *comptroller
                            && super::abi_word_address(chunk, 1) == *account
                            && super::abi_word_u256(chunk, 3).is_zero()
                    });
                    if !covered {
                        failures.push(format!(
                            "FC-10: executed guard lacks CompoundLiquidityCheck (maxShortfall == 0) for comptroller {comptroller} account {account}"
                        ));
                    }
                }
            }
        }
        failures
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity test across fast-path (<=8), threshold (9), edge predicates, and stress (200) inputs"
    )]
    fn verify_guard_coverage_and_health_matches_reference_across_thresholds_and_edge_cases() {
        use std::collections::{BTreeMap, BTreeSet};

        use alloy_primitives::U256;
        use hpm_domain::{
            AssetId, BorrowAuthority, Bps, HealthBand, MandateMode, MetamorphicPolicy, PlanId,
            ProtocolId, RawCalldataPolicy, RiskMandate,
        };
        use hpm_rpc::SnapshotHeader;

        use crate::chain_rules::{BaseL1FeeConfig, ChainSimulator, SimulationBlockMode};
        use crate::db::{
            OfflineWitnessDb, OfflineWitnessSnapshot, SimBackendDb, WitnessMissPolicy,
        };
        use crate::guards::ExpectedOutputCheck;
        use crate::pipeline::observe::{LazyPreViewSession, ObservedState, ObservedStates};
        use crate::pipeline::request::{
            PostConditionEnforcement, ProtocolHealthProbe, RegistryEnforcement, SimulationRequest,
            TrackedBalanceQuery,
        };

        let hdr = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 22_000_000,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0x99),
            state_root: B256::repeat_byte(0x88),
            timestamp: 1_800_000_000,
            base_fee_per_gas: 10,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x77)),
        };
        let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            OfflineWitnessSnapshot::pinned_to(hdr),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let chain_sim = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("chain_sim");

        for count in [0usize, 1, 4, 8, 9, 32, 200] {
            let mut pre_eth = BTreeMap::new();
            let mut pre_erc20 = BTreeMap::new();
            let mut expected_outputs = Vec::with_capacity(count);
            let mut valid_snapshots = hashbrown::HashSet::new();
            let mut balance_floors = Vec::new();
            let mut balance_deltas = Vec::new();
            let mut snapshot_balance_deltas = Vec::new();
            let mut health_probes = Vec::with_capacity(count);
            let mut aave_checks = Vec::new();
            let mut compound_checks = Vec::new();

            for i in 0..count {
                let id = u64::try_from(i).unwrap_or(0);
                let recipient = synthetic_addr(id.saturating_add(1));
                let token = synthetic_addr(id.saturating_add(10_000));
                let is_native = i.rem_euclid(7) == 0;
                let asset = if is_native {
                    AssetId::native(Chain::EthereumMainnet)
                } else {
                    AssetId::erc20(Chain::EthereumMainnet, token)
                };
                let guard_tok = if is_native { Address::ZERO } else { token };

                let pre_bal = if i.rem_euclid(19) == 18 {
                    // Triggers checked_add overflow branch.
                    U256::MAX
                } else {
                    U256::from(id.saturating_mul(10).saturating_add(1_000))
                };
                if is_native {
                    pre_eth.insert(recipient, pre_bal);
                } else {
                    pre_erc20.insert(
                        TrackedBalanceQuery {
                            account: recipient,
                            token,
                        },
                        pre_bal,
                    );
                }
                expected_outputs.push(ExpectedOutputCheck {
                    asset,
                    recipient,
                    expected_output: u128::from(id.saturating_add(500)),
                    actual_output: u128::from(id.saturating_add(500)),
                });

                match i.rem_euclid(6) {
                    0 => {
                        // Vacuous zero floor + valid higher duplicate floor.
                        balance_floors.push((guard_tok, recipient, U256::ZERO));
                        balance_floors.push((
                            guard_tok,
                            recipient,
                            pre_bal.saturating_add(U256::from(id.saturating_add(600))),
                        ));
                    }
                    1 => {
                        // Duplicate floors where max is still below required_post (should fail).
                        balance_floors.push((guard_tok, recipient, U256::from(1u64)));
                        balance_floors.push((guard_tok, recipient, pre_bal));
                    }
                    2 => {
                        // Multi-entry balance_deltas for same key: first has higher bound but
                        // baseline < pre_bal; second overflows; third has max_dec > 0; fourth passes!
                        balance_deltas.push((
                            guard_tok,
                            recipient,
                            pre_bal.saturating_sub(U256::from(1u64)),
                            U256::from(10_000u64),
                            U256::ZERO,
                        ));
                        balance_deltas.push((
                            guard_tok,
                            recipient,
                            U256::MAX,
                            U256::from(1u64),
                            U256::ZERO,
                        ));
                        balance_deltas.push((
                            guard_tok,
                            recipient,
                            pre_bal,
                            U256::from(10_000u64),
                            U256::from(1u64),
                        ));
                        balance_deltas.push((
                            guard_tok,
                            recipient,
                            pre_bal,
                            U256::from(id.saturating_add(600)),
                            U256::ZERO,
                        ));
                    }
                    3 => {
                        // Snapshot delta with valid snapshot + vacuous zero & valid duplicate.
                        valid_snapshots.insert((guard_tok, recipient));
                        snapshot_balance_deltas.push((
                            guard_tok,
                            recipient,
                            U256::ZERO,
                            U256::ZERO,
                        ));
                        snapshot_balance_deltas.push((
                            guard_tok,
                            recipient,
                            U256::from(id.saturating_add(600)),
                            U256::ZERO,
                        ));
                    }
                    4 => {
                        // Snapshot delta WITHOUT valid snapshot membership (must fail!).
                        snapshot_balance_deltas.push((
                            guard_tok,
                            recipient,
                            U256::from(id.saturating_add(600)),
                            U256::ZERO,
                        ));
                    }
                    _ => {
                        // Uncovered output (must fail!).
                    }
                }

                // Health probes (interleaved Aave V3 and Compound V2).
                let pool = synthetic_addr(id.saturating_add(50_000));
                if i.rem_euclid(2) == 0 {
                    health_probes.push(ProtocolHealthProbe::AaveV3 {
                        protocol: String::from("aave_v3"),
                        pool,
                        account: recipient,
                    });
                    // Insert a weak duplicate check first, then a passing one on even/4 cases.
                    aave_checks.push((pool, recipient, U256::from(1_000_000_000_000_000_000u64)));
                    if i.rem_euclid(4) == 0 {
                        aave_checks.push((
                            pool,
                            recipient,
                            U256::from(1_500_000_000_000_000_000u64),
                        ));
                    }
                } else {
                    health_probes.push(ProtocolHealthProbe::CompoundV2 {
                        protocol: String::from("moonwell_core"),
                        comptroller: pool,
                        account: recipient,
                    });
                    // Non-zero shortfall check + zero shortfall on i % 4 == 1.
                    compound_checks.push((pool, recipient, U256::from(5u64)));
                    if i.rem_euclid(4) == 1 {
                        compound_checks.push((pool, recipient, U256::ZERO));
                    }
                }
            }

            let floors_raw = encode_floors(&balance_floors);
            let deltas_raw = encode_deltas(&balance_deltas);
            let snap_deltas_raw = encode_snap_deltas(&snapshot_balance_deltas);
            let aave_raw = encode_aave(&aave_checks);
            let compound_raw = encode_compound(&compound_checks);
            let decoded = super::DecodedGuardCall {
                min_output_check_count: 0,
                health_check_count: 0,
                codehash_pin_count: 0,
                deadline: None,
                balance_floors: super::AbiStaticSlice {
                    data: &floors_raw,
                    len: balance_floors.len(),
                },
                balance_deltas: super::AbiStaticSlice {
                    data: &deltas_raw,
                    len: balance_deltas.len(),
                },
                snapshot_max_spends: super::AbiStaticSlice::empty(),
                snapshot_balance_deltas: super::AbiStaticSlice {
                    data: &snap_deltas_raw,
                    len: snapshot_balance_deltas.len(),
                },
                uses_snapshot: !valid_snapshots.is_empty(),
                aave_checks: super::AbiStaticSlice {
                    data: &aave_raw,
                    len: aave_checks.len(),
                },
                compound_checks: super::AbiStaticSlice {
                    data: &compound_raw,
                    len: compound_checks.len(),
                },
            };
            let observed = ObservedStates {
                pre: ObservedState {
                    eth: pre_eth,
                    erc20: pre_erc20,
                    allowances: BTreeMap::new(),
                },
                post: ObservedState {
                    eth: BTreeMap::new(),
                    erc20: BTreeMap::new(),
                    allowances: BTreeMap::new(),
                },
            };
            let req = SimulationRequest {
                plan_id: PlanId(B256::repeat_byte(0x01)),
                header: hdr,
                block_mode: SimulationBlockMode::HistoricalReplay,
                beneficiary: Address::ZERO,
                prevrandao: B256::repeat_byte(0x77),
                base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
                mandate: RiskMandate {
                    name: String::from("fc10-parity-test"),
                    chains: BTreeSet::from([Chain::EthereumMainnet]),
                    protocols: BTreeSet::from([ProtocolId::Weth]),
                    max_slippage_bps: Bps::new(100).expect("slippage"),
                    max_drain_bps: Bps::new(1_000).expect("drain"),
                    health: HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden)
                        .expect("health"),
                    mode: MandateMode::Passive,
                    raw_calldata: RawCalldataPolicy::Allowed,
                    metamorphic: MetamorphicPolicy::RejectSelfDestruct,
                },
                base_currency: AssetId::native(Chain::EthereumMainnet),
                expected_execution_id: None,
                postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
                registry_enforcement: RegistryEnforcement::AllowUnregisteredDryRun,
                registry: None,
                contract_checks: Vec::new(),
                tracked_balances: Vec::new(),
                tracked_allowances: Vec::new(),
                allowed_spenders: BTreeSet::new(),
                allowed_recipients: BTreeSet::new(),
                managed_accounts: BTreeSet::new(),
                void_return_erc20_allowlist: BTreeSet::new(),
                expected_safe_module: None,
                asset_prices: BTreeMap::new(),
                realizable_unwind_override_base: None,
                health_readings: Vec::new(),
                health_probes,
                expected_outputs,
                max_call_frames: 128,
            };

            let mut pre_views = LazyPreViewSession::new(&backend);
            let mut actual_failures = Vec::new();
            super::verify_guard_coverage(
                &decoded,
                &valid_snapshots,
                &req,
                &chain_sim,
                &mut pre_views,
                &observed,
                None,
                &mut actual_failures,
            );
            let expected_failures =
                reference_verify_guard_coverage(&decoded, &valid_snapshots, &req, &observed);
            assert_eq!(
                actual_failures, expected_failures,
                "FC-10 coverage failure vector mismatch at count={count}"
            );
        }
    }

    fn linear_delta_oracle(
        deltas: &[(
            Address,
            Address,
            alloy_primitives::U256,
            alloy_primitives::U256,
            alloy_primitives::U256,
        )],
        tok: Address,
        acct: Address,
        pre: alloy_primitives::U256,
        req: alloy_primitives::U256,
    ) -> bool {
        deltas.iter().any(|&(t, a, base, inc, dec)| {
            t == tok
                && a == acct
                && dec.is_zero()
                && !inc.is_zero()
                && base >= pre
                && base.checked_add(inc).is_some_and(|bound| bound >= req)
        })
    }

    #[test]
    fn delta_pareto_frontier_matches_linear_oracle_across_adversarial_edge_cases() {
        use alloy_primitives::U256;

        let (tok_a, tok_b, tok_c, acct) = (
            synthetic_addr(1),
            synthetic_addr(2),
            synthetic_addr(3),
            synthetic_addr(99),
        );
        let u = U256::from;
        let deltas = vec![
            // Invalid entries ignored identically to linear oracle (zero inc, max_dec > 0, overflow)
            (tok_a, acct, U256::ZERO, U256::ZERO, U256::ZERO),
            (tok_a, acct, u(500u64), u(1_000u64), u(1u64)),
            (tok_a, acct, U256::MAX, u(1u64), U256::ZERO),
            (
                tok_a,
                acct,
                U256::MAX.saturating_sub(u(5u64)),
                u(6u64),
                U256::ZERO,
            ),
            // Non-dominated staircase + duplicate baselines + dominated noise + exact U256::MAX bound
            (tok_a, acct, U256::ZERO, u(1_000u64), U256::ZERO),
            (tok_a, acct, U256::ZERO, u(1_500u64), U256::ZERO),
            (tok_a, acct, u(100u64), u(500u64), U256::ZERO),
            (tok_a, acct, u(100u64), u(1_200u64), U256::ZERO),
            (tok_a, acct, u(100u64), u(1_200u64), U256::ZERO),
            (tok_a, acct, u(300u64), u(700u64), U256::ZERO),
            (tok_a, acct, u(250u64), u(700u64), U256::ZERO),
            (tok_a, acct, u(600u64), u(100u64), U256::ZERO),
            (
                tok_a,
                acct,
                U256::MAX.saturating_sub(u(10u64)),
                u(10u64),
                U256::ZERO,
            ),
            // tok_b: spills to overflow frontier then collapses to 1 dominating entry
            (tok_b, acct, u(10u64), u(500u64), U256::ZERO),
            (tok_b, acct, u(100u64), u(100u64), U256::ZERO),
            (tok_b, acct, u(200u64), u(600u64), U256::ZERO),
            // tok_c: monotonically dominating chain (stays single-slot)
            (tok_c, acct, u(10u64), u(5u64), U256::ZERO),
            (tok_c, acct, u(20u64), u(10u64), U256::ZERO),
            (tok_c, acct, u(15u64), u(10u64), U256::ZERO),
        ];

        let deltas_raw = encode_deltas(&deltas);
        let idx = super::DeltaIndex::build(super::AbiStaticSlice {
            data: &deltas_raw,
            len: deltas.len(),
        });
        let baselines = [
            U256::ZERO,
            u(1u64),
            u(10u64),
            u(99u64),
            u(100u64),
            u(101u64),
            u(200u64),
            u(201u64),
            u(250u64),
            u(300u64),
            u(600u64),
            u(601u64),
            U256::MAX.saturating_sub(u(11u64)),
            U256::MAX.saturating_sub(u(10u64)),
            U256::MAX.saturating_sub(u(9u64)),
            U256::MAX,
        ];
        let bounds = [
            U256::ZERO,
            u(1u64),
            u(30u64),
            u(200u64),
            u(510u64),
            u(700u64),
            u(800u64),
            u(801u64),
            u(1_000u64),
            u(1_300u64),
            u(1_500u64),
            u(1_501u64),
            U256::MAX.saturating_sub(u(1u64)),
            U256::MAX,
        ];
        for tok in [tok_a, tok_b, tok_c, synthetic_addr(404)] {
            for &pre in &baselines {
                for &req in &bounds {
                    assert_eq!(
                        idx.covers(tok, acct, pre, req),
                        linear_delta_oracle(&deltas, tok, acct, pre, req),
                        "DeltaIndex Pareto parity mismatch for tok={tok}, pre={pre}, req={req}"
                    );
                }
            }
        }
    }

    #[test]
    fn delta_pareto_frontier_handles_empty_and_single_key_staircase() {
        use alloy_primitives::U256;

        let (tok, tok2, acct) = (synthetic_addr(7), synthetic_addr(9), synthetic_addr(8));
        let all_invalid = vec![
            (tok, acct, U256::from(100u64), U256::ZERO, U256::ZERO),
            (
                tok,
                acct,
                U256::from(100u64),
                U256::from(50u64),
                U256::from(1u64),
            ),
            (tok, acct, U256::MAX, U256::from(1u64), U256::ZERO),
        ];
        let all_invalid_raw = encode_deltas(&all_invalid);
        assert!(
            !super::DeltaIndex::build(super::AbiStaticSlice {
                data: &all_invalid_raw,
                len: all_invalid.len(),
            })
            .covers(tok, acct, U256::ZERO, U256::ZERO)
        );

        let n = 512usize;
        let deltas: Vec<_> = (0..n)
            .map(|i| {
                let i_u64 = u64::try_from(i).unwrap_or(0);
                let rem = u64::try_from(n.saturating_sub(i)).unwrap_or(0);
                let base = U256::from(i_u64.saturating_mul(100));
                let inc = if i.rem_euclid(3) == 0 {
                    U256::from(rem.saturating_mul(150).saturating_add(10))
                } else {
                    U256::from(25u64)
                };
                (tok, acct, base, inc, U256::ZERO)
            })
            .collect();
        let deltas_raw = encode_deltas(&deltas);
        let decoded = super::DecodedGuardCall {
            min_output_check_count: u32::try_from(n).unwrap_or(u32::MAX),
            health_check_count: 0,
            codehash_pin_count: 0,
            deadline: None,
            balance_floors: super::AbiStaticSlice::empty(),
            balance_deltas: super::AbiStaticSlice {
                data: &deltas_raw,
                len: deltas.len(),
            },
            snapshot_max_spends: super::AbiStaticSlice::empty(),
            snapshot_balance_deltas: super::AbiStaticSlice::empty(),
            uses_snapshot: false,
            aave_checks: super::AbiStaticSlice::empty(),
            compound_checks: super::AbiStaticSlice::empty(),
        };
        let index = super::GuardOutputIndex::build(&decoded, n);
        assert!(index.deltas.is_some());
        for q in (0..n).step_by(7) {
            let pre = U256::from(
                u64::try_from(q)
                    .unwrap_or(0)
                    .saturating_mul(100)
                    .saturating_add(50),
            );
            for offset in [0u64, 1, 200, 100_000] {
                let req = pre.saturating_add(U256::from(offset));
                assert_eq!(
                    index.delta_covers(&decoded, tok, acct, pre, req),
                    linear_delta_oracle(&deltas, tok, acct, pre, req),
                    "single-key staircase mismatch at q={q}, offset={offset}"
                );
            }
        }
        assert!(!index.delta_covers(&decoded, tok2, acct, U256::ZERO, U256::from(1u64)));
    }

    #[test]
    fn delta_pareto_frontier_handles_multi_key_overflow_staircases() {
        use alloy_primitives::U256;

        let (tok, tok2, acct) = (synthetic_addr(7), synthetic_addr(9), synthetic_addr(8));
        let mut multi_deltas = Vec::with_capacity(512);
        for i in 0..256usize {
            let i_u64 = u64::try_from(i).unwrap_or(0);
            let rem = u64::try_from(256usize.saturating_sub(i)).unwrap_or(0);
            multi_deltas.push((
                tok,
                acct,
                U256::from(i_u64.saturating_mul(100)),
                U256::from(rem.saturating_mul(140).saturating_add(10)),
                U256::ZERO,
            ));
            multi_deltas.push((
                tok2,
                acct,
                U256::from(i_u64.saturating_mul(80)),
                U256::from(rem.saturating_mul(120).saturating_add(5)),
                U256::ZERO,
            ));
        }
        let multi_deltas_raw = encode_deltas(&multi_deltas);
        let multi_idx = super::DeltaIndex::build(super::AbiStaticSlice {
            data: &multi_deltas_raw,
            len: multi_deltas.len(),
        });
        for check_tok in [tok, tok2] {
            for q in (0..256usize).step_by(9) {
                let pre = U256::from(u64::try_from(q).unwrap_or(0).saturating_mul(90));
                for req_delta in [1u64, 500, 15_000, 40_000] {
                    let req = pre.saturating_add(U256::from(req_delta));
                    assert_eq!(
                        multi_idx.covers(check_tok, acct, pre, req),
                        linear_delta_oracle(&multi_deltas, check_tok, acct, pre, req),
                        "multi-key staircase mismatch for tok={check_tok}, q={q}, req_delta={req_delta}"
                    );
                }
            }
        }
    }

    #[test]
    fn zero_alloc_guard_abi_decoder_matches_solcall_across_all_entrypoints_and_malformed_inputs() {
        use alloy_primitives::{B256, FixedBytes, U256};
        use alloy_sol_types::SolCall;

        use super::guard_abi;

        let addr = synthetic_addr;
        let bundle = guard_abi::PostConditionBundle {
            deadline: U256::from(1_770_000_999u64),
            codeChecks: vec![guard_abi::CodehashCheck {
                target: addr(1),
                expectedHash: B256::repeat_byte(0x11),
            }],
            beaconChecks: vec![guard_abi::BeaconCodehashCheck {
                proxy: addr(2),
                expectedProxyHash: B256::repeat_byte(0x22),
                beaconLookupSelector: FixedBytes::from([0x59, 0x65, 0x9e, 0x90]),
                expectedBeacon: addr(3),
                expectedBeaconHash: B256::repeat_byte(0x33),
                expectedImplHash: B256::repeat_byte(0x44),
            }],
            diamondChecks: vec![guard_abi::DiamondFacetCheck {
                diamond: addr(4),
                selector: FixedBytes::from([0xaa, 0xbb, 0xcc, 0xdd]),
                expectedFacetHash: B256::repeat_byte(0x55),
            }],
            balanceFloors: vec![guard_abi::BalanceFloorCheck {
                token: addr(5),
                account: addr(6),
                minPostBal: U256::from(123_456u64),
            }],
            maxSpends: vec![guard_abi::MaxSpendCheck {
                token: addr(7),
                account: addr(8),
                preBalance: U256::from(999u64),
                maxSpend: U256::from(100u64),
            }],
            balanceDeltas: vec![guard_abi::BalanceDeltaCheck {
                token: addr(9),
                account: addr(10),
                preBalance: U256::from(500u64),
                minIncrease: U256::from(50u64),
                maxDecrease: U256::ZERO,
            }],
            zeroAllowances: vec![guard_abi::ZeroAllowanceCheck {
                token: addr(11),
                owner: addr(12),
                spender: addr(13),
            }],
            aaveHealthChecks: vec![guard_abi::AaveHealthCheck {
                pool: addr(14),
                account: addr(15),
                minHealthFactor: U256::from(1_200_000_000_000_000_000u128),
                maxTotalDebtBase: U256::from(50_000u64),
            }],
            compoundLiquidityChecks: vec![guard_abi::CompoundLiquidityCheck {
                comptroller: addr(16),
                account: addr(17),
                minLiquidity: U256::from(100u64),
                maxShortfall: U256::ZERO,
            }],
            debtTokenCaps: vec![guard_abi::DebtTokenCapCheck {
                debtToken: addr(18),
                account: addr(19),
                maxDebtBalance: U256::from(777u64),
            }],
        };
        let encoded_bundle = guard_abi::assertPostConditionsCall { bundle }.abi_encode();
        let d = super::decode_guard_calldata(&encoded_bundle).expect("decode assertPostConditions");
        assert_eq!(d.deadline, Some(U256::from(1_770_000_999u64)));
        assert_eq!(d.min_output_check_count, 3);
        assert_eq!(d.health_check_count, 3);
        assert_eq!(d.codehash_pin_count, 3);
        assert!(
            !d.uses_snapshot,
            "non-snapshot bundle must not set uses_snapshot"
        );
        assert_eq!(d.balance_floors.len(), 1);
        assert_eq!(d.balance_deltas.len(), 1);
        assert_eq!(d.aave_checks.len(), 1);
        assert_eq!(d.compound_checks.len(), 1);

        // Truncated bundle calldata must match SolCall::abi_decode error byte-for-byte.
        let truncated = encoded_bundle.get(..64).unwrap_or(&[]);
        let got_err = super::decode_guard_calldata(truncated).expect_err("truncated must fail");
        let sol_err = guard_abi::assertPostConditionsCall::abi_decode(truncated)
            .err()
            .expect("solcall truncated must fail");
        let exp_err = format!("FC-10: failed to ABI-decode assertPostConditions: {sol_err}");
        assert_eq!(
            got_err, exp_err,
            "truncated error string must match byte-for-byte"
        );
    }

    #[test]
    fn zero_alloc_guard_abi_decoder_matches_snapshot_bundle_and_scanner() {
        use alloy_primitives::U256;
        use alloy_sol_types::SolCall;

        use super::guard_abi;

        let addr = synthetic_addr;
        // Snapshot bundle + modular entrypoints + snapshotBalances scanner parity.
        let snap_bundle = guard_abi::SnapshotPostConditionBundle {
            deadline: U256::from(99u64),
            codeChecks: Vec::new(),
            beaconChecks: Vec::new(),
            diamondChecks: Vec::new(),
            balanceFloors: Vec::new(),
            snapshotMaxSpends: vec![guard_abi::SnapshotMaxSpendCheck {
                token: addr(20),
                account: addr(21),
                maxSpend: U256::from(50u64),
            }],
            snapshotBalanceDeltas: vec![guard_abi::SnapshotBalanceDeltaCheck {
                token: addr(22),
                account: addr(23),
                minIncrease: U256::from(25u64),
                maxDecrease: U256::ZERO,
            }],
            zeroAllowances: Vec::new(),
            aaveHealthChecks: Vec::new(),
            compoundLiquidityChecks: Vec::new(),
            debtTokenCaps: Vec::new(),
        };
        let encoded_snap = guard_abi::assertSnapshotPostConditionsCall {
            bundle: snap_bundle,
        }
        .abi_encode();
        let ds = super::decode_guard_calldata(&encoded_snap).expect("decode snapshot bundle");
        assert!(
            ds.uses_snapshot,
            "snapshot bundle with checks must set uses_snapshot"
        );
        assert_eq!(ds.min_output_check_count, 2);

        let snap_call = guard_abi::snapshotBalancesCall {
            account: addr(30),
            tokens: vec![addr(31), addr(32)],
        }
        .abi_encode();
        let (acct, toks) =
            super::parse_snapshot_balances_fast(&snap_call).expect("fast snapshotBalances parse");
        assert_eq!(acct, addr(30));
        assert_eq!(toks.len(), 2);
        let decoded_toks: Vec<Address> = toks
            .chunks()
            .map(|c| super::abi_word_address(c, 0))
            .collect();
        assert_eq!(decoded_toks, vec![addr(31), addr(32)]);
    }
}
