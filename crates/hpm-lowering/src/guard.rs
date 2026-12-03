//! Exact Solidity ABI types, selector allowlist, calldata decoder, and builders for
//! `HpmPostConditionGuard` (`contracts/src/HpmPostConditionGuard.sol`, `FC-02`, `FC-10`).
//!
//! Guarantees that lowering seals ONLY allowlisted `HpmPostConditionGuard` view selectors whose
//! concrete ABI-decoded checks match `PostConditionCommitment` counts 1:1.

use alloy_primitives::{Address, U256};
use alloy_sol_types::{SolCall, SolValue, sol};
use bytes::Bytes;
use hpm_domain::DiagCode;
use hpm_registry::is_empty_or_zero_codehash;

use crate::error::LoweringError;
use crate::spec::{
    ArgMutability, CallArg, CallArgRole, CallFailureMode, CallKind, CallerContextRequirement,
    GuardBoundTarget, LoweringCall, PostConditionGuardSpec, ReturnCaptureMode,
};

sol! {
    /// Direct runtime `extcodehash` pin (`HpmPostConditionGuard.CodehashCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct CodehashCheck {
        address target;
        bytes32 expectedHash;
    }

    /// Explicit EIP-1967 Beacon proxy -> beacon -> implementation pin
    /// (`HpmPostConditionGuard.BeaconCodehashCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct BeaconCodehashCheck {
        address proxy;
        bytes32 expectedProxyHash;
        bytes4 beaconLookupSelector;
        address expectedBeacon;
        bytes32 expectedBeaconHash;
        bytes32 expectedImplHash;
    }

    /// EIP-2535 Diamond selector facet pin (`HpmPostConditionGuard.DiamondFacetCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct DiamondFacetCheck {
        address diamond;
        bytes4 selector;
        bytes32 expectedFacetHash;
    }

    /// Minimum absolute post-execution balance (`HpmPostConditionGuard.BalanceFloorCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct BalanceFloorCheck {
        address token;
        address account;
        uint256 minPostBal;
    }

    /// Maximum spend cap relative to pre-execution balance (`HpmPostConditionGuard.MaxSpendCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct MaxSpendCheck {
        address token;
        address account;
        uint256 preBalance;
        uint256 maxSpend;
    }

    /// Overflow-free balance delta bound (`HpmPostConditionGuard.BalanceDeltaCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct BalanceDeltaCheck {
        address token;
        address account;
        uint256 preBalance;
        uint256 minIncrease;
        uint256 maxDecrease;
    }

    /// Zero residual ERC-20 allowance assertion (`HpmPostConditionGuard.ZeroAllowanceCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct ZeroAllowanceCheck {
        address token;
        address owner;
        address spender;
    }

    /// Aave v2/v3 health factor floor & debt ceiling (`HpmPostConditionGuard.AaveHealthCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct AaveHealthCheck {
        address pool;
        address account;
        uint256 minHealthFactor;
        uint256 maxTotalDebtBase;
    }

    /// Compound/Moonwell liquidity floor & shortfall cap
    /// (`HpmPostConditionGuard.CompoundLiquidityCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct CompoundLiquidityCheck {
        address comptroller;
        address account;
        uint256 minLiquidity;
        uint256 maxShortfall;
    }

    /// ERC-20 debt token balance ceiling (`HpmPostConditionGuard.DebtTokenCapCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct DebtTokenCapCheck {
        address debtToken;
        address account;
        uint256 maxDebtBalance;
    }

    /// Complete atomic post-condition bundle (`HpmPostConditionGuard.PostConditionBundle`).
    #[derive(Debug, Default, PartialEq, Eq)]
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

    /// Spend cap relative to this caller's in-transaction snapshot.
    #[derive(Debug, Default, PartialEq, Eq)]
    struct SnapshotMaxSpendCheck {
        address token;
        address account;
        uint256 maxSpend;
    }

    /// Balance delta relative to this caller's in-transaction snapshot.
    #[derive(Debug, Default, PartialEq, Eq)]
    struct SnapshotBalanceDeltaCheck {
        address token;
        address account;
        uint256 minIncrease;
        uint256 maxDecrease;
    }

    /// Complete postconditions checked against batch-start snapshots.
    #[derive(Debug, Default, PartialEq, Eq)]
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

    /// Captures balances under the caller's transient-storage namespace.
    function snapshotBalances(address account, address[] tokens) external;

    /// Asserts a balance delta against a previous capture in this transaction.
    function assertSnapshotBalanceDeltas(SnapshotBalanceDeltaCheck[] checks) external view;

    /// Asserts full postconditions against this caller's captured balances.
    function assertSnapshotPostConditions(SnapshotPostConditionBundle bundle) external view;

    /// `HpmPostConditionGuard.assertDeadline(uint256)`
    function assertDeadline(uint256 deadline) external view;

    /// `HpmPostConditionGuard.assertCodehashes(...)`
    function assertCodehashes(
        CodehashCheck[] codeChecks,
        BeaconCodehashCheck[] beaconChecks,
        DiamondFacetCheck[] diamondChecks
    ) external view;

    /// `HpmPostConditionGuard.assertBalanceFloors(BalanceFloorCheck[])`
    function assertBalanceFloors(BalanceFloorCheck[] checks) external view;

    /// `HpmPostConditionGuard.assertMaxSpends(MaxSpendCheck[])`
    function assertMaxSpends(MaxSpendCheck[] checks) external view;

    /// `HpmPostConditionGuard.assertBalanceDeltas(BalanceDeltaCheck[])`
    function assertBalanceDeltas(BalanceDeltaCheck[] checks) external view;

    /// `HpmPostConditionGuard.assertZeroAllowances(ZeroAllowanceCheck[])`
    function assertZeroAllowances(ZeroAllowanceCheck[] checks) external view;

    /// `HpmPostConditionGuard.assertLendingInvariants(...)`
    function assertLendingInvariants(
        AaveHealthCheck[] aaveChecks,
        CompoundLiquidityCheck[] compoundChecks,
        DebtTokenCapCheck[] debtCaps
    ) external view;

    /// `HpmPostConditionGuard.assertPostConditions(PostConditionBundle)`
    function assertPostConditions(PostConditionBundle bundle) external view;
}

/// Allowlist of supported `HpmPostConditionGuard.sol` view entrypoints (`FC-10`).
pub const ALLOWLISTED_GUARD_SELECTORS: [[u8; 4]; 9] = [
    assertSnapshotPostConditionsCall::SELECTOR,
    assertPostConditionsCall::SELECTOR,
    assertDeadlineCall::SELECTOR,
    assertCodehashesCall::SELECTOR,
    assertBalanceFloorsCall::SELECTOR,
    assertMaxSpendsCall::SELECTOR,
    assertBalanceDeltasCall::SELECTOR,
    assertZeroAllowancesCall::SELECTOR,
    assertLendingInvariantsCall::SELECTOR,
];

/// Returns `true` iff `selector` is one of the allowlisted `HpmPostConditionGuard` entrypoints.
#[must_use]
pub const fn is_allowlisted_guard_selector(selector: [u8; 4]) -> bool {
    matches!(
        selector,
        assertPostConditionsCall::SELECTOR
            | assertSnapshotPostConditionsCall::SELECTOR
            | assertDeadlineCall::SELECTOR
            | assertCodehashesCall::SELECTOR
            | assertBalanceFloorsCall::SELECTOR
            | assertMaxSpendsCall::SELECTOR
            | assertBalanceDeltasCall::SELECTOR
            | assertZeroAllowancesCall::SELECTOR
            | assertLendingInvariantsCall::SELECTOR
    )
}

/// Verified check counts decoded directly from concrete `HpmPostConditionGuard` EVM calldata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedGuardChecks {
    /// Verified allowlisted 4-byte `HpmPostConditionGuard` selector.
    pub selector: [u8; 4],
    /// Count of balance-floor, max-spend, and balance-delta assertions.
    pub min_output_checks: u32,
    /// Count of Aave health, Compound liquidity, and debt-token cap assertions.
    pub health_checks: u32,
    /// Count of direct codehash, Beacon proxy, and Diamond facet pins.
    pub codehash_pins: u32,
    /// Count of zero-allowance checks.
    pub zero_allowance_checks: u32,
    /// Decoded deadline if present (`assertPostConditions` or `assertDeadline`).
    pub deadline: Option<U256>,
}

impl DecodedGuardChecks {
    /// Returns `true` iff the guard enforces at least one on-chain economic post-state bound
    /// (balance floor, max spend, balance delta, lending health, or debt cap).
    #[must_use]
    pub const fn has_economic_bound(&self) -> bool {
        self.min_output_checks > 0 || self.health_checks > 0
    }

    /// Returns `true` iff the guard enforces at least one non-deadline on-chain state check.
    #[must_use]
    pub const fn has_non_deadline_check(&self) -> bool {
        self.min_output_checks > 0
            || self.health_checks > 0
            || self.codehash_pins > 0
            || self.zero_allowance_checks > 0
    }
}

/// Decoded concrete non-vacuous checks extracted from `HpmPostConditionGuard` calldata (`FC-10`/`M2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedGuardDetails {
    /// Verified summary counts and selector.
    pub summary: DecodedGuardChecks,
    /// Decoded non-vacuous `BalanceFloorCheck` entries.
    pub balance_floors: Vec<BalanceFloorCheck>,
    /// Decoded non-vacuous `MaxSpendCheck` entries.
    pub max_spends: Vec<MaxSpendCheck>,
    /// Decoded non-vacuous `BalanceDeltaCheck` entries.
    pub balance_deltas: Vec<BalanceDeltaCheck>,
    /// Decoded non-vacuous `ZeroAllowanceCheck` entries.
    pub zero_allowances: Vec<ZeroAllowanceCheck>,
    /// Decoded non-vacuous `AaveHealthCheck` entries.
    pub aave_health_checks: Vec<AaveHealthCheck>,
    /// Decoded non-vacuous `CompoundLiquidityCheck` entries.
    pub compound_liquidity_checks: Vec<CompoundLiquidityCheck>,
    /// Decoded non-vacuous `DebtTokenCapCheck` entries.
    pub debt_token_caps: Vec<DebtTokenCapCheck>,
}

impl DecodedGuardDetails {
    const fn empty(summary: DecodedGuardChecks) -> Self {
        Self {
            summary,
            balance_floors: Vec::new(),
            max_spends: Vec::new(),
            balance_deltas: Vec::new(),
            zero_allowances: Vec::new(),
            aave_health_checks: Vec::new(),
            compound_liquidity_checks: Vec::new(),
            debt_token_caps: Vec::new(),
        }
    }

    /// Returns `true` iff a non-vacuous decoded check in this guard enforces `target` (`M2`).
    #[must_use]
    pub fn satisfies_bound_target(&self, target: GuardBoundTarget) -> bool {
        match target {
            GuardBoundTarget::OutputFloorOrDelta {
                token,
                account,
                min_bound,
            } => {
                if account.is_zero() || min_bound.is_zero() {
                    return false;
                }
                let floor_ok = self.balance_floors.iter().any(|c| {
                    c.token == token
                        && c.account == account
                        && !c.minPostBal.is_zero()
                        && c.minPostBal >= min_bound
                });
                let delta_ok = self.balance_deltas.iter().any(|c| {
                    c.token == token
                        && c.account == account
                        && !c.minIncrease.is_zero()
                        && c.minIncrease >= min_bound
                });
                floor_ok || delta_ok
            }
            GuardBoundTarget::MaxSpend {
                token,
                account,
                max_bound,
            } => {
                if account.is_zero() || max_bound == U256::MAX {
                    return false;
                }
                let spend_ok = self.max_spends.iter().any(|c| {
                    c.token == token
                        && c.account == account
                        && c.maxSpend < U256::MAX
                        && c.maxSpend <= max_bound
                });
                let delta_ok = self.balance_deltas.iter().any(|c| {
                    c.token == token
                        && c.account == account
                        && c.maxDecrease < U256::MAX
                        && c.maxDecrease <= max_bound
                });
                spend_ok || delta_ok
            }
            GuardBoundTarget::DebtCap {
                debt_token,
                account,
                max_debt_bound,
            } => {
                if debt_token.is_zero() || account.is_zero() || max_debt_bound == U256::MAX {
                    return false;
                }
                self.debt_token_caps.iter().any(|c| {
                    c.debtToken == debt_token
                        && c.account == account
                        && c.maxDebtBalance < U256::MAX
                        && c.maxDebtBalance <= max_debt_bound
                })
            }
            GuardBoundTarget::HealthTarget {
                market,
                account,
                min_health_or_liquidity,
            } => {
                if market.is_zero() || account.is_zero() || min_health_or_liquidity.is_zero() {
                    return false;
                }
                let aave_ok = self.aave_health_checks.iter().any(|c| {
                    c.pool == market
                        && c.account == account
                        && !c.minHealthFactor.is_zero()
                        && c.minHealthFactor >= min_health_or_liquidity
                });
                let comp_ok = self.compound_liquidity_checks.iter().any(|c| {
                    c.comptroller == market
                        && c.account == account
                        && !c.minLiquidity.is_zero()
                        && c.minLiquidity >= min_health_or_liquidity
                });
                aave_ok || comp_ok
            }
        }
    }

    /// Returns `true` iff this guard enforces a `ZeroAllowanceCheck` on `(token, owner, spender)`.
    #[must_use]
    pub fn has_zero_allowance_check(
        &self,
        token: Address,
        owner: Address,
        spender: Address,
    ) -> bool {
        self.zero_allowances
            .iter()
            .any(|c| c.token == token && c.owner == owner && c.spender == spender)
    }
}

/// Decodes and validates concrete `HpmPostConditionGuard` calldata against the allowlisted
/// Solidity ABI, returning summary counts (`FC-10`).
///
/// Rejects vacuous economic bounds (`minPostBal == 0`, gain `minIncrease == 0` with vacuous
/// decrease, `maxSpend == U256::MAX`, `minHealthFactor == 0` with vacuous debt ceiling,
/// `maxDebtBalance == U256::MAX`) fail-closed (`M2`).
///
/// # Errors
///
/// Returns [`LoweringError::MissingMandatoryPostConditionGuard`] (`E5001`) if the selector is not
/// allowlisted, ABI decoding fails, any check is vacuous/zero, or a modular check array is empty.
pub fn decode_and_verify_guard_calldata(
    calldata: &[u8],
) -> Result<DecodedGuardChecks, LoweringError> {
    decode_and_verify_guard_details(calldata).map(|d| d.summary)
}

/// Decodes and validates concrete `HpmPostConditionGuard` calldata, returning full decoded
/// non-vacuous check entries for per-slot bound matching (`FC-10` / `M2`).
///
/// # Errors
///
/// Returns [`LoweringError::MissingMandatoryPostConditionGuard`] (`E5001`) on unallowlisted
/// selector, invalid ABI encoding, vacuous economic bounds, or empty modular check arrays.
pub fn decode_and_verify_guard_details(
    calldata: &[u8],
) -> Result<DecodedGuardDetails, LoweringError> {
    let prefix =
        calldata
            .get(0..4)
            .ok_or_else(|| LoweringError::MissingMandatoryPostConditionGuard {
                code: DiagCode::E5001,
                detail: "HpmPostConditionGuard calldata shorter than 4-byte selector".to_owned(),
            })?;
    let selector = [
        prefix.first().copied().unwrap_or(0),
        prefix.get(1).copied().unwrap_or(0),
        prefix.get(2).copied().unwrap_or(0),
        prefix.get(3).copied().unwrap_or(0),
    ];
    if !is_allowlisted_guard_selector(selector) {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: format!(
                "selector 0x{} is not an allowlisted HpmPostConditionGuard entrypoint",
                hex::encode(selector)
            ),
        });
    }

    match selector {
        assertPostConditionsCall::SELECTOR => decode_assert_post_conditions(calldata),
        assertSnapshotPostConditionsCall::SELECTOR => decode_snapshot_post_conditions(calldata),
        assertDeadlineCall::SELECTOR => decode_assert_deadline(calldata),
        assertCodehashesCall::SELECTOR => decode_assert_codehashes(calldata),
        assertBalanceFloorsCall::SELECTOR => decode_balance_floors(calldata),
        assertMaxSpendsCall::SELECTOR => decode_max_spends(calldata),
        assertBalanceDeltasCall::SELECTOR => decode_balance_deltas(calldata),
        assertZeroAllowancesCall::SELECTOR => decode_zero_allowances(calldata),
        assertLendingInvariantsCall::SELECTOR => decode_lending_invariants(calldata),
        _ => Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: "unrecognized guard selector".to_owned(),
        }),
    }
}

fn decode_assert_post_conditions(calldata: &[u8]) -> Result<DecodedGuardDetails, LoweringError> {
    let call = assertPostConditionsCall::abi_decode(calldata).map_err(|err| {
        LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: format!("invalid assertPostConditions ABI calldata: {err}"),
        }
    })?;
    decode_post_condition_bundle(call.bundle, assertPostConditionsCall::SELECTOR, 0)
}

fn decode_snapshot_post_conditions(calldata: &[u8]) -> Result<DecodedGuardDetails, LoweringError> {
    let call = assertSnapshotPostConditionsCall::abi_decode_validate(calldata).map_err(|err| {
        LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: format!("invalid assertSnapshotPostConditions ABI calldata: {err}"),
        }
    })?;
    let b = call.bundle;
    if b.snapshotMaxSpends
        .iter()
        .any(|c| c.account.is_zero() || c.maxSpend == U256::MAX)
        || b.snapshotBalanceDeltas.iter().any(|c| {
            c.account.is_zero()
                || (!c.minIncrease.is_zero() && !c.maxDecrease.is_zero())
                || c.maxDecrease == U256::MAX
        })
    {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: "invalid snapshot-based spend or balance delta check".to_owned(),
        });
    }
    let snapshot_checks = b
        .snapshotMaxSpends
        .len()
        .saturating_add(b.snapshotBalanceDeltas.len());
    decode_post_condition_bundle(
        PostConditionBundle {
            deadline: b.deadline,
            codeChecks: b.codeChecks,
            beaconChecks: b.beaconChecks,
            diamondChecks: b.diamondChecks,
            balanceFloors: b.balanceFloors,
            zeroAllowances: b.zeroAllowances,
            aaveHealthChecks: b.aaveHealthChecks,
            compoundLiquidityChecks: b.compoundLiquidityChecks,
            debtTokenCaps: b.debtTokenCaps,
            ..PostConditionBundle::default()
        },
        assertSnapshotPostConditionsCall::SELECTOR,
        snapshot_checks,
    )
}

fn decode_post_condition_bundle(
    b: PostConditionBundle,
    selector: [u8; 4],
    snapshot_checks: usize,
) -> Result<DecodedGuardDetails, LoweringError> {
    if b.deadline.is_zero() {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: "assertPostConditions deadline must be non-zero".to_owned(),
        });
    }
    validate_codehash_entries(&b.codeChecks, &b.beaconChecks, &b.diamondChecks)?;
    validate_balance_floor_entries(&b.balanceFloors)?;
    validate_max_spend_entries(&b.maxSpends)?;
    validate_balance_delta_entries(&b.balanceDeltas)?;
    validate_zero_allowance_entries(&b.zeroAllowances)?;
    validate_lending_entries(
        &b.aaveHealthChecks,
        &b.compoundLiquidityChecks,
        &b.debtTokenCaps,
    )?;

    let min_output_checks = checked_count_sum(&[
        b.balanceFloors.len(),
        b.maxSpends.len(),
        b.balanceDeltas.len(),
        snapshot_checks,
    ])?;
    let health_checks = checked_count_sum(&[
        b.aaveHealthChecks.len(),
        b.compoundLiquidityChecks.len(),
        b.debtTokenCaps.len(),
    ])?;
    let codehash_pins = checked_count_sum(&[
        b.codeChecks.len(),
        b.beaconChecks.len(),
        b.diamondChecks.len(),
    ])?;
    let zero_allowance_checks = u32::try_from(b.zeroAllowances.len())
        .map_err(|_| LoweringError::InvalidCallSpec("zeroAllowances count overflow".to_owned()))?;

    let summary = DecodedGuardChecks {
        selector,
        min_output_checks,
        health_checks,
        codehash_pins,
        zero_allowance_checks,
        deadline: Some(b.deadline),
    };
    Ok(DecodedGuardDetails {
        summary,
        balance_floors: b.balanceFloors,
        max_spends: b.maxSpends,
        balance_deltas: b.balanceDeltas,
        zero_allowances: b.zeroAllowances,
        aave_health_checks: b.aaveHealthChecks,
        compound_liquidity_checks: b.compoundLiquidityChecks,
        debt_token_caps: b.debtTokenCaps,
    })
}

fn decode_assert_deadline(calldata: &[u8]) -> Result<DecodedGuardDetails, LoweringError> {
    let call = assertDeadlineCall::abi_decode(calldata).map_err(|err| {
        LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: format!("invalid assertDeadline ABI calldata: {err}"),
        }
    })?;
    if call.deadline.is_zero() {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: "assertDeadline deadline must be non-zero".to_owned(),
        });
    }
    Ok(DecodedGuardDetails::empty(DecodedGuardChecks {
        selector: assertDeadlineCall::SELECTOR,
        min_output_checks: 0,
        health_checks: 0,
        codehash_pins: 0,
        zero_allowance_checks: 0,
        deadline: Some(call.deadline),
    }))
}

fn decode_assert_codehashes(calldata: &[u8]) -> Result<DecodedGuardDetails, LoweringError> {
    let call = assertCodehashesCall::abi_decode(calldata).map_err(|err| {
        LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: format!("invalid assertCodehashes ABI calldata: {err}"),
        }
    })?;
    validate_codehash_entries(&call.codeChecks, &call.beaconChecks, &call.diamondChecks)?;
    let codehash_pins = checked_count_sum(&[
        call.codeChecks.len(),
        call.beaconChecks.len(),
        call.diamondChecks.len(),
    ])?;
    if codehash_pins == 0 {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: "assertCodehashes requires at least one pinned contract/beacon/diamond check"
                .to_owned(),
        });
    }
    Ok(DecodedGuardDetails::empty(DecodedGuardChecks {
        selector: assertCodehashesCall::SELECTOR,
        min_output_checks: 0,
        health_checks: 0,
        codehash_pins,
        zero_allowance_checks: 0,
        deadline: None,
    }))
}

fn decode_balance_floors(calldata: &[u8]) -> Result<DecodedGuardDetails, LoweringError> {
    let call = assertBalanceFloorsCall::abi_decode(calldata).map_err(|err| {
        LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: format!("invalid assertBalanceFloors ABI calldata: {err}"),
        }
    })?;
    validate_balance_floor_entries(&call.checks)?;
    let count = checked_non_empty_count(call.checks.len(), "assertBalanceFloors")?;
    let mut details = DecodedGuardDetails::empty(DecodedGuardChecks {
        selector: assertBalanceFloorsCall::SELECTOR,
        min_output_checks: count,
        health_checks: 0,
        codehash_pins: 0,
        zero_allowance_checks: 0,
        deadline: None,
    });
    details.balance_floors = call.checks;
    Ok(details)
}

fn decode_max_spends(calldata: &[u8]) -> Result<DecodedGuardDetails, LoweringError> {
    let call = assertMaxSpendsCall::abi_decode(calldata).map_err(|err| {
        LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: format!("invalid assertMaxSpends ABI calldata: {err}"),
        }
    })?;
    validate_max_spend_entries(&call.checks)?;
    let count = checked_non_empty_count(call.checks.len(), "assertMaxSpends")?;
    let mut details = DecodedGuardDetails::empty(DecodedGuardChecks {
        selector: assertMaxSpendsCall::SELECTOR,
        min_output_checks: count,
        health_checks: 0,
        codehash_pins: 0,
        zero_allowance_checks: 0,
        deadline: None,
    });
    details.max_spends = call.checks;
    Ok(details)
}

fn decode_balance_deltas(calldata: &[u8]) -> Result<DecodedGuardDetails, LoweringError> {
    let call = assertBalanceDeltasCall::abi_decode(calldata).map_err(|err| {
        LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: format!("invalid assertBalanceDeltas ABI calldata: {err}"),
        }
    })?;
    validate_balance_delta_entries(&call.checks)?;
    let count = checked_non_empty_count(call.checks.len(), "assertBalanceDeltas")?;
    let mut details = DecodedGuardDetails::empty(DecodedGuardChecks {
        selector: assertBalanceDeltasCall::SELECTOR,
        min_output_checks: count,
        health_checks: 0,
        codehash_pins: 0,
        zero_allowance_checks: 0,
        deadline: None,
    });
    details.balance_deltas = call.checks;
    Ok(details)
}

fn decode_zero_allowances(calldata: &[u8]) -> Result<DecodedGuardDetails, LoweringError> {
    let call = assertZeroAllowancesCall::abi_decode(calldata).map_err(|err| {
        LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: format!("invalid assertZeroAllowances ABI calldata: {err}"),
        }
    })?;
    validate_zero_allowance_entries(&call.checks)?;
    let count = checked_non_empty_count(call.checks.len(), "assertZeroAllowances")?;
    let mut details = DecodedGuardDetails::empty(DecodedGuardChecks {
        selector: assertZeroAllowancesCall::SELECTOR,
        min_output_checks: 0,
        health_checks: 0,
        codehash_pins: 0,
        zero_allowance_checks: count,
        deadline: None,
    });
    details.zero_allowances = call.checks;
    Ok(details)
}

fn decode_lending_invariants(calldata: &[u8]) -> Result<DecodedGuardDetails, LoweringError> {
    let call = assertLendingInvariantsCall::abi_decode(calldata).map_err(|err| {
        LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: format!("invalid assertLendingInvariants ABI calldata: {err}"),
        }
    })?;
    validate_lending_entries(&call.aaveChecks, &call.compoundChecks, &call.debtCaps)?;
    let health_checks = checked_count_sum(&[
        call.aaveChecks.len(),
        call.compoundChecks.len(),
        call.debtCaps.len(),
    ])?;
    if health_checks == 0 {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: "assertLendingInvariants requires at least one lending or debt-cap check"
                .to_owned(),
        });
    }
    let mut details = DecodedGuardDetails::empty(DecodedGuardChecks {
        selector: assertLendingInvariantsCall::SELECTOR,
        min_output_checks: 0,
        health_checks,
        codehash_pins: 0,
        zero_allowance_checks: 0,
        deadline: None,
    });
    details.aave_health_checks = call.aaveChecks;
    details.compound_liquidity_checks = call.compoundChecks;
    details.debt_token_caps = call.debtCaps;
    Ok(details)
}

fn validate_balance_floor_entries(checks: &[BalanceFloorCheck]) -> Result<(), LoweringError> {
    for c in checks {
        if c.account.is_zero() || c.minPostBal.is_zero() {
            return Err(LoweringError::MissingMandatoryPostConditionGuard {
                code: DiagCode::E5001,
                detail: "vacuous BalanceFloorCheck rejected: requires non-zero account and minPostBal > 0 (M2)"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_max_spend_entries(checks: &[MaxSpendCheck]) -> Result<(), LoweringError> {
    for c in checks {
        if c.account.is_zero() || c.maxSpend == U256::MAX {
            return Err(LoweringError::MissingMandatoryPostConditionGuard {
                code: DiagCode::E5001,
                detail: "vacuous MaxSpendCheck rejected: requires non-zero account and maxSpend < U256::MAX (M2)"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_balance_delta_entries(checks: &[BalanceDeltaCheck]) -> Result<(), LoweringError> {
    for c in checks {
        if c.account.is_zero() || (c.minIncrease.is_zero() && c.maxDecrease == U256::MAX) {
            return Err(LoweringError::MissingMandatoryPostConditionGuard {
                code: DiagCode::E5001,
                detail: "vacuous BalanceDeltaCheck rejected: requires non-zero account and either minIncrease > 0 or maxDecrease < U256::MAX (M2)"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_zero_allowance_entries(checks: &[ZeroAllowanceCheck]) -> Result<(), LoweringError> {
    for c in checks {
        if c.token.is_zero() || c.owner.is_zero() || c.spender.is_zero() {
            return Err(LoweringError::MissingMandatoryPostConditionGuard {
                code: DiagCode::E5001,
                detail: "ZeroAllowanceCheck requires non-zero token, owner, and spender".to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_lending_entries(
    aave_checks: &[AaveHealthCheck],
    compound_checks: &[CompoundLiquidityCheck],
    debt_caps: &[DebtTokenCapCheck],
) -> Result<(), LoweringError> {
    for c in aave_checks {
        if c.pool.is_zero()
            || c.account.is_zero()
            || (c.minHealthFactor.is_zero() && c.maxTotalDebtBase == U256::MAX)
        {
            return Err(LoweringError::MissingMandatoryPostConditionGuard {
                code: DiagCode::E5001,
                detail: "vacuous AaveHealthCheck rejected: requires non-zero pool/account and minHealthFactor > 0 or maxTotalDebtBase < U256::MAX (M2)"
                    .to_owned(),
            });
        }
    }
    for c in compound_checks {
        if c.comptroller.is_zero()
            || c.account.is_zero()
            || (c.minLiquidity.is_zero() && c.maxShortfall == U256::MAX)
        {
            return Err(LoweringError::MissingMandatoryPostConditionGuard {
                code: DiagCode::E5001,
                detail: "vacuous CompoundLiquidityCheck rejected: requires non-zero comptroller/account and minLiquidity > 0 or maxShortfall < U256::MAX (M2)"
                    .to_owned(),
            });
        }
    }
    for c in debt_caps {
        if c.debtToken.is_zero() || c.account.is_zero() || c.maxDebtBalance == U256::MAX {
            return Err(LoweringError::MissingMandatoryPostConditionGuard {
                code: DiagCode::E5001,
                detail: "vacuous DebtTokenCapCheck rejected: requires non-zero debtToken/account and maxDebtBalance < U256::MAX (M2)"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_codehash_entries(
    code_checks: &[CodehashCheck],
    beacon_checks: &[BeaconCodehashCheck],
    diamond_checks: &[DiamondFacetCheck],
) -> Result<(), LoweringError> {
    for c in code_checks {
        if c.target.is_zero() || is_empty_or_zero_codehash(c.expectedHash) {
            return Err(LoweringError::MissingMandatoryPostConditionGuard {
                code: DiagCode::E5001,
                detail: "CodehashCheck requires non-zero target and non-empty expectedHash"
                    .to_owned(),
            });
        }
    }
    for b in beacon_checks {
        if b.proxy.is_zero()
            || b.expectedBeacon.is_zero()
            || b.beaconLookupSelector == [0u8; 4]
            || is_empty_or_zero_codehash(b.expectedProxyHash)
            || is_empty_or_zero_codehash(b.expectedBeaconHash)
            || is_empty_or_zero_codehash(b.expectedImplHash)
        {
            return Err(LoweringError::MissingMandatoryPostConditionGuard {
                code: DiagCode::E5001,
                detail: "BeaconCodehashCheck requires non-zero proxy, selector, beacon, and non-empty proxy/beacon/impl hashes".to_owned(),
            });
        }
    }
    for d in diamond_checks {
        if d.diamond.is_zero()
            || d.selector == [0u8; 4]
            || is_empty_or_zero_codehash(d.expectedFacetHash)
        {
            return Err(LoweringError::MissingMandatoryPostConditionGuard {
                code: DiagCode::E5001,
                detail: "DiamondFacetCheck requires non-zero diamond, selector, and non-empty expectedFacetHash".to_owned(),
            });
        }
    }
    Ok(())
}

fn checked_count_sum(counts: &[usize]) -> Result<u32, LoweringError> {
    let mut sum: usize = 0;
    for &c in counts {
        sum = sum.checked_add(c).ok_or_else(|| {
            LoweringError::InvalidCallSpec("guard check count overflow".to_owned())
        })?;
    }
    u32::try_from(sum)
        .map_err(|_| LoweringError::InvalidCallSpec("guard check count exceeds u32".to_owned()))
}

fn checked_non_empty_count(count: usize, fn_name: &str) -> Result<u32, LoweringError> {
    if count == 0 {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: format!("{fn_name} requires at least one non-empty check entry"),
        });
    }
    u32::try_from(count)
        .map_err(|_| LoweringError::InvalidCallSpec("guard check count exceeds u32".to_owned()))
}

/// Builds a pinned [`LoweringCall`] invoking `HpmPostConditionGuard.assertPostConditions(bundle)`
/// that lowers byte-identically on `Multicall3`, `Weiroll`, and `Makina`.
#[must_use]
pub fn build_assert_post_conditions_call(
    guard_address: Address,
    bundle: &PostConditionBundle,
) -> LoweringCall {
    let encoded_full = assertPostConditionsCall {
        bundle: bundle.clone(),
    }
    .abi_encode();
    // Strip 4-byte selector + 32-byte leading dynamic tuple offset (`0x20`).
    let tail = encoded_full
        .get(36..)
        .map_or_default(Bytes::copy_from_slice);
    LoweringCall {
        target: guard_address,
        selector: Some(assertPostConditionsCall::SELECTOR),
        raw_calldata_override: None,
        call_kind: CallKind::StaticCall,
        native_value: U256::ZERO,
        args: vec![CallArg::AbiEncodedDynamicTail {
            data: tail,
            role: CallArgRole::GenericStaticWord,
            mutability: ArgMutability::Pinned,
        }],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    }
}

/// Builds a complete [`PostConditionGuardSpec`] for `HpmPostConditionGuard.assertPostConditions`
/// with exact check counts derived directly from `bundle`.
#[must_use]
pub fn build_post_condition_guard_spec(
    guard_address: Address,
    bundle: &PostConditionBundle,
) -> PostConditionGuardSpec {
    let min_output_check_count = u32::try_from(
        bundle
            .balanceFloors
            .len()
            .saturating_add(bundle.maxSpends.len())
            .saturating_add(bundle.balanceDeltas.len()),
    )
    .unwrap_or(u32::MAX);
    let health_check_count = u32::try_from(
        bundle
            .aaveHealthChecks
            .len()
            .saturating_add(bundle.compoundLiquidityChecks.len())
            .saturating_add(bundle.debtTokenCaps.len()),
    )
    .unwrap_or(u32::MAX);
    let codehash_pin_count = u32::try_from(
        bundle
            .codeChecks
            .len()
            .saturating_add(bundle.beaconChecks.len())
            .saturating_add(bundle.diamondChecks.len()),
    )
    .unwrap_or(u32::MAX);

    PostConditionGuardSpec {
        guard_address,
        guard_call: build_assert_post_conditions_call(guard_address, bundle),
        min_output_check_count,
        health_check_count,
        codehash_pin_count,
        slot_bindings: Vec::new(),
    }
}

/// Builds a pinned [`LoweringCall`] invoking `HpmPostConditionGuard.assertLendingInvariants`.
#[must_use]
pub fn build_assert_lending_invariants_call(
    guard_address: Address,
    aave_checks: &[AaveHealthCheck],
    compound_checks: &[CompoundLiquidityCheck],
    debt_caps: &[DebtTokenCapCheck],
) -> LoweringCall {
    let tail_aave = strip_single_array_offset(&aave_checks.to_vec().abi_encode());
    let tail_comp = strip_single_array_offset(&compound_checks.to_vec().abi_encode());
    let tail_debt = strip_single_array_offset(&debt_caps.to_vec().abi_encode());
    LoweringCall {
        target: guard_address,
        selector: Some(assertLendingInvariantsCall::SELECTOR),
        raw_calldata_override: None,
        call_kind: CallKind::StaticCall,
        native_value: U256::ZERO,
        args: vec![
            CallArg::AbiEncodedDynamicTail {
                data: tail_aave,
                role: CallArgRole::GenericStaticWord,
                mutability: ArgMutability::Pinned,
            },
            CallArg::AbiEncodedDynamicTail {
                data: tail_comp,
                role: CallArgRole::GenericStaticWord,
                mutability: ArgMutability::Pinned,
            },
            CallArg::AbiEncodedDynamicTail {
                data: tail_debt,
                role: CallArgRole::GenericStaticWord,
                mutability: ArgMutability::Pinned,
            },
        ],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    }
}

/// Builds a [`PostConditionGuardSpec`] invoking `HpmPostConditionGuard.assertDeadline(deadline)`
/// (zero economic/health/codehash checks).
#[must_use]
pub fn build_assert_deadline_guard_spec(
    guard_address: Address,
    deadline: U256,
) -> PostConditionGuardSpec {
    PostConditionGuardSpec {
        guard_address,
        guard_call: LoweringCall {
            target: guard_address,
            selector: Some(assertDeadlineCall::SELECTOR),
            raw_calldata_override: None,
            call_kind: CallKind::StaticCall,
            native_value: U256::ZERO,
            args: vec![CallArg::u256(
                deadline,
                CallArgRole::Deadline,
                ArgMutability::Pinned,
            )],
            return_mode: ReturnCaptureMode::Discard,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        },
        min_output_check_count: 0,
        health_check_count: 0,
        codehash_pin_count: 0,
        slot_bindings: Vec::new(),
    }
}

fn strip_single_array_offset(abi_encoded_array: &[u8]) -> Bytes {
    abi_encoded_array
        .get(32..)
        .map_or_default(Bytes::copy_from_slice)
}
