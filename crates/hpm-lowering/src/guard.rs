//! Exact Solidity ABI types, selector allowlist, calldata decoder, and builders for
//! `HpmPostConditionGuard` (`contracts/src/HpmPostConditionGuard.sol`, `FC-02`, `FC-10`).
//!
//! Guarantees that lowering seals ONLY allowlisted `HpmPostConditionGuard` view selectors whose
//! concrete ABI-decoded checks match `PostConditionCommitment` counts 1:1.

use std::collections::{HashMap, HashSet};

use alloy_primitives::{Address, U256};
use alloy_sol_types::{SolCall, SolValue, sol};
use bytes::Bytes;
use hpm_domain::DiagCode;
use hpm_registry::is_empty_or_zero_codehash;

use crate::error::LoweringError;
use crate::makina::{write_abi_address, write_abi_usize};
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

    /// Asserts `target` runtime bytecode hash differs from `expectedOldCodehash`
    /// (`HpmPostConditionGuardV2.CodehashChangedCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct CodehashChangedCheck {
        address target;
        bytes32 expectedOldCodehash;
    }

    /// Asserts ERC-20 `token.balanceOf(account) <= maxBalance`
    /// (`HpmPostConditionGuardV2.Erc20BalanceAtMostCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct Erc20BalanceAtMostCheck {
        address token;
        address account;
        uint256 maxBalance;
    }

    /// Asserts ERC-4626 `vault.convertToAssets(scaleShares) <= maxAssetsOut`
    /// (`HpmPostConditionGuardV2.Erc4626ShareRateAtMostCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct Erc4626ShareRateAtMostCheck {
        address vault;
        uint256 scaleShares;
        uint256 maxAssetsOut;
    }

    /// Generic stateless `STATICCALL` comparator asserting the 32-byte word at 0-based
    /// `wordOffset` (`byteOffset = uint256(wordOffset) * 32`) is `<= maxValue`
    /// (`HpmPostConditionGuardV2.StaticCallUintLeCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct StaticCallUintLeCheck {
        address target;
        bytes callData;
        uint16 wordOffset;
        uint256 maxValue;
    }

    /// Generic stateless `STATICCALL` comparator asserting the 32-byte word at 0-based
    /// `wordOffset` (`byteOffset = uint256(wordOffset) * 32`) is `>= minValue`
    /// (`HpmPostConditionGuardV2.StaticCallUintGeCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct StaticCallUintGeCheck {
        address target;
        bytes callData;
        uint16 wordOffset;
        uint256 minValue;
    }

    /// Generic stateless `STATICCALL` comparator asserting exact signed two's-complement
    /// `|wordA - wordB| >= minAbsDiff` across two 32-byte words at 0-based offsets `offA` and
    /// `offB` (`HpmPostConditionGuardV2.StaticCallIntAbsDiffGeCheck`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct StaticCallIntAbsDiffGeCheck {
        address targetA;
        bytes callA;
        uint16 offA;
        address targetB;
        bytes callB;
        uint16 offB;
        uint256 minAbsDiff;
    }

    /// Complete atomic v2 precondition bundle checked in a single `STATICCALL` at the opening of
    /// an emergency unwind batch (`HpmPostConditionGuardV2.PreconditionBundle`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct PreconditionBundle {
        uint256 deadline;
        CodehashChangedCheck[] codehashChangedChecks;
        Erc20BalanceAtMostCheck[] erc20BalanceAtMostChecks;
        Erc4626ShareRateAtMostCheck[] erc4626ShareRateAtMostChecks;
        StaticCallUintLeCheck[] staticCallUintLeChecks;
        StaticCallUintGeCheck[] staticCallUintGeChecks;
        StaticCallIntAbsDiffGeCheck[] staticCallIntAbsDiffGeChecks;
    }

    /// `HpmPostConditionGuardV2.assertCodehashChanged(address,bytes32)`
    function assertCodehashChanged(address target, bytes32 expectedOldCodehash) external view;

    /// `HpmPostConditionGuardV2.assertErc20BalanceAtMost(address,address,uint256)`
    function assertErc20BalanceAtMost(address token, address account, uint256 maxBalance) external view;

    /// `HpmPostConditionGuardV2.assertErc4626ShareRateAtMost(address,uint256,uint256)`
    function assertErc4626ShareRateAtMost(
        address vault,
        uint256 scaleShares,
        uint256 maxAssetsOut
    ) external view;

    /// `HpmPostConditionGuardV2.assertStaticCallUintLe(address,bytes,uint16,uint256)`
    function assertStaticCallUintLe(
        address target,
        bytes callData,
        uint16 wordOffset,
        uint256 maxValue
    ) external view;

    /// `HpmPostConditionGuardV2.assertStaticCallUintGe(address,bytes,uint16,uint256)`
    function assertStaticCallUintGe(
        address target,
        bytes callData,
        uint16 wordOffset,
        uint256 minValue
    ) external view;

    /// `HpmPostConditionGuardV2.assertStaticCallIntAbsDiffGe(address,bytes,uint16,address,bytes,uint16,uint256)`
    function assertStaticCallIntAbsDiffGe(
        address targetA,
        bytes callA,
        uint16 offA,
        address targetB,
        bytes callB,
        uint16 offB,
        uint256 minAbsDiff
    ) external view;

    /// `HpmPostConditionGuardV2.assertPreconditions(PreconditionBundle)`
    function assertPreconditions(PreconditionBundle bundle) external view;
}

/// Allowlist of stateless v2 precondition view entrypoints on `HpmPostConditionGuardV2.sol`
/// (`SPEC-14 §3.5–3.6`, `ADR-030`).
pub const ALLOWLISTED_GUARD_V2_PRECONDITION_SELECTORS: [[u8; 4]; 7] = [
    assertCodehashChangedCall::SELECTOR,
    assertErc20BalanceAtMostCall::SELECTOR,
    assertErc4626ShareRateAtMostCall::SELECTOR,
    assertStaticCallUintLeCall::SELECTOR,
    assertStaticCallUintGeCall::SELECTOR,
    assertStaticCallIntAbsDiffGeCall::SELECTOR,
    assertPreconditionsCall::SELECTOR,
];

/// Returns `true` iff `selector` is one of the allowlisted `HpmPostConditionGuardV2` stateless
/// precondition entrypoints.
#[must_use]
pub const fn is_allowlisted_guard_v2_precondition_selector(selector: [u8; 4]) -> bool {
    matches!(
        selector,
        assertCodehashChangedCall::SELECTOR
            | assertErc20BalanceAtMostCall::SELECTOR
            | assertErc4626ShareRateAtMostCall::SELECTOR
            | assertStaticCallUintLeCall::SELECTOR
            | assertStaticCallUintGeCall::SELECTOR
            | assertStaticCallIntAbsDiffGeCall::SELECTOR
            | assertPreconditionsCall::SELECTOR
    )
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

    /// Total number of decoded per-check entries across all guard check vectors.
    pub(crate) const fn total_check_entries(&self) -> usize {
        self.balance_floors
            .len()
            .saturating_add(self.max_spends.len())
            .saturating_add(self.balance_deltas.len())
            .saturating_add(self.zero_allowances.len())
            .saturating_add(self.aave_health_checks.len())
            .saturating_add(self.compound_liquidity_checks.len())
            .saturating_add(self.debt_token_caps.len())
    }
}

/// Minimum decoded check entries before building `O(1)` hash indexes for repeated queries.
pub(crate) const GUARD_INDEX_THRESHOLD: usize = 32;

/// Pre-indexed `O(1)` view over [`DecodedGuardDetails`] eliminating `O(C * G)` repeated scans.
#[derive(Debug)]
pub(crate) struct DecodedGuardIndex {
    /// Maximum non-zero `minPostBal` or `minIncrease` per `(token, account)`.
    max_output_floor_or_delta: HashMap<(Address, Address), U256>,
    /// Minimum strict (`< U256::MAX`) `maxSpend` or `maxDecrease` per `(token, account)`.
    min_max_spend: HashMap<(Address, Address), U256>,
    /// Minimum strict (`< U256::MAX`) `maxDebtBalance` per `(debt_token, account)`.
    min_debt_cap: HashMap<(Address, Address), U256>,
    /// Maximum non-zero `minHealthFactor` or `minLiquidity` per `(market, account)`.
    max_health_target: HashMap<(Address, Address), U256>,
    /// Present `(token, owner, spender)` zero-allowance assertions.
    zero_allowances: HashSet<(Address, Address, Address)>,
}

fn record_max_nonzero(
    map: &mut HashMap<(Address, Address), U256>,
    key: (Address, Address),
    v: U256,
) {
    if v.is_zero() {
        return;
    }
    map.entry(key)
        .and_modify(|cur| {
            if v > *cur {
                *cur = v;
            }
        })
        .or_insert(v);
}

fn record_min_bounded(
    map: &mut HashMap<(Address, Address), U256>,
    key: (Address, Address),
    v: U256,
) {
    if v == U256::MAX {
        return;
    }
    map.entry(key)
        .and_modify(|cur| {
            if v < *cur {
                *cur = v;
            }
        })
        .or_insert(v);
}

impl DecodedGuardIndex {
    /// Builds `O(1)` hash indexes over all non-vacuous checks in `details` in `O(G)` time.
    pub(crate) fn from_details(details: &DecodedGuardDetails) -> Self {
        let floor_cap = details
            .balance_floors
            .len()
            .saturating_add(details.balance_deltas.len());
        let mut max_output_floor_or_delta = HashMap::with_capacity(floor_cap);
        for c in &details.balance_floors {
            record_max_nonzero(
                &mut max_output_floor_or_delta,
                (c.token, c.account),
                c.minPostBal,
            );
        }
        for c in &details.balance_deltas {
            record_max_nonzero(
                &mut max_output_floor_or_delta,
                (c.token, c.account),
                c.minIncrease,
            );
        }

        let spend_cap = details
            .max_spends
            .len()
            .saturating_add(details.balance_deltas.len());
        let mut min_max_spend = HashMap::with_capacity(spend_cap);
        for c in &details.max_spends {
            record_min_bounded(&mut min_max_spend, (c.token, c.account), c.maxSpend);
        }
        for c in &details.balance_deltas {
            record_min_bounded(&mut min_max_spend, (c.token, c.account), c.maxDecrease);
        }

        let mut min_debt_cap = HashMap::with_capacity(details.debt_token_caps.len());
        for c in &details.debt_token_caps {
            record_min_bounded(
                &mut min_debt_cap,
                (c.debtToken, c.account),
                c.maxDebtBalance,
            );
        }

        let health_cap = details
            .aave_health_checks
            .len()
            .saturating_add(details.compound_liquidity_checks.len());
        let mut max_health_target = HashMap::with_capacity(health_cap);
        for c in &details.aave_health_checks {
            record_max_nonzero(
                &mut max_health_target,
                (c.pool, c.account),
                c.minHealthFactor,
            );
        }
        for c in &details.compound_liquidity_checks {
            record_max_nonzero(
                &mut max_health_target,
                (c.comptroller, c.account),
                c.minLiquidity,
            );
        }

        let mut zero_allowances = HashSet::with_capacity(details.zero_allowances.len());
        for c in &details.zero_allowances {
            zero_allowances.insert((c.token, c.owner, c.spender));
        }

        Self {
            max_output_floor_or_delta,
            min_max_spend,
            min_debt_cap,
            max_health_target,
            zero_allowances,
        }
    }

    /// `O(1)` equivalent of [`DecodedGuardDetails::satisfies_bound_target`].
    #[must_use]
    pub(crate) fn satisfies_bound_target(&self, target: GuardBoundTarget) -> bool {
        match target {
            GuardBoundTarget::OutputFloorOrDelta {
                token,
                account,
                min_bound,
            } => {
                !account.is_zero()
                    && !min_bound.is_zero()
                    && self
                        .max_output_floor_or_delta
                        .get(&(token, account))
                        .is_some_and(|&best| best >= min_bound)
            }
            GuardBoundTarget::MaxSpend {
                token,
                account,
                max_bound,
            } => {
                !account.is_zero()
                    && max_bound < U256::MAX
                    && self
                        .min_max_spend
                        .get(&(token, account))
                        .is_some_and(|&best| best <= max_bound)
            }
            GuardBoundTarget::DebtCap {
                debt_token,
                account,
                max_debt_bound,
            } => {
                !debt_token.is_zero()
                    && !account.is_zero()
                    && max_debt_bound < U256::MAX
                    && self
                        .min_debt_cap
                        .get(&(debt_token, account))
                        .is_some_and(|&best| best <= max_debt_bound)
            }
            GuardBoundTarget::HealthTarget {
                market,
                account,
                min_health_or_liquidity,
            } => {
                !market.is_zero()
                    && !account.is_zero()
                    && !min_health_or_liquidity.is_zero()
                    && self
                        .max_health_target
                        .get(&(market, account))
                        .is_some_and(|&best| best >= min_health_or_liquidity)
            }
        }
    }

    /// `O(1)` equivalent of [`DecodedGuardDetails::has_zero_allowance_check`].
    #[must_use]
    pub(crate) fn has_zero_allowance_check(
        &self,
        token: Address,
        owner: Address,
        spender: Address,
    ) -> bool {
        self.zero_allowances.contains(&(token, owner, spender))
    }
}

/// Adaptive lookup over [`DecodedGuardDetails`]: zero-allocation slice scan for small guards,
/// `O(1)` indexed lookup for large guards.
#[derive(Debug)]
pub(crate) enum DecodedGuardLookup<'a> {
    /// Direct slice scan (zero heap allocations).
    Direct(&'a DecodedGuardDetails),
    /// Pre-indexed `O(1)` lookup tables.
    Indexed(Box<DecodedGuardIndex>),
}

impl<'a> DecodedGuardLookup<'a> {
    /// Returns an indexed lookup when `details` exceeds [`GUARD_INDEX_THRESHOLD`], else a
    /// zero-allocation direct view.
    pub(crate) fn adaptive(details: &'a DecodedGuardDetails) -> Self {
        if details.total_check_entries() > GUARD_INDEX_THRESHOLD {
            Self::Indexed(Box::new(DecodedGuardIndex::from_details(details)))
        } else {
            Self::Direct(details)
        }
    }

    #[must_use]
    pub(crate) fn satisfies_bound_target(&self, target: GuardBoundTarget) -> bool {
        match self {
            Self::Direct(details) => details.satisfies_bound_target(target),
            Self::Indexed(index) => index.satisfies_bound_target(target),
        }
    }

    #[must_use]
    pub(crate) fn has_zero_allowance_check(
        &self,
        token: Address,
        owner: Address,
        spender: Address,
    ) -> bool {
        match self {
            Self::Direct(details) => details.has_zero_allowance_check(token, owner, spender),
            Self::Indexed(index) => index.has_zero_allowance_check(token, owner, spender),
        }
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
///
/// Encodes directly from `&PostConditionBundle` without cloning its 10 internal check vectors.
#[must_use]
pub fn build_assert_post_conditions_call(
    guard_address: Address,
    bundle: &PostConditionBundle,
) -> LoweringCall {
    let tail = Bytes::from(bundle.abi_encode_params());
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
    let tail_aave = encode_aave_checks_tail(aave_checks);
    let tail_comp = encode_compound_checks_tail(compound_checks);
    let tail_debt = encode_debt_caps_tail(debt_caps);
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

/// Builds a pinned [`LoweringCall`] invoking `HpmPostConditionGuardV2.assertPreconditions(bundle)`
/// that lowers byte-identically on `Multicall3`, `Weiroll`, and `Makina`.
///
/// Takes `bundle` by value and encodes the tuple tail directly in one allocation without copying.
#[expect(
    clippy::needless_pass_by_value,
    reason = "preserves public by-value API while borrowing during direct ABI encoding"
)]
#[must_use]
pub fn build_assert_preconditions_call(
    guard_v2_address: Address,
    bundle: PreconditionBundle,
) -> LoweringCall {
    let tail = Bytes::from(bundle.abi_encode_params());
    LoweringCall {
        target: guard_v2_address,
        selector: Some(assertPreconditionsCall::SELECTOR),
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

fn encode_aave_checks_tail(checks: &[AaveHealthCheck]) -> Bytes {
    let mut out = Vec::with_capacity(32usize.saturating_add(checks.len().saturating_mul(128)));
    write_abi_usize(&mut out, checks.len());
    for c in checks {
        write_abi_address(&mut out, c.pool);
        write_abi_address(&mut out, c.account);
        out.extend_from_slice(&c.minHealthFactor.to_be_bytes::<32>());
        out.extend_from_slice(&c.maxTotalDebtBase.to_be_bytes::<32>());
    }
    Bytes::from(out)
}

fn encode_compound_checks_tail(checks: &[CompoundLiquidityCheck]) -> Bytes {
    let mut out = Vec::with_capacity(32usize.saturating_add(checks.len().saturating_mul(128)));
    write_abi_usize(&mut out, checks.len());
    for c in checks {
        write_abi_address(&mut out, c.comptroller);
        write_abi_address(&mut out, c.account);
        out.extend_from_slice(&c.minLiquidity.to_be_bytes::<32>());
        out.extend_from_slice(&c.maxShortfall.to_be_bytes::<32>());
    }
    Bytes::from(out)
}

fn encode_debt_caps_tail(checks: &[DebtTokenCapCheck]) -> Bytes {
    let mut out = Vec::with_capacity(32usize.saturating_add(checks.len().saturating_mul(96)));
    write_abi_usize(&mut out, checks.len());
    for c in checks {
        write_abi_address(&mut out, c.debtToken);
        write_abi_address(&mut out, c.account);
        out.extend_from_slice(&c.maxDebtBalance.to_be_bytes::<32>());
    }
    Bytes::from(out)
}

#[cfg(test)]
mod v2_tests {
    use alloy_primitives::{B256, address, b256};

    use super::*;

    #[test]
    fn guard_v2_precondition_selectors_match_compiled_contract() {
        assert_eq!(
            assertCodehashChangedCall::SELECTOR,
            [0x3b, 0xc9, 0x96, 0xc5],
            "assertCodehashChanged(address,bytes32)"
        );
        assert_eq!(
            assertErc20BalanceAtMostCall::SELECTOR,
            [0x75, 0xe8, 0xfc, 0xc4],
            "assertErc20BalanceAtMost(address,address,uint256)"
        );
        assert_eq!(
            assertErc4626ShareRateAtMostCall::SELECTOR,
            [0xd9, 0x0d, 0x90, 0xdc],
            "assertErc4626ShareRateAtMost(address,uint256,uint256)"
        );
        assert_eq!(
            assertStaticCallUintLeCall::SELECTOR,
            [0xa4, 0x39, 0xa4, 0x50],
            "assertStaticCallUintLe(address,bytes,uint16,uint256)"
        );
        assert_eq!(
            assertStaticCallUintGeCall::SELECTOR,
            [0xda, 0x52, 0x71, 0xc5],
            "assertStaticCallUintGe(address,bytes,uint16,uint256)"
        );
        assert_eq!(
            assertStaticCallIntAbsDiffGeCall::SELECTOR,
            [0xfa, 0x7e, 0x7f, 0x1c],
            "assertStaticCallIntAbsDiffGe(address,bytes,uint16,address,bytes,uint16,uint256)"
        );
        assert_eq!(
            assertPreconditionsCall::SELECTOR,
            [0xf0, 0x4f, 0x06, 0xa7],
            "assertPreconditions(PreconditionBundle)"
        );
        for sel in ALLOWLISTED_GUARD_V2_PRECONDITION_SELECTORS {
            assert!(
                is_allowlisted_guard_v2_precondition_selector(sel),
                "selector 0x{} must be allowlisted",
                hex::encode(sel)
            );
        }
        assert!(
            !is_allowlisted_guard_v2_precondition_selector([0x00, 0x00, 0x00, 0x00]),
            "zero selector must not be allowlisted"
        );
    }

    #[test]
    fn guard_v2_assert_preconditions_call_round_trips_abi() {
        let guard_addr = hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_V2_ADDRESS;
        let target = address!("1111111111111111111111111111111111111111");
        let token = address!("2222222222222222222222222222222222222222");
        let account = address!("3333333333333333333333333333333333333333");
        let vault = address!("4444444444444444444444444444444444444444");
        let old_hash: B256 =
            b256!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

        let bundle = PreconditionBundle {
            deadline: U256::from(1_800_000_000u64),
            codehashChangedChecks: vec![CodehashChangedCheck {
                target,
                expectedOldCodehash: old_hash,
            }],
            erc20BalanceAtMostChecks: vec![Erc20BalanceAtMostCheck {
                token,
                account,
                maxBalance: U256::from(500u64),
            }],
            erc4626ShareRateAtMostChecks: vec![Erc4626ShareRateAtMostCheck {
                vault,
                scaleShares: U256::from(1_000_000_000_000_000_000u128),
                maxAssetsOut: U256::from(950_000_000_000_000_000u128),
            }],
            staticCallUintLeChecks: vec![StaticCallUintLeCheck {
                target,
                callData: alloy_primitives::Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
                wordOffset: 0,
                maxValue: U256::from(42u64),
            }],
            staticCallUintGeChecks: vec![StaticCallUintGeCheck {
                target,
                callData: alloy_primitives::Bytes::from_static(&[0xca, 0xfe, 0xba, 0xbe]),
                wordOffset: 1,
                minValue: U256::from(7u64),
            }],
            staticCallIntAbsDiffGeChecks: vec![StaticCallIntAbsDiffGeCheck {
                targetA: target,
                callA: alloy_primitives::Bytes::from_static(&[0x01, 0x02, 0x03, 0x04]),
                offA: 0,
                targetB: vault,
                callB: alloy_primitives::Bytes::from_static(&[0x05, 0x06, 0x07, 0x08]),
                offB: 2,
                minAbsDiff: U256::from(100u64),
            }],
        };

        let expected_encoded = assertPreconditionsCall {
            bundle: bundle.clone(),
        }
        .abi_encode();
        let decoded = assertPreconditionsCall::abi_decode(&expected_encoded)
            .expect("PreconditionBundle must ABI round-trip");
        assert_eq!(decoded.bundle, bundle, "decoded bundle matches input");

        let call = build_assert_preconditions_call(guard_addr, bundle);
        assert_eq!(call.target, guard_addr);
        assert_eq!(call.selector, Some(assertPreconditionsCall::SELECTOR));
        assert_eq!(call.call_kind, CallKind::StaticCall);
        assert_eq!(call.args.len(), 1);
        let tail = match call.args.first() {
            Some(CallArg::AbiEncodedDynamicTail { data, .. }) => Some(data.as_ref()),
            _ => None,
        };
        assert_eq!(
            tail,
            expected_encoded.get(36..),
            "dynamic tail matches abi_encode() after selector and 0x20 offset"
        );
    }

    #[test]
    fn zero_clone_post_conditions_and_lending_invariants_match_sol_abi() {
        let guard_addr = hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_V2_ADDRESS;
        let a = address!("1111111111111111111111111111111111111111");
        let b = address!("2222222222222222222222222222222222222222");
        let c = address!("3333333333333333333333333333333333333333");
        let h = b256!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

        let bundle = PostConditionBundle {
            deadline: U256::from(1_800_000_123u64),
            codeChecks: vec![CodehashCheck {
                target: a,
                expectedHash: h,
            }],
            beaconChecks: vec![BeaconCodehashCheck {
                proxy: a,
                expectedProxyHash: h,
                beaconLookupSelector: [0x01, 0x02, 0x03, 0x04].into(),
                expectedBeacon: b,
                expectedBeaconHash: h,
                expectedImplHash: h,
            }],
            diamondChecks: vec![DiamondFacetCheck {
                diamond: a,
                selector: [0xaa, 0xbb, 0xcc, 0xdd].into(),
                expectedFacetHash: h,
            }],
            balanceFloors: vec![BalanceFloorCheck {
                token: a,
                account: b,
                minPostBal: U256::from(100u64),
            }],
            maxSpends: vec![MaxSpendCheck {
                token: a,
                account: b,
                preBalance: U256::from(500u64),
                maxSpend: U256::from(50u64),
            }],
            balanceDeltas: vec![BalanceDeltaCheck {
                token: a,
                account: b,
                preBalance: U256::from(100u64),
                minIncrease: U256::from(10u64),
                maxDecrease: U256::ZERO,
            }],
            zeroAllowances: vec![ZeroAllowanceCheck {
                token: a,
                owner: b,
                spender: c,
            }],
            aaveHealthChecks: vec![AaveHealthCheck {
                pool: a,
                account: b,
                minHealthFactor: U256::from(1_500_000_000_000_000_000u128),
                maxTotalDebtBase: U256::from(10_000u64),
            }],
            compoundLiquidityChecks: vec![CompoundLiquidityCheck {
                comptroller: a,
                account: b,
                minLiquidity: U256::from(200u64),
                maxShortfall: U256::ZERO,
            }],
            debtTokenCaps: vec![DebtTokenCapCheck {
                debtToken: a,
                account: b,
                maxDebtBalance: U256::from(999u64),
            }],
        };
        let expected_pc = assertPostConditionsCall {
            bundle: bundle.clone(),
        }
        .abi_encode();
        let pc_call = build_assert_post_conditions_call(guard_addr, &bundle);
        let encoded_pc = crate::swap_batch::encode_lowering_call_calldata(&pc_call);
        assert_eq!(
            encoded_pc.ok().as_deref(),
            Some(expected_pc.as_slice()),
            "zero-clone build_assert_post_conditions_call must match SolCall::abi_encode"
        );

        let lending_call = build_assert_lending_invariants_call(
            guard_addr,
            &bundle.aaveHealthChecks,
            &bundle.compoundLiquidityChecks,
            &bundle.debtTokenCaps,
        );
        let expected_lending = assertLendingInvariantsCall {
            aaveChecks: bundle.aaveHealthChecks,
            compoundChecks: bundle.compoundLiquidityChecks,
            debtCaps: bundle.debtTokenCaps,
        }
        .abi_encode();
        let encoded_lending = crate::swap_batch::encode_lowering_call_calldata(&lending_call);
        assert_eq!(
            encoded_lending.ok().as_deref(),
            Some(expected_lending.as_slice()),
            "single-alloc build_assert_lending_invariants_call must match SolCall::abi_encode"
        );
    }

    const fn test_guard_addr(tag: u8, id: u16) -> Address {
        let [hi, lo] = id.to_be_bytes();
        Address::new([
            tag, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, hi, lo,
        ])
    }

    fn build_dense_guard_details() -> DecodedGuardDetails {
        let mut details = DecodedGuardDetails::empty(DecodedGuardChecks {
            selector: assertPostConditionsCall::SELECTOR,
            min_output_checks: 0,
            health_checks: 0,
            codehash_pins: 0,
            zero_allowance_checks: 0,
            deadline: Some(U256::from(1_800_000_000u64)),
        });

        for i in 0u16..64 {
            let token = if i == 0 {
                Address::ZERO
            } else {
                test_guard_addr(0x10, i)
            };
            let account = test_guard_addr(0x20, i % 8);
            let spender = test_guard_addr(0x30, i % 4);
            let market = test_guard_addr(0x40, i % 16);

            details.balance_floors.push(BalanceFloorCheck {
                token,
                account,
                minPostBal: U256::from(100u64.saturating_add(u64::from(i))),
            });
            details.balance_floors.push(BalanceFloorCheck {
                token,
                account,
                minPostBal: U256::from(200u64.saturating_add(u64::from(i))),
            });
            details.max_spends.push(MaxSpendCheck {
                token,
                account,
                preBalance: U256::from(10_000u64),
                maxSpend: U256::from(500u64.saturating_add(u64::from(i))),
            });
            details.max_spends.push(MaxSpendCheck {
                token,
                account,
                preBalance: U256::from(10_000u64),
                maxSpend: U256::from(300u64.saturating_add(u64::from(i))),
            });
            details.balance_deltas.push(BalanceDeltaCheck {
                token,
                account,
                preBalance: U256::from(10_000u64),
                minIncrease: if i % 2 == 0 {
                    U256::from(250u64.saturating_add(u64::from(i)))
                } else {
                    U256::ZERO
                },
                maxDecrease: if i % 2 == 1 {
                    U256::from(250u64.saturating_add(u64::from(i)))
                } else {
                    U256::MAX
                },
            });
            details.debt_token_caps.push(DebtTokenCapCheck {
                debtToken: test_guard_addr(0x50, i.saturating_add(1)),
                account,
                maxDebtBalance: U256::from(1_000u64.saturating_add(u64::from(i))),
            });
            details.aave_health_checks.push(AaveHealthCheck {
                pool: market,
                account,
                minHealthFactor: U256::from(1_500u64.saturating_add(u64::from(i))),
                maxTotalDebtBase: U256::MAX,
            });
            details
                .compound_liquidity_checks
                .push(CompoundLiquidityCheck {
                    comptroller: market,
                    account,
                    minLiquidity: U256::from(1_600u64.saturating_add(u64::from(i))),
                    maxShortfall: U256::ZERO,
                });
            details.zero_allowances.push(ZeroAllowanceCheck {
                token: test_guard_addr(0x10, i.saturating_add(1)),
                owner: account,
                spender,
            });
        }
        details
    }

    fn probe_targets_for(i: u16) -> [GuardBoundTarget; 14] {
        let token = if i == 0 {
            Address::ZERO
        } else {
            test_guard_addr(0x10, i)
        };
        let account = if i == 69 {
            Address::ZERO
        } else {
            test_guard_addr(0x20, i % 8)
        };
        let market = if i == 68 {
            Address::ZERO
        } else {
            test_guard_addr(0x40, i % 16)
        };
        let debt_token = if i == 67 {
            Address::ZERO
        } else {
            test_guard_addr(0x50, i.saturating_add(1))
        };
        let off = u64::from(i);
        let u = |base: u64| U256::from(base.saturating_add(off));
        [
            GuardBoundTarget::OutputFloorOrDelta {
                token,
                account,
                min_bound: U256::ZERO,
            },
            GuardBoundTarget::OutputFloorOrDelta {
                token,
                account,
                min_bound: u(200),
            },
            GuardBoundTarget::OutputFloorOrDelta {
                token,
                account,
                min_bound: u(250),
            },
            GuardBoundTarget::OutputFloorOrDelta {
                token,
                account,
                min_bound: u(251),
            },
            GuardBoundTarget::MaxSpend {
                token,
                account,
                max_bound: U256::MAX,
            },
            GuardBoundTarget::MaxSpend {
                token,
                account,
                max_bound: u(250),
            },
            GuardBoundTarget::MaxSpend {
                token,
                account,
                max_bound: u(299),
            },
            GuardBoundTarget::MaxSpend {
                token,
                account,
                max_bound: u(300),
            },
            GuardBoundTarget::DebtCap {
                debt_token,
                account,
                max_debt_bound: U256::MAX,
            },
            GuardBoundTarget::DebtCap {
                debt_token,
                account,
                max_debt_bound: u(999),
            },
            GuardBoundTarget::DebtCap {
                debt_token,
                account,
                max_debt_bound: u(1_000),
            },
            GuardBoundTarget::HealthTarget {
                market,
                account,
                min_health_or_liquidity: U256::ZERO,
            },
            GuardBoundTarget::HealthTarget {
                market,
                account,
                min_health_or_liquidity: u(1_600),
            },
            GuardBoundTarget::HealthTarget {
                market,
                account,
                min_health_or_liquidity: u(1_700),
            },
        ]
    }

    #[test]
    fn decoded_guard_index_matches_linear_scan_across_all_targets() {
        let details = build_dense_guard_details();
        let indexed = DecodedGuardIndex::from_details(&details);

        for i in 0u16..70 {
            for target in probe_targets_for(i) {
                assert_eq!(
                    indexed.satisfies_bound_target(target),
                    details.satisfies_bound_target(target),
                    "DecodedGuardIndex mismatch for target {target:?}"
                );
            }
            let token = if i == 0 {
                Address::ZERO
            } else {
                test_guard_addr(0x10, i)
            };
            let account = if i == 69 {
                Address::ZERO
            } else {
                test_guard_addr(0x20, i % 8)
            };
            let spender = test_guard_addr(0x30, i % 5);
            assert_eq!(
                indexed.has_zero_allowance_check(token, account, spender),
                details.has_zero_allowance_check(token, account, spender),
                "DecodedGuardIndex zero-allowance mismatch at {i}"
            );
        }
    }
}
