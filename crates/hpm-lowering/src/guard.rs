//! Exact Solidity ABI types, selector allowlist, calldata decoder, and builders for
//! `HpmPostConditionGuard` (`contracts/src/HpmPostConditionGuard.sol`, `FC-02`, `FC-10`).
//!
//! Guarantees that lowering seals ONLY allowlisted `HpmPostConditionGuard` view selectors whose
//! concrete ABI-decoded checks match `PostConditionCommitment` counts 1:1.

use alloy_primitives::{Address, U256};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::DiagCode;
use hpm_registry::is_empty_or_zero_codehash;

use crate::error::LoweringError;
use crate::makina::{abi_padded_len, write_abi_address, write_abi_bytes_padded, write_abi_usize};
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

/// Contiguous power-of-two bucket slice `(start, len)` inside [`DecodedGuardIndex::buckets`].
///
/// `len == 0` indicates an empty sub-index (zero probes on lookup).
#[derive(Clone, Copy, Debug, Default)]
struct BucketSpan {
    start: usize,
    len: usize,
}

impl BucketSpan {
    #[inline]
    const fn is_empty(self) -> bool {
        self.len == 0
    }

    #[inline]
    const fn end(self) -> usize {
        self.start.saturating_add(self.len)
    }

    #[inline]
    const fn mask(self) -> usize {
        self.len.saturating_sub(1)
    }
}

/// Bitmask for the low 24-bit dense entry index packed inside each 4-byte hash bucket.
const BUCKET_INDEX_MASK: u32 = 0x00ff_ffff;
/// Maximum dense entries representable in a packed 24-bit bucket index (`16_777_215`).
const MAX_PACKED_ENTRIES: usize = 0x00ff_ffff;

/// Packs a non-zero 8-bit hash tag (`tag >= 1`) and 24-bit dense entry index into one `u32`.
///
/// `0` is reserved strictly as the empty-bucket sentinel.
#[inline]
const fn pack_bucket(tag: u8, idx: u32) -> u32 {
    (u32::from_le_bytes([0, 0, 0, tag])) | (idx & BUCKET_INDEX_MASK)
}

#[inline]
const fn unpack_bucket_tag(slot: u32) -> u8 {
    let [_, _, _, tag] = slot.to_le_bytes();
    tag
}

#[inline]
fn unpack_bucket_index(slot: u32) -> usize {
    usize::try_from(slot & BUCKET_INDEX_MASK).unwrap_or(0)
}

/// Dense `(Address, Address) -> U256` entry stored without empty padding slots.
///
/// For max-bound tables (`max_output_floor_or_delta`, `max_health_target`), only non-zero bounds
/// are recorded. For min-bound tables (`min_max_spend`, `min_debt_cap`), only strict bounds
/// `< U256::MAX` are recorded and stored bitwise-inverted (`!v`), mapping `v < U256::MAX`
/// bijectively onto `!v > U256::ZERO` and reversing `<` into `>`.
#[derive(Clone, Copy, Debug)]
struct PairEntry {
    a: Address,
    b: Address,
    val: U256,
}

/// Dense `(token, owner, spender)` zero-allowance entry.
#[derive(Clone, Copy, Debug)]
struct TripleKey {
    token: Address,
    owner: Address,
    spender: Address,
}

#[inline]
fn eq_addr(x: Address, y: Address) -> bool {
    let [
        x0,
        x1,
        x2,
        x3,
        x4,
        x5,
        x6,
        x7,
        x8,
        x9,
        x10,
        x11,
        x12,
        x13,
        x14,
        x15,
        x16,
        x17,
        x18,
        x19,
    ] = x.0.0;
    let [
        y0,
        y1,
        y2,
        y3,
        y4,
        y5,
        y6,
        y7,
        y8,
        y9,
        y10,
        y11,
        y12,
        y13,
        y14,
        y15,
        y16,
        y17,
        y18,
        y19,
    ] = y.0.0;
    let d0 = u64::from_ne_bytes([x0, x1, x2, x3, x4, x5, x6, x7])
        ^ u64::from_ne_bytes([y0, y1, y2, y3, y4, y5, y6, y7]);
    let d1 = u64::from_ne_bytes([x8, x9, x10, x11, x12, x13, x14, x15])
        ^ u64::from_ne_bytes([y8, y9, y10, y11, y12, y13, y14, y15]);
    let d2 = u64::from(
        u32::from_ne_bytes([x16, x17, x18, x19]) ^ u32::from_ne_bytes([y16, y17, y18, y19]),
    );
    (d0 | d1 | d2) == 0
}

#[inline]
fn mix_addr(addr: Address) -> u64 {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
        b16,
        b17,
        b18,
        b19,
    ] = addr.0.0;
    let lo = u64::from_ne_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let mid = u64::from_ne_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
    let hi = u64::from(u32::from_ne_bytes([b16, b17, b18, b19]));
    lo ^ mid.rotate_left(21) ^ hi.rotate_left(42)
}

#[inline]
fn hash_addr_pair(a: Address, b: Address) -> (usize, u8) {
    let h = (mix_addr(a).wrapping_mul(0x517c_c1b7_2722_0a95) ^ mix_addr(b))
        .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mixed = h ^ (h >> 32);
    let [b0, b1, b2, b3, _, _, _, top] = mixed.to_le_bytes();
    let idx = usize::try_from(u32::from_le_bytes([b0, b1, b2, b3])).unwrap_or(0);
    (idx, top | 1)
}

#[inline]
fn hash_addr_triple(a: Address, b: Address, c: Address) -> (usize, u8) {
    let h = ((mix_addr(a).wrapping_mul(0x517c_c1b7_2722_0a95) ^ mix_addr(b))
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ mix_addr(c))
    .wrapping_mul(0x517c_c1b7_2722_0a95);
    let mixed = h ^ (h >> 32);
    let [b0, b1, b2, b3, _, _, _, top] = mixed.to_le_bytes();
    let idx = usize::try_from(u32::from_le_bytes([b0, b1, b2, b3])).unwrap_or(0);
    (idx, top | 1)
}

#[inline]
const fn open_bucket_cap(count: usize) -> usize {
    if count == 0 {
        return 0;
    }
    let doubled = count.saturating_mul(2);
    let min_cap = if doubled < 4 { 4 } else { doubled };
    match min_cap.checked_next_power_of_two() {
        Some(pow2) => pow2,
        None => 1usize << (usize::BITS - 1),
    }
}

#[inline]
fn insert_pair_max_nonzero(
    table: &mut [u32],
    entries: &mut Vec<PairEntry>,
    a: Address,
    b: Address,
    val: U256,
) {
    if val.is_zero() || table.is_empty() {
        return;
    }
    let mask = table.len().saturating_sub(1);
    let (h, tag) = hash_addr_pair(a, b);
    let mut pos = h & mask;
    for _ in 0..table.len() {
        let Some(&slot) = table.get(pos) else {
            return;
        };
        if slot == 0 {
            let entry_idx = entries.len();
            if entry_idx > MAX_PACKED_ENTRIES {
                return;
            }
            let Ok(idx_u32) = u32::try_from(entry_idx) else {
                return;
            };
            entries.push(PairEntry { a, b, val });
            if let Some(bucket) = table.get_mut(pos) {
                *bucket = pack_bucket(tag, idx_u32);
            }
            return;
        }
        if unpack_bucket_tag(slot) == tag
            && let Some(entry) = entries.get_mut(unpack_bucket_index(slot))
            && eq_addr(entry.a, a)
            && eq_addr(entry.b, b)
        {
            if val > entry.val {
                entry.val = val;
            }
            return;
        }
        pos = pos.wrapping_add(1) & mask;
    }
}

#[inline]
fn lookup_pair(
    buckets: &[u32],
    entries: &[PairEntry],
    span: BucketSpan,
    a: Address,
    b: Address,
) -> Option<U256> {
    if span.is_empty() {
        return None;
    }
    let mask = span.mask();
    let (h, tag) = hash_addr_pair(a, b);
    let mut pos = h & mask;
    for _ in 0..span.len {
        let &slot = buckets.get(span.start.wrapping_add(pos))?;
        if slot == 0 {
            return None;
        }
        if unpack_bucket_tag(slot) == tag
            && let Some(entry) = entries.get(unpack_bucket_index(slot))
            && eq_addr(entry.a, a)
            && eq_addr(entry.b, b)
        {
            return Some(entry.val);
        }
        pos = pos.wrapping_add(1) & mask;
    }
    None
}

#[inline]
fn insert_triple(
    table: &mut [u32],
    entries: &mut Vec<TripleKey>,
    token: Address,
    owner: Address,
    spender: Address,
) {
    if table.is_empty() {
        return;
    }
    let mask = table.len().saturating_sub(1);
    let (h, tag) = hash_addr_triple(token, owner, spender);
    let mut pos = h & mask;
    for _ in 0..table.len() {
        let Some(&slot) = table.get(pos) else {
            return;
        };
        if slot == 0 {
            let entry_idx = entries.len();
            if entry_idx > MAX_PACKED_ENTRIES {
                return;
            }
            let Ok(idx_u32) = u32::try_from(entry_idx) else {
                return;
            };
            entries.push(TripleKey {
                token,
                owner,
                spender,
            });
            if let Some(bucket) = table.get_mut(pos) {
                *bucket = pack_bucket(tag, idx_u32);
            }
            return;
        }
        if unpack_bucket_tag(slot) == tag
            && let Some(entry) = entries.get(unpack_bucket_index(slot))
            && eq_addr(entry.token, token)
            && eq_addr(entry.owner, owner)
            && eq_addr(entry.spender, spender)
        {
            return;
        }
        pos = pos.wrapping_add(1) & mask;
    }
}

#[inline]
fn contains_triple(
    buckets: &[u32],
    entries: &[TripleKey],
    span: BucketSpan,
    token: Address,
    owner: Address,
    spender: Address,
) -> bool {
    if span.is_empty() {
        return false;
    }
    let mask = span.mask();
    let (h, tag) = hash_addr_triple(token, owner, spender);
    let mut pos = h & mask;
    for _ in 0..span.len {
        let Some(&slot) = buckets.get(span.start.wrapping_add(pos)) else {
            return false;
        };
        if slot == 0 {
            return false;
        }
        if unpack_bucket_tag(slot) == tag
            && let Some(entry) = entries.get(unpack_bucket_index(slot))
            && eq_addr(entry.token, token)
            && eq_addr(entry.owner, owner)
            && eq_addr(entry.spender, spender)
        {
            return true;
        }
        pos = pos.wrapping_add(1) & mask;
    }
    false
}

/// Pre-indexed `O(1)` view over [`DecodedGuardDetails`] eliminating `O(C * G)` repeated scans.
///
/// Packs all five hash tables into a single compact 4-byte-per-bucket `(tag8 | idx24)` array
/// (`buckets`, typically `< 6 KiB` L1-resident) pointing into densely populated entry vectors with
/// zero `SipHash` overhead and zero empty-slot zeroing of 72-byte entries.
#[derive(Debug)]
pub(crate) struct DecodedGuardIndex {
    /// Single contiguous 4-byte-per-bucket open-addressed index backing all 5 sub-tables.
    buckets: Vec<u32>,
    /// Densely packed `(Address, Address, U256)` entries referenced by the 4 pair sub-tables.
    pair_entries: Vec<PairEntry>,
    /// Densely packed `(token, owner, spender)` entries referenced by `zero_allowances`.
    triple_entries: Vec<TripleKey>,
    /// Maximum non-zero `minPostBal` or `minIncrease` per `(token, account)`.
    max_output_floor_or_delta: BucketSpan,
    /// Bitwise-inverted (`!v`) minimum strict (`< U256::MAX`) `maxSpend` / `maxDecrease`.
    min_max_spend: BucketSpan,
    /// Bitwise-inverted (`!v`) minimum strict (`< U256::MAX`) `maxDebtBalance`.
    min_debt_cap: BucketSpan,
    /// Maximum non-zero `minHealthFactor` or `minLiquidity` per `(market, account)`.
    max_health_target: BucketSpan,
    /// Present `(token, owner, spender)` zero-allowance assertions.
    zero_allowances: BucketSpan,
}

impl DecodedGuardIndex {
    /// Builds `O(1)` packed open-addressed indexes over all non-vacuous checks in `details` in
    /// `O(G)` time with compact L1-resident 4-byte buckets and zero `SipHash` overhead.
    pub(crate) fn from_details(details: &DecodedGuardDetails) -> Self {
        let floor_raw = details
            .balance_floors
            .len()
            .saturating_add(details.balance_deltas.len());
        let spend_raw = details
            .max_spends
            .len()
            .saturating_add(details.balance_deltas.len());
        let debt_raw = details.debt_token_caps.len();
        let health_raw = details
            .aave_health_checks
            .len()
            .saturating_add(details.compound_liquidity_checks.len());
        let allow_raw = details.zero_allowances.len();

        let max_output_floor_or_delta = BucketSpan {
            start: 0,
            len: open_bucket_cap(floor_raw),
        };
        let min_max_spend = BucketSpan {
            start: max_output_floor_or_delta.end(),
            len: open_bucket_cap(spend_raw),
        };
        let min_debt_cap = BucketSpan {
            start: min_max_spend.end(),
            len: open_bucket_cap(debt_raw),
        };
        let max_health_target = BucketSpan {
            start: min_debt_cap.end(),
            len: open_bucket_cap(health_raw),
        };
        let zero_allowances = BucketSpan {
            start: max_health_target.end(),
            len: open_bucket_cap(allow_raw),
        };

        let total_buckets = zero_allowances.end();
        let mut buckets = if total_buckets == 0 {
            Vec::new()
        } else {
            vec![0u32; total_buckets]
        };

        let est_pairs = floor_raw
            .saturating_add(spend_raw)
            .saturating_add(debt_raw)
            .saturating_add(health_raw);
        let mut pair_entries = Vec::with_capacity(est_pairs);

        populate_pair_indexes(
            details,
            &mut buckets,
            &mut pair_entries,
            max_output_floor_or_delta,
            min_max_spend,
            min_debt_cap,
            max_health_target,
        );

        let mut triple_entries = Vec::with_capacity(allow_raw);
        if let Some(table) = buckets.get_mut(zero_allowances.start..zero_allowances.end()) {
            for c in &details.zero_allowances {
                insert_triple(table, &mut triple_entries, c.token, c.owner, c.spender);
            }
        }

        Self {
            buckets,
            pair_entries,
            triple_entries,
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
                    && lookup_pair(
                        &self.buckets,
                        &self.pair_entries,
                        self.max_output_floor_or_delta,
                        token,
                        account,
                    )
                    .is_some_and(|best| best >= min_bound)
            }
            GuardBoundTarget::MaxSpend {
                token,
                account,
                max_bound,
            } => {
                !account.is_zero()
                    && max_bound < U256::MAX
                    && lookup_pair(
                        &self.buckets,
                        &self.pair_entries,
                        self.min_max_spend,
                        token,
                        account,
                    )
                    .is_some_and(|inv_best| inv_best >= !max_bound)
            }
            GuardBoundTarget::DebtCap {
                debt_token,
                account,
                max_debt_bound,
            } => {
                !debt_token.is_zero()
                    && !account.is_zero()
                    && max_debt_bound < U256::MAX
                    && lookup_pair(
                        &self.buckets,
                        &self.pair_entries,
                        self.min_debt_cap,
                        debt_token,
                        account,
                    )
                    .is_some_and(|inv_best| inv_best >= !max_debt_bound)
            }
            GuardBoundTarget::HealthTarget {
                market,
                account,
                min_health_or_liquidity,
            } => {
                !market.is_zero()
                    && !account.is_zero()
                    && !min_health_or_liquidity.is_zero()
                    && lookup_pair(
                        &self.buckets,
                        &self.pair_entries,
                        self.max_health_target,
                        market,
                        account,
                    )
                    .is_some_and(|best| best >= min_health_or_liquidity)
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
        contains_triple(
            &self.buckets,
            &self.triple_entries,
            self.zero_allowances,
            token,
            owner,
            spender,
        )
    }
}

#[inline]
fn populate_pair_indexes(
    details: &DecodedGuardDetails,
    buckets: &mut [u32],
    pair_entries: &mut Vec<PairEntry>,
    max_output_floor_or_delta: BucketSpan,
    min_max_spend: BucketSpan,
    min_debt_cap: BucketSpan,
    max_health_target: BucketSpan,
) {
    if let Some(table) =
        buckets.get_mut(max_output_floor_or_delta.start..max_output_floor_or_delta.end())
    {
        for c in &details.balance_floors {
            insert_pair_max_nonzero(table, pair_entries, c.token, c.account, c.minPostBal);
        }
        for c in &details.balance_deltas {
            insert_pair_max_nonzero(table, pair_entries, c.token, c.account, c.minIncrease);
        }
    }
    if let Some(table) = buckets.get_mut(min_max_spend.start..min_max_spend.end()) {
        for c in &details.max_spends {
            insert_pair_max_nonzero(table, pair_entries, c.token, c.account, !c.maxSpend);
        }
        for c in &details.balance_deltas {
            insert_pair_max_nonzero(table, pair_entries, c.token, c.account, !c.maxDecrease);
        }
    }
    if let Some(table) = buckets.get_mut(min_debt_cap.start..min_debt_cap.end()) {
        for c in &details.debt_token_caps {
            insert_pair_max_nonzero(
                table,
                pair_entries,
                c.debtToken,
                c.account,
                !c.maxDebtBalance,
            );
        }
    }
    if let Some(table) = buckets.get_mut(max_health_target.start..max_health_target.end()) {
        for c in &details.aave_health_checks {
            insert_pair_max_nonzero(table, pair_entries, c.pool, c.account, c.minHealthFactor);
        }
        for c in &details.compound_liquidity_checks {
            insert_pair_max_nonzero(
                table,
                pair_entries,
                c.comptroller,
                c.account,
                c.minLiquidity,
            );
        }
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
    /// Returns an indexed lookup when `details` exceeds [`GUARD_INDEX_THRESHOLD`] (and fits within
    /// packed 24-bit entry indices), else a zero-allocation direct view.
    pub(crate) fn adaptive(details: &'a DecodedGuardDetails) -> Self {
        let total = details.total_check_entries();
        if total > GUARD_INDEX_THRESHOLD && total <= MAX_PACKED_ENTRIES {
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
    decode_and_verify_guard_calldata_zero_alloc(calldata)
}

/// Decodes and validates concrete `HpmPostConditionGuard` calldata, returning full decoded
/// non-vacuous check entries for per-slot bound matching (`FC-10` / `M2`).
///
/// # Errors
///
/// Returns [`LoweringError::MissingMandatoryPostConditionGuard`] (`E5001`) on unallowlisted
/// selector, invalid ABI encoding, vacuous economic bounds, or empty modular check arrays.
#[expect(
    clippy::too_many_lines,
    reason = "single-pass selector dispatcher for all 9 allowlisted HpmPostConditionGuard entrypoints"
)]
pub fn decode_and_verify_guard_details(
    calldata: &[u8],
) -> Result<DecodedGuardDetails, LoweringError> {
    let Some((selector_ref, body)) = calldata.split_first_chunk::<4>() else {
        return Err(guard_err(
            "HpmPostConditionGuard calldata shorter than 4-byte selector",
        ));
    };
    let selector = *selector_ref;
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
        assertPostConditionsCall::SELECTOR => {
            decode_bundle_details_direct(body, selector, AbiPaddingMode::Raw)
        }
        assertSnapshotPostConditionsCall::SELECTOR => {
            decode_bundle_details_direct(body, selector, AbiPaddingMode::Validate)
        }
        assertDeadlineCall::SELECTOR => Ok(DecodedGuardDetails::empty(
            decode_deadline_summary_zero_alloc(body)?,
        )),
        assertCodehashesCall::SELECTOR => Ok(DecodedGuardDetails::empty(
            decode_codehashes_summary_zero_alloc(body)?,
        )),
        assertBalanceFloorsCall::SELECTOR => {
            let raw =
                read_fixed_abi_array::<96>(body, 0, "invalid assertBalanceFloors ABI calldata")?;
            let checks = decode_balance_floors_raw(raw, AbiPaddingMode::Raw)?;
            let count = checked_non_empty_count(checks.len(), "assertBalanceFloors")?;
            let mut details = DecodedGuardDetails::empty(DecodedGuardChecks {
                selector,
                min_output_checks: count,
                health_checks: 0,
                codehash_pins: 0,
                zero_allowance_checks: 0,
                deadline: None,
            });
            details.balance_floors = checks;
            Ok(details)
        }
        assertMaxSpendsCall::SELECTOR => {
            let raw = read_fixed_abi_array::<128>(body, 0, "invalid assertMaxSpends ABI calldata")?;
            let checks = decode_max_spends_raw(raw, AbiPaddingMode::Raw)?;
            let count = checked_non_empty_count(checks.len(), "assertMaxSpends")?;
            let mut details = DecodedGuardDetails::empty(DecodedGuardChecks {
                selector,
                min_output_checks: count,
                health_checks: 0,
                codehash_pins: 0,
                zero_allowance_checks: 0,
                deadline: None,
            });
            details.max_spends = checks;
            Ok(details)
        }
        assertBalanceDeltasCall::SELECTOR => {
            let raw =
                read_fixed_abi_array::<160>(body, 0, "invalid assertBalanceDeltas ABI calldata")?;
            let checks = decode_balance_deltas_raw(raw, AbiPaddingMode::Raw)?;
            let count = checked_non_empty_count(checks.len(), "assertBalanceDeltas")?;
            let mut details = DecodedGuardDetails::empty(DecodedGuardChecks {
                selector,
                min_output_checks: count,
                health_checks: 0,
                codehash_pins: 0,
                zero_allowance_checks: 0,
                deadline: None,
            });
            details.balance_deltas = checks;
            Ok(details)
        }
        assertZeroAllowancesCall::SELECTOR => {
            let raw =
                read_fixed_abi_array::<96>(body, 0, "invalid assertZeroAllowances ABI calldata")?;
            let checks = decode_zero_allowances_raw(raw, AbiPaddingMode::Raw)?;
            let count = checked_non_empty_count(checks.len(), "assertZeroAllowances")?;
            let mut details = DecodedGuardDetails::empty(DecodedGuardChecks {
                selector,
                min_output_checks: 0,
                health_checks: 0,
                codehash_pins: 0,
                zero_allowance_checks: count,
                deadline: None,
            });
            details.zero_allowances = checks;
            Ok(details)
        }
        assertLendingInvariantsCall::SELECTOR => {
            let err_msg = "invalid assertLendingInvariants ABI calldata";
            let raw_aave = read_fixed_abi_array::<128>(body, 0, err_msg)?;
            let raw_comp = read_fixed_abi_array::<128>(body, 32, err_msg)?;
            let raw_debt = read_fixed_abi_array::<96>(body, 64, err_msg)?;
            let aave_health_checks = decode_aave_checks_raw(raw_aave, AbiPaddingMode::Raw)?;
            let compound_liquidity_checks =
                decode_compound_checks_raw(raw_comp, AbiPaddingMode::Raw)?;
            let debt_token_caps = decode_debt_caps_raw(raw_debt, AbiPaddingMode::Raw)?;
            let health_checks = checked_count_sum(&[
                aave_health_checks.len(),
                compound_liquidity_checks.len(),
                debt_token_caps.len(),
            ])?;
            if health_checks == 0 {
                return Err(guard_err(
                    "assertLendingInvariants requires at least one lending or debt-cap check",
                ));
            }
            let mut details = DecodedGuardDetails::empty(DecodedGuardChecks {
                selector,
                min_output_checks: 0,
                health_checks,
                codehash_pins: 0,
                zero_allowance_checks: 0,
                deadline: None,
            });
            details.aave_health_checks = aave_health_checks;
            details.compound_liquidity_checks = compound_liquidity_checks;
            details.debt_token_caps = debt_token_caps;
            Ok(details)
        }
        _ => Err(guard_err("unrecognized guard selector")),
    }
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

#[inline]
fn write_abi_bytes4(out: &mut Vec<u8>, sel: [u8; 4]) {
    out.extend_from_slice(&sel);
    out.extend_from_slice(&[0u8; 28]);
}

#[inline]
fn write_abi_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&[0u8; 30]);
    out.extend_from_slice(&value.to_be_bytes());
}

#[expect(
    clippy::too_many_lines,
    reason = "single-allocation ABI encoder for all 10 PostConditionBundle check arrays"
)]
fn encode_post_condition_bundle_params(b: &PostConditionBundle) -> Bytes {
    let off_code = 352usize;
    let off_beacon = off_code
        .saturating_add(32)
        .saturating_add(b.codeChecks.len().saturating_mul(64));
    let off_diamond = off_beacon
        .saturating_add(32)
        .saturating_add(b.beaconChecks.len().saturating_mul(192));
    let off_floors = off_diamond
        .saturating_add(32)
        .saturating_add(b.diamondChecks.len().saturating_mul(96));
    let off_spends = off_floors
        .saturating_add(32)
        .saturating_add(b.balanceFloors.len().saturating_mul(96));
    let off_deltas = off_spends
        .saturating_add(32)
        .saturating_add(b.maxSpends.len().saturating_mul(128));
    let off_zero = off_deltas
        .saturating_add(32)
        .saturating_add(b.balanceDeltas.len().saturating_mul(160));
    let off_aave = off_zero
        .saturating_add(32)
        .saturating_add(b.zeroAllowances.len().saturating_mul(96));
    let off_comp = off_aave
        .saturating_add(32)
        .saturating_add(b.aaveHealthChecks.len().saturating_mul(128));
    let off_debt = off_comp
        .saturating_add(32)
        .saturating_add(b.compoundLiquidityChecks.len().saturating_mul(128));
    let total = off_debt
        .saturating_add(32)
        .saturating_add(b.debtTokenCaps.len().saturating_mul(96));

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&b.deadline.to_be_bytes::<32>());
    write_abi_usize(&mut out, off_code);
    write_abi_usize(&mut out, off_beacon);
    write_abi_usize(&mut out, off_diamond);
    write_abi_usize(&mut out, off_floors);
    write_abi_usize(&mut out, off_spends);
    write_abi_usize(&mut out, off_deltas);
    write_abi_usize(&mut out, off_zero);
    write_abi_usize(&mut out, off_aave);
    write_abi_usize(&mut out, off_comp);
    write_abi_usize(&mut out, off_debt);

    write_abi_usize(&mut out, b.codeChecks.len());
    for c in &b.codeChecks {
        write_abi_address(&mut out, c.target);
        out.extend_from_slice(c.expectedHash.as_slice());
    }
    write_abi_usize(&mut out, b.beaconChecks.len());
    for c in &b.beaconChecks {
        write_abi_address(&mut out, c.proxy);
        out.extend_from_slice(c.expectedProxyHash.as_slice());
        write_abi_bytes4(&mut out, c.beaconLookupSelector.0);
        write_abi_address(&mut out, c.expectedBeacon);
        out.extend_from_slice(c.expectedBeaconHash.as_slice());
        out.extend_from_slice(c.expectedImplHash.as_slice());
    }
    write_abi_usize(&mut out, b.diamondChecks.len());
    for c in &b.diamondChecks {
        write_abi_address(&mut out, c.diamond);
        write_abi_bytes4(&mut out, c.selector.0);
        out.extend_from_slice(c.expectedFacetHash.as_slice());
    }
    write_abi_usize(&mut out, b.balanceFloors.len());
    for c in &b.balanceFloors {
        write_abi_address(&mut out, c.token);
        write_abi_address(&mut out, c.account);
        out.extend_from_slice(&c.minPostBal.to_be_bytes::<32>());
    }
    write_abi_usize(&mut out, b.maxSpends.len());
    for c in &b.maxSpends {
        write_abi_address(&mut out, c.token);
        write_abi_address(&mut out, c.account);
        out.extend_from_slice(&c.preBalance.to_be_bytes::<32>());
        out.extend_from_slice(&c.maxSpend.to_be_bytes::<32>());
    }
    write_abi_usize(&mut out, b.balanceDeltas.len());
    for c in &b.balanceDeltas {
        write_abi_address(&mut out, c.token);
        write_abi_address(&mut out, c.account);
        out.extend_from_slice(&c.preBalance.to_be_bytes::<32>());
        out.extend_from_slice(&c.minIncrease.to_be_bytes::<32>());
        out.extend_from_slice(&c.maxDecrease.to_be_bytes::<32>());
    }
    write_abi_usize(&mut out, b.zeroAllowances.len());
    for c in &b.zeroAllowances {
        write_abi_address(&mut out, c.token);
        write_abi_address(&mut out, c.owner);
        write_abi_address(&mut out, c.spender);
    }
    write_abi_usize(&mut out, b.aaveHealthChecks.len());
    for c in &b.aaveHealthChecks {
        write_abi_address(&mut out, c.pool);
        write_abi_address(&mut out, c.account);
        out.extend_from_slice(&c.minHealthFactor.to_be_bytes::<32>());
        out.extend_from_slice(&c.maxTotalDebtBase.to_be_bytes::<32>());
    }
    write_abi_usize(&mut out, b.compoundLiquidityChecks.len());
    for c in &b.compoundLiquidityChecks {
        write_abi_address(&mut out, c.comptroller);
        write_abi_address(&mut out, c.account);
        out.extend_from_slice(&c.minLiquidity.to_be_bytes::<32>());
        out.extend_from_slice(&c.maxShortfall.to_be_bytes::<32>());
    }
    write_abi_usize(&mut out, b.debtTokenCaps.len());
    for c in &b.debtTokenCaps {
        write_abi_address(&mut out, c.debtToken);
        write_abi_address(&mut out, c.account);
        out.extend_from_slice(&c.maxDebtBalance.to_be_bytes::<32>());
    }
    Bytes::from(out)
}

#[expect(
    clippy::too_many_lines,
    reason = "single-allocation ABI encoder for all 6 PreconditionBundle sections"
)]
fn encode_precondition_bundle_params(b: &PreconditionBundle) -> Bytes {
    let le_body_bytes = b.staticCallUintLeChecks.iter().fold(
        b.staticCallUintLeChecks.len().saturating_mul(32),
        |acc, c| {
            acc.saturating_add(160)
                .saturating_add(abi_padded_len(c.callData.len()))
        },
    );
    let ge_body_bytes = b.staticCallUintGeChecks.iter().fold(
        b.staticCallUintGeChecks.len().saturating_mul(32),
        |acc, c| {
            acc.saturating_add(160)
                .saturating_add(abi_padded_len(c.callData.len()))
        },
    );
    let diff_body_bytes = b.staticCallIntAbsDiffGeChecks.iter().fold(
        b.staticCallIntAbsDiffGeChecks.len().saturating_mul(32),
        |acc, c| {
            acc.saturating_add(288)
                .saturating_add(abi_padded_len(c.callA.len()))
                .saturating_add(abi_padded_len(c.callB.len()))
        },
    );

    let off_ch = 224usize;
    let off_bal = off_ch
        .saturating_add(32)
        .saturating_add(b.codehashChangedChecks.len().saturating_mul(64));
    let off_4626 = off_bal
        .saturating_add(32)
        .saturating_add(b.erc20BalanceAtMostChecks.len().saturating_mul(96));
    let off_upper_bounds = off_4626
        .saturating_add(32)
        .saturating_add(b.erc4626ShareRateAtMostChecks.len().saturating_mul(96));
    let off_lower_bounds = off_upper_bounds
        .saturating_add(32)
        .saturating_add(le_body_bytes);
    let off_diff = off_lower_bounds
        .saturating_add(32)
        .saturating_add(ge_body_bytes);
    let total = off_diff.saturating_add(32).saturating_add(diff_body_bytes);

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&b.deadline.to_be_bytes::<32>());
    write_abi_usize(&mut out, off_ch);
    write_abi_usize(&mut out, off_bal);
    write_abi_usize(&mut out, off_4626);
    write_abi_usize(&mut out, off_upper_bounds);
    write_abi_usize(&mut out, off_lower_bounds);
    write_abi_usize(&mut out, off_diff);

    write_abi_usize(&mut out, b.codehashChangedChecks.len());
    for c in &b.codehashChangedChecks {
        write_abi_address(&mut out, c.target);
        out.extend_from_slice(c.expectedOldCodehash.as_slice());
    }
    write_abi_usize(&mut out, b.erc20BalanceAtMostChecks.len());
    for c in &b.erc20BalanceAtMostChecks {
        write_abi_address(&mut out, c.token);
        write_abi_address(&mut out, c.account);
        out.extend_from_slice(&c.maxBalance.to_be_bytes::<32>());
    }
    write_abi_usize(&mut out, b.erc4626ShareRateAtMostChecks.len());
    for c in &b.erc4626ShareRateAtMostChecks {
        write_abi_address(&mut out, c.vault);
        out.extend_from_slice(&c.scaleShares.to_be_bytes::<32>());
        out.extend_from_slice(&c.maxAssetsOut.to_be_bytes::<32>());
    }

    write_abi_usize(&mut out, b.staticCallUintLeChecks.len());
    let mut elem_off = b.staticCallUintLeChecks.len().saturating_mul(32);
    for c in &b.staticCallUintLeChecks {
        write_abi_usize(&mut out, elem_off);
        elem_off = elem_off
            .saturating_add(160)
            .saturating_add(abi_padded_len(c.callData.len()));
    }
    for c in &b.staticCallUintLeChecks {
        write_abi_address(&mut out, c.target);
        write_abi_usize(&mut out, 128);
        write_abi_u16(&mut out, c.wordOffset);
        out.extend_from_slice(&c.maxValue.to_be_bytes::<32>());
        write_abi_bytes_padded(&mut out, c.callData.as_ref());
    }

    write_abi_usize(&mut out, b.staticCallUintGeChecks.len());
    let mut elem_off = b.staticCallUintGeChecks.len().saturating_mul(32);
    for c in &b.staticCallUintGeChecks {
        write_abi_usize(&mut out, elem_off);
        elem_off = elem_off
            .saturating_add(160)
            .saturating_add(abi_padded_len(c.callData.len()));
    }
    for c in &b.staticCallUintGeChecks {
        write_abi_address(&mut out, c.target);
        write_abi_usize(&mut out, 128);
        write_abi_u16(&mut out, c.wordOffset);
        out.extend_from_slice(&c.minValue.to_be_bytes::<32>());
        write_abi_bytes_padded(&mut out, c.callData.as_ref());
    }

    write_abi_usize(&mut out, b.staticCallIntAbsDiffGeChecks.len());
    let mut elem_off = b.staticCallIntAbsDiffGeChecks.len().saturating_mul(32);
    for c in &b.staticCallIntAbsDiffGeChecks {
        write_abi_usize(&mut out, elem_off);
        elem_off = elem_off
            .saturating_add(288)
            .saturating_add(abi_padded_len(c.callA.len()))
            .saturating_add(abi_padded_len(c.callB.len()));
    }
    for c in &b.staticCallIntAbsDiffGeChecks {
        let off_call_b = 224usize
            .saturating_add(32)
            .saturating_add(abi_padded_len(c.callA.len()));
        write_abi_address(&mut out, c.targetA);
        write_abi_usize(&mut out, 224);
        write_abi_u16(&mut out, c.offA);
        write_abi_address(&mut out, c.targetB);
        write_abi_usize(&mut out, off_call_b);
        write_abi_u16(&mut out, c.offB);
        out.extend_from_slice(&c.minAbsDiff.to_be_bytes::<32>());
        write_abi_bytes_padded(&mut out, c.callA.as_ref());
        write_abi_bytes_padded(&mut out, c.callB.as_ref());
    }

    Bytes::from(out)
}

/// Builds a pinned [`LoweringCall`] invoking `HpmPostConditionGuard.assertPostConditions(bundle)`
/// that lowers byte-identically on `Multicall3`, `Weiroll`, and `Makina`.
///
/// Encodes directly from `&PostConditionBundle` in one allocation without cloning its 10 vectors.
#[must_use]
pub fn build_assert_post_conditions_call(
    guard_address: Address,
    bundle: &PostConditionBundle,
) -> LoweringCall {
    let tail = encode_post_condition_bundle_params(bundle);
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
    let tail = encode_precondition_bundle_params(&bundle);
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum AbiPaddingMode {
    /// Matches `SolCall::abi_decode` (`validate = false`): ignores address/bytes4 padding bytes.
    Raw,
    /// Matches `SolCall::abi_decode_validate` (`validate = true`): requires zero padding bytes
    /// on `address` (`word[..12] == 0`) and `bytes4` (`word[4..] == 0`).
    Validate,
}

fn guard_err(detail: &'static str) -> LoweringError {
    LoweringError::MissingMandatoryPostConditionGuard {
        code: DiagCode::E5001,
        detail: String::from(detail),
    }
}

fn read_abi_usize(slice: &[u8], offset: usize) -> Option<usize> {
    const USIZE_BYTES: usize = size_of::<usize>();
    const ZERO_PREFIX: usize = 32usize.saturating_sub(USIZE_BYTES);
    let end = offset.checked_add(32)?;
    let word = slice.get(offset..end)?;
    let prefix = word.get(..ZERO_PREFIX)?;
    if prefix.iter().any(|&b| b != 0) {
        return None;
    }
    let tail = word.last_chunk::<USIZE_BYTES>()?;
    Some(usize::from_be_bytes(*tail))
}

fn read_abi_word(slice: &[u8], offset: usize) -> Option<&[u8; 32]> {
    let end = offset.checked_add(32)?;
    slice.get(offset..end)?.first_chunk::<32>()
}

fn read_fixed_abi_array<'a, const ELEM_BYTES: usize>(
    parent: &'a [u8],
    head_offset: usize,
    err_msg: &'static str,
) -> Result<&'a [[u8; ELEM_BYTES]], LoweringError> {
    let rel_offset = read_abi_usize(parent, head_offset).ok_or_else(|| guard_err(err_msg))?;
    let array_tail = parent.get(rel_offset..).ok_or_else(|| guard_err(err_msg))?;
    let len = read_abi_usize(array_tail, 0).ok_or_else(|| guard_err(err_msg))?;
    let elems_buf = array_tail.get(32..).ok_or_else(|| guard_err(err_msg))?;
    let total_bytes = len
        .checked_mul(ELEM_BYTES)
        .ok_or_else(|| guard_err(err_msg))?;
    let elems_slice = elems_buf
        .get(..total_bytes)
        .ok_or_else(|| guard_err(err_msg))?;
    let (chunks, rem) = elems_slice.as_chunks::<ELEM_BYTES>();
    if !rem.is_empty() {
        return Err(guard_err(err_msg));
    }
    Ok(chunks)
}

fn check_abi_address(word: &[u8; 32], mode: AbiPaddingMode) -> Result<bool, LoweringError> {
    let (prefix, addr_bytes) = word
        .split_first_chunk::<12>()
        .ok_or_else(|| guard_err("invalid ABI address word"))?;
    if mode == AbiPaddingMode::Validate && *prefix != [0u8; 12] {
        return Err(guard_err("invalid non-zero padding in ABI address"));
    }
    Ok(addr_bytes.iter().all(|&b| b == 0))
}

fn check_abi_bytes4(word: &[u8; 32], mode: AbiPaddingMode) -> Result<bool, LoweringError> {
    let (sel_bytes, suffix) = word
        .split_first_chunk::<4>()
        .ok_or_else(|| guard_err("invalid ABI bytes4 word"))?;
    if mode == AbiPaddingMode::Validate && suffix.iter().any(|&b| b != 0) {
        return Err(guard_err("invalid non-zero padding in ABI bytes4"));
    }
    Ok(*sel_bytes == [0u8; 4])
}

fn is_word_zero(word: &[u8; 32]) -> bool {
    *word == [0u8; 32]
}

fn is_word_u256_max(word: &[u8; 32]) -> bool {
    *word == [0xFFu8; 32]
}

fn validate_code_checks_raw(
    entries: &[[u8; 64]],
    mode: AbiPaddingMode,
) -> Result<(), LoweringError> {
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_target, w_hash] = words else {
            return Err(guard_err("invalid CodehashCheck ABI encoding"));
        };
        let target_zero = check_abi_address(w_target, mode)?;
        if target_zero || is_empty_or_zero_codehash(alloy_primitives::B256::from(*w_hash)) {
            return Err(guard_err(
                "CodehashCheck requires non-zero target and non-empty expectedHash",
            ));
        }
    }
    Ok(())
}

fn validate_beacon_checks_raw(
    entries: &[[u8; 192]],
    mode: AbiPaddingMode,
) -> Result<(), LoweringError> {
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [
            w_proxy,
            w_proxy_hash,
            w_sel,
            w_beacon,
            w_beacon_hash,
            w_impl_hash,
        ] = words
        else {
            return Err(guard_err("invalid BeaconCodehashCheck ABI encoding"));
        };
        let proxy_zero = check_abi_address(w_proxy, mode)?;
        let sel_zero = check_abi_bytes4(w_sel, mode)?;
        let beacon_zero = check_abi_address(w_beacon, mode)?;
        if proxy_zero
            || beacon_zero
            || sel_zero
            || is_empty_or_zero_codehash(alloy_primitives::B256::from(*w_proxy_hash))
            || is_empty_or_zero_codehash(alloy_primitives::B256::from(*w_beacon_hash))
            || is_empty_or_zero_codehash(alloy_primitives::B256::from(*w_impl_hash))
        {
            return Err(guard_err(
                "BeaconCodehashCheck requires non-zero proxy, selector, beacon, and non-empty proxy/beacon/impl hashes",
            ));
        }
    }
    Ok(())
}

fn validate_diamond_checks_raw(
    entries: &[[u8; 96]],
    mode: AbiPaddingMode,
) -> Result<(), LoweringError> {
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_diamond, w_sel, w_facet_hash] = words else {
            return Err(guard_err("invalid DiamondFacetCheck ABI encoding"));
        };
        let diamond_zero = check_abi_address(w_diamond, mode)?;
        let sel_zero = check_abi_bytes4(w_sel, mode)?;
        if diamond_zero
            || sel_zero
            || is_empty_or_zero_codehash(alloy_primitives::B256::from(*w_facet_hash))
        {
            return Err(guard_err(
                "DiamondFacetCheck requires non-zero diamond, selector, and non-empty expectedFacetHash",
            ));
        }
    }
    Ok(())
}

fn validate_balance_floors_raw(
    entries: &[[u8; 96]],
    mode: AbiPaddingMode,
) -> Result<(), LoweringError> {
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_token, w_account, w_min_post_bal] = words else {
            return Err(guard_err("invalid BalanceFloorCheck ABI encoding"));
        };
        let _ = check_abi_address(w_token, mode)?;
        let account_zero = check_abi_address(w_account, mode)?;
        if account_zero || is_word_zero(w_min_post_bal) {
            return Err(guard_err(
                "vacuous BalanceFloorCheck rejected: requires non-zero account and minPostBal > 0 (M2)",
            ));
        }
    }
    Ok(())
}

fn validate_max_spends_raw(
    entries: &[[u8; 128]],
    mode: AbiPaddingMode,
) -> Result<(), LoweringError> {
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_token, w_account, _w_pre_bal, w_max_spend] = words else {
            return Err(guard_err("invalid MaxSpendCheck ABI encoding"));
        };
        let _ = check_abi_address(w_token, mode)?;
        let account_zero = check_abi_address(w_account, mode)?;
        if account_zero || is_word_u256_max(w_max_spend) {
            return Err(guard_err(
                "vacuous MaxSpendCheck rejected: requires non-zero account and maxSpend < U256::MAX (M2)",
            ));
        }
    }
    Ok(())
}

fn validate_balance_deltas_raw(
    entries: &[[u8; 160]],
    mode: AbiPaddingMode,
) -> Result<(), LoweringError> {
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_token, w_account, _w_pre_bal, w_min_inc, w_max_dec] = words else {
            return Err(guard_err("invalid BalanceDeltaCheck ABI encoding"));
        };
        let _ = check_abi_address(w_token, mode)?;
        let account_zero = check_abi_address(w_account, mode)?;
        if account_zero || (is_word_zero(w_min_inc) && is_word_u256_max(w_max_dec)) {
            return Err(guard_err(
                "vacuous BalanceDeltaCheck rejected: requires non-zero account and either minIncrease > 0 or maxDecrease < U256::MAX (M2)",
            ));
        }
    }
    Ok(())
}

fn validate_snapshot_max_spends_raw(
    entries: &[[u8; 96]],
    mode: AbiPaddingMode,
) -> Result<(), LoweringError> {
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_token, w_account, w_max_spend] = words else {
            return Err(guard_err("invalid SnapshotMaxSpendCheck ABI encoding"));
        };
        let _ = check_abi_address(w_token, mode)?;
        let account_zero = check_abi_address(w_account, mode)?;
        if account_zero || is_word_u256_max(w_max_spend) {
            return Err(guard_err(
                "invalid snapshot-based spend or balance delta check",
            ));
        }
    }
    Ok(())
}

fn validate_snapshot_balance_deltas_raw(
    entries: &[[u8; 128]],
    mode: AbiPaddingMode,
) -> Result<(), LoweringError> {
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_token, w_account, w_min_inc, w_max_dec] = words else {
            return Err(guard_err("invalid SnapshotBalanceDeltaCheck ABI encoding"));
        };
        let _ = check_abi_address(w_token, mode)?;
        let account_zero = check_abi_address(w_account, mode)?;
        if account_zero
            || (!is_word_zero(w_min_inc) && !is_word_zero(w_max_dec))
            || is_word_u256_max(w_max_dec)
        {
            return Err(guard_err(
                "invalid snapshot-based spend or balance delta check",
            ));
        }
    }
    Ok(())
}

fn validate_zero_allowances_raw(
    entries: &[[u8; 96]],
    mode: AbiPaddingMode,
) -> Result<(), LoweringError> {
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_token, w_owner, w_spender] = words else {
            return Err(guard_err("invalid ZeroAllowanceCheck ABI encoding"));
        };
        let token_zero = check_abi_address(w_token, mode)?;
        let owner_zero = check_abi_address(w_owner, mode)?;
        let spender_zero = check_abi_address(w_spender, mode)?;
        if token_zero || owner_zero || spender_zero {
            return Err(guard_err(
                "ZeroAllowanceCheck requires non-zero token, owner, and spender",
            ));
        }
    }
    Ok(())
}

fn validate_aave_checks_raw(
    entries: &[[u8; 128]],
    mode: AbiPaddingMode,
) -> Result<(), LoweringError> {
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_pool, w_account, w_hf_floor, w_debt_cap] = words else {
            return Err(guard_err("invalid AaveHealthCheck ABI encoding"));
        };
        let pool_zero = check_abi_address(w_pool, mode)?;
        let account_zero = check_abi_address(w_account, mode)?;
        let vacuous_bound = is_word_zero(w_hf_floor) && is_word_u256_max(w_debt_cap);
        if pool_zero || account_zero || vacuous_bound {
            return Err(guard_err(
                "vacuous AaveHealthCheck rejected: requires non-zero pool/account and minHealthFactor > 0 or maxTotalDebtBase < U256::MAX (M2)",
            ));
        }
    }
    Ok(())
}

fn validate_compound_checks_raw(
    entries: &[[u8; 128]],
    mode: AbiPaddingMode,
) -> Result<(), LoweringError> {
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_comp, w_account, w_liq_floor, w_shortfall_cap] = words else {
            return Err(guard_err("invalid CompoundLiquidityCheck ABI encoding"));
        };
        let comp_zero = check_abi_address(w_comp, mode)?;
        let account_zero = check_abi_address(w_account, mode)?;
        let vacuous_bound = is_word_zero(w_liq_floor) && is_word_u256_max(w_shortfall_cap);
        if comp_zero || account_zero || vacuous_bound {
            return Err(guard_err(
                "vacuous CompoundLiquidityCheck rejected: requires non-zero comptroller/account and minLiquidity > 0 or maxShortfall < U256::MAX (M2)",
            ));
        }
    }
    Ok(())
}

fn validate_debt_caps_raw(entries: &[[u8; 96]], mode: AbiPaddingMode) -> Result<(), LoweringError> {
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_token, w_account, w_max_debt] = words else {
            return Err(guard_err("invalid DebtTokenCapCheck ABI encoding"));
        };
        let token_zero = check_abi_address(w_token, mode)?;
        let account_zero = check_abi_address(w_account, mode)?;
        if token_zero || account_zero || is_word_u256_max(w_max_debt) {
            return Err(guard_err(
                "vacuous DebtTokenCapCheck rejected: requires non-zero debtToken/account and maxDebtBalance < U256::MAX (M2)",
            ));
        }
    }
    Ok(())
}

#[inline]
fn decode_abi_address(word: &[u8; 32], mode: AbiPaddingMode) -> Result<Address, LoweringError> {
    let (prefix, addr_bytes) = word
        .split_first_chunk::<12>()
        .ok_or_else(|| guard_err("invalid ABI address word"))?;
    if mode == AbiPaddingMode::Validate && *prefix != [0u8; 12] {
        return Err(guard_err("invalid non-zero padding in ABI address"));
    }
    let addr: [u8; 20] = addr_bytes
        .try_into()
        .map_err(|_| guard_err("invalid ABI address word"))?;
    Ok(Address::from(addr))
}

fn decode_balance_floors_raw(
    entries: &[[u8; 96]],
    mode: AbiPaddingMode,
) -> Result<Vec<BalanceFloorCheck>, LoweringError> {
    let mut out = Vec::with_capacity(entries.len());
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_token, w_account, w_min_post_bal] = words else {
            return Err(guard_err("invalid BalanceFloorCheck ABI encoding"));
        };
        let token = decode_abi_address(w_token, mode)?;
        let account = decode_abi_address(w_account, mode)?;
        let min_post_bal = U256::from_be_bytes(*w_min_post_bal);
        if account.is_zero() || min_post_bal.is_zero() {
            return Err(guard_err(
                "vacuous BalanceFloorCheck rejected: requires non-zero account and minPostBal > 0 (M2)",
            ));
        }
        out.push(BalanceFloorCheck {
            token,
            account,
            minPostBal: min_post_bal,
        });
    }
    Ok(out)
}

fn decode_max_spends_raw(
    entries: &[[u8; 128]],
    mode: AbiPaddingMode,
) -> Result<Vec<MaxSpendCheck>, LoweringError> {
    let mut out = Vec::with_capacity(entries.len());
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_token, w_account, w_pre_bal, w_max_spend] = words else {
            return Err(guard_err("invalid MaxSpendCheck ABI encoding"));
        };
        let token = decode_abi_address(w_token, mode)?;
        let account = decode_abi_address(w_account, mode)?;
        let max_spend = U256::from_be_bytes(*w_max_spend);
        if account.is_zero() || max_spend == U256::MAX {
            return Err(guard_err(
                "vacuous MaxSpendCheck rejected: requires non-zero account and maxSpend < U256::MAX (M2)",
            ));
        }
        out.push(MaxSpendCheck {
            token,
            account,
            preBalance: U256::from_be_bytes(*w_pre_bal),
            maxSpend: max_spend,
        });
    }
    Ok(out)
}

fn decode_balance_deltas_raw(
    entries: &[[u8; 160]],
    mode: AbiPaddingMode,
) -> Result<Vec<BalanceDeltaCheck>, LoweringError> {
    let mut out = Vec::with_capacity(entries.len());
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_token, w_account, w_pre_bal, w_min_inc, w_max_dec] = words else {
            return Err(guard_err("invalid BalanceDeltaCheck ABI encoding"));
        };
        let token = decode_abi_address(w_token, mode)?;
        let account = decode_abi_address(w_account, mode)?;
        let min_increase = U256::from_be_bytes(*w_min_inc);
        let max_decrease = U256::from_be_bytes(*w_max_dec);
        if account.is_zero() || (min_increase.is_zero() && max_decrease == U256::MAX) {
            return Err(guard_err(
                "vacuous BalanceDeltaCheck rejected: requires non-zero account and either minIncrease > 0 or maxDecrease < U256::MAX (M2)",
            ));
        }
        out.push(BalanceDeltaCheck {
            token,
            account,
            preBalance: U256::from_be_bytes(*w_pre_bal),
            minIncrease: min_increase,
            maxDecrease: max_decrease,
        });
    }
    Ok(out)
}

fn decode_zero_allowances_raw(
    entries: &[[u8; 96]],
    mode: AbiPaddingMode,
) -> Result<Vec<ZeroAllowanceCheck>, LoweringError> {
    let mut out = Vec::with_capacity(entries.len());
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_token, w_owner, w_spender] = words else {
            return Err(guard_err("invalid ZeroAllowanceCheck ABI encoding"));
        };
        let token = decode_abi_address(w_token, mode)?;
        let owner = decode_abi_address(w_owner, mode)?;
        let spender = decode_abi_address(w_spender, mode)?;
        if token.is_zero() || owner.is_zero() || spender.is_zero() {
            return Err(guard_err(
                "ZeroAllowanceCheck requires non-zero token, owner, and spender",
            ));
        }
        out.push(ZeroAllowanceCheck {
            token,
            owner,
            spender,
        });
    }
    Ok(out)
}

fn decode_aave_checks_raw(
    entries: &[[u8; 128]],
    mode: AbiPaddingMode,
) -> Result<Vec<AaveHealthCheck>, LoweringError> {
    let mut out = Vec::with_capacity(entries.len());
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_pool, w_account, w_hf_floor, w_debt_cap] = words else {
            return Err(guard_err("invalid AaveHealthCheck ABI encoding"));
        };
        let pool = decode_abi_address(w_pool, mode)?;
        let account = decode_abi_address(w_account, mode)?;
        let min_hf = U256::from_be_bytes(*w_hf_floor);
        let max_debt = U256::from_be_bytes(*w_debt_cap);
        if pool.is_zero() || account.is_zero() || (min_hf.is_zero() && max_debt == U256::MAX) {
            return Err(guard_err(
                "vacuous AaveHealthCheck rejected: requires non-zero pool/account and minHealthFactor > 0 or maxTotalDebtBase < U256::MAX (M2)",
            ));
        }
        out.push(AaveHealthCheck {
            pool,
            account,
            minHealthFactor: min_hf,
            maxTotalDebtBase: max_debt,
        });
    }
    Ok(out)
}

fn decode_compound_checks_raw(
    entries: &[[u8; 128]],
    mode: AbiPaddingMode,
) -> Result<Vec<CompoundLiquidityCheck>, LoweringError> {
    let mut out = Vec::with_capacity(entries.len());
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_comp, w_account, w_liq_floor, w_shortfall_cap] = words else {
            return Err(guard_err("invalid CompoundLiquidityCheck ABI encoding"));
        };
        let comptroller = decode_abi_address(w_comp, mode)?;
        let account = decode_abi_address(w_account, mode)?;
        let min_liq = U256::from_be_bytes(*w_liq_floor);
        let max_shortfall = U256::from_be_bytes(*w_shortfall_cap);
        if comptroller.is_zero()
            || account.is_zero()
            || (min_liq.is_zero() && max_shortfall == U256::MAX)
        {
            return Err(guard_err(
                "vacuous CompoundLiquidityCheck rejected: requires non-zero comptroller/account and minLiquidity > 0 or maxShortfall < U256::MAX (M2)",
            ));
        }
        out.push(CompoundLiquidityCheck {
            comptroller,
            account,
            minLiquidity: min_liq,
            maxShortfall: max_shortfall,
        });
    }
    Ok(out)
}

fn decode_debt_caps_raw(
    entries: &[[u8; 96]],
    mode: AbiPaddingMode,
) -> Result<Vec<DebtTokenCapCheck>, LoweringError> {
    let mut out = Vec::with_capacity(entries.len());
    for elem in entries {
        let (words, _) = elem.as_chunks::<32>();
        let [w_token, w_account, w_max_debt] = words else {
            return Err(guard_err("invalid DebtTokenCapCheck ABI encoding"));
        };
        let debt_token = decode_abi_address(w_token, mode)?;
        let account = decode_abi_address(w_account, mode)?;
        let max_debt = U256::from_be_bytes(*w_max_debt);
        if debt_token.is_zero() || account.is_zero() || max_debt == U256::MAX {
            return Err(guard_err(
                "vacuous DebtTokenCapCheck rejected: requires non-zero debtToken/account and maxDebtBalance < U256::MAX (M2)",
            ));
        }
        out.push(DebtTokenCapCheck {
            debtToken: debt_token,
            account,
            maxDebtBalance: max_debt,
        });
    }
    Ok(out)
}

#[expect(
    clippy::too_many_lines,
    reason = "single-pass direct ABI decoder eliminates discarded Vec allocations across both bundle selectors"
)]
fn decode_bundle_details_direct(
    body: &[u8],
    selector: [u8; 4],
    mode: AbiPaddingMode,
) -> Result<DecodedGuardDetails, LoweringError> {
    let err_msg = if mode == AbiPaddingMode::Validate {
        "invalid assertSnapshotPostConditions ABI calldata"
    } else {
        "invalid assertPostConditions ABI calldata"
    };
    let bundle_offset = read_abi_usize(body, 0).ok_or_else(|| guard_err(err_msg))?;
    let tuple = body
        .get(bundle_offset..)
        .ok_or_else(|| guard_err(err_msg))?;
    if tuple.len() < 352 {
        return Err(guard_err(err_msg));
    }
    let deadline_word = read_abi_word(tuple, 0).ok_or_else(|| guard_err(err_msg))?;
    let deadline = U256::from_be_bytes(*deadline_word);

    let code_checks = read_fixed_abi_array::<64>(tuple, 32, err_msg)?;
    let beacon_checks = read_fixed_abi_array::<192>(tuple, 64, err_msg)?;
    let diamond_checks = read_fixed_abi_array::<96>(tuple, 96, err_msg)?;
    let raw_floors = read_fixed_abi_array::<96>(tuple, 128, err_msg)?;
    let raw_zero = read_fixed_abi_array::<96>(tuple, 224, err_msg)?;
    let raw_aave = read_fixed_abi_array::<128>(tuple, 256, err_msg)?;
    let raw_comp = read_fixed_abi_array::<128>(tuple, 288, err_msg)?;
    let raw_debt = read_fixed_abi_array::<96>(tuple, 320, err_msg)?;

    if selector == assertSnapshotPostConditionsCall::SELECTOR {
        let snap_spends = read_fixed_abi_array::<96>(tuple, 160, err_msg)?;
        let snap_deltas = read_fixed_abi_array::<128>(tuple, 192, err_msg)?;
        validate_snapshot_max_spends_raw(snap_spends, mode)?;
        validate_snapshot_balance_deltas_raw(snap_deltas, mode)?;
        if deadline.is_zero() {
            return Err(guard_err("assertPostConditions deadline must be non-zero"));
        }
        validate_code_checks_raw(code_checks, mode)?;
        validate_beacon_checks_raw(beacon_checks, mode)?;
        validate_diamond_checks_raw(diamond_checks, mode)?;
        let balance_floors = decode_balance_floors_raw(raw_floors, mode)?;
        let zero_allowances = decode_zero_allowances_raw(raw_zero, mode)?;
        let aave_health_checks = decode_aave_checks_raw(raw_aave, mode)?;
        let compound_liquidity_checks = decode_compound_checks_raw(raw_comp, mode)?;
        let debt_token_caps = decode_debt_caps_raw(raw_debt, mode)?;
        let summary = finalize_bundle_summary(
            selector,
            deadline,
            balance_floors.len(),
            snap_spends.len(),
            snap_deltas.len(),
            aave_health_checks.len(),
            compound_liquidity_checks.len(),
            debt_token_caps.len(),
            code_checks.len(),
            beacon_checks.len(),
            diamond_checks.len(),
            zero_allowances.len(),
        )?;
        Ok(DecodedGuardDetails {
            summary,
            balance_floors,
            max_spends: Vec::new(),
            balance_deltas: Vec::new(),
            zero_allowances,
            aave_health_checks,
            compound_liquidity_checks,
            debt_token_caps,
        })
    } else {
        let raw_spends = read_fixed_abi_array::<128>(tuple, 160, err_msg)?;
        let raw_deltas = read_fixed_abi_array::<160>(tuple, 192, err_msg)?;
        if deadline.is_zero() {
            return Err(guard_err("assertPostConditions deadline must be non-zero"));
        }
        validate_code_checks_raw(code_checks, mode)?;
        validate_beacon_checks_raw(beacon_checks, mode)?;
        validate_diamond_checks_raw(diamond_checks, mode)?;
        let balance_floors = decode_balance_floors_raw(raw_floors, mode)?;
        let max_spends = decode_max_spends_raw(raw_spends, mode)?;
        let balance_deltas = decode_balance_deltas_raw(raw_deltas, mode)?;
        let zero_allowances = decode_zero_allowances_raw(raw_zero, mode)?;
        let aave_health_checks = decode_aave_checks_raw(raw_aave, mode)?;
        let compound_liquidity_checks = decode_compound_checks_raw(raw_comp, mode)?;
        let debt_token_caps = decode_debt_caps_raw(raw_debt, mode)?;
        let summary = finalize_bundle_summary(
            selector,
            deadline,
            balance_floors.len(),
            max_spends.len(),
            balance_deltas.len(),
            aave_health_checks.len(),
            compound_liquidity_checks.len(),
            debt_token_caps.len(),
            code_checks.len(),
            beacon_checks.len(),
            diamond_checks.len(),
            zero_allowances.len(),
        )?;
        Ok(DecodedGuardDetails {
            summary,
            balance_floors,
            max_spends,
            balance_deltas,
            zero_allowances,
            aave_health_checks,
            compound_liquidity_checks,
            debt_token_caps,
        })
    }
}

fn decode_bundle_summary_zero_alloc(
    body: &[u8],
    selector: [u8; 4],
    mode: AbiPaddingMode,
) -> Result<DecodedGuardChecks, LoweringError> {
    let err_msg = if mode == AbiPaddingMode::Validate {
        "invalid assertSnapshotPostConditions ABI calldata"
    } else {
        "invalid assertPostConditions ABI calldata"
    };
    let bundle_offset = read_abi_usize(body, 0).ok_or_else(|| guard_err(err_msg))?;
    let tuple = body
        .get(bundle_offset..)
        .ok_or_else(|| guard_err(err_msg))?;
    if tuple.len() < 352 {
        return Err(guard_err(err_msg));
    }
    let deadline_word = read_abi_word(tuple, 0).ok_or_else(|| guard_err(err_msg))?;
    let deadline = U256::from_be_bytes(*deadline_word);

    let code_checks = read_fixed_abi_array::<64>(tuple, 32, err_msg)?;
    let beacon_checks = read_fixed_abi_array::<192>(tuple, 64, err_msg)?;
    let diamond_checks = read_fixed_abi_array::<96>(tuple, 96, err_msg)?;
    let balance_floors = read_fixed_abi_array::<96>(tuple, 128, err_msg)?;
    if selector == assertSnapshotPostConditionsCall::SELECTOR {
        let snap_spends = read_fixed_abi_array::<96>(tuple, 160, err_msg)?;
        let snap_deltas = read_fixed_abi_array::<128>(tuple, 192, err_msg)?;
        let zero_allowances = read_fixed_abi_array::<96>(tuple, 224, err_msg)?;
        let aave_checks = read_fixed_abi_array::<128>(tuple, 256, err_msg)?;
        let compound_checks = read_fixed_abi_array::<128>(tuple, 288, err_msg)?;
        let debt_caps = read_fixed_abi_array::<96>(tuple, 320, err_msg)?;

        validate_snapshot_max_spends_raw(snap_spends, mode)?;
        validate_snapshot_balance_deltas_raw(snap_deltas, mode)?;
        if deadline.is_zero() {
            return Err(guard_err("assertPostConditions deadline must be non-zero"));
        }
        validate_code_checks_raw(code_checks, mode)?;
        validate_beacon_checks_raw(beacon_checks, mode)?;
        validate_diamond_checks_raw(diamond_checks, mode)?;
        validate_balance_floors_raw(balance_floors, mode)?;
        validate_zero_allowances_raw(zero_allowances, mode)?;
        validate_aave_checks_raw(aave_checks, mode)?;
        validate_compound_checks_raw(compound_checks, mode)?;
        validate_debt_caps_raw(debt_caps, mode)?;
        finalize_bundle_summary(
            selector,
            deadline,
            balance_floors.len(),
            snap_spends.len(),
            snap_deltas.len(),
            aave_checks.len(),
            compound_checks.len(),
            debt_caps.len(),
            code_checks.len(),
            beacon_checks.len(),
            diamond_checks.len(),
            zero_allowances.len(),
        )
    } else {
        let max_spends = read_fixed_abi_array::<128>(tuple, 160, err_msg)?;
        let balance_deltas = read_fixed_abi_array::<160>(tuple, 192, err_msg)?;
        let zero_allowances = read_fixed_abi_array::<96>(tuple, 224, err_msg)?;
        let aave_checks = read_fixed_abi_array::<128>(tuple, 256, err_msg)?;
        let compound_checks = read_fixed_abi_array::<128>(tuple, 288, err_msg)?;
        let debt_caps = read_fixed_abi_array::<96>(tuple, 320, err_msg)?;

        if deadline.is_zero() {
            return Err(guard_err("assertPostConditions deadline must be non-zero"));
        }
        validate_code_checks_raw(code_checks, mode)?;
        validate_beacon_checks_raw(beacon_checks, mode)?;
        validate_diamond_checks_raw(diamond_checks, mode)?;
        validate_balance_floors_raw(balance_floors, mode)?;
        validate_max_spends_raw(max_spends, mode)?;
        validate_balance_deltas_raw(balance_deltas, mode)?;
        validate_zero_allowances_raw(zero_allowances, mode)?;
        validate_aave_checks_raw(aave_checks, mode)?;
        validate_compound_checks_raw(compound_checks, mode)?;
        validate_debt_caps_raw(debt_caps, mode)?;
        finalize_bundle_summary(
            selector,
            deadline,
            balance_floors.len(),
            max_spends.len(),
            balance_deltas.len(),
            aave_checks.len(),
            compound_checks.len(),
            debt_caps.len(),
            code_checks.len(),
            beacon_checks.len(),
            diamond_checks.len(),
            zero_allowances.len(),
        )
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "zero-alloc summary finalizer avoids constructing intermediate slice/struct allocations"
)]
fn finalize_bundle_summary(
    selector: [u8; 4],
    deadline: U256,
    balance_floors_len: usize,
    spends_len: usize,
    deltas_len: usize,
    aave_len: usize,
    compound_len: usize,
    debt_caps_len: usize,
    code_len: usize,
    beacon_len: usize,
    diamond_len: usize,
    zero_allowances_len: usize,
) -> Result<DecodedGuardChecks, LoweringError> {
    let min_output_checks = checked_count_sum(&[balance_floors_len, spends_len, deltas_len])?;
    let health_checks = checked_count_sum(&[aave_len, compound_len, debt_caps_len])?;
    let codehash_pins = checked_count_sum(&[code_len, beacon_len, diamond_len])?;
    let zero_allowance_checks = u32::try_from(zero_allowances_len).map_err(|_| {
        LoweringError::InvalidCallSpec(String::from("zeroAllowances count overflow"))
    })?;
    Ok(DecodedGuardChecks {
        selector,
        min_output_checks,
        health_checks,
        codehash_pins,
        zero_allowance_checks,
        deadline: Some(deadline),
    })
}

fn decode_deadline_summary_zero_alloc(body: &[u8]) -> Result<DecodedGuardChecks, LoweringError> {
    let word =
        read_abi_word(body, 0).ok_or_else(|| guard_err("invalid assertDeadline ABI calldata"))?;
    let deadline = U256::from_be_bytes(*word);
    if deadline.is_zero() {
        return Err(guard_err("assertDeadline deadline must be non-zero"));
    }
    Ok(DecodedGuardChecks {
        selector: assertDeadlineCall::SELECTOR,
        min_output_checks: 0,
        health_checks: 0,
        codehash_pins: 0,
        zero_allowance_checks: 0,
        deadline: Some(deadline),
    })
}

fn decode_codehashes_summary_zero_alloc(body: &[u8]) -> Result<DecodedGuardChecks, LoweringError> {
    let err_msg = "invalid assertCodehashes ABI calldata";
    let code_checks = read_fixed_abi_array::<64>(body, 0, err_msg)?;
    let beacon_checks = read_fixed_abi_array::<192>(body, 32, err_msg)?;
    let diamond_checks = read_fixed_abi_array::<96>(body, 64, err_msg)?;
    validate_code_checks_raw(code_checks, AbiPaddingMode::Raw)?;
    validate_beacon_checks_raw(beacon_checks, AbiPaddingMode::Raw)?;
    validate_diamond_checks_raw(diamond_checks, AbiPaddingMode::Raw)?;
    let codehash_pins =
        checked_count_sum(&[code_checks.len(), beacon_checks.len(), diamond_checks.len()])?;
    if codehash_pins == 0 {
        return Err(guard_err(
            "assertCodehashes requires at least one pinned contract/beacon/diamond check",
        ));
    }
    Ok(DecodedGuardChecks {
        selector: assertCodehashesCall::SELECTOR,
        min_output_checks: 0,
        health_checks: 0,
        codehash_pins,
        zero_allowance_checks: 0,
        deadline: None,
    })
}

fn decode_lending_summary_zero_alloc(body: &[u8]) -> Result<DecodedGuardChecks, LoweringError> {
    let err_msg = "invalid assertLendingInvariants ABI calldata";
    let aave_checks = read_fixed_abi_array::<128>(body, 0, err_msg)?;
    let compound_checks = read_fixed_abi_array::<128>(body, 32, err_msg)?;
    let debt_caps = read_fixed_abi_array::<96>(body, 64, err_msg)?;
    validate_aave_checks_raw(aave_checks, AbiPaddingMode::Raw)?;
    validate_compound_checks_raw(compound_checks, AbiPaddingMode::Raw)?;
    validate_debt_caps_raw(debt_caps, AbiPaddingMode::Raw)?;
    let health_checks =
        checked_count_sum(&[aave_checks.len(), compound_checks.len(), debt_caps.len()])?;
    if health_checks == 0 {
        return Err(guard_err(
            "assertLendingInvariants requires at least one lending or debt-cap check",
        ));
    }
    Ok(DecodedGuardChecks {
        selector: assertLendingInvariantsCall::SELECTOR,
        min_output_checks: 0,
        health_checks,
        codehash_pins: 0,
        zero_allowance_checks: 0,
        deadline: None,
    })
}

fn decode_single_array_summary_zero_alloc<const ELEM_BYTES: usize>(
    body: &[u8],
    selector: [u8; 4],
    fn_name: &'static str,
    err_msg: &'static str,
    validate: fn(&[[u8; ELEM_BYTES]], AbiPaddingMode) -> Result<(), LoweringError>,
) -> Result<DecodedGuardChecks, LoweringError> {
    let checks = read_fixed_abi_array::<ELEM_BYTES>(body, 0, err_msg)?;
    validate(checks, AbiPaddingMode::Raw)?;
    let count = checked_non_empty_count(checks.len(), fn_name)?;
    let is_zero_allowance = selector == assertZeroAllowancesCall::SELECTOR;
    Ok(DecodedGuardChecks {
        selector,
        min_output_checks: if is_zero_allowance { 0 } else { count },
        health_checks: 0,
        codehash_pins: 0,
        zero_allowance_checks: if is_zero_allowance { count } else { 0 },
        deadline: None,
    })
}

fn decode_and_verify_guard_calldata_zero_alloc(
    calldata: &[u8],
) -> Result<DecodedGuardChecks, LoweringError> {
    let Some((selector_ref, body)) = calldata.split_first_chunk::<4>() else {
        return Err(guard_err(
            "HpmPostConditionGuard calldata shorter than 4-byte selector",
        ));
    };
    let selector = *selector_ref;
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
        assertPostConditionsCall::SELECTOR => {
            decode_bundle_summary_zero_alloc(body, selector, AbiPaddingMode::Raw)
        }
        assertSnapshotPostConditionsCall::SELECTOR => {
            decode_bundle_summary_zero_alloc(body, selector, AbiPaddingMode::Validate)
        }
        assertDeadlineCall::SELECTOR => decode_deadline_summary_zero_alloc(body),
        assertCodehashesCall::SELECTOR => decode_codehashes_summary_zero_alloc(body),
        assertBalanceFloorsCall::SELECTOR => decode_single_array_summary_zero_alloc(
            body,
            selector,
            "assertBalanceFloors",
            "invalid assertBalanceFloors ABI calldata",
            validate_balance_floors_raw,
        ),
        assertMaxSpendsCall::SELECTOR => decode_single_array_summary_zero_alloc(
            body,
            selector,
            "assertMaxSpends",
            "invalid assertMaxSpends ABI calldata",
            validate_max_spends_raw,
        ),
        assertBalanceDeltasCall::SELECTOR => decode_single_array_summary_zero_alloc(
            body,
            selector,
            "assertBalanceDeltas",
            "invalid assertBalanceDeltas ABI calldata",
            validate_balance_deltas_raw,
        ),
        assertZeroAllowancesCall::SELECTOR => decode_single_array_summary_zero_alloc(
            body,
            selector,
            "assertZeroAllowances",
            "invalid assertZeroAllowances ABI calldata",
            validate_zero_allowances_raw,
        ),
        assertLendingInvariantsCall::SELECTOR => decode_lending_summary_zero_alloc(body),
        _ => Err(guard_err("unrecognized guard selector")),
    }
}

#[cfg(test)]
mod zero_alloc_guard_parity_tests {
    use alloy_primitives::{Address, B256, U256, address, b256};
    use alloy_sol_types::{SolCall, SolValue};

    use super::*;

    const A1: Address = address!("1111111111111111111111111111111111111111");
    const A2: Address = address!("2222222222222222222222222222222222222222");
    const A3: Address = address!("3333333333333333333333333333333333333333");
    const H1: B256 = b256!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

    #[derive(Debug, PartialEq, Eq)]
    enum GuardDetailsOutcomeClass {
        Ok(Box<DecodedGuardDetails>),
        MissingGuard(DiagCode),
        InvalidCallSpec,
        OtherErr,
    }

    fn classify_details_outcome(
        res: &Result<DecodedGuardDetails, LoweringError>,
    ) -> GuardDetailsOutcomeClass {
        match res {
            Ok(details) => GuardDetailsOutcomeClass::Ok(Box::new(details.clone())),
            Err(LoweringError::MissingMandatoryPostConditionGuard { code, .. }) => {
                GuardDetailsOutcomeClass::MissingGuard(*code)
            }
            Err(LoweringError::InvalidCallSpec(_)) => GuardDetailsOutcomeClass::InvalidCallSpec,
            Err(_) => GuardDetailsOutcomeClass::OtherErr,
        }
    }

    /// Independent `alloy-sol-types` reference oracle for differential verification of BOTH
    /// `decode_and_verify_guard_calldata` and `decode_and_verify_guard_details`.
    #[expect(
        clippy::too_many_lines,
        reason = "independent alloy-sol-types reference oracle covering all 9 guard selectors"
    )]
    fn oracle_decode_guard_details_alloy(
        calldata: &[u8],
    ) -> Result<DecodedGuardDetails, LoweringError> {
        let Some((sel_ref, _)) = calldata.split_first_chunk::<4>() else {
            return Err(guard_err("short calldata"));
        };
        let selector = *sel_ref;
        if !is_allowlisted_guard_selector(selector) {
            return Err(guard_err("unallowlisted selector"));
        }
        let check_code = |cc: &[CodehashCheck],
                          bc: &[BeaconCodehashCheck],
                          dc: &[DiamondFacetCheck]|
         -> Result<(), LoweringError> {
            if cc
                .iter()
                .any(|c| c.target.is_zero() || is_empty_or_zero_codehash(c.expectedHash))
                || bc.iter().any(|b| {
                    b.proxy.is_zero()
                        || b.expectedBeacon.is_zero()
                        || b.beaconLookupSelector == [0u8; 4]
                        || is_empty_or_zero_codehash(b.expectedProxyHash)
                        || is_empty_or_zero_codehash(b.expectedBeaconHash)
                        || is_empty_or_zero_codehash(b.expectedImplHash)
                })
                || dc.iter().any(|d| {
                    d.diamond.is_zero()
                        || d.selector == [0u8; 4]
                        || is_empty_or_zero_codehash(d.expectedFacetHash)
                })
            {
                return Err(guard_err("invalid codehash check"));
            }
            Ok(())
        };
        let check_floors = |v: &[BalanceFloorCheck]| -> Result<(), LoweringError> {
            if v.iter()
                .any(|c| c.account.is_zero() || c.minPostBal.is_zero())
            {
                return Err(guard_err("vacuous balance floor"));
            }
            Ok(())
        };
        let check_spends = |v: &[MaxSpendCheck]| -> Result<(), LoweringError> {
            if v.iter()
                .any(|c| c.account.is_zero() || c.maxSpend == U256::MAX)
            {
                return Err(guard_err("vacuous max spend"));
            }
            Ok(())
        };
        let check_deltas = |v: &[BalanceDeltaCheck]| -> Result<(), LoweringError> {
            if v.iter().any(|c| {
                c.account.is_zero() || (c.minIncrease.is_zero() && c.maxDecrease == U256::MAX)
            }) {
                return Err(guard_err("vacuous balance delta"));
            }
            Ok(())
        };
        let check_zero = |v: &[ZeroAllowanceCheck]| -> Result<(), LoweringError> {
            if v.iter()
                .any(|c| c.token.is_zero() || c.owner.is_zero() || c.spender.is_zero())
            {
                return Err(guard_err("vacuous zero allowance"));
            }
            Ok(())
        };
        let check_lending = |a: &[AaveHealthCheck],
                             co: &[CompoundLiquidityCheck],
                             d: &[DebtTokenCapCheck]|
         -> Result<(), LoweringError> {
            if a.iter().any(|c| {
                c.pool.is_zero()
                    || c.account.is_zero()
                    || (c.minHealthFactor.is_zero() && c.maxTotalDebtBase == U256::MAX)
            }) || co.iter().any(|c| {
                c.comptroller.is_zero()
                    || c.account.is_zero()
                    || (c.minLiquidity.is_zero() && c.maxShortfall == U256::MAX)
            }) || d.iter().any(|c| {
                c.debtToken.is_zero() || c.account.is_zero() || c.maxDebtBalance == U256::MAX
            }) {
                return Err(guard_err("vacuous lending check"));
            }
            Ok(())
        };
        match selector {
            assertPostConditionsCall::SELECTOR => {
                let b = assertPostConditionsCall::abi_decode(calldata)
                    .map_err(|_| guard_err("abi"))?
                    .bundle;
                if b.deadline.is_zero() {
                    return Err(guard_err("zero deadline"));
                }
                check_code(&b.codeChecks, &b.beaconChecks, &b.diamondChecks)?;
                check_floors(&b.balanceFloors)?;
                check_spends(&b.maxSpends)?;
                check_deltas(&b.balanceDeltas)?;
                check_zero(&b.zeroAllowances)?;
                check_lending(
                    &b.aaveHealthChecks,
                    &b.compoundLiquidityChecks,
                    &b.debtTokenCaps,
                )?;
                let summary = finalize_bundle_summary(
                    selector,
                    b.deadline,
                    b.balanceFloors.len(),
                    b.maxSpends.len(),
                    b.balanceDeltas.len(),
                    b.aaveHealthChecks.len(),
                    b.compoundLiquidityChecks.len(),
                    b.debtTokenCaps.len(),
                    b.codeChecks.len(),
                    b.beaconChecks.len(),
                    b.diamondChecks.len(),
                    b.zeroAllowances.len(),
                )?;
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
            assertSnapshotPostConditionsCall::SELECTOR => {
                let b = assertSnapshotPostConditionsCall::abi_decode_validate(calldata)
                    .map_err(|_| guard_err("abi"))?
                    .bundle;
                if b.snapshotMaxSpends
                    .iter()
                    .any(|c| c.account.is_zero() || c.maxSpend == U256::MAX)
                    || b.snapshotBalanceDeltas.iter().any(|c| {
                        c.account.is_zero()
                            || (!c.minIncrease.is_zero() && !c.maxDecrease.is_zero())
                            || c.maxDecrease == U256::MAX
                    })
                    || b.deadline.is_zero()
                {
                    return Err(guard_err("invalid snapshot"));
                }
                check_code(&b.codeChecks, &b.beaconChecks, &b.diamondChecks)?;
                check_floors(&b.balanceFloors)?;
                check_zero(&b.zeroAllowances)?;
                check_lending(
                    &b.aaveHealthChecks,
                    &b.compoundLiquidityChecks,
                    &b.debtTokenCaps,
                )?;
                let summary = finalize_bundle_summary(
                    selector,
                    b.deadline,
                    b.balanceFloors.len(),
                    b.snapshotMaxSpends.len(),
                    b.snapshotBalanceDeltas.len(),
                    b.aaveHealthChecks.len(),
                    b.compoundLiquidityChecks.len(),
                    b.debtTokenCaps.len(),
                    b.codeChecks.len(),
                    b.beaconChecks.len(),
                    b.diamondChecks.len(),
                    b.zeroAllowances.len(),
                )?;
                Ok(DecodedGuardDetails {
                    summary,
                    balance_floors: b.balanceFloors,
                    max_spends: Vec::new(),
                    balance_deltas: Vec::new(),
                    zero_allowances: b.zeroAllowances,
                    aave_health_checks: b.aaveHealthChecks,
                    compound_liquidity_checks: b.compoundLiquidityChecks,
                    debt_token_caps: b.debtTokenCaps,
                })
            }
            assertDeadlineCall::SELECTOR => {
                let c = assertDeadlineCall::abi_decode(calldata).map_err(|_| guard_err("abi"))?;
                if c.deadline.is_zero() {
                    return Err(guard_err("zero deadline"));
                }
                Ok(DecodedGuardDetails::empty(DecodedGuardChecks {
                    selector,
                    min_output_checks: 0,
                    health_checks: 0,
                    codehash_pins: 0,
                    zero_allowance_checks: 0,
                    deadline: Some(c.deadline),
                }))
            }
            assertCodehashesCall::SELECTOR => {
                let c = assertCodehashesCall::abi_decode(calldata).map_err(|_| guard_err("abi"))?;
                check_code(&c.codeChecks, &c.beaconChecks, &c.diamondChecks)?;
                let pins = checked_count_sum(&[
                    c.codeChecks.len(),
                    c.beaconChecks.len(),
                    c.diamondChecks.len(),
                ])?;
                if pins == 0 {
                    return Err(guard_err("empty"));
                }
                Ok(DecodedGuardDetails::empty(DecodedGuardChecks {
                    selector,
                    min_output_checks: 0,
                    health_checks: 0,
                    codehash_pins: pins,
                    zero_allowance_checks: 0,
                    deadline: None,
                }))
            }
            assertBalanceFloorsCall::SELECTOR => {
                let c =
                    assertBalanceFloorsCall::abi_decode(calldata).map_err(|_| guard_err("abi"))?;
                check_floors(&c.checks)?;
                let n = checked_non_empty_count(c.checks.len(), "assertBalanceFloors")?;
                let mut d = DecodedGuardDetails::empty(DecodedGuardChecks {
                    selector,
                    min_output_checks: n,
                    health_checks: 0,
                    codehash_pins: 0,
                    zero_allowance_checks: 0,
                    deadline: None,
                });
                d.balance_floors = c.checks;
                Ok(d)
            }
            assertMaxSpendsCall::SELECTOR => {
                let c = assertMaxSpendsCall::abi_decode(calldata).map_err(|_| guard_err("abi"))?;
                check_spends(&c.checks)?;
                let n = checked_non_empty_count(c.checks.len(), "assertMaxSpends")?;
                let mut d = DecodedGuardDetails::empty(DecodedGuardChecks {
                    selector,
                    min_output_checks: n,
                    health_checks: 0,
                    codehash_pins: 0,
                    zero_allowance_checks: 0,
                    deadline: None,
                });
                d.max_spends = c.checks;
                Ok(d)
            }
            assertBalanceDeltasCall::SELECTOR => {
                let c =
                    assertBalanceDeltasCall::abi_decode(calldata).map_err(|_| guard_err("abi"))?;
                check_deltas(&c.checks)?;
                let n = checked_non_empty_count(c.checks.len(), "assertBalanceDeltas")?;
                let mut d = DecodedGuardDetails::empty(DecodedGuardChecks {
                    selector,
                    min_output_checks: n,
                    health_checks: 0,
                    codehash_pins: 0,
                    zero_allowance_checks: 0,
                    deadline: None,
                });
                d.balance_deltas = c.checks;
                Ok(d)
            }
            assertZeroAllowancesCall::SELECTOR => {
                let c =
                    assertZeroAllowancesCall::abi_decode(calldata).map_err(|_| guard_err("abi"))?;
                check_zero(&c.checks)?;
                let n = checked_non_empty_count(c.checks.len(), "assertZeroAllowances")?;
                let mut d = DecodedGuardDetails::empty(DecodedGuardChecks {
                    selector,
                    min_output_checks: 0,
                    health_checks: 0,
                    codehash_pins: 0,
                    zero_allowance_checks: n,
                    deadline: None,
                });
                d.zero_allowances = c.checks;
                Ok(d)
            }
            assertLendingInvariantsCall::SELECTOR => {
                let c = assertLendingInvariantsCall::abi_decode(calldata)
                    .map_err(|_| guard_err("abi"))?;
                check_lending(&c.aaveChecks, &c.compoundChecks, &c.debtCaps)?;
                let h = checked_count_sum(&[
                    c.aaveChecks.len(),
                    c.compoundChecks.len(),
                    c.debtCaps.len(),
                ])?;
                if h == 0 {
                    return Err(guard_err("empty"));
                }
                let mut d = DecodedGuardDetails::empty(DecodedGuardChecks {
                    selector,
                    min_output_checks: 0,
                    health_checks: h,
                    codehash_pins: 0,
                    zero_allowance_checks: 0,
                    deadline: None,
                });
                d.aave_health_checks = c.aaveChecks;
                d.compound_liquidity_checks = c.compoundChecks;
                d.debt_token_caps = c.debtCaps;
                Ok(d)
            }
            _ => Err(guard_err("unknown")),
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum GuardOutcomeClass {
        Ok(DecodedGuardChecks),
        MissingGuard(DiagCode),
        InvalidCallSpec,
        OtherErr,
    }

    fn classify_guard_outcome(
        res: &Result<DecodedGuardChecks, LoweringError>,
    ) -> GuardOutcomeClass {
        match res {
            Ok(summary) => GuardOutcomeClass::Ok(*summary),
            Err(LoweringError::MissingMandatoryPostConditionGuard { code, .. }) => {
                GuardOutcomeClass::MissingGuard(*code)
            }
            Err(LoweringError::InvalidCallSpec(_)) => GuardOutcomeClass::InvalidCallSpec,
            Err(_) => GuardOutcomeClass::OtherErr,
        }
    }

    fn assert_parity(calldata: &[u8], label: &str) {
        let fast_summary = classify_guard_outcome(&decode_and_verify_guard_calldata(calldata));
        let fast_details = decode_and_verify_guard_details(calldata);
        let oracle_details = oracle_decode_guard_details_alloy(calldata);
        assert_eq!(
            classify_details_outcome(&fast_details),
            classify_details_outcome(&oracle_details),
            "details parity mismatch vs alloy oracle on {label}"
        );
        assert_eq!(
            fast_summary,
            classify_guard_outcome(&oracle_details.map(|d| d.summary)),
            "summary parity mismatch vs alloy oracle on {label}"
        );
    }

    #[test]
    fn direct_bundle_encoders_match_alloy_abi_encode_params_bit_for_bit() {
        let empty_pc = PostConditionBundle::default();
        assert_eq!(
            encode_post_condition_bundle_params(&empty_pc).as_ref(),
            empty_pc.abi_encode_params().as_slice()
        );
        let full_pc = full_post_condition_bundle();
        assert_eq!(
            encode_post_condition_bundle_params(&full_pc).as_ref(),
            full_pc.abi_encode_params().as_slice()
        );

        let empty_pre = PreconditionBundle::default();
        assert_eq!(
            encode_precondition_bundle_params(&empty_pre).as_ref(),
            empty_pre.abi_encode_params().as_slice()
        );
        for len in [0usize, 1, 31, 32, 33, 65] {
            let payload = alloy_primitives::Bytes::from(vec![0x5a; len]);
            let pre = PreconditionBundle {
                deadline: U256::from(1_800_000_000u64),
                codehashChangedChecks: vec![CodehashChangedCheck {
                    target: A1,
                    expectedOldCodehash: H1,
                }],
                erc20BalanceAtMostChecks: vec![Erc20BalanceAtMostCheck {
                    token: A1,
                    account: A2,
                    maxBalance: U256::from(777u64),
                }],
                erc4626ShareRateAtMostChecks: vec![Erc4626ShareRateAtMostCheck {
                    vault: A3,
                    scaleShares: U256::from(1_000u64),
                    maxAssetsOut: U256::from(999u64),
                }],
                staticCallUintLeChecks: vec![
                    StaticCallUintLeCheck {
                        target: A1,
                        callData: payload.clone(),
                        wordOffset: 0,
                        maxValue: U256::from(500u64),
                    },
                    StaticCallUintLeCheck {
                        target: A2,
                        callData: alloy_primitives::Bytes::new(),
                        wordOffset: 3,
                        maxValue: U256::from(900u64),
                    },
                ],
                staticCallUintGeChecks: vec![StaticCallUintGeCheck {
                    target: A2,
                    callData: payload.clone(),
                    wordOffset: 2,
                    minValue: U256::from(100u64),
                }],
                staticCallIntAbsDiffGeChecks: vec![StaticCallIntAbsDiffGeCheck {
                    targetA: A1,
                    callA: payload,
                    offA: 1,
                    targetB: A3,
                    callB: alloy_primitives::Bytes::from(vec![0xa5; len.saturating_add(5)]),
                    offB: 4,
                    minAbsDiff: U256::from(42u64),
                }],
            };
            assert_eq!(
                encode_precondition_bundle_params(&pre).as_ref(),
                pre.abi_encode_params().as_slice(),
                "PreconditionBundle direct encoder mismatch len={len}"
            );
        }
    }

    fn full_post_condition_bundle() -> PostConditionBundle {
        PostConditionBundle {
            deadline: U256::from(1_800_000_000u64),
            codeChecks: vec![CodehashCheck {
                target: A1,
                expectedHash: H1,
            }],
            beaconChecks: vec![BeaconCodehashCheck {
                proxy: A1,
                expectedProxyHash: H1,
                beaconLookupSelector: [0x5c, 0x60, 0xda, 0x1b].into(),
                expectedBeacon: A2,
                expectedBeaconHash: H1,
                expectedImplHash: H1,
            }],
            diamondChecks: vec![DiamondFacetCheck {
                diamond: A1,
                selector: [0x12, 0x34, 0x56, 0x78].into(),
                expectedFacetHash: H1,
            }],
            balanceFloors: vec![BalanceFloorCheck {
                token: A1,
                account: A2,
                minPostBal: U256::from(100u64),
            }],
            maxSpends: vec![MaxSpendCheck {
                token: A1,
                account: A2,
                preBalance: U256::from(500u64),
                maxSpend: U256::from(50u64),
            }],
            balanceDeltas: vec![BalanceDeltaCheck {
                token: A1,
                account: A2,
                preBalance: U256::from(500u64),
                minIncrease: U256::from(10u64),
                maxDecrease: U256::ZERO,
            }],
            zeroAllowances: vec![ZeroAllowanceCheck {
                token: A1,
                owner: A2,
                spender: A3,
            }],
            aaveHealthChecks: vec![AaveHealthCheck {
                pool: A1,
                account: A2,
                minHealthFactor: U256::from(1_500_000_000_000_000_000u128),
                maxTotalDebtBase: U256::from(10_000u64),
            }],
            compoundLiquidityChecks: vec![CompoundLiquidityCheck {
                comptroller: A1,
                account: A2,
                minLiquidity: U256::from(1u64),
                maxShortfall: U256::ZERO,
            }],
            debtTokenCaps: vec![DebtTokenCapCheck {
                debtToken: A1,
                account: A2,
                maxDebtBalance: U256::from(1_000u64),
            }],
        }
    }

    fn full_snapshot_bundle() -> SnapshotPostConditionBundle {
        let base = full_post_condition_bundle();
        SnapshotPostConditionBundle {
            deadline: base.deadline,
            codeChecks: base.codeChecks,
            beaconChecks: base.beaconChecks,
            diamondChecks: base.diamondChecks,
            balanceFloors: base.balanceFloors,
            snapshotMaxSpends: vec![SnapshotMaxSpendCheck {
                token: A1,
                account: A2,
                maxSpend: U256::from(50u64),
            }],
            snapshotBalanceDeltas: vec![
                SnapshotBalanceDeltaCheck {
                    token: A1,
                    account: A2,
                    minIncrease: U256::from(10u64),
                    maxDecrease: U256::ZERO,
                },
                SnapshotBalanceDeltaCheck {
                    token: A1,
                    account: A2,
                    minIncrease: U256::ZERO,
                    maxDecrease: U256::ZERO,
                },
            ],
            zeroAllowances: base.zeroAllowances,
            aaveHealthChecks: base.aaveHealthChecks,
            compoundLiquidityChecks: base.compoundLiquidityChecks,
            debtTokenCaps: base.debtTokenCaps,
        }
    }

    fn valid_samples_all_9_selectors() -> Vec<(&'static str, Vec<u8>)> {
        let bundle = full_post_condition_bundle();
        let snap = full_snapshot_bundle();
        vec![
            (
                "assertPostConditions",
                assertPostConditionsCall {
                    bundle: bundle.clone(),
                }
                .abi_encode(),
            ),
            (
                "assertSnapshotPostConditions",
                assertSnapshotPostConditionsCall { bundle: snap }.abi_encode(),
            ),
            (
                "assertDeadline",
                assertDeadlineCall {
                    deadline: U256::from(1_800_000_000u64),
                }
                .abi_encode(),
            ),
            (
                "assertCodehashes",
                assertCodehashesCall {
                    codeChecks: bundle.codeChecks.clone(),
                    beaconChecks: bundle.beaconChecks.clone(),
                    diamondChecks: bundle.diamondChecks.clone(),
                }
                .abi_encode(),
            ),
            (
                "assertBalanceFloors",
                assertBalanceFloorsCall {
                    checks: bundle.balanceFloors.clone(),
                }
                .abi_encode(),
            ),
            (
                "assertMaxSpends",
                assertMaxSpendsCall {
                    checks: bundle.maxSpends.clone(),
                }
                .abi_encode(),
            ),
            (
                "assertBalanceDeltas",
                assertBalanceDeltasCall {
                    checks: bundle.balanceDeltas.clone(),
                }
                .abi_encode(),
            ),
            (
                "assertZeroAllowances",
                assertZeroAllowancesCall {
                    checks: bundle.zeroAllowances.clone(),
                }
                .abi_encode(),
            ),
            (
                "assertLendingInvariants",
                assertLendingInvariantsCall {
                    aaveChecks: bundle.aaveHealthChecks,
                    compoundChecks: bundle.compoundLiquidityChecks,
                    debtCaps: bundle.debtTokenCaps,
                }
                .abi_encode(),
            ),
        ]
    }

    #[test]
    fn differential_all_9_selectors_valid_truncated_trailing_and_unknown() {
        for len in 0..4 {
            assert_parity(&vec![0xAB; len], &format!("short_{len}"));
        }
        assert_parity(&[0x00, 0x00, 0x00, 0x00, 0x00], "zero_selector");
        assert_parity(&[0xde, 0xad, 0xbe, 0xef, 0x00], "unknown_selector");

        for (name, encoded) in valid_samples_all_9_selectors() {
            assert!(
                decode_and_verify_guard_calldata(&encoded).is_ok(),
                "{name} valid sample must decode Ok"
            );
            assert_parity(&encoded, &format!("{name}_valid"));

            // Trailing bytes (1, 31, 32, 64 bytes of 0xFF) must match alloy abi_decode/abi_decode_validate.
            for extra in [1usize, 31, 32, 64] {
                let mut trailing = encoded.clone();
                trailing.extend(core::iter::repeat_n(0xFFu8, extra));
                assert_parity(&trailing, &format!("{name}_trailing_{extra}"));
            }

            // Truncation at key boundaries.
            let len = encoded.len();
            for cut in [
                4usize,
                35,
                36,
                len.saturating_sub(33),
                len.saturating_sub(32),
                len.saturating_sub(1),
            ] {
                if cut < len {
                    assert_parity(
                        encoded.get(..cut).unwrap_or(&[]),
                        &format!("{name}_trunc_{cut}"),
                    );
                }
            }
        }

        // Empty bundles with valid deadline vs zero deadline.
        let empty_pc = PostConditionBundle {
            deadline: U256::from(1u64),
            ..PostConditionBundle::default()
        };
        assert_parity(
            &assertPostConditionsCall { bundle: empty_pc }.abi_encode(),
            "empty_pc_valid_deadline",
        );
        let empty_snap = SnapshotPostConditionBundle {
            deadline: U256::from(1u64),
            ..SnapshotPostConditionBundle::default()
        };
        assert_parity(
            &assertSnapshotPostConditionsCall { bundle: empty_snap }.abi_encode(),
            "empty_snap_valid_deadline",
        );
    }

    fn assert_rejected_with_parity(cases: &[(&str, Vec<u8>)]) {
        for (label, encoded) in cases {
            assert!(
                decode_and_verify_guard_calldata(encoded).is_err(),
                "{label} must be rejected"
            );
            assert_parity(encoded, label);
        }
    }

    #[test]
    fn differential_empty_modular_and_economic_vacuous_checks() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "deadline_zero",
                assertDeadlineCall {
                    deadline: U256::ZERO,
                }
                .abi_encode(),
            ),
            (
                "codehashes_empty",
                assertCodehashesCall {
                    codeChecks: Vec::new(),
                    beaconChecks: Vec::new(),
                    diamondChecks: Vec::new(),
                }
                .abi_encode(),
            ),
            (
                "balance_floors_empty",
                assertBalanceFloorsCall { checks: Vec::new() }.abi_encode(),
            ),
            (
                "max_spends_empty",
                assertMaxSpendsCall { checks: Vec::new() }.abi_encode(),
            ),
            (
                "balance_deltas_empty",
                assertBalanceDeltasCall { checks: Vec::new() }.abi_encode(),
            ),
            (
                "zero_allowances_empty",
                assertZeroAllowancesCall { checks: Vec::new() }.abi_encode(),
            ),
            (
                "lending_empty",
                assertLendingInvariantsCall {
                    aaveChecks: Vec::new(),
                    compoundChecks: Vec::new(),
                    debtCaps: Vec::new(),
                }
                .abi_encode(),
            ),
            (
                "vacuous_balance_floor_zero_min",
                assertBalanceFloorsCall {
                    checks: vec![BalanceFloorCheck {
                        token: A1,
                        account: A2,
                        minPostBal: U256::ZERO,
                    }],
                }
                .abi_encode(),
            ),
            (
                "vacuous_max_spend_u256_max",
                assertMaxSpendsCall {
                    checks: vec![MaxSpendCheck {
                        token: A1,
                        account: A2,
                        preBalance: U256::from(10u64),
                        maxSpend: U256::MAX,
                    }],
                }
                .abi_encode(),
            ),
            (
                "vacuous_delta_both_unbounded",
                assertBalanceDeltasCall {
                    checks: vec![BalanceDeltaCheck {
                        token: A1,
                        account: A2,
                        preBalance: U256::from(10u64),
                        minIncrease: U256::ZERO,
                        maxDecrease: U256::MAX,
                    }],
                }
                .abi_encode(),
            ),
            (
                "vacuous_zero_allowance_zero_spender",
                assertZeroAllowancesCall {
                    checks: vec![ZeroAllowanceCheck {
                        token: A1,
                        owner: A2,
                        spender: Address::ZERO,
                    }],
                }
                .abi_encode(),
            ),
        ];
        assert_rejected_with_parity(&cases);
    }

    #[test]
    fn differential_vacuous_codehash_checks() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "vacuous_codehash_zero_hash",
                assertCodehashesCall {
                    codeChecks: vec![CodehashCheck {
                        target: A1,
                        expectedHash: B256::ZERO,
                    }],
                    beaconChecks: Vec::new(),
                    diamondChecks: Vec::new(),
                }
                .abi_encode(),
            ),
            (
                "vacuous_beacon_zero_selector",
                assertCodehashesCall {
                    codeChecks: Vec::new(),
                    beaconChecks: vec![BeaconCodehashCheck {
                        proxy: A1,
                        expectedProxyHash: H1,
                        beaconLookupSelector: [0u8; 4].into(),
                        expectedBeacon: A2,
                        expectedBeaconHash: H1,
                        expectedImplHash: H1,
                    }],
                    diamondChecks: Vec::new(),
                }
                .abi_encode(),
            ),
            (
                "vacuous_diamond_zero_selector",
                assertCodehashesCall {
                    codeChecks: Vec::new(),
                    beaconChecks: Vec::new(),
                    diamondChecks: vec![DiamondFacetCheck {
                        diamond: A1,
                        selector: [0u8; 4].into(),
                        expectedFacetHash: H1,
                    }],
                }
                .abi_encode(),
            ),
        ];
        assert_rejected_with_parity(&cases);
    }

    #[test]
    fn differential_vacuous_lending_and_snapshot_checks() {
        let mut bad_snap_both = full_snapshot_bundle();
        bad_snap_both.snapshotBalanceDeltas = vec![SnapshotBalanceDeltaCheck {
            token: A1,
            account: A2,
            minIncrease: U256::from(1u64),
            maxDecrease: U256::from(1u64),
        }];
        let mut bad_snap_spend = full_snapshot_bundle();
        bad_snap_spend.snapshotMaxSpends = vec![SnapshotMaxSpendCheck {
            token: A1,
            account: A2,
            maxSpend: U256::MAX,
        }];
        let mut bad_pc_deadline = full_post_condition_bundle();
        bad_pc_deadline.deadline = U256::ZERO;

        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "vacuous_aave_unbounded",
                assertLendingInvariantsCall {
                    aaveChecks: vec![AaveHealthCheck {
                        pool: A1,
                        account: A2,
                        minHealthFactor: U256::ZERO,
                        maxTotalDebtBase: U256::MAX,
                    }],
                    compoundChecks: Vec::new(),
                    debtCaps: Vec::new(),
                }
                .abi_encode(),
            ),
            (
                "vacuous_compound_unbounded",
                assertLendingInvariantsCall {
                    aaveChecks: Vec::new(),
                    compoundChecks: vec![CompoundLiquidityCheck {
                        comptroller: A1,
                        account: A2,
                        minLiquidity: U256::ZERO,
                        maxShortfall: U256::MAX,
                    }],
                    debtCaps: Vec::new(),
                }
                .abi_encode(),
            ),
            (
                "vacuous_debt_cap_max",
                assertLendingInvariantsCall {
                    aaveChecks: Vec::new(),
                    compoundChecks: Vec::new(),
                    debtCaps: vec![DebtTokenCapCheck {
                        debtToken: A1,
                        account: A2,
                        maxDebtBalance: U256::MAX,
                    }],
                }
                .abi_encode(),
            ),
            (
                "snap_delta_both_nonzero",
                assertSnapshotPostConditionsCall {
                    bundle: bad_snap_both,
                }
                .abi_encode(),
            ),
            (
                "snap_spend_max",
                assertSnapshotPostConditionsCall {
                    bundle: bad_snap_spend,
                }
                .abi_encode(),
            ),
            (
                "pc_deadline_zero",
                assertPostConditionsCall {
                    bundle: bad_pc_deadline,
                }
                .abi_encode(),
            ),
        ];
        assert_rejected_with_parity(&cases);
    }

    #[test]
    fn differential_dirty_address_and_bytes4_padding_parity() {
        let mut floors_dirty_token = assertBalanceFloorsCall {
            checks: vec![BalanceFloorCheck {
                token: A1,
                account: A2,
                minPostBal: U256::from(10u64),
            }],
        }
        .abi_encode();
        if let Some(b) = floors_dirty_token.get_mut(68) {
            *b = 0xAA;
        }
        assert_parity(&floors_dirty_token, "floors_dirty_token_raw_abi_decode");

        let mut floors_dirty_zero_acct = assertBalanceFloorsCall {
            checks: vec![BalanceFloorCheck {
                token: A1,
                account: Address::ZERO,
                minPostBal: U256::from(10u64),
            }],
        }
        .abi_encode();
        if let Some(b) = floors_dirty_zero_acct.get_mut(100) {
            *b = 0x01;
        }
        assert_parity(&floors_dirty_zero_acct, "floors_dirty_zero_account_raw");

        let mut diamond_dirty_sel = assertCodehashesCall {
            codeChecks: Vec::new(),
            beaconChecks: Vec::new(),
            diamondChecks: vec![DiamondFacetCheck {
                diamond: A1,
                selector: [0x12, 0x34, 0x56, 0x78].into(),
                expectedFacetHash: H1,
            }],
        }
        .abi_encode();
        let last_word_start = diamond_dirty_sel.len().saturating_sub(64);
        if let Some(b) = diamond_dirty_sel.get_mut(last_word_start.saturating_add(31)) {
            *b = 0xFF;
        }
        assert_parity(&diamond_dirty_sel, "diamond_dirty_bytes4_raw");

        let snap_valid = assertSnapshotPostConditionsCall {
            bundle: SnapshotPostConditionBundle {
                deadline: U256::from(10u64),
                balanceFloors: vec![BalanceFloorCheck {
                    token: A1,
                    account: A2,
                    minPostBal: U256::from(1u64),
                }],
                diamondChecks: vec![DiamondFacetCheck {
                    diamond: A1,
                    selector: [0x11, 0x22, 0x33, 0x44].into(),
                    expectedFacetHash: H1,
                }],
                ..SnapshotPostConditionBundle::default()
            },
        }
        .abi_encode();
        assert!(decode_and_verify_guard_calldata(&snap_valid).is_ok());

        let mut snap_dirty_addr = snap_valid.clone();
        if let Some(pos) = snap_dirty_addr
            .windows(20)
            .rposition(|w| w == A1.as_slice())
            && pos >= 12
            && let Some(b) = snap_dirty_addr.get_mut(pos.saturating_sub(12))
        {
            *b = 0x01;
        }
        assert!(decode_and_verify_guard_calldata(&snap_dirty_addr).is_err());
        assert_parity(&snap_dirty_addr, "snap_dirty_address_padding_validate");

        let mut snap_dirty_bytes4 = snap_valid;
        if let Some(pos) = snap_dirty_bytes4
            .windows(4)
            .position(|w| w == [0x11, 0x22, 0x33, 0x44])
            && let Some(b) = snap_dirty_bytes4.get_mut(pos.saturating_add(31))
        {
            *b = 0x01;
        }
        assert!(decode_and_verify_guard_calldata(&snap_dirty_bytes4).is_err());
        assert_parity(&snap_dirty_bytes4, "snap_dirty_bytes4_padding_validate");
    }

    #[test]
    fn differential_non_canonical_overlapping_and_overflow_offsets() {
        let pc_std = assertPostConditionsCall {
            bundle: full_post_condition_bundle(),
        }
        .abi_encode();
        let mut pc_offset_64 = Vec::with_capacity(pc_std.len().saturating_add(32));
        pc_offset_64.extend_from_slice(pc_std.get(..4).unwrap_or(&[]));
        pc_offset_64.extend_from_slice(&U256::from(64u64).to_be_bytes::<32>());
        pc_offset_64.extend_from_slice(&[0xEEu8; 32]);
        pc_offset_64.extend_from_slice(pc_std.get(36..).unwrap_or(&[]));
        assert_parity(&pc_offset_64, "pc_non_canonical_offset_64");

        let mut overlapping = Vec::new();
        overlapping.extend_from_slice(&assertCodehashesCall::SELECTOR);
        overlapping.extend_from_slice(&U256::from(96u64).to_be_bytes::<32>());
        overlapping.extend_from_slice(&U256::from(96u64).to_be_bytes::<32>());
        overlapping.extend_from_slice(&U256::from(128u64).to_be_bytes::<32>());
        overlapping.extend_from_slice(&U256::ZERO.to_be_bytes::<32>());
        overlapping.extend_from_slice(&U256::from(1u64).to_be_bytes::<32>());
        overlapping.extend_from_slice(A1.into_word().as_slice());
        let mut sel_word = [0u8; 32];
        sel_word[0] = 0xaa;
        overlapping.extend_from_slice(&sel_word);
        overlapping.extend_from_slice(H1.as_slice());
        assert_parity(&overlapping, "codehashes_overlapping_empty_offsets");

        for (label, off_word, len_word) in [
            ("oob_offset", U256::from(9999u64), U256::ZERO),
            ("high_bit_offset", U256::MAX, U256::ZERO),
            ("len_u64_max", U256::from(32u64), U256::from(u64::MAX)),
            ("len_usize_max", U256::from(32u64), U256::from(usize::MAX)),
            ("len_u256_max", U256::from(32u64), U256::MAX),
            (
                "len_mul_overflow",
                U256::from(32u64),
                U256::from((usize::MAX / 96).saturating_add(1)),
            ),
        ] {
            let mut bad = Vec::with_capacity(68);
            bad.extend_from_slice(&assertBalanceFloorsCall::SELECTOR);
            bad.extend_from_slice(&off_word.to_be_bytes::<32>());
            bad.extend_from_slice(&len_word.to_be_bytes::<32>());
            assert!(decode_and_verify_guard_calldata(&bad).is_err());
            assert_parity(&bad, label);
        }
    }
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

    fn empty_guard_details() -> DecodedGuardDetails {
        DecodedGuardDetails::empty(DecodedGuardChecks {
            selector: [0u8; 4],
            deadline: None,
            min_output_checks: 0,
            health_checks: 0,
            codehash_pins: 0,
            zero_allowance_checks: 0,
        })
    }

    fn build_boundary_guard_details(
        tok_eth: Address,
        tok_a: Address,
        tok_b: Address,
        acc: Address,
        spender: Address,
        u256_max_m1: U256,
    ) -> DecodedGuardDetails {
        let mut details = empty_guard_details();
        details.balance_floors.extend([
            BalanceFloorCheck {
                token: tok_eth,
                account: acc,
                minPostBal: U256::ZERO,
            },
            BalanceFloorCheck {
                token: tok_eth,
                account: acc,
                minPostBal: U256::MAX,
            },
            BalanceFloorCheck {
                token: tok_a,
                account: acc,
                minPostBal: U256::from(1u64),
            },
        ]);
        details.max_spends.extend([
            MaxSpendCheck {
                token: tok_eth,
                account: acc,
                preBalance: U256::ZERO,
                maxSpend: U256::MAX,
            },
            MaxSpendCheck {
                token: tok_eth,
                account: acc,
                preBalance: U256::ZERO,
                maxSpend: u256_max_m1,
            },
            MaxSpendCheck {
                token: tok_a,
                account: acc,
                preBalance: U256::ZERO,
                maxSpend: U256::from(50u64),
            },
            MaxSpendCheck {
                token: tok_a,
                account: acc,
                preBalance: U256::ZERO,
                maxSpend: U256::ZERO,
            },
            MaxSpendCheck {
                token: tok_b,
                account: acc,
                preBalance: U256::ZERO,
                maxSpend: U256::MAX,
            },
        ]);
        details.debt_token_caps.extend([
            DebtTokenCapCheck {
                debtToken: tok_a,
                account: acc,
                maxDebtBalance: u256_max_m1,
            },
            DebtTokenCapCheck {
                debtToken: tok_b,
                account: acc,
                maxDebtBalance: U256::ZERO,
            },
        ]);
        details.zero_allowances.extend([
            ZeroAllowanceCheck {
                token: tok_eth,
                owner: acc,
                spender,
            },
            ZeroAllowanceCheck {
                token: tok_eth,
                owner: acc,
                spender,
            },
        ]);
        details
    }

    #[test]
    fn decoded_guard_index_bitwise_inversion_and_empty_boundary_parity() {
        let tok_eth = Address::ZERO;
        let tok_a = test_guard_addr(0x91, 1);
        let tok_b = test_guard_addr(0x91, 2);
        let acc = test_guard_addr(0x92, 1);
        let spender = test_guard_addr(0x93, 1);
        let u256_max_m1 = U256::MAX.saturating_sub(U256::from(1u64));

        // 1. Empty details must allocate zero buckets and match linear scan on every probe.
        let empty = empty_guard_details();
        let empty_idx = DecodedGuardIndex::from_details(&empty);
        assert_eq!(empty_idx.buckets.len(), 0);
        assert_eq!(empty_idx.pair_entries.len(), 0);
        assert_eq!(empty_idx.triple_entries.len(), 0);
        for target in probe_targets_for(1) {
            assert_eq!(
                empty_idx.satisfies_bound_target(target),
                empty.satisfies_bound_target(target),
                "empty guard mismatch for {target:?}"
            );
        }
        assert!(!empty_idx.has_zero_allowance_check(tok_eth, acc, spender));

        // 2. Extreme U256 boundaries (0, 1, U256::MAX - 1, U256::MAX) and duplicate-key tightening
        //    proving bitwise inversion `!v` preserves exact min/max semantics on all 256-bit bounds.
        let details =
            build_boundary_guard_details(tok_eth, tok_a, tok_b, acc, spender, u256_max_m1);
        let idx = DecodedGuardIndex::from_details(&details);
        let probe_vals = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(50u64),
            u256_max_m1.saturating_sub(U256::from(1u64)),
            u256_max_m1,
            U256::MAX,
        ];
        let mut parity_hash = alloy_primitives::Keccak256::new();
        for tok in [tok_eth, tok_a, tok_b, test_guard_addr(0x99, 9)] {
            for &v in &probe_vals {
                for target in [
                    GuardBoundTarget::OutputFloorOrDelta {
                        token: tok,
                        account: acc,
                        min_bound: v,
                    },
                    GuardBoundTarget::MaxSpend {
                        token: tok,
                        account: acc,
                        max_bound: v,
                    },
                    GuardBoundTarget::DebtCap {
                        debt_token: tok,
                        account: acc,
                        max_debt_bound: v,
                    },
                    GuardBoundTarget::HealthTarget {
                        market: tok,
                        account: acc,
                        min_health_or_liquidity: v,
                    },
                ] {
                    let got = idx.satisfies_bound_target(target);
                    let want = details.satisfies_bound_target(target);
                    assert_eq!(got, want, "boundary mismatch for {target:?}");
                    parity_hash.update([u8::from(got)]);
                }
            }
            assert_eq!(
                idx.has_zero_allowance_check(tok, acc, spender),
                details.has_zero_allowance_check(tok, acc, spender),
                "zero_allowance boundary mismatch for {tok}"
            );
        }
        assert_ne!(parity_hash.finalize(), B256::ZERO);
    }
}
