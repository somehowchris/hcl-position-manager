// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal read-only ERC-20 view interface used by HpmPostConditionGuard.
interface IERC20View {
    function balanceOf(address account) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
}

/// @notice Minimal EIP-1967 Beacon view interface (Makina Machine/Caliber/Depositor/Redeemer).
interface IBeaconView {
    function implementation() external view returns (address);
}

/// @notice Minimal EIP-2535 Diamond Loupe view interface (PendleRouterV4 facet pinning).
interface IDiamondLoupeView {
    function facetAddress(bytes4 functionSelector) external view returns (address);
}

/// @notice Minimal Aave v2/v3 Pool view interface verified against contracts/abis/aave/AaveV3Pool.json.
interface IAavePoolView {
    function getUserAccountData(address user)
        external
        view
        returns (
            uint256 totalCollateralBase,
            uint256 totalDebtBase,
            uint256 availableBorrowsBase,
            uint256 currentLiquidationThreshold,
            uint256 ltv,
            uint256 healthFactor
        );
}

/// @notice Minimal Compound/Moonwell Comptroller view interface verified against contracts/abis/moonwell/Comptroller.json.
interface IComptrollerView {
    function getAccountLiquidity(address account)
        external
        view
        returns (uint256 errorCode, uint256 liquidity, uint256 shortfall);
}

/// @title HpmPostConditionGuard
/// @notice Stateless, non-custodial, immutable on-chain inclusion-time invariant guard for
///         HCL Position Manager (closes GPT-6.2-sol FC-02 & FC-10).
/// @dev Holds zero funds, zero storage slots, zero privileged roles, and zero upgradeability.
///      Safe to invoke via STATICCALL as the final command in Weiroll, Makina, or Multicall3 bundles.
contract HpmPostConditionGuard {
    // -------------------------------------------------------------------------
    // Custom Errors
    // -------------------------------------------------------------------------

    error DeadlineExpired(uint256 nowTs, uint256 deadline);
    error ZeroAddressNotAllowed();
    error InvalidExpectedCodehash(address target);
    error CodehashMismatch(address target, bytes32 expected, bytes32 actual);
    error BeaconImplementationCodehashMismatch(
        address beacon, address implementation, bytes32 expected, bytes32 actual
    );
    error DiamondFacetCodehashMismatch(
        address diamond, bytes4 selector, address facet, bytes32 expected, bytes32 actual
    );
    error MinBalanceNotMet(address token, address account, uint256 minExpected, uint256 actual);
    error MaxSpendExceeded(address token, address account, uint256 maxSpend, uint256 actualSpend);
    error MinDeltaNotMet(
        address token, address account, uint256 minIncrease, uint256 actualIncrease
    );
    error BalanceDecreasedWhenGainRequired(
        address token, address account, uint256 preBalance, uint256 postBalance, uint256 minIncrease
    );
    error InvalidDeltaBounds(
        address token, address account, uint256 minIncrease, uint256 maxDecrease
    );
    error ResidualAllowanceNonZero(
        address token, address owner, address spender, uint256 remaining
    );
    error HealthFactorTooLow(
        address pool, address account, uint256 minHealthFactor, uint256 actualHealthFactor
    );
    error MaxDebtExceeded(address market, address account, uint256 maxDebt, uint256 actualDebt);
    error ComptrollerLiquidityError(address comptroller, address account, uint256 errorCode);
    error AccountShortfallExceeded(
        address comptroller, address account, uint256 maxShortfall, uint256 actualShortfall
    );
    error MinLiquidityNotMet(
        address comptroller, address account, uint256 minLiquidity, uint256 actualLiquidity
    );

    // -------------------------------------------------------------------------
    // Check Descriptor Structs
    // -------------------------------------------------------------------------

    /// @notice Direct runtime extcodehash pin for a contract or resolved proxy implementation (FC-02).
    struct CodehashCheck {
        address target;
        bytes32 expectedHash;
    }

    /// @notice EIP-1967 Beacon runtime implementation extcodehash pin (FC-02).
    struct BeaconCodehashCheck {
        address beacon;
        bytes32 expectedImplHash;
    }

    /// @notice EIP-2535 Diamond selector facet extcodehash pin (FC-02).
    struct DiamondFacetCheck {
        address diamond;
        bytes4 selector;
        bytes32 expectedFacetHash;
    }

    /// @notice Minimum absolute post-execution balance (`token == address(0)` checks native ETH).
    struct BalanceFloorCheck {
        address token;
        address account;
        uint256 minPostBal;
    }

    /// @notice Maximum spend cap relative to a pre-execution balance snapshot (`token == address(0)` for ETH).
    struct MaxSpendCheck {
        address token;
        address account;
        uint256 preBalance;
        uint256 maxSpend;
    }

    /// @notice Overflow-free unsigned balance-delta bound relative to `preBalance`.
    /// @dev Setting `minIncrease > 0` requires `post >= pre + minIncrease` (and `maxDecrease == 0`).
    ///      Setting `maxDecrease > 0` caps spend to `pre - post <= maxDecrease` (with `minIncrease == 0`).
    ///      Setting both to `0` enforces non-decreasing balance (`post >= pre`).
    struct BalanceDeltaCheck {
        address token;
        address account;
        uint256 preBalance;
        uint256 minIncrease;
        uint256 maxDecrease;
    }

    /// @notice Asserts ERC-20 residual allowance has been reset to zero post-execution (TM-15).
    struct ZeroAllowanceCheck {
        address token;
        address owner;
        address spender;
    }

    /// @notice Asserts Aave v2/v3 post-execution health factor floor and total debt ceiling (FC-10).
    struct AaveHealthCheck {
        address pool;
        address account;
        uint256 minHealthFactor;
        uint256 maxTotalDebtBase;
    }

    /// @notice Asserts Compound/Moonwell post-execution liquidity floor and shortfall cap (FC-10).
    struct CompoundLiquidityCheck {
        address comptroller;
        address account;
        uint256 minLiquidity;
        uint256 maxShortfall;
    }

    /// @notice Asserts ERC-20 debt token balance does not exceed `maxDebtBalance` (FC-10).
    struct DebtTokenCapCheck {
        address debtToken;
        address account;
        uint256 maxDebtBalance;
    }

    /// @notice Complete atomic post-condition bundle checked in a single STATICCALL.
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

    // -------------------------------------------------------------------------
    // Pre-Execution Snapshot Helper (for Weiroll In-Tx State Capture)
    // -------------------------------------------------------------------------

    /// @notice Reads native ETH (`token == address(0)`) or ERC-20 balance for in-tx delta wiring.
    function readBalance(address token, address account) external view returns (uint256) {
        return _balanceOf(token, account);
    }

    // -------------------------------------------------------------------------
    // Modular Guard Entrypoints
    // -------------------------------------------------------------------------

    /// @notice Enforces that inclusion timestamp has not exceeded `deadline`.
    function assertDeadline(uint256 deadline) external view {
        _checkDeadline(deadline);
    }

    /// @notice Enforces direct contract, Beacon implementation, and Diamond facet codehashes (FC-02).
    function assertCodehashes(
        CodehashCheck[] calldata codeChecks,
        BeaconCodehashCheck[] calldata beaconChecks,
        DiamondFacetCheck[] calldata diamondChecks
    ) external view {
        _checkCodehashes(codeChecks);
        _checkBeacons(beaconChecks);
        _checkDiamondFacets(diamondChecks);
    }

    /// @notice Enforces minimum absolute post-execution ETH or ERC-20 balances (FC-10).
    function assertBalanceFloors(BalanceFloorCheck[] calldata checks) external view {
        _checkBalanceFloors(checks);
    }

    /// @notice Enforces maximum ETH or ERC-20 spend caps relative to pre-execution balances (FC-10).
    function assertMaxSpends(MaxSpendCheck[] calldata checks) external view {
        _checkMaxSpends(checks);
    }

    /// @notice Enforces exact overflow-free ETH or ERC-20 balance deltas (FC-10).
    function assertBalanceDeltas(BalanceDeltaCheck[] calldata checks) external view {
        _checkBalanceDeltas(checks);
    }

    /// @notice Enforces zero residual ERC-20 allowances after execution (TM-15).
    function assertZeroAllowances(ZeroAllowanceCheck[] calldata checks) external view {
        _checkZeroAllowances(checks);
    }

    /// @notice Enforces Aave health/debt, Compound/Moonwell liquidity, and debt-token caps (FC-10).
    function assertLendingInvariants(
        AaveHealthCheck[] calldata aaveChecks,
        CompoundLiquidityCheck[] calldata compoundChecks,
        DebtTokenCapCheck[] calldata debtCaps
    ) external view {
        _checkAaveHealth(aaveChecks);
        _checkCompoundLiquidity(compoundChecks);
        _checkDebtTokenCaps(debtCaps);
    }

    /// @notice Atomically enforces all configured post-conditions in a single STATICCALL.
    function assertPostConditions(PostConditionBundle calldata bundle) external view {
        _checkDeadline(bundle.deadline);
        _checkCodehashes(bundle.codeChecks);
        _checkBeacons(bundle.beaconChecks);
        _checkDiamondFacets(bundle.diamondChecks);
        _checkBalanceFloors(bundle.balanceFloors);
        _checkMaxSpends(bundle.maxSpends);
        _checkBalanceDeltas(bundle.balanceDeltas);
        _checkZeroAllowances(bundle.zeroAllowances);
        _checkAaveHealth(bundle.aaveHealthChecks);
        _checkCompoundLiquidity(bundle.compoundLiquidityChecks);
        _checkDebtTokenCaps(bundle.debtTokenCaps);
    }

    // -------------------------------------------------------------------------
    // Internal Pure/View Verifiers
    // -------------------------------------------------------------------------

    function _checkDeadline(uint256 deadline) internal view {
        if (block.timestamp > deadline) {
            revert DeadlineExpired(block.timestamp, deadline);
        }
    }

    function _checkCodehashes(CodehashCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            CodehashCheck calldata chk = checks[i];
            if (chk.target == address(0)) {
                revert ZeroAddressNotAllowed();
            }
            if (chk.expectedHash == bytes32(0)) {
                revert InvalidExpectedCodehash(chk.target);
            }
            bytes32 actual = chk.target.codehash;
            if (actual != chk.expectedHash) {
                revert CodehashMismatch(chk.target, chk.expectedHash, actual);
            }
            unchecked {
                ++i;
            }
        }
    }

    function _checkBeacons(BeaconCodehashCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            BeaconCodehashCheck calldata chk = checks[i];
            if (chk.beacon == address(0)) {
                revert ZeroAddressNotAllowed();
            }
            if (chk.expectedImplHash == bytes32(0)) {
                revert InvalidExpectedCodehash(chk.beacon);
            }
            address impl = IBeaconView(chk.beacon).implementation();
            bytes32 actual = impl.codehash;
            if (actual != chk.expectedImplHash) {
                revert BeaconImplementationCodehashMismatch(
                    chk.beacon, impl, chk.expectedImplHash, actual
                );
            }
            unchecked {
                ++i;
            }
        }
    }

    function _checkDiamondFacets(DiamondFacetCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            DiamondFacetCheck calldata chk = checks[i];
            if (chk.diamond == address(0)) {
                revert ZeroAddressNotAllowed();
            }
            if (chk.expectedFacetHash == bytes32(0)) {
                revert InvalidExpectedCodehash(chk.diamond);
            }
            address facet = IDiamondLoupeView(chk.diamond).facetAddress(chk.selector);
            bytes32 actual = facet.codehash;
            if (actual != chk.expectedFacetHash) {
                revert DiamondFacetCodehashMismatch(
                    chk.diamond, chk.selector, facet, chk.expectedFacetHash, actual
                );
            }
            unchecked {
                ++i;
            }
        }
    }

    function _checkBalanceFloors(BalanceFloorCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            BalanceFloorCheck calldata chk = checks[i];
            uint256 actual = _balanceOf(chk.token, chk.account);
            if (actual < chk.minPostBal) {
                revert MinBalanceNotMet(chk.token, chk.account, chk.minPostBal, actual);
            }
            unchecked {
                ++i;
            }
        }
    }

    function _checkMaxSpends(MaxSpendCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            MaxSpendCheck calldata chk = checks[i];
            uint256 postBal = _balanceOf(chk.token, chk.account);
            if (postBal < chk.preBalance) {
                uint256 actualSpend = chk.preBalance - postBal;
                if (actualSpend > chk.maxSpend) {
                    revert MaxSpendExceeded(chk.token, chk.account, chk.maxSpend, actualSpend);
                }
            }
            unchecked {
                ++i;
            }
        }
    }

    function _checkBalanceDeltas(BalanceDeltaCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            BalanceDeltaCheck calldata chk = checks[i];
            if (chk.minIncrease > 0 && chk.maxDecrease > 0) {
                revert InvalidDeltaBounds(chk.token, chk.account, chk.minIncrease, chk.maxDecrease);
            }
            uint256 postBal = _balanceOf(chk.token, chk.account);
            if (postBal >= chk.preBalance) {
                uint256 actualIncrease = postBal - chk.preBalance;
                if (actualIncrease < chk.minIncrease) {
                    revert MinDeltaNotMet(chk.token, chk.account, chk.minIncrease, actualIncrease);
                }
            } else {
                if (chk.minIncrease > 0) {
                    revert BalanceDecreasedWhenGainRequired(
                        chk.token, chk.account, chk.preBalance, postBal, chk.minIncrease
                    );
                }
                uint256 actualSpend = chk.preBalance - postBal;
                if (actualSpend > chk.maxDecrease) {
                    revert MaxSpendExceeded(chk.token, chk.account, chk.maxDecrease, actualSpend);
                }
            }
            unchecked {
                ++i;
            }
        }
    }

    function _checkZeroAllowances(ZeroAllowanceCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            ZeroAllowanceCheck calldata chk = checks[i];
            if (chk.token == address(0) || chk.owner == address(0) || chk.spender == address(0)) {
                revert ZeroAddressNotAllowed();
            }
            uint256 remaining = IERC20View(chk.token).allowance(chk.owner, chk.spender);
            if (remaining != 0) {
                revert ResidualAllowanceNonZero(chk.token, chk.owner, chk.spender, remaining);
            }
            unchecked {
                ++i;
            }
        }
    }

    function _checkAaveHealth(AaveHealthCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            AaveHealthCheck calldata chk = checks[i];
            if (chk.pool == address(0) || chk.account == address(0)) {
                revert ZeroAddressNotAllowed();
            }
            (, uint256 totalDebtBase,,,, uint256 healthFactor) =
                IAavePoolView(chk.pool).getUserAccountData(chk.account);
            if (healthFactor < chk.minHealthFactor) {
                revert HealthFactorTooLow(chk.pool, chk.account, chk.minHealthFactor, healthFactor);
            }
            if (totalDebtBase > chk.maxTotalDebtBase) {
                revert MaxDebtExceeded(chk.pool, chk.account, chk.maxTotalDebtBase, totalDebtBase);
            }
            unchecked {
                ++i;
            }
        }
    }

    function _checkCompoundLiquidity(CompoundLiquidityCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            CompoundLiquidityCheck calldata chk = checks[i];
            if (chk.comptroller == address(0) || chk.account == address(0)) {
                revert ZeroAddressNotAllowed();
            }
            (uint256 errorCode, uint256 liquidity, uint256 shortfall) =
                IComptrollerView(chk.comptroller).getAccountLiquidity(chk.account);
            if (errorCode != 0) {
                revert ComptrollerLiquidityError(chk.comptroller, chk.account, errorCode);
            }
            if (shortfall > chk.maxShortfall) {
                revert AccountShortfallExceeded(
                    chk.comptroller, chk.account, chk.maxShortfall, shortfall
                );
            }
            if (liquidity < chk.minLiquidity) {
                revert MinLiquidityNotMet(chk.comptroller, chk.account, chk.minLiquidity, liquidity);
            }
            unchecked {
                ++i;
            }
        }
    }

    function _checkDebtTokenCaps(DebtTokenCapCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            DebtTokenCapCheck calldata chk = checks[i];
            if (chk.debtToken == address(0) || chk.account == address(0)) {
                revert ZeroAddressNotAllowed();
            }
            uint256 actualDebt = IERC20View(chk.debtToken).balanceOf(chk.account);
            if (actualDebt > chk.maxDebtBalance) {
                revert MaxDebtExceeded(chk.debtToken, chk.account, chk.maxDebtBalance, actualDebt);
            }
            unchecked {
                ++i;
            }
        }
    }

    function _balanceOf(address token, address account) internal view returns (uint256) {
        if (account == address(0)) {
            revert ZeroAddressNotAllowed();
        }
        return token == address(0) ? account.balance : IERC20View(token).balanceOf(account);
    }
}
