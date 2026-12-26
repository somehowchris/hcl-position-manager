// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @notice Minimal read-only ERC-20 view interface used by HpmPostConditionGuard.
interface IERC20View {
    function balanceOf(address account) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
}

/// @notice Minimal EIP-1967 Beacon view interface (Makina Machine/Caliber/Depositor/Redeemer).
interface IBeaconView {
    function implementation() external view returns (address);
}

/// @notice Minimal Beacon proxy lookup interface for proxies exposing an on-chain beacon getter.
interface IBeaconProxyView {
    function beacon() external view returns (address);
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
/// @dev Holds zero funds, zero persistent storage slots, zero privileged roles, zero immutables,
///      no constructor, and zero upgradeability, so its CREATE2 address is the same on every
///      chain. Every `assert*` entrypoint is `view` and safe to invoke via STATICCALL as the final
///      command in Weiroll, Makina, or Multicall3 bundles.
///
///      The only state is an EIP-1153 transient balance snapshot (DD-19): a Safe batch opens with
///      a plain CALL to `snapshotBalances` and closes with the `assertSnapshot*` checks, which
///      measure balance bounds from that snapshot instead of a calldata pre-balance fixed at plan
///      time. Snapshots are keyed by `(msg.sender, account, token)` and vanish when the
///      transaction ends. A contract called inside the batch cannot overwrite the batch's own
///      snapshot as long as the caller is the account's own executor (a Safe running
///      `MultiSendCallOnly` by DELEGATECALL, so the guard sees the Safe as `msg.sender`). A shared
///      public router such as Multicall3 gives every caller the same key: it must never call
///      `snapshotBalances` or the `assertSnapshot*` checks. A caller that snapshots again in the
///      same transaction (a second batch) replaces its own earlier value.
contract HpmPostConditionGuard {
    // -------------------------------------------------------------------------
    // Constants
    // -------------------------------------------------------------------------

    /// @notice Keccak-256 of empty bytecode (`keccak256("")`), returned by `EXTCODEHASH` for
    ///         existing EOAs and contracts with zero runtime code.
    bytes32 public constant EMPTY_CODEHASH =
        0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470;

    /// @notice Standard `beacon()` selector (`0x59659e90`) for beacon proxies exposing a getter.
    bytes4 public constant STANDARD_BEACON_SELECTOR = IBeaconProxyView.beacon.selector;

    // -------------------------------------------------------------------------
    // Custom Errors
    // -------------------------------------------------------------------------

    error DeadlineExpired(uint256 nowTs, uint256 deadline);
    error ZeroAddressNotAllowed();
    error InvalidExpectedCodehash(address target);
    error EmptyContractCode(address target);
    error CodehashMismatch(address target, bytes32 expected, bytes32 actual);
    error BeaconProxyBindingUnverifiable(address proxy, bytes4 selector);
    error BeaconProxyMismatch(address proxy, address expectedBeacon, address actualBeacon);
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
    error SnapshotMissing(address caller, address token, address account);
    error SnapshotBalanceTooLarge(address token, address account);

    // -------------------------------------------------------------------------
    // Check Descriptor Structs
    // -------------------------------------------------------------------------

    /// @notice Direct runtime extcodehash pin for a contract or resolved proxy implementation (FC-02).
    struct CodehashCheck {
        address target;
        bytes32 expectedHash;
    }

    /// @notice Explicit inclusion-time EIP-1967 Beacon proxy -> beacon -> implementation pin (FC-02).
    /// @dev Verifies non-empty pinned bytecode for `proxy`, calls `proxy` via `STATICCALL` with
    ///      `beaconLookupSelector` to confirm `proxy` still resolves to `expectedBeacon`, verifies
    ///      non-empty pinned bytecode for `expectedBeacon`, and pins `implementation().codehash`.
    ///      Deployments whose proxy does not expose a trustworthy on-chain beacon getter revert
    ///      fail-closed with `BeaconProxyBindingUnverifiable` rather than trusting an unlinked beacon.
    struct BeaconCodehashCheck {
        address proxy;
        bytes32 expectedProxyHash;
        bytes4 beaconLookupSelector;
        address expectedBeacon;
        bytes32 expectedBeaconHash;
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

    /// @notice Maximum spend cap measured from the caller's batch-start snapshot (DD-19).
    /// @dev Same rule as `MaxSpendCheck` with the snapshot of `(msg.sender, account, token)` in
    ///      place of a calldata `preBalance`; a missing snapshot reverts with `SnapshotMissing`.
    struct SnapshotMaxSpendCheck {
        address token;
        address account;
        uint256 maxSpend;
    }

    /// @notice Balance-delta bound measured from the caller's batch-start snapshot (DD-19).
    /// @dev Same rules as `BalanceDeltaCheck` with the snapshot of `(msg.sender, account, token)`
    ///      in place of a calldata `preBalance`; a missing snapshot reverts with `SnapshotMissing`.
    struct SnapshotBalanceDeltaCheck {
        address token;
        address account;
        uint256 minIncrease;
        uint256 maxDecrease;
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

    /// @notice Atomic post-condition bundle of a batch opened by `snapshotBalances` (DD-19).
    /// @dev The sections of `PostConditionBundle` with the snapshot-relative max-spend and
    ///      balance-delta sections in place of the calldata pre-balance ones, checked in the
    ///      same order.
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

    // -------------------------------------------------------------------------
    // Batch-Start Balance Snapshot (EIP-1153 transient storage, DD-19)
    // -------------------------------------------------------------------------

    /// @notice Records the native ETH (`token == address(0)`) or ERC-20 balances of `account` in
    ///         transient storage under `(msg.sender, account, token)`.
    /// @dev Must be a CALL (`TSTORE` reverts under STATICCALL). A balance of `type(uint256).max`
    ///      cannot be recorded and reverts with `SnapshotBalanceTooLarge`. The key is the caller,
    ///      so only the account's own executor may call it: through a shared router, anyone else
    ///      in the transaction could take a snapshot under the same key.
    function snapshotBalances(address account, address[] calldata tokens) external {
        uint256 len = tokens.length;
        for (uint256 i = 0; i < len;) {
            address token = tokens[i];
            _storeSnapshot(account, token, _balanceOf(token, account));
            unchecked {
                ++i;
            }
        }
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

    /// @notice Enforces ETH or ERC-20 spend caps relative to the caller's snapshot (DD-19).
    function assertSnapshotMaxSpends(SnapshotMaxSpendCheck[] calldata checks) external view {
        _checkSnapshotMaxSpends(checks);
    }

    /// @notice Enforces ETH or ERC-20 balance deltas relative to the caller's snapshot (DD-19).
    function assertSnapshotBalanceDeltas(SnapshotBalanceDeltaCheck[] calldata checks)
        external
        view
    {
        _checkSnapshotBalanceDeltas(checks);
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

    /// @notice Atomically enforces every post-condition of a batch opened by `snapshotBalances`,
    ///         measuring spend and delta bounds from the caller's snapshot (DD-19).
    function assertSnapshotPostConditions(SnapshotPostConditionBundle calldata bundle)
        external
        view
    {
        _checkDeadline(bundle.deadline);
        _checkCodehashes(bundle.codeChecks);
        _checkBeacons(bundle.beaconChecks);
        _checkDiamondFacets(bundle.diamondChecks);
        _checkBalanceFloors(bundle.balanceFloors);
        _checkSnapshotMaxSpends(bundle.snapshotMaxSpends);
        _checkSnapshotBalanceDeltas(bundle.snapshotBalanceDeltas);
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
            _validateExpectedCodehash(chk.target, chk.expectedHash);
            _assertNonEmptyCodehash(chk.target, chk.expectedHash);
            unchecked {
                ++i;
            }
        }
    }

    function _checkBeacons(BeaconCodehashCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            BeaconCodehashCheck calldata chk = checks[i];
            if (chk.proxy == address(0) || chk.expectedBeacon == address(0)) {
                revert ZeroAddressNotAllowed();
            }
            _validateExpectedCodehash(chk.proxy, chk.expectedProxyHash);
            _validateExpectedCodehash(chk.expectedBeacon, chk.expectedBeaconHash);
            _validateExpectedCodehash(chk.expectedBeacon, chk.expectedImplHash);

            if (chk.beaconLookupSelector == bytes4(0)) {
                revert BeaconProxyBindingUnverifiable(chk.proxy, chk.beaconLookupSelector);
            }

            // 1. Pin the proxy's own runtime bytecode so the beacon lookup cannot be spoofed.
            _assertNonEmptyCodehash(chk.proxy, chk.expectedProxyHash);

            // 2. Verify at inclusion time that the proxy still points to `expectedBeacon`.
            address actualBeacon = _resolveProxyBeacon(chk.proxy, chk.beaconLookupSelector);
            if (actualBeacon != chk.expectedBeacon) {
                revert BeaconProxyMismatch(chk.proxy, chk.expectedBeacon, actualBeacon);
            }

            // 3. Pin the beacon's own runtime bytecode before querying `implementation()`.
            _assertNonEmptyCodehash(chk.expectedBeacon, chk.expectedBeaconHash);

            // 4. Pin the non-empty runtime bytecode of the resolved implementation.
            address impl = _beaconImplementation(chk.expectedBeacon);
            bytes32 actualImplHash = impl.codehash;
            if (actualImplHash == bytes32(0) || actualImplHash == EMPTY_CODEHASH) {
                revert EmptyContractCode(impl);
            }
            if (actualImplHash != chk.expectedImplHash) {
                revert BeaconImplementationCodehashMismatch(
                    chk.expectedBeacon, impl, chk.expectedImplHash, actualImplHash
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
            _validateExpectedCodehash(chk.diamond, chk.expectedFacetHash);
            if (chk.diamond.code.length == 0) {
                revert EmptyContractCode(chk.diamond);
            }
            address facet = _diamondFacetAddress(chk.diamond, chk.selector);
            bytes32 actual = facet.codehash;
            if (actual == bytes32(0) || actual == EMPTY_CODEHASH) {
                revert EmptyContractCode(facet);
            }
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

    function _validateExpectedCodehash(address subject, bytes32 expectedHash) internal pure {
        if (expectedHash == bytes32(0) || expectedHash == EMPTY_CODEHASH) {
            revert InvalidExpectedCodehash(subject);
        }
    }

    function _assertNonEmptyCodehash(address target, bytes32 expectedHash) internal view {
        bytes32 actual = target.codehash;
        if (actual == bytes32(0) || actual == EMPTY_CODEHASH) {
            revert EmptyContractCode(target);
        }
        if (actual != expectedHash) {
            revert CodehashMismatch(target, expectedHash, actual);
        }
    }

    function _resolveProxyBeacon(address proxy, bytes4 selector) internal view returns (address) {
        bool ok;
        uint256 retLen;
        uint256 rawWord;
        /// @solidity memory-safe-assembly
        assembly {
            mstore(0x00, selector)
            ok := staticcall(gas(), proxy, 0x00, 0x04, 0x00, 0x20)
            retLen := returndatasize()
            rawWord := mload(0x00)
        }
        if (!ok || retLen != 32 || rawWord == 0 || (rawWord >> 160) != 0) {
            revert BeaconProxyBindingUnverifiable(proxy, selector);
        }
        // casting to 'uint160' is safe because we verified `(rawWord >> 160) == 0` above
        // forge-lint: disable-next-line(unsafe-typecast)
        return address(uint160(rawWord));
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
            _assertMaxSpend(chk.token, chk.account, chk.preBalance, chk.maxSpend);
            unchecked {
                ++i;
            }
        }
    }

    function _checkSnapshotMaxSpends(SnapshotMaxSpendCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            SnapshotMaxSpendCheck calldata chk = checks[i];
            _assertMaxSpend(
                chk.token, chk.account, _loadSnapshot(chk.account, chk.token), chk.maxSpend
            );
            unchecked {
                ++i;
            }
        }
    }

    function _assertMaxSpend(address token, address account, uint256 preBalance, uint256 maxSpend)
        internal
        view
    {
        uint256 postBal = _balanceOf(token, account);
        if (postBal < preBalance) {
            uint256 actualSpend;
            unchecked {
                actualSpend = preBalance - postBal;
            }
            if (actualSpend > maxSpend) {
                revert MaxSpendExceeded(token, account, maxSpend, actualSpend);
            }
        }
    }

    function _checkBalanceDeltas(BalanceDeltaCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            BalanceDeltaCheck calldata chk = checks[i];
            _assertBalanceDelta(
                chk.token, chk.account, chk.preBalance, chk.minIncrease, chk.maxDecrease
            );
            unchecked {
                ++i;
            }
        }
    }

    function _checkSnapshotBalanceDeltas(SnapshotBalanceDeltaCheck[] calldata checks)
        internal
        view
    {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            SnapshotBalanceDeltaCheck calldata chk = checks[i];
            _assertBalanceDelta(
                chk.token,
                chk.account,
                _loadSnapshot(chk.account, chk.token),
                chk.minIncrease,
                chk.maxDecrease
            );
            unchecked {
                ++i;
            }
        }
    }

    function _assertBalanceDelta(
        address token,
        address account,
        uint256 preBalance,
        uint256 minIncrease,
        uint256 maxDecrease
    ) internal view {
        if (minIncrease > 0 && maxDecrease > 0) {
            revert InvalidDeltaBounds(token, account, minIncrease, maxDecrease);
        }
        uint256 postBal = _balanceOf(token, account);
        if (postBal >= preBalance) {
            uint256 actualIncrease;
            unchecked {
                actualIncrease = postBal - preBalance;
            }
            if (actualIncrease < minIncrease) {
                revert MinDeltaNotMet(token, account, minIncrease, actualIncrease);
            }
        } else {
            if (minIncrease > 0) {
                revert BalanceDecreasedWhenGainRequired(
                    token, account, preBalance, postBal, minIncrease
                );
            }
            uint256 actualSpend;
            unchecked {
                actualSpend = preBalance - postBal;
            }
            if (actualSpend > maxDecrease) {
                revert MaxSpendExceeded(token, account, maxDecrease, actualSpend);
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
            uint256 remaining = _erc20Allowance(chk.token, chk.owner, chk.spender);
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
            (uint256 totalDebtBase, uint256 healthFactor) = _aaveAccountData(chk.pool, chk.account);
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
                _compoundAccountLiquidity(chk.comptroller, chk.account);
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
            uint256 actualDebt = _erc20BalanceOf(chk.debtToken, chk.account);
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
        return token == address(0) ? account.balance : _erc20BalanceOf(token, account);
    }

    // -------------------------------------------------------------------------
    // Zero-Allocation Scratch-Space STATICCALL Helpers
    // -------------------------------------------------------------------------

    /// @dev Calls `IERC20View(token).balanceOf(account)` in scratch space with O(1) memory,
    ///      exact revert bubbling, and bounded 32-byte return copy.
    function _erc20BalanceOf(address token, address account) internal view returns (uint256 bal) {
        /// @solidity memory-safe-assembly
        assembly {
            mstore(0x00, 0x70a08231)
            mstore(0x20, account)
            let ok := staticcall(gas(), token, 0x1c, 0x24, 0x00, 0x20)
            if iszero(ok) {
                let ptr := mload(0x40)
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if lt(returndatasize(), 0x20) {
                revert(0, 0)
            }
            bal := mload(0x00)
        }
    }

    /// @dev Calls `IERC20View(token).allowance(owner, spender)` in uncommitted memory with O(1)
    ///      memory, exact revert bubbling, and bounded 32-byte return copy.
    function _erc20Allowance(address token, address owner, address spender)
        internal
        view
        returns (uint256 remaining)
    {
        /// @solidity memory-safe-assembly
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, 0xdd62ed3e)
            mstore(add(ptr, 0x20), owner)
            mstore(add(ptr, 0x40), spender)
            let ok := staticcall(gas(), token, add(ptr, 0x1c), 0x44, 0x00, 0x20)
            if iszero(ok) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if lt(returndatasize(), 0x20) {
                revert(0, 0)
            }
            remaining := mload(0x00)
        }
    }

    /// @dev Calls `IBeaconView(beacon).implementation()` in scratch space with O(1) memory,
    ///      exact revert bubbling, clean-address validation, and bounded 32-byte return copy.
    function _beaconImplementation(address beacon) internal view returns (address impl) {
        /// @solidity memory-safe-assembly
        assembly {
            mstore(0x00, 0x5c60da1b)
            let ok := staticcall(gas(), beacon, 0x1c, 0x04, 0x00, 0x20)
            if iszero(ok) {
                let ptr := mload(0x40)
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if lt(returndatasize(), 0x20) {
                revert(0, 0)
            }
            let word := mload(0x00)
            if shr(160, word) {
                revert(0, 0)
            }
            impl := word
        }
    }

    /// @dev Calls `IDiamondLoupeView(diamond).facetAddress(selector)` in scratch space with O(1)
    ///      memory, exact revert bubbling, clean-address validation, and bounded 32-byte return.
    function _diamondFacetAddress(address diamond, bytes4 selector)
        internal
        view
        returns (address facet)
    {
        /// @solidity memory-safe-assembly
        assembly {
            mstore(0x00, 0xcdffacc6)
            mstore(0x20, selector)
            let ok := staticcall(gas(), diamond, 0x1c, 0x24, 0x00, 0x20)
            if iszero(ok) {
                let ptr := mload(0x40)
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if lt(returndatasize(), 0x20) {
                revert(0, 0)
            }
            let word := mload(0x00)
            if shr(160, word) {
                revert(0, 0)
            }
            facet := word
        }
    }

    /// @dev Calls `IAavePoolView(pool).getUserAccountData(account)` in scratch + uncommitted
    ///      memory with O(1) memory, exact revert bubbling, and bounded 192-byte return copy.
    function _aaveAccountData(address pool, address account)
        internal
        view
        returns (uint256 totalDebtBase, uint256 healthFactor)
    {
        /// @solidity memory-safe-assembly
        assembly {
            mstore(0x00, 0xbf92857c)
            mstore(0x20, account)
            let ptr := mload(0x40)
            let ok := staticcall(gas(), pool, 0x1c, 0x24, ptr, 0xc0)
            if iszero(ok) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if lt(returndatasize(), 0xc0) {
                revert(0, 0)
            }
            totalDebtBase := mload(add(ptr, 0x20))
            healthFactor := mload(add(ptr, 0xa0))
        }
    }

    /// @dev Calls `IComptrollerView(comptroller).getAccountLiquidity(account)` in scratch +
    ///      uncommitted memory with O(1) memory, exact revert bubbling, and bounded 96-byte copy.
    function _compoundAccountLiquidity(address comptroller, address account)
        internal
        view
        returns (uint256 errorCode, uint256 liquidity, uint256 shortfall)
    {
        /// @solidity memory-safe-assembly
        assembly {
            mstore(0x00, 0x5ec88c79)
            mstore(0x20, account)
            let ptr := mload(0x40)
            let ok := staticcall(gas(), comptroller, 0x1c, 0x24, ptr, 0x60)
            if iszero(ok) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if lt(returndatasize(), 0x60) {
                revert(0, 0)
            }
            errorCode := mload(ptr)
            liquidity := mload(add(ptr, 0x20))
            shortfall := mload(add(ptr, 0x40))
        }
    }

    // -------------------------------------------------------------------------
    // Transient Snapshot Slots (EIP-1153)
    // -------------------------------------------------------------------------

    /// @dev Transient slot of the snapshot of `(callerAddr, account, token)`.
    function _snapshotSlot(address callerAddr, address account, address token)
        internal
        pure
        returns (bytes32 slot)
    {
        /// @solidity memory-safe-assembly
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, callerAddr)
            mstore(add(ptr, 0x20), account)
            mstore(add(ptr, 0x40), token)
            slot := keccak256(ptr, 0x60)
        }
    }

    /// @dev Stores `balance + 1`, so an empty slot (zero) always means "no snapshot"; the one
    ///      balance that has no successor cannot be recorded.
    function _storeSnapshot(address account, address token, uint256 balance) internal {
        if (balance >= type(uint256).max) {
            revert SnapshotBalanceTooLarge(token, account);
        }
        bytes32 slot = _snapshotSlot(msg.sender, account, token);
        uint256 stored;
        unchecked {
            stored = balance + 1;
        }
        /// @solidity memory-safe-assembly
        assembly {
            tstore(slot, stored)
        }
    }

    /// @dev Loads the caller's snapshot of `(account, token)`, reverting when none was taken.
    function _loadSnapshot(address account, address token) internal view returns (uint256) {
        bytes32 slot = _snapshotSlot(msg.sender, account, token);
        uint256 stored;
        /// @solidity memory-safe-assembly
        assembly {
            stored := tload(slot)
        }
        if (stored == 0) {
            revert SnapshotMissing(msg.sender, token, account);
        }
        unchecked {
            return stored - 1;
        }
    }
}
