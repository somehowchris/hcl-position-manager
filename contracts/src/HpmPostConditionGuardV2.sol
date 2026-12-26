// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {HpmPostConditionGuard, IERC20View} from "./HpmPostConditionGuard.sol";

/// @notice Minimal read-only ERC-4626 view interface used by HpmPostConditionGuardV2.
interface IERC4626View {
    function convertToAssets(uint256 shares) external view returns (uint256 assets);
}

/// @title HpmPostConditionGuardV2
/// @notice Stateless, non-custodial, immutable inclusion-time precondition and post-condition
///         guard for HCL Position Manager (SPEC-14 §3.5–3.6, ADR-030, ADR-029 §2).
/// @dev Additive CREATE2 successor to `HpmPostConditionGuard` (v1), deployed through the
///      deterministic deployment proxy `0x4e59b44847b379578588920cA78FbF26c0B4956C` with salt
///      `keccak256("hpm.HpmPostConditionGuard.v2")`.
///
///      Preserves every v1 invariant:
///      - Zero persistent storage slots (`SLOAD`/`SSTORE` absent from runtime bytecode).
///      - Zero immutables, zero constructor, zero owner/admin roles, zero upgradeability.
///      - Zero held funds (no `payable` functions, no `receive`, no `fallback`; ETH transfers and
///        unknown selectors revert unconditionally).
///      - Retains the full v1 post-condition and EIP-1153 transient balance-snapshot ABI verbatim
///        via inheritance from `HpmPostConditionGuard`.
///      - Adds v2 protocol-free stateless `STATICCALL` preconditions (three standard checks, three
///        generic 32-byte word comparators, and the atomic `assertPreconditions` batch helper) to
///        be invoked at the opening of Safe or Makina emergency unwind batches before
///        `snapshotBalances`.
contract HpmPostConditionGuardV2 is HpmPostConditionGuard {
    // -------------------------------------------------------------------------
    // Internal Constants
    // -------------------------------------------------------------------------

    /// @dev Sign bit (`2^255`) used to map signed two's-complement `int256` words monotonically
    ///      onto `uint256` so exact absolute differences never overflow or underflow.
    uint256 private constant _INT256_SIGN_BIT = uint256(1) << 255;

    // -------------------------------------------------------------------------
    // V2 Precondition Custom Errors
    // -------------------------------------------------------------------------

    error CodehashUnchanged(address target, bytes32 expectedOldCodehash);
    error ZeroScaleSharesNotAllowed(address vault);
    error Erc20BalanceAboveMax(address token, address account, uint256 maxBalance, uint256 actual);
    error Erc4626ShareRateAboveMax(
        address vault, uint256 scaleShares, uint256 maxAssetsOut, uint256 actualAssetsOut
    );
    error StaticCallFailed(address target);
    error StaticCallInvalidReturnDataLength(address target, uint256 length);
    error StaticCallReturnDataOutOfBounds(address target, uint16 wordOffset, uint256 length);
    error StaticCallUintAboveMax(
        address target, uint16 wordOffset, uint256 maxValue, uint256 actual
    );
    error StaticCallUintBelowMin(
        address target, uint16 wordOffset, uint256 minValue, uint256 actual
    );
    error StaticCallIntAbsDiffBelowMin(
        address targetA,
        uint16 offA,
        address targetB,
        uint16 offB,
        uint256 minAbsDiff,
        uint256 actualAbsDiff
    );
    error EmptyPreconditionBundle();

    // -------------------------------------------------------------------------
    // V2 Precondition Descriptor Structs
    // -------------------------------------------------------------------------

    /// @notice Asserts `target` runtime bytecode hash differs from `expectedOldCodehash`.
    struct CodehashChangedCheck {
        address target;
        bytes32 expectedOldCodehash;
    }

    /// @notice Asserts ERC-20 `token.balanceOf(account) <= maxBalance`.
    struct Erc20BalanceAtMostCheck {
        address token;
        address account;
        uint256 maxBalance;
    }

    /// @notice Asserts ERC-4626 `vault.convertToAssets(scaleShares) <= maxAssetsOut`.
    struct Erc4626ShareRateAtMostCheck {
        address vault;
        uint256 scaleShares;
        uint256 maxAssetsOut;
    }

    /// @notice Generic stateless STATICCALL comparator asserting 32-byte word at 0-based
    ///         `wordOffset` (`byteOffset = uint256(wordOffset) * 32`) is `<= maxValue`.
    struct StaticCallUintLeCheck {
        address target;
        bytes callData;
        uint16 wordOffset;
        uint256 maxValue;
    }

    /// @notice Generic stateless STATICCALL comparator asserting 32-byte word at 0-based
    ///         `wordOffset` (`byteOffset = uint256(wordOffset) * 32`) is `>= minValue`.
    struct StaticCallUintGeCheck {
        address target;
        bytes callData;
        uint16 wordOffset;
        uint256 minValue;
    }

    /// @notice Generic stateless STATICCALL comparator asserting exact signed two's-complement
    ///         `|wordA - wordB| >= minAbsDiff` across two 32-byte words at 0-based offsets
    ///         `offA` and `offB`.
    struct StaticCallIntAbsDiffGeCheck {
        address targetA;
        bytes callA;
        uint16 offA;
        address targetB;
        bytes callB;
        uint16 offB;
        uint256 minAbsDiff;
    }

    /// @notice Atomic precondition bundle checked in a single STATICCALL at the opening of an
    ///         emergency unwind batch (SPEC-14 §3.5–3.6).
    /// @dev Verifies `deadline` first, rejects an all-empty bundle fail-closed with
    ///      `EmptyPreconditionBundle`, then enforces every configured precondition in order.
    struct PreconditionBundle {
        uint256 deadline;
        CodehashChangedCheck[] codehashChangedChecks;
        Erc20BalanceAtMostCheck[] erc20BalanceAtMostChecks;
        Erc4626ShareRateAtMostCheck[] erc4626ShareRateAtMostChecks;
        StaticCallUintLeCheck[] staticCallUintLeChecks;
        StaticCallUintGeCheck[] staticCallUintGeChecks;
        StaticCallIntAbsDiffGeCheck[] staticCallIntAbsDiffGeChecks;
    }

    // -------------------------------------------------------------------------
    // V2 Precondition Entrypoints (SPEC-14 §3.5)
    // -------------------------------------------------------------------------

    /// @notice Asserts that `target`'s runtime codehash has changed away from `expectedOldCodehash`.
    /// @dev Normalizes empty accounts (`code.length == 0`) to `EMPTY_CODEHASH` so both contract
    ///      upgrades/self-destructs and unexpected EOA EIP-7702 delegations behave deterministically.
    ///      Reverts fail-closed on `target == address(0)` or `expectedOldCodehash == bytes32(0)`.
    function assertCodehashChanged(address target, bytes32 expectedOldCodehash) external view {
        _checkCodehashChanged(target, expectedOldCodehash);
    }

    /// @notice Asserts ERC-20 `token.balanceOf(account) <= maxBalance` via strict 32-byte STATICCALL.
    /// @dev Reverts fail-closed on zero addresses, zero-code `token`, target revert, or non-32-byte
    ///      return data.
    function assertErc20BalanceAtMost(address token, address account, uint256 maxBalance)
        external
        view
    {
        _checkErc20BalanceAtMost(token, account, maxBalance);
    }

    /// @notice Asserts ERC-4626 `vault.convertToAssets(scaleShares) <= maxAssetsOut` via strict
    ///         32-byte STATICCALL.
    /// @dev Reverts fail-closed on zero `vault`, zero `scaleShares` (preventing vacuous `0 <= max`
    ///      checks), zero-code `vault`, target revert, or non-32-byte return data.
    function assertErc4626ShareRateAtMost(address vault, uint256 scaleShares, uint256 maxAssetsOut)
        external
        view
    {
        _checkErc4626ShareRateAtMost(vault, scaleShares, maxAssetsOut);
    }

    /// @notice Executes `target.staticcall(callData)`, extracts the 32-byte unsigned word at
    ///         0-based `wordOffset` (`byteOffset = uint256(wordOffset) * 32`), and asserts
    ///         `actual <= maxValue`.
    /// @dev Reverts fail-closed on zero `target`, zero-code `target`, target revert, empty or
    ///      non-32-byte-multiple return data, or out-of-bounds `wordOffset`.
    function assertStaticCallUintLe(
        address target,
        bytes calldata callData,
        uint16 wordOffset,
        uint256 maxValue
    ) external view {
        _checkStaticCallUintLe(target, callData, wordOffset, maxValue);
    }

    /// @notice Executes `target.staticcall(callData)`, extracts the 32-byte unsigned word at
    ///         0-based `wordOffset` (`byteOffset = uint256(wordOffset) * 32`), and asserts
    ///         `actual >= minValue`.
    /// @dev Reverts fail-closed on zero `target`, zero-code `target`, target revert, empty or
    ///      non-32-byte-multiple return data, or out-of-bounds `wordOffset`.
    function assertStaticCallUintGe(
        address target,
        bytes calldata callData,
        uint16 wordOffset,
        uint256 minValue
    ) external view {
        _checkStaticCallUintGe(target, callData, wordOffset, minValue);
    }

    /// @notice Executes two stateless STATICCALLs, interprets the 32-byte ABI words at 0-based
    ///         `offA` and `offB` as signed two's-complement `int256` values, and asserts
    ///         `|valA - valB| >= minAbsDiff` without signed-subtraction overflow.
    /// @dev Reverts fail-closed on zero addresses, zero-code targets, target revert, empty or
    ///      non-32-byte-multiple return data, or out-of-bounds offsets.
    function assertStaticCallIntAbsDiffGe(
        address targetA,
        bytes calldata callA,
        uint16 offA,
        address targetB,
        bytes calldata callB,
        uint16 offB,
        uint256 minAbsDiff
    ) external view {
        _checkStaticCallIntAbsDiffGe(targetA, callA, offA, targetB, callB, offB, minAbsDiff);
    }

    /// @notice Atomically enforces `deadline` and every configured precondition in a single
    ///         STATICCALL (SPEC-14 §3.5–3.6).
    /// @dev Rejects empty bundles with `EmptyPreconditionBundle` so a misconfigured batch cannot
    ///      pass vacuously.
    function assertPreconditions(PreconditionBundle calldata bundle) external view {
        _checkDeadline(bundle.deadline);
        if (
            bundle.codehashChangedChecks.length == 0 && bundle.erc20BalanceAtMostChecks.length == 0
                && bundle.erc4626ShareRateAtMostChecks.length == 0
                && bundle.staticCallUintLeChecks.length == 0
                && bundle.staticCallUintGeChecks.length == 0
                && bundle.staticCallIntAbsDiffGeChecks.length == 0
        ) {
            revert EmptyPreconditionBundle();
        }
        _checkCodehashChangedBatch(bundle.codehashChangedChecks);
        _checkErc20BalanceAtMostBatch(bundle.erc20BalanceAtMostChecks);
        _checkErc4626ShareRateAtMostBatch(bundle.erc4626ShareRateAtMostChecks);
        _checkStaticCallUintLeBatch(bundle.staticCallUintLeChecks);
        _checkStaticCallUintGeBatch(bundle.staticCallUintGeChecks);
        _checkStaticCallIntAbsDiffGeBatch(bundle.staticCallIntAbsDiffGeChecks);
    }

    // -------------------------------------------------------------------------
    // Internal V2 Precondition Verifiers
    // -------------------------------------------------------------------------

    function _checkCodehashChangedBatch(CodehashChangedCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            CodehashChangedCheck calldata chk = checks[i];
            _checkCodehashChanged(chk.target, chk.expectedOldCodehash);
            unchecked {
                ++i;
            }
        }
    }

    function _checkErc20BalanceAtMostBatch(Erc20BalanceAtMostCheck[] calldata checks)
        internal
        view
    {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            Erc20BalanceAtMostCheck calldata chk = checks[i];
            _checkErc20BalanceAtMost(chk.token, chk.account, chk.maxBalance);
            unchecked {
                ++i;
            }
        }
    }

    function _checkErc4626ShareRateAtMostBatch(Erc4626ShareRateAtMostCheck[] calldata checks)
        internal
        view
    {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            Erc4626ShareRateAtMostCheck calldata chk = checks[i];
            _checkErc4626ShareRateAtMost(chk.vault, chk.scaleShares, chk.maxAssetsOut);
            unchecked {
                ++i;
            }
        }
    }

    function _checkStaticCallUintLeBatch(StaticCallUintLeCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            StaticCallUintLeCheck calldata chk = checks[i];
            _checkStaticCallUintLe(chk.target, chk.callData, chk.wordOffset, chk.maxValue);
            unchecked {
                ++i;
            }
        }
    }

    function _checkStaticCallUintGeBatch(StaticCallUintGeCheck[] calldata checks) internal view {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            StaticCallUintGeCheck calldata chk = checks[i];
            _checkStaticCallUintGe(chk.target, chk.callData, chk.wordOffset, chk.minValue);
            unchecked {
                ++i;
            }
        }
    }

    function _checkStaticCallIntAbsDiffGeBatch(StaticCallIntAbsDiffGeCheck[] calldata checks)
        internal
        view
    {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            StaticCallIntAbsDiffGeCheck calldata chk = checks[i];
            _checkStaticCallIntAbsDiffGe(
                chk.targetA, chk.callA, chk.offA, chk.targetB, chk.callB, chk.offB, chk.minAbsDiff
            );
            unchecked {
                ++i;
            }
        }
    }

    function _checkCodehashChanged(address target, bytes32 expectedOldCodehash) internal view {
        if (target == address(0)) {
            revert ZeroAddressNotAllowed();
        }
        if (expectedOldCodehash == bytes32(0)) {
            revert InvalidExpectedCodehash(target);
        }
        bytes32 actual = target.codehash;
        if (actual == bytes32(0)) {
            actual = EMPTY_CODEHASH;
        }
        if (actual == expectedOldCodehash) {
            revert CodehashUnchanged(target, expectedOldCodehash);
        }
    }

    function _checkErc20BalanceAtMost(address token, address account, uint256 maxBalance)
        internal
        view
    {
        if (token == address(0) || account == address(0)) {
            revert ZeroAddressNotAllowed();
        }
        uint256 actual = _staticCallSingleUint36(
            token, IERC20View.balanceOf.selector, uint256(uint160(account))
        );
        if (actual > maxBalance) {
            revert Erc20BalanceAboveMax(token, account, maxBalance, actual);
        }
    }

    function _checkErc4626ShareRateAtMost(address vault, uint256 scaleShares, uint256 maxAssetsOut)
        internal
        view
    {
        if (vault == address(0)) {
            revert ZeroAddressNotAllowed();
        }
        if (scaleShares == 0) {
            revert ZeroScaleSharesNotAllowed(vault);
        }
        uint256 actualAssetsOut =
            _staticCallSingleUint36(vault, IERC4626View.convertToAssets.selector, scaleShares);
        if (actualAssetsOut > maxAssetsOut) {
            revert Erc4626ShareRateAboveMax(vault, scaleShares, maxAssetsOut, actualAssetsOut);
        }
    }

    function _checkStaticCallUintLe(
        address target,
        bytes calldata callData,
        uint16 wordOffset,
        uint256 maxValue
    ) internal view {
        uint256 actual = _staticCallWord(target, callData, wordOffset);
        if (actual > maxValue) {
            revert StaticCallUintAboveMax(target, wordOffset, maxValue, actual);
        }
    }

    function _checkStaticCallUintGe(
        address target,
        bytes calldata callData,
        uint16 wordOffset,
        uint256 minValue
    ) internal view {
        uint256 actual = _staticCallWord(target, callData, wordOffset);
        if (actual < minValue) {
            revert StaticCallUintBelowMin(target, wordOffset, minValue, actual);
        }
    }

    function _checkStaticCallIntAbsDiffGe(
        address targetA,
        bytes calldata callA,
        uint16 offA,
        address targetB,
        bytes calldata callB,
        uint16 offB,
        uint256 minAbsDiff
    ) internal view {
        if (targetA == address(0) || targetB == address(0)) {
            revert ZeroAddressNotAllowed();
        }
        uint256 rawA = _staticCallWord(targetA, callA, offA);
        uint256 rawB = _staticCallWord(targetB, callB, offB);
        uint256 actualAbsDiff = _absDiffSignedWords(rawA, rawB);
        if (actualAbsDiff < minAbsDiff) {
            revert StaticCallIntAbsDiffBelowMin(
                targetA, offA, targetB, offB, minAbsDiff, actualAbsDiff
            );
        }
    }

    function _staticCallSingleUint36(address target, bytes4 selector, uint256 arg)
        internal
        view
        returns (uint256 word)
    {
        if (target.code.length == 0) {
            revert EmptyContractCode(target);
        }
        bool ok;
        uint256 retLen;
        /// @solidity memory-safe-assembly
        assembly {
            mstore(0x00, selector)
            mstore(0x04, arg)
            ok := staticcall(gas(), target, 0x00, 0x24, 0x00, 0x20)
            retLen := returndatasize()
            word := mload(0x00)
        }
        if (!ok) {
            revert StaticCallFailed(target);
        }
        if (retLen != 32) {
            revert StaticCallInvalidReturnDataLength(target, retLen);
        }
    }

    function _staticCallWord(address target, bytes calldata callData, uint16 wordOffset)
        internal
        view
        returns (uint256 word)
    {
        if (target == address(0)) {
            revert ZeroAddressNotAllowed();
        }
        if (target.code.length == 0) {
            revert EmptyContractCode(target);
        }
        bool ok;
        uint256 retLen;
        /// @solidity memory-safe-assembly
        assembly {
            let ptr := mload(0x40)
            calldatacopy(ptr, callData.offset, callData.length)
            ok := staticcall(gas(), target, ptr, callData.length, 0, 0)
            retLen := returndatasize()
        }
        if (!ok) {
            revert StaticCallFailed(target);
        }
        if (retLen == 0 || (retLen & 31) != 0) {
            revert StaticCallInvalidReturnDataLength(target, retLen);
        }
        uint256 byteOffset = uint256(wordOffset) << 5;
        uint256 endOffset;
        unchecked {
            endOffset = byteOffset + 32;
        }
        if (retLen < endOffset) {
            revert StaticCallReturnDataOutOfBounds(target, wordOffset, retLen);
        }
        /// @solidity memory-safe-assembly
        assembly {
            returndatacopy(0x00, byteOffset, 32)
            word := mload(0x00)
        }
    }

    /// @dev Exact, overflow-free `|int256(rawA) - int256(rawB)|` across the full two's-complement
    ///      `int256` domain (`[type(int256).min, type(int256).max]`, yielding `[0, type(uint256).max]`).
    ///      Flipping the sign bit (`^ (1 << 255)`) maps `int256` strictly monotonically onto
    ///      `uint256`, so the larger value minus the smaller never underflows.
    function _absDiffSignedWords(uint256 rawA, uint256 rawB) internal pure returns (uint256) {
        uint256 ordA = rawA ^ _INT256_SIGN_BIT;
        uint256 ordB = rawB ^ _INT256_SIGN_BIT;
        unchecked {
            return ordA >= ordB ? ordA - ordB : ordB - ordA;
        }
    }
}
