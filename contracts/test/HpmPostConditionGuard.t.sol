// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {
    HpmPostConditionGuard,
    IERC20View,
    IBeaconView,
    IBeaconProxyView,
    IDiamondLoupeView,
    IAavePoolView,
    IComptrollerView
} from "../src/HpmPostConditionGuard.sol";

/// @notice Minimal non-impersonation Foundry cheatcode interface (strictly no caller spoofing).
interface IHevm {
    function warp(uint256 newTimestamp) external;
    function assume(bool condition) external pure;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert(bytes4 revertSelector) external;
    function deal(address account, uint256 newBalance) external;
}

/// @notice Minimal deterministic ERC-20 mock for unit & fuzz guard tests.
contract MockERC20 is IERC20View {
    mapping(address => uint256) private _balances;
    mapping(address => mapping(address => uint256)) private _allowances;

    function setBalance(address account, uint256 amount) external {
        _balances[account] = amount;
    }

    function setAllowance(address owner, address spender, uint256 amount) external {
        _allowances[owner][spender] = amount;
    }

    function transferWithTax(address from, address to, uint256 amount, uint256 taxBps) external {
        uint256 tax = (amount * taxBps) / 10_000;
        _balances[from] -= amount;
        _balances[to] += (amount - tax);
    }

    function balanceOf(address account) external view override returns (uint256) {
        return _balances[account];
    }

    function allowance(address owner, address spender) external view override returns (uint256) {
        return _allowances[owner][spender];
    }
}

/// @notice Distinct mock implementation contracts so runtime codehashes genuinely differ.
contract MockImplementationV1 {
    function version() external pure returns (uint256) {
        return 1;
    }
}

contract MockImplementationV2 {
    function version() external pure returns (uint256) {
        return 2;
    }

    function extraSelector() external pure returns (bytes32) {
        return keccak256("v2");
    }
}

/// @notice Real mutable EIP-1967 Beacon mock for FC-02 upgrade-drift verification.
contract MockBeacon is IBeaconView {
    address private _impl;

    constructor(address initialImpl) {
        _impl = initialImpl;
    }

    function upgradeTo(address newImpl) external {
        _impl = newImpl;
    }

    function implementation() external view override returns (address) {
        return _impl;
    }
}

/// @notice Distinct Beacon proxy exposing a verified `beacon()` getter for inclusion-time binding.
contract MockBeaconProxy is IBeaconProxyView {
    address private _beacon;

    constructor(address initialBeacon) {
        _beacon = initialBeacon;
    }

    function setBeacon(address newBeacon) external {
        _beacon = newBeacon;
    }

    function beacon() external view override returns (address) {
        return _beacon;
    }
}

/// @notice Opaque Beacon proxy without an on-chain beacon getter (like plain OZ BeaconProxy).
contract MockOpaqueBeaconProxy {
    address private immutable _BEACON;

    constructor(address initialBeacon) {
        _BEACON = initialBeacon;
    }

    fallback() external {
        revert("opaque proxy: no beacon getter");
    }
}

/// @notice Malformed proxy whose fallback succeeds with empty returndata (must fail closed).
contract MockEmptyReturnProxy {
    fallback() external {}
}

/// @notice Malformed proxy returning a 32-byte word with dirty upper 96 bits (non-canonical address).
contract MockDirtyBeaconWordProxy {
    uint256 private immutable _RAW_WORD;

    constructor(address b) {
        _RAW_WORD = (uint256(1) << 160) | uint256(uint160(b));
    }

    function beacon() external view returns (uint256) {
        return _RAW_WORD;
    }
}

/// @notice Real mutable EIP-2535 Diamond Loupe mock for FC-02 facet-swap verification.
contract MockDiamond is IDiamondLoupeView {
    mapping(bytes4 => address) private _facets;

    function setFacet(bytes4 selector, address facet) external {
        _facets[selector] = facet;
    }

    function facetAddress(bytes4 functionSelector) external view override returns (address) {
        return _facets[functionSelector];
    }
}

/// @notice Configurable Aave v2/v3 Pool mock for FC-10 health-factor and debt-cap verification.
contract MockAavePool is IAavePoolView {
    struct AccountData {
        uint256 collateralBase;
        uint256 debtBase;
        uint256 availableBorrowsBase;
        uint256 liquidationThreshold;
        uint256 ltv;
        uint256 healthFactor;
    }

    mapping(address => AccountData) private _accounts;

    function setUserAccountData(
        address user,
        uint256 collateralBase,
        uint256 debtBase,
        uint256 healthFactor
    ) external {
        _accounts[user] = AccountData({
            collateralBase: collateralBase,
            debtBase: debtBase,
            availableBorrowsBase: 0,
            liquidationThreshold: 8250,
            ltv: 8000,
            healthFactor: healthFactor
        });
    }

    function getUserAccountData(address user)
        external
        view
        override
        returns (
            uint256 totalCollateralBase,
            uint256 totalDebtBase,
            uint256 availableBorrowsBase,
            uint256 currentLiquidationThreshold,
            uint256 ltv,
            uint256 healthFactor
        )
    {
        AccountData storage d = _accounts[user];
        return (
            d.collateralBase,
            d.debtBase,
            d.availableBorrowsBase,
            d.liquidationThreshold,
            d.ltv,
            d.healthFactor
        );
    }
}

/// @notice Configurable Compound/Moonwell Comptroller mock for FC-10 liquidity verification.
contract MockComptroller is IComptrollerView {
    struct LiquidityState {
        uint256 err;
        uint256 liquidity;
        uint256 shortfall;
    }

    mapping(address => LiquidityState) private _states;

    function setLiquidity(address account, uint256 err, uint256 liquidity, uint256 shortfall)
        external
    {
        _states[account] = LiquidityState({err: err, liquidity: liquidity, shortfall: shortfall});
    }

    function getAccountLiquidity(address account)
        external
        view
        override
        returns (uint256 errorCode, uint256 liquidity, uint256 shortfall)
    {
        LiquidityState storage s = _states[account];
        return (s.err, s.liquidity, s.shortfall);
    }
}

/// @title HpmPostConditionGuardTest
/// @notice Unit and fuzz test suite for HpmPostConditionGuard covering FC-02, FC-10, and TM-15.
contract HpmPostConditionGuardTest {
    IHevm private constant HEVM = IHevm(address(uint160(uint256(keccak256("hevm cheat code")))));

    address private constant ALICE = address(0xA11CE);
    address private constant ROUTER = address(0xB0B0);
    address private constant UNDEPLOYED = address(0xDEAD);
    bytes4 private constant SWAP_SELECTOR = bytes4(keccak256("swapExactTokenForToken(uint256)"));
    bytes32 private constant EMPTY_CODEHASH = keccak256("");

    HpmPostConditionGuard private guard;
    MockERC20 private tokenIn;
    MockERC20 private tokenOut;
    MockERC20 private debtToken;
    MockImplementationV1 private implV1;
    MockImplementationV2 private implV2;
    MockBeacon private beacon;
    MockBeacon private alternateBeacon;
    MockBeaconProxy private beaconProxy;
    MockOpaqueBeaconProxy private opaqueBeaconProxy;
    MockEmptyReturnProxy private emptyReturnProxy;
    MockDirtyBeaconWordProxy private dirtyWordProxy;
    MockDiamond private diamond;
    MockAavePool private aavePool;
    MockComptroller private comptroller;

    function setUp() public {
        HEVM.warp(1_700_000_000);
        guard = new HpmPostConditionGuard();
        tokenIn = new MockERC20();
        tokenOut = new MockERC20();
        debtToken = new MockERC20();
        implV1 = new MockImplementationV1();
        implV2 = new MockImplementationV2();
        beacon = new MockBeacon(address(implV1));
        alternateBeacon = new MockBeacon(address(implV2));
        beaconProxy = new MockBeaconProxy(address(beacon));
        opaqueBeaconProxy = new MockOpaqueBeaconProxy(address(beacon));
        emptyReturnProxy = new MockEmptyReturnProxy();
        dirtyWordProxy = new MockDirtyBeaconWordProxy(address(beacon));
        diamond = new MockDiamond();
        diamond.setFacet(SWAP_SELECTOR, address(implV1));
        aavePool = new MockAavePool();
        comptroller = new MockComptroller();
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _assertEq(uint256 a, uint256 b) internal pure {
        require(a == b, "assertEq failed");
    }

    function _emptyBundle(uint256 deadline)
        internal
        pure
        returns (HpmPostConditionGuard.PostConditionBundle memory b)
    {
        b.deadline = deadline;
    }

    // -------------------------------------------------------------------------
    // 1. Deadline Bounds
    // -------------------------------------------------------------------------

    function testDeadlinePassesAtExactBoundary() public view {
        guard.assertDeadline(block.timestamp);
        guard.assertDeadline(block.timestamp + 300);
    }

    function testDeadlineRevertsWhenExpired() public {
        uint256 deadline = block.timestamp - 1;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.DeadlineExpired.selector, block.timestamp, deadline
            )
        );
        guard.assertDeadline(deadline);
    }

    function testFuzzDeadline(uint64 nowTs, uint64 deadline) public {
        HEVM.warp(uint256(nowTs));
        if (nowTs > deadline) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuard.DeadlineExpired.selector,
                    uint256(nowTs),
                    uint256(deadline)
                )
            );
            guard.assertDeadline(uint256(deadline));
        } else {
            guard.assertDeadline(uint256(deadline));
        }
    }

    function _validBeaconCheck()
        internal
        view
        returns (HpmPostConditionGuard.BeaconCodehashCheck memory)
    {
        return HpmPostConditionGuard.BeaconCodehashCheck({
            proxy: address(beaconProxy),
            expectedProxyHash: address(beaconProxy).codehash,
            beaconLookupSelector: IBeaconProxyView.beacon.selector,
            expectedBeacon: address(beacon),
            expectedBeaconHash: address(beacon).codehash,
            expectedImplHash: address(implV1).codehash
        });
    }

    // -------------------------------------------------------------------------
    // 2. Codehash, Beacon & Diamond Facet Pinning (FC-02)
    // -------------------------------------------------------------------------

    function testCodehashChecksPassForPinnedTargets() public view {
        HpmPostConditionGuard.CodehashCheck[] memory codeChecks =
            new HpmPostConditionGuard.CodehashCheck[](1);
        codeChecks[0] = HpmPostConditionGuard.CodehashCheck({
            target: address(implV1), expectedHash: address(implV1).codehash
        });

        HpmPostConditionGuard.BeaconCodehashCheck[] memory beaconChecks =
            new HpmPostConditionGuard.BeaconCodehashCheck[](1);
        beaconChecks[0] = _validBeaconCheck();

        HpmPostConditionGuard.DiamondFacetCheck[] memory diamondChecks =
            new HpmPostConditionGuard.DiamondFacetCheck[](1);
        diamondChecks[0] = HpmPostConditionGuard.DiamondFacetCheck({
            diamond: address(diamond),
            selector: SWAP_SELECTOR,
            expectedFacetHash: address(implV1).codehash
        });

        guard.assertCodehashes(codeChecks, beaconChecks, diamondChecks);
    }

    function testCodehashRevertsOnDirectDrift() public {
        HpmPostConditionGuard.CodehashCheck[] memory codeChecks =
            new HpmPostConditionGuard.CodehashCheck[](1);
        codeChecks[0] = HpmPostConditionGuard.CodehashCheck({
            target: address(implV2), expectedHash: address(implV1).codehash
        });

        HpmPostConditionGuard.BeaconCodehashCheck[] memory emptyB =
            new HpmPostConditionGuard.BeaconCodehashCheck[](0);
        HpmPostConditionGuard.DiamondFacetCheck[] memory emptyD =
            new HpmPostConditionGuard.DiamondFacetCheck[](0);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.CodehashMismatch.selector,
                address(implV2),
                address(implV1).codehash,
                address(implV2).codehash
            )
        );
        guard.assertCodehashes(codeChecks, emptyB, emptyD);
    }

    function testCodehashRevertsOnZeroExpectedHash() public {
        HpmPostConditionGuard.CodehashCheck[] memory codeChecks =
            new HpmPostConditionGuard.CodehashCheck[](1);
        codeChecks[0] = HpmPostConditionGuard.CodehashCheck({
            target: address(implV1), expectedHash: bytes32(0)
        });
        HpmPostConditionGuard.BeaconCodehashCheck[] memory emptyB =
            new HpmPostConditionGuard.BeaconCodehashCheck[](0);
        HpmPostConditionGuard.DiamondFacetCheck[] memory emptyD =
            new HpmPostConditionGuard.DiamondFacetCheck[](0);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.InvalidExpectedCodehash.selector, address(implV1)
            )
        );
        guard.assertCodehashes(codeChecks, emptyB, emptyD);
    }

    function testCodehashRevertsOnEmptyCodehashExpectedForContractAndFundedEoa() public {
        HEVM.deal(ALICE, 1 ether);
        require(ALICE.codehash == EMPTY_CODEHASH, "funded EOA must have EMPTY_CODEHASH");

        HpmPostConditionGuard.CodehashCheck[] memory codeChecks =
            new HpmPostConditionGuard.CodehashCheck[](1);
        HpmPostConditionGuard.BeaconCodehashCheck[] memory emptyB =
            new HpmPostConditionGuard.BeaconCodehashCheck[](0);
        HpmPostConditionGuard.DiamondFacetCheck[] memory emptyD =
            new HpmPostConditionGuard.DiamondFacetCheck[](0);

        // Even though ALICE.codehash == keccak256(""), pinning EMPTY_CODEHASH MUST revert.
        codeChecks[0] =
            HpmPostConditionGuard.CodehashCheck({target: ALICE, expectedHash: EMPTY_CODEHASH});
        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.InvalidExpectedCodehash.selector, ALICE)
        );
        guard.assertCodehashes(codeChecks, emptyB, emptyD);

        codeChecks[0] = HpmPostConditionGuard.CodehashCheck({
            target: address(implV1), expectedHash: EMPTY_CODEHASH
        });
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.InvalidExpectedCodehash.selector, address(implV1)
            )
        );
        guard.assertCodehashes(codeChecks, emptyB, emptyD);
    }

    function testCodehashRevertsOnEmptyRuntimeTargetEoaAndUndeployed() public {
        HEVM.deal(ALICE, 1 ether);

        HpmPostConditionGuard.CodehashCheck[] memory codeChecks =
            new HpmPostConditionGuard.CodehashCheck[](1);
        HpmPostConditionGuard.BeaconCodehashCheck[] memory emptyB =
            new HpmPostConditionGuard.BeaconCodehashCheck[](0);
        HpmPostConditionGuard.DiamondFacetCheck[] memory emptyD =
            new HpmPostConditionGuard.DiamondFacetCheck[](0);

        codeChecks[0] = HpmPostConditionGuard.CodehashCheck({
            target: ALICE, expectedHash: address(implV1).codehash
        });
        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, ALICE)
        );
        guard.assertCodehashes(codeChecks, emptyB, emptyD);

        codeChecks[0] = HpmPostConditionGuard.CodehashCheck({
            target: UNDEPLOYED, expectedHash: address(implV1).codehash
        });
        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, UNDEPLOYED)
        );
        guard.assertCodehashes(codeChecks, emptyB, emptyD);
    }

    function testBeaconUpgradeBetweenQuoteAndInclusionRevertsFC02() public {
        bytes32 pinnedHash = address(implV1).codehash;
        beacon.upgradeTo(address(implV2));

        HpmPostConditionGuard.CodehashCheck[] memory emptyC =
            new HpmPostConditionGuard.CodehashCheck[](0);
        HpmPostConditionGuard.BeaconCodehashCheck[] memory beaconChecks =
            new HpmPostConditionGuard.BeaconCodehashCheck[](1);
        beaconChecks[0] = _validBeaconCheck();
        beaconChecks[0].expectedImplHash = pinnedHash;
        HpmPostConditionGuard.DiamondFacetCheck[] memory emptyD =
            new HpmPostConditionGuard.DiamondFacetCheck[](0);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.BeaconImplementationCodehashMismatch.selector,
                address(beacon),
                address(implV2),
                pinnedHash,
                address(implV2).codehash
            )
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);
    }

    function testBeaconProxyRepointRevertsFC02() public {
        // Original beacon still points to implV1, but the execution proxy was repointed to
        // alternateBeacon (pointing to implV2). Explicit proxy binding catches this drift!
        beaconProxy.setBeacon(address(alternateBeacon));

        HpmPostConditionGuard.CodehashCheck[] memory emptyC =
            new HpmPostConditionGuard.CodehashCheck[](0);
        HpmPostConditionGuard.BeaconCodehashCheck[] memory beaconChecks =
            new HpmPostConditionGuard.BeaconCodehashCheck[](1);
        beaconChecks[0] = _validBeaconCheck();
        HpmPostConditionGuard.DiamondFacetCheck[] memory emptyD =
            new HpmPostConditionGuard.DiamondFacetCheck[](0);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.BeaconProxyMismatch.selector,
                address(beaconProxy),
                address(beacon),
                address(alternateBeacon)
            )
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);
    }

    function testBeaconProxyWithoutVerifiableLookupRevertsFailClosed() public {
        HpmPostConditionGuard.CodehashCheck[] memory emptyC =
            new HpmPostConditionGuard.CodehashCheck[](0);
        HpmPostConditionGuard.BeaconCodehashCheck[] memory beaconChecks =
            new HpmPostConditionGuard.BeaconCodehashCheck[](1);
        HpmPostConditionGuard.DiamondFacetCheck[] memory emptyD =
            new HpmPostConditionGuard.DiamondFacetCheck[](0);

        // 1. Opaque proxy (no beacon() getter) reverts fail-closed.
        beaconChecks[0] = HpmPostConditionGuard.BeaconCodehashCheck({
            proxy: address(opaqueBeaconProxy),
            expectedProxyHash: address(opaqueBeaconProxy).codehash,
            beaconLookupSelector: IBeaconProxyView.beacon.selector,
            expectedBeacon: address(beacon),
            expectedBeaconHash: address(beacon).codehash,
            expectedImplHash: address(implV1).codehash
        });
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.BeaconProxyBindingUnverifiable.selector,
                address(opaqueBeaconProxy),
                IBeaconProxyView.beacon.selector
            )
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);

        // 2. Zero selector reverts fail-closed.
        beaconChecks[0] = _validBeaconCheck();
        beaconChecks[0].beaconLookupSelector = bytes4(0);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.BeaconProxyBindingUnverifiable.selector,
                address(beaconProxy),
                bytes4(0)
            )
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);

        // 3. Proxy fallback returning empty bytes reverts fail-closed.
        beaconChecks[0] = HpmPostConditionGuard.BeaconCodehashCheck({
            proxy: address(emptyReturnProxy),
            expectedProxyHash: address(emptyReturnProxy).codehash,
            beaconLookupSelector: IBeaconProxyView.beacon.selector,
            expectedBeacon: address(beacon),
            expectedBeaconHash: address(beacon).codehash,
            expectedImplHash: address(implV1).codehash
        });
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.BeaconProxyBindingUnverifiable.selector,
                address(emptyReturnProxy),
                IBeaconProxyView.beacon.selector
            )
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);

        // 4. Proxy returning dirty upper 96 bits reverts fail-closed.
        beaconChecks[0] = HpmPostConditionGuard.BeaconCodehashCheck({
            proxy: address(dirtyWordProxy),
            expectedProxyHash: address(dirtyWordProxy).codehash,
            beaconLookupSelector: IBeaconProxyView.beacon.selector,
            expectedBeacon: address(beacon),
            expectedBeaconHash: address(beacon).codehash,
            expectedImplHash: address(implV1).codehash
        });
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.BeaconProxyBindingUnverifiable.selector,
                address(dirtyWordProxy),
                IBeaconProxyView.beacon.selector
            )
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);

        // 5. Proxy returning address(0) reverts fail-closed.
        beaconProxy.setBeacon(address(0));
        beaconChecks[0] = _validBeaconCheck();
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.BeaconProxyBindingUnverifiable.selector,
                address(beaconProxy),
                IBeaconProxyView.beacon.selector
            )
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);
    }

    function testBeaconRevertsOnEmptyRuntimeAndEmptyExpectedCodehashes() public {
        HEVM.deal(ALICE, 1 ether);

        HpmPostConditionGuard.CodehashCheck[] memory emptyC =
            new HpmPostConditionGuard.CodehashCheck[](0);
        HpmPostConditionGuard.BeaconCodehashCheck[] memory beaconChecks =
            new HpmPostConditionGuard.BeaconCodehashCheck[](1);
        HpmPostConditionGuard.DiamondFacetCheck[] memory emptyD =
            new HpmPostConditionGuard.DiamondFacetCheck[](0);

        // Empty expected hashes rejected across proxy, beacon, and impl slots.
        beaconChecks[0] = _validBeaconCheck();
        beaconChecks[0].expectedProxyHash = EMPTY_CODEHASH;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.InvalidExpectedCodehash.selector, address(beaconProxy)
            )
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);

        beaconChecks[0] = _validBeaconCheck();
        beaconChecks[0].expectedBeaconHash = EMPTY_CODEHASH;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.InvalidExpectedCodehash.selector, address(beacon)
            )
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);

        beaconChecks[0] = _validBeaconCheck();
        beaconChecks[0].expectedImplHash = EMPTY_CODEHASH;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.InvalidExpectedCodehash.selector, address(beacon)
            )
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);

        // EOA proxy rejected with EmptyContractCode.
        beaconChecks[0] = _validBeaconCheck();
        beaconChecks[0].proxy = ALICE;
        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, ALICE)
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);

        // Beacon upgraded to funded EOA (codehash == keccak256("")) rejected with EmptyContractCode.
        beacon.upgradeTo(ALICE);
        beaconChecks[0] = _validBeaconCheck();
        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, ALICE)
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);

        // Beacon upgraded to address(0) rejected with EmptyContractCode.
        beacon.upgradeTo(address(0));
        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, address(0))
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);
    }

    function testBeaconRevertsOnProxyOrBeaconCodehashDrift() public {
        HpmPostConditionGuard.CodehashCheck[] memory emptyC =
            new HpmPostConditionGuard.CodehashCheck[](0);
        HpmPostConditionGuard.BeaconCodehashCheck[] memory beaconChecks =
            new HpmPostConditionGuard.BeaconCodehashCheck[](1);
        HpmPostConditionGuard.DiamondFacetCheck[] memory emptyD =
            new HpmPostConditionGuard.DiamondFacetCheck[](0);

        beaconChecks[0] = _validBeaconCheck();
        beaconChecks[0].expectedProxyHash = address(implV2).codehash;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.CodehashMismatch.selector,
                address(beaconProxy),
                address(implV2).codehash,
                address(beaconProxy).codehash
            )
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);

        beaconChecks[0] = _validBeaconCheck();
        beaconChecks[0].expectedBeaconHash = address(implV2).codehash;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.CodehashMismatch.selector,
                address(beacon),
                address(implV2).codehash,
                address(beacon).codehash
            )
        );
        guard.assertCodehashes(emptyC, beaconChecks, emptyD);
    }

    function testDiamondFacetSwapBetweenQuoteAndInclusionRevertsFC02() public {
        bytes32 pinnedHash = address(implV1).codehash;
        diamond.setFacet(SWAP_SELECTOR, address(implV2));

        HpmPostConditionGuard.CodehashCheck[] memory emptyC =
            new HpmPostConditionGuard.CodehashCheck[](0);
        HpmPostConditionGuard.BeaconCodehashCheck[] memory emptyB =
            new HpmPostConditionGuard.BeaconCodehashCheck[](0);
        HpmPostConditionGuard.DiamondFacetCheck[] memory diamondChecks =
            new HpmPostConditionGuard.DiamondFacetCheck[](1);
        diamondChecks[0] = HpmPostConditionGuard.DiamondFacetCheck({
            diamond: address(diamond), selector: SWAP_SELECTOR, expectedFacetHash: pinnedHash
        });

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.DiamondFacetCodehashMismatch.selector,
                address(diamond),
                SWAP_SELECTOR,
                address(implV2),
                pinnedHash,
                address(implV2).codehash
            )
        );
        guard.assertCodehashes(emptyC, emptyB, diamondChecks);
    }

    function testDiamondFacetRevertsOnEmptyExpectedHashAndEmptyRuntime() public {
        HEVM.deal(ALICE, 1 ether);

        HpmPostConditionGuard.CodehashCheck[] memory emptyC =
            new HpmPostConditionGuard.CodehashCheck[](0);
        HpmPostConditionGuard.BeaconCodehashCheck[] memory emptyB =
            new HpmPostConditionGuard.BeaconCodehashCheck[](0);
        HpmPostConditionGuard.DiamondFacetCheck[] memory diamondChecks =
            new HpmPostConditionGuard.DiamondFacetCheck[](1);

        // 1. EMPTY_CODEHASH expected hash rejected.
        diamondChecks[0] = HpmPostConditionGuard.DiamondFacetCheck({
            diamond: address(diamond), selector: SWAP_SELECTOR, expectedFacetHash: EMPTY_CODEHASH
        });
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.InvalidExpectedCodehash.selector, address(diamond)
            )
        );
        guard.assertCodehashes(emptyC, emptyB, diamondChecks);

        // 2. Diamond address itself is an EOA -> EmptyContractCode.
        diamondChecks[0] = HpmPostConditionGuard.DiamondFacetCheck({
            diamond: ALICE, selector: SWAP_SELECTOR, expectedFacetHash: address(implV1).codehash
        });
        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, ALICE)
        );
        guard.assertCodehashes(emptyC, emptyB, diamondChecks);

        // 3. Facet resolved to funded EOA -> EmptyContractCode.
        diamond.setFacet(SWAP_SELECTOR, ALICE);
        diamondChecks[0] = HpmPostConditionGuard.DiamondFacetCheck({
            diamond: address(diamond),
            selector: SWAP_SELECTOR,
            expectedFacetHash: address(implV1).codehash
        });
        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, ALICE)
        );
        guard.assertCodehashes(emptyC, emptyB, diamondChecks);

        // 4. Unregistered selector returning address(0) -> EmptyContractCode.
        diamond.setFacet(SWAP_SELECTOR, address(0));
        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, address(0))
        );
        guard.assertCodehashes(emptyC, emptyB, diamondChecks);
    }

    // -------------------------------------------------------------------------
    // 3. Balance Reader & Minimum Output Balance Floors (FC-10)
    // -------------------------------------------------------------------------

    function testReadBalanceNativeAndErc20() public {
        HEVM.deal(ALICE, 7 ether);
        tokenOut.setBalance(ALICE, 123_456);
        _assertEq(guard.readBalance(address(0), ALICE), 7 ether);
        _assertEq(guard.readBalance(address(tokenOut), ALICE), 123_456);
    }

    function testFuzzBalanceFloorErc20(uint256 actualBal, uint256 minPostBal) public {
        tokenOut.setBalance(ALICE, actualBal);

        HpmPostConditionGuard.BalanceFloorCheck[] memory floors =
            new HpmPostConditionGuard.BalanceFloorCheck[](1);
        floors[0] = HpmPostConditionGuard.BalanceFloorCheck({
            token: address(tokenOut), account: ALICE, minPostBal: minPostBal
        });

        if (actualBal < minPostBal) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuard.MinBalanceNotMet.selector,
                    address(tokenOut),
                    ALICE,
                    minPostBal,
                    actualBal
                )
            );
            guard.assertBalanceFloors(floors);
        } else {
            guard.assertBalanceFloors(floors);
        }
    }

    function testFuzzBalanceFloorNativeEth(uint96 actualEth, uint96 minEth) public {
        HEVM.deal(ALICE, uint256(actualEth));

        HpmPostConditionGuard.BalanceFloorCheck[] memory floors =
            new HpmPostConditionGuard.BalanceFloorCheck[](1);
        floors[0] = HpmPostConditionGuard.BalanceFloorCheck({
            token: address(0), account: ALICE, minPostBal: uint256(minEth)
        });

        if (actualEth < minEth) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuard.MinBalanceNotMet.selector,
                    address(0),
                    ALICE,
                    uint256(minEth),
                    uint256(actualEth)
                )
            );
            guard.assertBalanceFloors(floors);
        } else {
            guard.assertBalanceFloors(floors);
        }
    }

    // -------------------------------------------------------------------------
    // 4. Maximum Spend Caps (FC-10)
    // -------------------------------------------------------------------------

    function testFuzzMaxSpendCap(uint256 preBal, uint256 postBal, uint256 maxSpend) public {
        tokenIn.setBalance(ALICE, postBal);

        HpmPostConditionGuard.MaxSpendCheck[] memory spends =
            new HpmPostConditionGuard.MaxSpendCheck[](1);
        spends[0] = HpmPostConditionGuard.MaxSpendCheck({
            token: address(tokenIn), account: ALICE, preBalance: preBal, maxSpend: maxSpend
        });

        if (postBal < preBal && preBal - postBal > maxSpend) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuard.MaxSpendExceeded.selector,
                    address(tokenIn),
                    ALICE,
                    maxSpend,
                    preBal - postBal
                )
            );
            guard.assertMaxSpends(spends);
        } else {
            guard.assertMaxSpends(spends);
        }
    }

    // -------------------------------------------------------------------------
    // 5. ERC-20 & Native Balance Deltas (Overflow-Free Full uint256 Domain)
    // -------------------------------------------------------------------------

    function testBalanceDeltaRejectsContradictoryBounds() public {
        tokenOut.setBalance(ALICE, 100);
        HpmPostConditionGuard.BalanceDeltaCheck[] memory deltas =
            new HpmPostConditionGuard.BalanceDeltaCheck[](1);
        deltas[0] = HpmPostConditionGuard.BalanceDeltaCheck({
            token: address(tokenOut),
            account: ALICE,
            preBalance: 100,
            minIncrease: 10,
            maxDecrease: 5
        });

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.InvalidDeltaBounds.selector, address(tokenOut), ALICE, 10, 5
            )
        );
        guard.assertBalanceDeltas(deltas);
    }

    function testBalanceDeltaCatchesHiddenTransferTaxDrift() public {
        // Simulate a 5% fee-on-transfer token where nominal 10_000 delivers only 9_500.
        tokenOut.setBalance(ROUTER, 10_000);
        uint256 preBal = guard.readBalance(address(tokenOut), ALICE);
        tokenOut.transferWithTax(ROUTER, ALICE, 10_000, 500);

        HpmPostConditionGuard.BalanceDeltaCheck[] memory deltas =
            new HpmPostConditionGuard.BalanceDeltaCheck[](1);
        deltas[0] = HpmPostConditionGuard.BalanceDeltaCheck({
            token: address(tokenOut),
            account: ALICE,
            preBalance: preBal,
            minIncrease: 9900,
            maxDecrease: 0
        });

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.MinDeltaNotMet.selector, address(tokenOut), ALICE, 9900, 9500
            )
        );
        guard.assertBalanceDeltas(deltas);
    }

    function testFuzzBalanceDeltaGain(uint256 preBal, uint256 postBal, uint256 minIncrease) public {
        tokenOut.setBalance(ALICE, postBal);

        HpmPostConditionGuard.BalanceDeltaCheck[] memory deltas =
            new HpmPostConditionGuard.BalanceDeltaCheck[](1);
        deltas[0] = HpmPostConditionGuard.BalanceDeltaCheck({
            token: address(tokenOut),
            account: ALICE,
            preBalance: preBal,
            minIncrease: minIncrease,
            maxDecrease: 0
        });

        if (postBal < preBal) {
            if (minIncrease > 0) {
                HEVM.expectRevert(
                    abi.encodeWithSelector(
                        HpmPostConditionGuard.BalanceDecreasedWhenGainRequired.selector,
                        address(tokenOut),
                        ALICE,
                        preBal,
                        postBal,
                        minIncrease
                    )
                );
            } else {
                HEVM.expectRevert(
                    abi.encodeWithSelector(
                        HpmPostConditionGuard.MaxSpendExceeded.selector,
                        address(tokenOut),
                        ALICE,
                        0,
                        preBal - postBal
                    )
                );
            }
            guard.assertBalanceDeltas(deltas);
        } else if (postBal - preBal < minIncrease) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuard.MinDeltaNotMet.selector,
                    address(tokenOut),
                    ALICE,
                    minIncrease,
                    postBal - preBal
                )
            );
            guard.assertBalanceDeltas(deltas);
        } else {
            guard.assertBalanceDeltas(deltas);
        }
    }

    function testFuzzBalanceDeltaSpend(uint256 preBal, uint256 postBal, uint256 maxDecrease)
        public
    {
        tokenIn.setBalance(ALICE, postBal);

        HpmPostConditionGuard.BalanceDeltaCheck[] memory deltas =
            new HpmPostConditionGuard.BalanceDeltaCheck[](1);
        deltas[0] = HpmPostConditionGuard.BalanceDeltaCheck({
            token: address(tokenIn),
            account: ALICE,
            preBalance: preBal,
            minIncrease: 0,
            maxDecrease: maxDecrease
        });

        if (postBal < preBal && preBal - postBal > maxDecrease) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuard.MaxSpendExceeded.selector,
                    address(tokenIn),
                    ALICE,
                    maxDecrease,
                    preBal - postBal
                )
            );
            guard.assertBalanceDeltas(deltas);
        } else {
            guard.assertBalanceDeltas(deltas);
        }
    }

    // -------------------------------------------------------------------------
    // 6. Zero Residual Allowance Enforcement (TM-15)
    // -------------------------------------------------------------------------

    function testFuzzZeroAllowanceCheck(uint256 remainingAllowance) public {
        tokenIn.setAllowance(ALICE, ROUTER, remainingAllowance);

        HpmPostConditionGuard.ZeroAllowanceCheck[] memory checks =
            new HpmPostConditionGuard.ZeroAllowanceCheck[](1);
        checks[0] = HpmPostConditionGuard.ZeroAllowanceCheck({
            token: address(tokenIn), owner: ALICE, spender: ROUTER
        });

        if (remainingAllowance != 0) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuard.ResidualAllowanceNonZero.selector,
                    address(tokenIn),
                    ALICE,
                    ROUTER,
                    remainingAllowance
                )
            );
            guard.assertZeroAllowances(checks);
        } else {
            guard.assertZeroAllowances(checks);
        }
    }

    // -------------------------------------------------------------------------
    // 7. Lending Health Factor & Debt Invariants (FC-10)
    // -------------------------------------------------------------------------

    function testFuzzAaveHealthAndDebtInvariants(
        uint256 actualDebt,
        uint256 actualHf,
        uint256 maxDebt,
        uint256 minHf
    ) public {
        aavePool.setUserAccountData(ALICE, 100_000e8, actualDebt, actualHf);

        HpmPostConditionGuard.AaveHealthCheck[] memory aaveChecks =
            new HpmPostConditionGuard.AaveHealthCheck[](1);
        aaveChecks[0] = HpmPostConditionGuard.AaveHealthCheck({
            pool: address(aavePool),
            account: ALICE,
            minHealthFactor: minHf,
            maxTotalDebtBase: maxDebt
        });
        HpmPostConditionGuard.CompoundLiquidityCheck[] memory emptyComp =
            new HpmPostConditionGuard.CompoundLiquidityCheck[](0);
        HpmPostConditionGuard.DebtTokenCapCheck[] memory emptyDebt =
            new HpmPostConditionGuard.DebtTokenCapCheck[](0);

        if (actualHf < minHf) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuard.HealthFactorTooLow.selector,
                    address(aavePool),
                    ALICE,
                    minHf,
                    actualHf
                )
            );
            guard.assertLendingInvariants(aaveChecks, emptyComp, emptyDebt);
        } else if (actualDebt > maxDebt) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuard.MaxDebtExceeded.selector,
                    address(aavePool),
                    ALICE,
                    maxDebt,
                    actualDebt
                )
            );
            guard.assertLendingInvariants(aaveChecks, emptyComp, emptyDebt);
        } else {
            guard.assertLendingInvariants(aaveChecks, emptyComp, emptyDebt);
        }
    }

    function testFuzzCompoundLiquidityInvariants(
        uint8 errCode,
        uint256 actualLiq,
        uint256 actualShortfall,
        uint256 minLiq,
        uint256 maxShortfall
    ) public {
        comptroller.setLiquidity(ALICE, uint256(errCode), actualLiq, actualShortfall);

        HpmPostConditionGuard.AaveHealthCheck[] memory emptyAave =
            new HpmPostConditionGuard.AaveHealthCheck[](0);
        HpmPostConditionGuard.CompoundLiquidityCheck[] memory compChecks =
            new HpmPostConditionGuard.CompoundLiquidityCheck[](1);
        compChecks[0] = HpmPostConditionGuard.CompoundLiquidityCheck({
            comptroller: address(comptroller),
            account: ALICE,
            minLiquidity: minLiq,
            maxShortfall: maxShortfall
        });
        HpmPostConditionGuard.DebtTokenCapCheck[] memory emptyDebt =
            new HpmPostConditionGuard.DebtTokenCapCheck[](0);

        if (errCode != 0) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuard.ComptrollerLiquidityError.selector,
                    address(comptroller),
                    ALICE,
                    uint256(errCode)
                )
            );
            guard.assertLendingInvariants(emptyAave, compChecks, emptyDebt);
        } else if (actualShortfall > maxShortfall) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuard.AccountShortfallExceeded.selector,
                    address(comptroller),
                    ALICE,
                    maxShortfall,
                    actualShortfall
                )
            );
            guard.assertLendingInvariants(emptyAave, compChecks, emptyDebt);
        } else if (actualLiq < minLiq) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuard.MinLiquidityNotMet.selector,
                    address(comptroller),
                    ALICE,
                    minLiq,
                    actualLiq
                )
            );
            guard.assertLendingInvariants(emptyAave, compChecks, emptyDebt);
        } else {
            guard.assertLendingInvariants(emptyAave, compChecks, emptyDebt);
        }
    }

    function testFuzzDebtTokenCap(uint256 actualDebt, uint256 maxDebt) public {
        debtToken.setBalance(ALICE, actualDebt);

        HpmPostConditionGuard.AaveHealthCheck[] memory emptyAave =
            new HpmPostConditionGuard.AaveHealthCheck[](0);
        HpmPostConditionGuard.CompoundLiquidityCheck[] memory emptyComp =
            new HpmPostConditionGuard.CompoundLiquidityCheck[](0);
        HpmPostConditionGuard.DebtTokenCapCheck[] memory debtCaps =
            new HpmPostConditionGuard.DebtTokenCapCheck[](1);
        debtCaps[0] = HpmPostConditionGuard.DebtTokenCapCheck({
            debtToken: address(debtToken), account: ALICE, maxDebtBalance: maxDebt
        });

        if (actualDebt > maxDebt) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuard.MaxDebtExceeded.selector,
                    address(debtToken),
                    ALICE,
                    maxDebt,
                    actualDebt
                )
            );
            guard.assertLendingInvariants(emptyAave, emptyComp, debtCaps);
        } else {
            guard.assertLendingInvariants(emptyAave, emptyComp, debtCaps);
        }
    }

    // -------------------------------------------------------------------------
    // 8. End-to-End Atomic PostConditionBundle (FC-02 + FC-10 + TM-15)
    // -------------------------------------------------------------------------

    function testAtomicBundlePassesWhenAllInvariantsHold() public {
        HEVM.deal(ALICE, 2 ether);
        tokenIn.setBalance(ALICE, 900e6);
        tokenOut.setBalance(ALICE, 1050e18);
        tokenIn.setAllowance(ALICE, ROUTER, 0);
        debtToken.setBalance(ALICE, 250e6);
        aavePool.setUserAccountData(ALICE, 50_000e8, 20_000e8, 1.85e18);
        comptroller.setLiquidity(ALICE, 0, 12_000e18, 0);

        HpmPostConditionGuard.PostConditionBundle memory b = _emptyBundle(block.timestamp + 120);

        b.codeChecks = new HpmPostConditionGuard.CodehashCheck[](1);
        b.codeChecks[0] =
            HpmPostConditionGuard.CodehashCheck(address(implV1), address(implV1).codehash);

        b.beaconChecks = new HpmPostConditionGuard.BeaconCodehashCheck[](1);
        b.beaconChecks[0] = _validBeaconCheck();

        b.diamondChecks = new HpmPostConditionGuard.DiamondFacetCheck[](1);
        b.diamondChecks[0] = HpmPostConditionGuard.DiamondFacetCheck(
            address(diamond), SWAP_SELECTOR, address(implV1).codehash
        );

        b.balanceFloors = new HpmPostConditionGuard.BalanceFloorCheck[](2);
        b.balanceFloors[0] = HpmPostConditionGuard.BalanceFloorCheck(address(0), ALICE, 1.5 ether);
        b.balanceFloors[1] =
            HpmPostConditionGuard.BalanceFloorCheck(address(tokenOut), ALICE, 1000e18);

        b.maxSpends = new HpmPostConditionGuard.MaxSpendCheck[](1);
        b.maxSpends[0] = HpmPostConditionGuard.MaxSpendCheck(address(tokenIn), ALICE, 1000e6, 100e6);

        b.balanceDeltas = new HpmPostConditionGuard.BalanceDeltaCheck[](1);
        b.balanceDeltas[0] =
            HpmPostConditionGuard.BalanceDeltaCheck(address(tokenOut), ALICE, 50e18, 1000e18, 0);

        b.zeroAllowances = new HpmPostConditionGuard.ZeroAllowanceCheck[](1);
        b.zeroAllowances[0] =
            HpmPostConditionGuard.ZeroAllowanceCheck(address(tokenIn), ALICE, ROUTER);

        b.aaveHealthChecks = new HpmPostConditionGuard.AaveHealthCheck[](1);
        b.aaveHealthChecks[0] =
            HpmPostConditionGuard.AaveHealthCheck(address(aavePool), ALICE, 1.5e18, 25_000e8);

        b.compoundLiquidityChecks = new HpmPostConditionGuard.CompoundLiquidityCheck[](1);
        b.compoundLiquidityChecks[0] =
            HpmPostConditionGuard.CompoundLiquidityCheck(address(comptroller), ALICE, 10_000e18, 0);

        b.debtTokenCaps = new HpmPostConditionGuard.DebtTokenCapCheck[](1);
        b.debtTokenCaps[0] =
            HpmPostConditionGuard.DebtTokenCapCheck(address(debtToken), ALICE, 300e6);

        guard.assertPostConditions(b);
    }

    function testAtomicBundleRevertsOnInclusionDriftFC10() public {
        // Simulator succeeded at block B with HF = 1.85e18; by inclusion block B+k
        // collateral dropped so HF = 1.20e18 (< 1.50e18 floor). Guard reverts atomically.
        tokenOut.setBalance(ALICE, 1050e18);
        aavePool.setUserAccountData(ALICE, 30_000e8, 20_000e8, 1.2e18);

        HpmPostConditionGuard.PostConditionBundle memory b = _emptyBundle(block.timestamp + 120);
        b.balanceFloors = new HpmPostConditionGuard.BalanceFloorCheck[](1);
        b.balanceFloors[0] =
            HpmPostConditionGuard.BalanceFloorCheck(address(tokenOut), ALICE, 1000e18);
        b.aaveHealthChecks = new HpmPostConditionGuard.AaveHealthCheck[](1);
        b.aaveHealthChecks[0] =
            HpmPostConditionGuard.AaveHealthCheck(address(aavePool), ALICE, 1.5e18, 25_000e8);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.HealthFactorTooLow.selector,
                address(aavePool),
                ALICE,
                1.5e18,
                1.2e18
            )
        );
        guard.assertPostConditions(b);
    }

    function testZeroAddressRejectedAcrossEntrypoints() public {
        HEVM.expectRevert(HpmPostConditionGuard.ZeroAddressNotAllowed.selector);
        guard.readBalance(address(tokenOut), address(0));

        HpmPostConditionGuard.ZeroAllowanceCheck[] memory alw =
            new HpmPostConditionGuard.ZeroAllowanceCheck[](1);
        alw[0] = HpmPostConditionGuard.ZeroAllowanceCheck(address(0), ALICE, ROUTER);
        HEVM.expectRevert(HpmPostConditionGuard.ZeroAddressNotAllowed.selector);
        guard.assertZeroAllowances(alw);
    }
}
