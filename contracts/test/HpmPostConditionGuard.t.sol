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

/// @notice A Safe running one `MultiSendCallOnly`-style batch: each inner call is a plain CALL
///         from this contract, in order, inside one transaction (DD-19).
contract MockSafe {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    receive() external payable {}

    /// @notice Runs `calls` in order and re-throws the revert data of the first that fails.
    function exec(Call[] calldata calls) external {
        uint256 len = calls.length;
        for (uint256 i = 0; i < len; ++i) {
            Call calldata c = calls[i];
            (bool ok, bytes memory ret) = c.target.call{value: c.value}(c.data);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(ret, 0x20), mload(ret))
                }
            }
        }
    }

    /// @notice Runs `calls` like `exec`, then STATICCALLs each probe in the same transaction and
    ///         reports its outcome instead of reverting.
    function execAndProbe(Call[] calldata calls, Call[] calldata probes)
        external
        returns (bool[] memory oks, bytes[] memory rets)
    {
        this.exec(calls);
        oks = new bool[](probes.length);
        rets = new bytes[](probes.length);
        for (uint256 i = 0; i < probes.length; ++i) {
            (oks[i], rets[i]) = probes[i].target.staticcall(probes[i].data);
        }
    }
}

/// @notice A protocol called inside a Safe batch that pulls the Safe's tokens and then re-takes
///         the guard snapshot for the Safe, trying to hide the pull (DD-19 overwrite attempt).
contract MockSnapshotOverwriter {
    function pullAndResnapshot(
        HpmPostConditionGuard guard,
        MockERC20 token,
        address victim,
        uint256 amount
    ) external {
        token.transferWithTax(victim, address(this), amount, 0);
        address[] memory tokens = new address[](1);
        tokens[0] = address(token);
        guard.snapshotBalances(victim, tokens);
    }

    /// @notice Checks the snapshot this contract took, keyed by this contract as the caller.
    function assertOwnSnapshotMaxSpend(
        HpmPostConditionGuard guard,
        address token,
        address account,
        uint256 maxSpend
    ) external view {
        HpmPostConditionGuard.SnapshotMaxSpendCheck[] memory checks =
            new HpmPostConditionGuard.SnapshotMaxSpendCheck[](1);
        checks[0] = HpmPostConditionGuard.SnapshotMaxSpendCheck({
            token: token, account: account, maxSpend: maxSpend
        });
        guard.assertSnapshotMaxSpends(checks);
    }
}

/// @title HpmPostConditionGuardSnapshotTest
/// @notice The transient batch-start balance snapshot (DD-19): `snapshotBalances` followed by the
///         snapshot-relative max-spend and balance-delta checks.
/// @dev Tests run isolated (`isolate = true`): every top-level call is its own transaction, so a
///      Safe batch is one `MockSafe.exec` call, exactly as a Safe's `execTransaction` is one
///      transaction, and a snapshot never survives into the next call.
contract HpmPostConditionGuardSnapshotTest {
    IHevm private constant HEVM = IHevm(address(uint160(uint256(keccak256("hevm cheat code")))));

    address private constant ROUTER = address(0xB0B0);
    address private constant DONOR = address(0xD0D0);
    address private constant NATIVE = address(0);
    bytes4 private constant SWAP_SELECTOR = bytes4(keccak256("swapExactTokenForToken(uint256)"));
    uint256 private constant MIN_HEALTH_FACTOR = 1.5e18;
    uint256 private constant MAX_AAVE_DEBT = 25_000e8;
    uint256 private constant MIN_LIQUIDITY = 10_000e18;
    uint256 private constant MAX_DEBT = 300e6;

    HpmPostConditionGuard private guard;
    MockERC20 private token;
    MockERC20 private otherToken;
    MockERC20 private debtToken;
    MockSnapshotOverwriter private overwriter;
    MockSafe private safe;
    MockImplementationV1 private implV1;
    MockImplementationV2 private implV2;
    MockBeacon private beacon;
    MockBeaconProxy private beaconProxy;
    MockDiamond private diamond;
    MockAavePool private aavePool;
    MockComptroller private comptroller;

    function setUp() public {
        HEVM.warp(1_700_000_000);
        guard = new HpmPostConditionGuard();
        token = new MockERC20();
        otherToken = new MockERC20();
        debtToken = new MockERC20();
        overwriter = new MockSnapshotOverwriter();
        safe = new MockSafe();
        (bool funded,) = address(safe).call{value: 10 ether}("");
        require(funded, "funding the Safe failed");
        // The protocol state the bundle's other sections read, every bound holding.
        implV1 = new MockImplementationV1();
        implV2 = new MockImplementationV2();
        beacon = new MockBeacon(address(implV1));
        beaconProxy = new MockBeaconProxy(address(beacon));
        diamond = new MockDiamond();
        diamond.setFacet(SWAP_SELECTOR, address(implV1));
        aavePool = new MockAavePool();
        aavePool.setUserAccountData(address(safe), 50_000e8, 20_000e8, 1.85e18);
        comptroller = new MockComptroller();
        comptroller.setLiquidity(address(safe), 0, 12_000e18, 0);
        debtToken.setBalance(address(safe), 250e6);
    }

    // -------------------------------------------------------------------------
    // Batch builders
    // -------------------------------------------------------------------------

    function _tokens(address a) internal pure returns (address[] memory list) {
        list = new address[](1);
        list[0] = a;
    }

    function _call(address target, bytes memory data) internal pure returns (MockSafe.Call memory) {
        return MockSafe.Call({target: target, value: 0, data: data});
    }

    function _snapshotOf(address[] memory tokens) internal view returns (MockSafe.Call memory) {
        return _call(
            address(guard),
            abi.encodeCall(HpmPostConditionGuard.snapshotBalances, (address(safe), tokens))
        );
    }

    function _snapshot(address t) internal view returns (MockSafe.Call memory) {
        return _snapshotOf(_tokens(t));
    }

    function _setBalance(MockERC20 t, address account, uint256 amount)
        internal
        pure
        returns (MockSafe.Call memory)
    {
        return _call(address(t), abi.encodeCall(MockERC20.setBalance, (account, amount)));
    }

    function _move(MockERC20 t, address from, address to, uint256 amount)
        internal
        pure
        returns (MockSafe.Call memory)
    {
        return _call(address(t), abi.encodeCall(MockERC20.transferWithTax, (from, to, amount, 0)));
    }

    function _maxSpends(address t, uint256 maxSpend)
        internal
        view
        returns (HpmPostConditionGuard.SnapshotMaxSpendCheck[] memory checks)
    {
        checks = new HpmPostConditionGuard.SnapshotMaxSpendCheck[](1);
        checks[0] = HpmPostConditionGuard.SnapshotMaxSpendCheck({
            token: t, account: address(safe), maxSpend: maxSpend
        });
    }

    function _deltas(address t, uint256 minIncrease, uint256 maxDecrease)
        internal
        view
        returns (HpmPostConditionGuard.SnapshotBalanceDeltaCheck[] memory checks)
    {
        checks = new HpmPostConditionGuard.SnapshotBalanceDeltaCheck[](1);
        checks[0] = HpmPostConditionGuard.SnapshotBalanceDeltaCheck({
            token: t, account: address(safe), minIncrease: minIncrease, maxDecrease: maxDecrease
        });
    }

    function _assertMaxSpend(address t, uint256 maxSpend)
        internal
        view
        returns (MockSafe.Call memory)
    {
        return _call(
            address(guard),
            abi.encodeCall(HpmPostConditionGuard.assertSnapshotMaxSpends, (_maxSpends(t, maxSpend)))
        );
    }

    function _assertDelta(address t, uint256 minIncrease, uint256 maxDecrease)
        internal
        view
        returns (MockSafe.Call memory)
    {
        return _call(
            address(guard),
            abi.encodeCall(
                HpmPostConditionGuard.assertSnapshotBalanceDeltas,
                (_deltas(t, minIncrease, maxDecrease))
            )
        );
    }

    function _batch(MockSafe.Call memory a, MockSafe.Call memory b)
        internal
        pure
        returns (MockSafe.Call[] memory calls)
    {
        calls = new MockSafe.Call[](2);
        calls[0] = a;
        calls[1] = b;
    }

    function _batch(MockSafe.Call memory a, MockSafe.Call memory b, MockSafe.Call memory c)
        internal
        pure
        returns (MockSafe.Call[] memory calls)
    {
        calls = new MockSafe.Call[](3);
        calls[0] = a;
        calls[1] = b;
        calls[2] = c;
    }

    /// @dev Runs `calls` as one batch, then reports whether `probe` held in the same transaction.
    function _holdsAfter(MockSafe.Call[] memory calls, MockSafe.Call memory probe)
        internal
        returns (bool)
    {
        MockSafe.Call[] memory probes = new MockSafe.Call[](1);
        probes[0] = probe;
        (bool[] memory oks,) = safe.execAndProbe(calls, probes);
        return oks[0];
    }

    // -------------------------------------------------------------------------
    // 1. Edges of the snapshot-relative checks
    // -------------------------------------------------------------------------

    function testSnapshotMaxSpendPassesAtTheCap() public {
        token.setBalance(address(safe), 1000);
        safe.exec(
            _batch(
                _snapshot(address(token)),
                _move(token, address(safe), ROUTER, 100),
                _assertMaxSpend(address(token), 100)
            )
        );
    }

    function testSnapshotMaxSpendRevertsOneAboveTheCap() public {
        token.setBalance(address(safe), 1000);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.MaxSpendExceeded.selector,
                address(token),
                address(safe),
                99,
                100
            )
        );
        safe.exec(
            _batch(
                _snapshot(address(token)),
                _move(token, address(safe), ROUTER, 100),
                _assertMaxSpend(address(token), 99)
            )
        );
    }

    function testSnapshotMaxSpendAllowsAnyGain() public {
        token.setBalance(address(safe), 10);
        safe.exec(
            _batch(
                _snapshot(address(token)),
                _setBalance(token, address(safe), 1_000_000),
                _assertMaxSpend(address(token), 0)
            )
        );
    }

    function testSnapshotBalanceDeltaGainPassesAtTheMinimum() public {
        token.setBalance(ROUTER, 500);
        safe.exec(
            _batch(
                _snapshot(address(token)),
                _move(token, ROUTER, address(safe), 500),
                _assertDelta(address(token), 500, 0)
            )
        );
    }

    function testSnapshotBalanceDeltaGainRevertsOneBelowTheMinimum() public {
        token.setBalance(ROUTER, 500);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.MinDeltaNotMet.selector,
                address(token),
                address(safe),
                501,
                500
            )
        );
        safe.exec(
            _batch(
                _snapshot(address(token)),
                _move(token, ROUTER, address(safe), 500),
                _assertDelta(address(token), 501, 0)
            )
        );
    }

    function testSnapshotBalanceDeltaSpendPassesAtTheCap() public {
        token.setBalance(address(safe), 1000);
        safe.exec(
            _batch(
                _snapshot(address(token)),
                _move(token, address(safe), ROUTER, 250),
                _assertDelta(address(token), 0, 250)
            )
        );
    }

    function testSnapshotBalanceDeltaSpendRevertsOneAboveTheCap() public {
        token.setBalance(address(safe), 1000);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.MaxSpendExceeded.selector,
                address(token),
                address(safe),
                249,
                250
            )
        );
        safe.exec(
            _batch(
                _snapshot(address(token)),
                _move(token, address(safe), ROUTER, 250),
                _assertDelta(address(token), 0, 249)
            )
        );
    }

    function testSnapshotBalanceDeltaRevertsWhenAGainTurnsIntoALoss() public {
        token.setBalance(address(safe), 1000);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.BalanceDecreasedWhenGainRequired.selector,
                address(token),
                address(safe),
                1000,
                999,
                1
            )
        );
        safe.exec(
            _batch(
                _snapshot(address(token)),
                _move(token, address(safe), ROUTER, 1),
                _assertDelta(address(token), 1, 0)
            )
        );
    }

    function testSnapshotBalanceDeltaRejectsContradictoryBounds() public {
        token.setBalance(address(safe), 100);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.InvalidDeltaBounds.selector,
                address(token),
                address(safe),
                10,
                5
            )
        );
        safe.exec(_batch(_snapshot(address(token)), _assertDelta(address(token), 10, 5)));
    }

    function testSnapshotOfNativeBalanceBoundsTheBatchSpend() public {
        MockSafe.Call memory pay = MockSafe.Call({target: ROUTER, value: 1 ether, data: ""});
        safe.exec(_batch(_snapshot(NATIVE), pay, _assertMaxSpend(NATIVE, 1 ether)));
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.MaxSpendExceeded.selector,
                NATIVE,
                address(safe),
                1 ether - 1,
                1 ether
            )
        );
        safe.exec(_batch(_snapshot(NATIVE), pay, _assertMaxSpend(NATIVE, 1 ether - 1)));
    }

    function testSnapshotOfAZeroBalanceIsATakenSnapshot() public {
        safe.exec(
            _batch(
                _snapshot(address(token)),
                _setBalance(token, address(safe), 7),
                _assertDelta(address(token), 7, 0)
            )
        );
    }

    function testSnapshotCoversEveryListedToken() public {
        token.setBalance(address(safe), 100);
        otherToken.setBalance(address(safe), 200);
        address[] memory all = new address[](3);
        all[0] = address(token);
        all[1] = address(otherToken);
        all[2] = NATIVE;
        MockSafe.Call[] memory calls = new MockSafe.Call[](6);
        calls[0] = _snapshotOf(all);
        calls[1] = _setBalance(token, address(safe), 90);
        calls[2] = _setBalance(otherToken, address(safe), 230);
        calls[3] = _assertMaxSpend(address(token), 10);
        calls[4] = _assertDelta(address(otherToken), 30, 0);
        calls[5] = _assertMaxSpend(NATIVE, 0);
        safe.exec(calls);
    }

    // -------------------------------------------------------------------------
    // 2. Equivalence with the calldata pre-balance checks (every existing rule kept)
    // -------------------------------------------------------------------------

    function _compare(
        MockSafe.Call[] memory calls,
        MockSafe.Call memory plain,
        MockSafe.Call memory snap
    ) internal returns (bool okSnap) {
        MockSafe.Call[] memory probes = new MockSafe.Call[](2);
        probes[0] = plain;
        probes[1] = snap;
        (bool[] memory oks, bytes[] memory rets) = safe.execAndProbe(calls, probes);
        require(oks[0] == oks[1], "snapshot verdict differs from the calldata check");
        require(keccak256(rets[0]) == keccak256(rets[1]), "snapshot error differs");
        return oks[1];
    }

    function testFuzzSnapshotMaxSpendMatchesTheCalldataCheck(
        uint256 snapBal,
        uint256 postBal,
        uint256 maxSpend
    ) public {
        HEVM.assume(snapBal != type(uint256).max);
        token.setBalance(address(safe), snapBal);
        HpmPostConditionGuard.MaxSpendCheck[] memory plain =
            new HpmPostConditionGuard.MaxSpendCheck[](1);
        plain[0] = HpmPostConditionGuard.MaxSpendCheck({
            token: address(token), account: address(safe), preBalance: snapBal, maxSpend: maxSpend
        });

        bool held = _compare(
            _batch(_snapshot(address(token)), _setBalance(token, address(safe), postBal)),
            _call(address(guard), abi.encodeCall(HpmPostConditionGuard.assertMaxSpends, (plain))),
            _assertMaxSpend(address(token), maxSpend)
        );
        require(held == (postBal >= snapBal || snapBal - postBal <= maxSpend), "wrong verdict");
    }

    /// @dev `shape` picks a gain bound, a spend bound or (contradictory) both, so each rule of
    ///      `BalanceDeltaCheck` is reached about a third of the time.
    function testFuzzSnapshotBalanceDeltaMatchesTheCalldataCheck(
        uint256 snapBal,
        uint256 postBal,
        uint256 minIncrease,
        uint256 maxDecrease,
        uint8 shape
    ) public {
        HEVM.assume(snapBal != type(uint256).max);
        if (shape % 3 == 0) {
            maxDecrease = 0;
        } else if (shape % 3 == 1) {
            minIncrease = 0;
        }
        token.setBalance(address(safe), snapBal);
        HpmPostConditionGuard.BalanceDeltaCheck[] memory plain =
            new HpmPostConditionGuard.BalanceDeltaCheck[](1);
        plain[0] = HpmPostConditionGuard.BalanceDeltaCheck({
            token: address(token),
            account: address(safe),
            preBalance: snapBal,
            minIncrease: minIncrease,
            maxDecrease: maxDecrease
        });

        _compare(
            _batch(_snapshot(address(token)), _setBalance(token, address(safe), postBal)),
            _call(
                address(guard), abi.encodeCall(HpmPostConditionGuard.assertBalanceDeltas, (plain))
            ),
            _assertDelta(address(token), minIncrease, maxDecrease)
        );
    }

    // -------------------------------------------------------------------------
    // 3. Balance moves between plan and inclusion neither loosen nor tighten a bound
    // -------------------------------------------------------------------------

    /// @dev The plan observed `planBal`; an inflow (accrual, airdrop, donation) lands before the
    ///      batch; the batch's own trade then yields `output`. Against the plan-time pre-balance
    ///      the inflow counts as output; against the batch's snapshot it does not.
    function testFuzzSnapshotDeltaIgnoresAnInflowBeforeTheBatch(
        uint64 planBal,
        uint64 inflow,
        uint64 output,
        uint64 minIncrease
    ) public {
        token.setBalance(address(safe), planBal);
        token.setBalance(DONOR, inflow);
        token.transferWithTax(DONOR, address(safe), inflow, 0);
        token.setBalance(ROUTER, output);

        HpmPostConditionGuard.BalanceDeltaCheck[] memory planTime =
            new HpmPostConditionGuard.BalanceDeltaCheck[](1);
        planTime[0] = HpmPostConditionGuard.BalanceDeltaCheck({
            token: address(token),
            account: address(safe),
            preBalance: planBal,
            minIncrease: minIncrease,
            maxDecrease: 0
        });
        MockSafe.Call[] memory probes = new MockSafe.Call[](2);
        probes[0] = _assertDelta(address(token), minIncrease, 0);
        probes[1] = _call(
            address(guard), abi.encodeCall(HpmPostConditionGuard.assertBalanceDeltas, (planTime))
        );
        (bool[] memory oks,) = safe.execAndProbe(
            _batch(_snapshot(address(token)), _move(token, ROUTER, address(safe), output)), probes
        );

        require(oks[0] == (output >= minIncrease), "the inflow moved the snapshot bound");
        require(
            oks[1] == (uint256(inflow) + uint256(output) >= minIncrease),
            "the plan-time bound counts the inflow as output"
        );
    }

    /// @dev Inflows and outflows before the batch would loosen or tighten a plan-time max spend;
    ///      the snapshot-relative one depends only on what the batch itself spends.
    function testFuzzSnapshotMaxSpendIgnoresBalanceMovesBeforeTheBatch(
        uint64 planBal,
        uint64 inflow,
        uint64 outflow,
        uint64 spend,
        uint64 maxSpend
    ) public {
        uint256 startBal = uint256(planBal) + uint256(inflow);
        HEVM.assume(outflow <= startBal);
        startBal -= outflow;
        HEVM.assume(spend <= startBal);
        token.setBalance(address(safe), startBal);

        bool held = _holdsAfter(
            _batch(_snapshot(address(token)), _move(token, address(safe), ROUTER, spend)),
            _assertMaxSpend(address(token), maxSpend)
        );
        require(held == (spend <= maxSpend), "a balance move before the batch moved the bound");
    }

    // -------------------------------------------------------------------------
    // 4. Keyed by caller: another contract cannot overwrite the Safe's snapshot
    // -------------------------------------------------------------------------

    function _pullAndResnapshot(uint256 amount) internal view returns (MockSafe.Call memory) {
        return _call(
            address(overwriter),
            abi.encodeCall(
                MockSnapshotOverwriter.pullAndResnapshot, (guard, token, address(safe), amount)
            )
        );
    }

    function testAContractCalledInTheBatchCannotOverwriteTheSafeSnapshot() public {
        token.setBalance(address(safe), 1000);
        // A protocol called inside the batch pulls 500 and re-snapshots the Safe at 500; the
        // Safe's own snapshot still reads 1000, so the pull is a 500 spend.
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.MaxSpendExceeded.selector,
                address(token),
                address(safe),
                100,
                500
            )
        );
        safe.exec(
            _batch(
                _snapshot(address(token)),
                _pullAndResnapshot(500),
                _assertMaxSpend(address(token), 100)
            )
        );
    }

    function testTheOverwritersSnapshotLivesOnlyUnderItsOwnKey() public {
        token.setBalance(address(safe), 1000);
        MockSafe.Call memory overwriterCheck = _call(
            address(overwriter),
            abi.encodeCall(
                MockSnapshotOverwriter.assertOwnSnapshotMaxSpend,
                (guard, address(token), address(safe), 0)
            )
        );
        MockSafe.Call[] memory calls = new MockSafe.Call[](4);
        calls[0] = _snapshot(address(token));
        calls[1] = _pullAndResnapshot(500);
        calls[2] = overwriterCheck;
        calls[3] = _assertMaxSpend(address(token), 500);
        safe.exec(calls);
    }

    function testAnotherCallersSnapshotDoesNotSatisfyTheSafeCheck() public {
        token.setBalance(address(safe), 1000);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.SnapshotMissing.selector,
                address(safe),
                address(token),
                address(safe)
            )
        );
        safe.exec(_batch(_pullAndResnapshot(0), _assertMaxSpend(address(token), 0)));
    }

    function testASnapshotCannotBeTakenUnderStaticcall() public view {
        (bool ok,) = address(guard)
            .staticcall(
                abi.encodeCall(
                    HpmPostConditionGuard.snapshotBalances, (address(safe), _tokens(address(token)))
                )
            );
        require(!ok, "TSTORE must fail under STATICCALL");
    }

    function testASecondSnapshotByTheSameCallerReplacesTheFirst() public {
        token.setBalance(address(safe), 1000);
        // A second batch of the same Safe in the same transaction opens with its own snapshot.
        MockSafe.Call[] memory calls = new MockSafe.Call[](4);
        calls[0] = _snapshot(address(token));
        calls[1] = _move(token, address(safe), ROUTER, 400);
        calls[2] = _snapshot(address(token));
        calls[3] = _assertMaxSpend(address(token), 0);
        safe.exec(calls);
    }

    // -------------------------------------------------------------------------
    // 5. A check without a snapshot reverts
    // -------------------------------------------------------------------------

    function _missing(address t) internal view returns (bytes memory) {
        return abi.encodeWithSelector(
            HpmPostConditionGuard.SnapshotMissing.selector, address(safe), t, address(safe)
        );
    }

    function testSnapshotMaxSpendWithoutASnapshotReverts() public {
        token.setBalance(address(safe), 1000);
        HEVM.expectRevert(_missing(address(token)));
        safe.exec(
            _batch(_move(token, address(safe), ROUTER, 1), _assertMaxSpend(address(token), 1000))
        );
    }

    function testSnapshotBalanceDeltaWithoutASnapshotReverts() public {
        HEVM.expectRevert(_missing(NATIVE));
        safe.exec(_batch(_snapshot(address(token)), _assertDelta(NATIVE, 0, type(uint256).max)));
    }

    function testASnapshotNeverOutlivesItsTransaction() public {
        token.setBalance(address(safe), 1000);
        safe.exec(_batch(_snapshot(address(token)), _assertMaxSpend(address(token), 0)));
        HEVM.expectRevert(_missing(address(token)));
        safe.exec(
            _batch(_move(token, address(safe), ROUTER, 1), _assertMaxSpend(address(token), 1000))
        );
    }

    function testASnapshotOfOneTokenDoesNotCoverAnother() public {
        HEVM.expectRevert(_missing(address(otherToken)));
        safe.exec(_batch(_snapshot(address(token)), _assertMaxSpend(address(otherToken), 0)));
    }

    function testASnapshotOfOneAccountDoesNotCoverAnother() public {
        MockSafe.Call memory snapshotRouter = _call(
            address(guard),
            abi.encodeCall(
                HpmPostConditionGuard.snapshotBalances, (ROUTER, _tokens(address(token)))
            )
        );
        HEVM.expectRevert(_missing(address(token)));
        safe.exec(_batch(snapshotRouter, _assertMaxSpend(address(token), 0)));
    }

    function testSnapshotRejectsTheZeroAccount() public {
        HEVM.expectRevert(HpmPostConditionGuard.ZeroAddressNotAllowed.selector);
        guard.snapshotBalances(address(0), _tokens(address(token)));
    }

    function testSnapshotRefusesABalanceItCannotRecord() public {
        token.setBalance(address(safe), type(uint256).max);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.SnapshotBalanceTooLarge.selector,
                address(token),
                address(safe)
            )
        );
        safe.exec(_batch(_snapshot(address(token)), _assertMaxSpend(address(token), 0)));
    }

    // -------------------------------------------------------------------------
    // 6. Snapshot bundle
    // -------------------------------------------------------------------------

    function _bundle(uint256 maxSpend, uint256 minIncrease)
        internal
        view
        returns (HpmPostConditionGuard.SnapshotPostConditionBundle memory b)
    {
        b.deadline = block.timestamp;
        b.codeChecks = new HpmPostConditionGuard.CodehashCheck[](1);
        b.codeChecks[0] = HpmPostConditionGuard.CodehashCheck({
            target: address(token), expectedHash: address(token).codehash
        });
        b.balanceFloors = new HpmPostConditionGuard.BalanceFloorCheck[](1);
        b.balanceFloors[0] = HpmPostConditionGuard.BalanceFloorCheck({
            token: address(otherToken), account: address(safe), minPostBal: 1
        });
        b.snapshotMaxSpends = _maxSpends(address(token), maxSpend);
        b.snapshotBalanceDeltas = _deltas(address(otherToken), minIncrease, 0);
        b.zeroAllowances = new HpmPostConditionGuard.ZeroAllowanceCheck[](1);
        b.zeroAllowances[0] = HpmPostConditionGuard.ZeroAllowanceCheck({
            token: address(token), owner: address(safe), spender: ROUTER
        });
    }

    function _assertBundle(HpmPostConditionGuard.SnapshotPostConditionBundle memory b)
        internal
        view
        returns (MockSafe.Call memory)
    {
        return _call(
            address(guard), abi.encodeCall(HpmPostConditionGuard.assertSnapshotPostConditions, (b))
        );
    }

    /// @dev A swap batch: snapshot both tokens, pay 200 `token`, receive 300 `otherToken`, close
    ///      with `closing`. The balances it starts from are set first, outside the batch.
    function _swapBatch(MockSafe.Call memory closing)
        internal
        returns (MockSafe.Call[] memory calls)
    {
        token.setBalance(address(safe), 1000);
        otherToken.setBalance(ROUTER, 300);
        address[] memory both = new address[](2);
        both[0] = address(token);
        both[1] = address(otherToken);
        calls = new MockSafe.Call[](4);
        calls[0] = _snapshotOf(both);
        calls[1] = _move(token, address(safe), ROUTER, 200);
        calls[2] = _move(otherToken, ROUTER, address(safe), 300);
        calls[3] = closing;
    }

    function testSnapshotBundlePassesWhenEveryBoundHolds() public {
        safe.exec(_swapBatch(_assertBundle(_bundle(200, 300))));
    }

    function _harvestBatch(uint256 received, uint256 receivedLater)
        internal
        returns (MockSafe.Call[] memory calls)
    {
        token.setBalance(address(safe), 1000);
        token.setBalance(ROUTER, received + receivedLater);

        HpmPostConditionGuard.SnapshotPostConditionBundle memory closing;
        closing.deadline = block.timestamp;
        closing.snapshotMaxSpends = _maxSpends(address(token), 0);

        calls = new MockSafe.Call[](6);
        calls[0] = _snapshot(address(token));
        calls[1] = _move(token, ROUTER, address(safe), received);
        calls[2] = _assertDelta(address(token), 100, 0);
        calls[3] = _move(token, address(safe), ROUTER, 100);
        calls[4] = _move(token, ROUTER, address(safe), receivedLater);
        calls[5] = _assertBundle(closing);
    }

    function testSnapshotPrefixPreservesOpeningBalanceForTheFinalGuard() public {
        safe.exec(_harvestBatch(100, 0));
        require(token.balanceOf(address(safe)) == 1000, "wrong closing balance");
    }

    function testSnapshotPrefixRejectsAShortfallEvenWhenTheFinalBalancePasses() public {
        MockSafe.Call[] memory calls = _harvestBatch(99, 1);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.MinDeltaNotMet.selector,
                address(token),
                address(safe),
                100,
                99
            )
        );
        safe.exec(calls);
        require(token.balanceOf(address(safe)) == 1000, "shortfall batch was not atomic");
        require(token.balanceOf(ROUTER) == 100, "producer balance changed after revert");

        calls[2] = _call(address(token), abi.encodeCall(token.balanceOf, (address(safe))));
        safe.exec(calls);
        require(token.balanceOf(address(safe)) == 1000, "final check alone should pass");
    }

    function testSnapshotBundleRevertsOnASnapshotSpendAboveTheCap() public {
        MockSafe.Call[] memory calls = _swapBatch(_assertBundle(_bundle(199, 300)));
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.MaxSpendExceeded.selector,
                address(token),
                address(safe),
                199,
                200
            )
        );
        safe.exec(calls);
    }

    function testSnapshotBundleRevertsOnASnapshotGainBelowTheMinimum() public {
        MockSafe.Call[] memory calls = _swapBatch(_assertBundle(_bundle(200, 301)));
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.MinDeltaNotMet.selector,
                address(otherToken),
                address(safe),
                301,
                300
            )
        );
        safe.exec(calls);
    }

    function testSnapshotBundleRevertsWithoutASnapshot() public {
        token.setBalance(address(safe), 1000);
        otherToken.setBalance(address(safe), 1);
        HEVM.expectRevert(_missing(address(token)));
        safe.exec(_batch(_move(token, address(safe), ROUTER, 0), _assertBundle(_bundle(200, 300))));
    }

    function testSnapshotBundleChecksTheDeadlineFirst() public {
        HpmPostConditionGuard.SnapshotPostConditionBundle memory b = _bundle(0, 0);
        b.deadline = block.timestamp - 1;
        MockSafe.Call[] memory calls = _swapBatch(_assertBundle(b));
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.DeadlineExpired.selector, block.timestamp, b.deadline
            )
        );
        safe.exec(calls);
    }

    function testSnapshotBundleWithoutSnapshotSectionsNeedsNoSnapshot() public view {
        HpmPostConditionGuard.SnapshotPostConditionBundle memory b;
        b.deadline = block.timestamp;
        guard.assertSnapshotPostConditions(b);
    }

    // -------------------------------------------------------------------------
    // 6b. Every section of the snapshot bundle is enforced: in each test below one section of
    //     `_fullBundle` fails and every section before it holds, so the bundle reverts with that
    //     section's own error.
    // -------------------------------------------------------------------------

    /// @dev `_bundle(200, 300)` with every other section populated, all of them holding after
    ///      `_swapBatch` against the state `setUp` leaves.
    function _fullBundle()
        internal
        view
        returns (HpmPostConditionGuard.SnapshotPostConditionBundle memory b)
    {
        b = _bundle(200, 300);
        b.beaconChecks = new HpmPostConditionGuard.BeaconCodehashCheck[](1);
        b.beaconChecks[0] = HpmPostConditionGuard.BeaconCodehashCheck({
            proxy: address(beaconProxy),
            expectedProxyHash: address(beaconProxy).codehash,
            beaconLookupSelector: IBeaconProxyView.beacon.selector,
            expectedBeacon: address(beacon),
            expectedBeaconHash: address(beacon).codehash,
            expectedImplHash: address(implV1).codehash
        });
        b.diamondChecks = new HpmPostConditionGuard.DiamondFacetCheck[](1);
        b.diamondChecks[0] = HpmPostConditionGuard.DiamondFacetCheck({
            diamond: address(diamond),
            selector: SWAP_SELECTOR,
            expectedFacetHash: address(implV1).codehash
        });
        b.aaveHealthChecks = new HpmPostConditionGuard.AaveHealthCheck[](1);
        b.aaveHealthChecks[0] = HpmPostConditionGuard.AaveHealthCheck({
            pool: address(aavePool),
            account: address(safe),
            minHealthFactor: MIN_HEALTH_FACTOR,
            maxTotalDebtBase: MAX_AAVE_DEBT
        });
        b.compoundLiquidityChecks = new HpmPostConditionGuard.CompoundLiquidityCheck[](1);
        b.compoundLiquidityChecks[0] = HpmPostConditionGuard.CompoundLiquidityCheck({
            comptroller: address(comptroller),
            account: address(safe),
            minLiquidity: MIN_LIQUIDITY,
            maxShortfall: 0
        });
        b.debtTokenCaps = new HpmPostConditionGuard.DebtTokenCapCheck[](1);
        b.debtTokenCaps[0] = HpmPostConditionGuard.DebtTokenCapCheck({
            debtToken: address(debtToken), account: address(safe), maxDebtBalance: MAX_DEBT
        });
    }

    function testSnapshotBundlePassesWithEverySectionPopulated() public {
        safe.exec(_swapBatch(_assertBundle(_fullBundle())));
    }

    function testSnapshotBundleRevertsOnCodehashDrift() public {
        HpmPostConditionGuard.SnapshotPostConditionBundle memory b = _fullBundle();
        bytes32 pinned = address(implV1).codehash;
        b.codeChecks[0].expectedHash = pinned;
        MockSafe.Call[] memory calls = _swapBatch(_assertBundle(b));
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.CodehashMismatch.selector,
                address(token),
                pinned,
                address(token).codehash
            )
        );
        safe.exec(calls);
    }

    function testSnapshotBundleRevertsOnABeaconUpgrade() public {
        MockSafe.Call[] memory calls = _swapBatch(_assertBundle(_fullBundle()));
        beacon.upgradeTo(address(implV2));
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.BeaconImplementationCodehashMismatch.selector,
                address(beacon),
                address(implV2),
                address(implV1).codehash,
                address(implV2).codehash
            )
        );
        safe.exec(calls);
    }

    function testSnapshotBundleRevertsOnADiamondFacetSwap() public {
        MockSafe.Call[] memory calls = _swapBatch(_assertBundle(_fullBundle()));
        diamond.setFacet(SWAP_SELECTOR, address(implV2));
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.DiamondFacetCodehashMismatch.selector,
                address(diamond),
                SWAP_SELECTOR,
                address(implV2),
                address(implV1).codehash,
                address(implV2).codehash
            )
        );
        safe.exec(calls);
    }

    function testSnapshotBundleRevertsOnABalanceBelowItsFloor() public {
        HpmPostConditionGuard.SnapshotPostConditionBundle memory b = _fullBundle();
        b.balanceFloors[0].minPostBal = 301;
        MockSafe.Call[] memory calls = _swapBatch(_assertBundle(b));
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.MinBalanceNotMet.selector,
                address(otherToken),
                address(safe),
                301,
                300
            )
        );
        safe.exec(calls);
    }

    function testSnapshotBundleRevertsOnAResidualAllowance() public {
        MockSafe.Call[] memory calls = _swapBatch(_assertBundle(_fullBundle()));
        token.setAllowance(address(safe), ROUTER, 1);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.ResidualAllowanceNonZero.selector,
                address(token),
                address(safe),
                ROUTER,
                1
            )
        );
        safe.exec(calls);
    }

    function testSnapshotBundleRevertsOnAaveHealthBelowItsMinimum() public {
        MockSafe.Call[] memory calls = _swapBatch(_assertBundle(_fullBundle()));
        aavePool.setUserAccountData(address(safe), 30_000e8, 20_000e8, 1.2e18);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.HealthFactorTooLow.selector,
                address(aavePool),
                address(safe),
                MIN_HEALTH_FACTOR,
                1.2e18
            )
        );
        safe.exec(calls);
    }

    function testSnapshotBundleRevertsOnCompoundLiquidityBelowItsMinimum() public {
        MockSafe.Call[] memory calls = _swapBatch(_assertBundle(_fullBundle()));
        comptroller.setLiquidity(address(safe), 0, MIN_LIQUIDITY - 1, 0);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.MinLiquidityNotMet.selector,
                address(comptroller),
                address(safe),
                MIN_LIQUIDITY,
                MIN_LIQUIDITY - 1
            )
        );
        safe.exec(calls);
    }

    function testSnapshotBundleRevertsOnDebtAboveItsCap() public {
        MockSafe.Call[] memory calls = _swapBatch(_assertBundle(_fullBundle()));
        debtToken.setBalance(address(safe), MAX_DEBT + 1);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.MaxDebtExceeded.selector,
                address(debtToken),
                address(safe),
                MAX_DEBT,
                MAX_DEBT + 1
            )
        );
        safe.exec(calls);
    }

    // -------------------------------------------------------------------------
    // 7. The existing ABI is unchanged (schema 1.x bundles keep their selectors)
    // -------------------------------------------------------------------------

    function testExistingSelectorsAreUnchanged() public view {
        require(guard.EMPTY_CODEHASH.selector == bytes4(0xadb01de9), "EMPTY_CODEHASH");
        require(
            guard.STANDARD_BEACON_SELECTOR.selector == bytes4(0x19e01d43),
            "STANDARD_BEACON_SELECTOR"
        );
        require(HpmPostConditionGuard.readBalance.selector == bytes4(0xb60e950b), "readBalance");
        require(HpmPostConditionGuard.assertDeadline.selector == bytes4(0xf2a0d427), "deadline");
        require(HpmPostConditionGuard.assertCodehashes.selector == bytes4(0x047aae35), "codehash");
        require(HpmPostConditionGuard.assertBalanceFloors.selector == bytes4(0x81047eb4), "floors");
        require(HpmPostConditionGuard.assertMaxSpends.selector == bytes4(0x37086faf), "spends");
        require(HpmPostConditionGuard.assertBalanceDeltas.selector == bytes4(0x29364b22), "deltas");
        require(
            HpmPostConditionGuard.assertZeroAllowances.selector == bytes4(0x121d8c02), "allowances"
        );
        require(
            HpmPostConditionGuard.assertLendingInvariants.selector == bytes4(0x73fd0fbc), "lending"
        );
        require(HpmPostConditionGuard.assertPostConditions.selector == bytes4(0xb6514d56), "bundle");
    }

    function testSnapshotSelectorsArePinned() public pure {
        require(HpmPostConditionGuard.snapshotBalances.selector == bytes4(0x0ed2a9bc), "snapshot");
        require(
            HpmPostConditionGuard.assertSnapshotMaxSpends.selector == bytes4(0x10d55442),
            "snapshot spends"
        );
        require(
            HpmPostConditionGuard.assertSnapshotBalanceDeltas.selector == bytes4(0x8c65eb82),
            "snapshot deltas"
        );
        require(
            HpmPostConditionGuard.assertSnapshotPostConditions.selector == bytes4(0x2c308f15),
            "snapshot bundle"
        );
    }
}
