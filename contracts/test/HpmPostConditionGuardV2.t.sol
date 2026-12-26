// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {HpmPostConditionGuard, IERC20View} from "../src/HpmPostConditionGuard.sol";
import {HpmPostConditionGuardV2, IERC4626View} from "../src/HpmPostConditionGuardV2.sol";

/// @notice Minimal read-only & revert-matching Foundry cheatcode interface (zero caller spoofing,
///         zero state mutation cheats).
interface IHevmV2 {
    function warp(uint256 newTimestamp) external;
    function assume(bool condition) external pure;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert(bytes4 revertSelector) external;
    function record() external;
    function accesses(address target)
        external
        returns (bytes32[] memory reads, bytes32[] memory writes);
}

/// @notice Minimal deterministic CREATE2 factory matching Arachnid's proxy deployment semantics.
contract MockCreate2Factory {
    error Create2DeployFailed();

    function deploy(bytes32 salt, bytes memory initCode) external returns (address deployed) {
        /// @solidity memory-safe-assembly
        assembly {
            deployed := create2(0, add(initCode, 0x20), mload(initCode), salt)
        }
        if (deployed == address(0)) {
            revert Create2DeployFailed();
        }
    }
}

/// @notice Minimal ERC-20 mock for v2 precondition and v1 snapshot integration tests.
contract MockV2ERC20 is IERC20View {
    mapping(address => uint256) private _balances;
    mapping(address => mapping(address => uint256)) private _allowances;

    function setBalance(address account, uint256 amount) external {
        _balances[account] = amount;
    }

    function setAllowance(address owner, address spender, uint256 amount) external {
        _allowances[owner][spender] = amount;
    }

    function move(address from, address to, uint256 amount) external {
        _balances[from] -= amount;
        _balances[to] += amount;
    }

    function balanceOf(address account) external view override returns (uint256) {
        return _balances[account];
    }

    function allowance(address owner, address spender) external view override returns (uint256) {
        return _allowances[owner][spender];
    }
}

/// @notice Configurable ERC-4626 mock returning `convertToAssets(shares)` directly or by rate.
contract MockV2ERC4626 is IERC4626View {
    uint256 private _assetsOut;
    bool private _useFixedOut;
    uint256 private _rateWad;

    constructor(uint256 initialRateWad) {
        _rateWad = initialRateWad;
    }

    function setRateWad(uint256 newRateWad) external {
        _useFixedOut = false;
        _rateWad = newRateWad;
    }

    function setFixedAssetsOut(uint256 assetsOut) external {
        _useFixedOut = true;
        _assetsOut = assetsOut;
    }

    function convertToAssets(uint256 shares) external view override returns (uint256) {
        if (_useFixedOut) {
            return _assetsOut;
        }
        return (shares * _rateWad) / 1e18;
    }
}

/// @notice Distinct contracts with genuinely different runtime codehashes.
contract MockCodeA {
    function tag() external pure returns (uint256) {
        return 1;
    }
}

contract MockCodeB {
    function tag() external pure returns (uint256) {
        return 2;
    }

    function extra() external pure returns (bytes32) {
        return keccak256("MockCodeB");
    }
}

/// @notice Generic multi-word ABI mock simulating CLMM slot0, Chainlink oracle, Aave account data,
///         singleton extsload, and arbitrary signed/unsigned word payloads.
contract MockProtocolView {
    uint256[] private _words;
    bool private _paused;
    int24 private _spotTick;
    int24 private _twapTick;
    int256 private _oracleAnswer;

    function setWords(uint256[] calldata words) external {
        delete _words;
        for (uint256 i = 0; i < words.length; ++i) {
            _words.push(words[i]);
        }
    }

    function setPaused(bool value) external {
        _paused = value;
    }

    function setTicks(int24 spotTick, int24 twapTick) external {
        _spotTick = spotTick;
        _twapTick = twapTick;
    }

    function setOracleAnswer(int256 answer) external {
        _oracleAnswer = answer;
    }

    function paused() external view returns (bool) {
        return _paused;
    }

    /// @notice Mimics Uniswap v3 / Aerodrome Slipstream `slot0()` (7 words; `tick` is word 1).
    function slot0()
        external
        view
        returns (
            uint160 sqrtPriceX96,
            int24 tick,
            uint16 observationIndex,
            uint16 observationCardinality,
            uint16 observationCardinalityNext,
            uint8 feeProtocol,
            bool unlocked
        )
    {
        return (79_228_162_514_264_337_593_543_950_336, _spotTick, 1, 10, 10, 0, true);
    }

    function twapTickView() external view returns (int24) {
        return _twapTick;
    }

    /// @notice Mimics Chainlink `latestRoundData()` (5 words; `answer` is word 1).
    function latestRoundData()
        external
        view
        returns (
            uint80 roundId,
            int256 answer,
            uint256 startedAt,
            uint256 updatedAt,
            uint80 answeredInRound
        )
    {
        return (1, _oracleAnswer, 1_700_000_000, 1_700_000_000, 1);
    }

    mapping(bytes32 => bytes32) private _slots;

    function setExtsloadSlot(bytes32 slot, bytes32 value) external {
        _slots[slot] = value;
    }

    /// @notice Mimics Uniswap v4 / ERC-2330 `extsload(bytes32)` singleton storage read.
    function extsload(bytes32 slot) external view returns (bytes32) {
        return _slots[slot];
    }

    /// @notice Returns the configured `_words` concatenated as raw 32-byte ABI words.
    function getRawWords() external view {
        uint256 len = _words.length;
        bytes memory out = new bytes(len * 32);
        for (uint256 i = 0; i < len; ++i) {
            uint256 val = _words[i];
            /// @solidity memory-safe-assembly
            assembly {
                mstore(add(add(out, 0x20), mul(i, 32)), val)
            }
        }
        /// @solidity memory-safe-assembly
        assembly {
            return(add(out, 0x20), mload(out))
        }
    }
}

/// @notice Adversarial target returning arbitrary raw bytes (for short, empty, and non-32-byte
///         returndata tests).
contract MockRawBytesTarget {
    bytes private _payload;

    function setPayload(bytes calldata payload) external {
        _payload = payload;
    }

    fallback() external {
        bytes memory p = _payload;
        /// @solidity memory-safe-assembly
        assembly {
            return(add(p, 0x20), mload(p))
        }
    }
}

/// @notice Adversarial target that always reverts in multiple modes (empty, string, custom error).
contract MockRevertingTarget {
    error CustomTargetBoom(uint256 code);

    uint8 private _mode;

    function setMode(uint8 mode) external {
        _mode = mode;
    }

    fallback() external {
        if (_mode == 0) {
            /// @solidity memory-safe-assembly
            assembly {
                revert(0, 0)
            }
        } else if (_mode == 1) {
            revert("target reverted");
        } else {
            revert CustomTargetBoom(42);
        }
    }
}

/// @notice Adversarial target that attempts persistent storage write or guard transient snapshot
///         re-entry when called; must fail closed under STATICCALL.
contract MockStateMutatingTarget {
    uint256 public counter;
    HpmPostConditionGuardV2 private immutable _guard;

    constructor(HpmPostConditionGuardV2 guard_) {
        _guard = guard_;
    }

    function mutateStorage() external returns (uint256) {
        counter += 1;
        return 0;
    }

    function reenterSnapshot(address account, address token) external returns (uint256) {
        address[] memory tokens = new address[](1);
        tokens[0] = token;
        _guard.snapshotBalances(account, tokens);
        return 0;
    }

    function balanceOf(address) external returns (uint256) {
        counter += 1;
        return 0;
    }

    function convertToAssets(uint256) external returns (uint256) {
        counter += 1;
        return 0;
    }
}

/// @notice Adversarial target that returns or reverts with an arbitrarily large payload
///         (return-bomb DoS test fixture).
contract MockReturnBombTarget {
    uint256 private _bombSize;
    uint256 private _wordOffset;
    uint256 private _wordValue;
    bool private _shouldRevert;

    function configure(uint256 bombSize, uint256 wordOffset, uint256 wordValue, bool shouldRevert)
        external
    {
        _bombSize = bombSize;
        _wordOffset = wordOffset;
        _wordValue = wordValue;
        _shouldRevert = shouldRevert;
    }

    fallback() external {
        uint256 size = _bombSize;
        uint256 byteOffset = _wordOffset << 5;
        uint256 val = _wordValue;
        bool doRevert = _shouldRevert;
        /// @solidity memory-safe-assembly
        assembly {
            let ptr := mload(0x40)
            mstore(add(ptr, byteOffset), val)
            if doRevert { revert(ptr, size) }
            return(ptr, size)
        }
    }
}

/// @notice Real contract actor modeling a Safe executing an atomic MultiSend batch with genuine
///         `msg.sender` (no caller spoofing).
contract MockSafeExecutor {
    struct Call {
        address target;
        bytes data;
    }

    function exec(Call[] calldata calls) external {
        uint256 len = calls.length;
        for (uint256 i = 0; i < len; ++i) {
            (bool ok, bytes memory ret) = calls[i].target.call(calls[i].data);
            if (!ok) {
                /// @solidity memory-safe-assembly
                assembly {
                    revert(add(ret, 0x20), mload(ret))
                }
            }
        }
    }
}

/// @title HpmPostConditionGuardV2Test
/// @notice Unit, fuzz, bytecode, CREATE2, and adversarial test suite for HpmPostConditionGuardV2.
contract HpmPostConditionGuardV2Test {
    IHevmV2 private constant HEVM =
        IHevmV2(address(uint160(uint256(keccak256("hevm cheat code")))));

    address private constant DETERMINISTIC_DEPLOYMENT_PROXY =
        0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes32 private constant V2_SALT = keccak256("hpm.HpmPostConditionGuard.v2");
    bytes32 private constant EMPTY_CODEHASH = keccak256("");

    address private constant ALICE = address(0xA11CE);
    address private constant ROUTER = address(0xB0B0);
    address private constant UNDEPLOYED = address(0xDEAD);
    address private constant FUNDED_EOA = address(0xBEEF);

    uint256 private constant INT256_ABS_MIN = uint256(1) << 255;

    HpmPostConditionGuardV2 private guard;
    MockV2ERC20 private tokenIn;
    MockV2ERC20 private tokenOut;
    MockV2ERC4626 private vault;
    MockCodeA private codeA;
    MockCodeB private codeB;
    MockProtocolView private protoA;
    MockProtocolView private protoB;
    MockRawBytesTarget private rawTarget;
    MockRawBytesTarget private rawTargetB;
    MockRevertingTarget private revTarget;
    MockStateMutatingTarget private mutTarget;
    MockReturnBombTarget private bombTarget;
    MockSafeExecutor private safe;

    function setUp() public {
        HEVM.warp(1_700_000_000);
        guard = new HpmPostConditionGuardV2();
        tokenIn = new MockV2ERC20();
        tokenOut = new MockV2ERC20();
        vault = new MockV2ERC4626(1e18);
        codeA = new MockCodeA();
        codeB = new MockCodeB();
        protoA = new MockProtocolView();
        protoB = new MockProtocolView();
        rawTarget = new MockRawBytesTarget();
        rawTargetB = new MockRawBytesTarget();
        revTarget = new MockRevertingTarget();
        mutTarget = new MockStateMutatingTarget(guard);
        bombTarget = new MockReturnBombTarget();
        safe = new MockSafeExecutor();

        // Fund FUNDED_EOA via a genuine native transfer so it exists in state with empty code.
        (bool funded,) = payable(FUNDED_EOA).call{value: 1 wei}("");
        require(funded, "failed to fund EOA");
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _singleWord(uint256 value) internal pure returns (uint256[] memory w) {
        w = new uint256[](1);
        w[0] = value;
    }

    function _twoWords(uint256 a, uint256 b) internal pure returns (uint256[] memory w) {
        w = new uint256[](2);
        w[0] = a;
        w[1] = b;
    }

    function _setRawPayloadLength(MockRawBytesTarget target, uint256 len) internal {
        bytes memory buf = new bytes(len);
        for (uint256 i = 0; i < len; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            buf[i] = bytes1(uint8((i + 1) & 0xff));
        }
        target.setPayload(buf);
    }

    function _predictCreate2(address deployer, bytes32 salt, bytes32 initCodeHash)
        internal
        pure
        returns (address)
    {
        bytes32 digest = keccak256(abi.encodePacked(bytes1(0xff), deployer, salt, initCodeHash));
        // forge-lint: disable-next-line(unsafe-typecast)
        return address(uint160(uint256(digest)));
    }

    function _computeExpectedAbsDiff(int256 a, int256 b) internal pure returns (uint256) {
        unchecked {
            return a >= b ? uint256(a) - uint256(b) : uint256(b) - uint256(a);
        }
    }

    // -------------------------------------------------------------------------
    // 1. Zero Held Funds, Bytecode Invariants, Zero Storage & CREATE2 Stability
    // -------------------------------------------------------------------------

    function testReceiveFallbackAndValueCallsRevertWithZeroHeldFunds() public {
        (bool okEmptyVal,) = address(guard).call{value: 1 ether}("");
        require(!okEmptyVal, "empty value transfer must revert");
        require(address(guard).balance == 0, "guard must hold zero ETH");

        (bool okEmpty,) = address(guard).call("");
        require(!okEmpty, "empty calldata must revert");

        (bool okUnknown,) = address(guard).call(hex"deadbeef");
        require(!okUnknown, "unknown selector must revert");

        (bool okUnknownVal,) = address(guard).call{value: 1 wei}(hex"deadbeef");
        require(!okUnknownVal, "unknown selector with value must revert");

        (bool okValidWithVal,) = address(guard).call{value: 1 wei}(
            abi.encodeCall(HpmPostConditionGuard.assertDeadline, (block.timestamp))
        );
        require(!okValidWithVal, "valid call with ETH value must revert");
        require(address(guard).balance == 0, "guard balance must stay zero");
    }

    function testCreationCodeIsBareCopyAndReturnStubWithNoImmutables() public pure {
        bytes memory creation = type(HpmPostConditionGuardV2).creationCode;
        bytes memory runtime = type(HpmPostConditionGuardV2).runtimeCode;

        require(runtime.length > 0 && runtime.length <= 24_576, "EIP-170 runtime size limit");
        require(creation.length == runtime.length + 26, "creation stub must be 26 bytes");

        // Exact bare solc 0.8.39 cancun via_ir copy-and-return stub matching guard_artifact.rs:
        // PUSH1 0x80 DUP1 PUSH1 0x40 MSTORE CALLVALUE PUSH1 0x15 JUMPI PUSH2 <len> SWAP1 DUP2
        // PUSH2 0x001a DUP3 CODECOPY RETURN JUMPDEST PUSH0 DUP1 REVERT INVALID
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes2 lenBe = bytes2(uint16(runtime.length));
        bytes memory expectedStub =
            abi.encodePacked(hex"6080806040523460155761", lenBe, hex"908161001a8239f35b5f80fdfe");
        require(expectedStub.length == 26, "expected stub length mismatch");

        for (uint256 i = 0; i < 26; ++i) {
            require(creation[i] == expectedStub[i], "creation stub byte mismatch");
        }
        for (uint256 i = 0; i < runtime.length; ++i) {
            require(creation[26 + i] == runtime[i], "creation runtime payload mismatch");
        }
    }

    function testRuntimeBytecodeForbidsPersistentStorageAndDangerousOpcodes() public pure {
        bytes memory code = type(HpmPostConditionGuardV2).runtimeCode;
        uint256 len = code.length;
        uint256 tloadCount = 0;
        uint256 tstoreCount = 0;

        for (uint256 i = 0; i < len;) {
            uint8 op = uint8(code[i]);
            require(op != 0x54, "SLOAD forbidden");
            require(op != 0x55, "SSTORE forbidden");
            require(op != 0x32, "ORIGIN forbidden");
            require(op != 0xf0, "CREATE forbidden");
            require(op != 0xf1, "CALL forbidden");
            require(op != 0xf2, "CALLCODE forbidden");
            require(op != 0xf4, "DELEGATECALL forbidden");
            require(op != 0xf5, "CREATE2 forbidden");
            require(op != 0xff, "SELFDESTRUCT forbidden");

            if (op == 0x5c) {
                ++tloadCount;
            } else if (op == 0x5d) {
                ++tstoreCount;
            }

            if (op >= 0x60 && op <= 0x7f) {
                i += 1 + (uint256(op) - 0x5f);
            } else {
                ++i;
            }
        }

        require(tloadCount == 1, "expected exactly 1 TLOAD (v1 snapshot read)");
        require(tstoreCount == 1, "expected exactly 1 TSTORE (v1 snapshot write)");
    }

    function testZeroPersistentStorageAccessesAcrossAllV2Entrypoints() public {
        tokenIn.setBalance(ALICE, 100);
        vault.setRateWad(0.95e18);
        protoA.setWords(_singleWord(50));
        protoB.setWords(_singleWord(120));

        HpmPostConditionGuardV2.PreconditionBundle memory bundle = _passingFullPreconditionBundle();

        HEVM.record();
        guard.assertCodehashChanged(address(codeB), address(codeA).codehash);
        guard.assertErc20BalanceAtMost(address(tokenIn), ALICE, 100);
        guard.assertErc4626ShareRateAtMost(address(vault), 1e18, 0.95e18);
        guard.assertStaticCallUintLe(
            address(protoA), abi.encodeCall(MockProtocolView.getRawWords, ()), 0, 50
        );
        guard.assertStaticCallUintGe(
            address(protoB), abi.encodeCall(MockProtocolView.getRawWords, ()), 0, 120
        );
        guard.assertStaticCallIntAbsDiffGe(
            address(protoA),
            abi.encodeCall(MockProtocolView.getRawWords, ()),
            0,
            address(protoB),
            abi.encodeCall(MockProtocolView.getRawWords, ()),
            0,
            70
        );
        guard.assertPreconditions(bundle);

        // Even v1 EIP-1153 transient snapshot calls within a single transaction must touch zero
        // persistent storage slots (`isolate = true` clears transient state across top-level calls).
        address[] memory snapTokens = new address[](1);
        snapTokens[0] = address(tokenIn);
        HpmPostConditionGuard.SnapshotMaxSpendCheck[] memory maxSpends =
            new HpmPostConditionGuard.SnapshotMaxSpendCheck[](1);
        maxSpends[0] = HpmPostConditionGuard.SnapshotMaxSpendCheck({
            token: address(tokenIn), account: address(safe), maxSpend: 0
        });
        MockSafeExecutor.Call[] memory snapCalls = new MockSafeExecutor.Call[](2);
        snapCalls[0] = MockSafeExecutor.Call({
            target: address(guard),
            data: abi.encodeCall(
                HpmPostConditionGuard.snapshotBalances, (address(safe), snapTokens)
            )
        });
        snapCalls[1] = MockSafeExecutor.Call({
            target: address(guard),
            data: abi.encodeCall(HpmPostConditionGuard.assertSnapshotMaxSpends, (maxSpends))
        });
        safe.exec(snapCalls);

        (bytes32[] memory reads, bytes32[] memory writes) = HEVM.accesses(address(guard));
        require(reads.length == 0, "guard must perform zero persistent SLOADs");
        require(writes.length == 0, "guard must perform zero persistent SSTOREs");
    }

    function testAllV2EntrypointsExecuteCleanlyViaDirectStaticcall() public {
        tokenIn.setBalance(ALICE, 100);
        vault.setRateWad(0.95e18);
        protoA.setWords(_singleWord(50));
        protoB.setWords(_singleWord(120));

        bool ok;
        (ok,) = address(guard)
            .staticcall(
                abi.encodeCall(
                    HpmPostConditionGuardV2.assertCodehashChanged,
                    (address(codeB), address(codeA).codehash)
                )
            );
        require(ok, "assertCodehashChanged staticcall failed");

        (ok,) = address(guard)
            .staticcall(
                abi.encodeCall(
                    HpmPostConditionGuardV2.assertErc20BalanceAtMost, (address(tokenIn), ALICE, 100)
                )
            );
        require(ok, "assertErc20BalanceAtMost staticcall failed");

        (ok,) = address(guard)
            .staticcall(
                abi.encodeCall(
                    HpmPostConditionGuardV2.assertErc4626ShareRateAtMost,
                    (address(vault), 1e18, 0.95e18)
                )
            );
        require(ok, "assertErc4626ShareRateAtMost staticcall failed");

        (ok,) = address(guard)
            .staticcall(
                abi.encodeCall(
                    HpmPostConditionGuardV2.assertStaticCallUintLe,
                    (address(protoA), abi.encodeCall(MockProtocolView.getRawWords, ()), 0, 50)
                )
            );
        require(ok, "assertStaticCallUintLe staticcall failed");

        (ok,) = address(guard)
            .staticcall(
                abi.encodeCall(
                    HpmPostConditionGuardV2.assertStaticCallUintGe,
                    (address(protoB), abi.encodeCall(MockProtocolView.getRawWords, ()), 0, 120)
                )
            );
        require(ok, "assertStaticCallUintGe staticcall failed");

        (ok,) = address(guard)
            .staticcall(
                abi.encodeCall(
                    HpmPostConditionGuardV2.assertStaticCallIntAbsDiffGe,
                    (
                        address(protoA),
                        abi.encodeCall(MockProtocolView.getRawWords, ()),
                        0,
                        address(protoB),
                        abi.encodeCall(MockProtocolView.getRawWords, ()),
                        0,
                        70
                    )
                )
            );
        require(ok, "assertStaticCallIntAbsDiffGe staticcall failed");

        (ok,) = address(guard)
            .staticcall(
                abi.encodeCall(
                    HpmPostConditionGuardV2.assertPreconditions, (_passingFullPreconditionBundle())
                )
            );
        require(ok, "assertPreconditions staticcall failed");
    }

    function testCreate2DeterministicDeploymentAndSaltStability() public {
        MockCreate2Factory factory = new MockCreate2Factory();
        bytes memory initCode = type(HpmPostConditionGuardV2).creationCode;
        bytes32 initCodeHash = keccak256(initCode);
        bytes32 runtimeHash = keccak256(type(HpmPostConditionGuardV2).runtimeCode);

        address predicted = _predictCreate2(address(factory), V2_SALT, initCodeHash);
        address deployed = factory.deploy(V2_SALT, initCode);

        require(deployed == predicted, "CREATE2 address mismatch");
        require(deployed.codehash == runtimeHash, "deployed runtime codehash mismatch");
        require(deployed.codehash == address(guard).codehash, "new vs CREATE2 codehash drift");

        // Re-deploying with identical salt must revert (immutable deterministic address).
        HEVM.expectRevert(MockCreate2Factory.Create2DeployFailed.selector);
        factory.deploy(V2_SALT, initCode);

        // Deployed CREATE2 guard works end-to-end.
        HpmPostConditionGuardV2(deployed)
            .assertCodehashChanged(address(codeB), address(codeA).codehash);

        // Canonical Arachnid deterministic proxy prediction is non-zero and deterministic.
        address canonicalPredicted1 =
            _predictCreate2(DETERMINISTIC_DEPLOYMENT_PROXY, V2_SALT, initCodeHash);
        address canonicalPredicted2 =
            _predictCreate2(DETERMINISTIC_DEPLOYMENT_PROXY, V2_SALT, initCodeHash);
        require(canonicalPredicted1 != address(0), "canonical CREATE2 address zero");
        require(canonicalPredicted1 == canonicalPredicted2, "CREATE2 prediction unstable");
    }

    function testV1AndV2SelectorsArePinned() public view {
        // V1 selectors preserved identically on V2.
        require(guard.EMPTY_CODEHASH.selector == bytes4(0xadb01de9), "EMPTY_CODEHASH");
        require(
            guard.STANDARD_BEACON_SELECTOR.selector == bytes4(0x19e01d43),
            "STANDARD_BEACON_SELECTOR"
        );
        require(HpmPostConditionGuard.readBalance.selector == bytes4(0xb60e950b), "readBalance");
        require(
            HpmPostConditionGuard.assertDeadline.selector == bytes4(0xf2a0d427), "assertDeadline"
        );
        require(
            HpmPostConditionGuard.assertCodehashes.selector == bytes4(0x047aae35),
            "assertCodehashes"
        );
        require(
            HpmPostConditionGuard.assertBalanceFloors.selector == bytes4(0x81047eb4),
            "assertBalanceFloors"
        );
        require(
            HpmPostConditionGuard.assertMaxSpends.selector == bytes4(0x37086faf), "assertMaxSpends"
        );
        require(
            HpmPostConditionGuard.assertBalanceDeltas.selector == bytes4(0x29364b22),
            "assertBalanceDeltas"
        );
        require(
            HpmPostConditionGuard.assertZeroAllowances.selector == bytes4(0x121d8c02),
            "assertZeroAllowances"
        );
        require(
            HpmPostConditionGuard.assertLendingInvariants.selector == bytes4(0x73fd0fbc),
            "assertLendingInvariants"
        );
        require(
            HpmPostConditionGuard.assertPostConditions.selector == bytes4(0xb6514d56),
            "assertPostConditions"
        );
        require(
            HpmPostConditionGuard.snapshotBalances.selector == bytes4(0x0ed2a9bc),
            "snapshotBalances"
        );
        require(
            HpmPostConditionGuard.assertSnapshotMaxSpends.selector == bytes4(0x10d55442),
            "assertSnapshotMaxSpends"
        );
        require(
            HpmPostConditionGuard.assertSnapshotBalanceDeltas.selector == bytes4(0x8c65eb82),
            "assertSnapshotBalanceDeltas"
        );
        require(
            HpmPostConditionGuard.assertSnapshotPostConditions.selector == bytes4(0x2c308f15),
            "assertSnapshotPostConditions"
        );

        // V2 selectors match exact SPEC-14 signatures.
        require(
            HpmPostConditionGuardV2.assertCodehashChanged.selector
                == bytes4(keccak256("assertCodehashChanged(address,bytes32)")),
            "assertCodehashChanged"
        );
        require(
            HpmPostConditionGuardV2.assertErc20BalanceAtMost.selector
                == bytes4(keccak256("assertErc20BalanceAtMost(address,address,uint256)")),
            "assertErc20BalanceAtMost"
        );
        require(
            HpmPostConditionGuardV2.assertErc4626ShareRateAtMost.selector
                == bytes4(keccak256("assertErc4626ShareRateAtMost(address,uint256,uint256)")),
            "assertErc4626ShareRateAtMost"
        );
        require(
            HpmPostConditionGuardV2.assertStaticCallUintLe.selector
                == bytes4(keccak256("assertStaticCallUintLe(address,bytes,uint16,uint256)")),
            "assertStaticCallUintLe"
        );
        require(
            HpmPostConditionGuardV2.assertStaticCallUintGe.selector
                == bytes4(keccak256("assertStaticCallUintGe(address,bytes,uint16,uint256)")),
            "assertStaticCallUintGe"
        );
        require(
            HpmPostConditionGuardV2.assertStaticCallIntAbsDiffGe.selector
                == bytes4(
                    keccak256(
                        "assertStaticCallIntAbsDiffGe(address,bytes,uint16,address,bytes,uint16,uint256)"
                    )
                ),
            "assertStaticCallIntAbsDiffGe"
        );
        require(
            HpmPostConditionGuardV2.assertPreconditions.selector
                == bytes4(
                    keccak256(
                        "assertPreconditions((uint256,(address,bytes32)[],(address,address,uint256)[],(address,uint256,uint256)[],(address,bytes,uint16,uint256)[],(address,bytes,uint16,uint256)[],(address,bytes,uint16,address,bytes,uint16,uint256)[]))"
                    )
                ),
            "assertPreconditions"
        );
    }

    // -------------------------------------------------------------------------
    // 2. assertCodehashChanged
    // -------------------------------------------------------------------------

    function testCodehashChangedPassesWhenContractUpgraded() public view {
        guard.assertCodehashChanged(address(codeB), address(codeA).codehash);
        guard.assertCodehashChanged(address(codeA), address(codeB).codehash);
    }

    function testCodehashChangedPassesWhenContractSelfDestructedToZeroCode() public view {
        // Target now has zero code while old pinned hash was a real contract.
        guard.assertCodehashChanged(UNDEPLOYED, address(codeA).codehash);
        guard.assertCodehashChanged(FUNDED_EOA, address(codeA).codehash);
    }

    function testCodehashChangedPassesWhenEoaAcquiresCode() public view {
        // Models unexpected EIP-7702 delegation: expected EMPTY_CODEHASH, actual is deployed code.
        guard.assertCodehashChanged(address(codeA), EMPTY_CODEHASH);
    }

    function testCodehashChangedRevertsWhenUnchangedContract() public {
        bytes32 hashA = address(codeA).codehash;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.CodehashUnchanged.selector, address(codeA), hashA
            )
        );
        guard.assertCodehashChanged(address(codeA), hashA);
    }

    function testCodehashChangedRevertsWhenUntouchedZeroCodeAddressMatchesEmptyHash() public {
        // Both non-existent (raw EXTCODEHASH == 0) and funded EOA (raw EXTCODEHASH == EMPTY_CODEHASH)
        // normalize to EMPTY_CODEHASH and must revert fail-closed when unchanged.
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.CodehashUnchanged.selector, UNDEPLOYED, EMPTY_CODEHASH
            )
        );
        guard.assertCodehashChanged(UNDEPLOYED, EMPTY_CODEHASH);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.CodehashUnchanged.selector, FUNDED_EOA, EMPTY_CODEHASH
            )
        );
        guard.assertCodehashChanged(FUNDED_EOA, EMPTY_CODEHASH);
    }

    function testCodehashChangedRevertsOnZeroAddressAndZeroExpectedHash() public {
        HEVM.expectRevert(HpmPostConditionGuard.ZeroAddressNotAllowed.selector);
        guard.assertCodehashChanged(address(0), address(codeA).codehash);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.InvalidExpectedCodehash.selector, address(codeA)
            )
        );
        guard.assertCodehashChanged(address(codeA), bytes32(0));

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.InvalidExpectedCodehash.selector, UNDEPLOYED
            )
        );
        guard.assertCodehashChanged(UNDEPLOYED, bytes32(0));
    }

    function testFuzzCodehashChanged(bytes32 expectedOldHash, bool useZeroCodeTarget) public {
        address target = useZeroCodeTarget ? UNDEPLOYED : address(codeA);
        if (expectedOldHash == bytes32(0)) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuard.InvalidExpectedCodehash.selector, target
                )
            );
            guard.assertCodehashChanged(target, expectedOldHash);
            return;
        }
        bytes32 normalizedActual = useZeroCodeTarget ? EMPTY_CODEHASH : address(codeA).codehash;
        if (expectedOldHash == normalizedActual) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.CodehashUnchanged.selector, target, expectedOldHash
                )
            );
            guard.assertCodehashChanged(target, expectedOldHash);
        } else {
            guard.assertCodehashChanged(target, expectedOldHash);
        }
    }

    // -------------------------------------------------------------------------
    // 3. assertErc20BalanceAtMost
    // -------------------------------------------------------------------------

    function testErc20BalanceAtMostPassesBelowAndAtExactBoundary() public {
        tokenIn.setBalance(ALICE, 0);
        guard.assertErc20BalanceAtMost(address(tokenIn), ALICE, 0);
        guard.assertErc20BalanceAtMost(address(tokenIn), ALICE, 1);

        tokenIn.setBalance(ALICE, 1_000_000);
        guard.assertErc20BalanceAtMost(address(tokenIn), ALICE, 1_000_000);
        guard.assertErc20BalanceAtMost(address(tokenIn), ALICE, 1_000_001);

        tokenIn.setBalance(ALICE, type(uint256).max);
        guard.assertErc20BalanceAtMost(address(tokenIn), ALICE, type(uint256).max);
    }

    function testErc20BalanceAtMostRevertsAboveMax() public {
        tokenIn.setBalance(ALICE, 1_000_001);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.Erc20BalanceAboveMax.selector,
                address(tokenIn),
                ALICE,
                1_000_000,
                1_000_001
            )
        );
        guard.assertErc20BalanceAtMost(address(tokenIn), ALICE, 1_000_000);

        tokenIn.setBalance(ALICE, type(uint256).max);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.Erc20BalanceAboveMax.selector,
                address(tokenIn),
                ALICE,
                type(uint256).max - 1,
                type(uint256).max
            )
        );
        guard.assertErc20BalanceAtMost(address(tokenIn), ALICE, type(uint256).max - 1);
    }

    function testErc20BalanceAtMostFailClosedAdversarialCases() public {
        // Zero addresses
        HEVM.expectRevert(HpmPostConditionGuard.ZeroAddressNotAllowed.selector);
        guard.assertErc20BalanceAtMost(address(0), ALICE, type(uint256).max);

        HEVM.expectRevert(HpmPostConditionGuard.ZeroAddressNotAllowed.selector);
        guard.assertErc20BalanceAtMost(address(tokenIn), address(0), type(uint256).max);

        // Zero-code token addresses (undeployed and funded EOA)
        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, UNDEPLOYED)
        );
        guard.assertErc20BalanceAtMost(UNDEPLOYED, ALICE, type(uint256).max);

        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, FUNDED_EOA)
        );
        guard.assertErc20BalanceAtMost(FUNDED_EOA, ALICE, type(uint256).max);

        // Reverting token (empty, string, custom error)
        for (uint8 mode = 0; mode < 3; ++mode) {
            revTarget.setMode(mode);
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.StaticCallFailed.selector, address(revTarget)
                )
            );
            guard.assertErc20BalanceAtMost(address(revTarget), ALICE, type(uint256).max);
        }

        // State-mutating token attempting SSTORE under STATICCALL
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallFailed.selector, address(mutTarget)
            )
        );
        guard.assertErc20BalanceAtMost(address(mutTarget), ALICE, type(uint256).max);

        // Non-32-byte return data (0, 1, 16, 31, 33, 64 bytes)
        uint256[6] memory badLengths = [uint256(0), 1, 16, 31, 33, 64];
        for (uint256 i = 0; i < badLengths.length; ++i) {
            _setRawPayloadLength(rawTarget, badLengths[i]);
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.StaticCallInvalidReturnDataLength.selector,
                    address(rawTarget),
                    badLengths[i]
                )
            );
            guard.assertErc20BalanceAtMost(address(rawTarget), ALICE, type(uint256).max);
        }
    }

    function testFuzzErc20BalanceAtMost(uint256 actual, uint256 maxBalance) public {
        tokenIn.setBalance(ALICE, actual);
        if (actual > maxBalance) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.Erc20BalanceAboveMax.selector,
                    address(tokenIn),
                    ALICE,
                    maxBalance,
                    actual
                )
            );
            guard.assertErc20BalanceAtMost(address(tokenIn), ALICE, maxBalance);
        } else {
            guard.assertErc20BalanceAtMost(address(tokenIn), ALICE, maxBalance);
        }
    }

    // -------------------------------------------------------------------------
    // 4. assertErc4626ShareRateAtMost
    // -------------------------------------------------------------------------

    function testErc4626ShareRateAtMostPassesBelowAndAtExactBoundary() public {
        vault.setRateWad(0.985e18);
        guard.assertErc4626ShareRateAtMost(address(vault), 1e18, 0.985e18);
        guard.assertErc4626ShareRateAtMost(address(vault), 1e18, 0.99e18);

        vault.setFixedAssetsOut(0);
        guard.assertErc4626ShareRateAtMost(address(vault), 1, 0);

        vault.setFixedAssetsOut(type(uint256).max);
        guard.assertErc4626ShareRateAtMost(address(vault), 1e18, type(uint256).max);
    }

    function testErc4626ShareRateAtMostRevertsAboveMax() public {
        vault.setRateWad(1.01e18);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.Erc4626ShareRateAboveMax.selector,
                address(vault),
                1e18,
                0.985e18,
                1.01e18
            )
        );
        guard.assertErc4626ShareRateAtMost(address(vault), 1e18, 0.985e18);
    }

    function testErc4626ShareRateAtMostFailClosedAdversarialCases() public {
        // Zero vault address
        HEVM.expectRevert(HpmPostConditionGuard.ZeroAddressNotAllowed.selector);
        guard.assertErc4626ShareRateAtMost(address(0), 1e18, type(uint256).max);

        // Zero scaleShares must revert fail-closed (prevents vacuous convertToAssets(0) == 0 <= max)
        vault.setFixedAssetsOut(0);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.ZeroScaleSharesNotAllowed.selector, address(vault)
            )
        );
        guard.assertErc4626ShareRateAtMost(address(vault), 0, type(uint256).max);

        // Zero-code vault
        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, UNDEPLOYED)
        );
        guard.assertErc4626ShareRateAtMost(UNDEPLOYED, 1e18, type(uint256).max);

        // Reverting vault
        revTarget.setMode(2);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallFailed.selector, address(revTarget)
            )
        );
        guard.assertErc4626ShareRateAtMost(address(revTarget), 1e18, type(uint256).max);

        // State-mutating vault
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallFailed.selector, address(mutTarget)
            )
        );
        guard.assertErc4626ShareRateAtMost(address(mutTarget), 1e18, type(uint256).max);

        // Non-32-byte return data (0, 12, 31, 33, 64 bytes)
        uint256[5] memory badLengths = [uint256(0), 12, 31, 33, 64];
        for (uint256 i = 0; i < badLengths.length; ++i) {
            _setRawPayloadLength(rawTarget, badLengths[i]);
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.StaticCallInvalidReturnDataLength.selector,
                    address(rawTarget),
                    badLengths[i]
                )
            );
            guard.assertErc4626ShareRateAtMost(address(rawTarget), 1e18, type(uint256).max);
        }
    }

    function testFuzzErc4626ShareRateAtMost(
        uint256 scaleShares,
        uint256 assetsOut,
        uint256 maxAssetsOut
    ) public {
        vault.setFixedAssetsOut(assetsOut);
        if (scaleShares == 0) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.ZeroScaleSharesNotAllowed.selector, address(vault)
                )
            );
            guard.assertErc4626ShareRateAtMost(address(vault), scaleShares, maxAssetsOut);
            return;
        }
        if (assetsOut > maxAssetsOut) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.Erc4626ShareRateAboveMax.selector,
                    address(vault),
                    scaleShares,
                    maxAssetsOut,
                    assetsOut
                )
            );
            guard.assertErc4626ShareRateAtMost(address(vault), scaleShares, maxAssetsOut);
        } else {
            guard.assertErc4626ShareRateAtMost(address(vault), scaleShares, maxAssetsOut);
        }
    }

    // -------------------------------------------------------------------------
    // 5. assertStaticCallUintLe & assertStaticCallUintGe
    // -------------------------------------------------------------------------

    function testStaticCallUintLeAndGeSingleAndMultiWordBoundaries() public {
        uint256[] memory sixWords = new uint256[](6);
        sixWords[0] = 0;
        sixWords[1] = 100;
        sixWords[2] = 200;
        sixWords[3] = 300;
        sixWords[4] = 400;
        sixWords[5] = 1.05e18; // e.g., Aave getUserAccountData healthFactor at wordOffset 5
        protoA.setWords(sixWords);
        bytes memory callData = abi.encodeCall(MockProtocolView.getRawWords, ());

        // Exact boundary passes
        guard.assertStaticCallUintLe(address(protoA), callData, 0, 0);
        guard.assertStaticCallUintGe(address(protoA), callData, 0, 0);
        guard.assertStaticCallUintLe(address(protoA), callData, 5, 1.05e18);
        guard.assertStaticCallUintLe(address(protoA), callData, 5, 1.15e18);
        guard.assertStaticCallUintGe(address(protoA), callData, 5, 1.05e18);
        guard.assertStaticCallUintGe(address(protoA), callData, 5, 1.0e18);

        // One-unit violation reverts
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallUintAboveMax.selector,
                address(protoA),
                5,
                1.05e18 - 1,
                1.05e18
            )
        );
        guard.assertStaticCallUintLe(address(protoA), callData, 5, 1.05e18 - 1);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallUintBelowMin.selector,
                address(protoA),
                5,
                1.05e18 + 1,
                1.05e18
            )
        );
        guard.assertStaticCallUintGe(address(protoA), callData, 5, 1.05e18 + 1);

        // Boolean pause flag check (paused() == true => word 0 == 1 >= 1)
        protoA.setPaused(false);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallUintBelowMin.selector, address(protoA), 0, 1, 0
            )
        );
        guard.assertStaticCallUintGe(
            address(protoA), abi.encodeCall(MockProtocolView.paused, ()), 0, 1
        );

        protoA.setPaused(true);
        guard.assertStaticCallUintGe(
            address(protoA), abi.encodeCall(MockProtocolView.paused, ()), 0, 1
        );

        // Parameterized singleton extsload(bytes32) & ERC-20 balanceOf(address) forwarding
        bytes32 slotKey = keccak256("univ4.pool.liquidity");
        protoA.setExtsloadSlot(slotKey, bytes32(uint256(42_000)));
        bytes memory extsloadCall = abi.encodeCall(MockProtocolView.extsload, (slotKey));
        guard.assertStaticCallUintLe(address(protoA), extsloadCall, 0, 42_000);
        guard.assertStaticCallUintGe(address(protoA), extsloadCall, 0, 42_000);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallUintAboveMax.selector,
                address(protoA),
                0,
                41_999,
                42_000
            )
        );
        guard.assertStaticCallUintLe(address(protoA), extsloadCall, 0, 41_999);

        // Extremes: uint256.max
        protoA.setWords(_singleWord(type(uint256).max));
        guard.assertStaticCallUintLe(address(protoA), callData, 0, type(uint256).max);
        guard.assertStaticCallUintGe(address(protoA), callData, 0, type(uint256).max);
    }

    function testStaticCallUintFailClosedAdversarialCases() public {
        bytes memory emptyCall = "";

        // Zero address
        HEVM.expectRevert(HpmPostConditionGuard.ZeroAddressNotAllowed.selector);
        guard.assertStaticCallUintLe(address(0), emptyCall, 0, type(uint256).max);

        HEVM.expectRevert(HpmPostConditionGuard.ZeroAddressNotAllowed.selector);
        guard.assertStaticCallUintGe(address(0), emptyCall, 0, 0);

        // Zero-code address
        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, UNDEPLOYED)
        );
        guard.assertStaticCallUintLe(UNDEPLOYED, emptyCall, 0, type(uint256).max);

        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, FUNDED_EOA)
        );
        guard.assertStaticCallUintGe(FUNDED_EOA, emptyCall, 0, 0);

        // Reverting target
        revTarget.setMode(1);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallFailed.selector, address(revTarget)
            )
        );
        guard.assertStaticCallUintLe(address(revTarget), emptyCall, 0, type(uint256).max);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallFailed.selector, address(revTarget)
            )
        );
        guard.assertStaticCallUintGe(address(revTarget), emptyCall, 0, 0);

        // State-mutating target (SSTORE and TSTORE re-entry into guard.snapshotBalances)
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallFailed.selector, address(mutTarget)
            )
        );
        guard.assertStaticCallUintLe(
            address(mutTarget), abi.encodeCall(MockStateMutatingTarget.mutateStorage, ()), 0, 0
        );

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallFailed.selector, address(mutTarget)
            )
        );
        guard.assertStaticCallUintLe(
            address(mutTarget),
            abi.encodeCall(MockStateMutatingTarget.reenterSnapshot, (ALICE, address(tokenIn))),
            0,
            0
        );

        // Empty and non-32-byte-multiple return data
        uint256[7] memory malformedLens = [uint256(0), 1, 4, 20, 31, 33, 63];
        for (uint256 i = 0; i < malformedLens.length; ++i) {
            _setRawPayloadLength(rawTarget, malformedLens[i]);
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.StaticCallInvalidReturnDataLength.selector,
                    address(rawTarget),
                    malformedLens[i]
                )
            );
            guard.assertStaticCallUintLe(address(rawTarget), emptyCall, 0, type(uint256).max);

            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.StaticCallInvalidReturnDataLength.selector,
                    address(rawTarget),
                    malformedLens[i]
                )
            );
            guard.assertStaticCallUintGe(address(rawTarget), emptyCall, 0, 0);
        }

        // Out-of-bounds wordOffset on valid 32-byte and 64-byte return data (including uint16.max)
        _setRawPayloadLength(rawTarget, 32);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallReturnDataOutOfBounds.selector,
                address(rawTarget),
                1,
                32
            )
        );
        guard.assertStaticCallUintLe(address(rawTarget), emptyCall, 1, type(uint256).max);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallReturnDataOutOfBounds.selector,
                address(rawTarget),
                type(uint16).max,
                32
            )
        );
        guard.assertStaticCallUintGe(address(rawTarget), emptyCall, type(uint16).max, 0);

        _setRawPayloadLength(rawTarget, 64);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallReturnDataOutOfBounds.selector,
                address(rawTarget),
                2,
                64
            )
        );
        guard.assertStaticCallUintLe(address(rawTarget), emptyCall, 2, type(uint256).max);
    }

    function testFuzzStaticCallUintLe(uint256[4] memory words, uint8 rawOffset, uint256 maxValue)
        public
    {
        uint256[] memory dyn = new uint256[](4);
        for (uint256 i = 0; i < 4; ++i) {
            dyn[i] = words[i];
        }
        protoA.setWords(dyn);
        bytes memory callData = abi.encodeCall(MockProtocolView.getRawWords, ());
        uint16 offset = uint16(rawOffset % 6); // exercises 0..3 in-bounds and 4..5 out-of-bounds

        if (offset >= 4) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.StaticCallReturnDataOutOfBounds.selector,
                    address(protoA),
                    offset,
                    128
                )
            );
            guard.assertStaticCallUintLe(address(protoA), callData, offset, maxValue);
        } else if (words[offset] > maxValue) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.StaticCallUintAboveMax.selector,
                    address(protoA),
                    offset,
                    maxValue,
                    words[offset]
                )
            );
            guard.assertStaticCallUintLe(address(protoA), callData, offset, maxValue);
        } else {
            guard.assertStaticCallUintLe(address(protoA), callData, offset, maxValue);
        }
    }

    function testFuzzStaticCallUintGe(uint256[4] memory words, uint8 rawOffset, uint256 minValue)
        public
    {
        uint256[] memory dyn = new uint256[](4);
        for (uint256 i = 0; i < 4; ++i) {
            dyn[i] = words[i];
        }
        protoA.setWords(dyn);
        bytes memory callData = abi.encodeCall(MockProtocolView.getRawWords, ());
        uint16 offset = uint16(rawOffset % 6);

        if (offset >= 4) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.StaticCallReturnDataOutOfBounds.selector,
                    address(protoA),
                    offset,
                    128
                )
            );
            guard.assertStaticCallUintGe(address(protoA), callData, offset, minValue);
        } else if (words[offset] < minValue) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.StaticCallUintBelowMin.selector,
                    address(protoA),
                    offset,
                    minValue,
                    words[offset]
                )
            );
            guard.assertStaticCallUintGe(address(protoA), callData, offset, minValue);
        } else {
            guard.assertStaticCallUintGe(address(protoA), callData, offset, minValue);
        }
    }

    function testFuzzStaticCallReturnLengthValidation(uint8 rawLen, uint16 wordOffset) public {
        uint256 len = uint256(rawLen);
        _setRawPayloadLength(rawTarget, len);

        if (len == 0 || (len & 31) != 0) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.StaticCallInvalidReturnDataLength.selector,
                    address(rawTarget),
                    len
                )
            );
            guard.assertStaticCallUintLe(address(rawTarget), "", wordOffset, type(uint256).max);
        } else if (len < (uint256(wordOffset) << 5) + 32) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.StaticCallReturnDataOutOfBounds.selector,
                    address(rawTarget),
                    wordOffset,
                    len
                )
            );
            guard.assertStaticCallUintLe(address(rawTarget), "", wordOffset, type(uint256).max);
        } else {
            guard.assertStaticCallUintLe(address(rawTarget), "", wordOffset, type(uint256).max);
        }
    }

    // -------------------------------------------------------------------------
    // 6. assertStaticCallIntAbsDiffGe (including int256.min overflow edges)
    // -------------------------------------------------------------------------

    function testStaticCallIntAbsDiffGeSpotVsTwapAndOracleJump() public {
        // CLMM spot tick (word 1 of slot0()) vs TWAP tick (word 0 of twapTickView()), negative ticks
        protoA.setTicks(-200_150, -200_000);
        bytes memory spotCall = abi.encodeCall(MockProtocolView.slot0, ());
        bytes memory twapCall = abi.encodeCall(MockProtocolView.twapTickView, ());

        guard.assertStaticCallIntAbsDiffGe(
            address(protoA), spotCall, 1, address(protoA), twapCall, 0, 150
        );
        guard.assertStaticCallIntAbsDiffGe(
            address(protoA), twapCall, 0, address(protoA), spotCall, 1, 150
        );

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallIntAbsDiffBelowMin.selector,
                address(protoA),
                1,
                address(protoA),
                0,
                151,
                150
            )
        );
        guard.assertStaticCallIntAbsDiffGe(
            address(protoA), spotCall, 1, address(protoA), twapCall, 0, 151
        );

        // Cross-zero ticks: -887272 vs +887272 => absDiff == 1_774_544
        protoA.setTicks(-887_272, 887_272);
        guard.assertStaticCallIntAbsDiffGe(
            address(protoA), spotCall, 1, address(protoA), twapCall, 0, 1_774_544
        );

        // Chainlink oracle A vs oracle B (word 1 = int256 answer)
        protoA.setOracleAnswer(3000e8);
        protoB.setOracleAnswer(2820e8);
        bytes memory roundCall = abi.encodeCall(MockProtocolView.latestRoundData, ());
        guard.assertStaticCallIntAbsDiffGe(
            address(protoA), roundCall, 1, address(protoB), roundCall, 1, 180e8
        );
    }

    function testStaticCallIntAbsDiffGeInt256MinAndMaxOverflowEdges() public {
        bytes memory callData = abi.encodeCall(MockProtocolView.getRawWords, ());

        // 1. (int256.min, int256.max) => type(uint256).max (both directions)
        rawTarget.setPayload(abi.encode(type(int256).min));
        rawTargetB.setPayload(abi.encode(type(int256).max));
        guard.assertStaticCallIntAbsDiffGe(
            address(rawTarget), "", 0, address(rawTargetB), "", 0, type(uint256).max
        );
        guard.assertStaticCallIntAbsDiffGe(
            address(rawTargetB), "", 0, address(rawTarget), "", 0, type(uint256).max
        );

        // 2. (int256.min, 0) and (0, int256.min) => 2^255
        rawTargetB.setPayload(abi.encode(int256(0)));
        guard.assertStaticCallIntAbsDiffGe(
            address(rawTarget), "", 0, address(rawTargetB), "", 0, INT256_ABS_MIN
        );
        guard.assertStaticCallIntAbsDiffGe(
            address(rawTargetB), "", 0, address(rawTarget), "", 0, INT256_ABS_MIN
        );
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallIntAbsDiffBelowMin.selector,
                address(rawTarget),
                0,
                address(rawTargetB),
                0,
                INT256_ABS_MIN + 1,
                INT256_ABS_MIN
            )
        );
        guard.assertStaticCallIntAbsDiffGe(
            address(rawTarget), "", 0, address(rawTargetB), "", 0, INT256_ABS_MIN + 1
        );

        // 3. (int256.min, int256.min) => 0
        rawTargetB.setPayload(abi.encode(type(int256).min));
        guard.assertStaticCallIntAbsDiffGe(address(rawTarget), "", 0, address(rawTargetB), "", 0, 0);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallIntAbsDiffBelowMin.selector,
                address(rawTarget),
                0,
                address(rawTargetB),
                0,
                1,
                0
            )
        );
        guard.assertStaticCallIntAbsDiffGe(address(rawTarget), "", 0, address(rawTargetB), "", 0, 1);

        // 4. (int256.min, int256.min + 1) => 1 (both directions)
        rawTargetB.setPayload(abi.encode(type(int256).min + 1));
        guard.assertStaticCallIntAbsDiffGe(address(rawTarget), "", 0, address(rawTargetB), "", 0, 1);
        guard.assertStaticCallIntAbsDiffGe(address(rawTargetB), "", 0, address(rawTarget), "", 0, 1);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallIntAbsDiffBelowMin.selector,
                address(rawTarget),
                0,
                address(rawTargetB),
                0,
                2,
                1
            )
        );
        guard.assertStaticCallIntAbsDiffGe(address(rawTarget), "", 0, address(rawTargetB), "", 0, 2);

        // 5. (int256.min, 1) => 2^255 + 1
        rawTargetB.setPayload(abi.encode(int256(1)));
        guard.assertStaticCallIntAbsDiffGe(
            address(rawTarget), "", 0, address(rawTargetB), "", 0, INT256_ABS_MIN + 1
        );

        // 6. (int256.max, -1) => 2^255
        rawTarget.setPayload(abi.encode(type(int256).max));
        rawTargetB.setPayload(abi.encode(int256(-1)));
        guard.assertStaticCallIntAbsDiffGe(
            address(rawTarget), "", 0, address(rawTargetB), "", 0, INT256_ABS_MIN
        );

        // 7. Same contract, two words: word 0 = int256.min, word 1 = int256.max
        protoA.setWords(_twoWords(INT256_ABS_MIN, INT256_ABS_MIN - 1));
        guard.assertStaticCallIntAbsDiffGe(
            address(protoA), callData, 0, address(protoA), callData, 1, type(uint256).max
        );
    }

    function testStaticCallIntAbsDiffGeFailClosedAdversarialCases() public {
        rawTarget.setPayload(abi.encode(int256(10)));
        rawTargetB.setPayload(abi.encode(int256(50)));

        // Zero targetA / targetB
        HEVM.expectRevert(HpmPostConditionGuard.ZeroAddressNotAllowed.selector);
        guard.assertStaticCallIntAbsDiffGe(address(0), "", 0, address(rawTargetB), "", 0, 0);

        HEVM.expectRevert(HpmPostConditionGuard.ZeroAddressNotAllowed.selector);
        guard.assertStaticCallIntAbsDiffGe(address(rawTarget), "", 0, address(0), "", 0, 0);

        // Zero-code targetA / targetB
        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, UNDEPLOYED)
        );
        guard.assertStaticCallIntAbsDiffGe(UNDEPLOYED, "", 0, address(rawTargetB), "", 0, 0);

        HEVM.expectRevert(
            abi.encodeWithSelector(HpmPostConditionGuard.EmptyContractCode.selector, FUNDED_EOA)
        );
        guard.assertStaticCallIntAbsDiffGe(address(rawTarget), "", 0, FUNDED_EOA, "", 0, 0);

        // Reverting targetA / targetB
        revTarget.setMode(0);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallFailed.selector, address(revTarget)
            )
        );
        guard.assertStaticCallIntAbsDiffGe(address(revTarget), "", 0, address(rawTargetB), "", 0, 0);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallFailed.selector, address(revTarget)
            )
        );
        guard.assertStaticCallIntAbsDiffGe(address(rawTarget), "", 0, address(revTarget), "", 0, 0);

        // Short / malformed return on targetB
        _setRawPayloadLength(rawTargetB, 31);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallInvalidReturnDataLength.selector,
                address(rawTargetB),
                31
            )
        );
        guard.assertStaticCallIntAbsDiffGe(address(rawTarget), "", 0, address(rawTargetB), "", 0, 0);

        // Out-of-bounds offset on targetB
        _setRawPayloadLength(rawTargetB, 32);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallReturnDataOutOfBounds.selector,
                address(rawTargetB),
                1,
                32
            )
        );
        guard.assertStaticCallIntAbsDiffGe(address(rawTarget), "", 0, address(rawTargetB), "", 1, 0);
    }

    function testFuzzStaticCallIntAbsDiffGe(int256 a, int256 b, uint256 minAbsDiff) public {
        rawTarget.setPayload(abi.encode(a));
        rawTargetB.setPayload(abi.encode(b));

        uint256 expectedDiff = _computeExpectedAbsDiff(a, b);
        if (expectedDiff < minAbsDiff) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.StaticCallIntAbsDiffBelowMin.selector,
                    address(rawTarget),
                    0,
                    address(rawTargetB),
                    0,
                    minAbsDiff,
                    expectedDiff
                )
            );
            guard.assertStaticCallIntAbsDiffGe(
                address(rawTarget), "", 0, address(rawTargetB), "", 0, minAbsDiff
            );
        } else {
            guard.assertStaticCallIntAbsDiffGe(
                address(rawTarget), "", 0, address(rawTargetB), "", 0, minAbsDiff
            );
        }
    }

    /// @dev Boundary-biased fuzz around `int256.min`, `int256.max`, `-1`, `0`, `1` so edge pairs
    ///      are hit heavily in every fuzz run.
    function testFuzzStaticCallIntAbsDiffGeAroundExtremes(int16 deltaA, int16 deltaB, uint8 mode)
        public
    {
        int256 a;
        int256 b;
        unchecked {
            uint8 m = mode % 4;
            if (m == 0) {
                a = type(int256).min + int256(uint256(uint16(deltaA)));
                b = type(int256).max - int256(uint256(uint16(deltaB)));
            } else if (m == 1) {
                a = type(int256).min + int256(uint256(uint16(deltaA)));
                b = int256(deltaB);
            } else if (m == 2) {
                a = type(int256).max - int256(uint256(uint16(deltaA)));
                b = int256(deltaB);
            } else {
                a = int256(deltaA);
                b = int256(deltaB);
            }
        }
        rawTarget.setPayload(abi.encode(a));
        rawTargetB.setPayload(abi.encode(b));

        uint256 exact = _computeExpectedAbsDiff(a, b);
        guard.assertStaticCallIntAbsDiffGe(
            address(rawTarget), "", 0, address(rawTargetB), "", 0, exact
        );
        if (exact < type(uint256).max) {
            HEVM.expectRevert(
                abi.encodeWithSelector(
                    HpmPostConditionGuardV2.StaticCallIntAbsDiffBelowMin.selector,
                    address(rawTarget),
                    0,
                    address(rawTargetB),
                    0,
                    exact + 1,
                    exact
                )
            );
            guard.assertStaticCallIntAbsDiffGe(
                address(rawTarget), "", 0, address(rawTargetB), "", 0, exact + 1
            );
        }
    }

    // -------------------------------------------------------------------------
    // 7. assertPreconditions(PreconditionBundle) & Safe Emergency Unwind Flow
    // -------------------------------------------------------------------------

    function _passingFullPreconditionBundle()
        internal
        view
        returns (HpmPostConditionGuardV2.PreconditionBundle memory b)
    {
        b.deadline = block.timestamp;

        b.codehashChangedChecks = new HpmPostConditionGuardV2.CodehashChangedCheck[](1);
        b.codehashChangedChecks[0] = HpmPostConditionGuardV2.CodehashChangedCheck({
            target: address(codeB), expectedOldCodehash: address(codeA).codehash
        });

        b.erc20BalanceAtMostChecks = new HpmPostConditionGuardV2.Erc20BalanceAtMostCheck[](1);
        b.erc20BalanceAtMostChecks[0] = HpmPostConditionGuardV2.Erc20BalanceAtMostCheck({
            token: address(tokenIn), account: ALICE, maxBalance: 100
        });

        b.erc4626ShareRateAtMostChecks =
            new HpmPostConditionGuardV2.Erc4626ShareRateAtMostCheck[](1);
        b.erc4626ShareRateAtMostChecks[0] = HpmPostConditionGuardV2.Erc4626ShareRateAtMostCheck({
            vault: address(vault), scaleShares: 1e18, maxAssetsOut: 0.95e18
        });

        b.staticCallUintLeChecks = new HpmPostConditionGuardV2.StaticCallUintLeCheck[](1);
        b.staticCallUintLeChecks[0] = HpmPostConditionGuardV2.StaticCallUintLeCheck({
            target: address(protoA),
            callData: abi.encodeCall(MockProtocolView.getRawWords, ()),
            wordOffset: 0,
            maxValue: 50
        });

        b.staticCallUintGeChecks = new HpmPostConditionGuardV2.StaticCallUintGeCheck[](1);
        b.staticCallUintGeChecks[0] = HpmPostConditionGuardV2.StaticCallUintGeCheck({
            target: address(protoB),
            callData: abi.encodeCall(MockProtocolView.getRawWords, ()),
            wordOffset: 0,
            minValue: 120
        });

        b.staticCallIntAbsDiffGeChecks =
            new HpmPostConditionGuardV2.StaticCallIntAbsDiffGeCheck[](1);
        b.staticCallIntAbsDiffGeChecks[0] = HpmPostConditionGuardV2.StaticCallIntAbsDiffGeCheck({
            targetA: address(protoA),
            callA: abi.encodeCall(MockProtocolView.getRawWords, ()),
            offA: 0,
            targetB: address(protoB),
            callB: abi.encodeCall(MockProtocolView.getRawWords, ()),
            offB: 0,
            minAbsDiff: 70
        });
    }

    function _setupPassingFullBundleState() internal {
        tokenIn.setBalance(ALICE, 100);
        vault.setRateWad(0.95e18);
        protoA.setWords(_singleWord(50));
        protoB.setWords(_singleWord(120));
    }

    function testPreconditionBundlePassesWhenAllSectionsHold() public {
        _setupPassingFullBundleState();
        guard.assertPreconditions(_passingFullPreconditionBundle());
    }

    function testPreconditionBundleRevertsOnEmptyBundleAndChecksDeadlineFirst() public {
        HpmPostConditionGuardV2.PreconditionBundle memory empty;
        empty.deadline = block.timestamp;
        HEVM.expectRevert(HpmPostConditionGuardV2.EmptyPreconditionBundle.selector);
        guard.assertPreconditions(empty);

        empty.deadline = block.timestamp - 1;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.DeadlineExpired.selector, block.timestamp, block.timestamp - 1
            )
        );
        guard.assertPreconditions(empty);
    }

    function testPreconditionBundleEnforcesEverySectionIndividually() public {
        _setupPassingFullBundleState();

        // 1. codehashChangedChecks fails
        HpmPostConditionGuardV2.PreconditionBundle memory b = _passingFullPreconditionBundle();
        b.codehashChangedChecks[0].expectedOldCodehash = address(codeB).codehash;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.CodehashUnchanged.selector,
                address(codeB),
                address(codeB).codehash
            )
        );
        guard.assertPreconditions(b);

        // 2. erc20BalanceAtMostChecks fails
        b = _passingFullPreconditionBundle();
        b.erc20BalanceAtMostChecks[0].maxBalance = 99;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.Erc20BalanceAboveMax.selector,
                address(tokenIn),
                ALICE,
                99,
                100
            )
        );
        guard.assertPreconditions(b);

        // 3. erc4626ShareRateAtMostChecks fails
        b = _passingFullPreconditionBundle();
        b.erc4626ShareRateAtMostChecks[0].maxAssetsOut = 0.95e18 - 1;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.Erc4626ShareRateAboveMax.selector,
                address(vault),
                1e18,
                0.95e18 - 1,
                0.95e18
            )
        );
        guard.assertPreconditions(b);

        // 4. staticCallUintLeChecks fails
        b = _passingFullPreconditionBundle();
        b.staticCallUintLeChecks[0].maxValue = 49;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallUintAboveMax.selector, address(protoA), 0, 49, 50
            )
        );
        guard.assertPreconditions(b);

        // 5. staticCallUintGeChecks fails
        b = _passingFullPreconditionBundle();
        b.staticCallUintGeChecks[0].minValue = 121;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallUintBelowMin.selector,
                address(protoB),
                0,
                121,
                120
            )
        );
        guard.assertPreconditions(b);

        // 6. staticCallIntAbsDiffGeChecks fails
        b = _passingFullPreconditionBundle();
        b.staticCallIntAbsDiffGeChecks[0].minAbsDiff = 71;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallIntAbsDiffBelowMin.selector,
                address(protoA),
                0,
                address(protoB),
                0,
                71,
                70
            )
        );
        guard.assertPreconditions(b);
    }

    function testSafeEmergencyUnwindBatchWithOpeningPreconditionAndClosingV1Snapshot() public {
        // Safe holds 1_000 tokenIn; router holds 950 tokenOut for emergency exit.
        tokenIn.setBalance(address(safe), 1000);
        tokenOut.setBalance(ROUTER, 950);

        HpmPostConditionGuardV2.PreconditionBundle memory pre;
        pre.deadline = block.timestamp + 60;
        pre.erc4626ShareRateAtMostChecks =
            new HpmPostConditionGuardV2.Erc4626ShareRateAtMostCheck[](1);
        pre.erc4626ShareRateAtMostChecks[0] = HpmPostConditionGuardV2.Erc4626ShareRateAtMostCheck({
            vault: address(vault), scaleShares: 1e18, maxAssetsOut: 0.98e18
        });

        address[] memory snapTokens = new address[](2);
        snapTokens[0] = address(tokenIn);
        snapTokens[1] = address(tokenOut);

        HpmPostConditionGuard.SnapshotPostConditionBundle memory post;
        post.deadline = block.timestamp + 60;
        post.snapshotMaxSpends = new HpmPostConditionGuard.SnapshotMaxSpendCheck[](1);
        post.snapshotMaxSpends[0] = HpmPostConditionGuard.SnapshotMaxSpendCheck({
            token: address(tokenIn), account: address(safe), maxSpend: 1000
        });
        post.snapshotBalanceDeltas = new HpmPostConditionGuard.SnapshotBalanceDeltaCheck[](1);
        post.snapshotBalanceDeltas[0] = HpmPostConditionGuard.SnapshotBalanceDeltaCheck({
            token: address(tokenOut), account: address(safe), minIncrease: 950, maxDecrease: 0
        });
        post.zeroAllowances = new HpmPostConditionGuard.ZeroAllowanceCheck[](1);
        post.zeroAllowances[0] = HpmPostConditionGuard.ZeroAllowanceCheck({
            token: address(tokenIn), owner: address(safe), spender: ROUTER
        });

        MockSafeExecutor.Call[] memory batch = new MockSafeExecutor.Call[](5);
        batch[0] = MockSafeExecutor.Call({
            target: address(guard),
            data: abi.encodeCall(HpmPostConditionGuardV2.assertPreconditions, (pre))
        });
        batch[1] = MockSafeExecutor.Call({
            target: address(guard),
            data: abi.encodeCall(
                HpmPostConditionGuard.snapshotBalances, (address(safe), snapTokens)
            )
        });
        batch[2] = MockSafeExecutor.Call({
            target: address(tokenIn),
            data: abi.encodeCall(MockV2ERC20.move, (address(safe), ROUTER, 1000))
        });
        batch[3] = MockSafeExecutor.Call({
            target: address(tokenOut),
            data: abi.encodeCall(MockV2ERC20.move, (ROUTER, address(safe), 950))
        });
        batch[4] = MockSafeExecutor.Call({
            target: address(guard),
            data: abi.encodeCall(HpmPostConditionGuard.assertSnapshotPostConditions, (post))
        });

        // Anti-bait check: while vault share rate is healthy (1.00e18 > 0.98e18), the emergency
        // unwind batch MUST revert at step 0 leaving balances untouched.
        vault.setRateWad(1.0e18);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.Erc4626ShareRateAboveMax.selector,
                address(vault),
                1e18,
                0.98e18,
                1.0e18
            )
        );
        safe.exec(batch);
        require(tokenIn.balanceOf(address(safe)) == 1000, "bait unwind must not move tokenIn");
        require(tokenOut.balanceOf(address(safe)) == 0, "bait unwind must not move tokenOut");

        // Live threat: vault share rate drops to 0.97e18 <= 0.98e18 -> full batch succeeds.
        vault.setRateWad(0.97e18);
        safe.exec(batch);
        require(tokenIn.balanceOf(address(safe)) == 0, "unwind should have spent tokenIn");
        require(tokenOut.balanceOf(address(safe)) == 950, "unwind should have received tokenOut");
    }

    function testPreconditionBundleChecksLaterElementsInMultiEntryArrays() public {
        _setupPassingFullBundleState();
        tokenOut.setBalance(ALICE, 500);

        HpmPostConditionGuardV2.PreconditionBundle memory b;
        b.deadline = block.timestamp;
        b.erc20BalanceAtMostChecks = new HpmPostConditionGuardV2.Erc20BalanceAtMostCheck[](2);
        b.erc20BalanceAtMostChecks[0] = HpmPostConditionGuardV2.Erc20BalanceAtMostCheck({
            token: address(tokenIn), account: ALICE, maxBalance: 100
        });
        b.erc20BalanceAtMostChecks[1] = HpmPostConditionGuardV2.Erc20BalanceAtMostCheck({
            token: address(tokenOut), account: ALICE, maxBalance: 500
        });
        guard.assertPreconditions(b);

        // Second check fails while first passes.
        b.erc20BalanceAtMostChecks[1].maxBalance = 499;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.Erc20BalanceAboveMax.selector,
                address(tokenOut),
                ALICE,
                499,
                500
            )
        );
        guard.assertPreconditions(b);
    }

    function testInheritedV1PostConditionsWorkOnV2Instance() public {
        tokenOut.setBalance(ALICE, 500);
        HpmPostConditionGuard.PostConditionBundle memory b;
        b.deadline = block.timestamp;
        b.codeChecks = new HpmPostConditionGuard.CodehashCheck[](1);
        b.codeChecks[0] = HpmPostConditionGuard.CodehashCheck({
            target: address(codeA), expectedHash: address(codeA).codehash
        });
        b.balanceFloors = new HpmPostConditionGuard.BalanceFloorCheck[](1);
        b.balanceFloors[0] = HpmPostConditionGuard.BalanceFloorCheck({
            token: address(tokenOut), account: ALICE, minPostBal: 500
        });
        guard.assertPostConditions(b);

        b.balanceFloors[0].minPostBal = 501;
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.MinBalanceNotMet.selector, address(tokenOut), ALICE, 501, 500
            )
        );
        guard.assertPostConditions(b);
    }

    // -------------------------------------------------------------------------
    // 9. Return-Bomb Bounded-Copy Regression Tests (C1-01)
    // -------------------------------------------------------------------------

    function _measureDirectZeroBufferStaticCallGas(address target)
        internal
        view
        returns (uint256 gasUsed)
    {
        uint256 gasBefore = gasleft();
        /// @solidity memory-safe-assembly
        assembly {
            pop(staticcall(gas(), target, 0, 0, 0, 0))
        }
        gasUsed = gasBefore - gasleft();
    }

    function testReturnBombStaticCallWordReadsSingleWordWithBoundedGas() public {
        // 512 KiB (16,384 words): copying the entire payload into caller memory costs > 570k gas,
        // whereas bounded 32-byte returndatacopy into scratch space adds < 25k gas overhead.
        uint256 bombSize = 512 * 1024;
        bombTarget.configure(bombSize, 0, 42, false);

        uint256 directGas = _measureDirectZeroBufferStaticCallGas(address(bombTarget));
        // Tight gas budget: enough for the target + bounded guard overhead, far less than 2x target
        // memory expansion required if the guard materialized the entire return buffer.
        uint256 tightBudget = directGas + 120_000;
        require(tightBudget < directGas * 2, "test budget must exclude full return-data copy");

        guard.assertStaticCallUintLe{gas: tightBudget}(address(bombTarget), hex"12345678", 0, 42);
        guard.assertStaticCallUintGe{gas: tightBudget}(address(bombTarget), hex"12345678", 0, 42);

        // Non-zero word offset near the start also succeeds under the tight budget.
        bombTarget.configure(bombSize, 7, 99, false);
        guard.assertStaticCallUintLe{gas: tightBudget}(address(bombTarget), hex"12345678", 7, 99);
        guard.assertStaticCallUintGe{gas: tightBudget}(address(bombTarget), hex"12345678", 7, 99);

        // Comparator breach still surfaces its exact custom error without running out of gas.
        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallUintAboveMax.selector,
                address(bombTarget),
                7,
                98,
                99
            )
        );
        guard.assertStaticCallUintLe{gas: tightBudget}(address(bombTarget), hex"12345678", 7, 98);
    }

    function testReturnBombStaticCallWordRevertingPayloadFailsCleanlyWithBoundedGas() public {
        uint256 bombSize = 512 * 1024;
        bombTarget.configure(bombSize, 0, 0, true);

        uint256 directGas = _measureDirectZeroBufferStaticCallGas(address(bombTarget));
        uint256 tightBudget = directGas + 120_000;
        require(tightBudget < directGas * 2, "test budget must exclude full revert-data copy");

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallFailed.selector, address(bombTarget)
            )
        );
        guard.assertStaticCallUintLe{gas: tightBudget}(address(bombTarget), hex"12345678", 0, 100);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallFailed.selector, address(bombTarget)
            )
        );
        guard.assertStaticCallUintGe{gas: tightBudget}(address(bombTarget), hex"12345678", 0, 0);
    }

    function testReturnBombStaticCallSingleUintRejectsHugeSuccessAndRevertWithBoundedGas() public {
        uint256 bombSize = 512 * 1024;

        // Huge successful payload (> 32 bytes) fails closed on returndatasize without copying.
        bombTarget.configure(bombSize, 0, 10, false);
        uint256 directSuccessGas = _measureDirectZeroBufferStaticCallGas(address(bombTarget));
        uint256 tightSuccessBudget = directSuccessGas + 120_000;
        require(
            tightSuccessBudget < directSuccessGas * 2,
            "test budget must exclude full return-data copy"
        );

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallInvalidReturnDataLength.selector,
                address(bombTarget),
                bombSize
            )
        );
        guard.assertErc20BalanceAtMost{gas: tightSuccessBudget}(address(bombTarget), ALICE, 100);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallInvalidReturnDataLength.selector,
                address(bombTarget),
                bombSize
            )
        );
        guard.assertErc4626ShareRateAtMost{gas: tightSuccessBudget}(address(bombTarget), 1e18, 1e18);

        // Huge reverting payload fails closed on StaticCallFailed without copying revert data.
        bombTarget.configure(bombSize, 0, 0, true);
        uint256 directRevertGas = _measureDirectZeroBufferStaticCallGas(address(bombTarget));
        uint256 tightRevertBudget = directRevertGas + 120_000;
        require(
            tightRevertBudget < directRevertGas * 2,
            "test budget must exclude full revert-data copy"
        );

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallFailed.selector, address(bombTarget)
            )
        );
        guard.assertErc20BalanceAtMost{gas: tightRevertBudget}(address(bombTarget), ALICE, 100);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuardV2.StaticCallFailed.selector, address(bombTarget)
            )
        );
        guard.assertErc4626ShareRateAtMost{gas: tightRevertBudget}(address(bombTarget), 1e18, 1e18);
    }

    function testReturnBombResolveProxyBeaconRejectsHugeSuccessAndRevertWithBoundedGas() public {
        uint256 bombSize = 512 * 1024;
        HpmPostConditionGuard guardV1 = new HpmPostConditionGuard();
        bytes4 beaconSelector = guardV1.STANDARD_BEACON_SELECTOR();

        HpmPostConditionGuard.CodehashCheck[] memory emptyC =
            new HpmPostConditionGuard.CodehashCheck[](0);
        HpmPostConditionGuard.DiamondFacetCheck[] memory emptyD =
            new HpmPostConditionGuard.DiamondFacetCheck[](0);
        HpmPostConditionGuard.BeaconCodehashCheck[] memory beaconChecks =
            new HpmPostConditionGuard.BeaconCodehashCheck[](1);
        beaconChecks[0] = HpmPostConditionGuard.BeaconCodehashCheck({
            proxy: address(bombTarget),
            expectedProxyHash: address(bombTarget).codehash,
            beaconLookupSelector: beaconSelector,
            expectedBeacon: address(codeA),
            expectedBeaconHash: address(codeA).codehash,
            expectedImplHash: address(codeB).codehash
        });

        // 1. Huge successful 512 KiB return-bomb payload fails closed on returndatasize without
        //    materializing the full buffer (both v1 and inherited v2).
        bombTarget.configure(bombSize, 0, uint256(uint160(address(codeA))), false);
        uint256 directSuccessGas = _measureDirectZeroBufferStaticCallGas(address(bombTarget));
        uint256 tightSuccessBudget = directSuccessGas + 120_000;
        require(
            tightSuccessBudget < directSuccessGas * 2,
            "test budget must exclude full return-data copy"
        );

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.BeaconProxyBindingUnverifiable.selector,
                address(bombTarget),
                beaconSelector
            )
        );
        guardV1.assertCodehashes{gas: tightSuccessBudget}(emptyC, beaconChecks, emptyD);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.BeaconProxyBindingUnverifiable.selector,
                address(bombTarget),
                beaconSelector
            )
        );
        guard.assertCodehashes{gas: tightSuccessBudget}(emptyC, beaconChecks, emptyD);

        // 2. Huge reverting 512 KiB payload fails closed without copying revert data.
        bombTarget.configure(bombSize, 0, 0, true);
        uint256 directRevertGas = _measureDirectZeroBufferStaticCallGas(address(bombTarget));
        uint256 tightRevertBudget = directRevertGas + 120_000;
        require(
            tightRevertBudget < directRevertGas * 2,
            "test budget must exclude full revert-data copy"
        );

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.BeaconProxyBindingUnverifiable.selector,
                address(bombTarget),
                beaconSelector
            )
        );
        guardV1.assertCodehashes{gas: tightRevertBudget}(emptyC, beaconChecks, emptyD);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                HpmPostConditionGuard.BeaconProxyBindingUnverifiable.selector,
                address(bombTarget),
                beaconSelector
            )
        );
        guard.assertCodehashes{gas: tightRevertBudget}(emptyC, beaconChecks, emptyD);
    }
}
