// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IHpmCoreInterfaces
/// @notice Clean-room minimal Solidity interfaces for execution backends,
///         cross-chain intents (ERC-7683), and Makina/Weiroll interoperability.
///         Contains zero third-party BUSL-1.1 source code.

/// @notice Canonical Weiroll VM execution interface.
interface IWeirollVM {
    function execute(bytes32[] calldata commands, bytes[] memory state)
        external
        payable
        returns (bytes[] memory);
}

/// @notice Pre-Makina MediciV1 Merkle-guarded Weiroll Executor interface.
///         State transition preimage: keccak256(abi.encode(commandsHash, stateHash, stateBitmap))
///         (with MSB-first uint128 bitmap, bit i = 0x8000...0000 >> i; verified against active root).
interface IMerkleWeirollExecutor {
    function merkleRootScripts() external view returns (bytes32);

    function execute(
        bytes32[] calldata commands,
        bytes[] memory state,
        uint128 stateBitmap,
        bytes32[] memory proof
    ) external returns (bool);

    function executeAndReturnData(
        bytes32[] calldata commands,
        bytes[] memory state,
        uint128 stateBitmap,
        bytes32[] memory proof
    ) external returns (bool, bytes memory);
}

/// @notice Minimal ERC-7683 Origin Settler interface for cross-chain intent bridges (Across v3, etc.).
struct OnchainCrossChainOrder {
    uint32 fillDeadline;
    bytes32 orderDataType;
    bytes orderData;
}

interface IERC7683OriginSettler {
    function open(OnchainCrossChainOrder calldata order) external payable;
}

/// @notice Minimal ERC-7802 Superchain cross-chain token interface.
interface IERC7802 {
    function crosschainMint(address to, uint256 amount) external;
    function crosschainBurn(address from, uint256 amount) external;
}
