// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract Token {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        move(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 remaining = allowance[from][msg.sender] - amount;
        allowance[from][msg.sender] = remaining;
        emit Approval(from, msg.sender, remaining);
        move(from, to, amount);
        return true;
    }

    function move(address from, address to, uint256 amount) private {
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}

contract Pool {
    uint256 private payout;
    uint256 private work;
    uint256 private visits;

    function swap(address token, address to) external returns (uint256) {
        require(visits++ == 0, "overlay write leaked");
        require(payout != 0, "analytical winner reverts");
        for (uint256 i; i < work; ++i) {
            assembly { mstore(0, xor(i, gas())) }
        }
        require(Token(token).transfer(to, payout));
        return payout;
    }
}

contract Router {
    address private pool;

    function swapExactTokensForTokens(
        uint256 amount, uint256, address[] calldata path, address recipient, uint256
    ) external returns (uint256[] memory amounts) {
        require(path.length == 2);
        require(Token(path[0]).transferFrom(msg.sender, pool, amount));
        amounts = new uint256[](2);
        amounts[0] = amount;
        amounts[1] = Pool(pool).swap(path[1], recipient);
    }
}

contract Executor {
    struct Call { address target; bool allowFailure; bytes data; }
    struct Result { bool success; bytes returnData; }
    bytes32 private root;

    function aggregate3(Call[] calldata calls) external payable returns (Result[] memory results) {
        results = new Result[](calls.length);
        for (uint256 i; i < calls.length; ++i) {
            (bool ok, bytes memory ret) = calls[i].target.call(calls[i].data);
            require(ok || calls[i].allowFailure, "aggregate subcall failed");
            results[i] = Result(ok, ret);
        }
    }

    function execute(bytes32[] calldata commands, bytes[] memory state)
        external payable returns (bytes[] memory)
    {
        return run(commands, state);
    }

    function executeAndReturnData11818653(
        bytes32[] calldata commands, bytes[] memory state, uint128 bitmap, bytes32[] calldata proof
    ) external returns (bool, bytes memory) {
        bytes memory stateHashes;
        for (uint256 i; i < state.length; ++i) {
            if ((uint256(bitmap) & (uint256(1) << (127 - i))) != 0) {
                stateHashes = bytes.concat(stateHashes, state[i]);
            }
        }
        bytes32 leaf = keccak256(abi.encode(
            keccak256(abi.encodePacked(commands)), keccak256(stateHashes), bitmap
        ));
        require(proof.length == 0 && leaf == root, "inactive instruction root");
        return (true, abi.encode(run(commands, state)));
    }

    function run(bytes32[] calldata commands, bytes[] memory state)
        private returns (bytes[] memory)
    {
        for (uint256 position; position < commands.length; ++position) {
            bytes32 command = commands[position];
            uint8 flags = uint8(command[4]);
            require(flags == 1 || flags == 2, "test fixture supports CALL and STATICCALL");
            bytes32 arguments = command << 40;
            uint256 count;
            while (count < 6 && arguments[count] != 0xff) { ++count; }
            bytes memory head;
            bytes memory tail;
            for (uint256 i; i < count; ++i) {
                uint8 slot = uint8(arguments[i]);
                if (slot & 0x80 == 0) {
                    head = bytes.concat(head, state[slot]);
                } else {
                    head = bytes.concat(head, bytes32(count * 32 + tail.length));
                    tail = bytes.concat(tail, state[slot & 0x7f]);
                }
            }
            bytes memory data = bytes.concat(bytes4(command), head, tail);
            address target = address(uint160(uint256(command)));
            bool ok;
            bytes memory ret;
            if (flags == 1) {
                (ok, ret) = target.call(data);
            } else {
                (ok, ret) = target.staticcall(data);
            }
            if (!ok) {
                assembly { revert(add(ret, 32), mload(ret)) }
            }
            uint8 output = uint8(command[11]);
            if (output != 0xff) { state[output] = ret; }
        }
        return state;
    }
}
