#!/usr/bin/env python3
"""Sign local fork transactions for plans emitted by the experimental HCL compiler."""

import argparse
import json
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MORPHO = "0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb"
GAS_LIMIT = 8_000_000
OPEN = "open((" + ",".join(["uint256"] * 15) + "))"
CLOSE = "close((uint256,uint256,uint256,uint256,uint256,uint256))"
PINS = {
    1: {
        "block": 26531114,
        "hash": "0x70c435060f9130868f561ff2cbae4fbc723a8d7ee2406ebf9a84e3e865f9b972",
        "aave": "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2",
        "weth": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
        "usdc": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
        "router": "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45",
        "market": "0x94b823e6bd8ea533b4e33fbc307faea0b307301bc48763acc4d4aa4def7636cd",
    },
    8453: {
        "block": 64432506,
        "hash": "0x2b0588010af9decee41d25d42241aa5b3736579246b804655e73f82ffc420d65",
        "aave": "0xA238Dd80C259a72e81d7e4664a9801593F98d1c5",
        "weth": "0x4200000000000000000000000000000000000006",
        "usdc": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "router": "0x2626664c2603336E57B271c5C0b26F421741e481",
        "market": "0x8793cf302b8ffd655ab97bd1c695dbd967807e8367a65cb2f4edaf1380ba1bda",
    },
}


def command(*args):
    return subprocess.check_output(args, text=True, timeout=90).strip()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


class LocalFork:
    def __init__(self, url, chain, mnemonic_path):
        parsed = urllib.parse.urlsplit(url)
        require(parsed.scheme == "http" and parsed.hostname == "127.0.0.1"
                and parsed.port and parsed.path in ("", "/") and not parsed.username
                and not parsed.query and not parsed.fragment, "use a loopback Anvil URL")
        self.url = url
        self.chain = chain
        self.mnemonic_path = mnemonic_path
        self.pin = PINS[chain]
        require(int(self.rpc("eth_chainId"), 16) == chain, "wrong chain")
        fork = self.rpc("anvil_nodeInfo")["forkConfig"]
        require(fork["forkBlockNumber"] == self.pin["block"], "wrong fork height")
        block = self.rpc("eth_getBlockByNumber", hex(self.pin["block"]), False)
        require(block["hash"] == self.pin["hash"], "wrong fork hash")
        require(Path(mnemonic_path).is_file(), "supply a file for the ephemeral fork wallet")
        self.owner = command("cast", "wallet", "address", "--mnemonic", mnemonic_path)
        require(int(self.rpc("eth_getBalance", self.owner, "latest"), 16) >= 3 * 10**18,
                "fork wallet requires genesis funding")

    def rpc(self, method, *params, expect_revert=False):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        request = urllib.request.Request(self.url, body.encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=50) as response:
            reply = json.load(response)
        if expect_revert:
            require("error" in reply, f"{method} unexpectedly succeeded")
            return reply["error"]
        if "error" in reply:
            raise RuntimeError(f"{method}: {reply['error']}")
        return reply["result"]

    def call(self, target, signature, *args, value=0, expect_revert=False):
        tx = {"from": self.owner, "to": target, "gas": hex(GAS_LIMIT),
              "data": command("cast", "calldata", signature, *args), "value": hex(value)}
        return self.rpc("eth_call", tx, "latest", expect_revert=expect_revert)

    def uints(self, target, signature, *args):
        data = self.call(target, signature, *args)
        if len(data) < 66 or (len(data) - 2) % 64:
            raise RuntimeError(f"invalid ABI result for {signature}")
        return [int(data[index:index + 64], 16) for index in range(2, len(data), 64)]

    def send(self, *, target=None, signature=None, args=(), code=None, value=0, success=True):
        nonce = int(self.rpc("eth_getTransactionCount", self.owner, "pending"), 16)
        header = self.rpc("eth_getBlockByNumber", "latest", False)
        next_block = int(header["number"], 16) + 1
        gas_price = 2 * int(header["baseFeePerGas"], 16) + 10**9
        options = ["--rpc-url", self.url, "--chain-id", str(self.chain), "--nonce", str(nonce),
                   "--gas-limit", str(GAS_LIMIT), "--gas-price", str(gas_price), "--legacy",
                   "--value", str(value), "--mnemonic", self.mnemonic_path]
        payload = ["--create", code] if code else [target, signature, *args]
        expected = code if code else command("cast", "calldata", signature, *args)
        raw = command("cast", "mktx", *options, *payload)
        require(raw.startswith("0x"), "expected signed transaction bytes")
        tx_hash = self.rpc("eth_sendRawTransaction", raw)
        for attempt in range(60):
            height = int(self.rpc("eth_blockNumber"), 16)
            for number in range(next_block, height + 1):
                block = self.rpc("eth_getBlockByNumber", hex(number), False)
                if tx_hash not in block["transactions"]:
                    continue
                receipt = self.rpc("eth_getTransactionReceipt", tx_hash)
                require(receipt is not None, "missing local receipt")
                require(int(receipt["status"], 16) == int(success), f"unexpected receipt for {tx_hash}")
                require(success or not receipt["logs"], "reverted transaction emitted logs")
                tx = self.rpc("eth_getTransactionByHash", tx_hash)
                require(tx["from"].lower() == self.owner.lower(), "unexpected signer")
                require(tx["input"].lower() == expected.lower() and int(tx["value"], 16) == value,
                        "mined calldata or value differs from the planned payload")
                receipt["proofInputHash"] = command("cast", "keccak", expected)
                return receipt
            next_block = max(next_block, height + 1)
            if attempt in (3, 15):
                # A clock operation only. The mined transaction remains the exact signed payload.
                self.rpc("evm_mine")
            time.sleep(0.1)
        raise RuntimeError("timed out waiting for the local receipt")

    def deadline(self):
        block = self.rpc("eth_getBlockByNumber", "latest", False)
        return str(int(block["timestamp"], 16) + 600)


def tuple_arg(args, deadline):
    return "(" + ",".join([*args, deadline]) + ")"


def compact(receipt):
    return {
        "hash": receipt["transactionHash"],
        "block_hash": receipt["blockHash"],
        "input_hash": receipt["proofInputHash"],
        "gas": int(receipt["gasUsed"], 16),
        "status": int(receipt["status"], 16),
        "logs": len(receipt["logs"]),
    }


def run_strategy(fork, plan, bytecode):
    pin = fork.pin
    constructor = command(
        "cast", "abi-encode", "f(address,address,address,address,address,bytes32,uint8)",
        pin["aave"], MORPHO, pin["weth"], pin["usdc"], pin["router"], pin["market"], str(plan["mode"]),
    )
    deployment = fork.send(code="0x" + bytecode + constructor.removeprefix("0x"))
    actor = deployment["contractAddress"]
    equity = int(plan["equity"])
    a_weth = "0x" + fork.call(pin["aave"], "getReserveAToken(address)", pin["weth"])[-40:]
    a_usdc = "0x" + fork.call(pin["aave"], "getReserveAToken(address)", pin["usdc"])[-40:]
    lenders = [(pin["weth"], a_weth), (pin["usdc"], a_usdc), (pin["usdc"], MORPHO),
               (pin["weth"], MORPHO)]

    def owner_balances():
        return [fork.uints(pin[token], "balanceOf(address)", fork.owner)[0]
                for token in ("weth", "usdc")]

    def state():
        return (fork.uints(actor, "fingerprint()"), owner_balances(),
                [fork.uints(token, "balanceOf(address)", lender)[0] for token, lender in lenders])

    def failed(signature, args, reason, value=0, after_flash=False):
        values = args if isinstance(args, tuple) else (args,)
        previous = state()
        error = fork.call(actor, signature, *values, value=value, expect_revert=True)
        selector = command("cast", "sig", reason)
        require(str(error.get("data", "")).startswith(selector),
                f"expected {reason}, observed {error}")
        receipt = fork.send(target=actor, signature=signature, args=values, value=value, success=False)
        require(state() == previous, "failure changed protocol positions or token balances")
        if after_flash:
            lender = (pin["aave"] if plan["mode"] == 0 else MORPHO).lower()
            flash = command("cast", "sig", "flashLoanSimple(address,address,uint256,bytes,uint16)"
                            if plan["mode"] == 0 else "flashLoan(address,uint256,bytes)")
            trace = fork.rpc("debug_traceTransaction", receipt["transactionHash"], {"tracer": "callTracer"})
            require(any(call.get("to", "").lower() == lender and call.get("input", "").startswith(flash)
                        and not call.get("error") for call in trace.get("calls", [])),
                    "late failure did not follow a successful lender return")
        return compact(receipt)

    # The high health floor is checked by the outer call after the lender returns.
    excessive_health = plan["open"].copy()
    excessive_health[7] = str(10**24)
    rejected_open = failed(OPEN, tuple_arg(excessive_health, fork.deadline()), "Bounds()", equity,
                           after_flash=True)

    opens = tuple_arg(plan["open"], fork.deadline())
    fork.call(actor, OPEN, opens, value=equity)
    opened = fork.send(target=actor, signature=OPEN, args=(opens,), value=equity)
    balances = fork.uints(actor, "balances()")
    require(balances[2] > 0, "Aave debt missing")
    if plan["mode"] == 0:
        require(balances[0] >= int(plan["open"][4]) and balances[1] == 0
                and balances[3:] == [0, 0], "wrong same-venue balances")
    else:
        require(balances[0] >= int(plan["open"][11]) and balances[1] >= int(plan["open"][9])
                and balances[3] > 0 and balances[4] >= int(plan["open"][4]), "wrong cross-venue balances")

    # A lower application-level debt cap fails inside the callback.
    below_debt = plan["close"].copy()
    below_debt[2] = "1"
    rejected_repay = failed(CLOSE, tuple_arg(below_debt, fork.deadline()), "Bounds()")
    # An impossible minimum rejects after both positions have been unwound and the lender repaid.
    excess_floor = plan["close"].copy()
    excess_floor[4] = str(2 * equity)
    rejected_unwind = failed(CLOSE, tuple_arg(excess_floor, fork.deadline()), "Bounds()",
                             after_flash=True)
    if plan["mode"] == 0:
        unauthorized = failed("executeOperation(address,uint256,uint256,address,bytes)",
                              (pin["weth"], "0", "0", actor, "0x"), "UnexpectedCallback()")
    else:
        unauthorized = failed("onMorphoFlashLoan(uint256,bytes)", ("0", "0x"), "UnexpectedCallback()")

    closes = tuple_arg(plan["close"], fork.deadline())
    prior = owner_balances()
    fork.call(actor, CLOSE, closes)
    closed = fork.send(target=actor, signature=CLOSE, args=(closes,))
    out = [new - old for old, new in zip(prior, owner_balances(), strict=True)]
    require(fork.uints(actor, "fingerprint()") == [0] * 8, "nonzero position after unwind")
    require(out[0] >= int(plan["close"][4]), "equity output below floor")
    for token in (pin["weth"], pin["usdc"]):
        for lender in (pin["aave"], MORPHO, pin["router"]):
            require(fork.uints(token, "allowance(address,address)", actor, lender) == [0],
                    "residual lender allowance")
    return {
        "deployment": compact(deployment), "opening": compact(opened),
        "closing": compact(closed), "opened_balances": balances, "owner_output": out,
        "reverted_open": rejected_open, "reverted_repay": rejected_repay,
        "reverted_unwind": rejected_unwind, "reverted_callback": unauthorized,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc", required=True)
    parser.add_argument("--chain", required=True, type=int, choices=PINS)
    parser.add_argument("--mnemonic-file", required=True)
    parser.add_argument("--solc", default="solc")
    parser.add_argument("--strategy", choices=("one_venue", "two_venues"))
    args = parser.parse_args()
    fork = LocalFork(args.rpc, args.chain, args.mnemonic_file)
    plans = json.loads(command(
        "cargo", "run", "--quiet", "--locked", "--manifest-path", str(ROOT / "Cargo.toml"),
        "--", str(ROOT / "strategies.hcl"),
    ))
    with tempfile.TemporaryDirectory(prefix="hpm-atomic-solc-") as output:
        command(
            args.solc, "--via-ir", "--optimize", "--evm-version", "cancun", "--bin",
            "-o", output, str(ROOT / "contracts/AtomicPosition.sol"),
        )
        bytecode = (Path(output) / "AtomicPosition.bin").read_text().strip()
    report = {}
    for name, plan in plans.items():
        if args.strategy is None or args.strategy == name:
            report[name] = run_strategy(fork, plan, bytecode)
    print(json.dumps({"chain": fork.chain, "pin": fork.pin, "results": report}, indent=2))


if __name__ == "__main__":
    main()
