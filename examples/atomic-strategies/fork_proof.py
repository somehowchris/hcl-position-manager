#!/usr/bin/env python3
"""Sign local fork transactions for plans emitted by the experimental HCL compiler."""

import argparse
import http.client
import json
import socket
import subprocess
import tempfile
import time
import urllib.parse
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

_UINT256_MAX = (1 << 256) - 1
_MASK64 = (1 << 64) - 1
_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_SELECTOR_CACHE: dict[str, str] = {}
_RECEIPT_POLL_INITIAL_SECS = 0.005
_RECEIPT_POLL_MAX_SECS = 0.05
_RECEIPT_POLL_TIMEOUT_SECS = 6.0


def command(*args):
    return subprocess.check_output(args, text=True, timeout=90).strip()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def keccak256_bytes(data: bytes) -> bytes:
    """Compute Ethereum Keccak-256 (0x01 domain-separation pad) with stdlib only."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    rem = len(padded) % rate
    if rem:
        padded.extend(b"\x00" * (rate - rem))
    padded[-1] |= 0x80
    lanes = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for idx in range(rate // 8):
            lanes[idx % 5][idx // 5] ^= int.from_bytes(block[idx * 8:(idx + 1) * 8], "little")
        for rc in _KECCAK_RC:
            c = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
            d = [
                c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & _MASK64)
                for x in range(5)
            ]
            for x in range(5):
                for y in range(5):
                    lanes[x][y] ^= d[x]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    rot = _KECCAK_ROT[x][y]
                    val = lanes[x][y]
                    b[y][(2 * x + 3 * y) % 5] = ((val << rot) | (val >> (64 - rot))) & _MASK64 if rot else val
            for x in range(5):
                for y in range(5):
                    lanes[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
            lanes[0][0] ^= rc
    out = bytearray()
    for idx in range(4):
        out.extend(lanes[idx % 5][idx // 5].to_bytes(8, "little"))
    return bytes(out)


def keccak256_hex(hex_str: str) -> str:
    raw = hex_str.removeprefix("0x")
    require(len(raw) % 2 == 0, f"odd-length hex payload: {hex_str[:32]}")
    return "0x" + keccak256_bytes(bytes.fromhex(raw)).hex()


def selector_hex(signature: str) -> str:
    cached = _SELECTOR_CACHE.get(signature)
    if cached is None:
        cached = "0x" + keccak256_bytes(signature.encode("ascii"))[:4].hex()
        _SELECTOR_CACHE[signature] = cached
    return cached


def _encode_address(address: str) -> str:
    raw = address.removeprefix("0x").lower()
    require(len(raw) == 40, f"invalid address: {address}")
    bytes.fromhex(raw)
    return raw.rjust(64, "0")


def _encode_uint256(value) -> str:
    number = int(value, 0) if isinstance(value, str) else int(value)
    require(0 <= number <= _UINT256_MAX, f"uint256 out of range: {value}")
    return f"{number:064x}"


def _encode_bytes32(value: str) -> str:
    raw = value.removeprefix("0x").lower()
    require(len(raw) == 64, f"invalid bytes32: {value}")
    bytes.fromhex(raw)
    return raw


def _encode_dynamic_bytes(hex_value: str) -> str:
    raw = hex_value.removeprefix("0x")
    require(len(raw) % 2 == 0, f"odd-length bytes literal: {hex_value}")
    data = bytes.fromhex(raw)
    padded_len = ((len(data) + 31) // 32) * 32
    return _encode_uint256(len(data)) + data.hex().ljust(padded_len * 2, "0")


def _encode_tuple_uint256(tuple_str: str, expected_len: int) -> str:
    stripped = tuple_str.strip()
    require(stripped.startswith("(") and stripped.endswith(")"), f"invalid tuple arg: {tuple_str}")
    parts = [part.strip() for part in stripped[1:-1].split(",")]
    require(len(parts) == expected_len, f"expected {expected_len} tuple fields, got {len(parts)}")
    return "".join(_encode_uint256(part) for part in parts)


def encode_constructor_args(pin: dict, mode: int) -> str:
    """ABI-encode AtomicPosition constructor (address x5, bytes32, uint8)."""
    require(0 <= mode <= 255, f"uint8 mode out of range: {mode}")
    return (
        _encode_address(pin["aave"])
        + _encode_address(MORPHO)
        + _encode_address(pin["weth"])
        + _encode_address(pin["usdc"])
        + _encode_address(pin["router"])
        + _encode_bytes32(pin["market"])
        + _encode_uint256(mode)
    )


def encode_calldata(signature: str, args) -> str:
    """Pure-Python ABI encoder for known strategy signatures with `cast calldata` fallback."""
    sel = selector_hex(signature)
    if signature in ("fingerprint()", "balances()"):
        require(len(args) == 0, f"{signature} takes no arguments")
        return sel
    if signature in ("getReserveAToken(address)", "balanceOf(address)"):
        require(len(args) == 1, f"{signature} takes 1 argument")
        return sel + _encode_address(args[0])
    if signature == "allowance(address,address)":
        require(len(args) == 2, f"{signature} takes 2 arguments")
        return sel + _encode_address(args[0]) + _encode_address(args[1])
    if signature == OPEN:
        require(len(args) == 1, f"{signature} takes 1 tuple argument")
        return sel + _encode_tuple_uint256(args[0], 15)
    if signature == CLOSE:
        require(len(args) == 1, f"{signature} takes 1 tuple argument")
        return sel + _encode_tuple_uint256(args[0], 6)
    if signature == "executeOperation(address,uint256,uint256,address,bytes)":
        require(len(args) == 5, f"{signature} takes 5 arguments")
        return (
            sel
            + _encode_address(args[0])
            + _encode_uint256(args[1])
            + _encode_uint256(args[2])
            + _encode_address(args[3])
            + _encode_uint256(5 * 32)
            + _encode_dynamic_bytes(args[4])
        )
    if signature == "onMorphoFlashLoan(uint256,bytes)":
        require(len(args) == 2, f"{signature} takes 2 arguments")
        return sel + _encode_uint256(args[0]) + _encode_uint256(2 * 32) + _encode_dynamic_bytes(args[1])
    return command("cast", "calldata", signature, *args)


def _next_poll_sleep(current: float) -> float:
    return min(current * 2.0, _RECEIPT_POLL_MAX_SECS)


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
        self._host = parsed.hostname
        self._port = parsed.port
        self._path = parsed.path or "/"
        self._conn: http.client.HTTPConnection | None = None
        self._rpc_id = 0

        chain_hex, latest_hex, block = self.rpc_batch([
            ("eth_chainId", ()),
            ("eth_blockNumber", ()),
            ("eth_getBlockByNumber", (hex(self.pin["block"]), False)),
        ])
        require(int(chain_hex, 16) == chain, "wrong chain")
        require(int(latest_hex, 16) == self.pin["block"], "wrong fork height")
        require(block is not None and block["hash"] == self.pin["hash"], "wrong fork hash")
        require(Path(mnemonic_path).is_file(), "supply a file for the ephemeral fork wallet")
        self.owner = command("cast", "wallet", "address", "--mnemonic", mnemonic_path)
        require(int(self.rpc("eth_getBalance", self.owner, "latest"), 16) >= 3 * 10**18,
                "fork wallet requires genesis funding")

    def close(self):
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def _ensure_conn(self) -> http.client.HTTPConnection:
        if self._conn is None or self._conn.sock is None:
            conn = http.client.HTTPConnection(self._host, self._port, timeout=50)
            conn.connect()
            if conn.sock is not None:
                # Disable Nagle so HTTPConnection's split header+body writes never stall 40 ms on loopback.
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._conn = conn
        return self._conn

    def _post_json(self, payload, *, idempotent: bool = True):
        body = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json", "Connection": "keep-alive"}
        attempts = 2 if idempotent else 1
        for attempt in range(attempts):
            try:
                conn = self._ensure_conn()
                conn.request("POST", self._path, body=body, headers=headers)
                response = conn.getresponse()
                raw = response.read()
                if response.status != 200:
                    self.close()
                    raise RuntimeError(f"local RPC HTTP {response.status}: {raw[:200]!r}")
                return json.loads(raw)
            except (http.client.HTTPException, ConnectionError, BrokenPipeError, TimeoutError, OSError):
                self.close()
                if attempt + 1 >= attempts:
                    raise
        raise RuntimeError("unreachable")

    def rpc(self, method, *params, expect_revert=False, idempotent=True):
        self._rpc_id += 1
        reply = self._post_json(
            {"jsonrpc": "2.0", "id": self._rpc_id, "method": method, "params": params},
            idempotent=idempotent,
        )
        if expect_revert:
            require("error" in reply, f"{method} unexpectedly succeeded")
            return reply["error"]
        if "error" in reply:
            raise RuntimeError(f"{method}: {reply['error']}")
        return reply["result"]

    def rpc_batch(self, calls):
        if not calls:
            return []
        requests = []
        ids = []
        for method, params in calls:
            self._rpc_id += 1
            ids.append(self._rpc_id)
            requests.append({"jsonrpc": "2.0", "id": self._rpc_id, "method": method, "params": params})
        replies = self._post_json(requests, idempotent=True)
        require(isinstance(replies, list) and len(replies) == len(calls),
                "unexpected JSON-RPC batch response shape")
        by_id = {}
        for item in replies:
            require(isinstance(item, dict) and "id" in item, "malformed JSON-RPC batch item")
            rid = item["id"]
            require(rid not in by_id, f"duplicate JSON-RPC batch id {rid}")
            by_id[rid] = item
        results = []
        for rid, (method, _) in zip(ids, calls, strict=True):
            require(rid in by_id, f"missing JSON-RPC batch reply for {method} (id={rid})")
            reply = by_id[rid]
            if "error" in reply:
                raise RuntimeError(f"{method}: {reply['error']}")
            results.append(reply["result"])
        return results

    def call(self, target, signature, *args, value=0, expect_revert=False):
        tx = {"from": self.owner, "to": target, "gas": hex(GAS_LIMIT),
              "data": encode_calldata(signature, args), "value": hex(value)}
        return self.rpc("eth_call", tx, "latest", expect_revert=expect_revert)

    def uints_batch(self, call_specs):
        requests = [
            ("eth_call", ({"from": self.owner, "to": target, "gas": hex(GAS_LIMIT),
                           "data": encode_calldata(signature, args), "value": "0x0"}, "latest"))
            for target, signature, args in call_specs
        ]
        results = self.rpc_batch(requests)
        parsed = []
        for data, (_, signature, _) in zip(results, call_specs, strict=True):
            if len(data) < 66 or (len(data) - 2) % 64:
                raise RuntimeError(f"invalid ABI result for {signature}")
            parsed.append([int(data[index:index + 64], 16) for index in range(2, len(data), 64)])
        return parsed

    def uints(self, target, signature, *args):
        return self.uints_batch([(target, signature, args)])[0]

    def send(self, *, target=None, signature=None, args=(), code=None, value=0, success=True):
        nonce_hex, header = self.rpc_batch([
            ("eth_getTransactionCount", (self.owner, "pending")),
            ("eth_getBlockByNumber", ("latest", False)),
        ])
        nonce = int(nonce_hex, 16)
        next_block = int(header["number"], 16) + 1
        gas_price = 2 * int(header["baseFeePerGas"], 16) + 10**9
        expected = code if code else encode_calldata(signature, args)
        options = ["--chain-id", str(self.chain), "--nonce", str(nonce),
                   "--gas-limit", str(GAS_LIMIT), "--gas-price", str(gas_price), "--legacy",
                   "--value", str(value), "--mnemonic", self.mnemonic_path]
        payload = ["--create", code] if code else [target, expected]
        raw = command("cast", "mktx", *options, *payload)
        require(raw.startswith("0x"), "expected signed transaction bytes")
        tx_hash = self.rpc("eth_sendRawTransaction", raw, idempotent=False)
        deadline_mono = time.monotonic() + _RECEIPT_POLL_TIMEOUT_SECS
        poll_sleep = _RECEIPT_POLL_INITIAL_SECS
        while True:
            height = int(self.rpc("eth_blockNumber"), 16)
            for number in range(next_block, height + 1):
                block = self.rpc("eth_getBlockByNumber", hex(number), False)
                if tx_hash not in block["transactions"]:
                    continue
                receipt, tx = self.rpc_batch([
                    ("eth_getTransactionReceipt", (tx_hash,)),
                    ("eth_getTransactionByHash", (tx_hash,)),
                ])
                require(receipt is not None, "missing local receipt")
                require(int(receipt["status"], 16) == int(success), f"unexpected receipt for {tx_hash}")
                require(success or not receipt["logs"], "reverted transaction emitted logs")
                require(tx["from"].lower() == self.owner.lower(), "unexpected signer")
                require(tx["input"].lower() == expected.lower() and int(tx["value"], 16) == value,
                        "mined calldata or value differs from the planned payload")
                receipt["proofInputHash"] = keccak256_hex(expected)
                return receipt
            next_block = max(next_block, height + 1)
            remaining = deadline_mono - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(poll_sleep, remaining))
            poll_sleep = _next_poll_sleep(poll_sleep)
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
    constructor = encode_constructor_args(pin, plan["mode"])
    deployment = fork.send(code="0x" + bytecode + constructor)
    actor = deployment["contractAddress"]
    equity = int(plan["equity"])
    a_weth_raw, a_usdc_raw = fork.rpc_batch([
        ("eth_call", ({"from": fork.owner, "to": pin["aave"], "gas": hex(GAS_LIMIT),
                       "data": encode_calldata("getReserveAToken(address)", (pin["weth"],)), "value": "0x0"}, "latest")),
        ("eth_call", ({"from": fork.owner, "to": pin["aave"], "gas": hex(GAS_LIMIT),
                       "data": encode_calldata("getReserveAToken(address)", (pin["usdc"],)), "value": "0x0"}, "latest")),
    ])
    a_weth = "0x" + a_weth_raw[-40:]
    a_usdc = "0x" + a_usdc_raw[-40:]
    lenders = [(pin["weth"], a_weth), (pin["usdc"], a_usdc), (pin["usdc"], MORPHO),
               (pin["weth"], MORPHO)]

    def owner_balances():
        results = fork.uints_batch([
            (pin["weth"], "balanceOf(address)", (fork.owner,)),
            (pin["usdc"], "balanceOf(address)", (fork.owner,)),
        ])
        return [results[0][0], results[1][0]]

    def state():
        specs = [
            (actor, "fingerprint()", ()),
            (pin["weth"], "balanceOf(address)", (fork.owner,)),
            (pin["usdc"], "balanceOf(address)", (fork.owner,)),
            *[(token, "balanceOf(address)", (lender,)) for token, lender in lenders],
        ]
        results = fork.uints_batch(specs)
        return (results[0], [results[1][0], results[2][0]], [item[0] for item in results[3:]])

    def failed(signature, args, reason, value=0, after_flash=False):
        values = args if isinstance(args, tuple) else (args,)
        previous = state()
        error = fork.call(actor, signature, *values, value=value, expect_revert=True)
        selector = selector_hex(reason)
        require(str(error.get("data", "")).startswith(selector),
                f"expected {reason}, observed {error}")
        receipt = fork.send(target=actor, signature=signature, args=values, value=value, success=False)
        require(state() == previous, "failure changed protocol positions or token balances")
        if after_flash:
            lender = (pin["aave"] if plan["mode"] == 0 else MORPHO).lower()
            flash = selector_hex("flashLoanSimple(address,address,uint256,bytes,uint16)"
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
    post_specs = [
        (pin["weth"], "balanceOf(address)", (fork.owner,)),
        (pin["usdc"], "balanceOf(address)", (fork.owner,)),
        (actor, "fingerprint()", ()),
        *[(token, "allowance(address,address)", (actor, lender))
          for token in (pin["weth"], pin["usdc"])
          for lender in (pin["aave"], MORPHO, pin["router"])],
    ]
    post = fork.uints_batch(post_specs)
    out = [new - old for old, new in zip(prior, [post[0][0], post[1][0]], strict=True)]
    require(post[2] == [0] * 8, "nonzero position after unwind")
    require(out[0] >= int(plan["close"][4]), "equity output below floor")
    for allowance in post[3:]:
        require(allowance == [0], "residual lender allowance")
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
    with LocalFork(args.rpc, args.chain, args.mnemonic_file) as fork:
        for name, plan in plans.items():
            if args.strategy is None or args.strategy == name:
                report[name] = run_strategy(fork, plan, bytecode)
        chain_id = fork.chain
        pin = fork.pin
    print(json.dumps({"chain": chain_id, "pin": pin, "results": report}, indent=2))


if __name__ == "__main__":
    main()
