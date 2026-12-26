#!/usr/bin/env python3
"""Parity and transport regression tests for examples/atomic-strategies/fork_proof.py."""

import http.client
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import fork_proof as fp

HAS_CAST = shutil.which("cast") is not None


class KeccakAndAbiParityTests(unittest.TestCase):
    def test_keccak256_known_ethereum_vectors(self):
        # Standard Ethereum Keccak-256 vectors (NOT NIST SHA3-256).
        self.assertEqual(
            fp.keccak256_hex("0x"),
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        self.assertEqual(
            "0x" + fp.keccak256_bytes(b"balanceOf(address)").hex(),
            "0x70a08231b98ef4ca268c9cc3f6b4590e4bfec28280db06bb5d45e689f2a360be",
        )
        self.assertEqual(
            "0x" + fp.keccak256_bytes(b"abc").hex(),
            "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        )
        self.assertEqual(
            "0x" + fp.keccak256_bytes(b"a" * 200).hex(),
            "0x96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d",
        )
        # Multi-block input spanning the 136-byte Keccak-256 rate boundary.
        for length in (0, 1, 135, 136, 137, 271, 272, 273):
            payload = bytes((i * 37) & 0xFF for i in range(length))
            got = fp.keccak256_hex("0x" + payload.hex())
            if HAS_CAST:
                expected = subprocess.check_output(
                    ["cast", "keccak", "0x" + payload.hex()], text=True
                ).strip()
                self.assertEqual(got, expected, f"mismatch at length={length}")

    def test_selectors_and_all_static_abi_encoders(self):
        pin = fp.PINS[1]
        actor = "0x" + "77" * 20
        open_tuple = fp.tuple_arg([str(i * 10**18 + 7) for i in range(14)], "1735000600")
        close_tuple = fp.tuple_arg([str(i * 10**18 + 9) for i in range(5)], "1735000600")

        # Golden selectors verified against Solidity ABI spec.
        self.assertEqual(fp.selector_hex("balanceOf(address)"), "0x70a08231")
        self.assertEqual(fp.selector_hex("allowance(address,address)"), "0xdd62ed3e")
        self.assertEqual(fp.selector_hex("Bounds()"), "0xc899e836")
        self.assertEqual(fp.selector_hex("UnexpectedCallback()"), "0xdab1e993")

        cases = [
            ("fingerprint()", ()),
            ("balances()", ()),
            ("getReserveAToken(address)", (pin["weth"],)),
            ("balanceOf(address)", (actor,)),
            ("allowance(address,address)", (actor, fp.MORPHO)),
            (fp.OPEN, (open_tuple,)),
            (fp.CLOSE, (close_tuple,)),
            ("executeOperation(address,uint256,uint256,address,bytes)", (pin["weth"], "0", "0", actor, "0x")),
            ("executeOperation(address,uint256,uint256,address,bytes)", (pin["weth"], "123", "456", actor, "0xdeadbeef")),
            ("onMorphoFlashLoan(uint256,bytes)", ("0", "0x")),
            ("onMorphoFlashLoan(uint256,bytes)", ("999999", "0x0102030405")),
        ]
        for sig, args in cases:
            got = fp.encode_calldata(sig, args)
            self.assertTrue(got.startswith(fp.selector_hex(sig)))
            if HAS_CAST:
                expected = subprocess.check_output(
                    ["cast", "calldata", sig, *args], text=True
                ).strip()
                self.assertEqual(got.lower(), expected.lower(), f"ABI mismatch for {sig}")

        for mode in (0, 1):
            ctor_got = "0x" + fp.encode_constructor_args(pin, mode)
            if HAS_CAST:
                ctor_exp = subprocess.check_output(
                    [
                        "cast", "abi-encode",
                        "f(address,address,address,address,address,bytes32,uint8)",
                        pin["aave"], fp.MORPHO, pin["weth"], pin["usdc"],
                        pin["router"], pin["market"], str(mode),
                    ],
                    text=True,
                ).strip()
                self.assertEqual(ctor_got.lower(), ctor_exp.lower(), f"constructor mismatch mode={mode}")

        for sig in (
            "Bounds()",
            "UnexpectedCallback()",
            "flashLoanSimple(address,address,uint256,bytes,uint16)",
            "flashLoan(address,uint256,bytes)",
        ):
            if HAS_CAST:
                self.assertEqual(
                    fp.selector_hex(sig),
                    subprocess.check_output(["cast", "sig", sig], text=True).strip(),
                )

    def test_adaptive_poll_backoff(self):
        d = fp._RECEIPT_POLL_INITIAL_SECS
        seq = [d]
        for _ in range(5):
            d = fp._next_poll_sleep(d)
            seq.append(d)
        self.assertEqual(seq, [0.005, 0.01, 0.02, 0.04, 0.05, 0.05])


class TransportAndBatchTests(unittest.TestCase):
    def _make_stub_fork(self, port: int) -> fp.LocalFork:
        fork = object.__new__(fp.LocalFork)
        fork.url = f"http://127.0.0.1:{port}"
        fork.chain = 1
        fork.mnemonic_path = ""
        fork.pin = fp.PINS[1]
        fork._host = "127.0.0.1"
        fork._port = port
        fork._path = "/"
        fork._conn = None
        fork._rpc_id = 0
        fork.owner = "0x" + "11" * 20
        return fork

    def test_batch_out_of_order_sorting_errors_and_tcp_nodelay(self):
        state = {"drop_next": False, "conns": 0, "send_raw_hits": 0}

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def setup(self):
                super().setup()
                state["conns"] += 1

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                if state["drop_next"]:
                    state["drop_next"] = False
                    self.close_connection = True
                    self.connection.close()
                    return
                payload = json.loads(body)
                if isinstance(payload, list):
                    # Deliberately reverse response order to verify ID-based reordering.
                    replies = []
                    for item in reversed(payload):
                        if item["method"] == "fail_me":
                            replies.append({"jsonrpc": "2.0", "id": item["id"], "error": {"code": -32000, "message": "boom"}})
                        else:
                            replies.append({"jsonrpc": "2.0", "id": item["id"], "result": f"ok:{item['method']}"})
                    encoded = json.dumps(replies).encode()
                else:
                    if payload["method"] == "eth_sendRawTransaction":
                        state["send_raw_hits"] += 1
                    encoded = json.dumps({"jsonrpc": "2.0", "id": payload["id"], "result": "0x1"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        fork = self._make_stub_fork(port)
        try:
            # Verify out-of-order batch replies are mapped strictly back to call order.
            res = fork.rpc_batch([("m_a", ()), ("m_b", ()), ("m_c", ())])
            self.assertEqual(res, ["ok:m_a", "ok:m_b", "ok:m_c"])

            # Verify TCP_NODELAY is enabled on the keep-alive socket.
            assert fork._conn is not None and fork._conn.sock is not None
            self.assertEqual(fork._conn.sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY), 1)
            self.assertEqual(state["conns"], 1)

            # Verify read-only call reconnects cleanly on sudden peer disconnect.
            state["drop_next"] = True
            self.assertEqual(fork.rpc("eth_blockNumber"), "0x1")
            self.assertEqual(state["conns"], 2)

            # Verify non-idempotent eth_sendRawTransaction NEVER silently retries on transport drop.
            state["drop_next"] = True
            with self.assertRaises((http.client.HTTPException, ConnectionError, OSError)):
                fork.rpc("eth_sendRawTransaction", "0x00", idempotent=False)
            self.assertEqual(state["send_raw_hits"], 0)

            # Verify per-item batch JSON-RPC error propagates cleanly.
            with self.assertRaisesRegex(RuntimeError, "fail_me"):
                fork.rpc_batch([("m_a", ()), ("fail_me", ())])
        finally:
            fork.close()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
