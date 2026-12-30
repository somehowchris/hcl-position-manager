"""Hermetic tests for scripts/base-anvil/verify.sh read parity and proxy handling.

Run with: python3 -I scripts/base-anvil/test_verify.py
"""

import base64
import concurrent.futures as cf
import contextlib
import http.server
import json
import os
from pathlib import Path
import selectors
import shutil
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
VERIFY_SH = REPO_ROOT / "scripts" / "base-anvil" / "verify.sh"
TLS_CLIENT_HELLO_PREFIX = bytes([0x16, 0x03])
_SERVER_POLL_INTERVAL = 0.005
_PORT_LOCK = threading.Lock()
_NEXT_PORT = 18762
_PORT_RANGE_END = 29999


def reserve_loopback_port():
    """Pick an unused non-ephemeral loopback TCP port (18762..29999) so parallel subtests
    never collide with verify.sh's default port (18760), e2e_fork.sh (18761), or Linux's
    outbound client ephemeral port range (32768..60999)."""
    global _NEXT_PORT
    with _PORT_LOCK:
        for _ in range(512):
            candidate = _NEXT_PORT
            _NEXT_PORT = 18762 if candidate >= _PORT_RANGE_END else candidate + 1
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                try:
                    probe.bind(("127.0.0.1", candidate))
                except OSError:
                    continue
                return candidate
    raise RuntimeError("unable to allocate unique non-ephemeral loopback port")

PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
)


def clean_proxy_env():
    env = dict(os.environ)
    for key in PROXY_ENV_KEYS:
        env.pop(key, None)
    return env


def abi_encode_uint(value):
    return "0x" + f"{value:064x}"


def abi_encode_string(text):
    raw = text.encode("utf-8")
    padded_len = ((len(raw) + 31) // 32) * 32
    padded = raw + bytes(padded_len - len(raw))
    return "0x" + f"{32:064x}" + f"{len(raw):064x}" + padded.hex()


def abi_encode_raw_string_bytes(raw_bytes):
    padded_len = ((len(raw_bytes) + 31) // 32) * 32
    padded = raw_bytes + bytes(padded_len - len(raw_bytes))
    return "0x" + f"{32:064x}" + f"{len(raw_bytes):064x}" + padded.hex()


def mock_call_result(to_addr, calldata, fault_mode="ok"):
    """Return (status_code, rpc_item_dict_without_id) for deterministic B20 queries."""
    sel = calldata[:10].lower()
    tag = to_addr[-4:].lower()

    if fault_mode == "http_500" and sel == "0x18160ddd":
        return 500, None
    if fault_mode == "both_revert" and sel == "0x18160ddd":
        return 200, {"error": {"code": -32000, "message": "execution reverted"}}
    if fault_mode == "empty_0x" and sel == "0x18160ddd":
        return 200, {"result": "0x"}
    if fault_mode == "invalid_utf8" and sel == "0x95d89b41":
        return 200, {"result": abi_encode_raw_string_bytes(bytes.fromhex("fffe"))}
    if fault_mode == "uint8_overflow" and sel == "0x313ce567":
        return 200, {"result": abi_encode_uint(256)}
    if fault_mode == "value_diff" and sel == "0x18160ddd":
        return 200, {"result": abi_encode_uint(999999)}

    if sel == "0x95d89b41":  # symbol()(string)
        return 200, {"result": abi_encode_string(f"SYM_{tag}")}
    if sel == "0x06fdde03":  # name()(string)
        return 200, {"result": abi_encode_string(f"Token {tag}")}
    if sel == "0x313ce567":  # decimals()(uint8)
        return 200, {"result": abi_encode_uint(18)}
    if sel == "0x18160ddd":  # totalSupply()(uint256)
        return 200, {"result": abi_encode_uint(10**18)}
    if sel == "0x70a08231":  # balanceOf(address)(uint256)
        return 200, {"result": abi_encode_uint(42_000_000)}
    if sel == "0xdd62ed3e":  # allowance(address,address)(uint256)
        return 200, {"result": abi_encode_uint(777)}
    if sel == "0xc6e6f592":  # convertToShares(uint256)(uint256)
        return 200, {"result": abi_encode_uint(99_999_999)}
    return 200, {"error": {"code": -32601, "message": f"unknown selector {sel}"}}


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


class MockRpcServer:
    """In-process loopback HTTP/1.1 keep-alive JSON-RPC server."""

    def __init__(self, fault_mode="ok", reject_batch=False, head_block=1000):
        self.fault_mode = fault_mode
        self.reject_batch = reject_batch
        self.head_block = head_block
        self.request_count = 0
        self.batch_request_count = 0
        self.lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _fmt, *_args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                payload = json.loads(raw)
                with parent.lock:
                    parent.request_count += 1
                    if isinstance(payload, list):
                        parent.batch_request_count += 1

                if isinstance(payload, list):
                    if parent.reject_batch:
                        body = b'{"error":"batching disabled"}'
                        self.send_response(400)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    items = []
                    for req in payload:
                        status, item = parent._handle_one(req)
                        if status != 200:
                            body = b"internal error"
                            self.send_response(status)
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            self.wfile.write(body)
                            return
                        items.append(item)
                    body = json.dumps(items).encode("utf-8")
                else:
                    status, item = parent._handle_one(payload)
                    if status != 200:
                        body = b"internal error"
                        self.send_response(status)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    body = json.dumps(item).encode("utf-8")

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        self._server = ReusableThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            args=(_SERVER_POLL_INTERVAL,),
            daemon=True,
        )

    def _handle_one(self, req):
        req_id = req.get("id")
        method = req.get("method")
        if method == "eth_blockNumber":
            return 200, {"jsonrpc": "2.0", "id": req_id, "result": hex(self.head_block)}
        if method == "eth_call":
            call_obj = req["params"][0]
            status, body = mock_call_result(call_obj["to"], call_obj["data"], self.fault_mode)
            if status != 200:
                return status, None
            out = {"jsonrpc": "2.0", "id": req_id}
            out.update(body)
            return 200, out
        return 200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "method not found"}}

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_exc):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


class RawProxyTrap:
    """Loopback TCP listener recording raw initial bytes sent to a proxy socket."""

    def __init__(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(16)
        self._sock.setblocking(False)
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._stop = threading.Event()
        self.connections = []
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self):
        sel = selectors.DefaultSelector()
        sel.register(self._sock, selectors.EVENT_READ, data="accept")
        sel.register(self._wake_r, selectors.EVENT_READ, data="wake")
        try:
            while not self._stop.is_set():
                for key, _ in sel.select():
                    if key.data == "wake":
                        return
                    try:
                        conn, _ = self._sock.accept()
                    except OSError:
                        continue
                    try:
                        conn.settimeout(1.5)
                        data = conn.recv(4096)
                    except OSError:
                        data = b""
                    finally:
                        try:
                            conn.close()
                        except OSError:
                            pass
                    with self._lock:
                        self.connections.append(data)
        finally:
            sel.close()

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_exc):
        self._stop.set()
        try:
            self._wake_w.sendall(b"x")
        except OSError:
            pass
        self._thread.join(timeout=5)
        for sock in (self._sock, self._wake_r, self._wake_w):
            try:
                sock.close()
            except OSError:
                pass


def extract_keepalive_pool_class():
    """Load _KeepAlivePool from verify.sh without running the script body."""
    text = VERIFY_SH.read_text(encoding="utf-8")
    marker_start = "python3 -I - \"$BIN/anvil\" \"$BIN/cast\" \"$RPC\" \"$port\" <<'PY'\n"
    start = text.index(marker_start) + len(marker_start)
    end = text.index("\nPY\n", start)
    py_src = text[start:end]
    # Keep only imports and definitions up to `_KeepAlivePool` (before `first_line`).
    cutoff = py_src.index("\ndef first_line(")
    prefix = py_src[:cutoff]
    # Strip the argv/env parsing lines that expect CLI arguments.
    lines = []
    for line in prefix.splitlines():
        if line.startswith(("node_bin,", "port =", "fork_url =", "workers =", "batch_size =", "timeout_raw =", "timeout_s =")):
            continue
        lines.append(line)
    ns = {}
    exec("\n".join(lines), ns)
    return ns["_KeepAlivePool"]


def write_executable(path, content):
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def build_stub_bin_dir(tmp_dir, node_fault="ok", cast_mode="stub", cast_log=None):
    """Create a temporary BASE_ANVIL_BIN_DIR containing stub node and stub/real cast."""
    bin_dir = Path(tmp_dir) / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    node_script = f"""#!{sys.executable} -I
import http.server, json, signal, socketserver, sys

FAULT = {node_fault!r}
if FAULT == "early_crash":
    sys.exit(1)

port = 18760
args = sys.argv[1:]
for idx, arg in enumerate(args):
    if arg == "--port" and idx + 1 < len(args):
        port = int(args[idx + 1])

def abi_uint(v):
    return "0x" + f"{{v:064x}}"

def abi_str(s):
    b = s.encode("utf-8")
    pad = ((len(b) + 31) // 32) * 32
    return "0x" + f"{{32:064x}}" + f"{{len(b):064x}}" + (b + bytes(pad - len(b))).hex()

def abi_raw(raw):
    pad = ((len(raw) + 31) // 32) * 32
    return "0x" + f"{{32:064x}}" + f"{{len(raw):064x}}" + (raw + bytes(pad - len(raw))).hex()

def eval_call(to_addr, data):
    sel = data[:10].lower()
    tag = to_addr[-4:].lower()
    if FAULT == "both_revert" and sel == "0x18160ddd":
        return 200, {{"error": {{"code": -32000, "message": "execution reverted"}}}}
    if FAULT == "empty_0x" and sel == "0x18160ddd":
        return 200, {{"result": "0x"}}
    if FAULT == "invalid_utf8" and sel == "0x95d89b41":
        return 200, {{"result": abi_raw(bytes.fromhex("fffe"))}}
    if FAULT == "uint8_overflow" and sel == "0x313ce567":
        return 200, {{"result": abi_uint(256)}}
    if FAULT == "value_diff" and sel == "0x18160ddd":
        return 200, {{"result": abi_uint(999999)}}
    if sel == "0x95d89b41":
        return 200, {{"result": abi_str(f"SYM_{{tag}}")}}
    if sel == "0x06fdde03":
        return 200, {{"result": abi_str(f"Token {{tag}}")}}
    if sel == "0x313ce567":
        return 200, {{"result": abi_uint(18)}}
    if sel == "0x18160ddd":
        return 200, {{"result": abi_uint(10**18)}}
    if sel == "0x70a08231":
        return 200, {{"result": abi_uint(42_000_000)}}
    if sel == "0xdd62ed3e":
        return 200, {{"result": abi_uint(777)}}
    if sel == "0xc6e6f592":
        return 200, {{"result": abi_uint(99_999_999)}}
    return 200, {{"error": {{"code": -32601, "message": "unknown"}}}}

class Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *_a):
        pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        req = json.loads(self.rfile.read(n))
        def one(r):
            m = r.get("method")
            if m == "eth_blockNumber":
                return {{"jsonrpc": "2.0", "id": r.get("id"), "result": "0x3e3"}}
            if m == "eth_call":
                _, item = eval_call(r["params"][0]["to"], r["params"][0]["data"])
                out = {{"jsonrpc": "2.0", "id": r.get("id")}}
                out.update(item)
                return out
            return {{"jsonrpc": "2.0", "id": r.get("id"), "error": {{"code": -32601, "message": "bad"}}}}
        body = json.dumps([one(x) for x in req] if isinstance(req, list) else one(req)).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

srv = Srv(("127.0.0.1", port), H)
def _stop(_sig, _frame):
    raise SystemExit(0)
signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)
try:
    srv.serve_forever()
finally:
    srv.server_close()
"""
    write_executable(bin_dir / "anvil", node_script)

    cast_path = bin_dir / "cast"
    if cast_mode == "real":
        real_cast = shutil.which("cast")
        if not real_cast:
            raise unittest.SkipTest("real cast binary not available on PATH")
        os.symlink(real_cast, cast_path)
    else:
        log_path = str(cast_log) if cast_log else ""
        # Zero-fork pure-bash stub avoids spawning 51 Python interpreters per fallback subtest
        # while logging exact JSON argument arrays and emitting bit-identical responses and exit codes.
        escaped_log = log_path.replace("'", "'\\''")
        cast_script = f"""#!/usr/bin/env bash
LOG_PATH='{escaped_log}'
if [ -n "$LOG_PATH" ]; then
  line="["
  first=1
  for a in "$@"; do
    esc=${{a//\\\\/\\\\\\\\}}
    esc=${{esc//\\"/\\\\\\"}}
    if [ "$first" -eq 1 ]; then
      line="$line\\"$esc\\""
      first=0
    else
      line="$line, \\"$esc\\""
    fi
  done
  printf '%s]\\n' "$line" >> "$LOG_PATH"
fi

[ "$#" -gt 0 ] || exit 2
case "$1" in
  block-number)
    printf '1000\\n'
    exit 0
    ;;
  call)
    addr=$2
    sig=$3
    tag=${{addr: -4}}
    tag=${{tag,,}}
    case "$sig" in
      'symbol()(string)') printf '"SYM_%s"\\n' "$tag" ;;
      'name()(string)') printf '"Token %s"\\n' "$tag" ;;
      'decimals()(uint8)') printf '18\\n' ;;
      'totalSupply()(uint256)') printf '1000000000000000000\\n' ;;
      'balanceOf(address)(uint256)') printf '42000000\\n' ;;
      'allowance(address,address)(uint256)') printf '777\\n' ;;
      'convertToShares(uint256)(uint256)') printf '99999999\\n' ;;
      *) printf 'unknown sig %s\\n' "$sig" >&2; exit 1 ;;
    esac
    exit 0
    ;;
esac
exit 2
"""
        write_executable(cast_path, cast_script)

    return bin_dir


class VerifyProxyAndParityTests(unittest.TestCase):
    def run_verify_reads(self, bin_dir, rpc_url, extra_env=None, read_port=None):
        env = clean_proxy_env()
        env["BASE_ANVIL_BIN_DIR"] = str(bin_dir)
        env["BASE_RPC_URL"] = rpc_url
        if read_port is not None:
            env["READ_PORT"] = str(read_port)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(VERIFY_SH), "reads"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )

    def test_https_proxy_zero_plaintext_connect_with_real_cast(self):
        if not shutil.which("cast"):
            self.skipTest("real cast binary not available on PATH")
        cases = [
            ("HTTPS_PROXY_https_rpc", "https://mainnet.base.org", "HTTPS_PROXY"),
            ("ALL_PROXY_https_rpc", "https://mainnet.base.org", "ALL_PROXY"),
            ("HTTP_PROXY_http_rpc", "http://rpc.example.invalid:8545", "HTTP_PROXY"),
        ]
        b64_creds = base64.b64encode(b"proxyuser:pw12")

        def run_case(case):
            label, rpc_url, env_key = case
            port = reserve_loopback_port()
            with tempfile.TemporaryDirectory() as tmp, RawProxyTrap() as trap:
                bin_dir = build_stub_bin_dir(tmp, cast_mode="real")
                proxy_url = f"https://proxyuser:pw12@127.0.0.1:{trap.port}"
                proc = self.run_verify_reads(
                    bin_dir,
                    rpc_url,
                    extra_env={env_key: proxy_url, "READ_TIMEOUT": "10"},
                    read_port=port,
                )
                return label, proc, list(trap.connections)

        with cf.ThreadPoolExecutor(max_workers=len(cases)) as ex:
            results = list(ex.map(run_case, cases))

        for label, proc, connections in results:
            with self.subTest(case=label):
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("could not read the chain head", proc.stderr)
                self.assertGreaterEqual(
                    len(connections),
                    1,
                    f"{label}: expected cast to contact HTTPS proxy via TLS",
                )
                for payload in connections:
                    self.assertEqual(
                        payload[:2],
                        TLS_CLIENT_HELLO_PREFIX,
                        f"{label}: expected TLS ClientHello (0x16 0x03), got {payload[:48]!r}",
                    )
                    self.assertNotIn(b"CONNECT", payload)
                    self.assertNotIn(b"Proxy-Authorization", payload)
                    self.assertNotIn(b"proxyuser", payload)
                    self.assertNotIn(b"pw12", payload)
                    self.assertNotIn(b64_creds, payload)

    def test_non_http_proxy_variants_fallback_to_cast_without_plaintext_socket(self):
        cases = [
            ("HTTPS_PROXY_https", "https://rpc.example.invalid", {"HTTPS_PROXY": "https://proxyuser:pw12@127.0.0.1:{port}"}),
            ("https_proxy_https", "https://rpc.example.invalid", {"https_proxy": "https://proxyuser:pw12@127.0.0.1:{port}"}),
            ("ALL_PROXY_https", "https://rpc.example.invalid", {"ALL_PROXY": "https://proxyuser:pw12@127.0.0.1:{port}"}),
            ("all_proxy_https", "https://rpc.example.invalid", {"all_proxy": "https://proxyuser:pw12@127.0.0.1:{port}"}),
            ("HTTP_PROXY_https", "http://rpc.example.invalid:8545", {"HTTP_PROXY": "https://proxyuser:pw12@127.0.0.1:{port}"}),
            ("ALL_PROXY_socks5", "https://rpc.example.invalid", {"ALL_PROXY": "socks5://127.0.0.1:{port}"}),
        ]

        def run_case(case):
            label, rpc_url, env_tmpl = case
            port = reserve_loopback_port()
            with tempfile.TemporaryDirectory() as tmp, RawProxyTrap() as trap:
                cast_log = Path(tmp) / "cast.log"
                bin_dir = build_stub_bin_dir(tmp, cast_mode="stub", cast_log=cast_log)
                extra_env = {k: v.format(port=trap.port) for k, v in env_tmpl.items()}
                proc = self.run_verify_reads(bin_dir, rpc_url, extra_env=extra_env, read_port=port)
                logged = [json.loads(line) for line in cast_log.read_text(encoding="utf-8").splitlines()]
                return label, rpc_url, proc, list(trap.connections), logged

        with cf.ThreadPoolExecutor(max_workers=len(cases)) as ex:
            results = list(ex.map(run_case, cases))

        for label, rpc_url, proc, connections, logged in results:
            with self.subTest(case=label):
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"{label} failed:\nstdout={proc.stdout}\nstderr={proc.stderr}",
                )
                self.assertEqual(
                    connections,
                    [],
                    f"{label}: Python must never contact non-http proxy socket in plaintext",
                )
                self.assertIn("ALL CHECKS PASSED", proc.stdout)
                self.assertEqual(logged[0], ["block-number", "--rpc-url", rpc_url])
                self.assertEqual(len(logged), 51)  # 1 block-number + 50 eth_call queries

    def test_keepalive_pool_defense_in_depth_proxy_matrix(self):
        pool_cls = extract_keepalive_pool_class()

        @contextlib.contextmanager
        def make_pool(extra_env, use_proxies=True):
            old_env = dict(os.environ)
            try:
                for key in PROXY_ENV_KEYS:
                    os.environ.pop(key, None)
                os.environ.update(extra_env)
                with pool_cls(timeout=5, use_proxies=use_proxies) as pool:
                    yield pool
            finally:
                os.environ.clear()
                os.environ.update(old_env)

        with RawProxyTrap() as trap:
            https_proxy = f"https://proxyuser:pw12@127.0.0.1:{trap.port}"
            socks_proxy = f"socks5://127.0.0.1:{trap.port}"
            http_proxy = f"http://proxyuser:pw12@127.0.0.1:{trap.port}"

            # HTTPS proxy for https:// and http:// targets must be refused before any socket opens.
            for env_map, target_url in [
                ({"HTTPS_PROXY": https_proxy}, "https://mainnet.base.org"),
                ({"ALL_PROXY": https_proxy}, "https://mainnet.base.org"),
                ({"HTTP_PROXY": https_proxy}, "http://rpc.example.invalid:8545"),
                ({"ALL_PROXY": https_proxy}, "http://rpc.example.invalid:8545"),
                ({"ALL_PROXY": socks_proxy}, "https://mainnet.base.org"),
                ({"HTTPS_PROXY": socks_proxy}, "https://mainnet.base.org"),
            ]:
                with make_pool(env_map) as pool:
                    self.assertFalse(pool.can_handle_url(target_url), f"should reject {env_map} -> {target_url}")
                    with self.assertRaises(ValueError):
                        pool.post_json(target_url, b'{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}')

            self.assertEqual(trap.connections, [], "rejected proxy schemes must never open a socket")

            # NO_PROXY bypass restores direct HTTP pool eligibility.
            with make_pool({"HTTPS_PROXY": https_proxy, "NO_PROXY": "mainnet.base.org"}) as pool:
                self.assertTrue(pool.can_handle_url("https://mainnet.base.org"))

            # Standard http:// proxy remains eligible for the fast pool.
            with make_pool({"HTTPS_PROXY": http_proxy}) as pool:
                self.assertTrue(pool.can_handle_url("https://mainnet.base.org"))

            # Local fork pool (use_proxies=False) ignores proxy env vars completely.
            with make_pool({"HTTP_PROXY": https_proxy, "ALL_PROXY": https_proxy}, use_proxies=False) as pool:
                self.assertTrue(pool.can_handle_url("http://127.0.0.1:18760"))

        # Verify standard http:// forward proxy still works end-to-end on the fast pool.
        seen_headers = []
        seen_paths = []

        class ForwardProxyHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                seen_paths.append(self.path)
                seen_headers.append(dict(self.headers))
                body = b'{"jsonrpc":"2.0","id":1,"result":"0x3e8"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        proxy_srv = ReusableThreadingHTTPServer(("127.0.0.1", 0), ForwardProxyHandler)
        proxy_port = proxy_srv.server_address[1]
        proxy_thread = threading.Thread(
            target=proxy_srv.serve_forever,
            args=(_SERVER_POLL_INTERVAL,),
            daemon=True,
        )
        proxy_thread.start()
        try:
            with make_pool({"HTTP_PROXY": f"http://proxyuser:pw12@127.0.0.1:{proxy_port}"}) as pool:
                resp = pool.post_json(
                    "http://rpc.example.invalid:8545/v1",
                    b'{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}',
                )
            self.assertEqual(resp["result"], "0x3e8")
            self.assertEqual(seen_paths, ["http://rpc.example.invalid:8545/v1"])
            self.assertEqual(
                seen_headers[0].get("Proxy-Authorization"),
                "Basic " + base64.b64encode(b"proxyuser:pw12").decode("ascii"),
            )
        finally:
            proxy_srv.shutdown()
            proxy_srv.server_close()
            proxy_thread.join(timeout=5)

    def test_no_proxy_bypass_keeps_fast_http_pool(self):
        with tempfile.TemporaryDirectory() as tmp, MockRpcServer() as chain, RawProxyTrap() as trap:
            cast_log = Path(tmp) / "cast.log"
            bin_dir = build_stub_bin_dir(tmp, cast_mode="stub", cast_log=cast_log)
            proc = self.run_verify_reads(
                bin_dir,
                chain.url,
                extra_env={
                    "HTTP_PROXY": f"https://proxyuser:pw12@127.0.0.1:{trap.port}",
                    "NO_PROXY": "127.0.0.1",
                },
            )
            self.assertEqual(proc.returncode, 0, f"NO_PROXY bypass failed:\n{proc.stdout}\n{proc.stderr}")
            self.assertIn("ALL CHECKS PASSED", proc.stdout)
            self.assertEqual(trap.connections, [])
            self.assertFalse(cast_log.exists(), "expected zero cast spawns when NO_PROXY bypasses HTTPS proxy")

    def test_hermetic_read_parity_batched_and_batch_fallback(self):
        def run_case(reject_batch):
            port = reserve_loopback_port()
            with tempfile.TemporaryDirectory() as tmp, MockRpcServer(reject_batch=reject_batch) as chain:
                cast_log = Path(tmp) / "cast.log"
                bin_dir = build_stub_bin_dir(tmp, cast_mode="stub", cast_log=cast_log)
                proc = self.run_verify_reads(bin_dir, chain.url, read_port=port)
                return reject_batch, proc, cast_log.exists(), chain.request_count, chain.batch_request_count

        with cf.ThreadPoolExecutor(max_workers=2) as ex:
            results = list(ex.map(run_case, (False, True)))

        for reject_batch, proc, cast_called, req_count, batch_count in results:
            with self.subTest(reject_batch=reject_batch):
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"parity failed (reject_batch={reject_batch}):\n{proc.stdout}\n{proc.stderr}",
                )
                self.assertIn("ALL CHECKS PASSED", proc.stdout)
                ok_lines = [line for line in proc.stdout.splitlines() if line.startswith("   ok   ")]
                self.assertEqual(len(ok_lines), 50)
                self.assertFalse(cast_called, "expected zero cast spawns on direct HTTP RPC")
                if not reject_batch:
                    self.assertLessEqual(req_count, 10)
                    self.assertGreaterEqual(batch_count, 5)
                else:
                    self.assertGreaterEqual(req_count, 51)

    def test_seven_fail_closed_fault_modes(self):
        fault_cases = [
            ("value_diff", "ok", "value_diff", "DIFF "),
            ("both_revert", "both_revert", "both_revert", "FAIL "),
            ("empty_0x", "ok", "empty_0x", "FAIL "),
            ("http_500", "http_500", "ok", "FAIL "),
            ("invalid_utf8", "ok", "invalid_utf8", "FAIL "),
            ("uint8_overflow", "ok", "uint8_overflow", "FAIL "),
            ("early_node_crash", "ok", "early_crash", "local fork node exited before becoming ready"),
        ]

        def run_case(case):
            label, chain_fault, node_fault, expected_marker = case
            port = reserve_loopback_port()
            with tempfile.TemporaryDirectory() as tmp, MockRpcServer(fault_mode=chain_fault) as chain:
                bin_dir = build_stub_bin_dir(tmp, node_fault=node_fault, cast_mode="stub")
                proc = self.run_verify_reads(bin_dir, chain.url, read_port=port)
                return label, expected_marker, proc

        with cf.ThreadPoolExecutor(max_workers=len(fault_cases)) as ex:
            results = list(ex.map(run_case, fault_cases))

        for label, expected_marker, proc in results:
            with self.subTest(fault=label):
                self.assertNotEqual(proc.returncode, 0, f"{label} must fail closed")
                combined = proc.stdout + "\n" + proc.stderr
                self.assertIn(expected_marker, combined, f"{label} missing expected marker {expected_marker!r}")

    def test_invalid_read_port_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = build_stub_bin_dir(tmp, cast_mode="stub")
            for bad_port in ("0", "65536", "abc", "-1"):
                with self.subTest(read_port=bad_port):
                    proc = self.run_verify_reads(bin_dir, "http://127.0.0.1:1", read_port=bad_port)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn("invalid READ_PORT", proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
