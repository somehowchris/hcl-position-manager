#!/usr/bin/env bash
# Checks that the pinned base-anvil build behaves like Base mainnet for B20 tokens.
#
#   1. conformance  Base's own base-std suite, run against the real precompiles (in-process)
#   2. read parity  a forked node versus the live chain at the same block
#   3. end to end   a local dev key buys a stock token, moves it and deposits into a Makina vault
#   4. replay       real mainnet transactions re-executed locally; status and gasUsed must match
#
# Read-only towards mainnet. Uses no impersonation and no balance cheats.
#
# usage: verify.sh [conformance|reads|e2e|replay ...]     (no argument runs the first three, and replay
#        too when BASE_LOGS_RPC_URL is set)
# env:   BASE_ANVIL_BIN_DIR  directory with the pinned anvil/cast/forge (default: install.sh target)
#        BASE_RPC_URL        Base RPC serving state for recent blocks (default https://mainnet.base.org)
#        BASE_LOGS_RPC_URL   log-capable archive Base RPC for replay's 1,500-block eth_getLogs scan; no
#                            default (mainnet.base.org refuses the scan), so replay refuses to run without it
#        REPLAY_SAMPLE       how many router-style transactions to replay (default 40)
#        READ_WORKERS        concurrent RPC workers per endpoint in reads (default 8)
#        READ_BATCH_SIZE     max eth_call items per JSON-RPC batch in reads (default 10; 1 disables batching)
#        READ_PORT           local loopback port for the forked anvil node in reads (default 18760)
#        REPLAY_WORKERS      concurrent cast-run workers forwarded to replay_diff.py (default 2)
# Public endpoints rate-limit and differ in what they serve. Point both at your own RPC if you can.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BASE_ANVIL_BIN_DIR:-${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/v1.5.1}
RPC=${BASE_RPC_URL:-https://mainnet.base.org}
LOGS_RPC=${BASE_LOGS_RPC_URL:-}
SAMPLE=${REPLAY_SAMPLE:-40}
REPLAY_WORKERS=${REPLAY_WORKERS:-2}
BASE_STD_TAG=v2.0.0-Denim
BASE_STD_COMMIT=a2954a8d576fd1ccfc8dceed8801c555280662f8
[ -x "$BIN/anvil" ] || { echo "no pinned build in $BIN; run install.sh first" >&2; exit 1; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT
STEPS=("$@")
if [ ${#STEPS[@]} -eq 0 ]; then
  STEPS=(conformance reads e2e)
  if [ -n "$LOGS_RPC" ]; then STEPS+=(replay); else echo "replay not run: BASE_LOGS_RPC_URL is unset (it needs a log-capable archive RPC)"; echo; fi
fi
FAILED=0

conformance() {
  echo "== 1. conformance: base-std $BASE_STD_TAG against the real precompiles"
  git clone --quiet --depth 1 --branch "$BASE_STD_TAG" --recurse-submodules --shallow-submodules \
    https://github.com/base/base-std.git "$WORK/base-std" 2>/dev/null
  [ "$(git -C "$WORK/base-std" rev-parse HEAD)" = "$BASE_STD_COMMIT" ] || { echo "   base-std tag moved; refusing to run" >&2; return 1; }
  # A run against the Solidity mocks would prove nothing, so confirm LIVE PRECOMPILE mode from the
  # single full `-vv` run (which includes test/unit/B20/erc20/* without running forge test twice).
  # (Output goes to a file first: `grep -q` on a pipe would kill forge early and trip pipefail.)
  (cd "$WORK/base-std" && FOUNDRY_BASE=true "$BIN/forge" test -vv >"$WORK/suite.log" 2>&1) || true
  grep -q "LIVE PRECOMPILE mode" "$WORK/suite.log" || { echo "   suite did not run against the real precompiles" >&2; return 1; }
  local line
  line=$(grep -E "^Ran [0-9]+ test suites" "$WORK/suite.log" | tail -1)
  echo "   $line"
  echo "$line" | grep -q " 0 failed" || return 1
}

reads() {
  echo "== 2. read parity: forked node versus the chain at the same block"
  local port=${READ_PORT:-18760}
  if ! [[ "$port" =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
    echo "   invalid READ_PORT: $port" >&2
    return 1
  fi
  # A read counts only when both calls succeed: two identical errors are not parity.
  # Runs head lookup, anvil startup/readiness polling, and concurrent batched keep-alive
  # JSON-RPC eth_call parity in one Python process so chain queries at pinned block (head - 5)
  # overlap with anvil boot and reuse persistent HTTP/HTTPS connections (0 cast spawns for
  # direct and standard http://-proxied HTTP(S); falls back to cast for https://, socks*, or
  # other non-http proxies and non-HTTP RPC URLs).
  python3 -I - "$BIN/anvil" "$BIN/cast" "$RPC" "$port" <<'PY'
import base64
import concurrent.futures as cf
import http.client
import json
import os
import signal
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

node_bin, cast_bin, chain_url, port_str = sys.argv[1:5]
port = int(port_str)
fork_url = f"http://127.0.0.1:{port}"
workers = max(1, int(os.environ.get("READ_WORKERS", "8")))
batch_size = max(1, int(os.environ.get("READ_BATCH_SIZE", "10")))
timeout_raw = float(os.environ.get("READ_TIMEOUT", "60"))
timeout_s = timeout_raw if timeout_raw > 0 else None

pool = "0xF668e21993f0ACd7ab00BB1cFbAeD0df28A3C8EC"
holder = "0x2ad7de46614FefEE6702b626dACa480538132510"
tokens = [
    "0xb200000000000000000000C2e324d24d7eEcd1fb",
    "0xb200000000000000000000d9192b6B456483C2E8",
    "0xb2000000000000000000002D0BA3164cc74f58B7",
    "0xb2000000000000000000008bC8786B856E61707C",
    "0xB200000000000000000000Ab99cFa739E253872B",
    "0xb20000000000000000000078ee7ce2fE4908108C",
    "0xb2000000000000000000001e800a7f5189430cD0",
]

queries = []
for tok in tokens:
    queries.extend([
        (tok, "symbol()(string)"),
        (tok, "name()(string)"),
        (tok, "decimals()(uint8)"),
        (tok, "totalSupply()(uint256)"),
        (tok, "balanceOf(address)(uint256)", pool),
        (tok, "balanceOf(address)(uint256)", holder),
        (tok, "allowance(address,address)(uint256)", holder, pool),
    ])
# Makina vault pricing reads its B20 balance
queries.append(("0x2ad7de46614FefEE6702b626dACa480538132510", "convertToShares(uint256)(uint256)", "100000000"))

# Verified 4-byte Solidity function selectors matching `cast sig`.
SELECTORS = {
    "symbol()(string)": ("0x95d89b41", (), "string"),
    "name()(string)": ("0x06fdde03", (), "string"),
    "decimals()(uint8)": ("0x313ce567", (), "uint8"),
    "totalSupply()(uint256)": ("0x18160ddd", (), "uint256"),
    "balanceOf(address)(uint256)": ("0x70a08231", ("addr",), "uint256"),
    "allowance(address,address)(uint256)": ("0xdd62ed3e", ("addr", "addr"), "uint256"),
    "convertToShares(uint256)(uint256)": ("0xc6e6f592", ("uint",), "uint256"),
}

_STALE_CONN_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    http.client.CannotSendRequest,
    http.client.ResponseNotReady,
    ConnectionResetError,
    BrokenPipeError,
    ConnectionAbortedError,
)


class _KeepAlivePool:
    """Thread-local persistent HTTP/HTTPS keep-alive JSON-RPC pool (stdlib only)."""

    def __init__(self, timeout=60, use_proxies=True):
        self._timeout = timeout
        self._ssl_ctx = ssl.create_default_context()
        self._use_proxies = use_proxies
        self._proxies = urllib.request.getproxies() if use_proxies else {}
        self._local = threading.local()
        self._lock = threading.Lock()
        self._all_conns = []

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def close(self):
        with self._lock:
            conns = self._all_conns
            self._all_conns = []
        for conn in conns:
            try:
                conn.close()
            except Exception:
                pass

    def _get_thread_conns(self):
        conns = getattr(self._local, "conns", None)
        if conns is None:
            conns = {}
            self._local.conns = conns
        return conns

    @staticmethod
    def _basic_auth_header(username, password):
        user = urllib.parse.unquote(username or "")
        pwd = urllib.parse.unquote(password or "")
        return "Basic " + base64.b64encode(f"{user}:{pwd}".encode()).decode("ascii")

    def _resolve_proxy(self, scheme, host, hostport):
        if not self._use_proxies or not self._proxies:
            return None
        raw_proxy = self._proxies.get(scheme)
        proxy_url = raw_proxy.strip() if isinstance(raw_proxy, str) else ""
        if not proxy_url:
            raw_all = self._proxies.get("all")
            proxy_url = raw_all.strip() if isinstance(raw_all, str) else ""
        if not proxy_url:
            return None
        if urllib.request.proxy_bypass(hostport) or (
            ":" in host and urllib.request.proxy_bypass(host)
        ):
            return None
        normalized = proxy_url if "://" in proxy_url else f"http://{proxy_url}"
        parsed = urllib.parse.urlsplit(normalized)
        proxy_scheme = parsed.scheme.lower()
        # Only plain http:// proxies are supported by stdlib http.client tunneling.
        # https:// (TLS-to-proxy / TLS-in-TLS) and socks* proxies must fall back to cast
        # so CONNECT and Proxy-Authorization are never sent in plaintext to a TLS proxy.
        if proxy_scheme != "http":
            raise ValueError(f"unsupported proxy URL scheme for HTTP pool: {proxy_scheme!r}")
        proxy_host = parsed.hostname
        if not proxy_host:
            raise ValueError(f"missing hostname in proxy URL: {proxy_url!r}")
        proxy_port = 80 if parsed.port is None else parsed.port
        proxy_auth = None
        if parsed.username is not None or parsed.password is not None:
            proxy_auth = self._basic_auth_header(parsed.username, parsed.password)
        return (proxy_scheme, proxy_host, proxy_port, proxy_auth)

    def can_handle_url(self, url):
        try:
            parsed = urllib.parse.urlsplit(url)
            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https") or not parsed.hostname:
                return False
            _ = parsed.port
            host = parsed.hostname
            hostport = parsed.netloc.rsplit("@", 1)[-1]
            self._resolve_proxy(scheme, host, hostport)
            return True
        except ValueError:
            return False

    def _open_conn(self, scheme, host, port, proxy=None):
        if proxy is None:
            if scheme == "http":
                conn = http.client.HTTPConnection(host, port, timeout=self._timeout)
            elif scheme == "https":
                conn = http.client.HTTPSConnection(host, port, timeout=self._timeout, context=self._ssl_ctx)
            else:
                raise ValueError(f"unsupported RPC URL scheme: {scheme!r}")
        else:
            proxy_scheme, proxy_host, proxy_port, proxy_auth = proxy
            if proxy_scheme != "http":
                raise ValueError(f"unsupported proxy URL scheme for HTTP pool: {proxy_scheme!r}")
            if scheme == "http":
                conn = http.client.HTTPConnection(proxy_host, proxy_port, timeout=self._timeout)
            elif scheme == "https":
                conn = http.client.HTTPSConnection(
                    proxy_host, proxy_port, timeout=self._timeout, context=self._ssl_ctx
                )
                fmt_host = f"[{host}]" if ":" in host else host
                tunnel_headers = {"Host": f"{fmt_host}:{port}"}
                if proxy_auth is not None:
                    tunnel_headers["Proxy-Authorization"] = proxy_auth
                conn.set_tunnel(host, port, headers=tunnel_headers)
            else:
                raise ValueError(f"unsupported RPC URL scheme: {scheme!r}")
        with self._lock:
            self._all_conns.append(conn)
        return conn

    def post_json(self, url, body):
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        if not host:
            raise ValueError(f"missing hostname in RPC URL: {url!r}")
        if scheme not in ("http", "https"):
            raise ValueError(f"unsupported RPC URL scheme: {scheme!r}")
        hostport = parsed.netloc.rsplit("@", 1)[-1]
        port = (443 if scheme == "https" else 80) if parsed.port is None else parsed.port
        path_query = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        proxy = self._resolve_proxy(scheme, host, hostport)

        req_headers = {
            "Content-Type": "application/json",
            "Connection": "keep-alive",
            "User-Agent": "base-anvil-verify",
        }
        if parsed.username is not None or parsed.password is not None:
            req_headers["Authorization"] = self._basic_auth_header(parsed.username, parsed.password)

        if proxy is not None and scheme == "http":
            fmt_host = f"[{host}]" if ":" in host else host
            authority = fmt_host if parsed.port is None else f"{fmt_host}:{parsed.port}"
            target = f"http://{authority}{path_query}"
            req_headers["Proxy-Connection"] = "keep-alive"
            if proxy[3] is not None:
                req_headers["Proxy-Authorization"] = proxy[3]
        else:
            target = path_query

        key = (scheme, host, port, proxy)
        conns = self._get_thread_conns()
        for retry in range(2):
            conn = conns.get(key)
            reused = conn is not None
            if conn is None:
                conn = self._open_conn(scheme, host, port, proxy)
                conns[key] = conn
            try:
                conn.request("POST", target, body=body, headers=req_headers)
                resp = conn.getresponse()
                raw = resp.read()
                if resp.will_close:
                    conns.pop(key, None)
                    conn.close()
                if resp.status < 200 or resp.status >= 300:
                    raise RuntimeError(f"HTTP {resp.status} {resp.reason}")
                return json.loads(raw)
            except _STALE_CONN_ERRORS:
                conns.pop(key, None)
                try:
                    conn.close()
                except Exception:
                    pass
                if reused and retry == 0:
                    continue
                raise
            except Exception:
                conns.pop(key, None)
                try:
                    conn.close()
                except Exception:
                    pass
                raise
        raise RuntimeError("unreachable keep-alive retry state")


def first_line(text):
    text = text.rstrip("\n")
    nl = text.find("\n")
    return text if nl == -1 else text[:nl]


def encode_word(kind, val):
    if kind == "addr":
        h = val[2:] if val.startswith(("0x", "0X")) else val
        if len(h) != 40:
            raise ValueError(f"invalid address: {val}")
        int(h, 16)
        return h.lower().rjust(64, "0")
    if kind == "uint":
        n = int(val, 0)
        if n < 0 or n >= (1 << 256):
            raise ValueError(f"uint256 out of range: {val}")
        return f"{n:064x}"
    raise ValueError(f"unsupported arg kind: {kind}")


def encode_query(q):
    target, sig = q[0], q[1]
    args = q[2:]
    sel, in_types, ret_kind = SELECTORS[sig]
    if len(args) != len(in_types):
        raise ValueError(f"signature {sig} expects {len(in_types)} args, got {len(args)}")
    calldata = sel + "".join(encode_word(k, v) for k, v in zip(in_types, args))
    return target, calldata, ret_kind


def decode_abi_result(hex_result, ret_kind):
    if not isinstance(hex_result, str) or not hex_result.startswith(("0x", "0X")):
        raise ValueError(f"invalid eth_call result: {hex_result!r}")
    hex_body = hex_result[2:]
    if len(hex_body) % 2 != 0:
        raise ValueError("odd-length hex eth_call result")
    raw = bytes.fromhex(hex_body)
    if ret_kind == "uint256":
        if len(raw) < 32:
            raise ValueError(f"ABI decoding failed: expected >= 32 bytes for uint256, got {len(raw)}")
        return str(int.from_bytes(raw[:32], "big"))
    if ret_kind == "uint8":
        if len(raw) < 32:
            raise ValueError(f"ABI decoding failed: expected >= 32 bytes for uint8, got {len(raw)}")
        val = int.from_bytes(raw[:32], "big")
        if val > 255:
            raise ValueError(f"ABI decoding failed: uint8 overflow ({val})")
        return str(val)
    if ret_kind == "string":
        if len(raw) < 64:
            raise ValueError(f"ABI decoding failed: expected >= 64 bytes for string, got {len(raw)}")
        offset = int.from_bytes(raw[:32], "big")
        if offset + 32 > len(raw):
            raise ValueError("ABI decoding failed: string offset out of bounds")
        str_len = int.from_bytes(raw[offset:offset + 32], "big")
        end = offset + 32 + str_len
        if end > len(raw):
            raise ValueError("ABI decoding failed: string length out of bounds")
        return json.dumps(raw[offset + 32:end].decode("utf-8"), ensure_ascii=False)
    raise ValueError(f"unsupported return kind: {ret_kind}")


def parse_rpc_item(item, ret_kind):
    if not isinstance(item, dict):
        return 1, first_line(f"invalid JSON-RPC item: {item!r}")
    if "error" in item and item["error"] is not None:
        return 1, first_line(f"JSON-RPC error: {item['error']}")
    if "result" not in item:
        return 1, "missing JSON-RPC result"
    try:
        return 0, decode_abi_result(item["result"], ret_kind)
    except Exception as exc:
        return 1, first_line(str(exc))


def run_cast(cmd):
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout_s,
        )
        return proc.returncode, first_line(proc.stdout)
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except OSError as exc:
        return 127, first_line(str(exc))


def fetch_chain_head(rpc_pool, use_http):
    if use_http:
        body = b'{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'
        resp = rpc_pool.post_json(chain_url, body)
        if isinstance(resp, dict) and isinstance(resp.get("result"), str) and not resp.get("error"):
            return int(resp["result"], 16)
        raise RuntimeError(f"bad eth_blockNumber response: {resp!r}")
    rc, out = run_cast([cast_bin, "block-number", "--rpc-url", chain_url])
    if rc != 0:
        raise RuntimeError(out)
    return int(out.strip(), 0)


def wait_for_local_node(proc, timeout_secs=20.0):
    deadline = time.monotonic() + timeout_secs
    probe_body = b'{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'
    headers = {"Content-Type": "application/json", "Connection": "close"}
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("local fork node exited before becoming ready")
        conn = None
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
            conn.request("POST", "/", body=probe_body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status == 200:
                data = json.loads(raw)
                if isinstance(data, dict) and isinstance(data.get("result"), str) and data["result"].startswith("0x"):
                    return
        except Exception:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        time.sleep(0.005)
    raise RuntimeError(f"local fork node timed out on 127.0.0.1:{port}")


def run_endpoint_http(url, block_tag, encoded_queries, rpc_pool):
    total = len(encoded_queries)
    results = [None] * total
    chunk_size = max(1, min(batch_size, (total + workers - 1) // workers))
    chunks = [
        list(range(start, min(start + chunk_size, total)))
        for start in range(0, total, chunk_size)
    ]
    batch_disabled = threading.Event()

    def run_single(idx):
        target, calldata, ret_kind = encoded_queries[idx]
        payload = {
            "jsonrpc": "2.0",
            "id": idx,
            "method": "eth_call",
            "params": [{"to": target, "data": calldata}, block_tag],
        }
        try:
            resp = rpc_pool.post_json(url, json.dumps(payload).encode("utf-8"))
            return parse_rpc_item(resp, ret_kind)
        except TimeoutError:
            return 124, "timeout"
        except Exception as exc:
            return 1, first_line(str(exc))

    def run_chunk(idxs):
        if len(idxs) == 1 or batch_disabled.is_set():
            return [(idx, run_single(idx)) for idx in idxs]
        payload = [
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "eth_call",
                "params": [
                    {"to": encoded_queries[idx][0], "data": encoded_queries[idx][1]},
                    block_tag,
                ],
            }
            for idx in idxs
        ]
        try:
            resp = rpc_pool.post_json(url, json.dumps(payload).encode("utf-8"))
            if isinstance(resp, list) and len(resp) == len(idxs):
                by_id = {}
                valid = True
                for item in resp:
                    if not isinstance(item, dict) or "id" not in item:
                        valid = False
                        break
                    by_id[item["id"]] = item
                if valid and all(idx in by_id for idx in idxs):
                    return [
                        (idx, parse_rpc_item(by_id[idx], encoded_queries[idx][2]))
                        for idx in idxs
                    ]
        except Exception:
            pass
        # Endpoint rejected or mishandled batching: switch remaining chunks to single keep-alive
        # calls on the same persistent pool (fail-closed per query).
        batch_disabled.set()
        return [(idx, run_single(idx)) for idx in idxs]

    pool_workers = max(1, min(workers, len(chunks)))
    with cf.ThreadPoolExecutor(max_workers=pool_workers) as ex:
        futs = [ex.submit(run_chunk, ch) for ch in chunks]
        for fut in futs:
            for idx, res in fut.result():
                results[idx] = res
    return results


def run_endpoint_cast(url, extra_args):
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [
            ex.submit(run_cast, [cast_bin, "call", *q, *extra_args, "--rpc-url", url])
            for q in queries
        ]
        return [f.result() for f in futs]


encoded_queries = [encode_query(q) for q in queries]
node_proc = None

def stop_node():
    global node_proc
    proc = node_proc
    if proc is not None:
        node_proc = None
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

def _handle_signal(signum, _frame):
    stop_node()
    sys.exit(128 + signum)

signal.signal(signal.SIGINT, _handle_signal)
signal.signal(signal.SIGTERM, _handle_signal)

with _KeepAlivePool(timeout=timeout_s) as chain_pool, _KeepAlivePool(timeout=timeout_s, use_proxies=False) as fork_pool:
    use_chain_http = chain_pool.can_handle_url(chain_url)
    try:
        head = fetch_chain_head(chain_pool, use_chain_http)
    except Exception:
        print("   could not read the chain head", file=sys.stderr)
        sys.exit(1)

    fork_block = head - 5
    fork_block_str = str(fork_block)
    fork_block_hex = hex(fork_block)

    try:
        node_proc = subprocess.Popen(
            [
                node_bin,
                "--base",
                "--fork-url",
                chain_url,
                "--fork-block-number",
                fork_block_str,
                "--port",
                str(port),
                "--silent",
            ]
        )

        # Overlap remote chain reads at pinned fork_block with local fork node startup.
        bg = cf.ThreadPoolExecutor(max_workers=1)
        if use_chain_http:
            chain_fut = bg.submit(run_endpoint_http, chain_url, fork_block_hex, encoded_queries, chain_pool)
        else:
            chain_fut = bg.submit(run_endpoint_cast, chain_url, ["--block", fork_block_str])

        try:
            wait_for_local_node(node_proc)
        except Exception as exc:
            chain_fut.cancel()
            bg.shutdown(wait=False, cancel_futures=True)
            print(f"   {exc}", file=sys.stderr)
            sys.exit(1)

        fork_results = run_endpoint_http(fork_url, "latest", encoded_queries, fork_pool)
        chain_results = chain_fut.result()
        bg.shutdown(wait=True)
    finally:
        stop_node()

bad = 0
for q, (ra, a), (rb, b) in zip(queries, fork_results, chain_results):
    if ra != 0 or rb != 0:
        print(f"   FAIL {q[1]} {q[0]}: fork rc={ra} ({a}) chain rc={rb} ({b})")
        bad = 1
    elif a == b:
        print(f"   ok   {q[1]} {q[0]}")
    else:
        print(f"   DIFF {q[1]} {q[0]}: fork={a} chain={b}")
        bad = 1

sys.exit(bad)
PY
}

e2e() {
  echo "== 3. end to end on the fork"
  bash "$HERE/e2e_fork.sh" "$BIN" "$RPC" 18761 | sed 's/^/   /'
}

replay() {
  echo "== 4. replay of real mainnet transactions"
  [ -n "$LOGS_RPC" ] || { echo "   BASE_LOGS_RPC_URL is unset: replay needs a log-capable archive RPC for its 1,500-block eth_getLogs scan; refusing to run" >&2; return 1; }
  python3 -I "$HERE/collect_b20_txs.py" --rpc "$LOGS_RPC,$RPC" --out "$WORK/txs.json" --blocks 1500 | sed 's/^/   /'
  [ -s "$WORK/txs.json" ] || { echo "   could not list transactions (endpoint limits?)" >&2; return 1; }
  python3 -I "$HERE/replay_diff.py" --cast "$BIN/cast" --rpc "$RPC" --meta-rpc "$LOGS_RPC,$RPC" --txs "$WORK/txs.json" \
    --out "$WORK/replay.json" --sample "$SAMPLE" --workers "$REPLAY_WORKERS" --full-on-mismatch 2>"$WORK/replay.err" | sed 's/^/   /'
  [ -s "$WORK/replay.json" ] || { tail -2 "$WORK/replay.err" | sed 's/^/   /' >&2; return 1; }
  # A replay that could not run (endpoint error, missing metadata, empty sample) is not a pass:
  # require at least one match and zero mismatches, errors and unresolved transactions.
  python3 -I -c "import json,sys; r=json.load(open('$WORK/replay.json'))['totals']; sys.exit(1 if not r.get('match') or r.get('mismatch') or r.get('error') or r.get('no-receipt') or r.get('no-metadata') else 0)"
}

for s in "${STEPS[@]}"; do
  if "$s"; then echo "   PASS"; else echo "   FAIL"; FAILED=1; fi
  echo
done
[ $FAILED -eq 0 ] && echo "ALL CHECKS PASSED" || { echo "SOME CHECKS FAILED"; exit 1; }
