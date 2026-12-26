#!/usr/bin/env python3
"""Differential replay of real Base mainnet transactions that touch B20 tokens.

For every sampled transaction this re-executes it locally with a Base-aware `cast run` and compares
the result with the mainnet receipt (status and exact gasUsed). Read-only: it sends nothing on-chain.

usage: replay_diff.py --cast /path/to/base-aware/cast --rpc URL --txs b20-txs.json --out report.json
       [--sample N] [--max-per-kind N] [--workers N] [--seed N] [--timeout SECS] [--full-on-mismatch]
       [--meta-rpc URL]   (comma-separated endpoints for transaction metadata; rotated on failure)
"""
import argparse, base64, collections, concurrent.futures as cf, http.client, json, random, re, ssl, subprocess, sys, threading, time, urllib.parse, urllib.request

TOKENS = {
    "0xb200000000000000000000c2e324d24d7eecd1fb": "AAPLc", "0xb200000000000000000000d9192b6b456483c2e8": "AMZNc",
    "0xb2000000000000000000002d0ba3164cc74f58b7": "GOOGLc", "0xb2000000000000000000008bc8786b856e61707c": "METAc",
    "0xb200000000000000000000ab99cfa739e253872b": "MSFTc", "0xb20000000000000000000078ee7ce2fe4908108c": "NVDAc",
    "0xb2000000000000000000001e800a7f5189430cd0": "TSLAc",
}
MAKINA_DEPOSITORS = {a.lower() for a in (
    "0x26Bdb065602dA3525B3a98B2c598650b97C8AB60", "0xD91E7e63DCA7899c72646a6d0FB145C167cdd18B",
    "0x26B50023Bd7e3618020a18bC7F9C6d2A777418AD", "0x06cC7569b7708D3557B9af9A5E752Decb1AE7bf0",
    "0xD72DB733a9D4b90Cf71060a45C2b87aB61400B04", "0xC35dc5e4a2BeF3295E8C7d7b62Be12306000a3f8",
    "0x5611666e40798cf7046Adf01D7A60F89299Aaf57")}
AERO_VOTER = "0x49d7d4f17ec56ef8fa04e464af5d1a4942cc31e6"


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
    """Thread-local persistent HTTP/HTTPS keep-alive connection pool (stdlib only).

    Preserves environment/system proxy discovery (`http_proxy`, `https_proxy`, `all_proxy`,
    `no_proxy` / `NO_PROXY`, `Proxy-Authorization` basic auth, and HTTPS `CONNECT` tunneling)
    while maintaining persistent keep-alive connections across both direct and proxied targets.
    """

    def __init__(self, timeout=60):
        self._timeout = timeout
        self._ssl_ctx = ssl.create_default_context()
        self._proxies = urllib.request.getproxies()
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
            except Exception:  # noqa: BLE001 - best-effort socket teardown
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
        creds = f"{user}:{pwd}".encode()
        return "Basic " + base64.b64encode(creds).decode("ascii")

    def _resolve_proxy(self, scheme, host, hostport):
        if not self._proxies:
            return None
        proxy_url = self._proxies.get(scheme)
        if not proxy_url:
            all_proxy = self._proxies.get("all")
            if all_proxy and (
                "://" not in all_proxy
                or urllib.parse.urlsplit(all_proxy).scheme.lower() in ("http", "https")
            ):
                proxy_url = all_proxy
        if not proxy_url:
            return None
        if urllib.request.proxy_bypass(hostport) or (
            ":" in host and urllib.request.proxy_bypass(host)
        ):
            return None
        normalized = proxy_url if "://" in proxy_url else f"http://{proxy_url}"
        parsed = urllib.parse.urlsplit(normalized)
        proxy_scheme = parsed.scheme.lower()
        if proxy_scheme not in ("http", "https"):
            raise ValueError(f"unsupported proxy URL scheme: {proxy_scheme!r}")
        proxy_host = parsed.hostname
        if not proxy_host:
            raise ValueError(f"missing hostname in proxy URL: {proxy_url!r}")
        proxy_port = parsed.port or (443 if proxy_scheme == "https" else 80)
        proxy_auth = None
        if parsed.username is not None or parsed.password is not None:
            proxy_auth = self._basic_auth_header(parsed.username, parsed.password)
        return (proxy_scheme, proxy_host, proxy_port, proxy_auth)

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
            if scheme == "http":
                if proxy_scheme == "https":
                    conn = http.client.HTTPSConnection(
                        proxy_host, proxy_port, timeout=self._timeout, context=self._ssl_ctx
                    )
                else:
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

    def post_json(self, url, body, headers):
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        if not host:
            raise ValueError(f"missing hostname in RPC URL: {url!r}")
        if scheme not in ("http", "https"):
            raise ValueError(f"unsupported RPC URL scheme: {scheme!r}")
        hostport = parsed.netloc.rsplit("@", 1)[-1]
        port = parsed.port or (443 if scheme == "https" else 80)
        path_query = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        proxy = self._resolve_proxy(scheme, host, hostport)

        req_headers = dict(headers)
        lower_keys = {k.lower() for k in req_headers}
        if "connection" not in lower_keys:
            req_headers["connection"] = "keep-alive"
        if (parsed.username is not None or parsed.password is not None) and "authorization" not in lower_keys:
            req_headers["authorization"] = self._basic_auth_header(parsed.username, parsed.password)

        if proxy is not None and scheme == "http":
            fmt_host = f"[{host}]" if ":" in host else host
            authority = fmt_host if parsed.port is None else f"{fmt_host}:{parsed.port}"
            target = f"http://{authority}{path_query}"
            if "proxy-connection" not in lower_keys:
                req_headers["proxy-connection"] = "keep-alive"
            proxy_auth = proxy[3]
            if proxy_auth is not None and "proxy-authorization" not in lower_keys:
                req_headers["proxy-authorization"] = proxy_auth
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
                except Exception:  # noqa: BLE001 - best-effort cleanup before reconnect
                    pass
                if reused and retry == 0:
                    continue
                raise
            except Exception:
                conns.pop(key, None)
                try:
                    conn.close()
                except Exception:  # noqa: BLE001 - best-effort cleanup after transport error
                    pass
                raise
        raise RuntimeError("unreachable keep-alive retry state")


def _normalize_urls(urls):
    raw = urls.split(",") if isinstance(urls, str) else list(urls)
    cleaned = [u.strip() for u in raw if u.strip()]
    if not cleaned:
        raise SystemExit("metadata fetch failed: no RPC URLs provided")
    return cleaned


def rpc_batch(urls, calls, chunk=10, max_workers=6):
    """JSON-RPC over bounded parallel keep-alive batches, rotating through `urls` with backoff.
    Public endpoints differ in batch limits and rate limits, so a failed chunk is retried on the
    next endpoint while preserving exact call order."""
    urls = _normalize_urls(urls)
    if chunk <= 0:
        raise ValueError(f"chunk must be positive (got {chunk})")
    if not calls:
        return []
    chunks = [calls[i:i + chunk] for i in range(0, len(calls), chunk)]
    headers = {"content-type": "application/json", "user-agent": "b20-replay-diff"}

    def fetch_chunk(pool, part):
        body = json.dumps([{"jsonrpc": "2.0", "id": n, "method": m, "params": p} for n, (m, p) in enumerate(part)]).encode()
        last = None
        for attempt in range(8):
            url = urls[attempt % len(urls)]
            try:
                out = pool.post_json(url, body, headers)
                if isinstance(out, list) and len(out) == len(part) and all(
                    isinstance(o, dict) and "result" in o and "id" in o for o in out
                ):
                    return [o["result"] for o in sorted(out, key=lambda x: x["id"])]
                last = str(out)[:120]
            except Exception as e:                    # noqa: BLE001 - any transport error means "try the next endpoint"
                last = str(e)[:120]
            time.sleep(1.5 * (attempt + 1))
        raise RuntimeError(f"metadata fetch failed after retries: {last}")

    results = []
    try:
        with _KeepAlivePool(timeout=60) as pool:
            workers = max(1, min(max_workers, len(chunks)))
            if workers == 1:
                for part in chunks:
                    results.extend(fetch_chunk(pool, part))
            else:
                with cf.ThreadPoolExecutor(max_workers=workers) as ex:
                    futures = [ex.submit(fetch_chunk, pool, part) for part in chunks]
                    try:
                        for fut in futures:
                            results.extend(fut.result())
                    except Exception:
                        for fut in futures:
                            fut.cancel()
                        raise
    except RuntimeError as e:
        raise SystemExit(str(e)) from None
    return results


def classify(tx):
    to = (tx.get("to") or "").lower()
    if to in TOKENS:
        return "direct:" + tx["input"][:10]
    if to in MAKINA_DEPOSITORS:
        return "makina-deposit"
    if to == AERO_VOTER:
        return "aero-voter"
    return "via-contract"


def replay(cast, url, h, quick, timeout):
    cmd = [cast, "run", h, "--rpc-url", url] + (["--quick"] if quick else [])
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, None, "timeout"
    out = p.stdout + p.stderr
    gas = re.search(r"Gas used: (\d+)", out)
    ok = "Transaction successfully executed" in out
    failed = "Transaction failed" in out or "reverted" in out.splitlines()[-3:].__str__()
    if not gas:
        return None, None, out.strip().splitlines()[-1][:160] if out.strip() else "no output"
    return (1 if ok and not failed else 0), int(gas.group(1)), ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cast", required=True); ap.add_argument("--rpc", required=True)
    ap.add_argument("--txs", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--sample", type=int, default=150); ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--seed", type=int, default=20261130)
    ap.add_argument("--max-per-kind", type=int, default=25); ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--full-on-mismatch", action="store_true"); ap.add_argument("--meta-rpc", default=None)
    a = ap.parse_args()
    meta = a.meta_rpc or a.rpc

    hashes = list(json.load(open(a.txs))["txs"])
    txs = {}
    for h, t in zip(hashes, rpc_batch(meta, [("eth_getTransactionByHash", [h]) for h in hashes])):
        if t:
            txs[h] = t
    # A collected hash the metadata endpoint cannot resolve is a failure, never a silent drop.
    missing = [h for h in hashes if h not in txs]
    if missing:
        print(f"metadata missing for {len(missing)} of {len(hashes)} collected transactions", file=sys.stderr)
    groups = collections.defaultdict(list)
    for h, t in txs.items():
        groups[classify(t)].append(h)
    print("population by kind:", {k: len(v) for k, v in sorted(groups.items())}, file=sys.stderr)

    rnd = random.Random(a.seed)
    chosen = []
    for k, v in groups.items():                      # every rare kind in full, the big one sampled
        cap = a.sample if k == "via-contract" else a.max_per_kind
        chosen += rnd.sample(v, min(len(v), cap))
    receipts = {}
    for h, r in zip(chosen, rpc_batch(meta, [("eth_getTransactionReceipt", [h]) for h in chosen])):
        if r:
            receipts[h] = r

    def one(h):
        r = receipts.get(h)
        if not r:
            return {"tx": h, "kind": classify(txs[h]), "result": "no-receipt"}
        want = (int(r["status"], 16), int(r["gasUsed"], 16))
        st, gas, err = replay(a.cast, a.rpc, h, True, a.timeout)
        mode = "quick"
        if (st, gas) != want and not err and a.full_on_mismatch:   # earlier transactions in the block may matter
            st, gas, err = replay(a.cast, a.rpc, h, False, a.timeout * 5)
            mode = "full"
        res = "match" if (st, gas) == want else ("error" if err else "mismatch")
        return {"tx": h, "kind": classify(txs[h]), "block": int(r["blockNumber"], 16), "index": int(r["transactionIndex"], 16),
                "to": r["to"], "mainnet": {"status": want[0], "gasUsed": want[1]}, "local": {"status": st, "gasUsed": gas},
                "mode": mode, "result": res, "error": err}

    rows = [{"tx": h, "kind": "unknown", "result": "no-metadata"} for h in missing]
    with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
        for n, row in enumerate(ex.map(one, chosen), 1):
            rows.append(row)
            if n % 10 == 0:
                print(f"  {n}/{len(chosen)} " + str(dict(collections.Counter(r["result"] for r in rows))), file=sys.stderr, flush=True)

    summary = collections.defaultdict(collections.Counter)
    for row in rows:
        summary[row["kind"]][row["result"]] += 1
    report = {"population": {k: len(v) for k, v in groups.items()}, "replayed": len(rows),
              "summary": {k: dict(v) for k, v in summary.items()},
              "totals": dict(collections.Counter(r["result"] for r in rows)),
              "not_matching": [r for r in rows if r["result"] != "match"], "rows": rows}
    json.dump(report, open(a.out, "w"), indent=1)
    print(json.dumps({"replayed": report["replayed"], "totals": report["totals"], "summary": report["summary"]}, indent=1))
    if not chosen:
        raise SystemExit("no transaction could be replayed: an empty sample is not a pass")


if __name__ == "__main__":
    main()
