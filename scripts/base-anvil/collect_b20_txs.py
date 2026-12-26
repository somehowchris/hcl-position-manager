#!/usr/bin/env python3
"""Lists recent Base mainnet transactions that emitted logs from the given B20 tokens.

usage: collect_b20_txs.py --rpc URL[,URL...] --out txs.json [--blocks 1500] [--token 0x.. ...]
Several endpoints may be given; they are rotated on failure, because public endpoints differ in
log-range and rate limits. Output feeds replay_diff.py. Read-only.
"""
import argparse, base64, collections, concurrent.futures as cf, http.client, json, ssl, threading, time, urllib.parse, urllib.request

MAG7 = ["0xb200000000000000000000C2e324d24d7eEcd1fb", "0xb200000000000000000000d9192b6B456483C2E8",
        "0xb2000000000000000000002D0BA3164cc74f58B7", "0xb2000000000000000000008bC8786B856E61707C",
        "0xB200000000000000000000Ab99cFa739E253872B", "0xb20000000000000000000078ee7ce2fE4908108C",
        "0xb2000000000000000000001e800a7f5189430cD0"]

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
        raise SystemExit("RPC failed: no RPC URLs provided")
    return cleaned


def _rpc_single(pool, urls, method, params, headers):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    for attempt in range(8):
        url = urls[attempt % len(urls)]
        try:
            out = pool.post_json(url, body, headers)
            if isinstance(out, dict) and "result" in out:
                return out["result"]
        except Exception:                             # noqa: BLE001 - retry on any transport error
            pass
        time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"{method} failed after retries")


def rpc(urls, method, params, pool=None):
    urls = _normalize_urls(urls)
    headers = {"content-type": "application/json", "user-agent": "b20-replay-diff"}
    try:
        if pool is not None:
            return _rpc_single(pool, urls, method, params, headers)
        with _KeepAlivePool(timeout=60) as owned_pool:
            return _rpc_single(owned_pool, urls, method, params, headers)
    except RuntimeError as e:
        raise SystemExit(str(e)) from None


def rpc_batch(urls, calls, chunk=10, max_workers=6, pool=None):
    """JSON-RPC over bounded parallel keep-alive batches, rotating through `urls` with backoff.
    Preserves exact call order. When `chunk == 1`, sends single JSON-RPC objects so endpoints that
    disallow batched `eth_getLogs` still succeed."""
    urls = _normalize_urls(urls)
    if chunk <= 0:
        raise ValueError(f"chunk must be positive (got {chunk})")
    if not calls:
        return []
    chunks = [calls[i:i + chunk] for i in range(0, len(calls), chunk)]
    headers = {"content-type": "application/json", "user-agent": "b20-replay-diff"}

    def fetch_chunk(active_pool, part):
        if chunk == 1 and len(part) == 1:
            m, p = part[0]
            return [_rpc_single(active_pool, urls, m, p, headers)]
        body = json.dumps([{"jsonrpc": "2.0", "id": n, "method": m, "params": p} for n, (m, p) in enumerate(part)]).encode()
        last = None
        for attempt in range(8):
            url = urls[attempt % len(urls)]
            try:
                out = active_pool.post_json(url, body, headers)
                if isinstance(out, list) and len(out) == len(part) and all(
                    isinstance(o, dict) and "result" in o and "id" in o for o in out
                ):
                    return [o["result"] for o in sorted(out, key=lambda x: x["id"])]
                last = str(out)[:120]
            except Exception as e:                    # noqa: BLE001 - any transport error means "try the next endpoint"
                last = str(e)[:120]
            time.sleep(1.5 * (attempt + 1))
        raise RuntimeError(f"batch RPC failed after retries: {last}")

    def run_with_pool(active_pool):
        results = []
        workers = max(1, min(max_workers, len(chunks)))
        if workers == 1:
            for part in chunks:
                results.extend(fetch_chunk(active_pool, part))
            return results
        with cf.ThreadPoolExecutor(max_workers=workers) as ex:
            futures = [ex.submit(fetch_chunk, active_pool, part) for part in chunks]
            try:
                for fut in futures:
                    results.extend(fut.result())
            except Exception:
                for fut in futures:
                    fut.cancel()
                raise
        return results

    try:
        if pool is not None:
            return run_with_pool(pool)
        with _KeepAlivePool(timeout=60) as owned_pool:
            return run_with_pool(owned_pool)
    except RuntimeError as e:
        raise SystemExit(str(e)) from None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--blocks", type=int, default=1500); ap.add_argument("--token", action="append")
    a = ap.parse_args()
    tokens = a.token or MAG7
    with _KeepAlivePool(timeout=60) as pool:
        head = int(rpc(a.rpc, "eth_blockNumber", [], pool=pool), 16)
        log_calls = [
            ("eth_getLogs", [{"fromBlock": hex(lo), "toBlock": hex(min(lo + 499, head)), "address": tokens}])
            for lo in range(head - a.blocks, head, 500)
        ]
        log_pages = rpc_batch(a.rpc, log_calls, chunk=1, pool=pool)
    txs = collections.OrderedDict()
    for logs in log_pages:
        for log in logs:
            txs.setdefault(log["transactionHash"], []).append(
                {"address": log["address"], "topics": log["topics"], "data": log["data"],
                 "blockNumber": log["blockNumber"], "transactionIndex": log["transactionIndex"]})
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump({"head": head, "txs": txs}, fh)
    print(f"{len(txs)} transactions over the last {a.blocks} blocks (head {head})")


if __name__ == "__main__":
    main()
