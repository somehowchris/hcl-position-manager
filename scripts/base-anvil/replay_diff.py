#!/usr/bin/env python3
"""Differential replay of real Base mainnet transactions that touch B20 tokens.

For every sampled transaction this re-executes it locally with a Base-aware `cast run` and compares
the result with the mainnet receipt (status and exact gasUsed). Read-only: it sends nothing on-chain.

usage: replay_diff.py --cast /path/to/base-aware/cast --rpc URL --txs b20-txs.json --out report.json
       [--sample N] [--max-per-kind N] [--workers N] [--seed N] [--timeout SECS] [--full-on-mismatch]
       [--meta-rpc URL]   (comma-separated endpoints for transaction metadata; rotated on failure)
"""
import argparse, collections, concurrent.futures as cf, json, random, re, subprocess, sys, time, urllib.request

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


def rpc_batch(urls, calls, chunk=10):
    """JSON-RPC over small batches, rotating through `urls` with backoff. Public endpoints differ in
    batch limits and rate limits, so a failed chunk is retried on the next endpoint."""
    urls = urls.split(",") if isinstance(urls, str) else list(urls)
    results = []
    for i in range(0, len(calls), chunk):
        part = calls[i:i + chunk]
        body = json.dumps([{"jsonrpc": "2.0", "id": n, "method": m, "params": p} for n, (m, p) in enumerate(part)]).encode()
        last = None
        for attempt in range(8):
            url = urls[attempt % len(urls)]
            try:
                req = urllib.request.Request(url, data=body, headers={"content-type": "application/json", "user-agent": "b20-replay-diff"})
                with urllib.request.urlopen(req, timeout=60) as r:
                    out = json.loads(r.read())
                if isinstance(out, list) and len(out) == len(part) and all("result" in o for o in out):
                    results += [o["result"] for o in sorted(out, key=lambda x: x["id"])]
                    break
                last = str(out)[:120]
            except Exception as e:                    # noqa: BLE001 - any transport error means "try the next endpoint"
                last = str(e)[:120]
            time.sleep(1.5 * (attempt + 1))
        else:
            raise SystemExit(f"metadata fetch failed after retries: {last}")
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
