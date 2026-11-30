#!/usr/bin/env python3
"""Lists recent Base mainnet transactions that emitted logs from the given B20 tokens.

usage: collect_b20_txs.py --rpc URL[,URL...] --out txs.json [--blocks 1500] [--token 0x.. ...]
Several endpoints may be given; they are rotated on failure, because public endpoints differ in
log-range and rate limits. Output feeds replay_diff.py. Read-only.
"""
import argparse, collections, json, time, urllib.request

MAG7 = ["0xb200000000000000000000C2e324d24d7eEcd1fb", "0xb200000000000000000000d9192b6B456483C2E8",
        "0xb2000000000000000000002D0BA3164cc74f58B7", "0xb2000000000000000000008bC8786B856E61707C",
        "0xB200000000000000000000Ab99cFa739E253872B", "0xb20000000000000000000078ee7ce2fE4908108C",
        "0xb2000000000000000000001e800a7f5189430cD0"]


def rpc(urls, method, params):
    urls = urls.split(",")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    for attempt in range(8):
        url = urls[attempt % len(urls)]
        try:
            req = urllib.request.Request(url, data=body, headers={"content-type": "application/json", "user-agent": "b20-replay-diff"})
            with urllib.request.urlopen(req, timeout=60) as r:
                out = json.loads(r.read())
            if "result" in out:
                return out["result"]
        except Exception:                             # noqa: BLE001 - retry on any transport error
            pass
        time.sleep(1.5 * (attempt + 1))
    raise SystemExit(f"{method} failed after retries")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--blocks", type=int, default=1500); ap.add_argument("--token", action="append")
    a = ap.parse_args()
    tokens = a.token or MAG7
    head = int(rpc(a.rpc, "eth_blockNumber", []), 16)
    txs = collections.OrderedDict()
    for lo in range(head - a.blocks, head, 500):
        for log in rpc(a.rpc, "eth_getLogs", [{"fromBlock": hex(lo), "toBlock": hex(min(lo + 499, head)), "address": tokens}]):
            txs.setdefault(log["transactionHash"], []).append(
                {"address": log["address"], "topics": log["topics"], "data": log["data"],
                 "blockNumber": log["blockNumber"], "transactionIndex": log["transactionIndex"]})
    json.dump({"head": head, "txs": txs}, open(a.out, "w"))
    print(f"{len(txs)} transactions over the last {a.blocks} blocks (head {head})")


if __name__ == "__main__":
    main()
