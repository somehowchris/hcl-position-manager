#!/usr/bin/env bash
# End-to-end check that a Base-aware anvil fork executes state-changing B20 calls.
# A funded local dev key buys a tokenized stock on the fork through real routers, moves it, and
# deposits it into a Makina vault. No impersonation, no balance cheats. Nothing touches mainnet.
#
# usage: e2e_fork.sh <dir with base-aware anvil+cast> <base rpc url> [port]
set -euo pipefail
BIN=$1; RPC=$2; PORT=${3:-18750}; L=http://127.0.0.1:$PORT
ANVIL=$BIN/anvil; CAST=$BIN/cast
# anvil's well-known dev account #0 (public test key, funded by the local node's genesis)
PK=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
ME=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
OTHER=0x70997970C51812dc3A010C7d01b50e0d17dc79C8
WETH=0x4200000000000000000000000000000000000006
USDC=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
UNI_ROUTER=0x2626664c2603336E57B271c5C0b26F421741e481        # Uniswap v3 SwapRouter02 on Base
METAROUTER=0x0fEf9e88A7b76BCDBF451780C6774FE32965Ee98        # aero.xyz router
NVDAC=0xb20000000000000000000078ee7ce2fE4908108C            # B20 token
POOL=0xF668e21993f0ACd7ab00BB1cFbAeD0df28A3C8EC             # aero.xyz USDC / NVDAc pool
YNVDAC=0xB862067aa005bE1530cB0CEDFdF33658f9Bb1E01            # yNVDAc, the machine's share token
DEPOSITOR=0xC35dc5e4a2BeF3295E8C7d7b62Be12306000a3f8        # Makina depositor for yNVDAc

WORK=$(mktemp -d)
APID=""
RPC_HELPER_PID=""
RPC_IN=""
RPC_OUT=""
CLEANED=0

cleanup() {
  if [ "$CLEANED" -eq 1 ]; then
    return
  fi
  CLEANED=1
  if [ -n "${RPC_IN:-}" ]; then
    exec {RPC_IN}>&- 2>/dev/null || true
    RPC_IN=""
  fi
  if [ -n "${RPC_OUT:-}" ]; then
    exec {RPC_OUT}<&- 2>/dev/null || true
    RPC_OUT=""
  fi
  if [ -n "${RPC_HELPER_PID:-}" ]; then
    kill "$RPC_HELPER_PID" 2>/dev/null || true
    wait "$RPC_HELPER_PID" 2>/dev/null || true
    RPC_HELPER_PID=""
  fi
  if [ -n "${APID:-}" ]; then
    kill "$APID" 2>/dev/null || true
    wait "$APID" 2>/dev/null || true
    APID=""
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

probe_node_ready() {
  local body='{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'
  local status_line="" line="" resp="" rc=0
  { exec 3<>"/dev/tcp/127.0.0.1/$PORT"; } 2>/dev/null || return 1
  if ! printf 'POST / HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
    "$PORT" "${#body}" "$body" >&3 2>/dev/null; then
    exec 3<&- 3>&- 2>/dev/null || true
    return 1
  fi
  if ! IFS= read -r -t 2 status_line <&3 2>/dev/null; then
    exec 3<&- 3>&- 2>/dev/null || true
    return 1
  fi
  status_line=${status_line%$'\r'}
  while :; do
    line=""
    if IFS= read -r -t 2 line <&3 2>/dev/null; then
      resp+="$line"
    else
      rc=$?
      if (( rc > 128 )); then
        exec 3<&- 3>&- 2>/dev/null || true
        return 1
      fi
      resp+="$line"
      break
    fi
  done
  exec 3<&- 3>&- 2>/dev/null || true
  [[ "$status_line" =~ ^HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$) ]] || return 1
  [[ "$resp" =~ \"result\"[[:space:]]*:[[:space:]]*\"0x[0-9a-fA-F]+\" ]] || return 1
}

"$ANVIL" --base --fork-url "$RPC" --port "$PORT" --silent &
APID=$!

ready=0
for (( i = 0; i < 1000; i++ )); do
  if ! kill -0 "$APID" 2>/dev/null; then
    echo "ERROR: local fork node exited before becoming ready" >&2
    exit 1
  fi
  if probe_node_ready; then
    ready=1
    break
  fi
  sleep 0.02
done
[ "$ready" -eq 1 ] || { echo "ERROR: local fork node timed out on 127.0.0.1:$PORT" >&2; exit 1; }

# Persistent HTTP/1.1 keep-alive JSON-RPC + 256-bit arithmetic + receipt helper (stdlib only).
coproc RPCH {
  exec python3 -I -u -c '
import http.client
import json
import sys

PORT = int(sys.argv[1])
CONN = None
REQ_ID = 0

SELECTORS = {
    "balanceOf(address)(uint256)": ("0x70a08231", ("addr",), ("uint",)),
    "allowance(address,address)(uint256)": ("0xdd62ed3e", ("addr", "addr"), ("uint",)),
    "machine()(address)": ("0x75c60225", (), ("addr",)),
    "convertToShares(uint256)(uint256)": ("0xc6e6f592", ("uint",), ("uint",)),
}

def get_conn():
    global CONN
    if CONN is None:
        CONN = http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)
    return CONN

def reset_conn():
    global CONN
    if CONN is not None:
        try:
            CONN.close()
        except Exception:
            pass
        CONN = None

def post_rpc(payload):
    global REQ_ID
    REQ_ID += 1
    payload["id"] = REQ_ID
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "Connection": "keep-alive"}
    last_err = None
    for attempt in range(2):
        try:
            conn = get_conn()
            conn.request("POST", "/", body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status != 200:
                reset_conn()
                raise RuntimeError("HTTP %d from local node" % resp.status)
            data = json.loads(raw.decode("utf-8"))
            if "error" in data and data["error"] is not None:
                raise RuntimeError("JSON-RPC error: %s" % data["error"])
            if "result" not in data:
                raise RuntimeError("missing JSON-RPC result")
            return data["result"]
        except (http.client.HTTPException, OSError) as exc:
            reset_conn()
            last_err = exc
            if attempt + 1 >= 2:
                raise
    raise RuntimeError(str(last_err))

def encode_word(kind, val):
    if kind == "addr":
        h = val[2:] if val.startswith(("0x", "0X")) else val
        if len(h) != 40:
            raise ValueError("invalid address: %s" % val)
        int(h, 16)
        return h.lower().rjust(64, "0")
    if kind == "uint":
        n = int(val, 0)
        if n < 0 or n >= (1 << 256):
            raise ValueError("uint256 out of range: %s" % val)
        return "%064x" % n
    raise ValueError("unsupported arg kind: %s" % kind)

def decode_first(hex_result, kind):
    h = hex_result[2:] if isinstance(hex_result, str) and hex_result.startswith(("0x", "0X")) else ""
    if len(h) < 64:
        raise RuntimeError("eth_call returned %d hex chars, expected >= 64" % len(h))
    word = h[:64]
    if kind == "uint":
        return str(int(word, 16))
    if kind == "addr":
        return "0x" + word[24:].lower()
    raise ValueError("unsupported return kind: %s" % kind)

def respond_ok(payload):
    clean = str(payload).replace("\r", " ").replace("\n", " ")
    if clean:
        sys.stdout.write("OK " + clean + "\n")
    else:
        sys.stdout.write("OK\n")
    sys.stdout.flush()

def respond_err(msg):
    clean = str(msg).replace("\r", " ").replace("\n", " ")
    sys.stdout.write("ERR " + clean + "\n")
    sys.stdout.flush()

for raw_line in sys.stdin:
    line = raw_line.rstrip("\r\n")
    if not line:
        continue
    parts = line.split("\t")
    cmd = parts[0]
    try:
        if cmd == "BLOCK_NUM":
            res = post_rpc({"jsonrpc": "2.0", "method": "eth_blockNumber", "params": []})
            respond_ok(int(res, 16))
        elif cmd == "CLIENT":
            res = post_rpc({"jsonrpc": "2.0", "method": "web3_clientVersion", "params": []})
            respond_ok(res if res else "anvil")
        elif cmd == "BLOCK_TS":
            blk = post_rpc({"jsonrpc": "2.0", "method": "eth_getBlockByNumber", "params": ["latest", False]})
            respond_ok(int(blk["timestamp"], 16))
        elif cmd == "CALL":
            target, sig = parts[1], parts[2]
            args = parts[3:]
            if sig not in SELECTORS:
                respond_ok("__FALLBACK__")
                continue
            sel, in_types, out_types = SELECTORS[sig]
            if len(args) != len(in_types):
                raise ValueError("signature %s expects %d args, got %d" % (sig, len(in_types), len(args)))
            calldata = sel + "".join(encode_word(k, v) for k, v in zip(in_types, args))
            res = post_rpc({"jsonrpc": "2.0", "method": "eth_call", "params": [{"to": target, "data": calldata}, "latest"]})
            respond_ok(decode_first(res, out_types[0]))
        elif cmd == "CALC":
            val = eval(parts[1], {"__builtins__": {"int": int, "abs": abs, "min": min, "max": max}}, {})
            respond_ok(val)
        elif cmd == "GE":
            if int(parts[1]) >= int(parts[2]):
                respond_ok("1")
            else:
                respond_err("received %s < minimum %s" % (parts[1], parts[2]))
        elif cmd == "RECEIPT":
            with open(parts[1], "r", encoding="utf-8") as fh:
                r = json.load(fh)
            summary = "   status %s gasUsed %d logs %d" % (r["status"], int(r["gasUsed"], 16), len(r["logs"]))
            if r["status"] == "0x1":
                respond_ok(summary)
            else:
                respond_err(summary)
        else:
            respond_err("unknown helper command: %s" % cmd)
    except Exception as exc:
        respond_err(exc)
reset_conn()
' "$PORT"
}
RPC_HELPER_PID=$RPCH_PID
exec {RPC_IN}>&"${RPCH[1]}" {RPC_OUT}<&"${RPCH[0]}"
exec {RPCH[1]}>&- {RPCH[0]}<&-

rpc_req() {
  local IFS=$'\t' reply=""
  if [ -z "${RPC_HELPER_PID:-}" ] || ! kill -0 "$RPC_HELPER_PID" 2>/dev/null; then
    echo "ERROR: RPC helper process is not running" >&2
    return 1
  fi
  printf '%s\n' "$*" >&"$RPC_IN" 2>/dev/null || { echo "ERROR: RPC helper pipe write failed" >&2; return 1; }
  if ! IFS= read -r -t 15 reply <&"$RPC_OUT" 2>/dev/null; then
    echo "ERROR: RPC helper closed pipe or timed out" >&2
    return 1
  fi
  case "$reply" in
    OK) return 0 ;;
    "OK "*) printf '%s\n' "${reply#OK }" ;;
    "ERR "*) echo "${reply#ERR }" >&2; return 1 ;;
    *) echo "ERROR: unexpected RPC helper response: $reply" >&2; return 1 ;;
  esac
}

echo "fork block $(rpc_req BLOCK_NUM), node $(rpc_req CLIENT 2>/dev/null || echo anvil)"

call() {
  local out
  out=$(rpc_req "CALL" "$@") || return 1
  if [ "$out" = "__FALLBACK__" ]; then
    "$CAST" call "$@" --rpc-url "$L" | awk '{print $1}'
  else
    printf '%s\n' "$out"
  fi
}
# Every transaction carries an explicit gas limit: the node's own estimate for router swaps came out
# too low in the staking spike (aero_stake_spike.sh), and a low estimate fails as out-of-gas. With no
# estimate, a reverting call is mined instead of refused, so a non-success status fails the step.
send() {
  "$CAST" send "$@" --gas-limit 5000000 --private-key "$PK" --rpc-url "$L" --json >"$WORK/last.json"
  rpc_req "RECEIPT" "$WORK/last.json"
}
step() { echo; echo "== $*"; }

step "1. buy USDC with 0.2 ETH (Uniswap v3)"
send $UNI_ROUTER "exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))" "($WETH,$USDC,500,$ME,200000000000000000,0,0)" --value 0.2ether
U=$(call $USDC "balanceOf(address)(uint256)" $ME); echo "   USDC balance: $U"; [ "$U" -gt 0 ]

step "2. buy NVDAc with 100 USDC (aero.xyz router, B20 token on the output side)"
send $USDC "approve(address,uint256)" $METAROUTER 100000000
IN=$("$CAST" abi-encode "f((address[],address,(uint8,uint256),bool,uint256,address))" "([$POOL],$USDC,(0,100000000),true,1,$ME)")
TS=$(rpc_req BLOCK_TS); DEADLINE=$((TS + 3600))
send $METAROUTER "execute(bytes,bytes[],uint256)" 0x00 "[$IN]" $DEADLINE
N=$(call $NVDAC "balanceOf(address)(uint256)" $ME); echo "   NVDAc balance: $N (8 decimals)"; [ "$N" -gt 0 ]

step "3. plain B20 transfer of a quarter to another address"
Q=$((N / 4)); send $NVDAC "transfer(address,uint256)" $OTHER $Q
[ "$(call $NVDAC "balanceOf(address)(uint256)" $OTHER)" = "$Q" ] && echo "   recipient balance matches: $Q"

step "4. approve the Makina depositor and read the allowance back"
D=$((N / 2)); send $NVDAC "approve(address,uint256)" $DEPOSITOR $D
[ "$(call $NVDAC "allowance(address,address)(uint256)" $ME $DEPOSITOR)" = "$D" ] && echo "   allowance matches: $D"

step "5. deposit into the yNVDAc vault with a minimum-shares bound"
MACHINE=$(call $DEPOSITOR "machine()(address)"); EXP=$(call $MACHINE "convertToShares(uint256)(uint256)" $D); MIN=$(rpc_req "CALC" "$EXP * 995 // 1000")   # 256-bit values overflow shell arithmetic
echo "   expected shares $EXP, minimum accepted $MIN"
send $DEPOSITOR "deposit(uint256,address,uint256,bytes32)" $D $ME $MIN 0x0000000000000000000000000000000000000000000000000000000000000000
SH=$(call $YNVDAC "balanceOf(address)(uint256)" $ME); echo "   yNVDAc shares received: $SH"; rpc_req "GE" "$SH" "$MIN" >/dev/null

step "6. final balances"
LEFT=$(call $NVDAC "balanceOf(address)(uint256)" $ME)
echo "   NVDAc left: $LEFT (expected $((N - Q - D)))"
[ "$LEFT" = "$((N - Q - D))" ]
echo; echo "E2E PASS"
