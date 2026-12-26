#!/usr/bin/env bash
# Spike: the life cycle of an aero.xyz AERO stake (sAERO) on a local Base fork.
#
# It answers, by execution, the questions the `aero.stake` provider depends on: how a stake is
# created and booked, how gauges are allocated, what the cooldown blocks, how added stake is put
# to work, what a claim returns, what the router can bundle, and how a term is extended.
#
# Two funded local dev keys act through the real contracts. No impersonation and no balance cheats
# (`ADR-003`). Nothing touches mainnet.
#
# Clock: steps 6 and 10 advance the local clock with `evm_increaseTime` then `evm_mine`, as ADR-003
# Amendment 1 (D7) permits: forward only, and each advance crosses a named protocol time gate
# (C5 (a)) that the script shows failing at the head just before the advance and passing after it
# (the allocation cooldown: CooldownActive at the end of step 5, success in step 6; the term week:
# no term accepted at the start of step 10, then success). Each advance logs the gate, the seconds
# advanced, and the block number and timestamp before and after (C5).
#
# Keys: the holder (anvil dev account #0) and the trader (#1) carry EIP-7702 delegations on a Base
# mainnet fork. ADR-003 (revision 2) allows a genesis account only as the funder of fresh keys, so
# this script stays spike evidence: the fact proofs (PR-10) re-prove its checks from fresh keys
# funded by signed transactions.
#
# usage: aero_stake_spike.sh <dir with base-aware anvil+cast> <base rpc url> [port]
set -euo pipefail
BIN=$1; RPC=$2; PORT=${3:-18771}; L=http://127.0.0.1:$PORT
ANVIL=$BIN/anvil; CAST=$BIN/cast
# anvil's well-known dev accounts #0 and #1 (public test keys, funded by the local node's genesis)
PK=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80; ME=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
PK2=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d; TRADER=0x70997970C51812dc3A010C7d01b50e0d17dc79C8
WETH=0x4200000000000000000000000000000000000006
USDC=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
NVDAC=0xb20000000000000000000078ee7ce2fE4908108C            # B20 token
UNI_ROUTER=0x2626664c2603336E57B271c5C0b26F421741e481        # Uniswap v3 SwapRouter02 on Base
# aero.xyz on Base, from dromos-labs/metadex-public deployment-addresses/{root,leaf,metarouter}-base.json
AERO=0x3f5bF3EdAc59d650D8fDf9657a71F2f904A3a4Ee
ESCROW=0xBF7977E1521e9a3032bf7243Ee4712f311f13915           # sAERO (VotingEscrow)
VOTER=0x49d7d4f17Ec56Ef8fA04E464AF5D1A4942CC31e6            # root Voter
LEAF=0x382409fad8503FbCdbB27A4211551fa03e884078             # LeafVoter on Base
ROUTER=0x0fEf9e88A7b76BCDBF451780C6774FE32965Ee98           # Metarouter
P_AERO_USDC=0x422dF9aa896e883c9CDcBad309C0785b7364A1cF; G_AERO_USDC=0x1E417f2Af612d2E9A951eDe32ca4B05A287B50de
P_NVDA=0xF668e21993f0ACd7ab00BB1cFbAeD0df28A3C8EC;      G_NVDA=0x230ec639aE09B4CDEA38b5665910E3B10f1B8eb8
G_USDC_USDT=0x12a984598a52F7c7890e1FAB8E360eE2b432e918
ZERO=0x0000000000000000000000000000000000000000
CHAIN=8453; COOLDOWN_MARGIN=60
ALLOCATE='allocate(uint256,(uint256,uint128,uint256,uint256)[],(uint256,uint256,uint256,(address,uint128,bytes)[])[],address)'
CLAIM='claimRewards(uint256,(uint256,uint256,uint256,address,(address,uint256)[],(address,uint256,uint256)[])[],address)'
SWAP_IN='f((address[],address,(uint8,uint256),bool,uint256,address))'   # SwapExactInParams
# Precomputed 4-byte error selectors and ClaimFees event topic (matching `cast sig` / `cast keccak`).
ERR_PERIOD_TOO_LONG=0xb0f8f3e6          # StakingPeriodTooLong()
ERR_PERIOD_NOT_FUTURE=0x478b3940        # StakingPeriodNotInFuture()
ERR_COOLDOWN_ACTIVE=0xaa9a98df          # CooldownActive()
ERR_CHAIN_ALLOC_MISMATCH=0x77c522ea     # ChainAllocationMismatch(uint256)
ERR_GAUGES_UNSORTED=0xd8af40c5          # GaugesNotStrictlyAscending()
ERR_NOT_AUTHORIZED=0xea8e4eb5           # NotAuthorized()
ERR_INSUFFICIENT_BAL=0x897f6c58         # InsufficientBalance(address)
TOPIC_CLAIM_FEES=0x03b031f5c39fe0dd2d6857f1cfe1a48d30aeddd78cea5fcf92a8f792c77cdc53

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
for (( i = 0; i < 1500; i++ )); do
  if ! kill -0 "$APID" 2>/dev/null; then
    echo "   FAIL: local fork node exited before becoming ready" >&2
    exit 1
  fi
  if probe_node_ready; then
    ready=1
    break
  fi
  sleep 0.02
done
[ "$ready" -eq 1 ] || { echo "   FAIL: local fork node timed out on 127.0.0.1:$PORT" >&2; exit 1; }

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
    "allocationCooldown()(uint48)": ("0x6f5aa6ab", (), ("uint",)),
    "maxGauges()(uint256)": ("0x9fc2592d", (), ("uint",)),
    "balanceOf(address)(uint256)": ("0x70a08231", ("addr",), ("uint",)),
    "allowance(address,address)(uint256)": ("0xdd62ed3e", ("addr", "addr"), ("uint",)),
    "allocationChainAmounts(uint256,uint256)(uint128)": ("0x785a2a0c", ("uint", "uint"), ("uint",)),
    "allocations(uint256,address)(uint128)": ("0x1c3a964f", ("uint", "addr"), ("uint",)),
    "votingRewardsManager()(address)": ("0x5fa5425b", (), ("addr",)),
    "tokenSnapshot(uint256)(uint128,uint48,bool)": ("0xcc0e7aeb", ("uint",), ("uint", "uint", "bool")),
    "staked(uint256)((uint128,uint48,bool))": ("0x5e1bef32", ("uint",), ("uint", "uint", "bool")),
    "tokenStates(uint256)(address,uint48,bool,uint128)": ("0xaa9f3eca", ("uint",), ("addr", "uint", "bool", "uint")),
    "earnedFees(uint256,uint256)(uint256,uint256)": ("0x2dd842e6", ("uint", "uint"), ("uint", "uint")),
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

def post_rpc(payload, retry_once):
    global REQ_ID
    REQ_ID += 1
    payload["id"] = REQ_ID
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "Connection": "keep-alive"}
    attempts = 2 if retry_once else 1
    last_err = None
    for attempt in range(attempts):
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
            if attempt + 1 >= attempts:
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

def decode_words(hex_result, out_types):
    h = hex_result[2:] if isinstance(hex_result, str) and hex_result.startswith(("0x", "0X")) else ""
    need = 64 * len(out_types)
    if len(h) < need:
        raise RuntimeError("eth_call returned %d hex chars, expected >= %d" % (len(h), need))
    vals = []
    for i, kind in enumerate(out_types):
        word = h[i * 64 : (i + 1) * 64]
        if kind == "uint":
            vals.append(str(int(word, 16)))
        elif kind == "addr":
            vals.append("0x" + word[24:].lower())
        elif kind == "bool":
            vals.append("true" if int(word, 16) != 0 else "false")
        else:
            raise ValueError("unsupported return kind: %s" % kind)
    return vals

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
            res = post_rpc({"jsonrpc": "2.0", "method": "eth_blockNumber", "params": []}, True)
            respond_ok(int(res, 16))
        elif cmd == "BLOCK_TS":
            blk = post_rpc({"jsonrpc": "2.0", "method": "eth_getBlockByNumber", "params": ["latest", False]}, True)
            respond_ok(int(blk["timestamp"], 16))
        elif cmd == "CALL_ONE" or cmd == "CALL_MANY":
            target, sig = parts[1], parts[2]
            args = parts[3:]
            if sig not in SELECTORS:
                respond_ok("__FALLBACK__")
                continue
            sel, in_types, out_types = SELECTORS[sig]
            if len(args) != len(in_types):
                raise ValueError("signature %s expects %d args, got %d" % (sig, len(in_types), len(args)))
            calldata = sel + "".join(encode_word(k, v) for k, v in zip(in_types, args))
            res = post_rpc({"jsonrpc": "2.0", "method": "eth_call", "params": [{"to": target, "data": calldata}, "latest"]}, True)
            decoded = decode_words(res, out_types)
            respond_ok(decoded[0] if cmd == "CALL_ONE" else " ".join(decoded))
        elif cmd == "WARP":
            secs = int(parts[1])
            if secs <= 0:
                raise ValueError("clock advances must be forward (C2), got %d s" % secs)
            before = post_rpc({"jsonrpc": "2.0", "method": "eth_getBlockByNumber", "params": ["latest", False]}, True)
            post_rpc({"jsonrpc": "2.0", "method": "evm_increaseTime", "params": [secs]}, False)
            post_rpc({"jsonrpc": "2.0", "method": "evm_mine", "params": []}, False)
            after = post_rpc({"jsonrpc": "2.0", "method": "eth_getBlockByNumber", "params": ["latest", False]}, True)
            respond_ok(
                "block %d at %d -> block %d at %d"
                % (int(before["number"], 16), int(before["timestamp"], 16), int(after["number"], 16), int(after["timestamp"], 16))
            )
        elif cmd == "CALC":
            val = eval(parts[1], {"__builtins__": {"round": round, "int": int, "abs": abs, "min": min, "max": max}}, {})
            respond_ok(val)
        elif cmd == "RECEIPT":
            path, label = parts[1], parts[2]
            with open(path, "r", encoding="utf-8") as fh:
                r = json.load(fh)
            summary = "   %-34s status %s  gas %d" % (label, r["status"], int(r["gasUsed"], 16))
            if r["status"] == "0x1":
                respond_ok(summary)
            else:
                respond_err(summary)
        elif cmd == "MINT_ID":
            path, escrow = parts[1], parts[2].lower()
            with open(path, "r", encoding="utf-8") as fh:
                r = json.load(fh)
            token_id = next(
                int(lg["topics"][3], 16)
                for lg in r["logs"]
                if lg["address"].lower() == escrow and len(lg["topics"]) == 4 and int(lg["topics"][1], 16) == 0
            )
            respond_ok(token_id)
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
    echo "   FAIL: RPC helper process is not running" >&2
    return 1
  fi
  printf '%s\n' "$*" >&"$RPC_IN" 2>/dev/null || { echo "   FAIL: RPC helper pipe write failed" >&2; return 1; }
  if ! IFS= read -r -t 15 reply <&"$RPC_OUT" 2>/dev/null; then
    echo "   FAIL: RPC helper closed pipe or timed out" >&2
    return 1
  fi
  case "$reply" in
    OK) return 0 ;;
    "OK "*) printf '%s\n' "${reply#OK }" ;;
    "ERR "*) echo "${reply#ERR }" >&2; return 1 ;;
    *) echo "   FAIL: unexpected RPC helper response: $reply" >&2; return 1 ;;
  esac
}

one() {
  local out
  out=$(rpc_req "CALL_ONE" "$@") || return 1
  if [ "$out" = "__FALLBACK__" ]; then
    "$CAST" call "$@" --rpc-url "$L" | head -1 | awk '{print $1}'
  else
    printf '%s\n' "$out"
  fi
}
many() {
  local out
  out=$(rpc_req "CALL_MANY" "$@") || return 1
  if [ "$out" = "__FALLBACK__" ]; then
    "$CAST" call "$@" --rpc-url "$L" | sed -E 's/ \[[^]]*\]//g' | tr -d '(),[]' | tr '\n' ' '
  else
    printf '%s\n' "$out"
  fi
}
now()  { rpc_req "BLOCK_TS"; }
calc() { rpc_req "CALC" "$1"; }
step() { echo; echo "== $*"; }
fail() { echo "   FAIL: $*" >&2; exit 1; }
same() { [ "$1" = "$2" ] || fail "$3: got $1, want $2"; echo "   ok   $3"; }
# send <key> <label> <cast send args...>: every transaction gets an explicit gas limit, because the
# node's estimate for router swaps came out too low (the first attempt ran out of gas).
send() { local key=$1 label=$2; shift 2
  "$CAST" send "$@" --gas-limit 5000000 --private-key "$key" --rpc-url "$L" --json >"$WORK/last.json"
  rpc_req "RECEIPT" "$WORK/last.json" "$label"; }
# reverts_with <4-byte selector> <cast call args...>: simulation must revert with that custom error.
# The call is made as the test key, or as $AS when set.
reverts_with() { local sel=$1 out; shift
  out=$("$CAST" call "$@" --from "${AS:-$ME}" --rpc-url "$L" 2>&1) && fail "expected a revert with $sel, call succeeded"
  echo "$out" | grep -q "$sel" || fail "expected $sel, got: $(echo "$out" | tr '\n' ' ' | cut -c1-160)"; }
swap_input() { "$CAST" abi-encode "$SWAP_IN" "([$1],$2,(0,$3),true,1,$4)"; }   # pool, tokenIn, exact amount, recipient
tip()  { rpc_req "BLOCK_NUM"; }
# warp <gate> <seconds>: the only clock move ADR-003 C1 allows (evm_increaseTime, then evm_mine),
# forward only (C2), logged as C5 asks: the gate it crosses, the seconds, and the head before and after.
warp() { local gate=$1 secs=$2 span
  [ "$secs" -gt 0 ] || fail "clock advances must be forward (C2), got $secs s"
  span=$(rpc_req "WARP" "$secs") || fail "clock advance failed across '$gate'"
  echo "   clock  +$secs s across the protocol time gate '$gate': $span"; }
max_weeks() { for w in 209 208; do "$CAST" call "$@" $w ${EXTRA:-} --from $ME --rpc-url "$L" >/dev/null 2>&1 && { echo $w; return; }; done; fail "no accepted term"; }

echo "fork block $(tip), cooldown $(one $LEAF 'allocationCooldown()(uint48)') s, max gauges $(one $LEAF 'maxGauges()(uint256)')"

step "1. fund the test key: USDC (Uniswap v3), then AERO (aero.xyz router)"
send $PK "buy USDC" $UNI_ROUTER "exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))" "($WETH,$USDC,500,$ME,1000000000000000000,0,0)" --value 1ether
SPEND=$(calc "$(one $USDC 'balanceOf(address)(uint256)' $ME) * 9 // 10")
send $PK "approve USDC to router" $USDC "approve(address,uint256)" $ROUTER $SPEND
send $PK "swap USDC to AERO" $ROUTER "execute(bytes,bytes[],uint256)" 0x00 "[$(swap_input $P_AERO_USDC $USDC $SPEND $ME)]" $(( $(now) + 3600 ))
BAL=$(one $AERO "balanceOf(address)(uint256)" $ME); [ "$BAL" != "0" ] || fail "no AERO bought"
STAKE=$(calc "$BAL // 2"); ADD=$(calc "$BAL // 8")

step "2. create a stake at the longest accepted term"
send $PK "approve AERO to sAERO" $AERO "approve(address,uint256)" $ESCROW $(calc "$STAKE + $ADD")
EXTRA=false; WEEKS=$(max_weeks $ESCROW 'createStake(uint128,uint48,bool)(uint256)' $STAKE); unset EXTRA
reverts_with "$ERR_PERIOD_TOO_LONG" $ESCROW 'createStake(uint128,uint48,bool)' $STAKE 210 false; echo "   ok   210 weeks is rejected (StakingPeriodTooLong); accepted: $WEEKS"
send $PK "createStake" $ESCROW 'createStake(uint128,uint48,bool)' $STAKE $WEEKS false
ID=$(rpc_req "MINT_ID" "$WORK/last.json" "$ESCROW")
read -r AMT END PERM <<<"$(many $ESCROW 'staked(uint256)((uint128,uint48,bool))' $ID)"
echo "   stake #$ID: amount $AMT, end $END ($(calc "round(($END - $(now)) / 86400, 1)") days), permanent $PERM"
same "$(calc "$END % 604800")" 0 "the end is aligned to a week"
same "$(one $VOTER 'allocationChainAmounts(uint256,uint256)(uint128)' $ID 0)" "$STAKE" "new stake is parked on the voter's holding ledger (chain 0)"
same "$(many $LEAF 'tokenStates(uint256)(address,uint48,bool,uint128)' $ID | awk '{print $4}')" 0 "nothing is booked on Base yet"
reverts_with "$ERR_PERIOD_NOT_FUTURE" $ESCROW 'increaseStakingPeriod(uint256,uint48)' $ID $WEEKS
echo "   ok   extending a stake that is already at the longest term reverts (StakingPeriodNotInFuture)"

step "3. allocate: move the stake to Base and split it 50 / 50 across two gauges, in one call"
X=$(calc "$STAKE // 2"); Y=$(calc "$STAKE - $STAKE // 2")
send $PK "allocate (2 gauges)" $VOTER "$ALLOCATE" $ID "[($CHAIN,$STAKE,0,0)]" "[($CHAIN,0,0,[($G_USDC_USDT,$X,0x),($G_NVDA,$Y,0x)])]" $ME
same "$(one $LEAF 'allocations(uint256,address)(uint128)' $ID $G_USDC_USDT)" "$X" "gauge 1 holds its exact amount"
same "$(one $LEAF 'allocations(uint256,address)(uint128)' $ID $G_NVDA)" "$Y" "gauge 2 holds its exact amount"
same "$(one $VOTER 'allocationChainAmounts(uint256,uint256)(uint128)' $ID 0)" 0 "the holding ledger is empty"

step "4. what the voter rejects"
reverts_with "$ERR_COOLDOWN_ACTIVE" $VOTER "$ALLOCATE" $ID "[]" "[($CHAIN,0,0,[($G_AERO_USDC,$STAKE,0x)])]" $ME
echo "   ok   a second allocation inside the cooldown reverts (CooldownActive)"
reverts_with "$ERR_CHAIN_ALLOC_MISMATCH" $VOTER "$ALLOCATE" $ID "[]" "[($CHAIN,0,0,[($G_AERO_USDC,$(calc "$STAKE - 1"),0x)])]" $ME
echo "   ok   a gauge list one unit short reverts (ChainAllocationMismatch)"
reverts_with "$ERR_GAUGES_UNSORTED" $VOTER "$ALLOCATE" $ID "[]" "[($CHAIN,0,0,[($G_NVDA,$Y,0x),($G_USDC_USDT,$X,0x)])]" $ME
echo "   ok   an unsorted gauge list reverts (GaugesNotStrictlyAscending)"

step "5. add to the stake while the cooldown runs"
send $PK "increaseStakeAmount" $ESCROW 'increaseStakeAmount(uint256,uint128)' $ID $ADD
TOTAL=$(calc "$STAKE + $ADD")
same "$(one $VOTER 'allocationChainAmounts(uint256,uint256)(uint128)' $ID 0)" "$ADD" "the addition sits idle on the holding ledger"
same "$(one $LEAF 'tokenSnapshot(uint256)(uint128,uint48,bool)' $ID)" "$STAKE" "Base still books the old amount"
A=$(calc "$TOTAL * 4000 // 10000"); B_=$(calc "$TOTAL * 3000 // 10000"); C=$(calc "$TOTAL - $A - $B_")   # 40 / 30 / 30, remainder on the last
GAUGES="[($G_USDC_USDT,$A,0x),($G_AERO_USDC,$B_,0x),($G_NVDA,$C,0x)]"
reverts_with "$ERR_COOLDOWN_ACTIVE" $VOTER "$ALLOCATE" $ID "[($CHAIN,$ADD,0,0)]" "[($CHAIN,0,0,$GAUGES)]" $ME
echo "   ok   putting it to work inside the cooldown reverts (CooldownActive)"

step "6. after the cooldown: book the addition and re-weight to 40 / 30 / 30, in one call"
warp "allocation cooldown" $(( $(one $LEAF 'allocationCooldown()(uint48)') + COOLDOWN_MARGIN ))
send $PK "allocate (delta + 3 gauges)" $VOTER "$ALLOCATE" $ID "[($CHAIN,$ADD,0,0)]" "[($CHAIN,0,0,$GAUGES)]" $ME
same "$(one $LEAF 'allocations(uint256,address)(uint128)' $ID $G_USDC_USDT)" "$A" "gauge 1 holds 40 %"
same "$(one $LEAF 'allocations(uint256,address)(uint128)' $ID $G_AERO_USDC)" "$B_" "gauge 2 holds 30 %"
same "$(one $LEAF 'allocations(uint256,address)(uint128)' $ID $G_NVDA)" "$C" "gauge 3 holds 30 % plus the remainder"
same "$(one $LEAF 'allocations(uint256,address)(uint128)' $ID $ZERO)" 0 "nothing is left idle"

step "7. a second key trades on the AERO / USDC pool, so the stake earns fees"
send $PK2 "trader buys USDC" $UNI_ROUTER "exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))" "($WETH,$USDC,500,$TRADER,3000000000000000000,0,0)" --value 3ether
MAXU=115792089237316195423570985008687907853269984665640564039457584007913129639935
send $PK2 "trader approves USDC" $USDC "approve(address,uint256)" $ROUTER $MAXU
send $PK2 "trader approves AERO" $AERO "approve(address,uint256)" $ROUTER $MAXU
for _ in 1 2; do
  send $PK2 "trader USDC to AERO" $ROUTER "execute(bytes,bytes[],uint256)" 0x00 "[$(swap_input $P_AERO_USDC $USDC "$(calc "$(one $USDC 'balanceOf(address)(uint256)' $TRADER) * 8 // 10")" $TRADER)]" $(( $(now) + 3600 ))
  send $PK2 "trader AERO to USDC" $ROUTER "execute(bytes,bytes[],uint256)" 0x00 "[$(swap_input $P_AERO_USDC $AERO "$(one $AERO 'balanceOf(address)(uint256)' $TRADER)" $TRADER)]" $(( $(now) + 3600 ))
done
MGR_AU=$(one $G_AERO_USDC 'votingRewardsManager()(address)'); MGR_UU=$(one $G_USDC_USDT 'votingRewardsManager()(address)'); MGR_NV=$(one $G_NVDA 'votingRewardsManager()(address)')
read -r EST0 EST1 <<<"$(many $MGR_AU 'earnedFees(uint256,uint256)(uint256,uint256)' $ID 50)"
echo "   estimate for AERO / USDC: $EST0 AERO units, $EST1 USDC units"; [ "$EST0" != "0" ] || fail "no fees accrued"

step "8. claim: one call for all three reward managers; the receipt says what arrived, per pool and token"
"$CAST" call $VOTER "$CLAIM" $ID "[($CHAIN,0,0,$TRADER,[($MGR_AU,50)],[])]" $ME --from $ME --rpc-url "$L" >/dev/null
echo "   ok   a claim that pays another address is accepted by the contract: the provider must pin the recipient"
AS=$TRADER reverts_with "$ERR_NOT_AUTHORIZED" $VOTER "$CLAIM" $ID "[($CHAIN,0,0,$TRADER,[($MGR_AU,50)],[])]" $TRADER
echo "   ok   a key that does not own the stake cannot claim"
A0=$(one $AERO "balanceOf(address)(uint256)" $ME); U0=$(one $USDC "balanceOf(address)(uint256)" $ME)
send $PK "claimRewards (3 managers)" $VOTER "$CLAIM" $ID "[($CHAIN,0,0,$ME,[($MGR_UU,50),($MGR_AU,50),($MGR_NV,50)],[])]" $ME
A1=$(one $AERO "balanceOf(address)(uint256)" $ME); U1=$(one $USDC "balanceOf(address)(uint256)" $ME)
python3 -I - "$WORK/last.json" "$TOPIC_CLAIM_FEES" $ID $ME $AERO $USDC "$(calc "$A1 - $A0")" "$(calc "$U1 - $U0")" "$EST0" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1])); topic, token_id, me, aero, usdc = sys.argv[2], int(sys.argv[3]), sys.argv[4].lower(), sys.argv[5].lower(), sys.argv[6].lower()
got = {}
for l in r["logs"]:
    if not l["topics"] or l["topics"][0] != topic: continue
    assert int(l["topics"][1], 16) == token_id and "0x" + l["topics"][2][-40:] == me, "claim event names another stake or recipient"
    tok = "0x" + l["topics"][3][-40:]; got[tok] = got.get(tok, 0) + int(l["data"], 16)
    print("   ClaimFees from reward manager %s: token %s amount %d" % (l["address"], tok, int(l["data"], 16)))
assert got.get(aero, 0) == int(sys.argv[7]) and got.get(usdc, 0) == int(sys.argv[8]), "events do not match the balance change: %r" % got
print("   ok   the events equal the balance change exactly (AERO %s, USDC %s)" % (sys.argv[7], sys.argv[8]))
print("   note the estimate before the claim was %s AERO units; the receipt is authoritative" % sys.argv[9])
EOF

step "9. the router: two swaps and two balance checks in one transaction (also usable by a plain EOA)"
A0=$(one $AERO "balanceOf(address)(uint256)" $ME); N0=$(one $NVDAC "balanceOf(address)(uint256)" $ME)
send $PK "approve exactly 100 USDC" $USDC "approve(address,uint256)" $ROUTER 100000000
CHECK_A=$("$CAST" abi-encode "f(address,address,uint256)" $AERO $ME "$(calc "$A0 + 1")"); CHECK_N=$("$CAST" abi-encode "f(address,address,uint256)" $NVDAC $ME "$(calc "$N0 + 1")")
send $PK "2 swaps + 2 balance checks" $ROUTER "execute(bytes,bytes[],uint256)" 0x00000e0e "[$(swap_input $P_AERO_USDC $USDC 60000000 $ME),$(swap_input $P_NVDA $USDC 40000000 $ME),$CHECK_A,$CHECK_N]" $(( $(now) + 3600 ))
same "$(one $USDC 'allowance(address,address)(uint256)' $ME $ROUTER)" 0 "the exact allowance is used up"
send $PK "approve 10 USDC" $USDC "approve(address,uint256)" $ROUTER 10000000
TOO_MUCH=$("$CAST" abi-encode "f(address,address,uint256)" $AERO $ME "$(calc "$(one $AERO 'balanceOf(address)(uint256)' $ME) + 10**24")")
reverts_with "$ERR_INSUFFICIENT_BAL" $ROUTER "execute(bytes,bytes[],uint256)" 0x000e "[$(swap_input $P_AERO_USDC $USDC 10000000 $ME),$TOO_MUCH]" $(( $(now) + 3600 ))
echo "   ok   a balance check that fails reverts the whole transaction (InsufficientBalance)"
send $PK "revoke the allowance" $USDC "approve(address,uint256)" $ROUTER 0

step "10. extend the term"
# The gate: until a week has passed, no candidate term moves the end of the stake (the same week
# boundary, StakingPeriodNotInFuture, or past the longest allowed period, StakingPeriodTooLong).
TERM_CLOSED="${ERR_PERIOD_NOT_FUTURE}\|${ERR_PERIOD_TOO_LONG}"
# The fork starts at the live head, so the 47-hour cooldown advance in step 6 can cross a week
# boundary and open the gate already. Close it from the actual state: if a candidate extends the
# stake now, take it first, so the assertion below always tests a closed gate.
if W_OPEN=$(for w in 209 208; do "$CAST" call $ESCROW 'increaseStakingPeriod(uint256,uint48)' $ID $w --from $ME --rpc-url "$L" >/dev/null 2>&1 && { echo $w; break; }; done) && [ -n "$W_OPEN" ]; then
  send $PK "increaseStakingPeriod (week already open)" $ESCROW 'increaseStakingPeriod(uint256,uint48)' $ID $W_OPEN
  read -r _ END _ <<<"$(many $ESCROW 'staked(uint256)((uint128,uint48,bool))' $ID)"
  echo "   note the cooldown advance crossed a week boundary; extended to $END first, which closes the gate"
fi
SNAP_END=$(many $LEAF 'tokenSnapshot(uint256)(uint128,uint48,bool)' $ID | awk '{print $2}')
for w in 209 208; do reverts_with "$TERM_CLOSED" $ESCROW 'increaseStakingPeriod(uint256,uint48)' $ID $w; done
echo "   ok   before the term week, no term extends the stake (StakingPeriodNotInFuture or StakingPeriodTooLong)"
warp "term-extension week" 604800
WEEKS=$(max_weeks $ESCROW 'increaseStakingPeriod(uint256,uint48)' $ID)
send $PK "increaseStakingPeriod" $ESCROW 'increaseStakingPeriod(uint256,uint48)' $ID $WEEKS
NEW_END=$(many $ESCROW 'staked(uint256)((uint128,uint48,bool))' $ID | awk '{print $2}')
same "$(calc "$NEW_END > $END")" True "the stake ends later ($END -> $NEW_END)"
same "$(many $LEAF 'tokenSnapshot(uint256)(uint128,uint48,bool)' $ID | awk '{print $2}')" "$SNAP_END" "Base still weighs the gauges with the end it last saw"
send $PK "allocate (same amounts)" $VOTER "$ALLOCATE" $ID "[]" "[($CHAIN,0,0,$GAUGES)]" $ME
same "$(many $LEAF 'tokenSnapshot(uint256)(uint128,uint48,bool)' $ID | awk '{print $2}')" "$NEW_END" "the next allocation carries the new end to the gauges"

echo; echo "SPIKE PASS"
