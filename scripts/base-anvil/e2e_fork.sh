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

"$ANVIL" --base --fork-url "$RPC" --port "$PORT" --silent &
APID=$!; trap 'kill $APID 2>/dev/null || true' EXIT
for _ in $(seq 1 40); do "$CAST" block-number --rpc-url $L >/dev/null 2>&1 && break; sleep 0.5; done
echo "fork block $("$CAST" block-number --rpc-url $L), node $("$CAST" client --rpc-url $L 2>/dev/null || echo anvil)"

call() { "$CAST" call "$@" --rpc-url $L | awk '{print $1}'; }
# Every transaction carries an explicit gas limit: the node's own estimate for router swaps came out
# too low in the staking spike (aero_stake_spike.sh), and a low estimate fails as out-of-gas. With no
# estimate, a reverting call is mined instead of refused, so a non-success status fails the step.
send() { "$CAST" send "$@" --gas-limit 5000000 --private-key $PK --rpc-url $L --json | python3 -I -c 'import json,sys; r=json.load(sys.stdin); print("   status", r["status"], "gasUsed", int(r["gasUsed"],16), "logs", len(r["logs"])); sys.exit(0 if r["status"]=="0x1" else 1)'; }
step() { echo; echo "== $*"; }

step "1. buy USDC with 0.2 ETH (Uniswap v3)"
send $UNI_ROUTER "exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))" "($WETH,$USDC,500,$ME,200000000000000000,0,0)" --value 0.2ether
U=$(call $USDC "balanceOf(address)(uint256)" $ME); echo "   USDC balance: $U"; [ "$U" -gt 0 ]

step "2. buy NVDAc with 100 USDC (aero.xyz router, B20 token on the output side)"
send $USDC "approve(address,uint256)" $METAROUTER 100000000
IN=$("$CAST" abi-encode "f((address[],address,(uint8,uint256),bool,uint256,address))" "([$POOL],$USDC,(0,100000000),true,1,$ME)")
TS=$("$CAST" block latest -f timestamp --rpc-url $L | awk '{print $1}'); DEADLINE=$((TS + 3600))
send $METAROUTER "execute(bytes,bytes[],uint256)" 0x00 "[$IN]" $DEADLINE
N=$(call $NVDAC "balanceOf(address)(uint256)" $ME); echo "   NVDAc balance: $N (8 decimals)"; [ "$N" -gt 0 ]

step "3. plain B20 transfer of a quarter to another address"
Q=$((N / 4)); send $NVDAC "transfer(address,uint256)" $OTHER $Q
[ "$(call $NVDAC "balanceOf(address)(uint256)" $OTHER)" = "$Q" ] && echo "   recipient balance matches: $Q"

step "4. approve the Makina depositor and read the allowance back"
D=$((N / 2)); send $NVDAC "approve(address,uint256)" $DEPOSITOR $D
[ "$(call $NVDAC "allowance(address,address)(uint256)" $ME $DEPOSITOR)" = "$D" ] && echo "   allowance matches: $D"

step "5. deposit into the yNVDAc vault with a minimum-shares bound"
MACHINE=$(call $DEPOSITOR "machine()(address)"); EXP=$(call $MACHINE "convertToShares(uint256)(uint256)" $D); MIN=$(python3 -I -c "print($EXP * 995 // 1000)")   # 256-bit values overflow shell arithmetic
echo "   expected shares $EXP, minimum accepted $MIN"
send $DEPOSITOR "deposit(uint256,address,uint256,bytes32)" $D $ME $MIN 0x0000000000000000000000000000000000000000000000000000000000000000
SH=$(call $YNVDAC "balanceOf(address)(uint256)" $ME); echo "   yNVDAc shares received: $SH"; python3 -I -c "import sys; sys.exit(0 if $SH >= $MIN else 1)"

step "6. final balances"
echo "   NVDAc left: $(call $NVDAC "balanceOf(address)(uint256)" $ME) (expected $((N - Q - D)))"
[ "$(call $NVDAC "balanceOf(address)(uint256)" $ME)" = "$((N - Q - D))" ]
echo; echo "E2E PASS"
