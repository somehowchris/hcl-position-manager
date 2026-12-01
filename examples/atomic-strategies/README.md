# Atomic strategy fork experiment

The [HCL definitions](strategies.hcl) express desired collateral, debt, health, reserve and unwind bounds. The [Rust compiler](src/main.rs) resolves the asset units and derives the flash principal from the funding gap. The [fork runner](fork_proof.py) uses those compiled arguments to build and locally sign the transactions for the [experimental receiver](contracts/AtomicPosition.sol).

## What the two strategies execute

**One venue.** Wrap 1 ETH of equity in the opening transaction. Flash-borrow 0.5 WETH from Aave V3, supply 1.5 WETH, borrow the actual principal and premium as durable variable debt, and settle the flash loan. The full unwind advances bounded WETH cash, pays the live variable debt, releases collateral and pays back principal plus premium. The recipient receives the remaining WETH.

**Across venues.** Wrap 1.005 ETH. A bounded Uniswap V3 swap spends 0.005 WETH to create a real USDC reserve. Aave takes 0.4 WETH as collateral and supplies 500 flash-funded USDC in a separate yield sleeve. Aave's 0.2 WETH borrow joins the remaining 0.6 WETH of equity as Morpho collateral. Its USDC borrow pays off Morpho's temporary USDC advance. Unwind repays Morpho by shares, releases WETH, repays Aave variable debt, then withdraws Aave WETH and USDC to settle the temporary advance. The receiver returns WETH and surplus USDC to the owner after closure.

The [specification](../../plan/ATOMIC_STRATEGY_SPEC.md) compares these with bounded ordinary recursion and provider-native batches. The [implementation plan](../../plan/ATOMIC_STRATEGY_IMPLEMENTATION.md) maps them to the production compiler, guards, REVM and settlement.

## Acceptance evidence

Both topologies passed on pinned Ethereum and Base forks with signed raw transactions and the deployed Aave V3, Morpho Blue and Uniswap V3 contracts. Header pins and per-transaction evidence are recorded in [Ethereum results](evidence-ethereum.json) and [Base results](evidence-base.json). Transaction hashes refer to local fork history. Base receipt gas units exclude the separate L1 data fee from the reported figures.

Each topology on each chain had one successful opening and one successful unwind. At exit the scoped Aave and Morpho debt, collateral, supply balances and executor allowances were zero. The harness checked the emitted transaction input and value, the native-unit payout and the final state. It also mined four rejected cases per route: excessive post-open health, insufficient repay cap, an excessive final output floor, and an unauthorized callback. All sixteen reverted with no logs and an unchanged fingerprint of the affected scaled/shares positions, lender token balances and owner token balances. For the two late guard cases it verified via the call trace that the lender call had already returned successfully before the outer transaction reverted.

The unsuccessful attempts uncovered three production requirements.

- Aave credited the 1.5 WETH supply one or two wei below the deposit in observed runs. The canonical target still sizes funding. A separate explicit floor guards the resulting indexed balance.
- A draft used only Aave USDC for borrow collateral. Aave returned `LtvValidationFailed()` at the pinned market configuration. The verified route uses WETH as security and explicitly keeps the USDC sleeve out of collateral.
- A reserve funded entirely with extra borrowing adds cash and debt in equal amounts. It could not cover the observed cross-venue interest shortfall in the initial unwind. The verified route buys a separate USDC reserve with equity. The [SMT model](prefix_model.smt2) also checks this cash-conservation result, a terminal-balance counterexample, and the scoped repayment condition.

## Reproduce

Use an archive eRPC gateway for the pinned blocks, Foundry 1.10.0 for Ethereum, Base Anvil v1.5.1 for Base, Solidity 0.8.30, Cargo and Python 3.10 or later. Solidity is built with the Cancun target, optimizer and IR pipeline. The runner accepts only a loopback Anvil URL and verifies chain ID, fork height and block hash. Use a disposable wallet generated solely for these forks. Fund it through the node's genesis dev-account configuration.

Generate the test wallet outside the checkout and launch each fork in its own terminal, using the same temporary mnemonic file. Run the proof per fork.

```sh
umask 077
proof_dir=$(mktemp -d)
cast wallet new-mnemonic --json | jq -er '.data.mnemonic' > "$proof_dir/wallet"

# Ethereum, using a configured RPC-only eRPC archive endpoint.
anvil --host 127.0.0.1 --port 18574 --accounts 1 --silent \
  --mnemonic "$(cat "$proof_dir/wallet")" --fork-url "$ETHEREUM_ERPC_URL" \
  --fork-block-number 26531114

# Base, using the release build and a configured Base eRPC archive endpoint.
base-anvil --optimism --host 127.0.0.1 --port 18575 --accounts 1 \
  --mnemonic "$(cat "$proof_dir/wallet")" --fork-url "$BASE_ERPC_URL" \
  --fork-block-number 64432506 > "$proof_dir/base-anvil.log" 2>&1
```

```sh
python3 examples/atomic-strategies/fork_proof.py --chain 1 --rpc http://127.0.0.1:18574 \
  --mnemonic-file "$proof_dir/wallet" --solc /path/to/solc-0.8.30
python3 examples/atomic-strategies/fork_proof.py --chain 8453 --rpc http://127.0.0.1:18575 \
  --mnemonic-file "$proof_dir/wallet" --solc /path/to/solc-0.8.30
cargo test --locked --manifest-path examples/atomic-strategies/Cargo.toml
z3 examples/atomic-strategies/prefix_model.smt2
```

The solver results are `sat`, `unsat`, `unsat`, respectively. Upstream availability can change. These runs used isolated eRPC instances with the repository's approved PublicNode endpoints after free upstreams could not meet the default gateway quorum. Ethereum was freshly pinned before the recorded run to accommodate public recent-state limits. Future replay needs an endpoint that serves those pinned blocks and their state.

The proof uses a dedicated owner-controlled receiver and a fixed USDC/WETH topology on each chain. It takes the stated flash ceiling for unwind and repays the actual live debt within it. Production should minimize this advance and choose routes from pinned market evidence. Production parity with HPM's REVM, Safe and Makina authorization, multi-asset and nested flash callbacks, partial unwinds and delayed assets are implementation gates. The recorded forks establish the same-chain atomic paths for the two declared strategies.
