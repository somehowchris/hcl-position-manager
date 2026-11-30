# `hpm-fork-proofs`

Ephemeral Foundry Anvil Ethereum Mainnet and Base real-EOA signed settlement fork proofs (`ADR-003`).

## Core Invariants
- Zero account impersonation or state cheats; the clock moves only through `ChainClock`. `vm.prank`, `anvil_impersonateAccount`, `--auto-impersonate`, `anvil_setBalance` and every other `anvil_*`, `hardhat_*` or `evm_*` method except `evm_increaseTime` and `evm_mine` are permanently banned (`ADR-003` C8).
- Real ECDSA-signed EIP-1559 transactions executed end-to-end against live ephemeral `anvil` nodes via `hpm-exec`.
