# `hpm-fork-proofs`

Ephemeral Foundry Anvil Ethereum Mainnet and Base real-EOA signed settlement fork proofs (`ADR-003`).

## Core Invariants
- Zero account impersonation (`vm.prank`, `anvil_impersonateAccount`, `--auto-impersonate`, `anvil_setBalance` are permanently banned).
- Real ECDSA-signed EIP-1559 transactions executed end-to-end against live ephemeral `anvil` nodes via `hpm-exec`.
