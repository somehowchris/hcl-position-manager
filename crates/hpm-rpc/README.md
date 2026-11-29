# `hpm-rpc`

Strictly RPC-only Alloy provider wrapper (`ErpcClient`) targeting local `erpc` gateways with EIP-1898 block-hash pinning, `Multicall3` call batching, adaptive chunked `eth_getLogs`, and archive-tier historical state reads.

## Core Invariants
- Enforces `ADR-001` / `INV-CLI-04`: zero third-party indexer, analytics, or external simulation HTTP APIs.
- Redacted `Debug` formatting prevents RPC API keys or bearer credentials from leaking into logs.
