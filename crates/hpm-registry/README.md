# `hpm-registry`

Content-addressed onchain contract registry (`contracts/manifest.toml`), SHA-256 ABI integrity loader, and deterministic bytecode + 6-kind proxy verification engine.

## Core Invariants
- Strictly separates `abi_sha256`, runtime `codehash`, `proxy_kind` + implementation target, and implementation/facet codehashes.
- Rejects CREATE2 metamorphic `SELFDESTRUCT` (`E3033`) and unexpected EIP-7702 (`0xef0100`) delegated EOAs (`E3034`) fail-closed.
