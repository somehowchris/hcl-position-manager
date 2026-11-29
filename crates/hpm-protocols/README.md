# `hpm-protocols`

Declarative `.hcl` protocol module registry (`ADR-025`: 35 content-addressed modules, 58 protocols, 130 contract bindings), exact `U256` swap/lending/vault/yield math kernels, ABI descriptors, and generalized RPC-only discovery.

## Core Invariants
- Strictly RPC-free (`hpm-protocols` never performs network I/O).
- Dogfoods `hpm-hcl` to compile and SHA-256 verify every `.hcl` protocol module under `protocols/`.
