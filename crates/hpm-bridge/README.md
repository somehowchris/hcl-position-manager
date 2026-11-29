# `hpm-bridge`

Closed-enum cross-chain bridge adapters (all 9 supported bridge protocols), 100% RPC-only `ArrivalVerifier`, and durable ACID `redb` `CrossChainSagaStore` aligned 1:1 with `verification/tla/CrossChainSaga.tla`.

## Core Invariants
- Zero third-party bridge status HTTP APIs (100% RPC-only arrival verification).
- Single-transaction `redb` cross-saga credit reservation CAS prevents double-credit across concurrent sagas.
