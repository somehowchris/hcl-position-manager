# `hpm-nitro-adapter`

Self-hosted Arbitrum One Nitro sequencer `WebSocket` feed decoder, ECDSA sequencer signature verifier, `ArbGasInfo` / `ArbOwnerPublic` PGA fee-mode probe, and canonical Stylus state reconciler emitting normalized [`hpm_exex_core::ChainFeedEvent`] streams (`SPEC-14`, `SPEC-15`, `ADR-030`).

## Architecture & Responsibilities
- **Broadcast Feed v2 Decoding (`decode`)**: Parses Arbitrum Nitro Broadcast Feed v2 JSON frames (`BroadcastMessage`, `BroadcastFeedMessage`, `MessageWithMetadata`, `L1IncomingMessageHeader`), enforces strict sequence-number continuity (`E9004`), verifies optional secp256k1 sequencer ECDSA signatures via pure-Rust `k256` (`E9006` fail-closed), and decodes base64 + bounded Brotli `l2Msg` payloads (unsigned user txs, contract txs, signed EIP-2718 txs, nested batches, heartbeats, compressed Brotli payloads, and delayed L1-to-L2 retryable tickets / ETH deposits / `ArbOS` internal frames).
- **`ArbOS` v60+ PGA Fee-Mode Probe (`decode`, `reconcile`)**: Probes `ArbGasInfo` (`0x0000...006c`) / `ArbOwnerPublic` (`0x0000...006b`) `getCollectTips()` and `ArbGasInfo::getPricesInWei()` to classify 125 ms Priority Gas Auction (PGA) rounds post-Timeboost sunset with graceful FCFS fallback when `collects_tips == false`.
- **Self-Hosted WebSocket Feed Client (`feed`)**: Connects strictly to local self-hosted Nitro sequencer relays (`ws://127.0.0.1:9642`) and optional local Fast Feed endpoints with bounded backpressure and exponential-backoff `E9004` reconnect recovery.
- **Canonical Stylus Reconciliation & `NitroRpcStateBridge` (`reconcile`)**: Reconciles canonical Arbitrum blocks from local Nitro JSON-RPC (`eth_getBlockByHash`, `eth_getBlockReceipts`, and `debug_traceBlockByHash` with `prestateTracer { diffMode: true }`) into exact [`hpm_exex_core::BundleDiffView`] transitions covering Stylus WASM (`0xEFF000`) deployments/mutations, `ArbOS` precompiles, and delayed L1-to-L2 inbox messages, and serves [`hpm_exex_core::NitroStateHandle`] requests for `CanonicalStateReader::NitroLocalIpc`.

## Core Invariants
- Strictly local self-hosted Arbitrum Nitro feed and RPC/IPC data plane (`ADR-001`; zero third-party indexers, explorers, or external simulation APIs).
- Zero first-party `dyn`, zero `unsafe`, zero floating-point types, zero non-test panics/unwraps, and zero key-custody reachability (`INV-CLI-06`).
