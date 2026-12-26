# `hpm-op-reth` — Optimism Mainnet `op-reth` `ExEx` Host + 200 ms Flashblocks

Standalone Cargo workspace (`exclude = ["integrations/*"]` in root `Cargo.toml`) hosting
HPM's dual Reth Execution Extensions (`hpm-indexer` + `hpm-sentinel`) atop real
`ethereum-optimism/optimism` (`op-reth/v2.10.0`, `reth_optimism_node::OpNode`) and its
matching `ethereum-optimism/reth` (`op-v2.7.0-2`) base crates for Optimism Mainnet
(`chain_id = 10`).

## Architecture & Invariants (`SPEC-14`, `SPEC-15`, `ADR-030`)

- **Isolated `op-reth` Boundary (`ADR-009` / `ADR-013`):** Keeps `op-reth`, `op-revm`, and
  `libmdbx` completely outside root `Cargo.toml` / `Cargo.lock` while linking HPM root
  crates (`hpm-exex-core`, `hpm-exex-indexer`, `hpm-exex-sentinel`, `hpm-domain`,
  `hpm-sim`, `hpm-pool-state`) against the exact matching `alloy-* =2.5.0` and `revm =43.0.3`
  stack.
- **Zero-Custody Read-Only Boundary (`INV-CLI-06`):** Zero dependency reachability to
  `hpm-exec`, `alloy-signer-local`, or any keystore crate.
- **Zero-`dyn` Containment (`mdbx_bridge.rs`):** Confines Reth's upstream
  `Box<dyn StateProvider + Send>` strictly inside `MdbxStateBridge`, exposing concrete
  zero-`dyn` `hpm_exex_core::MdbxSnapshotHandle` (`CanonicalStateReader::MdbxLocal`)
  obeying `TMPO19-13`, `TMPO19-19`, `TMPO19-24`, and `TMPO19-29`.
- **Optimism 200 ms Flashblocks Layer-1 Derivation (`flashblocks.rs`):**
  - Streams `FlashblocksPayloadV1` (`index 0..10`) over WebSocket (`tokio-tungstenite`),
    validates parent-hash continuity against Layer 0 and contiguous `(payload_id, index)`,
    and emits `DiagCode::W9152` on any discontinuity.
  - Translates validated subblocks into `ChainFeedEvent::PreconfDelta` -> local `evm2`
    `hpm_sim::derive_subblock_overlay` inside `StateOverlayStack` (because raw OP
    Flashblocks deltas zero `state_root` and `block_hash`).
  - **Strict Canonical Barrier:** Canonical `redb` undo WALs and `ExExEvent::FinishedHeight`
    advance **strictly** on 2 s canonical `ExExNotification::ChainCommitted` — NEVER on
    200 ms `PreconfDelta` and NEVER on `ChainReverted`.

## Build & Verify

```bash
cd integrations/hpm-op-reth
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```
