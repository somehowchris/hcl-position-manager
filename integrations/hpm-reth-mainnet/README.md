# `hpm-reth-mainnet` — Ethereum Mainnet L1 Reth Execution Extension Host

Standalone Cargo workspace (`exclude = ["integrations/*"]` in root `Cargo.toml`) hosting
HPM's dual Reth Execution Extensions (`hpm-indexer` + `hpm-sentinel`) directly atop
`paradigmxyz/reth` (`v2.8.1`) for Ethereum Mainnet (`chain_id = 1`).

## Architecture & Invariants (`SPEC-14`, `SPEC-15`, `ADR-030`)

- **Isolated Reth Dependency Boundary (`ADR-009` / `ADR-013`):** Keeps `paradigmxyz/reth`
  and `libmdbx` strictly outside root `Cargo.toml` / `Cargo.lock` while linking root crates
  `hpm-exex-core`, `hpm-exex-indexer`, `hpm-exex-sentinel`, `hpm-domain`, `hpm-sim`, and
  `hpm-pool-state` against the exact matching `alloy-* =2.5.0` and `revm =43.0.3` stack.
- **Zero-Custody Read-Only Boundary (`INV-CLI-06`):** Zero dependency reachability to
  `hpm-exec`, `alloy-signer-local`, or any keystore crate. Outbound Sentinel intents are
  strictly Tier-0 unsigned webhooks or authenticated zero-custody `HPMX` frames over UDS.
- **Zero-`dyn` Containment (`mdbx_bridge.rs`):** Confines Reth's upstream
  `Box<dyn StateProvider + Send>` strictly inside `MdbxStateBridge`, exposing concrete
  zero-`dyn` `hpm_exex_core::MdbxSnapshotHandle` (`CanonicalStateReader::MdbxLocal`)
  obeying `TMPO19-13`, `TMPO19-19`, `TMPO19-24`, and `TMPO19-29`.
- **Dual-ExEx Co-Hosting (`exex.rs`):** Installs `"hpm-indexer"` (`ExExIndexerEngine`) and
  `"hpm-sentinel"` (`SentinelEngine`) via `NodeBuilder::install_exex` on
  `reth_node_ethereum::EthereumNode`:
  - Startup checkpoint alignment via `ctx.notifications.set_with_head(ExExHead)`.
  - Real `ExExNotification::{ChainCommitted, ChainReorged, ChainReverted}` translation
    (`Chain` headers, EIP-2718 committed txs, receipt logs, and `BundleState` transitions).
  - Live Ethereum L1 P2P mempool ingestion via `ctx.pool().new_transactions_listener()` ->
    `ChainFeedEvent::PendingMempoolTx`.
  - Lock-free in-process `watch`/`scc` `SnapshotPublisher` sharing and bidirectional
    `SentinelWatchlistSync` <-> `WatchlistAck` / `ProtocolRiskSignal` propagation.
  - Strict post-`fsync` `ExExEvent::FinishedHeight` emission (never advancing on
    `ChainReverted`).

## Build & Verify

```bash
cd integrations/hpm-reth-mainnet
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```
