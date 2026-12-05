# `hpm-reth-base` — Standalone Base Denim (`200 ms`) Reth `ExEx` Host

Standalone Cargo workspace (excluded from the root workspace via `exclude = ["integrations/*"]` per `ADR-009`, `ADR-013`, and `ADR-030`) hosting HPM's dual Execution Extensions on **Base (`chain_id = 8453`)**:

- **`"hpm-indexer"` (`SPEC-15`):** Universal 3-channel direct + deep-call AMM, bridge, and protocol discovery/indexer backed by single-transaction `redb` (`Durability::Immediate`) undo WAL and crash-atomic `PoolSnapshot` v8 `.rkyv` publication.
- **`"hpm-sentinel"` (`SPEC-14`):** Zero-custody live protection sentinel sharing `Arc<PublishedSnapshot>` in-process via `tokio::sync::watch` and `scc::HashMap`, and consuming non-droppable `lane_id = 0` `ProtocolRiskSignal` alerts strictly ahead of bulk `lane_id = 1` deltas.

## Pinned Upstream Stack

- **`base/base`:** `990694fce8f1358b71cf0854e871f74e2a3e2cb9` (`base-node-runner`, `base-node-core`, `base-execution-chainspec`, `base-common-consensus`, `base-common-chains` — matches root `Cargo.toml` and `xtask check-base-rev` D4).
- **`base/reth`:** tag `base-v2.7.0.2` (`bbea4dcd4dce78699d8103c5a279fd6cfcc53641`).
- **Zero retired Base Flashblocks:** Post-Denim Base (`BASE_DENIM_TIMESTAMP = 1_793_901_600`) produces native **200 ms canonical blocks** tracked via `BaseTime` (`0x4200000000000000000000000000000000000030` / `BaseTimeUpdateTx`). Layer-1 `PreconfOverlay` is pass-through and no Flashblocks crate or WebSocket client is linked.

## Engineering & Security Invariants

1. **Zero-`dyn` boundary (`src/mdbx_bridge.rs`):** Reth's upstream `Box<dyn StateProvider + Send>` is confined strictly inside `BaseMdbxStateBridge`, exporting concrete `MdbxSnapshotHandle` / `CanonicalStateReader::MdbxLocal` to root crates while enforcing `TMPO19-13`/`19`/`29`.
2. **Per-block ACID WAL + 5-block (`1 s`) `.rkyv` disk cadence:** `ExExUndoWal` commits every 200 ms block with `Durability::Immediate`; crash-atomic `.rkyv` files default to every 5 canonical blocks (`BASE_DENIM_RKYV_CADENCE_BLOCKS = 5`, with forced writes on genesis, structural AMM admissions, and reorgs/reverts).
3. **Strict `ExExHead` & `FinishedHeight` safety barrier (`src/exex.rs`):** Both `ExEx` extensions align startup notifications via `ExExHead` from `redb` `ExExCheckpoint`, emit `ExExEvent::FinishedHeight` strictly after durable `fsync`, and **never** advance `FinishedHeight` on `ExExNotification::ChainReverted`.
4. **Zero signer custody (`INV-CLI-06`):** Zero dependency path to `crates/hpm-exec` and zero private-key or keystore CLI flags.

## Build & Verification

```bash
cd integrations/hpm-reth-base
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```
