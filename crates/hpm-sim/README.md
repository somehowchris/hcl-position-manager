# `hpm-sim`

100% local `evm2` (`=1.0.0`) simulation engine for Ethereum Mainnet, Base, Optimism, and Arbitrum One with native `OpBaseEvmTypes` + `TxHandlerHooks`, quarantined single-file Base B20 fallback (`base/base` `990694f`), static-dispatch `HpmInspector` (`InspectorConfig::without_steps()`), native `SparseTable` `HpmAccessListInspector`, zero-clone `LayeredOverlayDb` / `CoWStateDelta`, warm `Evm2ReplaySession`, ABI revert decoding, and all 7 scam/drain anomaly guards.

## Engine & Dependency Architecture
- **Policy-Clean `evm2 =1.0.0` Core:** Built with `default-features = false, features = ["std", "map-foldhash", "parse", "asm-keccak", "c-kzg", "blst", "portable"]` — zero `revm-inspectors`, zero `evm2-inspectors`, zero `secp256k1`, zero `gmp-mpfr-sys`, zero `op-revm`, zero `p256-aws-lc-rs`, and zero C++ `bn254-mcl`.
- **Native OP Stack & Base Execution (`src/op_base_evm.rs`):** All Ethereum, Optimism, Arbitrum One, and standard Base `DeFi` transactions execute 100% natively on `evm2 1.0.0` using `OpBaseEvmTypes`, `OpBaseTxHooks` (`TxHandlerHooks`), `OpBasePrecompileProvider`, and engine-neutral `base-common-{genesis,l1-fees,flz,consensus}@990694f` (Fjord `FastLZ` L1 DA fees, Isthmus/Jovian operator fees, all 3 fee vaults, Fjord `P256VERIFY`, Granite/Jovian BN254 caps, and Isthmus/Jovian BLS12-381 caps).
- **Quarantined Base B20 Fallback (`src/base_b20_fallback.rs`):** Base Beryl/Cobalt/Denim native precompile calls (`B20_FACTORY`, `ACTIVATION_REGISTRY`, `POLICY_REGISTRY`, `NONCE_MANAGER`, `TX_CONTEXT`, and dynamic `0xb2...` / `[0xef]` B20 tokens) transparently dispatch to a single crate-private adapter backed by `base-common-evm@990694f` (`base-anvil v1.5.1` parity) until `base/base` PR `#6268` and `base-anvil` land on `evm2 1.0.0`. Zero `evm2`, `revm`, `alloy-evm`, or `base-common-evm` types leak into `hpm-sim`'s public API.
- **Zero-Clone State & Warm Replay (`src/db.rs`, `src/replay.rs`):** Static-dispatch `SimStateRead`, `Arc`-shared `SimBytecode`, `CoWStateDelta`, and `LayeredOverlayDb` (`L0 -> L1 -> L2 -> active`) eliminate `CacheDB::clone()` and `HpmInspector::clone()`. `Evm2ReplaySession` retains `evm2`'s interpreter/storage pools across multi-tx execution, zero-fee `static_view_call` (`Evm::call_tx`, `LOG_COLLECTION` off), and `derive_subblock_overlay` (OP 200 ms Flashblocks Layer-1 derivation).
- **Zero-Overhead Inspection & Active Memory Budget (`src/inspector.rs`, `src/access_list.rs`):** `HpmInspector` runs with `InspectorConfig::without_steps()` and composes with the native `SparseTable` `HpmAccessListInspector` (stepping only the 11 account/storage opcodes when `AccessListMode::Enabled`, or 0 opcodes during `AccessListMode::Disabled` top-N screening). `evm2::Version::memory_limit` defaults to `64 MiB` (`DEFAULT_SIM_MEMORY_LIMIT_BYTES`, configurable via `Simulator::with_memory_limit_bytes`) and maps OOM halts (`InstrStop::MemoryLimitOOG`) cleanly to `SimError::ResourceBudgetExceeded`.

## Core Invariants
- Zero third-party simulation APIs (Tenderly, Blowfish, etc. are banned; `ADR-001`).
- Zero first-party `dyn`, zero `Any`, zero `unsafe`, zero non-test panics/`as` casts, zero monetary floats.
- Explicit closed-enum `ChainSimulator` fails closed on unknown hardforks (`SimError::UnsupportedFork`); on Base the supported ceiling is `BaseUpgradeId::Denim`.
- The Base commit pin equals the commit `base-anvil` is built from (`BASE_NODE_COMMIT` in `scripts/base-anvil/install.sh`), enforced by `cargo run --locked -p xtask -- check-base-rev`.
- All Sigma Prime `evm2` audit invariants enforced and tested: `TMPO19-02` (drop-safe `ExecutedTx`/scoped inspection), `TMPO19-08` (flat `gasPrice` tip preservation), `TMPO19-13`/`TMPO19-19` (`None` absent-account & deletion/wipe shadowing), `TMPO19-16`/`TMPO19-20` (full `U256` `BlockEnv`), `TMPO19-24` (epoch cache invalidation on overlay/block change), `TMPO19-25` (`precompile_ids()` delegation), and `TMPO19-29` (`code: None` in `basic_account`, bytecode loaded strictly via `code_by_hash`).

## Quick Example

```rust
use hpm_domain::Chain;
use hpm_sim::{
    DEFAULT_SIM_MEMORY_LIMIT_BYTES, OfflineWitnessDb, OfflineWitnessSnapshot, SimBackendDb,
    Simulator, WitnessMissPolicy,
};

let db = OfflineWitnessDb::new(OfflineWitnessSnapshot::default(), WitnessMissPolicy::FailClosed);
let sim = Simulator::new(SimBackendDb::OfflineWitness(db))
    .with_memory_limit_bytes(DEFAULT_SIM_MEMORY_LIMIT_BYTES);
assert_eq!(Chain::Base.chain_id().0, 8453);
assert!(sim.backend().pinned_header().is_none());
```
