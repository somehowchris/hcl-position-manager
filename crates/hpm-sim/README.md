# `hpm-sim`

100% local REVM (`=43.0.3`) + Alloy EVM (`=0.39.0`) + Base EVM (`base/base` `990694f`) simulation engine with static-dispatch `HpmInspector`, explicit chain-rule hardfork selection, ABI revert decoding, and all 7 scam/drain anomaly guards.

## Core Invariants
- Zero third-party simulation APIs (Tenderly, Blowfish, etc. are banned).
- Explicit closed-enum `ChainSimulator` fails closed on unknown hardforks (`SimError::UnsupportedFork`); on Base the supported ceiling is Denim.
- A Base certificate also needs evidence of Base's upgrade schedule (Ethereum's `ProtocolVersions.getSchedule()`) that covers its window, from its block to its approval's expiry; past the evidence's horizon a step still simulates but never certifies (`SimError::ScheduleUnverified`).
- The Base EVM rev equals the commit base-anvil is built from (`BASE_NODE_COMMIT` in `scripts/base-anvil/install.sh`), so fork proofs compare one set of Base rules (`cargo run --locked -p xtask -- check-base-rev`).

## Quick Example

```rust
use hpm_domain::Chain;
use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, SimBackendDb, Simulator, WitnessMissPolicy};

let db = OfflineWitnessDb::new(OfflineWitnessSnapshot::default(), WitnessMissPolicy::FailClosed);
let sim = Simulator::new(SimBackendDb::OfflineWitness(db));
assert_eq!(Chain::Base.chain_id().0, 8453);
assert!(sim.backend().pinned_header().is_none());
```
