# `hpm-sim`

100% local REVM (`=42.0.1`) + Alloy EVM (`=0.38.0`) + Base EVM simulation engine with static-dispatch `HpmInspector`, explicit chain-rule hardfork selection, ABI revert decoding, and all 7 scam/drain anomaly guards.

## Core Invariants
- Zero third-party simulation APIs (Tenderly, Blowfish, etc. are banned).
- Explicit closed-enum `ChainSimulator` fails closed on unknown hardforks (`SimError::UnsupportedFork`).

## Quick Example

```rust
use hpm_domain::Chain;
use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, SimBackendDb, Simulator, WitnessMissPolicy};

let db = OfflineWitnessDb::new(OfflineWitnessSnapshot::default(), WitnessMissPolicy::FailClosed);
let sim = Simulator::new(SimBackendDb::OfflineWitness(db));
assert_eq!(Chain::Base.chain_id().0, 8453);
assert!(sim.backend().pinned_header().is_none());
```
