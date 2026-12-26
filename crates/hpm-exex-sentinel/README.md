# `hpm-exex-sentinel`

In-process Reth `ExEx` #1 live transaction sentinel, counterfactual `evm2` position protection engine, zero-float cost optimizer, 4-layer anti-bait defense, `HotExitCache`, two-tier raw-bytes ONNX sidecar client, and zero-custody guardian intent dispatcher (`SPEC-14`, `ADR-030`).

## Architecture Overview

- **`policy`**: Declarative HCL `policy "protect"` parser (`hcl-edit`) and `RiskMandate` / `MandateV2` subsumption validator (`E9100..=E9102`) supporting all 7 deterministic trigger classes, confirmation tiers, anti-griefing budgets, and bounded ONNX modes.
- **`prefilter`**: Stage-1 `< 50 µs` cache-resident 64 KiB blocked Bloom filter + `RoaringBitmap` selector & watchlist filter with unknown-wrapper Tier-A promotion and `SentinelWatchlistSync` tracking (`W9153`).
- **`simulator`**: Stage-2 exact counterfactual `evm2` replay (`hpm_sim::Evm2ReplaySession` with `ReplayCommitMode::Discard` and `64 MiB` memory cap), 7-trigger evaluation, `lane_id = 0` `ProtocolRiskSignal` intake, and bounded priority queue (`W9154`).
- **`optimizer`**: Exact zero-float fixed-point cost optimization delegating `(I1)`/`(I2)`/`(I3)` to `hpm_kernel::protection_math` across Ethereum Mainnet PBS, Base post-Denim 200 ms PGA, Optimism 200 ms Flashblocks PGA, and Arbitrum One 125 ms PGA (with FCFS fallback).
- **`antibait`**: 4-layer anti-griefing defense covering L1 atomic bundle conditioning + 5-point credibility/coinbase-bait probes (`E9111`), automatic `HpmPostConditionGuardV2` stateless preconditions (`0xf04f06a7`), tier hurdle multipliers + partial de-risk ladder, and cooldown / hysteresis / 24h rolling griefing cost budget (`E9112`).
- **`hot_exit`**: Pre-computed `HotExitCache` with `PoolSnapshot` v8 incremental pool-level invalidation and `HpmPostConditionGuardV2` precondition attachment (`E9110`, `E7100`).
- **`onnx_client`**: Two-tier raw-bytes dual-window tensor encoder (Tier A empty-calldata fresh-wrapper detection + Tier B top-32 deep `CallFrame` & 64 state-diff integers) and fail-safe safe-Rust UDS `HPMX` client (`W9150`, `W9151`, `W9155`, `E9120..=E9122`, `INV-SENT-07`).
- **`dispatcher` & `engine`**: Zero-custody RFC-2104 HMAC-SHA256 `ProtectionTriggerIntent` / `ProtectionIntentCancel` UDS dispatcher (`/run/hpm/sentinel-exec.sock`, `E9130`), durable `redb` `ExExCheckpoint` + monotonic `intent_seq` store, Tier-0 unsigned webhook sink, and end-to-end `SentinelEngine`.

## Core Invariants

- **Strict signer custody isolation (`INV-CLI-06`):** `hpm-exec`, `alloy-signer-local`, and `eth-keystore` are strictly unreachable across normal, build, and dev dependencies.
- **Zero `dyn`, zero `unsafe`, zero monetary floats:** Enforced by `#![forbid(unsafe_code)]`, `#![deny(clippy::arithmetic_side_effects)]`, `xtask no-dyn`, and workspace Clippy lints.
- **ML never bypasses deterministic safety (`INV-SENT-07`):** ONNX verdicts never synthesize calldata, alter exit recipients or slippage floors, or bypass `evm2`, `hpm_kernel::protection_math`, `hpm-exec::gate`, or `HpmPostConditionGuardV2`.
