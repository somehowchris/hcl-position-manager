# Combined Before (`76320b7`) vs After (`c966e70`) Performance Report

- **Baseline Commit:** `76320b745b348aabb4026758523965d8a0a12b4a`
- **Optimized Commit:** `c966e70a526f8b07c492ae02d87f241fd016480e` (combines `reth-compose`, `perf-sim-rpc`, `perf-route-hcl`, and regenerated `crates-index.json`)
- **Envelope:** `host-taskset-2vcpu` (`cpuset=14,15`, `RAYON_NUM_THREADS=2`, `TOKIO_WORKER_THREADS=2`)
- **Hardware / Toolchain:** `AMD Ryzen 9 7950X3D 16-Core Processor` (`x86_64`) · `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- **Live Stack (`infra/docker/docker-compose.fork-lab.yml`):** `reth/v2.12.1-749867f/x86_64-unknown-linux-gnu` (`127.0.0.1:18545`), local `erpc` (`127.0.0.1:14000`, `/main` quorum vs `/sim` 2,000 rps), pinned ADR-003-clean Mainnet (`18547`) & Base (`18548`) Anvil forks, live Optimism & Arbitrum `/sim` RPCs, and out-of-process `hpm-onnx-sidecar` (`tract-onnx` UDS `HPMX`).
- **Invariants Verified:** Strictly RPC-only (`ADR-001`), zero account impersonation or state cheats (`ADR-003`), zero held-out benchmark addresses (`ADR-010`), zero `dyn`, zero `unsafe`, `alloc-budget` within ceiling (`hpm-fork-proofs` clones `1/1`, workspace `288/290`), `xtask docs check` clean.
- **Cross-Worktree Build Hygiene:** First-party `hpm-*` release artifacts were cleaned between commits and verified via `strings` (`0` optimized symbols in `76320b7` baseline; `38` symbols in `c966e70` build).

## 1. Live Reth 2.12.1 + 4-Chain Real-Data Fork + ONNX Sidecar (`real-fork-latest.md`)

Process telemetry (`c966e70`): `RSS=40.9 MiB`, `Peak HWM=42.2 MiB`, `Disk Writes=2.9 MiB`, 57/57 workloads green (307 real live on-chain pools hydrated across Mainnet `76`, Base `106`, Optimism `46`, Arbitrum `79`).

| Workload | Before (`76320b7`) p50 | After (`c966e70`) p50 | Delta | Speedup | After p95 | After p99 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `reth/sentinel_engine_eval_10_positions_no_trigger` | 80.110 µs | **30.688 µs** | **-61.69%** | **2.61x** | 39.704 µs | 39.704 µs |
| `reth/sentinel_engine_eval_10_positions_live_state` *(incl. 10x WAL)* | 632.975 µs | **526.686 µs** | **-16.79%** | **1.20x** | 594.523 µs | 594.523 µs |
| `reth/sentinel_engine_eval_1_position_live_state` | 64.110 µs | **61.866 µs** | -3.50% | 1.04x | 216.846 µs | 216.846 µs |
| `reth/rpc_eth_block_number` | 54.462 µs | **50.585 µs** | -7.12% | 1.08x | 69.430 µs | 73.047 µs |
| `reth/rpc_txpool_content` | 53.460 µs | **50.785 µs** | -5.00% | 1.05x | 62.767 µs | 69.951 µs |
| `erpc/main_quorum` vs `erpc/sim_2000rps` p99 | 18.512 ms (`/main`) | **385.903 µs** (`/sim`) | **-97.92%** | **47.97x** | 213.239 µs | 385.903 µs |
| `chain/mainnet/pool_discovery_rpc` *(106 pools)* | *`-32005` error* (`13.464 s` quiet run) | **5.607 s** | **fixed / -58.36%** | **2.40x** | 5.607 s | 5.607 s |
| `chain/mainnet/multicall3_hydration_fail_closed` *(76 pools)* | `294.438 ms` *(quiet run)* | **233.902 ms** | **-20.56%** | **1.26x** | 490.525 ms | 490.525 ms |
| `chain/mainnet/evm2_plan_sim_and_dual_valuation_warm` | 34.474 µs | **20.168 µs** | **-41.50%** | **1.71x** | 59.712 µs | 59.712 µs |
| `chain/base/pool_discovery_rpc` *(118 pools)* | 839.340 ms | **469.040 ms** | **-44.12%** | **1.79x** | 469.040 ms | 469.040 ms |
| `chain/base/multicall3_hydration_fail_closed` *(106 pools)* | 683.846 ms | **556.631 ms** | **-18.60%** | **1.23x** | 806.035 ms | 806.035 ms |
| `chain/base/pool_state_rkyv_zero_copy_validate` *(257 KB)* | 8.316 µs | **7.343 µs** | **-11.70%** | **1.13x** | 8.175 µs | 15.139 µs |
| `chain/base/convex_router_real_hydrated_pools` *(106 pools)* | 1.843 ms | **1.715 ms** | **-6.96%** | **1.07x** | 1.787 ms | 1.808 ms |
| `chain/base/evm2_plan_sim_and_dual_valuation_warm` | 23.153 µs | **21.260 µs** | **-8.18%** | **1.09x** | 48.621 µs | 48.621 µs |
| `chain/optimism/multicall3_hydration_fail_closed` *(46 pools)* | 157.543 ms | **133.678 ms** | **-15.15%** | **1.18x** | 249.519 ms | 249.519 ms |
| `chain/optimism/pool_state_rkyv_from_bytes_owned_decode` | 8.325 µs | **7.144 µs** | **-14.19%** | **1.17x** | 8.556 µs | 25.718 µs |
| `chain/optimism/convex_router_real_hydrated_pools` *(46 pools)* | 725.548 µs | **650.418 µs** | **-10.35%** | **1.12x** | 730.097 µs | 747.089 µs |
| `chain/arbitrum/pool_discovery_rpc` *(106 pools)* | 5.727 s | **2.786 s** | **-51.36%** | **2.06x** | 2.786 s | 2.786 s |
| `chain/arbitrum/multicall3_hydration_fail_closed` *(79 pools)* | 2.312 s | **2.169 s** | **-6.18%** | **1.07x** | 2.653 s | 2.653 s |
| `chain/arbitrum/pool_state_rkyv_zero_copy_validate` *(197 KB)* | 6.512 µs | **5.310 µs** | **-18.46%** | **1.23x** | 7.995 µs | 13.526 µs |
| `chain/arbitrum/convex_router_real_hydrated_pools` *(79 pools)* | 2.673 ms | **2.441 ms** | **-8.67%** | **1.09x** | 2.574 ms | 2.574 ms |
| `hcl/13_multichain_treasury/compile_full` *(64 KB)* | 2.998 ms | **2.713 ms** | **-9.50%** | **1.11x** | 2.786 ms | 2.976 ms |
| `hcl/13_multichain_treasury/intel_complete_hover_def_graph` | 3.052 ms | **2.793 ms** | **-8.49%** | **1.09x** | 2.868 ms | 2.880 ms |
| `hcl/14_mainnet_univ4_delta_hedged/compile_full` *(86 KB)* | 3.307 ms | **3.086 ms** | **-6.68%** | **1.07x** | 3.131 ms | 3.179 ms |
| `hcl/unicode_long_line_utf16_spans` | 45.815 µs | **37.250 µs** | **-18.69%** | **1.23x** | 41.749 µs | 43.682 µs |
| `fork/pinned_remote_mainnet_3000cu_cold -> warm` *(`/vol/md1`)* | 1.312 s -> 1.134 s | **1.276 s -> 1.135 s** | -2.78% / +0.08% | 1.03x / 1.00x | 1.276 s / 1.135 s | 1.276 s / 1.135 s |
| `onnx_sidecar/tier_a_uds_roundtrip` *(SLO < 1 ms)* | 50.013 µs | **49.883 µs** | -0.26% | 1.00x | 80.100 µs | 212.618 µs |
| `onnx_sidecar/tier_b_uds_roundtrip` *(SLO < 3 ms)* | 100.899 µs | **96.350 µs** | -4.51% | 1.05x | 106.379 µs | 187.431 µs |

## 2. 2-vCPU Workspace Criterion Suite (`latest.md`, 81 Benchmarks)

77 of 81 benchmarks improved; top headline wins across every optimized crate:

| Benchmark | Before (`76320b7`) | After (`c966e70`) | Delta | Speedup |
| :--- | ---: | ---: | ---: | ---: |
| `hpm_sim/local_revm/base_beryl_transfer_l1_fee_pipeline` | 28.874 µs | **7.973 µs** | **-72.39%** | **3.62x** |
| `hpm_exex_indexer/base_denim_25k_pool_extract_and_materialize_64_touched` | 5.218 µs | **1.657 µs** | **-68.24%** | **3.15x** |
| `hpm_routing_v2_10k/e2e_route_v2_cover_deficit_bisection` | 3.453 ms | **1.486 ms** | **-56.98%** | **2.32x** |
| `hpm_routing_nuanced/varied_spend_4_sizes_cycle` | 2.823 ms | **1.218 ms** | **-56.86%** | **2.32x** |
| `hpm_sim/local_revm/mainnet_bpo2_transfer_pipeline` | 14.309 µs | **6.578 µs** | **-54.03%** | **2.18x** |
| `router_vs_1inch/oneinch_v6_local_verify/revm42_full_verify_and_compare` | 57.563 µs | **26.473 µs** | **-54.01%** | **2.17x** |
| `hpm_routing_10k/stage1_roaring_and_csr_prune_10k_pools` | 404.980 µs | **187.315 µs** | **-53.75%** | **2.16x** |
| `hpm_exex_sentinel_critical_path/critical_path_l1_mainnet_e2e` | 10.571 µs | **5.160 µs** | **-51.19%** | **2.05x** |
| `hpm_routing_10k/stage3_fixed_gas_active_set_prune` | 408.169 µs | **216.295 µs** | **-47.01%** | **1.89x** |
| `hpm_exex_indexer/base_denim_25k_pool_200ms_engine_commit_with_redb_wal` | 156.571 µs | **90.096 µs** | **-42.46%** | **1.74x** |
| `hpm_accounting/claim_graph_dual_valuation_500_positions` | 1.174 ms | **676.162 µs** | **-42.40%** | **1.74x** |
| `hpm_routing_nuanced/portfolio_3_coupled_trades_beam_search` | 41.637 ms | **24.081 ms** | **-42.16%** | **1.73x** |
| `hpm_routing_nuanced/varied_cover_deficit_3_sizes_cycle` | 5.884 ms | **3.438 ms** | **-41.58%** | **1.71x** |
| `hpm_sim/evm2/exex_cow_overlay_counterfactual_and_view` | 5.609 µs | **3.478 µs** | **-38.00%** | **1.61x** |
| `hpm_flow/250_positions/parallel_pre_async_5_passes_pure_plan` | 1.573 ms | **983.761 µs** | **-37.48%** | **1.60x** |
| `hpm_exex_sentinel_stage1_bloom/stage1_bloom_prefilter_fast_skip` | 10.86 ns | **6.85 ns** | **-36.93%** | **1.59x** |
| `hpm_sim/evm2/exex_cow_overlay_counterfactual_replay` | 3.293 µs | **2.119 µs** | **-35.65%** | **1.55x** |
| `hpm_exex_indexer/base_denim_25k_pool_200ms_engine_commit_group_commit_wal` | 111.698 µs | **74.803 µs** | **-33.03%** | **1.49x** |
| `hpm_sim/evm2/top_n_candidates_10x_shared_bytecode` | 326.196 µs | **220.286 µs** | **-32.47%** | **1.48x** |
| `hpm_accounting/nuanced_multi_pos_fifo_and_specific_id_365` | 208.086 µs | **147.514 µs** | **-29.11%** | **1.41x** |
| `hpm_pool_state/from_rkyv_bytes_owned_10k_pools` | 125.184 µs | **90.494 µs** | **-27.71%** | **1.38x** |
| `hpm_sim/evm2/multi_tx_erc20_multicall_guard` | 44.366 µs | **32.388 µs** | **-27.00%** | **1.37x** |
| `hpm_exex_sentinel_critical_path/critical_path_base_denim_e2e` | 8.876 µs | **6.584 µs** | **-25.82%** | **1.35x** |
| `hpm_accounting/export_historical_csv_only_365d` | 61.876 µs | **47.792 µs** | **-22.76%** | **1.29x** |
| `hpm_accounting/fifo_lot_ledger_365_acquisitions_and_disposals` | 164.641 µs | **130.829 µs** | **-20.54%** | **1.26x** |
| `hpm_routing_10k/stage2_clarabel_conic_multi_pool_split` | 643.601 µs | **533.539 µs** | **-17.10%** | **1.21x** |
| `hpm_flow/250_positions/parallel_pre_async_5_passes` | 1.362 ms | **1.145 ms** | **-15.92%** | **1.19x** |
| `hpm_routing_v2_10k/e2e_route_v2_spend_bucket_deterministic` | 1.470 ms | **1.256 ms** | **-14.58%** | **1.17x** |
| `hpm_lowering/backends/makina_caliber_v2_lower_verify_and_seal` | 18.247 µs | **17.111 µs** | **-6.22%** | **1.07x** |
| `hpm_hcl/100_position_nested_portfolio/compile_typecheck_and_ssa_lower` | 2.068 ms | **1.986 ms** | **-4.00%** | **1.04x** |

## 3. Reproducibility Commands

```bash
# 1. Start the ADR-003-clean Reth 2.12.1 + eRPC + Mainnet/Base fork-lab stack
docker compose -f infra/docker/docker-compose.fork-lab.yml up -d

# 2. Run the live Reth + 4-chain real-data fork + ONNX benchmark
CARGO_TARGET_DIR=/tmp/hpm-fork-bench-target \
  ./bench/run-real-fork-bench.sh \
    --cpuset 14,15 \
    --iterations 25 \
    --hydration-iterations 3 \
    --fork-cache-dir /vol/md1/hpm/fork-cache \
    --pinned-fork-cache-bench \
    --compare bench/results/baseline-76320b7-real-fork.json

# 3. Run the 2-vCPU Criterion workspace suite
CARGO_TARGET_DIR=/tmp/hpm-fork-bench-target \
  HPM_BENCH_CPUSET=14,15 \
  ./bench/run-2vcpu.sh --mode host --compare bench/results/baseline-76320b7-2vcpu.json
```

Full raw JSON & Markdown artifacts:
- `bench/results/baseline-76320b7-2vcpu.{json,md}` and `bench/results/latest.{json,md}`
- `bench/results/baseline-76320b7-real-fork.{json,md}` and `bench/results/real-fork-latest.{json,md}`
