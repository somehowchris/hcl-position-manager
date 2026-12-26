### Real-Data Fork & Live Reth Benchmark Report

- **Recorded At:** `20261216T104651Z`
- **Envelope:** `host-taskset-2vcpu` (`cpuset=14,15`)
- **Hardware / Toolchain:** `AMD Ryzen 9 7950X3D 16-Core Processor` (`x86_64`) · `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- **Commit:** `c966e70a526f8b07c492ae02d87f241fd016480e`
- **Process Telemetry:** `RSS=41.3 MiB`, `Peak HWM=41.6 MiB`, `Disk Writes=2908.0 KiB`
- **Live Reth Node:** `reth/v2.12.1-749867f/x86_64-unknown-linux-gnu`

| Workload | Before p50 | After p50 | Delta | Speedup | After p95 | After p99 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `reth/rpc_eth_block_number` | 54.462 µs | 50.585 µs | -7.12% | 1.08x | 69.430 µs | 73.047 µs |
| `reth/rpc_txpool_status` | 54.442 µs | 50.915 µs | -6.48% | 1.07x | 72.255 µs | 85.430 µs |
| `reth/rpc_txpool_content` | 53.460 µs | 50.785 µs | -5.00% | 1.05x | 62.767 µs | 69.951 µs |
| `reth/signed_eip1559_weth_transfer_mine` | 2.003 s | 2.008 s | +0.26% | 1.00x | 2.012 s | 2.012 s |
| `reth/evm2_mempool_l1_subblock_derive_warm` | 298.569 µs | 295.834 µs | -0.92% | 1.01x | 312.154 µs | 314.809 µs |
| `reth/evm2_counterfactual_mempool_replay` | 2.635 µs | 2.655 µs | +0.76% | 0.99x | 3.566 µs | 18.185 µs |
| `reth/evm2_static_view_call_warm` | 1.263 µs | 1.272 µs | +0.71% | 0.99x | 1.583 µs | 3.556 µs |
| `reth/sentinel_engine_eval_1_position_live_state` | 64.110 µs | 61.866 µs | -3.50% | 1.04x | 216.846 µs | 216.846 µs |
| `reth/sentinel_engine_eval_10_positions_live_state` | 632.975 µs | 526.686 µs | -16.79% | 1.20x | 594.523 µs | 594.523 µs |
| `reth/sentinel_engine_eval_10_positions_no_trigger` | 80.110 µs | 30.688 µs | -61.69% | 2.61x | 39.704 µs | 39.704 µs |
| `erpc/main_quorum_eth_block_number` | 169.508 µs | 191.819 µs | +13.16% | 0.88x | 378.359 µs | 18.512 ms |
| `erpc/sim_2000rps_eth_block_number` | 154.720 µs | 174.557 µs | +12.82% | 0.89x | 213.239 µs | 385.903 µs |
| `erpc/sim_local_reth_1337_block_number` | 158.026 µs | 165.570 µs | +4.77% | 0.95x | 199.062 µs | 539.791 µs |
| `chain/mainnet/pool_discovery_rpc` | new | 5.608 s | — | — | 5.608 s | 5.608 s |
| `chain/mainnet/multicall3_hydration_fail_closed` | new | 233.903 ms | — | — | 490.526 ms | 490.526 ms |
| `chain/mainnet/pool_state_rkyv_serialize` | new | 7.013 µs | — | — | 13.586 µs | 60.524 µs |
| `chain/mainnet/pool_state_rkyv_zero_copy_validate` | new | 4.959 µs | — | — | 8.866 µs | 20.157 µs |
| `chain/mainnet/pool_state_rkyv_from_bytes_owned_decode` | new | 11.542 µs | — | — | 19.697 µs | 38.593 µs |
| `chain/mainnet/convex_router_real_hydrated_pools` | new | 1.236 ms | — | — | 1.516 ms | 1.629 ms |
| `chain/mainnet/evm2_plan_sim_and_dual_valuation_warm` | 34.474 µs | 20.168 µs | -41.50% | 1.71x | 59.712 µs | 59.712 µs |
| `chain/base/pool_discovery_rpc` | 839.340 ms | 469.040 ms | -44.12% | 1.79x | 469.040 ms | 469.040 ms |
| `chain/base/multicall3_hydration_fail_closed` | 683.846 ms | 556.631 ms | -18.60% | 1.23x | 806.035 ms | 806.035 ms |
| `chain/base/pool_state_rkyv_serialize` | 11.321 µs | 11.582 µs | +2.31% | 0.98x | 13.525 µs | 38.542 µs |
| `chain/base/pool_state_rkyv_zero_copy_validate` | 8.316 µs | 7.343 µs | -11.70% | 1.13x | 8.175 µs | 15.139 µs |
| `chain/base/pool_state_rkyv_from_bytes_owned_decode` | 18.003 µs | 17.823 µs | -1.00% | 1.01x | 27.792 µs | 39.333 µs |
| `chain/base/convex_router_real_hydrated_pools` | 1.843 ms | 1.715 ms | -6.96% | 1.07x | 1.787 ms | 1.808 ms |
| `chain/base/evm2_plan_sim_and_dual_valuation_warm` | 23.153 µs | 21.260 µs | -8.18% | 1.09x | 48.621 µs | 48.621 µs |
| `chain/optimism/pool_discovery_rpc` | 2.103 s | 2.276 s | +8.21% | 0.92x | 2.276 s | 2.276 s |
| `chain/optimism/multicall3_hydration_fail_closed` | 157.543 ms | 133.678 ms | -15.15% | 1.18x | 249.519 ms | 249.519 ms |
| `chain/optimism/pool_state_rkyv_serialize` | 5.420 µs | 4.138 µs | -23.65% | 1.31x | 25.568 µs | 33.984 µs |
| `chain/optimism/pool_state_rkyv_zero_copy_validate` | 3.437 µs | 2.955 µs | -14.02% | 1.16x | 3.757 µs | 10.489 µs |
| `chain/optimism/pool_state_rkyv_from_bytes_owned_decode` | 8.325 µs | 7.144 µs | -14.19% | 1.17x | 8.556 µs | 25.718 µs |
| `chain/optimism/convex_router_real_hydrated_pools` | 725.548 µs | 650.418 µs | -10.35% | 1.12x | 730.097 µs | 747.089 µs |
| `chain/optimism/evm2_erpc_fork_db_view_warm` | 1.904 µs | 1.754 µs | -7.88% | 1.09x | 7.404 µs | 7.404 µs |
| `chain/arbitrum/pool_discovery_rpc` | 5.727 s | 2.786 s | -51.36% | 2.06x | 2.786 s | 2.786 s |
| `chain/arbitrum/multicall3_hydration_fail_closed` | 2.312 s | 2.169 s | -6.18% | 1.07x | 2.653 s | 2.653 s |
| `chain/arbitrum/pool_state_rkyv_serialize` | 9.678 µs | 9.047 µs | -6.52% | 1.07x | 27.080 µs | 35.346 µs |
| `chain/arbitrum/pool_state_rkyv_zero_copy_validate` | 6.512 µs | 5.310 µs | -18.46% | 1.23x | 7.995 µs | 13.526 µs |
| `chain/arbitrum/pool_state_rkyv_from_bytes_owned_decode` | 14.267 µs | 13.125 µs | -8.00% | 1.09x | 18.875 µs | 30.176 µs |
| `chain/arbitrum/convex_router_real_hydrated_pools` | 2.673 ms | 2.441 ms | -8.67% | 1.09x | 2.574 ms | 2.574 ms |
| `chain/arbitrum/evm2_erpc_fork_db_view_warm` | 1.804 µs | 1.633 µs | -9.48% | 1.10x | 21.040 µs | 21.040 µs |
| `hcl/13_multichain_treasury/parse_to_arena` | 1.347 ms | 1.246 ms | -7.54% | 1.08x | 1.301 ms | 1.883 ms |
| `hcl/13_multichain_treasury/compile_full` | 2.998 ms | 2.713 ms | -9.50% | 1.11x | 2.786 ms | 2.976 ms |
| `hcl/13_multichain_treasury/intel_complete_hover_def_graph` | 3.052 ms | 2.793 ms | -8.49% | 1.09x | 2.868 ms | 2.880 ms |
| `hcl/14_mainnet_univ4_delta_hedged/parse_to_arena` | 1.724 ms | 1.646 ms | -4.53% | 1.05x | 1.674 ms | 1.681 ms |
| `hcl/14_mainnet_univ4_delta_hedged/compile_full` | 3.307 ms | 3.086 ms | -6.68% | 1.07x | 3.131 ms | 3.179 ms |
| `hcl/14_mainnet_univ4_delta_hedged/intel_complete_hover_def_graph` | 1.950 ms | 1.887 ms | -3.23% | 1.03x | 1.909 ms | 1.930 ms |
| `hcl/incomplete_nested_recovery_intel` | 119.484 µs | 121.408 µs | +1.61% | 0.98x | 139.711 µs | 150.341 µs |
| `hcl/unicode_long_line_utf16_spans` | 45.815 µs | 37.250 µs | -18.69% | 1.23x | 41.749 µs | 43.682 µs |
| `math/curve_ng_3pool_17pt_quote_batch` | 35.256 µs | 35.948 µs | +1.96% | 0.98x | 39.644 µs | 46.617 µs |
| `math/balancer_weighted_17pt_quote_batch` | 3.587 µs | 3.536 µs | -1.42% | 1.01x | 3.567 µs | 5.099 µs |
| `math/clmm_multi_tick_both_dirs_17pt_quote_batch` | 12.974 µs | 13.254 µs | +2.16% | 0.98x | 17.873 µs | 19.186 µs |
| `fork/pinned_remote_mainnet_3000cu_cold_spawn_and_read` | 1.312 s | 1.276 s | -2.78% | 1.03x | 1.276 s | 1.276 s |
| `fork/pinned_remote_mainnet_3000cu_warm_spawn_and_read` | 1.134 s | 1.135 s | +0.08% | 1.00x | 1.135 s | 1.135 s |
| `onnx_sidecar/uds_hpmx_health_check` | 17.843 µs | 16.911 µs | -5.22% | 1.06x | 51.086 µs | 176.721 µs |
| `onnx_sidecar/tier_a_uds_roundtrip` | 50.013 µs | 49.883 µs | -0.26% | 1.00x | 80.100 µs | 212.618 µs |
| `onnx_sidecar/tier_b_uds_roundtrip` | 100.899 µs | 96.350 µs | -4.51% | 1.05x | 106.379 µs | 187.431 µs |
