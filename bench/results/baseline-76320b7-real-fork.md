### Real-Data Fork & Live Reth Benchmark Report

- **Recorded At:** `20261216T104301Z`
- **Envelope:** `host-taskset-2vcpu` (`cpuset=14,15`)
- **Hardware / Toolchain:** `AMD Ryzen 9 7950X3D 16-Core Processor` (`x86_64`) · `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- **Commit:** `76320b745b348aabb4026758523965d8a0a12b4a`
- **Process Telemetry:** `RSS=40.6 MiB`, `Peak HWM=40.8 MiB`, `Disk Writes=2324.0 KiB`
- **Live Reth Node:** `reth/v2.12.1-749867f/x86_64-unknown-linux-gnu`

| Workload | p50 | p95 | p99 | Mean | Samples | Notes |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `reth/rpc_eth_block_number` | 54.462 µs | 139.571 µs | 152.295 µs | 62.826 µs | 25 | — |
| `reth/rpc_txpool_status` | 54.442 µs | 73.658 µs | 100.508 µs | 57.227 µs | 25 | — |
| `reth/rpc_txpool_content` | 53.460 µs | 75.120 µs | 128.630 µs | 57.457 µs | 25 | — |
| `reth/signed_eip1559_weth_transfer_mine` | 2.003 s | 2.007 s | 2.007 s | 1.999 s | 10 | — |
| `reth/evm2_mempool_l1_subblock_derive_warm` | 298.569 µs | 317.164 µs | 324.638 µs | 302.777 µs | 25 | block_number=3387 |
| `reth/evm2_counterfactual_mempool_replay` | 2.635 µs | 3.667 µs | 28.103 µs | 3.726 µs | 25 | block_number=3387 |
| `reth/evm2_static_view_call_warm` | 1.263 µs | 1.693 µs | 18.595 µs | 1.977 µs | 25 | block_number=3387 |
| `reth/sentinel_engine_eval_1_position_live_state` | 64.110 µs | 301.915 µs | 301.915 µs | 81.238 µs | 15 | block_number=3387 |
| `reth/sentinel_engine_eval_10_positions_live_state` | 632.975 µs | 705.009 µs | 705.009 µs | 636.987 µs | 15 | block_number=3387 |
| `reth/sentinel_engine_eval_10_positions_no_trigger` | 80.110 µs | 87.333 µs | 87.333 µs | 81.111 µs | 15 | block_number=3387 |
| `erpc/main_quorum_eth_block_number` | 169.508 µs | 407.784 µs | 125.965 ms | 5.219 ms | 25 | — |
| `erpc/sim_2000rps_eth_block_number` | 154.720 µs | 201.788 µs | 433.311 µs | 168.327 µs | 25 | — |
| `erpc/sim_local_reth_1337_block_number` | 158.026 µs | 197.971 µs | 577.501 µs | 179.814 µs | 25 | — |
| `chain/mainnet/pool_discovery_rpc` | _error: eRPC error: adaptive eth_getLogs exhausted minimum 1-block chunk at block 26642361: server returned an error response: error code -32005: rate-limit exceeded, data: {"code":"ErrFailsafeRetryExceeded","message":"gave up retrying on network-level after 2.318427325s","details":{"durationMs":2318},"cause":{"code":"ErrUpstreamsExhausted","message":"all upstream attempts failed (3 upstream rate limited)","details":{"upstreams":3,"durationMs":2318,"projectId":"sim","networkId":"evm:1","method":"eth_getLogs","attempts":0,"retries":3,"hedges":4},"cause":[{"code":"ErrUpstreamRateLimitRuleExceeded","message":"upstream-level rate limit rule exceeded","details":{"upstreamId":"sim-bloxroute-eth-1","budget":"fallback-public-budget","rule":"method:eth_getLogs"}},{"code":"ErrUpstreamRateLimitRuleExceeded","message":"upstream-level rate limit rule exceeded","details":{"upstreamId":"sim-mevblocker-eth-1","budget":"fallback-public-budget","rule":"method:eth_getLogs"}},{"code":"ErrUpstreamRateLimitRuleExceeded","message":"upstream-level rate limit rule exceeded","details":{"upstreamId":"sim-publicnode-eth-1","budget":"publicnode-budget","rule":"method:eth_getLogs"}}]}}_ | — | — | — | 0 | block_number=26642362 |
| `chain/mainnet/evm2_plan_sim_and_dual_valuation_warm` | 34.474 µs | 90.039 µs | 90.039 µs | 41.205 µs | 15 | block_number=26642350 |
| `chain/base/pool_discovery_rpc` | 839.340 ms | 839.340 ms | 839.340 ms | 839.340 ms | 1 | block_number=71136777, pools_discovered=118 |
| `chain/base/multicall3_hydration_fail_closed` | 683.846 ms | 683.846 ms | 683.846 ms | 624.025 ms | 2 | block_number=71136777, hydrated_pools=106 |
| `chain/base/pool_state_rkyv_serialize` | 11.321 µs | 15.249 µs | 67.045 µs | 14.017 µs | 25 | hydrated_pools=106, bytes=256952 |
| `chain/base/pool_state_rkyv_zero_copy_validate` | 8.316 µs | 9.337 µs | 23.665 µs | 9.054 µs | 25 | hydrated_pools=106, bytes=256952 |
| `chain/base/pool_state_rkyv_from_bytes_owned_decode` | 18.003 µs | 28.253 µs | 47.569 µs | 20.196 µs | 25 | hydrated_pools=106, bytes=256952 |
| `chain/base/convex_router_real_hydrated_pools` | 1.843 ms | 1.961 ms | 1.998 ms | 1.801 ms | 25 | hydrated_pools=106, first_trade_legs=1 |
| `chain/base/evm2_plan_sim_and_dual_valuation_warm` | 23.153 µs | 72.897 µs | 72.897 µs | 27.308 µs | 15 | block_number=71136552, exit_gap_bps=10000 |
| `chain/optimism/pool_discovery_rpc` | 2.103 s | 2.103 s | 2.103 s | 2.103 s | 1 | block_number=160909526, pools_discovered=66 |
| `chain/optimism/multicall3_hydration_fail_closed` | 157.543 ms | 339.687 ms | 339.687 ms | 216.551 ms | 3 | block_number=160909526, hydrated_pools=46 |
| `chain/optimism/pool_state_rkyv_serialize` | 5.420 µs | 9.748 µs | 38.111 µs | 7.063 µs | 25 | hydrated_pools=46, bytes=68632 |
| `chain/optimism/pool_state_rkyv_zero_copy_validate` | 3.437 µs | 4.348 µs | 12.934 µs | 3.861 µs | 25 | hydrated_pools=46, bytes=68632 |
| `chain/optimism/pool_state_rkyv_from_bytes_owned_decode` | 8.325 µs | 9.928 µs | 24.736 µs | 9.070 µs | 25 | hydrated_pools=46, bytes=68632 |
| `chain/optimism/convex_router_real_hydrated_pools` | 725.548 µs | 832.829 µs | 899.865 µs | 730.155 µs | 25 | hydrated_pools=46, first_trade_legs=3 |
| `chain/optimism/evm2_erpc_fork_db_view_warm` | 1.904 µs | 10.800 µs | 10.800 µs | 2.579 µs | 15 | block_number=160909526 |
| `chain/arbitrum/pool_discovery_rpc` | 5.727 s | 5.727 s | 5.727 s | 5.727 s | 1 | block_number=533817153, pools_discovered=106 |
| `chain/arbitrum/multicall3_hydration_fail_closed` | 2.312 s | 4.278 s | 4.278 s | 2.719 s | 3 | block_number=533817153, hydrated_pools=79 |
| `chain/arbitrum/pool_state_rkyv_serialize` | 9.678 µs | 27.071 µs | 40.425 µs | 11.917 µs | 25 | hydrated_pools=79, bytes=197064 |
| `chain/arbitrum/pool_state_rkyv_zero_copy_validate` | 6.512 µs | 7.434 µs | 14.287 µs | 6.874 µs | 25 | hydrated_pools=79, bytes=197064 |
| `chain/arbitrum/pool_state_rkyv_from_bytes_owned_decode` | 14.267 µs | 17.082 µs | 36.909 µs | 15.411 µs | 25 | hydrated_pools=79, bytes=197064 |
| `chain/arbitrum/convex_router_real_hydrated_pools` | 2.673 ms | 2.947 ms | 2.950 ms | 2.732 ms | 25 | hydrated_pools=79, first_trade_legs=1 |
| `chain/arbitrum/evm2_erpc_fork_db_view_warm` | 1.804 µs | 20.218 µs | 20.218 µs | 3.102 µs | 15 | block_number=533817153 |
| `hcl/13_multichain_treasury/parse_to_arena` | 1.347 ms | 1.380 ms | 1.926 ms | 1.374 ms | 25 | bytes=64524 |
| `hcl/13_multichain_treasury/compile_full` | 2.998 ms | 3.106 ms | 3.244 ms | 3.015 ms | 25 | bytes=64524 |
| `hcl/13_multichain_treasury/intel_complete_hover_def_graph` | 3.052 ms | 3.102 ms | 3.106 ms | 3.060 ms | 25 | bytes=64524 |
| `hcl/14_mainnet_univ4_delta_hedged/parse_to_arena` | 1.724 ms | 1.827 ms | 1.834 ms | 1.711 ms | 25 | bytes=86513 |
| `hcl/14_mainnet_univ4_delta_hedged/compile_full` | 3.307 ms | 3.451 ms | 3.463 ms | 3.278 ms | 25 | bytes=86513 |
| `hcl/14_mainnet_univ4_delta_hedged/intel_complete_hover_def_graph` | 1.950 ms | 2.078 ms | 2.092 ms | 1.965 ms | 25 | bytes=86513 |
| `hcl/incomplete_nested_recovery_intel` | 119.484 µs | 145.433 µs | 161.052 µs | 123.144 µs | 25 | bytes=612 |
| `hcl/unicode_long_line_utf16_spans` | 45.815 µs | 50.284 µs | 51.046 µs | 46.292 µs | 25 | bytes=6262 |
| `math/curve_ng_3pool_17pt_quote_batch` | 35.256 µs | 39.413 µs | 39.614 µs | 35.583 µs | 25 | — |
| `math/balancer_weighted_17pt_quote_batch` | 3.587 µs | 3.667 µs | 5.290 µs | 3.654 µs | 25 | — |
| `math/clmm_multi_tick_both_dirs_17pt_quote_batch` | 12.974 µs | 16.541 µs | 18.214 µs | 13.392 µs | 25 | — |
| `fork/pinned_remote_mainnet_3000cu_cold_spawn_and_read` | 1.312 s | 1.312 s | 1.312 s | 1.312 s | 1 | block_number=26642365 |
| `fork/pinned_remote_mainnet_3000cu_warm_spawn_and_read` | 1.134 s | 1.134 s | 1.134 s | 1.134 s | 1 | block_number=26642365 |
| `onnx_sidecar/uds_hpmx_health_check` | 17.843 µs | 49.172 µs | 140.573 µs | 24.865 µs | 25 | — |
| `onnx_sidecar/tier_a_uds_roundtrip` | 50.013 µs | 83.506 µs | 221.084 µs | 60.769 µs | 25 | — |
| `onnx_sidecar/tier_b_uds_roundtrip` | 100.899 µs | 190.566 µs | 200.034 µs | 118.943 µs | 25 | — |
