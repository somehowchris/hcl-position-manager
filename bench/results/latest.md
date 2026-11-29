### 2-vCPU Reproducible Benchmark Report

- **Recorded At:** `20261129T194430Z`
- **Envelope:** `host-taskset-2vcpu` (`vcpu_limit=2`, `cpuset=0,1`, `cpu_quota=unknown`)
- **Hardware / Toolchain:** `AMD Ryzen 9 7950X3D 16-Core Processor` (`x86_64`) · `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- **Commit:** `b8188938f7143829b4cfe697c54ad8ce3b4fa83e`

| Benchmark | Median | Mean | 95% CI | Std Dev |
| :--- | ---: | ---: | ---: | ---: |
| `hpm_accounting/claim_graph_dual_valuation_500_positions` | 2.902 ms | 2.917 ms | [2.902 ms, 2.933 ms] | 80.262 µs |
| `hpm_accounting/fifo_lot_ledger_365_acquisitions_and_disposals` | 2.184 ms | 2.190 ms | [2.182 ms, 2.198 ms] | 41.060 µs |
| `hpm_accounting/historical_365d_twr_mwr_csv_export` | 400.585 µs | 401.108 µs | [400.405 µs, 401.906 µs] | 3.860 µs |
| `hpm_flow/250_positions/parallel_pre_async_5_passes` | 2.241 ms | 2.249 ms | [2.238 ms, 2.260 ms] | 57.564 µs |
| `hpm_flow/250_positions/sequential_source_first_5_passes` | 2.295 ms | 2.295 ms | [2.289 ms, 2.302 ms] | 32.086 µs |
| `hpm_hcl/100_position_nested_portfolio/compile_typecheck_and_ssa_lower` | 2.642 ms | 2.626 ms | [2.615 ms, 2.637 ms] | 54.740 µs |
| `hpm_hcl/100_position_nested_portfolio/parse_to_arena` | 1.593 ms | 1.577 ms | [1.570 ms, 1.584 ms] | 36.798 µs |
| `hpm_kernel/mul_div/u128_wide_ceil` | 27.30 ns | 27.45 ns | [27.36 ns, 27.57 ns] | 0.55 ns |
| `hpm_kernel/mul_div/u256_full_4limb_div` | 442.87 ns | 442.97 ns | [442.38 ns, 443.58 ns] | 3.09 ns |
| `hpm_kernel/mul_div/u256_single_limb_bps` | 17.01 ns | 17.21 ns | [17.09 ns, 17.34 ns] | 0.63 ns |
| `hpm_kernel/mul_div/u64_ceil` | 2.59 ns | 2.59 ns | [2.58 ns, 2.60 ns] | 0.05 ns |
| `hpm_kernel/validators/aggregate_tree_nav_512` | 172.24 ns | 177.60 ns | [173.35 ns, 183.11 ns] | 25.10 ns |
| `hpm_kernel/validators/drain_guard_u128` | 2.56 ns | 2.57 ns | [2.56 ns, 2.58 ns] | 0.06 ns |
| `hpm_kernel/validators/verify_flow_rewrite_32` | 33.59 ns | 33.66 ns | [33.56 ns, 33.76 ns] | 0.52 ns |
| `hpm_kernel/validators/verify_topo_order_1024` | 448.79 ns | 454.12 ns | [449.65 ns, 459.90 ns] | 26.78 ns |
| `hpm_lowering/backends/execution_id_byte_identity_verify` | 4.254 µs | 4.253 µs | [4.243 µs, 4.264 µs] | 54.52 ns |
| `hpm_lowering/backends/makina_caliber_v2_lower_verify_and_seal` | 20.467 µs | 20.612 µs | [20.517 µs, 20.728 µs] | 542.50 ns |
| `hpm_lowering/backends/multicall3_8_calls_lower_and_seal` | 18.339 µs | 18.372 µs | [18.318 µs, 18.438 µs] | 312.14 ns |
| `hpm_lowering/backends/weiroll_lower_and_seal` | 11.341 µs | 11.365 µs | [11.345 µs, 11.388 µs] | 111.43 ns |
| `hpm_pool_state/csr_hub_traverse_10k_pools` | 1.135 µs | 1.136 µs | [1.130 µs, 1.142 µs] | 29.70 ns |
| `hpm_pool_state/rkyv_zero_copy_access_10k_pools` | 129.083 µs | 130.928 µs | [130.030 µs, 131.960 µs] | 4.961 µs |
| `hpm_pool_state/roaring_eligible_10k_pools` | 1.710 µs | 1.728 µs | [1.714 µs, 1.743 µs] | 73.12 ns |
| `hpm_routing_10k/e2e_warm_solve_10k_pools_split` | 16.717 ms | 16.771 ms | [16.733 ms, 16.820 ms] | 222.308 µs |
| `hpm_routing_10k/stage1_roaring_and_csr_prune_10k_pools` | 78.085 µs | 78.147 µs | [78.101 µs, 78.196 µs] | 241.07 ns |
| `hpm_routing_10k/stage2_clarabel_conic_multi_pool_split` | 2.298 ms | 2.300 ms | [2.298 ms, 2.302 ms] | 8.050 µs |
| `hpm_routing_10k/stage3_fixed_gas_active_set_prune` | 8.997 ms | 8.996 ms | [8.980 ms, 9.012 ms] | 81.475 µs |
| `hpm_routing_10k/stage4_exact_u256_sequential_replay` | 3.353 µs | 3.367 µs | [3.358 µs, 3.376 µs] | 48.47 ns |
| `hpm_sim/local_revm/base_beryl_transfer_l1_fee_pipeline` | 12.825 µs | 12.854 µs | [12.826 µs, 12.899 µs] | 196.20 ns |
| `hpm_sim/local_revm/mainnet_bpo2_transfer_pipeline` | 9.402 µs | 9.420 µs | [9.401 µs, 9.446 µs] | 116.14 ns |
| `router_vs_1inch/best_single_venue/100k_usd` | 23.617 µs | 23.645 µs | [23.602 µs, 23.692 µs] | 228.47 ns |
| `router_vs_1inch/best_single_venue/1k_usd` | 23.699 µs | 23.760 µs | [23.699 µs, 23.833 µs] | 345.36 ns |
| `router_vs_1inch/best_single_venue/25k_usd` | 23.582 µs | 23.598 µs | [23.565 µs, 23.634 µs] | 175.84 ns |
| `router_vs_1inch/best_single_venue/2m_usd` | 32.121 µs | 32.184 µs | [32.125 µs, 32.256 µs] | 336.93 ns |
| `router_vs_1inch/best_single_venue/500k_usd` | 25.754 µs | 25.982 µs | [25.749 µs, 26.287 µs] | 1.395 µs |
| `router_vs_1inch/local_convex_5stage/100k_usd` | 161.763 ms | 161.753 ms | [161.293 ms, 162.231 ms] | 2.406 ms |
| `router_vs_1inch/local_convex_5stage/1k_usd` | 49.666 ms | 50.195 ms | [49.698 ms, 50.805 ms] | 2.860 ms |
| `router_vs_1inch/local_convex_5stage/25k_usd` | 172.909 ms | 170.298 ms | [168.756 ms, 171.747 ms] | 7.673 ms |
| `router_vs_1inch/local_convex_5stage/2m_usd` | 152.331 ms | 154.764 ms | [153.857 ms, 155.706 ms] | 4.755 ms |
| `router_vs_1inch/local_convex_5stage/500k_usd` | 158.760 ms | 158.093 ms | [157.262 ms, 158.923 ms] | 4.233 ms |
| `router_vs_1inch/oneinch_v6_local_verify/execution_id_seal_and_receipt_validate` | 2.265 µs | 2.267 µs | [2.265 µs, 2.269 µs] | 10.08 ns |
| `router_vs_1inch/oneinch_v6_local_verify/json_parse_and_calldata_hash` | 1.442 µs | 1.445 µs | [1.442 µs, 1.449 µs] | 19.42 ns |
| `router_vs_1inch/oneinch_v6_local_verify/revm42_full_verify_and_compare` | 48.478 µs | 49.001 µs | [48.666 µs, 49.432 µs] | 1.986 µs |
