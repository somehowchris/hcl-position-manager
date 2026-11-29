### 2-vCPU Reproducible Benchmark Report

- **Recorded At:** `20261129T004323Z`
- **Envelope:** `host-taskset-2vcpu` (`vcpu_limit=2`, `cpuset=0,1`, `cpu_quota=unknown`)
- **Hardware / Toolchain:** `AMD Ryzen 9 7950X3D 16-Core Processor` (`x86_64`) · `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- **Commit:** `3e36f73a9ba09da551ab7d3e3eb4a227aef1125a`

| Benchmark | Median | Mean | 95% CI | Std Dev |
| :--- | ---: | ---: | ---: | ---: |
| `hpm_accounting/claim_graph_dual_valuation_500_positions` | 2.813 ms | 2.813 ms | [2.809 ms, 2.816 ms] | 8.556 µs |
| `hpm_accounting/fifo_lot_ledger_365_acquisitions_and_disposals` | 2.072 ms | 2.071 ms | [2.068 ms, 2.074 ms] | 7.539 µs |
| `hpm_accounting/historical_365d_twr_mwr_csv_export` | 400.859 µs | 399.181 µs | [397.842 µs, 400.455 µs] | 3.079 µs |
| `hpm_flow/250_positions/parallel_pre_async_5_passes` | 2.024 ms | 2.026 ms | [2.022 ms, 2.031 ms] | 9.649 µs |
| `hpm_flow/250_positions/sequential_source_first_5_passes` | 2.016 ms | 2.018 ms | [2.014 ms, 2.023 ms] | 10.977 µs |
| `hpm_hcl/100_position_nested_portfolio/compile_typecheck_and_ssa_lower` | 2.489 ms | 2.490 ms | [2.485 ms, 2.495 ms] | 11.729 µs |
| `hpm_hcl/100_position_nested_portfolio/parse_to_arena` | 1.398 ms | 1.400 ms | [1.397 ms, 1.403 ms] | 6.992 µs |
| `hpm_kernel/mul_div/u128_wide_ceil` | 25.90 ns | 25.93 ns | [25.88 ns, 25.98 ns] | 0.12 ns |
| `hpm_kernel/mul_div/u256_full_4limb_div` | 424.99 ns | 427.83 ns | [425.66 ns, 430.37 ns] | 5.57 ns |
| `hpm_kernel/mul_div/u256_single_limb_bps` | 16.17 ns | 16.17 ns | [16.15 ns, 16.19 ns] | 0.05 ns |
| `hpm_kernel/mul_div/u64_ceil` | 2.45 ns | 2.45 ns | [2.44 ns, 2.45 ns] | 0.00 ns |
| `hpm_kernel/validators/aggregate_tree_nav_512` | 161.77 ns | 165.71 ns | [162.04 ns, 169.75 ns] | 9.16 ns |
| `hpm_kernel/validators/drain_guard_u128` | 2.72 ns | 2.72 ns | [2.72 ns, 2.72 ns] | 0.01 ns |
| `hpm_kernel/validators/verify_flow_rewrite_32` | 32.30 ns | 32.14 ns | [31.95 ns, 32.33 ns] | 0.45 ns |
| `hpm_kernel/validators/verify_topo_order_1024` | 427.29 ns | 427.80 ns | [427.34 ns, 428.37 ns] | 1.21 ns |
| `hpm_lowering/backends/execution_id_byte_identity_verify` | 4.002 µs | 4.002 µs | [3.996 µs, 4.009 µs] | 15.22 ns |
| `hpm_lowering/backends/makina_caliber_v2_lower_verify_and_seal` | 19.565 µs | 19.570 µs | [19.546 µs, 19.595 µs] | 57.16 ns |
| `hpm_lowering/backends/multicall3_8_calls_lower_and_seal` | 17.613 µs | 17.615 µs | [17.598 µs, 17.632 µs] | 39.93 ns |
| `hpm_lowering/backends/weiroll_lower_and_seal` | 10.885 µs | 10.889 µs | [10.874 µs, 10.908 µs] | 39.73 ns |
| `hpm_pool_state/csr_hub_traverse_10k_pools` | 1.052 µs | 1.053 µs | [1.052 µs, 1.054 µs] | 3.17 ns |
| `hpm_pool_state/rkyv_zero_copy_access_10k_pools` | 126.130 µs | 126.207 µs | [126.059 µs, 126.377 µs] | 373.83 ns |
| `hpm_pool_state/roaring_eligible_10k_pools` | 1.586 µs | 1.587 µs | [1.585 µs, 1.589 µs] | 3.79 ns |
| `hpm_routing_10k/e2e_warm_solve_10k_pools_split` | 16.243 ms | 16.271 ms | [16.238 ms, 16.310 ms] | 83.735 µs |
| `hpm_routing_10k/stage1_roaring_and_csr_prune_10k_pools` | 79.606 µs | 79.721 µs | [79.435 µs, 80.044 µs] | 715.87 ns |
| `hpm_routing_10k/stage2_clarabel_conic_multi_pool_split` | 2.301 ms | 2.299 ms | [2.295 ms, 2.303 ms] | 8.795 µs |
| `hpm_routing_10k/stage3_fixed_gas_active_set_prune` | 8.728 ms | 8.729 ms | [8.720 ms, 8.737 ms] | 20.076 µs |
| `hpm_routing_10k/stage4_exact_u256_sequential_replay` | 2.913 µs | 2.916 µs | [2.911 µs, 2.921 µs] | 10.78 ns |
| `hpm_sim/local_revm/base_beryl_transfer_l1_fee_pipeline` | 12.517 µs | 12.520 µs | [12.494 µs, 12.554 µs] | 70.73 ns |
| `hpm_sim/local_revm/mainnet_bpo2_transfer_pipeline` | 9.040 µs | 9.037 µs | [9.018 µs, 9.057 µs] | 46.20 ns |
