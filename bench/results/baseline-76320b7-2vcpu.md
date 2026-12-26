### 2-vCPU Reproducible Benchmark Report

- **Recorded At:** `20261216T083544Z`
- **Envelope:** `host-taskset-2vcpu` (`vcpu_limit=2`, `cpuset=14,15`, `cpu_quota=unknown`)
- **Hardware / Toolchain:** `AMD Ryzen 9 7950X3D 16-Core Processor` (`x86_64`) · `rustc 1.100.0 (0ef1bc386 2026-11-09)`
- **Commit:** `76320b745b348aabb4026758523965d8a0a12b4a`

| Benchmark | Median | Mean | 95% CI | Std Dev |
| :--- | ---: | ---: | ---: | ---: |
| `hpm_accounting/claim_graph_dual_valuation_500_positions` | 1.174 ms | 1.219 ms | [1.185 ms, 1.257 ms] | 184.267 µs |
| `hpm_accounting/export_historical_csv_only_365d` | 61.876 µs | 68.411 µs | [65.813 µs, 71.169 µs] | 13.714 µs |
| `hpm_accounting/fifo_lot_ledger_365_acquisitions_and_disposals` | 164.641 µs | 167.204 µs | [165.856 µs, 168.763 µs] | 7.483 µs |
| `hpm_accounting/historical_365d_twr_mwr_csv_export` | 242.041 µs | 246.506 µs | [243.971 µs, 249.295 µs] | 13.619 µs |
| `hpm_accounting/nuanced_multi_pos_fifo_and_specific_id_365` | 208.086 µs | 242.877 µs | [233.069 µs, 253.177 µs] | 51.676 µs |
| `hpm_exex_indexer/base_denim_25k_pool_200ms_engine_commit_group_commit_wal` | 111.698 µs | 136.878 µs | [112.840 µs, 165.368 µs] | 62.019 µs |
| `hpm_exex_indexer/base_denim_25k_pool_200ms_engine_commit_with_redb_wal` | 156.571 µs | 155.752 µs | [150.343 µs, 160.998 µs] | 12.468 µs |
| `hpm_exex_indexer/base_denim_25k_pool_extract_and_materialize_64_touched` | 5.218 µs | 5.350 µs | [5.025 µs, 5.720 µs] | 814.87 ns |
| `hpm_exex_indexer/ch3_dos_block_48_silent_writes_capped_32_w9251` | 98.636 µs | 105.199 µs | [99.093 µs, 111.851 µs] | 15.063 µs |
| `hpm_exex_sentinel_critical_path/critical_path_base_denim_e2e` | 8.876 µs | 9.005 µs | [8.878 µs, 9.161 µs] | 402.36 ns |
| `hpm_exex_sentinel_critical_path/critical_path_base_denim_warm_session_e2e` | 5.416 µs | 5.648 µs | [5.490 µs, 5.836 µs] | 493.57 ns |
| `hpm_exex_sentinel_critical_path/critical_path_l1_mainnet_e2e` | 10.571 µs | 10.526 µs | [10.050 µs, 11.007 µs] | 1.352 µs |
| `hpm_exex_sentinel_stage1_bloom/stage1_bloom_prefilter_direct_hit` | 19.22 ns | 19.33 ns | [19.26 ns, 19.40 ns] | 0.37 ns |
| `hpm_exex_sentinel_stage1_bloom/stage1_bloom_prefilter_fast_skip` | 10.86 ns | 10.98 ns | [10.91 ns, 11.05 ns] | 0.36 ns |
| `hpm_exex_sentinel_stage1_bloom/stage1_bloom_prefilter_wrapper_escalation` | 11.53 ns | 11.61 ns | [11.52 ns, 11.70 ns] | 0.46 ns |
| `hpm_flow/250_positions/parallel_pre_async_5_passes` | 1.362 ms | 1.582 ms | [1.514 ms, 1.656 ms] | 364.625 µs |
| `hpm_flow/250_positions/parallel_pre_async_5_passes_pure_plan` | 1.573 ms | 1.571 ms | [1.524 ms, 1.625 ms] | 258.981 µs |
| `hpm_flow/250_positions/sequential_source_first_5_passes` | 1.339 ms | 1.544 ms | [1.480 ms, 1.610 ms] | 334.659 µs |
| `hpm_flow/250_positions/sequential_source_first_5_passes_pure_plan` | 1.111 ms | 1.110 ms | [1.106 ms, 1.115 ms] | 24.838 µs |
| `hpm_hcl/100_position_nested_portfolio/compile_typecheck_and_ssa_lower` | 2.068 ms | 2.107 ms | [2.088 ms, 2.128 ms] | 100.392 µs |
| `hpm_hcl/100_position_nested_portfolio/parse_to_arena` | 1.324 ms | 1.346 ms | [1.335 ms, 1.358 ms] | 60.596 µs |
| `hpm_kernel/mul_div/u128_wide_ceil` | 25.41 ns | 25.46 ns | [25.41 ns, 25.51 ns] | 0.24 ns |
| `hpm_kernel/mul_div/u256_full_4limb_div` | 66.22 ns | 66.72 ns | [66.46 ns, 67.01 ns] | 1.42 ns |
| `hpm_kernel/mul_div/u256_single_limb_bps` | 14.20 ns | 14.34 ns | [14.28 ns, 14.41 ns] | 0.34 ns |
| `hpm_kernel/mul_div/u64_ceil` | 2.40 ns | 2.42 ns | [2.40 ns, 2.44 ns] | 0.11 ns |
| `hpm_kernel/policy_math/check_exact_allocation_20` | 10.00 ns | 10.10 ns | [10.05 ns, 10.16 ns] | 0.30 ns |
| `hpm_kernel/policy_math/compound_threshold_met_wide` | 6.90 ns | 6.97 ns | [6.70 ns, 7.26 ns] | 1.45 ns |
| `hpm_kernel/policy_math/deviation_exceeds` | 7.71 ns | 7.76 ns | [7.73 ns, 7.78 ns] | 0.12 ns |
| `hpm_kernel/policy_math/evaluate_gate_freshness` | 1.25 ns | 1.27 ns | [1.26 ns, 1.28 ns] | 0.05 ns |
| `hpm_kernel/policy_math/evaluate_time_gate` | 1.04 ns | 1.05 ns | [1.04 ns, 1.06 ns] | 0.05 ns |
| `hpm_kernel/policy_math/fee_drag_within_bps` | 2.10 ns | 2.11 ns | [2.10 ns, 2.13 ns] | 0.06 ns |
| `hpm_kernel/policy_math/min_economic_amount` | 7.30 ns | 7.41 ns | [7.35 ns, 7.48 ns] | 0.32 ns |
| `hpm_kernel/policy_math/share_within_tolerance` | 3.80 ns | 3.82 ns | [3.80 ns, 3.85 ns] | 0.11 ns |
| `hpm_kernel/policy_math/split_exact_u128_20` | 122.22 ns | 125.40 ns | [123.88 ns, 127.24 ns] | 8.70 ns |
| `hpm_kernel/policy_math/verify_round_conservation_20` | 5.46 ns | 5.52 ns | [5.49 ns, 5.56 ns] | 0.17 ns |
| `hpm_kernel/validators/aggregate_tree_nav_512` | 158.53 ns | 159.49 ns | [158.74 ns, 160.40 ns] | 4.27 ns |
| `hpm_kernel/validators/drain_guard_u128` | 2.41 ns | 2.45 ns | [2.42 ns, 2.48 ns] | 0.18 ns |
| `hpm_kernel/validators/verify_flow_rewrite_32` | 30.83 ns | 30.86 ns | [30.77 ns, 30.97 ns] | 0.52 ns |
| `hpm_kernel/validators/verify_topo_order_1024` | 419.78 ns | 424.46 ns | [421.93 ns, 427.33 ns] | 13.89 ns |
| `hpm_lowering/backends/execution_id_byte_identity_verify` | 4.132 µs | 4.149 µs | [4.138 µs, 4.162 µs] | 60.54 ns |
| `hpm_lowering/backends/makina_caliber_v2_lower_verify_and_seal` | 18.247 µs | 18.499 µs | [18.371 µs, 18.648 µs] | 712.78 ns |
| `hpm_lowering/backends/multicall3_8_calls_lower_and_seal` | 16.904 µs | 16.953 µs | [16.923 µs, 16.985 µs] | 158.85 ns |
| `hpm_lowering/backends/weiroll_lower_and_seal` | 10.753 µs | 10.914 µs | [10.844 µs, 10.993 µs] | 384.75 ns |
| `hpm_pool_state/csr_hub_traverse_10k_pools` | 1.070 µs | 1.075 µs | [1.072 µs, 1.078 µs] | 15.86 ns |
| `hpm_pool_state/from_rkyv_bytes_owned_10k_pools` | 125.184 µs | 125.945 µs | [125.353 µs, 126.753 µs] | 3.648 µs |
| `hpm_pool_state/rkyv_zero_copy_access_10k_pools` | 60.466 µs | 60.476 µs | [60.277 µs, 60.707 µs] | 1.107 µs |
| `hpm_pool_state/rkyv_zero_copy_prevalidated_10k_pools` | 13.603 µs | 13.726 µs | [13.632 µs, 13.836 µs] | 527.33 ns |
| `hpm_pool_state/roaring_eligible_10k_pools` | 1.559 µs | 1.601 µs | [1.585 µs, 1.618 µs] | 83.01 ns |
| `hpm_routing_10k/e2e_warm_solve_10k_pools_split` | 1.352 ms | 1.382 ms | [1.360 ms, 1.408 ms] | 122.258 µs |
| `hpm_routing_10k/stage1_roaring_and_csr_prune_10k_pools` | 404.980 µs | 445.235 µs | [413.163 µs, 479.569 µs] | 170.849 µs |
| `hpm_routing_10k/stage2_clarabel_conic_multi_pool_split` | 643.601 µs | 703.724 µs | [677.249 µs, 732.752 µs] | 142.850 µs |
| `hpm_routing_10k/stage3_fixed_gas_active_set_prune` | 408.169 µs | 423.235 µs | [393.793 µs, 455.948 µs] | 159.275 µs |
| `hpm_routing_10k/stage4_exact_u256_sequential_replay` | 539.31 ns | 559.54 ns | [548.24 ns, 573.91 ns] | 66.09 ns |
| `hpm_routing_nuanced/portfolio_3_coupled_trades_beam_search` | 41.637 ms | 49.762 ms | [46.422 ms, 53.434 ms] | 17.980 ms |
| `hpm_routing_nuanced/varied_cover_deficit_3_sizes_cycle` | 5.884 ms | 6.001 ms | [5.809 ms, 6.204 ms] | 1.014 ms |
| `hpm_routing_nuanced/varied_spend_4_sizes_cycle` | 2.823 ms | 3.180 ms | [2.941 ms, 3.434 ms] | 1.265 ms |
| `hpm_routing_v2_10k/e2e_route_v2_cover_deficit_bisection` | 3.453 ms | 3.767 ms | [3.481 ms, 4.061 ms] | 1.490 ms |
| `hpm_routing_v2_10k/e2e_route_v2_spend_bucket_deterministic` | 1.470 ms | 1.490 ms | [1.474 ms, 1.506 ms] | 83.275 µs |
| `hpm_routing_v2_10k/exact_out_bisection_constant_product` | 1.115 µs | 1.083 µs | [1.060 µs, 1.106 µs] | 117.37 ns |
| `hpm_sim/evm2/base_denim_b20_fallback_parity/create_and_transfer` | 34.218 µs | 35.817 µs | [35.078 µs, 36.660 µs] | 4.081 µs |
| `hpm_sim/evm2/base_denim_b20_fallback_parity/transfer_only` | 9.562 µs | 10.313 µs | [9.893 µs, 10.812 µs] | 2.368 µs |
| `hpm_sim/evm2/exex_cow_overlay_counterfactual_and_view` | 5.609 µs | 7.316 µs | [6.648 µs, 8.050 µs] | 3.594 µs |
| `hpm_sim/evm2/exex_cow_overlay_counterfactual_replay` | 3.293 µs | 3.828 µs | [3.554 µs, 4.135 µs] | 1.505 µs |
| `hpm_sim/evm2/exex_cow_overlay_static_view` | 1.317 µs | 1.611 µs | [1.476 µs, 1.772 µs] | 761.03 ns |
| `hpm_sim/evm2/multi_tx_erc20_multicall_guard` | 44.366 µs | 46.670 µs | [45.445 µs, 47.998 µs] | 6.585 µs |
| `hpm_sim/evm2/top_n_candidates_10x_shared_bytecode` | 326.196 µs | 411.225 µs | [376.549 µs, 450.041 µs] | 189.258 µs |
| `hpm_sim/local_revm/base_beryl_transfer_l1_fee_pipeline` | 28.874 µs | 33.525 µs | [29.599 µs, 38.087 µs] | 21.770 µs |
| `hpm_sim/local_revm/mainnet_bpo2_transfer_pipeline` | 14.309 µs | 20.478 µs | [17.544 µs, 24.481 µs] | 18.078 µs |
| `router_vs_1inch/best_single_venue/100k_usd` | 19.027 µs | 19.198 µs | [19.100 µs, 19.306 µs] | 529.48 ns |
| `router_vs_1inch/best_single_venue/1k_usd` | 19.037 µs | 19.164 µs | [19.097 µs, 19.241 µs] | 371.89 ns |
| `router_vs_1inch/best_single_venue/25k_usd` | 19.548 µs | 19.621 µs | [19.539 µs, 19.720 µs] | 467.08 ns |
| `router_vs_1inch/best_single_venue/2m_usd` | 25.509 µs | 25.745 µs | [25.444 µs, 26.114 µs] | 1.726 µs |
| `router_vs_1inch/best_single_venue/500k_usd` | 20.662 µs | 21.034 µs | [20.844 µs, 21.261 µs] | 1.081 µs |
| `router_vs_1inch/local_convex_5stage/100k_usd` | 1.393 ms | 1.397 ms | [1.392 ms, 1.402 ms] | 24.124 µs |
| `router_vs_1inch/local_convex_5stage/1k_usd` | 1.023 ms | 1.035 ms | [1.029 ms, 1.042 ms] | 33.978 µs |
| `router_vs_1inch/local_convex_5stage/25k_usd` | 1.407 ms | 1.431 ms | [1.418 ms, 1.446 ms] | 70.746 µs |
| `router_vs_1inch/local_convex_5stage/2m_usd` | 4.305 ms | 4.348 ms | [4.310 ms, 4.388 ms] | 199.317 µs |
| `router_vs_1inch/local_convex_5stage/500k_usd` | 4.216 ms | 4.224 ms | [4.212 ms, 4.239 ms] | 68.676 µs |
| `router_vs_1inch/oneinch_v6_local_verify/execution_id_seal_and_receipt_validate` | 2.363 µs | 2.389 µs | [2.372 µs, 2.407 µs] | 87.85 ns |
| `router_vs_1inch/oneinch_v6_local_verify/json_parse_and_calldata_hash` | 1.323 µs | 1.335 µs | [1.319 µs, 1.355 µs] | 90.70 ns |
| `router_vs_1inch/oneinch_v6_local_verify/revm42_full_verify_and_compare` | 57.563 µs | 73.782 µs | [65.945 µs, 82.889 µs] | 43.675 µs |
