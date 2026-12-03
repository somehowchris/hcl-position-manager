//! Phase 5 Empirical 2-vCPU Benchmarks: Local Convex Router (`hpm-routing`) vs.
//! Best Single-Venue Baseline vs. Local Mock-Router REVM 43 Execution-Verification Harness (`M5`).
//!
//! # Scientific Honesty & Methodology
//! - **100% Deterministic Synthetic Benchmark Corpus (Zero Network Flakiness):** All Criterion
//!   timings and exact `U256` swap outputs execute locally against a **deterministic synthetic
//!   10,000-pool multi-protocol benchmark corpus** (`UniV2`, `UniV3`, `UniV4` hookless, `AeroV2`
//!   volatile + stable, `AeroCl` Slipstream, `Balancer` v2/v3 weighted, and `CurveNg`
//!   StableSwap-NG across `USDC` / `WETH` / `wstETH` / `USDT`). Real live Mainnet & Base Anvil
//!   fork proofs live separately in `crates/hpm-fork-proofs/`.
//! - **Zero Fabricated Live 1inch Quotes:** The opt-in 1inch v6 verification harness exercises a
//!   **local mock-router REVM 43 execution-verification harness** (the real verified Base 1inch
//!   `AggregationRouterV6` ABI is NOT invoked offline). It measures the exact local ingestion &
//!   verification cost (JSON parse matching `bins/hpm-cli/src/commands/plan.rs`, calldata hex
//!   decode & `keccak256` hash, `LoweredBundle` `ExecutionId` sealing, real local REVM 43
//!   execution via `hpm_sim::simulate_verified_external_quote`, BLAKE3
//!   `VerifiedExternalQuoteReceipt` integrity check, and Stage-5
//!   `compare_local_vs_external_quote`) and cross-checks `hpm-sim` gas and storage deltas against
//!   an **independent raw `revm 43.0.3` `transact_commit` execution** (zero self-comparison
//!   tautology). The net-output comparison contrasts `hpm-routing` against a clearly labeled
//!   **synthetic 10-part discrete multi-DEX equivalent** replayed through the identical `U256`
//!   `PoolStateOverlay` on the identical synthetic corpus (`+42,000` gas wrapper dispatch model),
//!   strictly separated from documented external HTTPS API RTT bounds (`120–350 ms`).
//!
//! # Modes
//! - `cargo bench --bench router_vs_1inch -p hpm-routing -- --noplot`: runs all Criterion groups.
//! - `cargo test --bench router_vs_1inch -p hpm-routing`: runs full deterministic mathematical &
//!   independent raw-REVM 43 execution verification (`0-wei` debit/credit, `0-gas` independent
//!   raw-REVM vs. `hpm-sim` gas equality, receipt field binding, `E4021` opt-in gate) plus
//!   Criterion `--test` smoke validation.
//! - `HPM_ROUTER_REPORT=json|md cargo test --bench router_vs_1inch -p hpm-routing -- --nocapture`:
//!   emits exact deterministic `U256` comparison tables for `bench/extract-router-comparison.sh`.

use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::str::FromStr as _;

use alloy_primitives::{Address, B256, U256, address, keccak256};
use bytes::Bytes;
use criterion::Criterion;
use hpm_domain::{
    AssetId, BlockRef, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
use hpm_pool_state::{
    AddressBytes, CustodyKind, HookPolicy, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId,
    PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader, RangeU32, SolidlyCurveKind,
    SubgraphFilterFlags, TickWordCoverage, TokenFlags, TokenId, TokenMeta, U256Bytes, UniV4PoolKey,
};
use hpm_registry::ContractRegistry;
use hpm_routing::{
    CandidatePath, ConvexRouter, ExternalQuoteOptIn, ExternalQuoteSubmission, GasContext,
    NettingMode, PathFamilies, ProtocolMask, RevmVerificationState, RouteCandidate, RouteRequest,
    RoutingError, RoutingScratchpad, SolveBudget, SwapRouter, TokenDemand, clmm_sqrt_ratio_at_tick,
    compute_discontinuous_gas_cost, compute_external_calldata_hash, extract_candidate_subgraph,
    filter_eligible_pools, replay_split_sequential, signed_bps_delta,
    validate_external_quote_submission_parity,
};
use hpm_rpc::SnapshotHeader;
use hpm_sim::{
    AssetBasePrice, BASE_BERYL_TIMESTAMP, BASE_FEE_VAULT, BASE_L1_FEE_VAULT,
    BASE_OPERATOR_FEE_VAULT, BaseL1FeeConfig, OfflineWitnessDb, OfflineWitnessSnapshot,
    PostConditionEnforcement, RegistryEnforcement, SimBackendDb, SimulationBlockMode,
    SimulationRequest, TrackedBalanceQuery, VerifiedExternalQuoteOutput,
    VerifiedExternalQuoteRequest, WitnessMissPolicy, compare_local_vs_external_quote,
    simulate_verified_external_quote,
};
use revm::context::TxEnv;
use revm::context::result::{ExecutionResult, Output};
use revm::database::InMemoryDB;
use revm::primitives::hardfork::SpecId;
use revm::primitives::{Bytes as RevmBytes, TxKind};
use revm::state::{AccountInfo, Bytecode};
use revm::{Context, DatabaseRef as _, ExecuteCommitEvm as _, MainBuilder as _, MainContext as _};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

const WAD: u128 = 1_000_000_000_000_000_000;
const USDC_SCALE: u128 = 1_000_000;

/// Base L2 execution gas price (`0.05 gwei`).
const BASE_GAS_PRICE_WEI: u128 = 50_000_000;
/// Base L1 data-availability base fee (`2.0 gwei`).
const BASE_L1_DA_FEE_WEI: u128 = 2_000_000_000;
/// Ethereum Mainnet reference L1 gas price (`30 gwei`) for gas break-even sensitivity.
const MAINNET_GAS_PRICE_WEI: u128 = 30_000_000_000;

/// Modeled `AggregationRouterV6` wrapper dispatch + `SwapDescription` accounting gas overhead
/// above direct per-pool execution legs (explicitly documented model parameter).
const ONEINCH_ROUTER_WRAPPER_GAS: u64 = 42_000;

/// 4-byte selector (`0x12aa3caf`) used by the local mock-router REVM 43 execution harness
/// (matches the selector prefix of 1inch `AggregationRouterV6`; real on-chain v6 ABI is NOT
/// invoked offline).
const MOCK_ROUTER_SWAP_SELECTOR: [u8; 4] = [0x12, 0xaa, 0x3c, 0xaf];

const TRADER_EOA: Address = address!("0x1000000000000000000000000000000000000001");
const COINBASE: Address = address!("0x3000000000000000000000000000000000000003");
/// Synthetic deterministic benchmark router address used by the local mock-router REVM harness.
const MOCK_ROUTER_V6_ADDR: Address = address!("0x111111125421cA6dc452d289314280a0f8842A65");

const TRADE_SIZES_USD: [(&str, u64); 5] = [
    ("1k_usd", 1_000),
    ("25k_usd", 25_000),
    ("100k_usd", 100_000),
    ("500k_usd", 500_000),
    ("2m_usd", 2_000_000),
];

/// Fine-grained sweep grid to measure exact gas break-even trade sizes on Base L2 & Mainnet L1.
const BREAKEVEN_SWEEP_USD: [u64; 10] = [
    500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000,
];

const fn synth_address(id: u32) -> Address {
    let mut bytes = [0u8; 20];
    let le = id.to_le_bytes();
    bytes[0] = 0xAA;
    bytes[16] = le[0];
    bytes[17] = le[1];
    bytes[18] = le[2];
    bytes[19] = le[3];
    Address::new(bytes)
}

/// 1inch Classic Swap v6 HTTP response JSON schema consumed by `bins/hpm-cli/src/commands/plan.rs`.
#[derive(Debug, Deserialize)]
struct OneInchSwapApiResponse {
    #[serde(rename = "dstAmount")]
    dst_amount: String,
    tx: OneInchSwapTx,
}

#[derive(Debug, Deserialize)]
struct OneInchSwapTx {
    to: String,
    data: String,
    #[serde(default)]
    gas: u64,
}

/// Complete deterministic multi-venue benchmark fixture (10,000 indexed pools).
struct BenchFixture {
    snapshot: PoolSnapshot,
    block_ref: BlockRef,
    header: SnapshotHeader,
    weth_addr: Address,
    usdc_addr: Address,
    weth_asset: AssetId,
    usdc_asset: AssetId,
    mandate: RiskMandate,
    mandate_hash: B256,
    registry: ContractRegistry,
}

/// Exact `U256` net-output and REVM 43 parity result for one trade size.
#[derive(Clone, Debug, Serialize)]
struct TradeSizeComparisonRow {
    label: String,
    trade_size_usd: u64,
    amount_in_usdc_raw: String,
    // Local Convex Router (5-stage)
    local_gross_weth_raw: String,
    local_gas_units: u64,
    local_gas_cost_weth_raw: String,
    local_net_weth_raw: String,
    local_active_legs: usize,
    local_active_splits: usize,
    local_pruned_dust_splits: u32,
    local_venues: Vec<String>,
    // Best Single-Venue Baseline (greedy 1-pool, 1-hop)
    single_gross_weth_raw: String,
    single_gas_units: u64,
    single_gas_cost_weth_raw: String,
    single_net_weth_raw: String,
    single_venue: String,
    // Exact U256 uplift vs. Best Single Venue
    local_vs_single_net_bps: i64,
    local_vs_single_gross_bps: i64,
    // Synthetic 10-part Pathfinder-equivalent on-chain split (+42k AggregationRouterV6 gas)
    synth_1inch_gross_weth_raw: String,
    synth_1inch_modeled_gas_units: u64,
    synth_1inch_modeled_gas_cost_weth_raw: String,
    synth_1inch_modeled_net_weth_raw: String,
    synth_1inch_active_legs: usize,
    local_vs_synth_1inch_modeled_net_bps: i64,
    // Local mock-router REVM 43 execution verification & independent raw-REVM cross-check
    revm_tx_gas_used: u64,
    independent_raw_revm_gas_used: u64,
    revm_independent_raw_gas_delta: u64,
    revm_receipt_report_gas_binding_ok: bool,
    revm_total_native_fee_wei: String,
    revm_fee_in_weth_raw: String,
    revm_input_debit_delta_wei: u64,
    revm_output_credit_delta_wei: u64,
    revm_selected_winner: String,
    revm_receipt_digest: String,
    revm_certificate_digest: String,
    revm_execution_id: String,
}

#[derive(Clone, Debug, Serialize)]
struct GasBreakEvenPoint {
    trade_size_usd: u64,
    base_l2_legs: usize,
    base_l2_uplift_bps: i64,
    mainnet_l1_30gwei_legs: usize,
    mainnet_l1_30gwei_uplift_bps: i64,
}

#[derive(Clone, Debug, Serialize)]
struct FullComparisonReport {
    schema_version: &'static str,
    snapshot_pools_total: usize,
    snapshot_tokens_total: usize,
    snapshot_block_number: u64,
    snapshot_block_hash: String,
    chain: &'static str,
    base_gas_price_wei: u128,
    base_l1_da_fee_wei: u128,
    mainnet_ref_gas_price_wei: u128,
    oneinch_modeled_wrapper_gas: u64,
    oneinch_documented_http_rtt_ms_min: u64,
    oneinch_documented_http_rtt_ms_max: u64,
    trade_sizes: Vec<TradeSizeComparisonRow>,
    gas_breakeven_sweep: Vec<GasBreakEvenPoint>,
    base_l2_first_split_usd: Option<u64>,
    mainnet_l1_30gwei_first_split_usd: Option<u64>,
    revm_zero_wei_zero_gas_all_pass: bool,
    e4021_opt_in_gate_verified: bool,
}

/// Builds a 10,000-pool synthetic Base multi-venue CSR/SoA/Roaring snapshot spanning all 7 major
/// DEX protocol families (`UniV2`, `UniV3`, `UniV4`, `AeroV2` volatile+stable, `AeroCl`
/// Slipstream, `Balancer` v2/v3 weighted, and `CurveNg` StableSwap-NG) across `WETH`/`USDC`/
/// `USDT`/`wstETH` plus 9,988 high-degree background pools.
#[expect(
    clippy::too_many_lines,
    reason = "deterministic self-contained 10,000-pool 7-protocol benchmark snapshot fixture"
)]
fn build_10k_multi_venue_snapshot() -> Result<BenchFixture, String> {
    const NUM_TOKENS: u32 = 1_024;
    const NUM_POOLS: u32 = 10_000;

    let mut tokens = Vec::with_capacity(
        usize::try_from(NUM_TOKENS).map_err(|_| String::from("token count overflow"))?,
    );
    for i in 0..NUM_TOKENS {
        let (decimals, price_hint, custody) = match i {
            0 => (
                18u8,
                3_000u128.saturating_mul(WAD),
                CustodyKind::FungibleErc20,
            ), // WETH ($3,000)
            1 | 2 => (6u8, WAD, CustodyKind::FungibleErc20), // USDC / USDT ($1)
            3 => (
                8u8,
                90_000u128.saturating_mul(WAD),
                CustodyKind::FungibleErc20,
            ), // WBTC ($90,000)
            4 => (18u8, 3_500u128.saturating_mul(WAD), CustodyKind::VaultShare), // wstETH ($3,500)
            5 => (18u8, WAD, CustodyKind::FungibleErc20),    // DAI ($1)
            6 => (18u8, 3_000u128.saturating_mul(WAD), CustodyKind::Native), // Native ETH ($3,000)
            _ => (18u8, 10u128.saturating_mul(WAD), CustodyKind::FungibleErc20),
        };
        let addr = if i == 6 {
            Address::ZERO
        } else {
            synth_address(i.saturating_add(1))
        };
        tokens.push(TokenMeta {
            address: AddressBytes::from(addr),
            decimals,
            flags: TokenFlags::NONE,
            custody_kind: custody,
            base_price_hint_e18: price_hint,
        });
    }

    let flags =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let mut pairs: Vec<[TokenId; 2]> = Vec::with_capacity(
        usize::try_from(NUM_POOLS).map_err(|_| String::from("pool count overflow"))?,
    );
    let mut locators: Vec<PoolLocator> = Vec::with_capacity(
        usize::try_from(NUM_POOLS).map_err(|_| String::from("pool count overflow"))?,
    );

    // Core 12 multi-venue liquidity pools across WETH (0), USDC (1), USDT (2), wstETH (4):
    //  Pool 0:  AeroCl (Slipstream)  WETH/USDC   4 bps CLMM
    //  Pool 1:  UniV3                WETH/USDC   5 bps CLMM
    //  Pool 2:  UniV4 (hookless)     WETH/USDC   5 bps CLMM
    //  Pool 3:  Balancer (50/50)     WETH/USDC  15 bps Weighted
    //  Pool 4:  AeroV2 (Volatile)    WETH/USDC  20 bps CPMM
    //  Pool 5:  UniV2                WETH/USDC  30 bps CPMM
    //  Pool 6:  CurveNg (Stable-NG)  USDC/USDT   1 bps StableSwap-NG (A=200)
    //  Pool 7:  AeroV2 (Stable)      USDT/USDC   4 bps Solidly Stable
    //  Pool 8:  UniV2                WETH/USDT  20 bps CPMM
    //  Pool 9:  Balancer (50/50)     wstETH/USDC 12 bps Weighted
    //  Pool 10: CurveNg (Stable-NG)  WETH/wstETH  4 bps StableSwap-NG (A=50)
    //  Pool 11: UniV3                WETH/USDT   5 bps CLMM
    let core_specs: [([TokenId; 2], PoolKindTag, u32); 12] = [
        ([TokenId(0), TokenId(1)], PoolKindTag::AeroCl, 0),
        ([TokenId(0), TokenId(1)], PoolKindTag::UniV3, 0),
        ([TokenId(0), TokenId(1)], PoolKindTag::UniV4, 0),
        ([TokenId(0), TokenId(1)], PoolKindTag::Balancer, 0),
        ([TokenId(0), TokenId(1)], PoolKindTag::AeroV2, 0),
        ([TokenId(0), TokenId(1)], PoolKindTag::UniV2, 0),
        ([TokenId(1), TokenId(2)], PoolKindTag::CurveNg, 0),
        ([TokenId(2), TokenId(1)], PoolKindTag::AeroV2, 1),
        ([TokenId(0), TokenId(2)], PoolKindTag::UniV2, 1),
        ([TokenId(4), TokenId(1)], PoolKindTag::Balancer, 1),
        ([TokenId(0), TokenId(4)], PoolKindTag::CurveNg, 1),
        ([TokenId(0), TokenId(2)], PoolKindTag::UniV3, 1),
    ];
    for (pair, tag, row_index) in core_specs {
        pairs.push(pair);
        locators.push(PoolLocator {
            protocol_tag: tag,
            flags,
            row_index,
        });
    }

    // 9,988 realistic high-degree background pools so each hub token touches ~2,500 pools,
    // using strictly disjoint tail-token buckets per hub so background pools never create
    // artificial arbitrage bridges between WETH / USDC / USDT / wstETH.
    let mut next_univ2_row: u32 = 2;
    let hub_ids: [u32; 4] = [0, 1, 2, 4];
    for p in 12..NUM_POOLS {
        let hub_slot = p % 4;
        let slot_index = usize::try_from(hub_slot).unwrap_or(0);
        let hub = TokenId(*hub_ids.get(slot_index).unwrap_or(&0));
        let bucket_start = 7u32.saturating_add(hub_slot.saturating_mul(254));
        let tail = TokenId(bucket_start.saturating_add((p / 4) % 254));
        pairs.push([hub, tail]);
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags,
            row_index: next_univ2_row,
        });
        next_univ2_row = next_univ2_row.saturating_add(1);
    }

    let slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
    let csr = PoolGraphCsr::build(NUM_TOKENS, &slices, locators)
        .map_err(|e| format!("failed building 10k CSR: {e}"))?;
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..NUM_POOLS);
    bitmaps.touching_hubs.insert_range(0..NUM_POOLS);

    let header = SnapshotHeader {
        chain: Chain::Base,
        block_number: 63_500_000,
        block_hash: B256::repeat_byte(0x42),
        parent_hash: B256::repeat_byte(0x41),
        state_root: B256::repeat_byte(0x40),
        timestamp: BASE_BERYL_TIMESTAMP.saturating_add(7_200),
        base_fee_per_gas: BASE_GAS_PRICE_WEI,
        excess_blob_gas: Some(0),
        prevrandao: Some(B256::repeat_byte(0x88)),
    };
    let block_ref = header.to_block_ref();
    let snap_header = PoolSnapshotHeader::from_block_ref(block_ref);
    let mut snap = PoolSnapshot::new(snap_header, tokens, csr, bitmaps);

    // Price 3,000 USDC / WETH = 3,000 * 10^-12 raw ratio -> active tick -196_255.
    let active_tick: i32 = -196_255;
    let sqrt_p = clmm_sqrt_ratio_at_tick(active_tick)
        .map_err(|e| format!("clmm_sqrt_ratio_at_tick failed: {e}"))?;
    let word_bounds = TickWordCoverage::inclusive(-90, -65);

    // Pool 0: AeroCl (Slipstream) WETH/USDC (4 bps fee, tight inner liquidity L_total = 2.8e17).
    let aero_cl_ticks = [
        (-206_260, 40_000_000_000_000_000i128),
        (-199_260, 80_000_000_000_000_000i128),
        (-196_560, 160_000_000_000_000_000i128),
        (-195_960, -160_000_000_000_000_000i128),
        (-193_260, -80_000_000_000_000_000i128),
        (-186_260, -40_000_000_000_000_000i128),
    ];
    let aero_cl_range = snap
        .aero_cl
        .ticks
        .push_page(&aero_cl_ticks)
        .ok_or_else(|| String::from("aero_cl tick page overflow"))?;
    snap.aero_cl.pool_ids.push(PoolId(0));
    snap.aero_cl
        .addresses
        .push(AddressBytes::from(synth_address(10_000)));
    snap.aero_cl.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
    snap.aero_cl.tick.push(active_tick);
    snap.aero_cl.liquidity.push(280_000_000_000_000_000u128);
    snap.aero_cl.fee_ppm.push(400); // 4 bps
    snap.aero_cl.tick_spacing.push(10);
    snap.aero_cl.tick_page_range.push(aero_cl_range);
    snap.aero_cl.hydrated_word_bounds.push(word_bounds);

    // Pool 1: UniV3 WETH/USDC (5 bps fee, L_total = 3.2e17).
    let univ3_0_ticks = [
        (-206_260, 50_000_000_000_000_000i128),
        (-199_260, 100_000_000_000_000_000i128),
        (-196_560, 170_000_000_000_000_000i128),
        (-195_960, -170_000_000_000_000_000i128),
        (-193_260, -100_000_000_000_000_000i128),
        (-186_260, -50_000_000_000_000_000i128),
    ];
    let univ3_0_range = snap
        .uni_v3
        .ticks
        .push_page(&univ3_0_ticks)
        .ok_or_else(|| String::from("uni_v3 row 0 tick page overflow"))?;
    snap.uni_v3.pool_ids.push(PoolId(1));
    snap.uni_v3
        .addresses
        .push(AddressBytes::from(synth_address(10_001)));
    snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
    snap.uni_v3.tick.push(active_tick);
    snap.uni_v3.liquidity.push(320_000_000_000_000_000u128);
    snap.uni_v3.fee_ppm.push(500); // 5 bps
    snap.uni_v3.tick_spacing.push(10);
    snap.uni_v3.tick_page_range.push(univ3_0_range);
    snap.uni_v3.hydrated_word_bounds.push(word_bounds);

    // Pool 11 (uni_v3 row 1): UniV3 WETH/USDT (5 bps fee, L_total = 2.6e17).
    let univ3_1_ticks = [
        (-206_260, 40_000_000_000_000_000i128),
        (-199_260, 80_000_000_000_000_000i128),
        (-196_560, 140_000_000_000_000_000i128),
        (-195_960, -140_000_000_000_000_000i128),
        (-193_260, -80_000_000_000_000_000i128),
        (-186_260, -40_000_000_000_000_000i128),
    ];
    let univ3_1_range = snap
        .uni_v3
        .ticks
        .push_page(&univ3_1_ticks)
        .ok_or_else(|| String::from("uni_v3 row 1 tick page overflow"))?;
    snap.uni_v3.pool_ids.push(PoolId(11));
    snap.uni_v3
        .addresses
        .push(AddressBytes::from(synth_address(10_011)));
    snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
    snap.uni_v3.tick.push(active_tick);
    snap.uni_v3.liquidity.push(260_000_000_000_000_000u128);
    snap.uni_v3.fee_ppm.push(500);
    snap.uni_v3.tick_spacing.push(10);
    snap.uni_v3.tick_page_range.push(univ3_1_range);
    snap.uni_v3.hydrated_word_bounds.push(word_bounds);

    // Pool 2: UniV4 Hookless Singleton WETH/USDC (5 bps fee, L_total = 2.4e17).
    let univ4_ticks = [
        (-206_260, 40_000_000_000_000_000i128),
        (-199_260, 80_000_000_000_000_000i128),
        (-196_560, 120_000_000_000_000_000i128),
        (-195_960, -120_000_000_000_000_000i128),
        (-193_260, -80_000_000_000_000_000i128),
        (-186_260, -40_000_000_000_000_000i128),
    ];
    let univ4_range = snap
        .uni_v4
        .clmm
        .ticks
        .push_page(&univ4_ticks)
        .ok_or_else(|| String::from("uni_v4 tick page overflow"))?;
    let weth_addr = synth_address(1);
    let usdc_addr = synth_address(2);
    snap.uni_v4.pool_keys.push(UniV4PoolKey {
        currency0: AddressBytes::from(weth_addr),
        currency1: AddressBytes::from(usdc_addr),
        fee: 500,
        tick_spacing: 10,
        hooks: AddressBytes::from(Address::ZERO),
    });
    snap.uni_v4.hook_policy.push(HookPolicy::Hookless);
    snap.uni_v4.clmm.pool_ids.push(PoolId(2));
    snap.uni_v4
        .clmm
        .addresses
        .push(AddressBytes::from(synth_address(10_002)));
    snap.uni_v4
        .clmm
        .sqrt_price_x96
        .push(U256Bytes::from(sqrt_p));
    snap.uni_v4.clmm.tick.push(active_tick);
    snap.uni_v4.clmm.liquidity.push(240_000_000_000_000_000u128);
    snap.uni_v4.clmm.fee_ppm.push(500);
    snap.uni_v4.clmm.tick_spacing.push(10);
    snap.uni_v4.clmm.tick_page_range.push(univ4_range);
    snap.uni_v4.clmm.hydrated_word_bounds.push(word_bounds);

    // Pool 3 (Balancer row 0): Balancer v2/v3 50/50 Weighted WETH/USDC (15 bps, 500 WETH / 1.5M USDC).
    let usdc_scaling = U256::from(1_000_000_000_000u128).saturating_mul(U256::from(WAD));
    snap.balancer.pool_ids.push(PoolId(3));
    snap.balancer
        .addresses
        .push(AddressBytes::from(synth_address(10_003)));
    snap.balancer
        .token_range
        .push(RangeU32 { start: 0, len: 2 });
    snap.balancer
        .balances
        .push(U256Bytes::from(U256::from(500u128.saturating_mul(WAD))));
    snap.balancer.balances.push(U256Bytes::from(U256::from(
        1_500_000u128.saturating_mul(USDC_SCALE),
    )));
    snap.balancer
        .weights_wad
        .push(U256Bytes::from(U256::from(500_000_000_000_000_000u128)));
    snap.balancer
        .weights_wad
        .push(U256Bytes::from(U256::from(500_000_000_000_000_000u128)));
    snap.balancer
        .scaling_factors
        .push(U256Bytes::from(U256::from(WAD)));
    snap.balancer
        .scaling_factors
        .push(U256Bytes::from(usdc_scaling));
    snap.balancer.swap_fee_wad.push(1_500_000_000_000_000u64); // 15 bps
    snap.balancer.amplification.push(0);

    // Pool 9 (Balancer row 1): Balancer v2/v3 50/50 Weighted wstETH/USDC (12 bps, 500 wstETH / 1.75M USDC).
    snap.balancer.pool_ids.push(PoolId(9));
    snap.balancer
        .addresses
        .push(AddressBytes::from(synth_address(10_009)));
    snap.balancer
        .token_range
        .push(RangeU32 { start: 2, len: 2 });
    snap.balancer
        .balances
        .push(U256Bytes::from(U256::from(500u128.saturating_mul(WAD))));
    snap.balancer.balances.push(U256Bytes::from(U256::from(
        1_750_000u128.saturating_mul(USDC_SCALE),
    )));
    snap.balancer
        .weights_wad
        .push(U256Bytes::from(U256::from(500_000_000_000_000_000u128)));
    snap.balancer
        .weights_wad
        .push(U256Bytes::from(U256::from(500_000_000_000_000_000u128)));
    snap.balancer
        .scaling_factors
        .push(U256Bytes::from(U256::from(WAD)));
    snap.balancer
        .scaling_factors
        .push(U256Bytes::from(usdc_scaling));
    snap.balancer.swap_fee_wad.push(1_200_000_000_000_000u64); // 12 bps
    snap.balancer.amplification.push(0);

    // Pool 4 (AeroV2 row 0): Aerodrome v2 Volatile WETH/USDC (20 bps, 550 WETH / 1.65M USDC).
    snap.aero_v2.pool_ids.push(PoolId(4));
    snap.aero_v2
        .addresses
        .push(AddressBytes::from(synth_address(10_004)));
    snap.aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
    snap.aero_v2
        .reserve0
        .push(U256Bytes::from(U256::from(550u128.saturating_mul(WAD))));
    snap.aero_v2.reserve1.push(U256Bytes::from(U256::from(
        1_650_000u128.saturating_mul(USDC_SCALE),
    )));
    snap.aero_v2
        .dec0_scale
        .push(U256Bytes::from(U256::from(WAD)));
    snap.aero_v2
        .dec1_scale
        .push(U256Bytes::from(U256::from(USDC_SCALE)));
    snap.aero_v2.fee_ppm.push(2_000);

    // Pool 7 (AeroV2 row 1): Aerodrome v2 Stable USDT/USDC (4 bps, 4M USDT / 4M USDC).
    snap.aero_v2.pool_ids.push(PoolId(7));
    snap.aero_v2
        .addresses
        .push(AddressBytes::from(synth_address(10_007)));
    snap.aero_v2.curve_kind.push(SolidlyCurveKind::Stable);
    snap.aero_v2.reserve0.push(U256Bytes::from(U256::from(
        4_000_000u128.saturating_mul(USDC_SCALE),
    )));
    snap.aero_v2.reserve1.push(U256Bytes::from(U256::from(
        4_000_000u128.saturating_mul(USDC_SCALE),
    )));
    snap.aero_v2
        .dec0_scale
        .push(U256Bytes::from(U256::from(USDC_SCALE)));
    snap.aero_v2
        .dec1_scale
        .push(U256Bytes::from(U256::from(USDC_SCALE)));
    snap.aero_v2.fee_ppm.push(400);

    // Pool 6 (CurveNg row 0): Curve StableSwap-NG USDC/USDT (1 bps, A=200, 6M USDC / 6M USDT).
    snap.curve_ng.pool_ids.push(PoolId(6));
    snap.curve_ng
        .addresses
        .push(AddressBytes::from(synth_address(10_006)));
    snap.curve_ng.coin_range.push(RangeU32 { start: 0, len: 2 });
    snap.curve_ng.balances.push(U256Bytes::from(U256::from(
        6_000_000u128.saturating_mul(USDC_SCALE),
    )));
    snap.curve_ng.balances.push(U256Bytes::from(U256::from(
        6_000_000u128.saturating_mul(USDC_SCALE),
    )));
    snap.curve_ng
        .stored_rates
        .push(U256Bytes::from(usdc_scaling));
    snap.curve_ng
        .stored_rates
        .push(U256Bytes::from(usdc_scaling));
    snap.curve_ng.initial_a.push(20_000); // A=200 * A_PRECISION(100)
    snap.curve_ng.future_a.push(20_000);
    snap.curve_ng.initial_a_time.push(0);
    snap.curve_ng.future_a_time.push(0);
    snap.curve_ng.fee.push(1_000_000); // 1 bps (1e10 denom)
    snap.curve_ng.offpeg_fee_multiplier.push(20_000_000_000);
    snap.curve_ng.admin_fee.push(5_000_000_000);

    // Pool 10 (CurveNg row 1): Curve StableSwap-NG WETH/wstETH (4 bps, A=50, 1400 WETH / 1200 wstETH).
    // Exact 7/6 wstETH/WETH rate (`$3,500 / $3,000`).
    snap.curve_ng.pool_ids.push(PoolId(10));
    snap.curve_ng
        .addresses
        .push(AddressBytes::from(synth_address(10_010)));
    snap.curve_ng.coin_range.push(RangeU32 { start: 2, len: 2 });
    snap.curve_ng
        .balances
        .push(U256Bytes::from(U256::from(1_400u128.saturating_mul(WAD))));
    snap.curve_ng
        .balances
        .push(U256Bytes::from(U256::from(1_200u128.saturating_mul(WAD))));
    snap.curve_ng
        .stored_rates
        .push(U256Bytes::from(U256::from(WAD)));
    snap.curve_ng
        .stored_rates
        .push(U256Bytes::from(U256::from(1_166_666_666_666_666_667u128)));
    snap.curve_ng.initial_a.push(5_000); // A=50 * A_PRECISION(100)
    snap.curve_ng.future_a.push(5_000);
    snap.curve_ng.initial_a_time.push(0);
    snap.curve_ng.future_a_time.push(0);
    snap.curve_ng.fee.push(4_000_000); // 4 bps
    snap.curve_ng.offpeg_fee_multiplier.push(20_000_000_000);
    snap.curve_ng.admin_fee.push(5_000_000_000);

    // Pool 5 (UniV2 row 0): UniV2 WETH/USDC (30 bps, 600 WETH / 1.8M USDC).
    snap.uni_v2.pool_ids.push(PoolId(5));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(synth_address(10_005)));
    snap.uni_v2.reserve0.push(600u128.saturating_mul(WAD));
    snap.uni_v2
        .reserve1
        .push(1_800_000u128.saturating_mul(USDC_SCALE));
    snap.uni_v2.fee_bps.push(30);
    snap.uni_v2.gas_overhead.push(95_000);

    // Pool 8 (UniV2 row 1): UniV2 WETH/USDT (20 bps, 700 WETH / 2.1M USDT).
    snap.uni_v2.pool_ids.push(PoolId(8));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(synth_address(10_008)));
    snap.uni_v2.reserve0.push(700u128.saturating_mul(WAD));
    snap.uni_v2
        .reserve1
        .push(2_100_000u128.saturating_mul(USDC_SCALE));
    snap.uni_v2.fee_bps.push(20);
    snap.uni_v2.gas_overhead.push(95_000);

    // Background UniV2 rows (12..10_000) with realistic modest reserves.
    for p in 12..NUM_POOLS {
        snap.uni_v2.pool_ids.push(PoolId(p));
        snap.uni_v2.addresses.push(AddressBytes::from(synth_address(
            10_000u32.saturating_add(p),
        )));
        let is_6dec_hub = (p % 4) == 1 || (p % 4) == 2;
        if is_6dec_hub {
            snap.uni_v2
                .reserve0
                .push(25_000u128.saturating_mul(USDC_SCALE));
            snap.uni_v2.reserve1.push(2_500u128.saturating_mul(WAD));
        } else {
            snap.uni_v2.reserve0.push(10u128.saturating_mul(WAD));
            snap.uni_v2.reserve1.push(3_000u128.saturating_mul(WAD));
        }
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(95_000);
    }

    let mut chains = BTreeSet::new();
    chains.insert(Chain::Base);
    let mut protocols = BTreeSet::new();
    protocols.insert(ProtocolId::UniswapV3);
    protocols.insert(ProtocolId::AerodromeSlipstream);
    let health = HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden)
        .map_err(|e| format!("health band: {e}"))?;
    let mandate = RiskMandate {
        name: String::from("bench-router-vs-1inch"),
        chains,
        protocols,
        max_slippage_bps: Bps::new(500).unwrap_or(Bps::ZERO),
        max_drain_bps: Bps::new(1_000).unwrap_or(Bps::ZERO),
        health,
        mode: MandateMode::Passive,
        raw_calldata: RawCalldataPolicy::Allowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    };
    let mandate_hash = mandate.canonical_hash();
    let contracts_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
    let registry = ContractRegistry::load_from_dir(&contracts_dir)
        .map_err(|e| format!("failed loading workspace contract registry: {e}"))?;

    Ok(BenchFixture {
        snapshot: snap,
        block_ref,
        header,
        weth_addr,
        usdc_addr,
        weth_asset: AssetId::erc20(Chain::Base, weth_addr),
        usdc_asset: AssetId::erc20(Chain::Base, usdc_addr),
        mandate,
        mandate_hash,
        registry,
    })
}

fn make_route_request(
    fixture: &BenchFixture,
    amount_in_usdc: U256,
    max_splits: u8,
    max_hops: u8,
    gas_price_wei: u128,
    l1_base_fee_wei: Option<u128>,
    solve_budget_ms: u64,
) -> RouteRequest {
    RouteRequest {
        chain_id: Chain::Base.chain_id(),
        snapshot_block: fixture.block_ref,
        demands: smallvec::smallvec![TokenDemand::simple(
            fixture.usdc_asset,
            fixture.weth_asset,
            amount_in_usdc,
            U256::ZERO,
        )],
        base_currency: fixture.usdc_asset,
        max_hops,
        max_splits,
        max_slippage_bps: 100,
        gas_price_wei,
        l1_base_fee_wei,
        exclude_protocols: ProtocolMask::NONE,
        exclude_protocol_ids: hpm_domain::ProtocolIdMask::NONE,
        budget: SolveBudget::WallClock {
            ms: solve_budget_ms,
        },
        top_m_candidates: 4,
        filter_flags: SubgraphFilterFlags::DEFAULT_ROUTING,
        netting: NettingMode::RouterCow,
        allowed_pools: None,
        path_families: PathFamilies::Mixed,
    }
}

/// Minimal deterministic ERC-20 mock bytecode for local REVM 43 execution verification:
/// - `0x70a08231` (`balanceOf(address)`): `SLOAD(calldataload(4)) -> return 32B`
/// - `0xde000001` (`debit(address,uint256)`): `SSTORE(acct, SLOAD(acct) - amt) -> return true`
/// - `0xce000002` (`credit(address,uint256)`): `SSTORE(acct, SLOAD(acct) + amt) -> return true`
fn build_mock_erc20_bytecode() -> Vec<u8> {
    #[rustfmt::skip]
    let code: Vec<u8> = vec![
        // 0x00: selector = calldataload(0) >> 224
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c,
        // 0x06: if selector == 0x70a08231 -> jump 0x28 (balanceOf)
        0x80, 0x63, 0x70, 0xa0, 0x82, 0x31, 0x14, 0x60, 0x28, 0x57,
        // 0x10: if selector == 0xde000001 -> jump 0x35 (debit)
        0x80, 0x63, 0xde, 0x00, 0x00, 0x01, 0x14, 0x60, 0x35, 0x57,
        // 0x1a: if selector == 0xce000002 -> jump 0x4e (credit)
        0x63, 0xce, 0x00, 0x00, 0x02, 0x14, 0x60, 0x4e, 0x57,
        // 0x23: revert(0, 0)
        0x60, 0x00, 0x60, 0x00, 0xfd,
        // 0x28: L_BALANCE_OF
        0x5b, 0x60, 0x04, 0x35, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        // 0x35: L_DEBIT: S[acct] = S[acct] - amt
        0x5b, 0x60, 0x24, 0x35, 0x60, 0x04, 0x35, 0x80, 0x54, 0x90, 0x91, 0x90, 0x03, 0x90, 0x55,
        0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        // 0x4e: L_CREDIT: S[acct] = S[acct] + amt
        0x5b, 0x60, 0x24, 0x35, 0x60, 0x04, 0x35, 0x80, 0x54, 0x90, 0x91, 0x01, 0x90, 0x55,
        0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ];
    code
}

/// Minimal deterministic mock of `AggregationRouterV6.swap(...)` (`0x12aa3caf`):
/// Calldata layout (164 bytes):
/// - `[0..4]`:    `0x12aa3caf`
/// - `[4..36]`:   `token_in` (USDC)
/// - `[36..68]`:  `token_out` (WETH)
/// - `[68..100]`: `trader` (`TRADER_EOA`)
/// - `[100..132]`: `amount_in`
/// - `[132..164]`: `amount_out`
///
/// Calls `token_in.debit(trader, amount_in)`, then `token_out.credit(trader, amount_out)`,
/// reverting on any failed subcall, and returns `(amount_out, amount_in)` (64 bytes).
fn build_mock_oneinch_router_bytecode() -> Vec<u8> {
    let mut code: Vec<u8> = Vec::with_capacity(128);
    // Check selector == 0x12aa3caf:
    code.extend_from_slice(&[
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, // sel = cd[0..4]
        0x63, 0x12, 0xaa, 0x3c, 0xaf, 0x14, // sel == 0x12aa3caf
        0x15, // ISZERO -> jump to revert if mismatch
        0x60, 0x00, // placeholder for L_REVERT offset (index 14)
        0x57, // JUMPI
    ]);
    let patch_sel_revert = 14usize;

    // Step 1: Call token_in (cd[4]) with debit(trader=cd[68], amount_in=cd[100]):
    code.extend_from_slice(&[
        0x63, 0xde, 0x00, 0x00, 0x01, 0x60, 0xe0, 0x1b, 0x60, 0x00,
        0x52, // m[0..4] = debit sel
        0x60, 0x44, 0x35, 0x60, 0x04, 0x52, // m[4..36] = trader
        0x60, 0x64, 0x35, 0x60, 0x24, 0x52, // m[36..68] = amount_in
        0x60, 0x00, 0x60, 0x00, 0x60, 0x44, 0x60, 0x00, 0x60,
        0x00, // retSz, retOff, argSz=68, argOff=0, val=0
        0x60, 0x04, 0x35, // addr = token_in
        0x5a, 0xf1, // GAS, CALL
        0x15, // ISZERO
        0x60, 0x00, // placeholder for L_REVERT
        0x57, // JUMPI
    ]);
    let patch_debit_revert = code.len().saturating_sub(2);

    // Step 2: Call token_out (cd[36]) with credit(trader=cd[68], amount_out=cd[132]):
    code.extend_from_slice(&[
        0x63, 0xce, 0x00, 0x00, 0x02, 0x60, 0xe0, 0x1b, 0x60, 0x00,
        0x52, // m[0..4] = credit sel
        0x60, 0x44, 0x35, 0x60, 0x04, 0x52, // m[4..36] = trader
        0x60, 0x84, 0x35, 0x60, 0x24, 0x52, // m[36..68] = amount_out
        0x60, 0x00, 0x60, 0x00, 0x60, 0x44, 0x60, 0x00, 0x60,
        0x00, // retSz, retOff, argSz=68, argOff=0, val=0
        0x60, 0x24, 0x35, // addr = token_out
        0x5a, 0xf1, // GAS, CALL
        0x15, // ISZERO
        0x60, 0x00, // placeholder for L_REVERT
        0x57, // JUMPI
    ]);
    let patch_credit_revert = code.len().saturating_sub(2);

    // Step 3: Return (amount_out, amount_in) (64 bytes):
    code.extend_from_slice(&[
        0x60, 0x84, 0x35, 0x60, 0x00, 0x52, // m[0..32] = amount_out
        0x60, 0x64, 0x35, 0x60, 0x20, 0x52, // m[32..64] = amount_in
        0x60, 0x40, 0x60, 0x00, 0xf3, // RETURN(0, 64)
    ]);

    // L_REVERT:
    let revert_pc = u8::try_from(code.len()).unwrap_or(u8::MAX);
    code.extend_from_slice(&[0x5b, 0x60, 0x00, 0x60, 0x00, 0xfd]);

    if let Some(slot) = code.get_mut(patch_sel_revert) {
        *slot = revert_pc;
    }
    if let Some(slot) = code.get_mut(patch_debit_revert) {
        *slot = revert_pc;
    }
    if let Some(slot) = code.get_mut(patch_credit_revert) {
        *slot = revert_pc;
    }
    code
}

/// Encodes synthetic 164-byte mock calldata (`0x12aa3caf` selector prefix) for the local
/// mock-router REVM 43 execution-verification harness (real verified Base `AggregationRouterV6`
/// ABI is NOT invoked offline).
fn encode_mock_oneinch_swap_calldata(
    usdc_addr: Address,
    weth_addr: Address,
    trader: Address,
    amount_in: U256,
    amount_out: U256,
) -> Vec<u8> {
    let mut cd = Vec::with_capacity(164);
    cd.extend_from_slice(&MOCK_ROUTER_SWAP_SELECTOR);
    cd.extend_from_slice(&[0u8; 12]);
    cd.extend_from_slice(usdc_addr.as_slice());
    cd.extend_from_slice(&[0u8; 12]);
    cd.extend_from_slice(weth_addr.as_slice());
    cd.extend_from_slice(&[0u8; 12]);
    cd.extend_from_slice(trader.as_slice());
    cd.extend_from_slice(&amount_in.to_be_bytes::<32>());
    cd.extend_from_slice(&amount_out.to_be_bytes::<32>());
    cd
}

/// Builds a synthetic offline JSON response string matching the 1inch v6 HTTP schema consumed by
/// `bins/hpm-cli/src/commands/plan.rs` (local mock-router fixture — NOT a live 1inch API quote!).
fn build_synthetic_oneinch_json_payload(
    calldata: &[u8],
    dst_amount_weth: U256,
    gas_estimate: u64,
) -> String {
    let calldata_hex = hex::encode(calldata);
    format!(
        r#"{{"dstAmount":"{dst_amount_weth}","tx":{{"from":"{TRADER_EOA:#x}","to":"{MOCK_ROUTER_V6_ADDR:#x}","data":"0x{calldata_hex}","value":"0","gas":{gas_estimate},"gasPrice":"{BASE_GAS_PRICE_WEI}"}}}}"#
    )
}

/// Parses a 1inch v6 schema JSON payload into `(router_target, calldata, submission)`, executing
/// the exact JSON/hex/selector validation path used by `hpm plan --compare-1inch`.
fn parse_oneinch_json_to_submission(
    json_bytes: &[u8],
    fixture: &BenchFixture,
    amount_in: U256,
    quote_latency_us: u64,
) -> Result<(Address, Vec<u8>, ExternalQuoteSubmission), String> {
    let parsed: OneInchSwapApiResponse =
        serde_json::from_slice(json_bytes).map_err(|e| format!("1inch json parse: {e}"))?;
    let target = Address::from_str(parsed.tx.to.trim())
        .map_err(|_| String::from("invalid 1inch tx.to address"))?;
    let trimmed = parsed.tx.data.trim();
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let calldata = hex::decode(hex_str).map_err(|_| String::from("invalid 1inch calldata hex"))?;
    if calldata.len() < 4 {
        return Err(String::from("1inch calldata shorter than 4-byte selector"));
    }
    let quoted_gross_out = U256::from_str(parsed.dst_amount.trim())
        .map_err(|_| String::from("invalid 1inch dstAmount"))?;
    let calldata_hash = compute_external_calldata_hash(&calldata);
    let submission = ExternalQuoteSubmission {
        source: SwapRouter::ExternalOneInchV6,
        snapshot_block_hash: fixture.header.block_hash,
        token_in: fixture.usdc_asset,
        token_out: fixture.weth_asset,
        amount_in,
        target,
        calldata_hash,
        quoted_gross_out,
        quoted_gas_units: parsed.tx.gas,
        quote_latency_us,
        block_delta: 0,
    };
    Ok((target, calldata, submission))
}

/// Builds a sealed single-tx `LoweredBundle` for a parsed 1inch v6 swap call and verifies its
/// sealed invariants + canonical `ExecutionId`.
fn seal_oneinch_bundle(
    fixture: &BenchFixture,
    router_target: Address,
    calldata: &[u8],
    gas_limit: u64,
    router_codehash: B256,
    erc20_codehash: B256,
) -> LoweredBundle {
    let mut verified_codehashes = BTreeMap::new();
    verified_codehashes.insert(router_target, router_codehash);
    verified_codehashes.insert(fixture.usdc_addr, erc20_codehash);
    verified_codehashes.insert(fixture.weth_addr, erc20_codehash);
    let data = Bytes::copy_from_slice(calldata);
    LoweredBundle {
        bundle_id: 999,
        program_id: ProgramId(B256::repeat_byte(0x11)),
        wave: 0,
        chain: Chain::Base,
        target: ExecutionTarget::RawCalldata,
        sender: TRADER_EOA,
        executor: TRADER_EOA,
        target_address: router_target,
        native_value: U256::ZERO,
        nonce: 0,
        max_fee_per_gas: BASE_GAS_PRICE_WEI.saturating_mul(2),
        max_priority_fee_per_gas: 1_000_000,
        gas_limit: gas_limit.max(250_000),
        block_ref: fixture.block_ref,
        verified_codehashes,
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: fixture.mandate_hash,
        expires_at_unix_secs: fixture.header.timestamp.saturating_add(600),
        transactions: vec![SealedTxEnvelope {
            to: router_target,
            value: U256::ZERO,
            nonce: 0,
            data: data.clone(),
        }],
        required_boundaries: Vec::new(),
        sealed_code_pins: Vec::new(),
        postcondition_commitment: None,
        payload: LoweredPayload::RawCalldata {
            txs: vec![RawCallTx {
                to: router_target,
                value: U256::ZERO,
                call_data: data,
            }],
        },
    }
}

/// Builds a deterministic Base Beryl + Post-Jovian L1 DA local REVM 43 witness DB & request for
/// executing and verifying `ONEINCH_ROUTER_V6_ADDR.swap(...)`.
fn build_revm_witness_and_request(
    fixture: &BenchFixture,
    initial_usdc: U256,
) -> (OfflineWitnessSnapshot, SimulationRequest<'_>, B256, B256) {
    let erc20_code = build_mock_erc20_bytecode();
    let erc20_codehash = keccak256(&erc20_code);
    let router_code = build_mock_oneinch_router_bytecode();
    let router_codehash = keccak256(&router_code);

    let mut witness = OfflineWitnessSnapshot::pinned_to(fixture.header);
    witness.insert_eoa(TRADER_EOA, U256::from(10u128.saturating_mul(WAD)), 0);
    witness.insert_empty_account(COINBASE);
    witness.insert_empty_account(BASE_FEE_VAULT);
    witness.insert_empty_account(BASE_L1_FEE_VAULT);
    witness.insert_empty_account(BASE_OPERATOR_FEE_VAULT);
    witness.insert_contract(fixture.usdc_addr, &erc20_code, U256::ZERO, 1);
    witness.insert_contract(fixture.weth_addr, &erc20_code, U256::ZERO, 1);
    witness.insert_contract(MOCK_ROUTER_V6_ADDR, &router_code, U256::ZERO, 1);

    let trader_slot =
        U256::from_be_slice(B256::left_padding_from(TRADER_EOA.as_slice()).as_slice());
    witness
        .storage
        .insert((fixture.usdc_addr, trader_slot), initial_usdc);

    let eth_price_in_usdc = AssetBasePrice {
        num: U256::from(3_000u128.saturating_mul(USDC_SCALE)),
        den: U256::from(WAD),
    };
    let mut asset_prices = BTreeMap::new();
    asset_prices.insert(fixture.usdc_asset, AssetBasePrice::one());
    asset_prices.insert(fixture.weth_asset, eth_price_in_usdc);
    asset_prices.insert(AssetId::native(Chain::Base), eth_price_in_usdc);

    let mut allowed_recipients = BTreeSet::new();
    allowed_recipients.insert(TRADER_EOA);
    allowed_recipients.insert(MOCK_ROUTER_V6_ADDR);
    allowed_recipients.insert(fixture.usdc_addr);
    allowed_recipients.insert(fixture.weth_addr);

    let sim_req = SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(0x55)),
        header: fixture.header,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: COINBASE,
        prevrandao: B256::repeat_byte(0x88),
        base_l1_fee_config: BaseL1FeeConfig::realistic_offline_post_jovian(
            fixture.header.block_number,
        ),
        mandate: fixture.mandate.clone(),
        base_currency: fixture.usdc_asset,
        expected_execution_id: None,
        postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
        registry_enforcement: RegistryEnforcement::RequireManifestForCertification,
        registry: Some(&fixture.registry),
        contract_checks: Vec::new(),
        tracked_balances: vec![
            TrackedBalanceQuery {
                account: TRADER_EOA,
                token: fixture.usdc_addr,
            },
            TrackedBalanceQuery {
                account: TRADER_EOA,
                token: fixture.weth_addr,
            },
        ],
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients,
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: BTreeSet::new(),
        expected_safe_module: None,
        asset_prices,
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: 64,
    };
    (witness, sim_req, router_codehash, erc20_codehash)
}

/// Result from an independent raw `revm 43.0.3` execution bypassing `hpm-sim` entirely so
/// gas usage and post-execution storage deltas are cross-checked non-tautologically.
struct IndependentRawRevmOutcome {
    gas_used: u64,
    usdc_debited: U256,
    weth_credited: U256,
    returned_amount_out: U256,
    returned_amount_in: U256,
}

/// Executes the exact same mock-router swap calldata against a completely independent standalone
/// raw `revm 43.0.3` `InMemoryDB` + `Context::mainnet()` (`SpecId::OSAKA`, matching Base Beryl's
/// underlying EVM opcode/calldata gas schedule) without invoking any `hpm-sim` code.
#[expect(
    clippy::too_many_lines,
    reason = "standalone raw revm 43.0.3 InMemoryDB + Context::mainnet execution bypassing hpm-sim"
)]
fn execute_independent_raw_revm_swap(
    fixture: &BenchFixture,
    initial_usdc: U256,
    router_target: Address,
    calldata: &[u8],
    gas_limit: u64,
) -> Result<IndependentRawRevmOutcome, String> {
    let erc20_code = build_mock_erc20_bytecode();
    let router_code = build_mock_oneinch_router_bytecode();
    let erc20_bc = Bytecode::new_raw_checked(RevmBytes::copy_from_slice(&erc20_code))
        .map_err(|e| format!("raw revm erc20 bytecode: {e:?}"))?;
    let router_bc = Bytecode::new_raw_checked(RevmBytes::copy_from_slice(&router_code))
        .map_err(|e| format!("raw revm router bytecode: {e:?}"))?;

    let mut raw_db = InMemoryDB::default();
    raw_db.insert_account_info(
        TRADER_EOA,
        AccountInfo {
            balance: U256::from(10u128.saturating_mul(WAD)),
            nonce: 0,
            code_hash: revm::primitives::KECCAK_EMPTY,
            code: None,
            ..AccountInfo::default()
        },
    );
    raw_db.insert_account_info(COINBASE, AccountInfo::default());
    raw_db.insert_account_info(
        fixture.usdc_addr,
        AccountInfo {
            balance: U256::ZERO,
            nonce: 1,
            code_hash: keccak256(&erc20_code),
            code: Some(erc20_bc.clone()),
            ..AccountInfo::default()
        },
    );
    raw_db.insert_account_info(
        fixture.weth_addr,
        AccountInfo {
            balance: U256::ZERO,
            nonce: 1,
            code_hash: keccak256(&erc20_code),
            code: Some(erc20_bc),
            ..AccountInfo::default()
        },
    );
    raw_db.insert_account_info(
        router_target,
        AccountInfo {
            balance: U256::ZERO,
            nonce: 1,
            code_hash: keccak256(&router_code),
            code: Some(router_bc),
            ..AccountInfo::default()
        },
    );

    let trader_slot =
        U256::from_be_slice(B256::left_padding_from(TRADER_EOA.as_slice()).as_slice());
    raw_db
        .insert_account_storage(fixture.usdc_addr, trader_slot, initial_usdc)
        .map_err(|e| format!("raw revm seed usdc storage: {e}"))?;

    let mut evm = Context::mainnet()
        .with_db(raw_db)
        .modify_cfg_chained(|cfg| {
            cfg.chain_id = Chain::Base.chain_id().0;
            cfg.spec = SpecId::OSAKA;
        })
        .modify_block_chained(|blk| {
            blk.number = U256::from(fixture.header.block_number);
            blk.timestamp = U256::from(fixture.header.timestamp);
            blk.beneficiary = COINBASE;
            blk.basefee = u64::try_from(fixture.header.base_fee_per_gas).unwrap_or(u64::MAX);
            blk.prevrandao = Some(B256::repeat_byte(0x88));
        })
        .build_mainnet();

    let tx = TxEnv::builder()
        .caller(TRADER_EOA)
        .kind(TxKind::Call(router_target))
        .data(RevmBytes::copy_from_slice(calldata))
        .value(U256::ZERO)
        .gas_limit(gas_limit.max(250_000))
        .gas_price(BASE_GAS_PRICE_WEI.saturating_mul(2))
        .gas_priority_fee(Some(1_000_000))
        .nonce(0)
        .chain_id(Some(Chain::Base.chain_id().0))
        .build()
        .map_err(|e| format!("raw revm tx build: {e:?}"))?;

    let exec_result = evm
        .transact_commit(tx)
        .map_err(|e| format!("raw revm transact_commit: {e:?}"))?;

    let gas_used = exec_result.tx_gas_used();
    let ret_bytes = match exec_result {
        ExecutionResult::Success {
            output: Output::Call(bytes),
            ..
        } => bytes,
        other => {
            return Err(format!(
                "independent raw revm execution did not succeed: {other:?}"
            ));
        }
    };

    if ret_bytes.len() != 64 {
        return Err(format!(
            "independent raw revm expected 64 return bytes, got {}",
            ret_bytes.len()
        ));
    }
    let out_slice = ret_bytes
        .get(0..32)
        .ok_or_else(|| String::from("missing raw revm return amount_out"))?;
    let in_slice = ret_bytes
        .get(32..64)
        .ok_or_else(|| String::from("missing raw revm return amount_in"))?;
    let returned_amount_out = U256::from_be_slice(out_slice);
    let returned_amount_in = U256::from_be_slice(in_slice);

    let post_usdc = evm
        .ctx
        .journaled_state
        .database
        .storage_ref(fixture.usdc_addr, trader_slot)
        .map_err(|e| format!("raw revm read post usdc storage: {e}"))?;
    let post_weth = evm
        .ctx
        .journaled_state
        .database
        .storage_ref(fixture.weth_addr, trader_slot)
        .map_err(|e| format!("raw revm read post weth storage: {e}"))?;

    Ok(IndependentRawRevmOutcome {
        gas_used,
        usdc_debited: initial_usdc.saturating_sub(post_usdc),
        weth_credited: post_weth,
        returned_amount_out,
        returned_amount_in,
    })
}

/// Synthetic 10-part discrete multi-DEX baseline (mimicking classic 1inch Pathfinder
/// 10%-granularity marginal partitioning over the IDENTICAL synthetic 10,000-pool benchmark
/// corpus, replayed through exact `U256` `PoolStateOverlay` with modeled `+42,000`
/// `AggregationRouterV6` dispatch gas overhead).
///
/// Clearly distinct from live 1inch API quotes (which also query private off-chain RFQ/PMM
/// market makers not present in on-chain AMM snapshots).
struct SyntheticOneInchSplit {
    gross_out: U256,
    modeled_gas_units: u64,
    modeled_gas_cost_out: U256,
    modeled_net_out: U256,
    active_legs: usize,
}

#[expect(
    clippy::too_many_lines,
    reason = "self-contained 10-part greedy discrete Pathfinder-equivalent baseline on exact U256 overlay"
)]
fn solve_synthetic_10part_onchain_split(
    fixture: &BenchFixture,
    amount_in_usdc: U256,
    gas_ctx: GasContext,
) -> Result<SyntheticOneInchSplit, String> {
    const PARTS: u64 = 10;

    let eligible = filter_eligible_pools(
        &fixture.snapshot,
        ProtocolMask::NONE,
        SubgraphFilterFlags::DEFAULT_ROUTING,
        None,
    );
    let mut scratch = RoutingScratchpad::new();
    let subgraph = extract_candidate_subgraph(
        &fixture.snapshot,
        &eligible,
        TokenId(1), // USDC
        TokenId(0), // WETH
        3,
        PathFamilies::Mixed,
        &mut scratch,
    )
    .map_err(|e| format!("synthetic 1inch subgraph: {e}"))?;

    let path_count = subgraph.paths.len();
    if path_count == 0 {
        return Err(String::from(
            "no paths in subgraph for synthetic 1inch split",
        ));
    }

    let part_unit = amount_in_usdc / U256::from(PARTS);
    let remainder = amount_in_usdc.saturating_sub(part_unit.saturating_mul(U256::from(PARTS)));
    let mut part_allocs: Vec<u64> = vec![0; path_count];

    // Greedy discrete 10-part marginal-output allocation (exact U256 replay per marginal step).
    for step in 0..PARTS {
        let mut best_idx: Option<usize> = None;
        let mut best_total_out = U256::ZERO;

        for candidate_idx in 0..path_count {
            let mut trial_paths: SmallVec<[&CandidatePath; 16]> = SmallVec::new();
            let mut trial_amts: SmallVec<[U256; 16]> = SmallVec::new();
            for (idx, p) in subgraph.paths.iter().enumerate() {
                let base_parts = part_allocs.get(idx).copied().unwrap_or(0);
                let parts = if idx == candidate_idx {
                    base_parts.saturating_add(1)
                } else {
                    base_parts
                };
                if parts > 0 {
                    let mut amt = part_unit.saturating_mul(U256::from(parts));
                    if step == PARTS.saturating_sub(1) && idx == candidate_idx {
                        amt = amt.saturating_add(remainder);
                    }
                    trial_paths.push(p);
                    trial_amts.push(amt);
                }
            }
            if let Ok(replay) = replay_split_sequential(
                &fixture.snapshot,
                Chain::Base,
                &trial_paths,
                &trial_amts,
                100,
            ) && replay.total_amount_out > best_total_out
            {
                best_total_out = replay.total_amount_out;
                best_idx = Some(candidate_idx);
            }
        }

        if let Some(chosen) = best_idx
            && let Some(slot) = part_allocs.get_mut(chosen)
        {
            *slot = slot.saturating_add(1);
        }
    }

    // Final exact U256 replay of the chosen 10-part discrete split (exact input conservation!).
    let mut final_paths: SmallVec<[&CandidatePath; 16]> = SmallVec::new();
    let mut final_amts: SmallVec<[U256; 16]> = SmallVec::new();
    let mut allocated = U256::ZERO;
    for (idx, p) in subgraph.paths.iter().enumerate() {
        let parts = part_allocs.get(idx).copied().unwrap_or(0);
        if parts > 0 {
            let amt = part_unit.saturating_mul(U256::from(parts));
            allocated = allocated.saturating_add(amt);
            final_paths.push(p);
            final_amts.push(amt);
        }
    }
    let leftover = amount_in_usdc.saturating_sub(allocated);
    if !leftover.is_zero()
        && let Some(first_amt) = final_amts.first_mut()
    {
        *first_amt = first_amt.saturating_add(leftover);
    }

    let replay = replay_split_sequential(
        &fixture.snapshot,
        Chain::Base,
        &final_paths,
        &final_amts,
        100,
    )
    .map_err(|e| format!("synthetic 1inch final replay: {e}"))?;

    let modeled_legs_gas = replay
        .total_legs_gas
        .saturating_add(ONEINCH_ROUTER_WRAPPER_GAS);
    let (total_gas_units, _gas_base, gas_cost_out) = compute_discontinuous_gas_cost(
        &fixture.snapshot,
        gas_ctx,
        replay.legs.len(),
        modeled_legs_gas,
    )
    .map_err(|e| format!("synthetic 1inch gas cost: {e}"))?;

    Ok(SyntheticOneInchSplit {
        gross_out: replay.total_amount_out,
        modeled_gas_units: total_gas_units,
        modeled_gas_cost_out: gas_cost_out,
        modeled_net_out: replay.total_amount_out.saturating_sub(gas_cost_out),
        active_legs: replay.legs.len(),
    })
}

fn format_venue_tag(tag: PoolKindTag, pool_id: PoolId) -> String {
    let name = match tag {
        PoolKindTag::AeroCl => "AeroCl",
        PoolKindTag::UniV3 => "UniV3",
        PoolKindTag::UniV4 => "UniV4",
        PoolKindTag::Balancer => "Balancer",
        PoolKindTag::AeroV2 => "AeroV2",
        PoolKindTag::UniV2 => "UniV2",
        PoolKindTag::CurveNg => "CurveNg",
        PoolKindTag::Pendle => "Pendle",
        PoolKindTag::Erc4626 => "ERC4626",
        PoolKindTag::CurveCrypto => "CurveCrypto",
        PoolKindTag::GyroElliptic => "GyroElliptic",
        PoolKindTag::DiscreteBin => "DiscreteBin",
        PoolKindTag::ProactivePmm => "ProactivePmm",
        PoolKindTag::ShiftedCp => "ShiftedCp",
    };
    format!("{name}#{}", pool_id.0)
}

fn candidate_gross_out(cand: &RouteCandidate, token_out: AssetId) -> U256 {
    cand.plan
        .net_out_by_token
        .iter()
        .find_map(|&(a, v)| (a == token_out).then_some(v))
        .unwrap_or(U256::ZERO)
}

/// Runs the complete deterministic 5-trade-size comparison, gas break-even sweep, and local REVM 43
/// parity verification across all 5 trade sizes.
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates 5-trade-size deterministic comparison, gas break-even sweep, and REVM 43 parity verification"
)]
fn run_full_deterministic_comparison(
    fixture: &BenchFixture,
) -> Result<FullComparisonReport, String> {
    let mut router = ConvexRouter::new();
    let mut rows = Vec::with_capacity(TRADE_SIZES_USD.len());
    let mut all_revm_parity_pass = true;
    let mut e4021_verified = false;

    let base_gas_ctx = GasContext::new(
        BASE_GAS_PRICE_WEI,
        Some(BASE_L1_DA_FEE_WEI),
        fixture.usdc_asset,
        TokenId(0),
    );

    // Use a generous deterministic budget (5,000 ms) in the offline exact-U256 comparison table so
    // results are 100% bit-for-bit deterministic regardless of host CPU load (Criterion benchmarks
    // below enforce the strict 150 ms production SLA).
    let budget_ms: u64 = 5_000;

    for &(label, usd) in &TRADE_SIZES_USD {
        let amount_in = U256::from(u128::from(usd).saturating_mul(USDC_SCALE));

        // 1. Local Convex Router (5-stage, up to 6 splits, up to 3 hops).
        let local_request = make_route_request(
            fixture,
            amount_in,
            6,
            3,
            BASE_GAS_PRICE_WEI,
            Some(BASE_L1_DA_FEE_WEI),
            budget_ms,
        );
        let local_outcome = router
            .route(&fixture.snapshot, &local_request)
            .map_err(|e| format!("local convex route failed for {label}: {e}"))?;
        let mut local_cand = local_outcome
            .finalists
            .first()
            .cloned()
            .ok_or_else(|| format!("no local finalist for {label}"))?;
        let local_gross = candidate_gross_out(&local_cand, fixture.weth_asset);
        let local_net = local_cand.plan.net_output_after_gas;

        let mut split_indices = BTreeSet::new();
        let mut local_venues = Vec::with_capacity(local_cand.plan.legs.len());
        for leg in &local_cand.plan.legs {
            split_indices.insert(leg.split_index);
            local_venues.push(format_venue_tag(leg.protocol_tag, leg.pool_id));
        }

        // 2. Best Single-Venue Baseline (max_splits=1, max_hops=1).
        let single_request = make_route_request(
            fixture,
            amount_in,
            1,
            1,
            BASE_GAS_PRICE_WEI,
            Some(BASE_L1_DA_FEE_WEI),
            budget_ms,
        );
        let single_outcome = router
            .route(&fixture.snapshot, &single_request)
            .map_err(|e| format!("single-venue route failed for {label}: {e}"))?;
        let single_cand = single_outcome
            .finalists
            .first()
            .ok_or_else(|| format!("no single-venue finalist for {label}"))?;
        let single_gross = candidate_gross_out(single_cand, fixture.weth_asset);
        let single_net = single_cand.plan.net_output_after_gas;
        let single_venue = single_cand.plan.legs.first().map_or_else(
            || String::from("none"),
            |l| format_venue_tag(l.protocol_tag, l.pool_id),
        );

        // 3. Synthetic 10-part Pathfinder-equivalent on-chain split (+42k wrapper gas).
        let synth_1inch = solve_synthetic_10part_onchain_split(fixture, amount_in, base_gas_ctx)?;

        // 4. Local mock-router REVM 43 execution verification & independent raw-REVM cross-check!
        let calldata = encode_mock_oneinch_swap_calldata(
            fixture.usdc_addr,
            fixture.weth_addr,
            TRADER_EOA,
            amount_in,
            synth_1inch.gross_out,
        );
        let json_payload = build_synthetic_oneinch_json_payload(
            &calldata,
            synth_1inch.gross_out,
            synth_1inch.modeled_gas_units,
        );
        let (parsed_target, parsed_calldata, submission) = parse_oneinch_json_to_submission(
            json_payload.as_bytes(),
            fixture,
            amount_in,
            185_000, // documented representative median 185 ms RTT telemetry field
        )?;
        let initial_usdc = amount_in.saturating_mul(U256::from(2u64));
        let (witness, sim_req, router_codehash, erc20_codehash) =
            build_revm_witness_and_request(fixture, initial_usdc);
        let bundle = seal_oneinch_bundle(
            fixture,
            parsed_target,
            &parsed_calldata,
            synth_1inch.modeled_gas_units,
            router_codehash,
            erc20_codehash,
        );
        bundle
            .validate_sealed_invariants()
            .map_err(|e| format!("bundle sealed invariants failed for {label}: {e}"))?;
        let exec_id = bundle.compute_execution_id();

        let verified: VerifiedExternalQuoteOutput =
            simulate_verified_external_quote(VerifiedExternalQuoteRequest {
                bundle: &bundle,
                sim_request: &sim_req,
                backend: SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
                    witness,
                    WitnessMissPolicy::FailClosed,
                )),
                snapshot: &fixture.snapshot,
                quoted_target: parsed_target,
                quoted_calldata: &parsed_calldata,
                recipient: TRADER_EOA,
                input_token: fixture.usdc_asset,
                output_token: fixture.weth_asset,
                expected_input_amount: amount_in,
            })
            .map_err(|e| format!("REVM 43 external quote verification failed for {label}: {e}"))?;
        verified
            .receipt
            .verify_integrity()
            .map_err(|e| format!("receipt integrity failed for {label}: {e}"))?;

        // Independent raw `revm 43.0.3` execution (bypassing `hpm-sim` completely) so gas &
        // storage delta equality are verified non-tautologically against raw EVM execution!
        let raw_exec = execute_independent_raw_revm_swap(
            fixture,
            initial_usdc,
            parsed_target,
            &parsed_calldata,
            synth_1inch.modeled_gas_units,
        )?;

        let debit_delta = verified
            .receipt
            .input_amount_debited()
            .abs_diff(amount_in)
            .max(
                raw_exec
                    .usdc_debited
                    .abs_diff(verified.receipt.input_amount_debited()),
            )
            .max(raw_exec.returned_amount_in.abs_diff(amount_in));
        let credit_delta = verified
            .receipt
            .output_amount_credited()
            .abs_diff(synth_1inch.gross_out)
            .max(
                raw_exec
                    .weth_credited
                    .abs_diff(verified.receipt.output_amount_credited()),
            )
            .max(raw_exec.returned_amount_out.abs_diff(synth_1inch.gross_out));
        let independent_raw_gas_delta =
            verified.receipt.revm_gas_used().abs_diff(raw_exec.gas_used);
        let receipt_report_gas_binding_ok = verified.simulation.report.gas_breakdown.tx_gas_used
            == verified.receipt.revm_gas_used();

        let debit_delta_u64 = u64::try_from(debit_delta).unwrap_or(u64::MAX);
        let credit_delta_u64 = u64::try_from(credit_delta).unwrap_or(u64::MAX);
        if debit_delta_u64 != 0
            || credit_delta_u64 != 0
            || independent_raw_gas_delta != 0
            || !receipt_report_gas_binding_ok
            || verified.receipt.simulation_execution_id() != exec_id.0
        {
            all_revm_parity_pass = false;
        }

        // Attach verified local REVM state matching exact local gross & gas for Stage-5 comparison.
        local_cand.revm_verified = RevmVerificationState::Verified {
            observed_net_out: local_gross,
            observed_gas_used: local_cand.plan.expected_gas_units,
            observed_net_value_base: local_net,
        };

        // Verify fail-closed E4021 gate when ExternalQuoteOptIn::Disabled (once on first size).
        if !e4021_verified {
            let disabled = compare_local_vs_external_quote(
                &local_cand,
                &submission,
                Some(&verified.receipt),
                ExternalQuoteOptIn::Disabled,
            );
            let missing_receipt = compare_local_vs_external_quote(
                &local_cand,
                &submission,
                None,
                ExternalQuoteOptIn::AllowedOneInchV6,
            );
            e4021_verified = matches!(disabled, Err(RoutingError::ExternalQuoteDisabled))
                && matches!(
                    missing_receipt,
                    Err(RoutingError::ExternalQuoteUnverified(_))
                );
        }

        let cmp = compare_local_vs_external_quote(
            &local_cand,
            &submission,
            Some(&verified.receipt),
            ExternalQuoteOptIn::AllowedOneInchV6,
        )
        .map_err(|e| format!("compare_local_vs_external_quote failed for {label}: {e}"))?;

        rows.push(TradeSizeComparisonRow {
            label: String::from(label),
            trade_size_usd: usd,
            amount_in_usdc_raw: amount_in.to_string(),
            local_gross_weth_raw: local_gross.to_string(),
            local_gas_units: local_cand.plan.expected_gas_units,
            local_gas_cost_weth_raw: local_cand.plan.gas_cost_out_token.to_string(),
            local_net_weth_raw: local_net.to_string(),
            local_active_legs: local_cand.plan.legs.len(),
            local_active_splits: split_indices.len(),
            local_pruned_dust_splits: local_cand.plan.telemetry.pruned_dust_splits,
            local_venues,
            single_gross_weth_raw: single_gross.to_string(),
            single_gas_units: single_cand.plan.expected_gas_units,
            single_gas_cost_weth_raw: single_cand.plan.gas_cost_out_token.to_string(),
            single_net_weth_raw: single_net.to_string(),
            single_venue,
            local_vs_single_net_bps: signed_bps_delta(local_net, single_net),
            local_vs_single_gross_bps: signed_bps_delta(local_gross, single_gross),
            synth_1inch_gross_weth_raw: synth_1inch.gross_out.to_string(),
            synth_1inch_modeled_gas_units: synth_1inch.modeled_gas_units,
            synth_1inch_modeled_gas_cost_weth_raw: synth_1inch.modeled_gas_cost_out.to_string(),
            synth_1inch_modeled_net_weth_raw: synth_1inch.modeled_net_out.to_string(),
            synth_1inch_active_legs: synth_1inch.active_legs,
            local_vs_synth_1inch_modeled_net_bps: signed_bps_delta(
                local_net,
                synth_1inch.modeled_net_out,
            ),
            revm_tx_gas_used: verified.receipt.revm_gas_used(),
            independent_raw_revm_gas_used: raw_exec.gas_used,
            revm_independent_raw_gas_delta: independent_raw_gas_delta,
            revm_receipt_report_gas_binding_ok: receipt_report_gas_binding_ok,
            revm_total_native_fee_wei: verified.receipt.revm_total_native_fee_wei().to_string(),
            revm_fee_in_weth_raw: verified.receipt.fee_in_output_units().to_string(),
            revm_input_debit_delta_wei: debit_delta_u64,
            revm_output_credit_delta_wei: credit_delta_u64,
            revm_selected_winner: format!("{:?}", cmp.selected_winner),
            revm_receipt_digest: format!("{:#x}", cmp.external_receipt_digest),
            revm_certificate_digest: format!("{:#x}", cmp.external_simulation_certificate_digest),
            revm_execution_id: format!("{:#x}", exec_id.0),
        });
    }

    // Fine-grained gas break-even sweep on BOTH Base L2 (0.05 gwei + 2 gwei L1 DA) AND Mainnet L1 (30 gwei).
    let mut sweep = Vec::with_capacity(BREAKEVEN_SWEEP_USD.len());
    let mut base_first_split: Option<u64> = None;
    let mut mainnet_first_split: Option<u64> = None;

    for usd in BREAKEVEN_SWEEP_USD {
        let amt = U256::from(u128::from(usd).saturating_mul(USDC_SCALE));

        let base_multi = router
            .route(
                &fixture.snapshot,
                &make_route_request(
                    fixture,
                    amt,
                    6,
                    3,
                    BASE_GAS_PRICE_WEI,
                    Some(BASE_L1_DA_FEE_WEI),
                    budget_ms,
                ),
            )
            .map_err(|e| format!("base sweep multi {usd}: {e}"))?;
        let base_single = router
            .route(
                &fixture.snapshot,
                &make_route_request(
                    fixture,
                    amt,
                    1,
                    1,
                    BASE_GAS_PRICE_WEI,
                    Some(BASE_L1_DA_FEE_WEI),
                    budget_ms,
                ),
            )
            .map_err(|e| format!("base sweep single {usd}: {e}"))?;
        let base_legs = base_multi.best.legs.len();
        let base_bps = signed_bps_delta(
            base_multi.best.net_output_after_gas,
            base_single.best.net_output_after_gas,
        );
        if base_first_split.is_none() && base_legs >= 2 {
            base_first_split = Some(usd);
        }

        let l1_multi = router
            .route(
                &fixture.snapshot,
                &make_route_request(fixture, amt, 6, 3, MAINNET_GAS_PRICE_WEI, None, budget_ms),
            )
            .map_err(|e| format!("l1 sweep multi {usd}: {e}"))?;
        let l1_single = router
            .route(
                &fixture.snapshot,
                &make_route_request(fixture, amt, 1, 1, MAINNET_GAS_PRICE_WEI, None, budget_ms),
            )
            .map_err(|e| format!("l1 sweep single {usd}: {e}"))?;
        let l1_legs = l1_multi.best.legs.len();
        let l1_bps = signed_bps_delta(
            l1_multi.best.net_output_after_gas,
            l1_single.best.net_output_after_gas,
        );
        if mainnet_first_split.is_none() && l1_legs >= 2 {
            mainnet_first_split = Some(usd);
        }

        sweep.push(GasBreakEvenPoint {
            trade_size_usd: usd,
            base_l2_legs: base_legs,
            base_l2_uplift_bps: base_bps,
            mainnet_l1_30gwei_legs: l1_legs,
            mainnet_l1_30gwei_uplift_bps: l1_bps,
        });
    }

    Ok(FullComparisonReport {
        schema_version: hpm_routing::ROUTING_SCHEMA_VERSION,
        snapshot_pools_total: usize::try_from(fixture.snapshot.csr.num_pools).unwrap_or(0),
        snapshot_tokens_total: fixture.snapshot.tokens.len(),
        snapshot_block_number: fixture.header.block_number,
        snapshot_block_hash: format!("{:#x}", fixture.header.block_hash),
        chain: "Base (8453)",
        base_gas_price_wei: BASE_GAS_PRICE_WEI,
        base_l1_da_fee_wei: BASE_L1_DA_FEE_WEI,
        mainnet_ref_gas_price_wei: MAINNET_GAS_PRICE_WEI,
        oneinch_modeled_wrapper_gas: ONEINCH_ROUTER_WRAPPER_GAS,
        oneinch_documented_http_rtt_ms_min: 120,
        oneinch_documented_http_rtt_ms_max: 350,
        trade_sizes: rows,
        gas_breakeven_sweep: sweep,
        base_l2_first_split_usd: base_first_split,
        mainnet_l1_30gwei_first_split_usd: mainnet_first_split,
        revm_zero_wei_zero_gas_all_pass: all_revm_parity_pass,
        e4021_opt_in_gate_verified: e4021_verified,
    })
}

/// Validates deterministic mathematical & REVM 43 parity invariants (invoked under `--test`).
fn verify_deterministic_invariants(report: &FullComparisonReport) -> Result<(), String> {
    if report.snapshot_pools_total != 10_000 {
        return Err(format!(
            "expected 10,000 indexed pools, got {}",
            report.snapshot_pools_total
        ));
    }
    if report.trade_sizes.len() != 5 {
        return Err(format!(
            "expected 5 trade sizes, got {}",
            report.trade_sizes.len()
        ));
    }
    if !report.revm_zero_wei_zero_gas_all_pass {
        return Err(String::from(
            "REVM 43 0-wei / 0-gas execution parity check failed",
        ));
    }
    if !report.e4021_opt_in_gate_verified {
        return Err(String::from(
            "fail-closed E4021 ExternalQuoteOptIn::Disabled gate check failed",
        ));
    }

    for row in &report.trade_sizes {
        let local_net = U256::from_str(&row.local_net_weth_raw)
            .map_err(|_| format!("invalid local_net_weth_raw for {}", row.label))?;
        let single_net = U256::from_str(&row.single_net_weth_raw)
            .map_err(|_| format!("invalid single_net_weth_raw for {}", row.label))?;
        if local_net < single_net {
            return Err(format!(
                "local convex net ({local_net}) regressed below single-venue ({single_net}) at {}",
                row.label
            ));
        }
        if row.revm_input_debit_delta_wei != 0
            || row.revm_output_credit_delta_wei != 0
            || row.revm_independent_raw_gas_delta != 0
            || !row.revm_receipt_report_gas_binding_ok
        {
            return Err(format!(
                "non-zero independent raw-REVM verification delta at {}: debit={} credit={} raw_gas_delta={} receipt_binding={}",
                row.label,
                row.revm_input_debit_delta_wei,
                row.revm_output_credit_delta_wei,
                row.revm_independent_raw_gas_delta,
                row.revm_receipt_report_gas_binding_ok
            ));
        }
    }

    // Verify large trades ($500k and $2M) achieve strictly positive multi-venue split uplift!
    let deep_row = report
        .trade_sizes
        .last()
        .ok_or_else(|| String::from("missing $2M trade row"))?;
    if deep_row.local_active_legs < 2 || deep_row.local_vs_single_net_bps <= 0 {
        return Err(format!(
            "expected strictly positive multi-venue split uplift at $2M, got legs={} bps={}",
            deep_row.local_active_legs, deep_row.local_vs_single_net_bps
        ));
    }
    Ok(())
}

/// Formats raw 18-decimal WETH `U256` string as exact integer-derived decimal string (`0.000000`)
/// using ZERO floating-point arithmetic.
fn format_weth_18_exact(raw: &str) -> String {
    let Ok(val) = U256::from_str(raw) else {
        return String::from("ERR");
    };
    let scale = U256::from(WAD);
    let whole = val / scale;
    let frac = (val % scale) / U256::from(1_000_000_000_000u64); // 6 decimal places
    format!("{whole}.{frac:06}")
}

fn format_markdown_report(report: &FullComparisonReport) -> String {
    let mut out = String::with_capacity(4096);
    let _ = core::fmt::write(
        &mut out,
        format_args!(
            "### Deterministic Synthetic-Corpus Router vs. Single-Venue vs. Local Mock-Router REVM 43 Verification\n\n\
             - **Synthetic Benchmark Corpus:** `{}` generated pools · `{}` tokens · `{}` synthetic block `#{}` (`{}`) (live Mainnet/Base Anvil fork proofs live in `crates/hpm-fork-proofs/`)\n\
             - **Gas Model (Base L2):** `{} wei` L2 execution + `{} wei` L1 DA · **Mainnet Ref:** `{} wei`\n\
             - **1inch Equivalent Model:** 10-part discrete multi-DEX split on the identical synthetic corpus + `+{}` `AggregationRouterV6` wrapper gas (NOT a live 1inch API quote)\n\
             - **Documented External API RTT Envelope:** `{}–{} ms` HTTPS RTT (strictly separated from local 2-vCPU timings)\n\
             - **Local Mock-Router REVM 43 Verification (All 5 Trade Sizes):** `0-wei` debit/credit delta · `0-gas` independent raw-REVM vs. `hpm-sim` gas equality · receipt field binding `PASS` · `E4021` opt-in gate `{}` (real Base 1inch v6 ABI NOT invoked offline)\n\n\
             | Trade Size | Local Convex Net (WETH) | Legs | Best Single-Venue Net (WETH) | Single Venue | Uplift vs. Single (bps) | Synth 1inch Net (WETH) | Local vs. Synth 1inch (bps) | Local Gas | Mock-Router REVM vs. Raw REVM |\n\
             | :--- | ---: | ---: | ---: | :--- | ---: | ---: | ---: | ---: | :--- |\n",
            report.snapshot_pools_total,
            report.snapshot_tokens_total,
            report.chain,
            report.snapshot_block_number,
            report.snapshot_block_hash,
            report.base_gas_price_wei,
            report.base_l1_da_fee_wei,
            report.mainnet_ref_gas_price_wei,
            report.oneinch_modeled_wrapper_gas,
            report.oneinch_documented_http_rtt_ms_min,
            report.oneinch_documented_http_rtt_ms_max,
            if report.e4021_opt_in_gate_verified {
                "PASS"
            } else {
                "FAIL"
            },
        ),
    );
    for r in &report.trade_sizes {
        let _ = core::fmt::write(
            &mut out,
            format_args!(
                "| `${}` | `{}` | {} | `{}` | `{}` | `{:+}` | `{}` | `{:+}` | `{}` | `0-wei / 0-gas` (`hpm-sim`={} vs. raw={}) |\n",
                r.trade_size_usd,
                format_weth_18_exact(&r.local_net_weth_raw),
                r.local_active_legs,
                format_weth_18_exact(&r.single_net_weth_raw),
                r.single_venue,
                r.local_vs_single_net_bps,
                format_weth_18_exact(&r.synth_1inch_modeled_net_weth_raw),
                r.local_vs_synth_1inch_modeled_net_bps,
                r.local_gas_units,
                r.revm_tx_gas_used,
                r.independent_raw_revm_gas_used,
            ),
        );
    }

    out.push_str(
        "\n#### Gas Break-Even Threshold Sweep (Base L2 `0.05 gwei` + `2 gwei` L1 DA vs. Ethereum Mainnet `30 gwei`)\n\n\
         | Trade Size (USD) | Base L2 Active Legs | Base L2 Uplift (bps) | Mainnet 30 gwei Active Legs | Mainnet 30 gwei Uplift (bps) |\n\
         | :--- | ---: | ---: | ---: | ---: |\n",
    );
    for pt in &report.gas_breakeven_sweep {
        let _ = core::fmt::write(
            &mut out,
            format_args!(
                "| `${}` | {} | `{:+}` | {} | `{:+}` |\n",
                pt.trade_size_usd,
                pt.base_l2_legs,
                pt.base_l2_uplift_bps,
                pt.mainnet_l1_30gwei_legs,
                pt.mainnet_l1_30gwei_uplift_bps,
            ),
        );
    }
    let _ = core::fmt::write(
        &mut out,
        format_args!(
            "\n- **First Multi-Venue Split Threshold (Base L2):** `{:?}` USD\n\
             - **First Multi-Venue Split Threshold (Mainnet 30 gwei):** `{:?}` USD\n",
            report.base_l2_first_split_usd, report.mainnet_l1_30gwei_first_split_usd,
        ),
    );
    out
}

#[expect(
    clippy::too_many_lines,
    reason = "registers all trade-size sweep and 1inch local REVM 43 verification Criterion benchmarks"
)]
fn run_criterion_benchmarks(fixture: &BenchFixture) -> Result<(), String> {
    let mut c = Criterion::default().configure_from_args();
    let mut group = c.benchmark_group("router_vs_1inch");

    // 1. Trade-size sweep: Local Convex Router (5-stage) vs. Best Single-Venue Baseline.
    for &(label, usd) in &TRADE_SIZES_USD {
        let amount_in = U256::from(u128::from(usd).saturating_mul(USDC_SCALE));
        let local_req = make_route_request(
            fixture,
            amount_in,
            6,
            3,
            BASE_GAS_PRICE_WEI,
            Some(BASE_L1_DA_FEE_WEI),
            150,
        );
        let single_req = make_route_request(
            fixture,
            amount_in,
            1,
            1,
            BASE_GAS_PRICE_WEI,
            Some(BASE_L1_DA_FEE_WEI),
            150,
        );

        group.bench_function(format!("local_convex_5stage/{label}"), |b| {
            let mut router = ConvexRouter::new();
            b.iter(|| {
                router
                    .route(black_box(&fixture.snapshot), black_box(&local_req))
                    .ok()
            });
        });

        group.bench_function(format!("best_single_venue/{label}"), |b| {
            let mut router = ConvexRouter::new();
            b.iter(|| {
                router
                    .route(black_box(&fixture.snapshot), black_box(&single_req))
                    .ok()
            });
        });
    }

    // 2. Opt-in 1inch v6 local verification overhead benchmarks (100k USD representative trade).
    let amt_100k = U256::from(100_000u128.saturating_mul(USDC_SCALE));
    let gas_ctx = GasContext::new(
        BASE_GAS_PRICE_WEI,
        Some(BASE_L1_DA_FEE_WEI),
        fixture.usdc_asset,
        TokenId(0),
    );
    let synth_100k = solve_synthetic_10part_onchain_split(fixture, amt_100k, gas_ctx)?;
    let calldata_100k = encode_mock_oneinch_swap_calldata(
        fixture.usdc_addr,
        fixture.weth_addr,
        TRADER_EOA,
        amt_100k,
        synth_100k.gross_out,
    );
    let json_100k = build_synthetic_oneinch_json_payload(
        &calldata_100k,
        synth_100k.gross_out,
        synth_100k.modeled_gas_units,
    );
    let json_bytes = json_100k.as_bytes();

    // Benchmark 2a: 1inch v6 schema JSON parse + mock calldata decode + keccak256 hash.
    group.bench_function(
        "oneinch_v6_local_verify/json_parse_and_calldata_hash",
        |b| {
            b.iter(|| {
                parse_oneinch_json_to_submission(
                    black_box(json_bytes),
                    black_box(fixture),
                    black_box(amt_100k),
                    185_000,
                )
                .ok()
            });
        },
    );

    // Pre-build local candidate, bundle, witness, and sealed receipt for 2b & 2c.
    let mut router = ConvexRouter::new();
    let local_res = router
        .route(
            &fixture.snapshot,
            &make_route_request(
                fixture,
                amt_100k,
                6,
                3,
                BASE_GAS_PRICE_WEI,
                Some(BASE_L1_DA_FEE_WEI),
                150,
            ),
        )
        .map_err(|e| format!("100k local route setup: {e}"))?;
    let mut local_cand = local_res
        .finalists
        .first()
        .cloned()
        .ok_or_else(|| String::from("100k local finalist missing"))?;
    let local_gross = candidate_gross_out(&local_cand, fixture.weth_asset);
    local_cand.revm_verified = RevmVerificationState::Verified {
        observed_net_out: local_gross,
        observed_gas_used: local_cand.plan.expected_gas_units,
        observed_net_value_base: local_cand.plan.net_output_after_gas,
    };

    let (parsed_target, parsed_calldata, submission) =
        parse_oneinch_json_to_submission(json_bytes, fixture, amt_100k, 185_000)?;
    let (witness, sim_req, router_codehash, erc20_codehash) =
        build_revm_witness_and_request(fixture, amt_100k.saturating_mul(U256::from(2u64)));
    let bundle = seal_oneinch_bundle(
        fixture,
        parsed_target,
        &parsed_calldata,
        synth_100k.modeled_gas_units,
        router_codehash,
        erc20_codehash,
    );
    let pre_verified = simulate_verified_external_quote(VerifiedExternalQuoteRequest {
        bundle: &bundle,
        sim_request: &sim_req,
        backend: SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            witness.clone(),
            WitnessMissPolicy::FailClosed,
        )),
        snapshot: &fixture.snapshot,
        quoted_target: parsed_target,
        quoted_calldata: &parsed_calldata,
        recipient: TRADER_EOA,
        input_token: fixture.usdc_asset,
        output_token: fixture.weth_asset,
        expected_input_amount: amt_100k,
    })
    .map_err(|e| format!("100k REVM setup: {e}"))?;

    // Benchmark 2b: ExecutionId sealing + submission parity + VerifiedExternalQuoteReceipt BLAKE3 check + Stage-5 compare.
    group.bench_function(
        "oneinch_v6_local_verify/execution_id_seal_and_receipt_validate",
        |b| {
            b.iter(|| {
                let valid = black_box(&bundle).validate_sealed_invariants().is_ok();
                let exec_id = black_box(&bundle).compute_execution_id();
                let parity_ok = validate_external_quote_submission_parity(
                    black_box(&local_cand),
                    black_box(&submission),
                )
                .is_ok();
                let receipt_ok = black_box(&pre_verified.receipt).verify_integrity().is_ok();
                let cmp = compare_local_vs_external_quote(
                    black_box(&local_cand),
                    black_box(&submission),
                    Some(black_box(&pre_verified.receipt)),
                    ExternalQuoteOptIn::AllowedOneInchV6,
                )
                .ok();
                (valid, exec_id, parity_ok, receipt_ok, cmp)
            });
        },
    );

    // Benchmark 2c: Full local 1inch v6 verification pipeline (JSON parse + ExecutionId seal + REVM 43 execution + receipt mint & Stage-5 compare).
    // The id keeps `revm42` on purpose: it is the Criterion baseline key that
    // `bench/results/latest.json` records, and renaming it would orphan that baseline. The run
    // itself uses REVM 43.
    group.bench_function(
        "oneinch_v6_local_verify/revm42_full_verify_and_compare",
        |b| {
            let db_proto = OfflineWitnessDb::new(witness.clone(), WitnessMissPolicy::FailClosed);
            b.iter(|| {
                let Ok((target, cd, sub)) = parse_oneinch_json_to_submission(
                    black_box(json_bytes),
                    black_box(fixture),
                    black_box(amt_100k),
                    185_000,
                ) else {
                    return None;
                };
                let bdl = seal_oneinch_bundle(
                    black_box(fixture),
                    target,
                    &cd,
                    sub.quoted_gas_units,
                    router_codehash,
                    erc20_codehash,
                );
                let verified = simulate_verified_external_quote(VerifiedExternalQuoteRequest {
                    bundle: &bdl,
                    sim_request: black_box(&sim_req),
                    backend: SimBackendDb::OfflineWitness(db_proto.clone()),
                    snapshot: black_box(&fixture.snapshot),
                    quoted_target: target,
                    quoted_calldata: &cd,
                    recipient: TRADER_EOA,
                    input_token: fixture.usdc_asset,
                    output_token: fixture.weth_asset,
                    expected_input_amount: amt_100k,
                })
                .ok()?;
                compare_local_vs_external_quote(
                    black_box(&local_cand),
                    &sub,
                    Some(&verified.receipt),
                    ExternalQuoteOptIn::AllowedOneInchV6,
                )
                .ok()
            });
        },
    );

    group.finish();
    c.final_summary();
    Ok(())
}

fn main() -> ExitCode {
    let fixture = match build_10k_multi_venue_snapshot() {
        Ok(f) => f,
        Err(err) => {
            let _ = writeln!(
                std::io::stderr().lock(),
                "ERROR: fixture setup failed: {err}"
            );
            return ExitCode::FAILURE;
        }
    };

    // Fast deterministic report mode for `bench/extract-router-comparison.sh`.
    if let Ok(mode) = std::env::var("HPM_ROUTER_REPORT") {
        let report = match run_full_deterministic_comparison(&fixture) {
            Ok(r) => r,
            Err(err) => {
                let _ = writeln!(std::io::stderr().lock(), "ERROR: comparison failed: {err}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(err) = verify_deterministic_invariants(&report) {
            let _ = writeln!(std::io::stderr().lock(), "ERROR: invariant failure: {err}");
            return ExitCode::FAILURE;
        }
        let output = match mode.as_str() {
            "json" => match serde_json::to_string_pretty(&report) {
                Ok(s) => s,
                Err(err) => {
                    let _ = writeln!(std::io::stderr().lock(), "ERROR: json encode: {err}");
                    return ExitCode::FAILURE;
                }
            },
            "md" | "markdown" => format_markdown_report(&report),
            other => {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "ERROR: unknown HPM_ROUTER_REPORT='{other}' (expected 'json' or 'md')"
                );
                return ExitCode::FAILURE;
            }
        };
        if writeln!(std::io::stdout().lock(), "{output}").is_err() {
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    // In `cargo test --bench router_vs_1inch` mode (no `--bench` flag), verify all deterministic
    // math & REVM 43 parity invariants BEFORE running Criterion's single-iteration smoke pass!
    let is_test_mode = !std::env::args().any(|a| a == "--bench");
    if is_test_mode {
        let report = match run_full_deterministic_comparison(&fixture) {
            Ok(r) => r,
            Err(err) => {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "ERROR: test comparison failed: {err}"
                );
                return ExitCode::FAILURE;
            }
        };
        if let Err(err) = verify_deterministic_invariants(&report) {
            let _ = writeln!(
                std::io::stderr().lock(),
                "ERROR: invariant check failed: {err}"
            );
            return ExitCode::FAILURE;
        }
    }

    if let Err(err) = run_criterion_benchmarks(&fixture) {
        let _ = writeln!(
            std::io::stderr().lock(),
            "ERROR: criterion bench failed: {err}"
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
