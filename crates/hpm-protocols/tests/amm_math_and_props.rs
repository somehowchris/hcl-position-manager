//! Comprehensive exact `U256` AMM math & `proptest` suites across ALL 9 `hpm-pool-state`
//! pool families (`UniV2`, `AeroV2` Volatile/Stable, `UniV3`, `AeroCl`, `UniV4`, `CurveNg`,
//! `Balancer`, `Pendle`, `Erc4626`) plus `PoolOverlay` / `apply_pool_swap` sequential replay.

use alloy_primitives::{Address, B256, U256, keccak256};
use hpm_kernel::Rounding;
use hpm_pool_state::{
    AddressBytes, B256Bytes, CustodyKind, HookPolicy, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId,
    PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader, SolidlyCurveKind, TokenFlags,
    TokenId, TokenMeta, U256Bytes, UniV4PoolKey, VaultPauseState,
};
use hpm_protocols::math::balancer::{WeightedSwapParams, quote_weighted_exact_in};
use hpm_protocols::math::clmm::{
    ClmmPoolView, MAX_SQRT_RATIO, MAX_TICK, MIN_SQRT_RATIO, MIN_TICK, SwapDirection,
    get_amount0_delta, get_amount1_delta, get_sqrt_ratio_at_tick, get_tick_at_sqrt_ratio,
    max_hydrated_input_clmm, quote_clmm_exact_in,
};
use hpm_protocols::math::curve_ng::{
    CurveNgPoolView, FEE_DENOM, compute_d, dynamic_fee, quote_curve_ng_exchange, ramped_a,
};
use hpm_protocols::math::erc4626::{
    Erc4626EdgeState, VaultDirection, convert_to_assets, convert_to_shares, quote_erc4626_edge,
};
use hpm_protocols::math::fixed::{WAD, exp_wad, ln_wad, mul_div_up, pow_wad_down, pow_wad_up};
use hpm_protocols::math::pendle::{
    IMPLIED_RATE_TIME, PendleMarketState, PendleSwapDirection, implied_apy_bps,
    quote_pendle_exact_in, quote_pendle_post_maturity_redeem,
};
use hpm_protocols::math::solidly::{quote_stable_exact_in, stable_k_wad};
use hpm_protocols::math::univ2::quote_exact_in_bps;
use hpm_protocols::math::univ4::{
    AllowlistedHookEntry, DYNAMIC_FEE_FLAG, HookBytecodeStatus, HookPermissionFlags,
    NATIVE_CURRENCY, classify_hook_policy, compute_pool_id, pool_liquidity_slot, pool_state_slot,
    pool_tick_bitmap_slot, pool_tick_info_slot, quote_univ4_exact_in, uses_native_currency,
};
use hpm_protocols::{
    MakinaMachineState, PoolOverlay, ProtocolError, apply_pool_swap, quote_pool_swap,
};
use proptest::prelude::{ProptestConfig, proptest};

#[test]
fn univ2_golden_and_invariant_conservation() {
    let r0 = U256::from(1_000_000_000_000_000_000_000u128); // 1,000 ETH
    let r1 = U256::from(3_000_000_000_000u128); // 3,000,000 USDC (6 dec)
    let dx = U256::from(10_000_000_000_000_000_000u128); // 10 ETH
    let q = quote_exact_in_bps(r0, r1, dx, 30).unwrap();
    // Exact Uniswap v2 formula: (10e18 * 997 * 3e12) / (1000e18 * 1000 + 10e18 * 997) = 29_614_741_031
    assert_eq!(q.amount_out, U256::from(29_614_741_031u64));
    assert!(q.new_reserve_in * q.new_reserve_out >= r0 * r1);
}

#[test]
fn aerodrome_stable_curve_beats_volatile_near_peg_and_preserves_k() {
    let dec6 = U256::from(1_000_000u64);
    let dec18 = WAD;
    // $10M USDC (6 dec) / $10M DAI (18 dec)
    let r_usdc = U256::from(10_000_000u64) * dec6;
    let r_dai = U256::from(10_000_000u64) * dec18;
    let dx_usdc = U256::from(1_000_000u64) * dec6; // $1M swap

    let stable = quote_stable_exact_in(r_usdc, r_dai, dec6, dec18, dx_usdc, 200).unwrap();
    let volatile = quote_exact_in_bps(r_usdc, r_dai, dx_usdc, 2).unwrap();

    // Near 1:1 peg, Solidly stable curve delivers dramatically better execution (> $997k vs ~$909k).
    assert!(stable.amount_out > volatile.amount_out);
    assert!(stable.amount_out > U256::from(995_000u64) * dec18);
    assert!(stable.amount_out < U256::from(1_000_000u64) * dec18);

    // Check exact invariant k_post >= k_pre in 18-decimal units.
    let k_pre = stable_k_wad(r_usdc * WAD / dec6, r_dai).unwrap();
    let k_post = stable_k_wad(stable.new_reserve_in * WAD / dec6, stable.new_reserve_out).unwrap();
    assert!(k_post >= k_pre);
}

#[test]
fn clmm_tick_math_boundaries_multi_tick_crossing_and_hydrated_window_guard() {
    assert_eq!(get_sqrt_ratio_at_tick(0).unwrap(), U256::from(1u64) << 96);
    assert_eq!(get_sqrt_ratio_at_tick(MIN_TICK).unwrap(), MIN_SQRT_RATIO);
    assert_eq!(get_sqrt_ratio_at_tick(MAX_TICK).unwrap(), MAX_SQRT_RATIO);
    assert_eq!(get_tick_at_sqrt_ratio(U256::from(1u64) << 96).unwrap(), 0);
    assert_eq!(get_tick_at_sqrt_ratio(MIN_SQRT_RATIO).unwrap(), MIN_TICK);
    assert_eq!(get_tick_at_sqrt_ratio(MAX_SQRT_RATIO).unwrap(), MAX_TICK);

    // 4 hydrated initialized ticks with layered liquidity around tick 0.
    let ticks = [-200i32, -100, 100, 200];
    let liq_net = [
        500_000_000_000_000_000i128,
        500_000_000_000_000_000,
        -500_000_000_000_000_000,
        -500_000_000_000_000_000,
    ];
    let view = ClmmPoolView {
        sqrt_price_x96: get_sqrt_ratio_at_tick(0).unwrap(),
        tick: 0,
        liquidity: 1_000_000_000_000_000_000u128,
        fee_ppm: 500,
        tick_spacing: 10,
        ticks: &ticks,
        liquidity_net: &liq_net,
    };

    let max_in_down = max_hydrated_input_clmm(&view, SwapDirection::ZeroForOne).unwrap();
    assert!(max_in_down > U256::ZERO);

    // A trade of 75% of hydrated capacity crosses tick -100 cleanly and reduces active liquidity!
    let cross_in = (max_in_down * U256::from(3u64)) / U256::from(4u64);
    let q = quote_clmm_exact_in(&view, SwapDirection::ZeroForOne, cross_in).unwrap();
    assert_eq!(q.crossed_ticks, 1);
    assert_eq!(q.post_state.liquidity, 500_000_000_000_000_000u128);
    assert!(q.post_state.tick < -100);
    assert!(q.amount_out > U256::ZERO);

    // Exceeding the hydrated tick window MUST fail closed with TickWindowExhausted (never extrapolate!).
    let excess_in = max_in_down * U256::from(2u64);
    let err = quote_clmm_exact_in(&view, SwapDirection::ZeroForOne, excess_in).unwrap_err();
    assert!(matches!(
        err,
        ProtocolError::TickWindowExhausted {
            boundary_tick: -200,
            ..
        }
    ));

    // Also test OneForZero crossing upward across tick +100 and boundary +200.
    let max_in_up = max_hydrated_input_clmm(&view, SwapDirection::OneForZero).unwrap();
    let q_up = quote_clmm_exact_in(
        &view,
        SwapDirection::OneForZero,
        (max_in_up * U256::from(3u64)) / U256::from(4u64),
    )
    .unwrap();
    assert_eq!(q_up.crossed_ticks, 1);
    assert_eq!(q_up.post_state.liquidity, 500_000_000_000_000_000u128);
    assert!(q_up.post_state.tick >= 100);
    let err_up = quote_clmm_exact_in(
        &view,
        SwapDirection::OneForZero,
        max_in_up * U256::from(2u64),
    )
    .unwrap_err();
    assert!(matches!(
        err_up,
        ProtocolError::TickWindowExhausted {
            boundary_tick: 200,
            ..
        }
    ));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive UniV4 PoolId, hook policy, and StateView extsload vector suite"
)]
fn univ4_pool_id_native_currency_hook_policy_and_extsload_slots() {
    let usdc = Address::repeat_byte(0xA0);
    let hookless_key = UniV4PoolKey {
        currency0: AddressBytes::from(NATIVE_CURRENCY),
        currency1: AddressBytes::from(usdc),
        fee: 500,
        tick_spacing: 10,
        hooks: AddressBytes::from(Address::ZERO),
    };
    assert!(uses_native_currency(&hookless_key));

    let pool_id = compute_pool_id(&hookless_key).unwrap();
    assert_ne!(pool_id, B256::ZERO);
    // Recompute PoolId manually via 5 padded 32-byte ABI words to verify exact Solidity encoding.
    let mut manual = Vec::with_capacity(160);
    manual.extend_from_slice(&[0u8; 32]); // currency0 = address(0)
    manual.extend_from_slice(&[0u8; 12]);
    manual.extend_from_slice(usdc.as_slice());
    manual.extend_from_slice(&U256::from(500u64).to_be_bytes::<32>());
    manual.extend_from_slice(&U256::from(10u64).to_be_bytes::<32>());
    manual.extend_from_slice(&[0u8; 32]); // hooks = address(0)
    assert_eq!(pool_id, keccak256(&manual));

    // StateView extsload slot derivations.
    let state_slot = pool_state_slot(pool_id);
    let liq_slot = pool_liquidity_slot(pool_id);
    assert_eq!(
        U256::from_be_bytes(liq_slot.0),
        U256::from_be_bytes(state_slot.0).wrapping_add(U256::from(3u64))
    );
    assert_ne!(
        pool_tick_info_slot(pool_id, -60),
        pool_tick_info_slot(pool_id, 60)
    );
    assert_ne!(
        pool_tick_bitmap_slot(pool_id, -1),
        pool_tick_bitmap_slot(pool_id, 1)
    );

    // Hook policy enforcement (SPEC-05 §4.10 / P05-04).
    assert_eq!(
        classify_hook_policy(&hookless_key, None, HookBytecodeStatus::Unverified, &[]),
        HookPolicy::Hookless
    );

    // Unverified hook with BEFORE_SWAP_RETURNS_DELTA (bit 3 = 0x0008) MUST be Denied.
    let mut delta_hook_bytes = [0u8; 20];
    delta_hook_bytes[0] = 0xAA;
    delta_hook_bytes[19] = 0x08;
    let delta_hook = Address::new(delta_hook_bytes);
    let flags = HookPermissionFlags::from_address(delta_hook);
    assert!(flags.mutates_swap_delta());
    assert!(flags.intersects(HookPermissionFlags::BEFORE_SWAP_RETURNS_DELTA));

    let denied_key = UniV4PoolKey {
        hooks: AddressBytes::from(delta_hook),
        ..hookless_key
    };
    assert_eq!(
        classify_hook_policy(&denied_key, None, HookBytecodeStatus::Verified, &[]),
        HookPolicy::Denied
    );

    // Verified non-delta hook (BEFORE_SWAP = 0x0080) -> SimulationBounded.
    let mut sim_hook_bytes = [0u8; 20];
    sim_hook_bytes[0] = 0xBB;
    sim_hook_bytes[19] = 0x80;
    let sim_hook = Address::new(sim_hook_bytes);
    let sim_key = UniV4PoolKey {
        hooks: AddressBytes::from(sim_hook),
        fee: DYNAMIC_FEE_FLAG,
        ..hookless_key
    };
    assert_eq!(
        classify_hook_policy(&sim_key, None, HookBytecodeStatus::Verified, &[]),
        HookPolicy::SimulationBounded
    );
    // Unverified non-delta hook still fails closed -> Denied!
    assert_eq!(
        classify_hook_policy(&sim_key, None, HookBytecodeStatus::Unverified, &[]),
        HookPolicy::Denied
    );

    // Allowlisted deterministic hook matches codehash -> AllowlistedDeterministic(7).
    let allow_hash = B256::repeat_byte(0x42);
    let allowlist = [AllowlistedHookEntry {
        hook_id: 7,
        hooks: delta_hook,
        codehash: allow_hash,
    }];
    assert_eq!(
        classify_hook_policy(
            &denied_key,
            Some(allow_hash),
            HookBytecodeStatus::Verified,
            &allowlist
        ),
        HookPolicy::AllowlistedDeterministic(7)
    );

    // Quoting Denied vs SimulationBounded vs Hookless.
    let ticks = [-100i32, 100];
    let liq_net = [1_000_000_000_000_000_000i128, -1_000_000_000_000_000_000];
    let clmm = ClmmPoolView {
        sqrt_price_x96: get_sqrt_ratio_at_tick(0).unwrap(),
        tick: 0,
        liquidity: 1_000_000_000_000_000_000u128,
        fee_ppm: 500,
        tick_spacing: 10,
        ticks: &ticks,
        liquidity_net: &liq_net,
    };
    let dx = U256::from(1_000_000_000_000_000u64);
    assert!(
        quote_univ4_exact_in(
            &hookless_key,
            HookPolicy::Hookless,
            &clmm,
            SwapDirection::ZeroForOne,
            dx
        )
        .is_ok()
    );
    assert!(matches!(
        quote_univ4_exact_in(
            &denied_key,
            HookPolicy::Denied,
            &clmm,
            SwapDirection::ZeroForOne,
            dx
        ),
        Err(ProtocolError::HookDenied { .. })
    ));
    assert!(matches!(
        quote_univ4_exact_in(
            &sim_key,
            HookPolicy::SimulationBounded,
            &clmm,
            SwapDirection::ZeroForOne,
            dx
        ),
        Err(ProtocolError::HookRequiresSimulation { .. })
    ));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive Curve NG, Balancer, Pendle, and ERC-4626 exact math checks"
)]
fn curve_ng_balancer_pendle_and_erc4626_exact_math_checks() {
    // 1. Curve StableSwap-NG ramped A, dynamic fee, and 3-coin invariant conservation.
    assert_eq!(
        ramped_a(10_000, 20_000, 100, 200, 150),
        U256::from(15_000u64)
    );
    let bal_fee = dynamic_fee(
        U256::from(1000u64) * WAD,
        U256::from(1000u64) * WAD,
        4_000_000,
        20_000_000_000,
    )
    .unwrap();
    let offpeg_fee = dynamic_fee(
        U256::from(100u64) * WAD,
        U256::from(1900u64) * WAD,
        4_000_000,
        20_000_000_000,
    )
    .unwrap();
    assert!(offpeg_fee > bal_fee);

    let curve_bals = [
        U256::from(5_000_000u64) * WAD,
        U256::from(5_000_000u64) * WAD,
        U256::from(5_000_000u64) * WAD,
    ];
    let rates = [WAD, WAD, WAD];
    let d_pre = compute_d(&curve_bals, U256::from(20_000u64)).unwrap();
    let curve_view = CurveNgPoolView {
        balances: &curve_bals,
        stored_rates: &rates,
        initial_a: 20_000,
        future_a: 20_000,
        initial_a_time: 0,
        future_a_time: 0,
        fee: 4_000_000, // 4 bps
        offpeg_fee_multiplier: 20_000_000_000,
        admin_fee: 0,
        now_timestamp: 1_750_000_000,
    };
    let cq = quote_curve_ng_exchange(&curve_view, 0, 1, U256::from(100_000u64) * WAD).unwrap();
    assert!(cq.amount_out > U256::from(99_800u64) * WAD);
    let d_post = compute_d(
        &[cq.new_balance_in, cq.new_balance_out, curve_bals[2]],
        U256::from(20_000u64),
    )
    .unwrap();
    assert!(d_post >= d_pre);

    // 2. Pure-integer ln/exp/pow accuracy & Balancer 50/50 conservative rounding vs UniV2.
    let half = WAD / U256::from(2u64);
    let ln_half = ln_wad(half).unwrap();
    let exp_ln_half = exp_wad(ln_half, Rounding::Down).unwrap();
    assert!(exp_ln_half.abs_diff(half) <= U256::from(10u64));
    assert!(pow_wad_down(half, half).unwrap() <= pow_wad_up(half, half).unwrap());

    let b_in = U256::from(1_000_000u64) * WAD;
    let b_out = U256::from(1_000_000u64) * WAD;
    let dx = U256::from(10_000u64) * WAD;
    let bal_q = quote_weighted_exact_in(
        WeightedSwapParams {
            balance_in: b_in,
            weight_in: half,
            scale_in: WAD,
            balance_out: b_out,
            weight_out: half,
            scale_out: WAD,
            swap_fee_wad: 3_000_000_000_000_000, // 0.30%
        },
        dx,
    )
    .unwrap();
    let v2_q = quote_exact_in_bps(b_in, b_out, dx, 30).unwrap();
    // 50/50 Balancer weighted swap MUST conservatively bound <= UniV2 exact output and stay within 1 bps!
    assert!(bal_q.amount_out <= v2_q.amount_out);
    assert!(v2_q.amount_out - bal_q.amount_out < U256::from(100_000_000_000_000u64));

    // Balancer MAX_IN_RATIO (30%) enforced.
    assert!(matches!(
        quote_weighted_exact_in(
            WeightedSwapParams {
                balance_in: b_in,
                weight_in: half,
                scale_in: WAD,
                balance_out: b_out,
                weight_out: half,
                scale_out: WAD,
                swap_fee_wad: 0,
            },
            U256::from(400_000u64) * WAD,
        ),
        Err(ProtocolError::InsufficientLiquidity { .. })
    ));

    // 3. Pendle v4 logit AMM pre-maturity, roundtrip loss, implied APY, and post-maturity guard.
    let now = 1_750_000_000u64;
    let expiry = now + (IMPLIED_RATE_TIME / 2); // 6 months to maturity
    let p_state = PendleMarketState {
        total_pt: 1_000_000_000_000_000_000_000_000i128, // 1M PT
        total_sy: 1_000_000_000_000_000_000_000_000i128, // 1M SY
        total_lp: 1_000_000_000_000_000_000_000_000i128,
        expiry,
        scalar_root: 50_000_000_000_000_000_000i128, // 50e18
        initial_anchor: 1_050_000_000_000_000_000i128,
        ln_fee_rate_root: 10_000_000_000_000_000u64, // ~1% annual fee root
        last_ln_implied_rate: 100_000_000_000_000_000u64, // ~10.5% APY
        py_index_stored: WAD,
    };
    let apy_bps = implied_apy_bps(p_state.last_ln_implied_rate).unwrap();
    assert!((1_050..=1_055).contains(&apy_bps));

    let sy_in = U256::from(1_000u64) * WAD;
    let buy_pt = quote_pendle_exact_in(&p_state, PendleSwapDirection::SyForPt, sy_in, now).unwrap();
    // Before maturity, 1,000 SY buys > 1,000 PT (fixed yield discount!).
    assert!(buy_pt.amount_out > sy_in);
    // Selling that PT right back to the post-trade market MUST yield strictly less SY than `sy_in`!
    let sell_back = quote_pendle_exact_in(
        &buy_pt.post_state,
        PendleSwapDirection::PtForSy,
        buy_pt.amount_out,
        now,
    )
    .unwrap();
    assert!(sell_back.amount_out < sy_in);
    // Post-maturity swaps halt cleanly; PT redeems at 1 / py_index_stored.
    assert!(matches!(
        quote_pendle_exact_in(&p_state, PendleSwapDirection::PtForSy, sy_in, expiry),
        Err(ProtocolError::MarketExpired { .. })
    ));
    let py_idx = U256::from(1_250_000_000_000_000_000u128); // 1.25 SY rate
    assert_eq!(
        quote_pendle_post_maturity_redeem(U256::from(1_000u64) * WAD, py_idx).unwrap(),
        U256::from(800u64) * WAD
    );

    // 4. ERC-4626 pause state, capacity cap, and round-trip safety.
    let vault = Erc4626EdgeState {
        total_assets: U256::from(1_200_000u64) * WAD,
        total_supply: U256::from(1_000_000u64) * WAD,
        max_deposit: U256::from(50_000u64) * WAD,
        max_redeem: U256::from(50_000u64) * WAD,
        entry_fee_bps: 10,
        exit_fee_bps: 20,
        pause_state: VaultPauseState::Active,
    };
    let dep =
        quote_erc4626_edge(&vault, VaultDirection::Deposit, U256::from(10_000u64) * WAD).unwrap();
    let red = quote_erc4626_edge(&dep.post_state, VaultDirection::Redeem, dep.amount_out).unwrap();
    assert!(red.amount_out < U256::from(10_000u64) * WAD);
    assert!(matches!(
        quote_erc4626_edge(&vault, VaultDirection::Deposit, U256::from(60_000u64) * WAD),
        Err(ProtocolError::CapacityCapExceeded { .. })
    ));
    let paused = Erc4626EdgeState {
        pause_state: VaultPauseState::RedemptionsPaused,
        ..vault
    };
    assert!(matches!(
        quote_erc4626_edge(&paused, VaultDirection::Redeem, WAD),
        Err(ProtocolError::PoolPaused { .. })
    ));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end PoolSnapshot and PoolOverlay replay covering all 9 pool families"
)]
fn pool_snapshot_and_overlay_replay_all_9_families_without_double_quoting() {
    // Tokens: 0=WETH, 1=USDC, 2=DAI, 3=PT, 4=SY, 5=vShare
    let tokens: Vec<TokenMeta> = (0u8..6)
        .map(|i| TokenMeta {
            address: AddressBytes::from(Address::repeat_byte(0x10 + i)),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: if i == 5 {
                CustodyKind::VaultShare
            } else {
                CustodyKind::FungibleErc20
            },
            base_price_hint_e18: 1_000_000_000_000_000_000,
        })
        .collect();

    let t0 = TokenId(0);
    let t1 = TokenId(1);
    let t2 = TokenId(2);
    let t3 = TokenId(3);
    let t4 = TokenId(4);
    let t5 = TokenId(5);

    let active =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let pool_tokens: [&[TokenId]; 9] = [
        &[t0, t1], // 0: UniV2
        &[t1, t2], // 1: AeroV2 Stable
        &[t0, t1], // 2: UniV3
        &[t0, t1], // 3: AeroCl
        &[t0, t1], // 4: UniV4 Hookless
        &[t1, t2], // 5: CurveNg
        &[t0, t1], // 6: Balancer Weighted
        &[t3, t4], // 7: Pendle
        &[t0, t5], // 8: Erc4626
    ];
    let locators = vec![
        PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: active,
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::AeroV2,
            flags: active,
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::UniV3,
            flags: active,
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::AeroCl,
            flags: active,
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::UniV4,
            flags: active,
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::CurveNg,
            flags: active,
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::Balancer,
            flags: active,
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::Pendle,
            flags: active,
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::Erc4626,
            flags: active,
            row_index: 0,
        },
    ];
    let csr = PoolGraphCsr::build(6, &pool_tokens, locators).unwrap();
    let bitmaps = PoolBitmaps::from_csr(&csr);
    let now = 1_750_000_000u64;
    let header = PoolSnapshotHeader {
        chain_id: 8453,
        block_number: 63_456_538,
        block_hash: B256Bytes::from(B256::repeat_byte(0xAA)),
        parent_hash: B256Bytes::from(B256::repeat_byte(0x99)),
        state_root: B256Bytes::from(B256::repeat_byte(0x88)),
        timestamp: now,
    };
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

    // Populate all 9 SoA tables.
    snap.uni_v2.pool_ids.push(PoolId(0));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0xA0)));
    snap.uni_v2.reserve0.push(1_000_000_000_000_000_000_000u128);
    snap.uni_v2.reserve1.push(1_000_000_000_000_000_000_000u128);
    snap.uni_v2.fee_bps.push(30);
    snap.uni_v2.gas_overhead.push(105_000);

    snap.aero_v2.pool_ids.push(PoolId(1));
    snap.aero_v2
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0xA1)));
    snap.aero_v2.curve_kind.push(SolidlyCurveKind::Stable);
    snap.aero_v2
        .reserve0
        .push(U256Bytes::from(U256::from(1_000_000u64) * WAD));
    snap.aero_v2
        .reserve1
        .push(U256Bytes::from(U256::from(1_000_000u64) * WAD));
    snap.aero_v2.dec0_scale.push(U256Bytes::from(WAD));
    snap.aero_v2.dec1_scale.push(U256Bytes::from(WAD));
    snap.aero_v2.fee_ppm.push(200);

    let tick_entries = [
        (-200i32, 1_000_000_000_000_000_000i128),
        (200, -1_000_000_000_000_000_000),
    ];
    let r_v3 = snap.uni_v3.ticks.push_page(&tick_entries).unwrap();
    snap.uni_v3.pool_ids.push(PoolId(2));
    snap.uni_v3
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0xA2)));
    snap.uni_v3
        .sqrt_price_x96
        .push(U256Bytes::from(get_sqrt_ratio_at_tick(0).unwrap()));
    snap.uni_v3.tick.push(0);
    snap.uni_v3.liquidity.push(1_000_000_000_000_000_000u128);
    snap.uni_v3.fee_ppm.push(500);
    snap.uni_v3.tick_spacing.push(10);
    snap.uni_v3.tick_page_range.push(r_v3);

    let r_acl = snap.aero_cl.ticks.push_page(&tick_entries).unwrap();
    snap.aero_cl.pool_ids.push(PoolId(3));
    snap.aero_cl
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0xA3)));
    snap.aero_cl
        .sqrt_price_x96
        .push(U256Bytes::from(get_sqrt_ratio_at_tick(0).unwrap()));
    snap.aero_cl.tick.push(0);
    snap.aero_cl.liquidity.push(1_000_000_000_000_000_000u128);
    snap.aero_cl.fee_ppm.push(500);
    snap.aero_cl.tick_spacing.push(10);
    snap.aero_cl.tick_page_range.push(r_acl);

    let r_v4 = snap.uni_v4.clmm.ticks.push_page(&tick_entries).unwrap();
    snap.uni_v4.pool_keys.push(UniV4PoolKey {
        currency0: AddressBytes::from(Address::repeat_byte(0x10)),
        currency1: AddressBytes::from(Address::repeat_byte(0x11)),
        fee: 500,
        tick_spacing: 10,
        hooks: AddressBytes::from(Address::ZERO),
    });
    snap.uni_v4.hook_policy.push(HookPolicy::Hookless);
    snap.uni_v4.clmm.pool_ids.push(PoolId(4));
    snap.uni_v4
        .clmm
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0xA4)));
    snap.uni_v4
        .clmm
        .sqrt_price_x96
        .push(U256Bytes::from(get_sqrt_ratio_at_tick(0).unwrap()));
    snap.uni_v4.clmm.tick.push(0);
    snap.uni_v4
        .clmm
        .liquidity
        .push(1_000_000_000_000_000_000u128);
    snap.uni_v4.clmm.fee_ppm.push(500);
    snap.uni_v4.clmm.tick_spacing.push(10);
    snap.uni_v4.clmm.tick_page_range.push(r_v4);

    snap.curve_ng.pool_ids.push(PoolId(5));
    snap.curve_ng
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0xA5)));
    snap.curve_ng
        .coin_range
        .push(hpm_pool_state::RangeU32 { start: 0, len: 2 });
    snap.curve_ng
        .balances
        .push(U256Bytes::from(U256::from(1_000_000u64) * WAD));
    snap.curve_ng
        .balances
        .push(U256Bytes::from(U256::from(1_000_000u64) * WAD));
    snap.curve_ng.stored_rates.push(U256Bytes::from(WAD));
    snap.curve_ng.stored_rates.push(U256Bytes::from(WAD));
    snap.curve_ng.initial_a.push(20_000);
    snap.curve_ng.future_a.push(20_000);
    snap.curve_ng.initial_a_time.push(0);
    snap.curve_ng.future_a_time.push(0);
    snap.curve_ng.fee.push(4_000_000);
    snap.curve_ng.offpeg_fee_multiplier.push(10_000_000_000);
    snap.curve_ng.admin_fee.push(0);

    let half = WAD / U256::from(2u64);
    snap.balancer.pool_ids.push(PoolId(6));
    snap.balancer
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0xA6)));
    snap.balancer
        .token_range
        .push(hpm_pool_state::RangeU32 { start: 0, len: 2 });
    snap.balancer
        .balances
        .push(U256Bytes::from(U256::from(1_000_000u64) * WAD));
    snap.balancer
        .balances
        .push(U256Bytes::from(U256::from(1_000_000u64) * WAD));
    snap.balancer.weights_wad.push(U256Bytes::from(half));
    snap.balancer.weights_wad.push(U256Bytes::from(half));
    snap.balancer.scaling_factors.push(U256Bytes::from(WAD));
    snap.balancer.scaling_factors.push(U256Bytes::from(WAD));
    snap.balancer.swap_fee_wad.push(3_000_000_000_000_000);
    snap.balancer.amplification.push(0);

    snap.pendle.pool_ids.push(PoolId(7));
    snap.pendle
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0xA7)));
    snap.pendle
        .total_pt
        .push(1_000_000_000_000_000_000_000_000i128);
    snap.pendle
        .total_sy
        .push(1_000_000_000_000_000_000_000_000i128);
    snap.pendle
        .total_lp
        .push(1_000_000_000_000_000_000_000_000i128);
    snap.pendle.expiry.push(now + IMPLIED_RATE_TIME / 2);
    snap.pendle.scalar_root.push(50_000_000_000_000_000_000i128);
    snap.pendle
        .initial_anchor
        .push(1_050_000_000_000_000_000i128);
    snap.pendle.ln_fee_rate_root.push(10_000_000_000_000_000);
    snap.pendle
        .last_ln_implied_rate
        .push(100_000_000_000_000_000);
    snap.pendle.py_index_stored.push(U256Bytes::from(WAD));
    snap.pendle.py_index_last_updated.push(now);

    snap.erc4626.pool_ids.push(PoolId(8));
    snap.erc4626
        .vault_addresses
        .push(AddressBytes::from(Address::repeat_byte(0xA8)));
    snap.erc4626.asset_token.push(t0);
    snap.erc4626.share_token.push(t5);
    snap.erc4626
        .total_assets
        .push(U256Bytes::from(U256::from(1_200_000u64) * WAD));
    snap.erc4626
        .total_supply
        .push(U256Bytes::from(U256::from(1_000_000u64) * WAD));
    snap.erc4626
        .max_deposit
        .push(U256Bytes::from(U256::from(100_000u64) * WAD));
    snap.erc4626
        .max_redeem
        .push(U256Bytes::from(U256::from(100_000u64) * WAD));
    snap.erc4626.entry_fee_bps.push(0);
    snap.erc4626.exit_fee_bps.push(0);
    snap.erc4626.pause_state.push(VaultPauseState::Active);

    snap.validate_invariants()
        .expect("9-family PoolSnapshot invariants valid");

    // Quote every single one of the 9 pool families via `quote_pool_swap`.
    let small = U256::from(1_000_000_000_000_000u64);
    for (pid, a, b) in [
        (PoolId(0), t0, t1),
        (PoolId(1), t1, t2),
        (PoolId(2), t0, t1),
        (PoolId(3), t0, t1),
        (PoolId(4), t0, t1),
        (PoolId(5), t1, t2),
        (PoolId(6), t0, t1),
        (PoolId(7), t4, t3),
        (PoolId(8), t0, t5),
    ] {
        let q = quote_pool_swap(&snap, pid, a, b, small).unwrap();
        assert!(
            q.amount_out > U256::ZERO,
            "pool {pid:?} returned zero output"
        );
    }

    // Prove PoolOverlay sequential replay prevents shared-pool double-quoting (Failure Case #5)!
    let chunk = U256::from(50u64) * WAD;
    let mut overlay = PoolOverlay::new(&snap);
    let leg1 = overlay.apply_swap(PoolId(0), t0, t1, chunk).unwrap();
    let leg2 = overlay.apply_swap(PoolId(0), t0, t1, chunk).unwrap();
    assert_eq!(overlay.touched_pool_count(), 1);
    assert!(
        leg2.amount_out < leg1.amount_out,
        "second leg on shared pool MUST see depleted post-leg1 reserves"
    );

    // Compare PoolOverlay against direct `apply_pool_swap(&mut snap)` — must match to the wei!
    let mut snap_mut = snap.clone();
    let mut_leg1 = apply_pool_swap(&mut snap_mut, PoolId(0), t0, t1, chunk).unwrap();
    let mut_leg2 = apply_pool_swap(&mut snap_mut, PoolId(0), t0, t1, chunk).unwrap();
    assert_eq!(leg1.amount_out, mut_leg1.amount_out);
    assert_eq!(leg2.amount_out, mut_leg2.amount_out);

    // Resetting overlay restores base snapshot quotes cleanly.
    overlay.reset();
    assert_eq!(overlay.touched_pool_count(), 0);
    assert_eq!(
        overlay
            .quote_swap(PoolId(0), t0, t1, chunk)
            .unwrap()
            .amount_out,
        leg1.amount_out
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "sequential CLMM exact-boundary tick-crossing regression test across ZeroForOne, OneForZero, and PoolOverlay"
)]
fn clmm_exact_boundary_crosses_tick_and_sequential_overlay_matches() {
    let ticks = [-200i32, -100, 100, 200];
    let liq_net = [
        500_000_000_000_000_000i128,
        500_000_000_000_000_000,
        -500_000_000_000_000_000,
        -500_000_000_000_000_000,
    ];
    let fee_ppm = 500u32;
    let fee_comp = U256::from(1_000_000u32 - fee_ppm);
    let sqrt_0 = get_sqrt_ratio_at_tick(0).unwrap();
    let sqrt_neg_100 = get_sqrt_ratio_at_tick(-100).unwrap();
    let sqrt_pos_100 = get_sqrt_ratio_at_tick(100).unwrap();
    let sqrt_neg_200 = get_sqrt_ratio_at_tick(-200).unwrap();
    let initial_liq = 1_000_000_000_000_000_000u128;

    let view = ClmmPoolView {
        sqrt_price_x96: sqrt_0,
        tick: 0,
        liquidity: initial_liq,
        fee_ppm,
        tick_spacing: 10,
        ticks: &ticks,
        liquidity_net: &liq_net,
    };

    // Exact ZeroForOne input landing precisely on initialized tick -100 with amount_remaining == 0.
    let net_in_down = get_amount0_delta(sqrt_neg_100, sqrt_0, initial_liq, Rounding::Up).unwrap();
    let fee_down = mul_div_up(net_in_down, U256::from(fee_ppm), fee_comp).unwrap();
    let exact_to_neg_100 = net_in_down + fee_down;

    let q1 = quote_clmm_exact_in(&view, SwapDirection::ZeroForOne, exact_to_neg_100).unwrap();
    assert_eq!(q1.post_state.sqrt_price_x96, sqrt_neg_100);
    assert_eq!(
        q1.crossed_ticks, 1,
        "must cross initialized tick -100 even when amount_remaining == 0"
    );
    assert_eq!(
        q1.post_state.tick, -101,
        "ZeroForOne exact landing on tick -100 must transition tick to target_tick - 1"
    );
    assert_eq!(
        q1.post_state.liquidity, 500_000_000_000_000_000u128,
        "ZeroForOne exact landing on tick -100 must apply -liq_net to active liquidity"
    );

    // Sequential second ZeroForOne swap starting from post-q1 state must NOT double-cross -100
    // and must match a single combined swap within 2 wei of fee-step rounding.
    let step2_in = exact_to_neg_100 / U256::from(4u64);
    let post_view = ClmmPoolView {
        sqrt_price_x96: q1.post_state.sqrt_price_x96,
        tick: q1.post_state.tick,
        liquidity: q1.post_state.liquidity,
        ..view
    };
    let q2 = quote_clmm_exact_in(&post_view, SwapDirection::ZeroForOne, step2_in).unwrap();
    assert_eq!(q2.crossed_ticks, 0);
    assert_eq!(q2.post_state.liquidity, 500_000_000_000_000_000u128);

    let combined = quote_clmm_exact_in(
        &view,
        SwapDirection::ZeroForOne,
        exact_to_neg_100 + step2_in,
    )
    .unwrap();
    let seq_total_out = q1.amount_out + q2.amount_out;
    let diff = combined.amount_out.abs_diff(seq_total_out);
    assert!(
        diff <= U256::from(2u64),
        "sequential two-swap output {seq_total_out} must match combined swap {0} (diff={diff})",
        combined.amount_out
    );

    // Verify the exact same two-swap boundary transition through PoolOverlay on a PoolSnapshot!
    let t0 = TokenId(0);
    let t1 = TokenId(1);
    let tokens = vec![
        TokenMeta {
            address: AddressBytes::from(Address::repeat_byte(0x10)),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
        TokenMeta {
            address: AddressBytes::from(Address::repeat_byte(0x11)),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
    ];
    let active =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let csr = PoolGraphCsr::build(
        2,
        &[&[t0, t1]],
        vec![PoolLocator {
            protocol_tag: PoolKindTag::UniV3,
            flags: active,
            row_index: 0,
        }],
    )
    .unwrap();
    let bitmaps = PoolBitmaps::from_csr(&csr);
    let mut snap = PoolSnapshot::new(
        PoolSnapshotHeader {
            chain_id: 1,
            block_number: 22_000_000,
            block_hash: B256Bytes::from(B256::repeat_byte(0x77)),
            parent_hash: B256Bytes::from(B256::repeat_byte(0x66)),
            state_root: B256Bytes::from(B256::repeat_byte(0x55)),
            timestamp: 1_750_000_000,
        },
        tokens,
        csr,
        bitmaps,
    );
    let tick_entries = [
        (-200i32, 500_000_000_000_000_000i128),
        (-100, 500_000_000_000_000_000),
        (100, -500_000_000_000_000_000),
        (200, -500_000_000_000_000_000),
    ];
    let tick_range = snap.uni_v3.ticks.push_page(&tick_entries).unwrap();
    snap.uni_v3.pool_ids.push(PoolId(0));
    snap.uni_v3
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0xCC)));
    snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_0));
    snap.uni_v3.tick.push(0);
    snap.uni_v3.liquidity.push(initial_liq);
    snap.uni_v3.fee_ppm.push(fee_ppm);
    snap.uni_v3.tick_spacing.push(10);
    snap.uni_v3.tick_page_range.push(tick_range);

    let mut overlay = PoolOverlay::new(&snap);
    let ov1 = overlay
        .apply_swap(PoolId(0), t0, t1, exact_to_neg_100)
        .unwrap();
    let ov2 = overlay.apply_swap(PoolId(0), t0, t1, step2_in).unwrap();
    assert_eq!(ov1.amount_out, q1.amount_out);
    assert_eq!(ov2.amount_out, q2.amount_out);

    // Symmetric OneForZero exact landing on tick +100.
    let net_in_up = get_amount1_delta(sqrt_0, sqrt_pos_100, initial_liq, Rounding::Up).unwrap();
    let fee_up = mul_div_up(net_in_up, U256::from(fee_ppm), fee_comp).unwrap();
    let exact_to_pos_100 = net_in_up + fee_up;
    let qu1 = quote_clmm_exact_in(&view, SwapDirection::OneForZero, exact_to_pos_100).unwrap();
    assert_eq!(qu1.post_state.sqrt_price_x96, sqrt_pos_100);
    assert_eq!(qu1.crossed_ticks, 1);
    assert_eq!(qu1.post_state.tick, 100);
    assert_eq!(qu1.post_state.liquidity, 500_000_000_000_000_000u128);

    // Exact landing on outermost hydrated boundary tick (-200) must succeed without
    // TickWindowExhausted, update liquidity to 0, and reject a follow-up ZeroForOne swap!
    let net_in_leg2 = get_amount0_delta(
        sqrt_neg_200,
        sqrt_neg_100,
        500_000_000_000_000_000u128,
        Rounding::Up,
    )
    .unwrap();
    let fee_leg2 = mul_div_up(net_in_leg2, U256::from(fee_ppm), fee_comp).unwrap();
    let exact_to_outer = net_in_leg2 + fee_leg2;
    let q_outer =
        quote_clmm_exact_in(&post_view, SwapDirection::ZeroForOne, exact_to_outer).unwrap();
    assert_eq!(q_outer.post_state.sqrt_price_x96, sqrt_neg_200);
    assert_eq!(q_outer.post_state.tick, -201);
    assert_eq!(q_outer.post_state.liquidity, 0);
    assert_eq!(q_outer.crossed_ticks, 1);

    let outer_post_view = ClmmPoolView {
        sqrt_price_x96: q_outer.post_state.sqrt_price_x96,
        tick: q_outer.post_state.tick,
        liquidity: q_outer.post_state.liquidity,
        ..view
    };
    assert!(matches!(
        quote_clmm_exact_in(
            &outer_post_view,
            SwapDirection::ZeroForOne,
            U256::from(1u64)
        ),
        Err(ProtocolError::TickWindowExhausted {
            boundary_tick: -200,
            ..
        })
    ));
}

#[test]
fn erc4626_and_makina_drained_insolvent_and_donated_vault_edge_cases() {
    let thousand = U256::from(1_000u64) * WAD;
    let hundred = U256::from(100u64) * WAD;

    // 1. Drained / insolvent vault (total_assets == 0 && total_supply > 0):
    // convert_to_assets MUST return 0 (NEVER 1:1 shares!), and convert_to_shares MUST fail closed.
    assert_eq!(
        convert_to_assets(hundred, U256::ZERO, thousand, Rounding::Down).unwrap(),
        U256::ZERO
    );
    assert_eq!(
        convert_to_assets(hundred, U256::ZERO, thousand, Rounding::Up).unwrap(),
        U256::ZERO
    );
    assert!(matches!(
        convert_to_shares(hundred, U256::ZERO, thousand, Rounding::Down),
        Err(ProtocolError::InsufficientLiquidity { .. })
    ));

    let drained = Erc4626EdgeState {
        total_assets: U256::ZERO,
        total_supply: thousand,
        max_deposit: U256::MAX,
        max_redeem: thousand,
        entry_fee_bps: 0,
        exit_fee_bps: 0,
        pause_state: VaultPauseState::Active,
    };
    assert!(matches!(
        quote_erc4626_edge(&drained, VaultDirection::Deposit, WAD),
        Err(ProtocolError::InsufficientLiquidity { .. })
    ));
    let drained_redeem = quote_erc4626_edge(&drained, VaultDirection::Redeem, hundred).unwrap();
    assert_eq!(drained_redeem.amount_out, U256::ZERO);
    assert_eq!(drained_redeem.post_state.total_supply, thousand - hundred);

    // 2. Donated / inflation-attacked empty vault (total_assets > 0 && total_supply == 0):
    // OZ +1 virtual offset prevents optimistic 1:1 deposit shares and returns 0 on convert_to_assets.
    assert_eq!(
        convert_to_shares(WAD, thousand, U256::ZERO, Rounding::Down).unwrap(),
        U256::ZERO
    );
    assert_eq!(
        convert_to_assets(WAD, thousand, U256::ZERO, Rounding::Down).unwrap(),
        U256::ZERO
    );

    // 3. Fresh bootstrap empty vault (total_assets == 0 && total_supply == 0): exact 1:1.
    assert_eq!(
        convert_to_shares(WAD, U256::ZERO, U256::ZERO, Rounding::Down).unwrap(),
        WAD
    );
    assert_eq!(
        convert_to_assets(WAD, U256::ZERO, U256::ZERO, Rounding::Down).unwrap(),
        WAD
    );

    // 4. Makina Machine insolvent guard parity.
    let insolvent_machine = MakinaMachineState {
        last_total_aum: U256::ZERO,
        total_share_supply: thousand,
        share_limit: U256::ZERO,
        max_share_price_change_bps: 0,
    };
    assert!(matches!(
        insolvent_machine.convert_to_shares(WAD),
        Err(ProtocolError::InsufficientLiquidity { .. })
    ));
    assert_eq!(
        insolvent_machine.convert_to_assets(hundred).unwrap(),
        U256::ZERO
    );
}

#[test]
fn curve_ng_rejects_zero_amp_and_out_of_bounds_fees() {
    let bals = [
        U256::from(1_000_000u64) * WAD,
        U256::from(1_000_000u64) * WAD,
    ];
    let rates = [WAD, WAD];
    let fee_denom_u64 = u64::try_from(FEE_DENOM).unwrap();

    // compute_d rejects amp_precise == 0 and Ann < A_PRECISION.
    assert!(matches!(
        compute_d(&bals, U256::ZERO),
        Err(ProtocolError::InvalidParameters(_))
    ));
    assert!(matches!(
        compute_d(&bals, U256::from(10u64)),
        Err(ProtocolError::InvalidParameters(_))
    ));

    // dynamic_fee rejects base_fee >= FEE_DENOM.
    assert!(matches!(
        dynamic_fee(WAD, WAD, fee_denom_u64, 20_000_000_000),
        Err(ProtocolError::InvalidParameters(_))
    ));

    // quote_curve_ng_exchange rejects fee >= FEE_DENOM, admin_fee >= FEE_DENOM, and amp == 0.
    let base_view = CurveNgPoolView {
        balances: &bals,
        stored_rates: &rates,
        initial_a: 20_000,
        future_a: 20_000,
        initial_a_time: 0,
        future_a_time: 0,
        fee: 4_000_000,
        offpeg_fee_multiplier: 20_000_000_000,
        admin_fee: 5_000_000_000,
        now_timestamp: 1_750_000_000,
    };

    let bad_fee_eq = CurveNgPoolView {
        fee: fee_denom_u64,
        ..base_view
    };
    assert!(matches!(
        quote_curve_ng_exchange(&bad_fee_eq, 0, 1, WAD),
        Err(ProtocolError::InvalidParameters(_))
    ));

    let bad_fee_gt = CurveNgPoolView {
        fee: fee_denom_u64 + 1,
        ..base_view
    };
    assert!(matches!(
        quote_curve_ng_exchange(&bad_fee_gt, 0, 1, WAD),
        Err(ProtocolError::InvalidParameters(_))
    ));

    let bad_admin_fee = CurveNgPoolView {
        admin_fee: fee_denom_u64,
        ..base_view
    };
    assert!(matches!(
        quote_curve_ng_exchange(&bad_admin_fee, 0, 1, WAD),
        Err(ProtocolError::InvalidParameters(_))
    ));

    let zero_amp = CurveNgPoolView {
        initial_a: 0,
        future_a: 0,
        ..base_view
    };
    assert!(matches!(
        quote_curve_ng_exchange(&zero_amp, 0, 1, WAD),
        Err(ProtocolError::InvalidParameters(_))
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn prop_univ2_monotonic_and_invariant_preserving(
        r_in in 1_000_000u128..10_000_000_000_000_000_000u128,
        r_out in 1_000_000u128..10_000_000_000_000_000_000u128,
        dx1 in 1u128..1_000_000_000_000u128,
        delta in 1u128..1_000_000_000_000u128,
        fee_bps in 0u16..500u16,
    ) {
        let q1 = quote_exact_in_bps(U256::from(r_in), U256::from(r_out), U256::from(dx1), fee_bps).unwrap();
        let q2 = quote_exact_in_bps(U256::from(r_in), U256::from(r_out), U256::from(dx1 + delta), fee_bps).unwrap();
        assert!(q2.amount_out >= q1.amount_out, "UniV2 output must be monotonic in amount_in");
        assert!(q1.new_reserve_in * q1.new_reserve_out >= U256::from(r_in) * U256::from(r_out));
    }

    #[test]
    fn prop_solidly_stable_monotonic_and_k_preserving(
        r0_units in 10_000u64..10_000_000u64,
        r1_units in 10_000u64..10_000_000u64,
        dx1_units in 1u64..1_000u64,
        delta_units in 1u64..1_000u64,
        fee_ppm in 0u32..5_000u32,
    ) {
        let r0 = U256::from(r0_units) * WAD;
        let r1 = U256::from(r1_units) * WAD;
        let dx1 = U256::from(dx1_units) * WAD;
        let dx2 = U256::from(dx1_units + delta_units) * WAD;
        let q1 = quote_stable_exact_in(r0, r1, WAD, WAD, dx1, fee_ppm).unwrap();
        let q2 = quote_stable_exact_in(r0, r1, WAD, WAD, dx2, fee_ppm).unwrap();
        assert!(q2.amount_out >= q1.amount_out, "Solidly stable output must be monotonic");
        let k_pre = stable_k_wad(r0, r1).unwrap();
        let k_post = stable_k_wad(q1.new_reserve_in, q1.new_reserve_out).unwrap();
        assert!(k_post >= k_pre, "Solidly stable invariant k must never decrease");
    }

    #[test]
    fn prop_clmm_tick_math_exact_roundtrip(tick in MIN_TICK..=MAX_TICK) {
        let ratio = get_sqrt_ratio_at_tick(tick).unwrap();
        let recovered = get_tick_at_sqrt_ratio(ratio).unwrap();
        assert_eq!(recovered, tick);
    }

    #[test]
    fn prop_erc4626_roundtrip_never_favors_trader(
        assets in 1_000_000u128..1_000_000_000_000_000_000u128,
        supply in 1_000_000u128..1_000_000_000_000_000_000u128,
        dx in 1u128..1_000_000u128,
        entry_fee in 0u16..200u16,
        exit_fee in 0u16..200u16,
    ) {
        let state = Erc4626EdgeState {
            total_assets: U256::from(assets),
            total_supply: U256::from(supply),
            max_deposit: U256::MAX,
            max_redeem: U256::MAX,
            entry_fee_bps: entry_fee,
            exit_fee_bps: exit_fee,
            pause_state: VaultPauseState::Active,
        };
        let dep = quote_erc4626_edge(&state, VaultDirection::Deposit, U256::from(dx)).unwrap();
        if !dep.amount_out.is_zero() {
            let red = quote_erc4626_edge(&dep.post_state, VaultDirection::Redeem, dep.amount_out).unwrap();
            assert!(red.amount_out <= U256::from(dx), "ERC-4626 round-trip MUST NOT create free value");
        }
    }

    #[test]
    fn prop_curve_ng_monotonic_and_d_preserving(
        b0_units in 100_000u64..10_000_000u64,
        b1_units in 100_000u64..10_000_000u64,
        dx1_units in 1u64..5_000u64,
        delta_units in 1u64..5_000u64,
        amp in 1_000u64..50_000u64,
    ) {
        let bals = [U256::from(b0_units) * WAD, U256::from(b1_units) * WAD];
        let rates = [WAD, WAD];
        let view = CurveNgPoolView {
            balances: &bals,
            stored_rates: &rates,
            initial_a: amp,
            future_a: amp,
            initial_a_time: 0,
            future_a_time: 0,
            fee: 4_000_000,
            offpeg_fee_multiplier: 20_000_000_000,
            admin_fee: 0,
            now_timestamp: 1_750_000_000,
        };
        let d_pre = compute_d(&bals, U256::from(amp)).unwrap();
        let q1 = quote_curve_ng_exchange(&view, 0, 1, U256::from(dx1_units) * WAD).unwrap();
        let q2 = quote_curve_ng_exchange(&view, 0, 1, U256::from(dx1_units + delta_units) * WAD).unwrap();
        assert!(q2.amount_out >= q1.amount_out, "Curve StableSwap-NG output must be monotonic");
        let d_post = compute_d(&[q1.new_balance_in, q1.new_balance_out], U256::from(amp)).unwrap();
        assert!(d_post >= d_pre, "Curve invariant D must never decrease");
    }

    #[test]
    fn prop_balancer_50_50_conservative_vs_univ2_and_monotonic(
        r_in_units in 100_000u64..10_000_000u64,
        r_out_units in 100_000u64..10_000_000u64,
        dx1_units in 1u64..5_000u64,
        delta_units in 1u64..5_000u64,
    ) {
        let half = WAD / U256::from(2u64);
        let b_in = U256::from(r_in_units) * WAD;
        let b_out = U256::from(r_out_units) * WAD;
        let params = WeightedSwapParams {
            balance_in: b_in,
            weight_in: half,
            scale_in: WAD,
            balance_out: b_out,
            weight_out: half,
            scale_out: WAD,
            swap_fee_wad: 3_000_000_000_000_000,
        };
        let q1 = quote_weighted_exact_in(params, U256::from(dx1_units) * WAD).unwrap();
        let q2 = quote_weighted_exact_in(params, U256::from(dx1_units + delta_units) * WAD).unwrap();
        let v2 = quote_exact_in_bps(b_in, b_out, U256::from(dx1_units) * WAD, 30).unwrap();
        assert!(q2.amount_out >= q1.amount_out, "Balancer weighted output must be monotonic");
        assert!(q1.amount_out <= v2.amount_out, "Balancer 50/50 conservative rounding must never exceed exact UniV2");
    }

    #[test]
    fn prop_clmm_swap_monotonic_within_hydrated_window(
        dx1 in 1_000u64..10_000_000_000_000u64,
        delta in 1_000u64..10_000_000_000_000u64,
        fee_ppm in 100u32..10_000u32,
    ) {
        let ticks = [-500i32, -100, 100, 500];
        let liq_net = [500_000_000_000_000_000i128, 500_000_000_000_000_000, -500_000_000_000_000_000, -500_000_000_000_000_000];
        let view = ClmmPoolView {
            sqrt_price_x96: get_sqrt_ratio_at_tick(0).unwrap(),
            tick: 0,
            liquidity: 1_000_000_000_000_000_000u128,
            fee_ppm,
            tick_spacing: 10,
            ticks: &ticks,
            liquidity_net: &liq_net,
        };
        let q1 = quote_clmm_exact_in(&view, SwapDirection::ZeroForOne, U256::from(dx1)).unwrap();
        let q2 = quote_clmm_exact_in(&view, SwapDirection::ZeroForOne, U256::from(dx1 + delta)).unwrap();
        assert!(q2.amount_out >= q1.amount_out, "CLMM output must be monotonic in amount_in");
        assert!(q2.post_state.sqrt_price_x96 <= q1.post_state.sqrt_price_x96);
    }
}
