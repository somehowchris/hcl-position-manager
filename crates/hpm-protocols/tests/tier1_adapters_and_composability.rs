//! Deep Tier-1 protocol adapter tests (all 11 mandatory protocols + remaining Top-50 archetypes),
//! Beefy CLM -> Pendle SY composability (`E3023` / `E3020`), lending health, yield tokenization,
//! and Makina Machine/SecurityModule/dialect accounting.

use std::path::PathBuf;

use alloy_primitives::{Address, U256};
use hpm_domain::{
    AssetId, Chain, DiagCode, Health, MakinaDialect, ProtocolId, ReceiptStandard, ValuationOutcome,
    YieldComponentKind,
};
use hpm_protocols::math::fixed::{RAY, WAD};
use hpm_protocols::math::pendle::{IMPLIED_RATE_TIME, PendleMarketState};
use hpm_protocols::{
    AaveV4SpokeContext, ActionRequest, BeefyClmVaultState, CooldownStatus, GaugeStakingStatus,
    LendingOp, MakinaMachineState, MakinaSecurityModuleState, MaturityPhase, MorphoMarketState,
    ProtocolAdapter, ProtocolError, ProtocolVerb, RawPositionState, SolidlyPoolFlavor,
    SpectraPrincipalState, aave_atoken_balance, aave_variable_debt_balance,
    check_compound_error_code, compute_pendle_approx_params, ensure_min_health_bps,
    evaluate_beefy_v7_shares, lst_shares_to_underlying, lst_valuation_outcome, lt_adjusted_health,
    makina_dialect_metadata, makina_msb_bitmap_bit, maturity_phase, max_additional_borrow_base,
    moonwell_mtokens_to_underlying, moonwell_underlying_to_mtokens, pendle_py_minted_from_sy,
    pendle_sy_redeemed_from_py, spectra_ibt_to_principal, spectra_post_maturity_redeem_for_ibt,
    spectra_yt_accrued_yield_ibt, underlying_to_lst_shares, validate_beefy_clm_to_pendle_sy,
    validate_moonwell_liquidity, validate_position_composition, validate_weth_deposit_gas_reserve,
};
use hpm_registry::ContractRegistry;

#[expect(
    clippy::unwrap_used,
    reason = "integration test registry fixture loader"
)]
fn load_registry() -> ContractRegistry {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let contracts_dir = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .unwrap()
        .join("contracts");
    ContractRegistry::load_from_dir(&contracts_dir).unwrap()
}

#[test]
fn weth9_gas_reserve_guard_and_actions() {
    let reg = load_registry();
    let eth_bal = U256::from(2u64) * WAD;
    let reserve = WAD / U256::from(10u64); // 0.1 ETH gas reserve
    assert_eq!(
        validate_weth_deposit_gas_reserve(eth_bal, U256::from(1u64) * WAD, reserve).unwrap(),
        U256::from(1u64) * WAD
    );
    assert!(matches!(
        validate_weth_deposit_gas_reserve(
            eth_bal,
            U256::from(1_950_000_000_000_000_000u128),
            reserve
        ),
        Err(ProtocolError::GasReserveBreach { .. })
    ));

    let weth_addr = Address::repeat_byte(0xC0);
    let wrap = ProtocolAdapter::Weth
        .build_action(
            &ActionRequest::WethWrap {
                chain: Chain::EthereumMainnet,
                weth: weth_addr,
                amount_wei: WAD,
            },
            &reg,
        )
        .unwrap();
    assert_eq!(wrap.steps.len(), 1);
    let first_step = wrap.steps.first().unwrap();
    assert_eq!(first_step.value_wei, WAD);
    assert_eq!(first_step.calldata.as_ref(), &[0xd0, 0xe3, 0x0d, 0xb0]);
    assert_eq!(wrap.output_receipt_standard, ReceiptStandard::Erc20Fungible);
}

#[test]
fn beefy_clm_bridges_slipstream_nft_to_pendle_sy_while_raw_nft_fails_e3023() {
    let base_clm_share = AssetId::erc20(Chain::Base, Address::repeat_byte(0x55));
    let base_weth = AssetId::erc20(Chain::Base, Address::repeat_byte(0x42));
    let eth_weth = AssetId::erc20(Chain::EthereumMainnet, Address::repeat_byte(0xC0));

    // P05-03: Raw Aerodrome Slipstream ERC-721 NFT -> Pendle SY ERC-20 slot MUST fail with E3023!
    let nft_err = validate_position_composition(
        ProtocolAdapter::AerodromeSlipstream,
        base_clm_share,
        base_clm_share,
        ReceiptStandard::Erc20Fungible,
    )
    .unwrap_err();
    assert!(matches!(
        nft_err,
        ProtocolError::IncompatibleReceiptStandard {
            code: DiagCode::E3023,
            expected: ReceiptStandard::Erc20Fungible,
            actual: ReceiptStandard::Erc721Nft,
            ..
        }
    ));

    // P05-03: Cross-chain Base WETH -> Mainnet WETH slot MUST fail with E3020!
    let chain_err = validate_position_composition(
        ProtocolAdapter::Weth,
        base_weth,
        eth_weth,
        ReceiptStandard::Erc20Fungible,
    )
    .unwrap_err();
    assert!(matches!(
        chain_err,
        ProtocolError::AssetMismatch {
            code: DiagCode::E3020,
            ..
        }
    ));

    // Fungible Aerodrome v2 LP -> Pendle SY passes cleanly.
    assert!(
        validate_position_composition(
            ProtocolAdapter::AerodromeV2,
            base_clm_share,
            base_clm_share,
            ReceiptStandard::Erc20Fungible,
        )
        .is_ok()
    );

    // Beefy CLM ERC-20 wrapper (`mooCow`) bridging Slipstream -> Pendle SY PASSES cleanly!
    assert!(validate_beefy_clm_to_pendle_sy(base_clm_share, base_clm_share).is_ok());

    // Verify Beefy CLM dual-asset preview math and Beefy V7 withdrawal-fee deduction.
    let clm_state = BeefyClmVaultState {
        total_amount0: U256::from(100u64) * WAD,
        total_amount1: U256::from(200_000u64) * WAD,
        total_supply: U256::from(1_000u64) * WAD,
    };
    let shares = clm_state
        .preview_deposit_shares(U256::from(10u64) * WAD, U256::from(20_000u64) * WAD)
        .unwrap();
    assert_eq!(shares, U256::from(100u64) * WAD);
    let back = clm_state.preview_withdraw_amounts(shares).unwrap();
    assert_eq!(back.amount0, U256::from(10u64) * WAD);
    assert_eq!(back.amount1, U256::from(20_000u64) * WAD);

    let v7 = evaluate_beefy_v7_shares(
        U256::from(1_000u64) * WAD,
        U256::from(1_250_000_000_000_000_000u128), // PPFS = 1.25
        10,                                        // 0.10% withdrawal fee
    )
    .unwrap();
    assert_eq!(v7.mark_underlying, U256::from(1_250u64) * WAD);
    assert_eq!(v7.withdrawal_fee, U256::from(1_250_000_000_000_000_000u128));
    assert_eq!(
        v7.realizable_underlying,
        v7.mark_underlying - v7.withdrawal_fee
    );
}

#[test]
fn aerodrome_and_velodrome_slipstream_staked_vs_unstaked_fee_toggle() {
    let base_nft = AssetId::erc20(Chain::Base, Address::repeat_byte(0x82));
    let mut raw = RawPositionState {
        chain: Chain::Base,
        custody_root: base_nft,
        principal_base: U256::from(10_000u64) * WAD,
        gross_value_base: U256::from(10_000u64) * WAD,
        uncollected_swap_fees_base: U256::from(250u64) * WAD,
        pending_incentives_base: U256::from(400u64) * WAD,
        debt_base: U256::ZERO,
        liquidation_threshold_bps: 0,
        exit_fee_bps: 0,
        staking_status: GaugeStakingStatus::Unstaked,
        maturity_timestamp: None,
        cooldown_status: CooldownStatus::Liquid,
    };

    // Unstaked: earns swap fees ONLY, ZERO AERO emissions!
    let unstaked = ProtocolAdapter::AerodromeSlipstream
        .decompose_position(&raw, 1_750_000_000)
        .unwrap();
    assert!(
        unstaked
            .components
            .iter()
            .any(|c| c.kind == YieldComponentKind::SwapFees)
    );
    assert!(
        !unstaked
            .components
            .iter()
            .any(|c| c.kind == YieldComponentKind::IncentiveEmissions)
    );

    // Staked in CLGauge: 100% swap fees go to veAERO voters; LP earns AERO emissions ONLY!
    raw.staking_status = GaugeStakingStatus::StakedInGauge;
    let staked = ProtocolAdapter::AerodromeSlipstream
        .decompose_position(&raw, 1_750_000_000)
        .unwrap();
    assert!(
        !staked
            .components
            .iter()
            .any(|c| c.kind == YieldComponentKind::SwapFees)
    );
    assert!(
        staked
            .components
            .iter()
            .any(|c| c.kind == YieldComponentKind::IncentiveEmissions)
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive Aave v2/v3/v4, Moonwell, and Morpho lending math and action tests"
)]
fn aave_v2_v3_v4_moonwell_and_morpho_lending_math_and_actions() {
    let reg = load_registry();

    // Aave scaled index rounding: aToken rounds DOWN, debt rounds UP.
    let liq_idx = RAY + (RAY / U256::from(10u64)); // 1.1 RAY
    assert_eq!(
        aave_atoken_balance(U256::from(1_000u64), liq_idx).unwrap(),
        U256::from(1_100u64)
    );
    assert_eq!(
        aave_variable_debt_balance(U256::from(1u64), RAY + U256::from(1u64)).unwrap(),
        U256::from(2u64) // rounds UP against borrower
    );

    // Health factor & borrow headroom.
    assert_eq!(
        lt_adjusted_health(U256::from(1000u64), U256::ZERO, 8_000).unwrap(),
        Health::NoDebt
    );
    assert!(
        ensure_min_health_bps(U256::from(2_000u64), U256::from(1_000u64), 8_000, 15_000).is_ok()
    ); // HF = 1.6 >= 1.5
    assert!(matches!(
        ensure_min_health_bps(U256::from(1_500u64), U256::from(1_000u64), 8_000, 15_000),
        Err(ProtocolError::HealthFactorBreach { min_bps: 15_000 })
    ));
    let headroom =
        max_additional_borrow_base(U256::from(3_000u64), U256::from(1_000u64), 8_000, 15_000)
            .unwrap();
    // 3000 * 0.8 / 1.5 = 1600 max debt -> 600 headroom
    assert_eq!(headroom, U256::from(600u64));

    // Aave v4 Hub/Spoke caps & dynamic risk premium.
    let spoke_ctx = AaveV4SpokeContext {
        hub: Address::repeat_byte(0x11),
        spoke: Address::repeat_byte(0x22),
        reserve_id: U256::from(1u64),
        spoke_draw_cap: U256::from(500u64) * WAD,
        spoke_drawn_assets: U256::from(450u64) * WAD,
        spoke_add_cap: U256::from(1_000u64) * WAD,
        spoke_added_assets: U256::from(900u64) * WAD,
        hub_base_rate_ray: RAY / U256::from(20u64), // 5%
        user_risk_premium_bps: 2_000,               // +20% risk premium -> 6%
    };
    assert_eq!(spoke_ctx.draw_headroom(), U256::from(50u64) * WAD);
    assert!(spoke_ctx.check_borrow_cap(U256::from(50u64) * WAD).is_ok());
    assert!(matches!(
        spoke_ctx.check_borrow_cap(U256::from(51u64) * WAD),
        Err(ProtocolError::SpokeCapExceeded { .. })
    ));
    let eff_rate = spoke_ctx.effective_borrow_rate_ray().unwrap();
    assert_eq!(eff_rate, (RAY * U256::from(6u64)) / U256::from(100u64));

    // Moonwell Compound-v2 non-zero error code guard & exchange rate.
    assert!(check_compound_error_code(U256::ZERO).is_ok());
    assert!(matches!(
        check_compound_error_code(U256::from(9u64)),
        Err(ProtocolError::CompoundErrorCode { .. })
    ));
    let rate = U256::from(200_000_000_000_000_000u128); // 0.20 underlying per mToken
    assert_eq!(
        moonwell_mtokens_to_underlying(U256::from(500u64) * WAD, rate).unwrap(),
        U256::from(100u64) * WAD
    );
    assert_eq!(
        moonwell_underlying_to_mtokens(U256::from(100u64) * WAD, rate).unwrap(),
        U256::from(500u64) * WAD
    );
    assert!(validate_moonwell_liquidity(U256::ZERO, U256::from(100u64), U256::ZERO).is_ok());
    assert!(matches!(
        validate_moonwell_liquidity(U256::ZERO, U256::ZERO, U256::from(1u64)),
        Err(ProtocolError::HealthFactorBreach { .. })
    ));

    // Morpho Blue isolated LLTV health & conservative share math.
    let morpho = MorphoMarketState {
        total_supply_assets: 1_000_000_000_000,
        total_supply_shares: 1_000_000_000_000_000_000,
        total_borrow_assets: 500_000_000_000,
        total_borrow_shares: 500_000_000_000_000_000,
        lltv_wad: U256::from(860_000_000_000_000_000u128), // 86% LLTV
    };
    let sup = morpho
        .supply_shares_to_assets(U256::from(100_000_000_000_000_000u128))
        .unwrap();
    assert!(sup <= U256::from(100_000_000_000u128));
    let mh = morpho
        .position_health(U256::from(200_000u64), U256::from(100_000_000_000u128))
        .unwrap();
    assert!(mh.is_at_least_bps(15_000));

    // Build action sanity across Aave v3, Aave v4, Moonwell.
    let aave_exp = ProtocolAdapter::AaveV3
        .build_action(
            &ActionRequest::AavePoolAction {
                chain: Chain::Base,
                pool: Address::repeat_byte(0xA2),
                asset: Address::repeat_byte(0x42),
                op: LendingOp::Supply,
                amount: WAD,
                account: Address::repeat_byte(0x11),
            },
            &reg,
        )
        .unwrap();
    assert_eq!(aave_exp.allowances.len(), 1);
    assert_eq!(aave_exp.steps.len(), 1);

    let v4_exp = ProtocolAdapter::AaveV4
        .build_action(
            &ActionRequest::AaveV4SpokeAction {
                chain: Chain::EthereumMainnet,
                spoke: Address::repeat_byte(0x97),
                asset: Address::repeat_byte(0xC0),
                reserve_id: U256::from(0u64),
                op: LendingOp::Borrow,
                amount: WAD,
                account: Address::repeat_byte(0x11),
            },
            &reg,
        )
        .unwrap();
    assert!(v4_exp.allowances.is_empty());

    let mw_claim = ProtocolAdapter::MoonwellCore
        .build_action(
            &ActionRequest::MoonwellCoreAction {
                chain: Chain::Base,
                target: Address::repeat_byte(0xFB),
                underlying: Address::ZERO,
                verb: ProtocolVerb::Claim,
                amount: U256::ZERO,
                account: Address::repeat_byte(0x11),
            },
            &reg,
        )
        .unwrap();
    assert_eq!(mw_claim.steps.len(), 1);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive Pendle, Spectra, Makina, and LST lifecycle accounting test suite"
)]
fn pendle_spectra_makina_and_lst_lifecycle_accounting() {
    let reg = load_registry();
    let now = 1_750_000_000u64;
    let expiry = now + IMPLIED_RATE_TIME / 2;

    // Pendle ApproxParams tight bracket + PY mint/redeem.
    let p_state = PendleMarketState {
        total_pt: 1_000_000_000_000_000_000_000_000i128,
        total_sy: 1_000_000_000_000_000_000_000_000i128,
        total_lp: 1_000_000_000_000_000_000_000_000i128,
        expiry,
        scalar_root: 50_000_000_000_000_000_000i128,
        initial_anchor: 1_050_000_000_000_000_000i128,
        ln_fee_rate_root: 10_000_000_000_000_000u64,
        last_ln_implied_rate: 80_000_000_000_000_000u64,
        py_index_stored: U256::from(1_100_000_000_000_000_000u128),
    };
    let approx =
        compute_pendle_approx_params(&p_state, U256::from(1_000u64) * WAD, now, 200).unwrap();
    assert!(approx.guessMin < approx.guessOffchain);
    assert!(approx.guessOffchain < approx.guessMax);
    assert!(approx.guessMax < U256::MAX);

    let py = pendle_py_minted_from_sy(U256::from(100u64) * WAD, p_state.py_index_stored).unwrap();
    assert_eq!(py, U256::from(110u64) * WAD);
    assert_eq!(
        pendle_sy_redeemed_from_py(py, p_state.py_index_stored).unwrap(),
        U256::from(100u64) * WAD
    );
    assert_eq!(
        maturity_phase(expiry, now),
        MaturityPhase::PreMaturity {
            seconds_remaining: IMPLIED_RATE_TIME / 2
        }
    );
    assert_eq!(maturity_phase(expiry, expiry), MaturityPhase::PostMaturity);

    // Spectra v2 IBT rate, YT accrued yield, and post-maturity guard.
    let spec_state = SpectraPrincipalState {
        maturity: expiry,
        ibt_rate_wad: U256::from(1_100_000_000_000_000_000u128), // 1.10
        user_index_ibt_rate_wad: WAD,                            // 1.00
        yield_fee_bps: 300,                                      // 3% yield fee
    };
    assert_eq!(
        spectra_ibt_to_principal(U256::from(100u64) * WAD, spec_state.ibt_rate_wad).unwrap(),
        U256::from(110u64) * WAD
    );
    assert!(
        spectra_post_maturity_redeem_for_ibt(&spec_state, U256::from(110u64) * WAD, now).is_err()
    );
    assert_eq!(
        spectra_post_maturity_redeem_for_ibt(&spec_state, U256::from(110u64) * WAD, expiry)
            .unwrap(),
        U256::from(100u64) * WAD
    );
    let yt_yield = spectra_yt_accrued_yield_ibt(&spec_state, U256::from(1_100u64) * WAD).unwrap();
    // 1100 * (1/1.0 - 1/1.1) = 100 gross IBT, minus 3% fee = 97 IBT
    assert_eq!(yt_yield, U256::from(97u64) * WAD);

    // Makina dialects, MSB-first bitmap, Machine NAV, and SecurityModule cooldown lockup!
    assert!(!makina_dialect_metadata(MakinaDialect::MediciV1).double_hashed_leaf);
    assert!(makina_dialect_metadata(MakinaDialect::MakinaCoreV2).double_hashed_leaf);
    assert!(makina_dialect_metadata(MakinaDialect::MakinaX).double_hashed_leaf);
    assert_eq!(makina_msb_bitmap_bit(0).unwrap(), 1u128 << 127);
    assert_eq!(makina_msb_bitmap_bit(127).unwrap(), 1u128);
    assert!(makina_msb_bitmap_bit(128).is_err());

    let machine = MakinaMachineState {
        last_total_aum: U256::from(12_000u64) * WAD,
        total_share_supply: U256::from(10_000u64) * WAD,
        share_limit: U256::from(11_000u64) * WAD,
        max_share_price_change_bps: 500,
    };
    assert_eq!(
        machine.share_price_wad().unwrap(),
        U256::from(1_200_000_000_000_000_000u128)
    );
    assert_eq!(
        machine.convert_to_shares(U256::from(600u64) * WAD).unwrap(),
        U256::from(500u64) * WAD
    );
    assert!(matches!(
        machine.convert_to_shares(U256::from(2_400u64) * WAD),
        Err(ProtocolError::CapacityCapExceeded { .. })
    ));

    let sm = MakinaSecurityModuleState {
        staked_shares: U256::from(500u64) * WAD,
        cooldown_shares: U256::from(200u64) * WAD,
        cooldown_unlock_timestamp: now + 86_400,
        max_slashable_bps: 3_000,
    };
    assert_eq!(sm.valuation_outcome(now), ValuationOutcome::Locked);
    assert_eq!(sm.valuation_outcome(now + 86_400), ValuationOutcome::Valued);
    assert_eq!(
        sm.max_slashable_exposure(U256::from(1_000u64) * WAD)
            .unwrap(),
        U256::from(300u64) * WAD
    );

    // Liquid Staking (Lido wstETH + Ethena sUSDe cooldown).
    let wst_rate = U256::from(1_180_000_000_000_000_000u128);
    assert_eq!(
        lst_shares_to_underlying(U256::from(100u64) * WAD, wst_rate).unwrap(),
        U256::from(118u64) * WAD
    );
    assert_eq!(
        underlying_to_lst_shares(U256::from(118u64) * WAD, wst_rate).unwrap(),
        U256::from(100u64) * WAD
    );
    assert_eq!(
        lst_valuation_outcome(
            ProtocolId::Ethena,
            CooldownStatus::LockedUntil {
                unlock_timestamp: now + 7 * 86_400
            },
            now
        ),
        ValuationOutcome::Locked
    );

    // Solidly v2 swap action sanity.
    let aero_swap = ProtocolAdapter::AerodromeV2
        .build_action(
            &ActionRequest::SolidlyV2Swap {
                chain: Chain::Base,
                router: Address::repeat_byte(0xCF),
                factory: Address::repeat_byte(0x42),
                token_in: Address::repeat_byte(0x01),
                token_out: Address::repeat_byte(0x02),
                flavor: SolidlyPoolFlavor::Stable,
                amount_in: WAD,
                min_out: WAD / U256::from(2u64),
                recipient: Address::repeat_byte(0x11),
                deadline: U256::from(now + 600),
            },
            &reg,
        )
        .unwrap();
    assert_eq!(aero_swap.steps.len(), 1);
    assert_eq!(aero_swap.allowances.len(), 1);
}
