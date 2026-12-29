//! Comprehensive unit and end-to-end HCL compiler tests for zero-float `U256` compounding
//! math builtins (`isqrt`, `compound_apy_bps`, `optimal_compound_cadence`, `plan_compound_sweep`),
//! nested `ConstValue::Map` attribute projection, `CompiledProgram.outputs`, typed `--var` input
//! bindings (`quantity`, `bps`, `tick`, `int256`), and `when` action gating (`#448`–`#451`).

use std::collections::BTreeMap;

use alloy_primitives::U256;
use hpm_domain::{DiagCode, Severity};
use hpm_execution_ir::IrOp;
use hpm_hcl::{
    CompileOptions, CompoundMathError, CompoundSweepError, CompoundSweepLeg, CompoundSweepMode,
    ConstValue, MAX_COMPOUNDS_PER_YEAR, compile_str, compound_apy_bps, optimal_compound_cadence,
    plan_compound_sweep, u256_isqrt,
};

const USDC_BASE: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const WETH_BASE: &str = "0x4200000000000000000000000000000000000006";
const OWNER_EOA: &str = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";
const MORPHO_VAULT: &str = "0x1111111111111111111111111111111111111111";
const AAVE_POOL: &str = "0x2222222222222222222222222222222222222222";
const AERO_POOL: &str = "0x3333333333333333333333333333333333333333";
const MOONWELL_VAULT: &str = "0x4444444444444444444444444444444444444444";

type TestResult = Result<(), String>;

macro_rules! ensure {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err(format!($($arg)+));
        }
    };
}

fn u(v: u128) -> U256 {
    U256::from(v)
}

fn usdc(dollars: u128) -> U256 {
    U256::from(dollars) * U256::from(1_000_000u64)
}

fn usdc_cents(cents: u128) -> U256 {
    U256::from(cents) * U256::from(10_000u64)
}

fn assert_no_errors(res: &hpm_hcl::CompileOutcome) -> TestResult {
    let errors: Vec<String> = res
        .diagnostics
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .map(|d| format!("[{}] {}", d.code.as_str(), d.message))
        .collect();
    ensure!(
        errors.is_empty(),
        "expected clean compilation, got errors: {}",
        errors.join("; ")
    );
    Ok(())
}

fn get_output_u256(program: &hpm_hcl::CompiledProgram, name: &str) -> Result<U256, String> {
    let out = program
        .outputs
        .get(name)
        .ok_or_else(|| format!("missing output `{name}`"))?;
    match out.const_value {
        Some(ConstValue::Uint256(val)) => Ok(val),
        Some(ConstValue::Quantity(q)) => Ok(q.raw()),
        Some(ConstValue::Bps(b)) => Ok(U256::from(b.raw())),
        ref other => Err(format!(
            "output `{name}` expected numeric const, got {other:?}"
        )),
    }
}

fn get_output_bool(program: &hpm_hcl::CompiledProgram, name: &str) -> Result<bool, String> {
    let out = program
        .outputs
        .get(name)
        .ok_or_else(|| format!("missing output `{name}`"))?;
    match out.const_value {
        Some(ConstValue::Bool(b)) => Ok(b),
        ref other => Err(format!(
            "output `{name}` expected bool const, got {other:?}"
        )),
    }
}

#[test]
fn isqrt_exact_floor_and_u256_max_no_overflow() -> TestResult {
    let cases: &[(U256, U256)] = &[
        (u(0), u(0)),
        (u(1), u(1)),
        (u(2), u(1)),
        (u(3), u(1)),
        (u(4), u(2)),
        (u(8), u(2)),
        (u(9), u(3)),
        (u(15), u(3)),
        (u(16), u(4)),
        (u(99), u(9)),
        (u(100), u(10)),
        (u(1_000_000_000_000_000_000), u(1_000_000_000)),
        (
            U256::from(1_000_000_000_000_000_000u64) * U256::from(1_000_000_000_000_000_000u64),
            u(1_000_000_000_000_000_000),
        ),
    ];

    for &(input, expected) in cases {
        let got = u256_isqrt(input);
        ensure!(
            got == expected,
            "isqrt({input}) expected {expected}, got {got}"
        );
    }

    // Verify floor square-root invariant at `U256::MAX` (2^256 - 1 -> 2^128 - 1) with zero overflow.
    let root_max = u256_isqrt(U256::MAX);
    let expected_max = U256::from(u128::MAX);
    ensure!(
        root_max == expected_max,
        "isqrt(U256::MAX) expected 2^128 - 1 ({expected_max}), got {root_max}"
    );
    let sq = root_max
        .checked_mul(root_max)
        .ok_or_else(|| "root_max^2 overflowed".to_owned())?;
    ensure!(sq <= U256::MAX, "root_max^2 must be <= U256::MAX");
    let next = root_max + U256::from(1u64);
    ensure!(
        next.checked_mul(next).is_none(),
        "(isqrt(U256::MAX) + 1)^2 must overflow U256"
    );

    // Also verify `2^255` and `2^255 - 1`.
    let pow255 = U256::from(1u64) << 255usize;
    for candidate in [pow255 - U256::from(1u64), pow255] {
        let floor_root = u256_isqrt(candidate);
        let floor_sq = floor_root
            .checked_mul(floor_root)
            .ok_or_else(|| "floor_root^2 unexpectedly overflowed".to_owned())?;
        let upper_root = floor_root + U256::from(1u64);
        let upper_sq = upper_root
            .checked_mul(upper_root)
            .ok_or_else(|| "upper_root^2 unexpectedly overflowed".to_owned())?;
        ensure!(
            floor_sq <= candidate && upper_sq > candidate,
            "floor invariant failed for {candidate}: root={floor_root}"
        );
    }

    Ok(())
}

#[test]
fn compound_apy_bps_exact_zero_float_and_clamping() -> TestResult {
    // 100% APR (10_000 bps), 0 swap fee, 0 gas:
    // n=0 -> 10_000 bps; n=1 -> 10_000 bps; n=2 -> (1.5)^2 - 1 = 12_500 bps;
    // n=12 -> (1 + 1/12)^12 - 1 = 16_130 bps; n=365 -> 17_145 bps; n=8760 -> 17_181 bps.
    let p = usdc(10_000);
    ensure!(
        compound_apy_bps(p, u(10_000), u(0), u(0), u(0)) == Ok(u(10_000)),
        "n=0 mismatch"
    );
    ensure!(
        compound_apy_bps(p, u(10_000), u(0), u(0), u(1)) == Ok(u(10_000)),
        "n=1 mismatch"
    );
    ensure!(
        compound_apy_bps(p, u(10_000), u(0), u(0), u(2)) == Ok(u(12_500)),
        "n=2 mismatch"
    );
    let apy_12 = compound_apy_bps(p, u(10_000), u(0), u(0), u(12)).map_err(|e| e.to_string())?;
    ensure!(
        apy_12 == u(16_130),
        "n=12 100% APR expected 16130 bps, got {apy_12}"
    );
    let apy_365 = compound_apy_bps(p, u(10_000), u(0), u(0), u(365)).map_err(|e| e.to_string())?;
    ensure!(
        apy_365 == u(17_145),
        "n=365 100% APR expected 17145 bps, got {apy_365}"
    );
    let apy_hourly = compound_apy_bps(
        p,
        u(10_000),
        u(0),
        u(0),
        u(u128::from(MAX_COMPOUNDS_PER_YEAR)),
    )
    .map_err(|e| e.to_string())?;
    let apy_clamped =
        compound_apy_bps(p, u(10_000), u(0), u(0), u(100_000)).map_err(|e| e.to_string())?;
    ensure!(
        apy_hourly == u(17_181) && apy_clamped == apy_hourly,
        "clamping above MAX_COMPOUNDS_PER_YEAR failed: hourly={apy_hourly}, clamped={apy_clamped}"
    );

    // Swap fee reduction & error when > 10_000 bps.
    let low_fee =
        compound_apy_bps(p, u(2_500), u(25), usdc_cents(5), u(52)).map_err(|e| e.to_string())?;
    let high_fee =
        compound_apy_bps(p, u(2_500), u(500), usdc_cents(5), u(52)).map_err(|e| e.to_string())?;
    ensure!(
        high_fee < low_fee,
        "higher swap fee must lower net APY: low={low_fee}, high={high_fee}"
    );
    ensure!(
        compound_apy_bps(p, u(2_500), u(10_001), u(0), u(12))
            == Err(CompoundMathError::SwapFeeExceedsBpsCap(u(10_001))),
        "swap_fee_bps > 10_000 must return SwapFeeExceedsBpsCap"
    );

    // Gas drag saturates cleanly at 0 without underflow.
    let zeroed =
        compound_apy_bps(usdc(100), u(500), u(0), usdc(50), u(12)).map_err(|e| e.to_string())?;
    ensure!(zeroed.is_zero(), "excessive gas drag must saturate to 0");

    // Zero principal with non-zero gas returns 0; n=0 still returns uncompounded net APR.
    ensure!(
        compound_apy_bps(u(0), u(2_500), u(0), usdc(1), u(12)) == Ok(u(0)),
        "zero principal with gas must return 0"
    );
    ensure!(
        compound_apy_bps(u(0), u(2_500), u(25), usdc(1), u(0)) == Ok(u(2_493)),
        "n=0 must return uncompounded net_apr_bps"
    );

    // Overflowing APR returns deterministic Err(Overflow) without panicking.
    ensure!(
        compound_apy_bps(p, U256::MAX, u(0), u(0), u(12)) == Err(CompoundMathError::Overflow),
        "U256::MAX gross APR must return Err(Overflow)"
    );

    Ok(())
}

#[test]
fn optimal_compound_cadence_gas_fee_and_edge_invariants() -> TestResult {
    // Base Aerodrome CL $10,000 USDC @ 25% gross APR, 25 bps swap fee across 3 gas regimes.
    let principal = usdc(10_000);
    let gross_apr = u(2_500);
    let swap_fee = u(25);

    let low_gas = optimal_compound_cadence(principal, gross_apr, swap_fee, usdc_cents(5))
        .map_err(|e| e.to_string())?;
    let mid_gas = optimal_compound_cadence(principal, gross_apr, swap_fee, usdc_cents(45))
        .map_err(|e| e.to_string())?;
    let high_gas = optimal_compound_cadence(principal, gross_apr, swap_fee, usdc(5))
        .map_err(|e| e.to_string())?;

    ensure!(
        low_gas.should_compound && mid_gas.should_compound && high_gas.should_compound,
        "all three $10k @ 25% regimes should compound"
    );
    ensure!(
        low_gas.optimal_compounds_per_year > mid_gas.optimal_compounds_per_year
            && mid_gas.optimal_compounds_per_year > high_gas.optimal_compounds_per_year,
        "higher gas must strictly reduce cadence: low={}, mid={}, high={}",
        low_gas.optimal_compounds_per_year,
        mid_gas.optimal_compounds_per_year,
        high_gas.optimal_compounds_per_year
    );
    ensure!(
        low_gas.optimal_interval_hours < mid_gas.optimal_interval_hours
            && mid_gas.optimal_interval_hours < high_gas.optimal_interval_hours,
        "higher gas must strictly increase harvest interval hours"
    );
    ensure!(
        low_gas.min_harvest_reward < mid_gas.min_harvest_reward
            && mid_gas.min_harvest_reward < high_gas.min_harvest_reward,
        "higher gas must strictly increase minimum harvest reward threshold"
    );
    ensure!(
        low_gas.optimal_net_apy_bps >= mid_gas.optimal_net_apy_bps
            && mid_gas.optimal_net_apy_bps >= high_gas.optimal_net_apy_bps,
        "higher gas cannot increase optimal net APY"
    );

    // Verify discrete optimality against standard cadences & local neighborhood for every regime.
    for (gas, res) in [
        (usdc_cents(5), &low_gas),
        (usdc_cents(45), &mid_gas),
        (usdc(5), &high_gas),
    ] {
        assert_discrete_optimality(principal, gross_apr, swap_fee, gas, res)?;
    }

    // Higher swap fee strictly reduces net_apr_bps and optimal_net_apy_bps.
    let steep_fee = optimal_compound_cadence(principal, gross_apr, u(500), usdc_cents(45))
        .map_err(|e| e.to_string())?;
    ensure!(
        steep_fee.net_apr_bps < mid_gas.net_apr_bps
            && steep_fee.optimal_net_apy_bps < mid_gas.optimal_net_apy_bps,
        "steep swap fee must lower net APR and optimal net APY"
    );

    Ok(())
}

fn assert_discrete_optimality(
    principal: U256,
    gross_apr: U256,
    swap_fee: U256,
    gas: U256,
    res: &hpm_hcl::OptimalCompoundResult,
) -> TestResult {
    let exact = compound_apy_bps(
        principal,
        gross_apr,
        swap_fee,
        gas,
        res.optimal_compounds_per_year,
    )
    .map_err(|e| e.to_string())?;
    ensure!(
        exact == res.optimal_net_apy_bps,
        "optimal_net_apy_bps must match compound_apy_bps(n*): exact={exact}, reported={}",
        res.optimal_net_apy_bps
    );
    ensure!(
        res.compounding_uplift_bps == res.optimal_net_apy_bps - res.uncompounded_net_apr_bps,
        "compounding_uplift_bps invariant mismatch"
    );
    let n_star = u64::try_from(res.optimal_compounds_per_year).unwrap_or(0);
    for probe in [0u64, 1, 2, 4, 12, 26, 52, 104, 365, 730, 8_760]
        .into_iter()
        .chain(n_star.saturating_sub(5)..=n_star.saturating_add(5))
    {
        let probe_apy = compound_apy_bps(principal, gross_apr, swap_fee, gas, u(u128::from(probe)))
            .map_err(|e| e.to_string())?;
        ensure!(
            res.optimal_net_apy_bps >= probe_apy,
            "found cadence {probe} ({probe_apy} bps) beating optimal {n_star} ({} bps)",
            res.optimal_net_apy_bps
        );
    }
    Ok(())
}

#[test]
fn optimal_compound_cadence_boundary_and_degenerate_cases() -> TestResult {
    // Small principal ($100, 12% APR, $0.50 gas): compounding hurts -> should_compound == false.
    let small = optimal_compound_cadence(usdc(100), u(1_200), u(25), usdc_cents(50))
        .map_err(|e| e.to_string())?;
    ensure!(
        !small.should_compound
            && small.optimal_compounds_per_year.is_zero()
            && small.optimal_interval_secs.is_zero()
            && small.min_harvest_reward.is_zero()
            && small.compounding_uplift_bps.is_zero()
            && small.annual_gas_drag_bps.is_zero()
            && small.optimal_net_apy_bps == small.uncompounded_net_apr_bps,
        "small principal must disable compounding cleanly: {small:?}"
    );

    // Zero gas: compounds with zero gas drag and positive uplift.
    let free_gas =
        optimal_compound_cadence(usdc(10_000), u(2_500), u(25), u(0)).map_err(|e| e.to_string())?;
    ensure!(
        free_gas.should_compound
            && free_gas.annual_gas_drag_bps.is_zero()
            && free_gas.compounding_uplift_bps > u(0),
        "zero gas must produce positive compounding uplift"
    );

    // Zero principal / zero APR / 100% swap fee: cleanly disabled, zero panic.
    for (p, apr, fee) in [
        (u(0), u(2_500), u(25)),
        (usdc(10_000), u(0), u(25)),
        (usdc(10_000), u(2_500), u(10_000)),
    ] {
        let edge =
            optimal_compound_cadence(p, apr, fee, usdc_cents(10)).map_err(|e| e.to_string())?;
        ensure!(
            !edge.should_compound && edge.optimal_compounds_per_year.is_zero(),
            "degenerate input should disable compounding: {edge:?}"
        );
    }

    Ok(())
}

fn sample_base_four_leg_portfolio() -> Vec<CompoundSweepLeg> {
    vec![
        CompoundSweepLeg {
            id: "morpho_usdc".to_owned(),
            current_value: usdc(10_000), // 10% vs 25% target (most underweight!)
            target_weight_bps: u(2_500),
            max_weight_bps: u(4_500),
            net_apy_bps: u(950),
        },
        CompoundSweepLeg {
            id: "aave_usdc".to_owned(),
            current_value: usdc(50_000), // 50% vs 25% target (over max_weight_bps 45%!)
            target_weight_bps: u(2_500),
            max_weight_bps: u(4_500),
            net_apy_bps: u(650),
        },
        CompoundSweepLeg {
            id: "aero_lp".to_owned(),
            current_value: usdc(20_000), // 20% vs 25% target, highest APY!
            target_weight_bps: u(2_500),
            max_weight_bps: u(4_500),
            net_apy_bps: u(2_600),
        },
        CompoundSweepLeg {
            id: "moonwell_usdc".to_owned(),
            current_value: usdc(20_000), // 20% vs 25% target
            target_weight_bps: u(2_500),
            max_weight_bps: u(4_500),
            net_apy_bps: u(1_350),
        },
    ]
}

#[test]
fn plan_compound_sweep_dust_deferral_and_small_pool_consolidation() -> TestResult {
    // $0.15 marginal deposit gas, 25 bps max fee drag -> min_economic_leg = $60.00.
    let gas = usdc_cents(15);
    let max_drag = u(25);
    let expected_min_leg = usdc(60);

    // 1) Sub-dust deferral: $20 reward pool < $60 minimum -> execute = false, zero legs funded.
    let legs = sample_base_four_leg_portfolio();
    let deferred = plan_compound_sweep(
        usdc(20),
        gas,
        max_drag,
        4,
        CompoundSweepMode::UnderweightRebalance,
        &legs,
    )
    .map_err(|e| e.to_string())?;
    ensure!(
        !deferred.execute
            && deferred.min_economic_leg == expected_min_leg
            && deferred.total_allocated.is_zero()
            && deferred.unallocated_dust == usdc(20)
            && deferred.selected_count.is_zero()
            && deferred.skipped_dust_count == u(4)
            && deferred.allocations.iter().all(|(_, a)| a.is_zero()),
        "sub-dust pool must defer cleanly: {deferred:?}"
    );

    // 2) Small-pool consolidation: $200 reward across 4 proportional legs (35/25/25/15 -> $70/$50/$50/$30).
    // Legs below $60 are iteratively pruned and re-waterfilled into remaining legs so every funded leg >= $60!
    let prop_legs = vec![
        CompoundSweepLeg {
            id: "l1".to_owned(),
            current_value: usdc(35_000),
            target_weight_bps: u(3_500),
            max_weight_bps: u(6_000),
            net_apy_bps: u(1_000),
        },
        CompoundSweepLeg {
            id: "l2".to_owned(),
            current_value: usdc(25_000),
            target_weight_bps: u(2_500),
            max_weight_bps: u(6_000),
            net_apy_bps: u(1_100),
        },
        CompoundSweepLeg {
            id: "l3".to_owned(),
            current_value: usdc(25_000),
            target_weight_bps: u(2_500),
            max_weight_bps: u(6_000),
            net_apy_bps: u(1_200),
        },
        CompoundSweepLeg {
            id: "l4".to_owned(),
            current_value: usdc(15_000),
            target_weight_bps: u(1_500),
            max_weight_bps: u(6_000),
            net_apy_bps: u(1_300),
        },
    ];
    let consolidated = plan_compound_sweep(
        usdc(200),
        gas,
        max_drag,
        4,
        CompoundSweepMode::Proportional,
        &prop_legs,
    )
    .map_err(|e| e.to_string())?;
    ensure!(
        consolidated.execute
            && consolidated.total_allocated + consolidated.unallocated_dust == usdc(200)
            && consolidated.unallocated_dust.is_zero()
            && consolidated.skipped_dust_count >= u(1)
            && consolidated.selected_count >= u(1)
            && consolidated.selected_count <= u(3),
        "small-pool consolidation invariant failed: {consolidated:?}"
    );
    for (id, amt) in &consolidated.allocations {
        ensure!(
            amt.is_zero() || *amt >= expected_min_leg,
            "leg {id} received sub-dust amount {amt} < {expected_min_leg}"
        );
    }

    Ok(())
}

fn allocations_map(plan: &hpm_hcl::CompoundSweepPlan) -> BTreeMap<&str, U256> {
    plan.allocations
        .iter()
        .map(|(k, v)| (k.as_str(), *v))
        .collect()
}

#[test]
fn plan_compound_sweep_rebalance_and_highest_apy_modes() -> TestResult {
    let legs = sample_base_four_leg_portfolio();
    let pool = usdc(2_000);
    let gas = usdc_cents(15);
    let max_drag = u(25);

    // 1) UnderweightRebalance: concentrates into `morpho_usdc` (10% vs 25% target -> $15.5k deficit!),
    // strictly lowering max portfolio drift.
    let rebal = plan_compound_sweep(
        pool,
        gas,
        max_drag,
        2,
        CompoundSweepMode::UnderweightRebalance,
        &legs,
    )
    .map_err(|e| e.to_string())?;
    let rebal_map = allocations_map(&rebal);
    ensure!(
        rebal.execute
            && rebal.total_allocated == pool
            && rebal.unallocated_dust.is_zero()
            && rebal.max_drift_after_bps < rebal.max_drift_before_bps
            && rebal_map.get("morpho_usdc").copied() == Some(pool)
            && rebal_map.get("aave_usdc").copied() == Some(U256::ZERO),
        "underweight rebalance must route $2k into morpho_usdc and reduce drift: {rebal:?}"
    );

    // 2) HighestApy: routes all $2k to `aero_lp` (2600 bps, plenty of headroom up to 45%).
    let hi_apy = plan_compound_sweep(pool, gas, max_drag, 4, CompoundSweepMode::HighestApy, &legs)
        .map_err(|e| e.to_string())?;
    let hi_map = allocations_map(&hi_apy);
    ensure!(
        hi_apy.execute
            && hi_map.get("aero_lp").copied() == Some(pool)
            && hi_apy.selected_count == u(1),
        "highest_apy should route full $2k into aero_lp: {hi_map:?}"
    );
    Ok(())
}

#[test]
fn plan_compound_sweep_proportional_per_position_and_errors() -> TestResult {
    let legs = sample_base_four_leg_portfolio();
    let pool = usdc(2_000);
    let gas = usdc_cents(15);
    let max_drag = u(25);

    // 3) Proportional: respects `max_weight_bps` cap (aave_usdc is at 50% > 45% -> 0 headroom!).
    let prop = plan_compound_sweep(
        pool,
        gas,
        max_drag,
        4,
        CompoundSweepMode::Proportional,
        &legs,
    )
    .map_err(|e| e.to_string())?;
    let prop_map = allocations_map(&prop);
    ensure!(
        prop.execute
            && prop.total_allocated == pool
            && prop.selected_count == u(3)
            && prop_map.get("aave_usdc").copied() == Some(U256::ZERO),
        "proportional must respect aave_usdc max_weight_bps cap: {prop_map:?}"
    );

    // 4) PerPosition: allocates 40% / 40% / 20% ($800 / $800 / $400) across uncapped legs.
    let per_pos = plan_compound_sweep(
        pool,
        gas,
        max_drag,
        4,
        CompoundSweepMode::PerPosition,
        &legs,
    )
    .map_err(|e| e.to_string())?;
    let per_map = allocations_map(&per_pos);
    ensure!(
        per_pos.execute
            && per_pos.total_allocated == pool
            && per_map.get("aero_lp").copied() == Some(usdc(800))
            && per_map.get("moonwell_usdc").copied() == Some(usdc(800))
            && per_map.get("morpho_usdc").copied() == Some(usdc(400))
            && per_map.get("aave_usdc").copied() == Some(U256::ZERO),
        "per_position must split 40/40/20 across uncapped legs: {per_map:?}"
    );

    // 5) Error checks: zero max_fee_drag_bps & weight > 10_000 bps.
    ensure!(
        plan_compound_sweep(pool, gas, u(0), 4, CompoundSweepMode::Proportional, &legs)
            == Err(CompoundSweepError::InvalidMaxFeeDragBps(u(0))),
        "zero max_fee_drag_bps must fail cleanly"
    );
    let mut bad_legs = legs;
    if let Some(first) = bad_legs.first_mut() {
        first.max_weight_bps = u(10_001);
    }
    ensure!(
        plan_compound_sweep(
            pool,
            gas,
            max_drag,
            4,
            CompoundSweepMode::Proportional,
            &bad_legs
        ) == Err(CompoundSweepError::WeightExceedsBpsCap(
            "morpho_usdc".to_owned(),
            u(10_001),
        )),
        "max_weight_bps > 10_000 must fail cleanly"
    );

    Ok(())
}

fn aero_compound_hcl() -> String {
    format!(
        r#"
workspace "base_aero_compound" {{
  default_backend = "weiroll"
  owner           = "{OWNER_EOA}"
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "{USDC_BASE}"
  decimals = 6
  symbol   = "USDC"
}}

input "principal_usdc" {{
  type    = "quantity<asset.usdc_base>"
  default = units("10000", asset.usdc_base)
}}

input "gas_cost_usdc" {{
  type    = "quantity(asset.usdc_base)"
  default = units("0.45", asset.usdc_base)
}}

input "gross_apr_bps" {{
  type    = "bps"
  default = bps(2500)
}}

input "swap_fee_bps" {{
  type    = "bps"
  default = bps(25)
}}

input "tick_lower" {{
  type    = "tick"
  default = tick(-10)
}}

locals {{
  sqrt_check = isqrt(1000000)
  opt = optimal_compound_cadence(
    input.principal_usdc,
    input.gross_apr_bps,
    input.swap_fee_bps,
    input.gas_cost_usdc
  )
  direct_flag = optimal_compound_cadence(
    input.principal_usdc,
    input.gross_apr_bps,
    input.swap_fee_bps,
    input.gas_cost_usdc
  ).should_compound
  apy_at_opt = compound_apy_bps(
    input.principal_usdc,
    input.gross_apr_bps,
    input.swap_fee_bps,
    input.gas_cost_usdc,
    local.opt.optimal_compounds_per_year
  )
}}

position "morpho_usdc" {{
  chain            = "base"
  protocol         = "metamorpho"
  base_currency    = asset.usdc_base
  receipt_asset    = asset.usdc_base
  pool_address     = "{MORPHO_VAULT}"
  receipt_standard = "erc4626"
}}

deposit "reinvest_harvest" {{
  when     = local.opt.should_compound
  position = position.morpho_usdc
  asset    = asset.usdc_base
  amount   = local.opt.min_harvest_reward
}}

output "sqrt_check" {{
  description = "Exact integer square root sanity check"
  value       = local.sqrt_check
}}

output "optimal_compounds_per_year" {{
  description = "Optimal discrete harvests per year maximizing net APY"
  value       = local.opt.optimal_compounds_per_year
}}

output "optimal_interval_hours" {{
  value = local.opt.optimal_interval_hours
}}

output "optimal_net_apy_bps" {{
  value = local.opt.optimal_net_apy_bps
}}

output "apy_at_opt_bps" {{
  value = local.apy_at_opt
}}

output "min_harvest_reward" {{
  value = local.opt.min_harvest_reward
}}

output "should_compound" {{
  value = local.direct_flag
}}
"#
    )
}

fn count_deposit_nodes(prog: &hpm_hcl::CompiledProgram) -> usize {
    prog.ir
        .graph
        .nodes()
        .iter()
        .filter(|n| matches!(n.op, IrOp::Deposit { .. }))
        .count()
}

#[test]
fn hcl_end_to_end_optimal_compound_outputs_and_var_overrides() -> TestResult {
    let src = aero_compound_hcl();

    // 1) Default $10,000 USDC / $0.45 gas -> compounds profitably, emits 1 IR deposit action!
    let res_default = compile_str("aero_compound.hcl", &src, None, &CompileOptions::default());
    assert_no_errors(&res_default)?;
    let prog_default = res_default
        .program
        .as_ref()
        .ok_or_else(|| "missing compiled program".to_owned())?;

    ensure!(
        get_output_u256(prog_default, "sqrt_check")? == u(1_000),
        "isqrt(1_000_000) output mismatch"
    );
    ensure!(
        get_output_bool(prog_default, "should_compound")?,
        "default $10k strategy must recommend compounding"
    );
    let default_n = get_output_u256(prog_default, "optimal_compounds_per_year")?;
    let default_apy = get_output_u256(prog_default, "optimal_net_apy_bps")?;
    let apy_at_opt = get_output_u256(prog_default, "apy_at_opt_bps")?;
    ensure!(
        default_n >= u(12) && default_apy == apy_at_opt,
        "default cadence/APY mismatch: n={default_n}, opt_apy={default_apy}, apy_at_opt={apy_at_opt}"
    );
    let min_reward_out = prog_default
        .outputs
        .get("min_harvest_reward")
        .ok_or_else(|| "missing min_harvest_reward output".to_owned())?;
    ensure!(
        matches!(min_reward_out.const_value, Some(ConstValue::Quantity(_))),
        "min_harvest_reward must preserve unit-safe Quantity<asset.usdc_base>, got {:?}",
        min_reward_out.const_value
    );
    ensure!(
        prog_default
            .outputs
            .get("optimal_compounds_per_year")
            .and_then(|o| o.description.as_deref())
            == Some("Optimal discrete harvests per year maximizing net APY"),
        "output description must be preserved"
    );
    ensure!(
        count_deposit_nodes(prog_default) == 1,
        "expected 1 deposit action when should_compound == true"
    );

    // 2) Override `--var principal_usdc=50 --var gas_cost_usdc=2.00 --var tick_lower=-20`:
    // `should_compound` flips false -> `when` skips the deposit action (0 Deposit nodes)!
    let mut small_opts = CompileOptions::default();
    small_opts
        .input_bindings
        .insert("principal_usdc".to_owned(), "50".to_owned());
    small_opts
        .input_bindings
        .insert("gas_cost_usdc".to_owned(), "2.00".to_owned());
    small_opts
        .input_bindings
        .insert("tick_lower".to_owned(), "-20".to_owned());
    let res_small = compile_str("aero_compound.hcl", &src, None, &small_opts);
    assert_no_errors(&res_small)?;
    let prog_small = res_small
        .program
        .as_ref()
        .ok_or_else(|| "missing compiled program for small principal".to_owned())?;
    ensure!(
        !get_output_bool(prog_small, "should_compound")?
            && get_output_u256(prog_small, "optimal_compounds_per_year")?.is_zero()
            && count_deposit_nodes(prog_small) == 0,
        "small principal with high gas must disable compounding and skip deposit action"
    );

    Ok(())
}

fn multi_protocol_sweep_inputs_hcl() -> String {
    format!(
        r#"
workspace "base_multi_protocol_sweep" {{
  default_backend = "weiroll"
  owner           = "{OWNER_EOA}"
}}
asset "usdc_base" {{
  chain    = "base"
  address  = "{USDC_BASE}"
  decimals = 6
  symbol   = "USDC"
}}
input "reward_pool_usdc" {{
  type    = "quantity<asset.usdc_base>"
  default = units("2000", asset.usdc_base)
}}
input "marginal_gas_usdc" {{
  type    = "quantity<asset.usdc_base>"
  default = units("0.15", asset.usdc_base)
}}
input "max_fee_drag_bps" {{
  type    = "bps"
  default = bps(25)
}}
input "max_recipients" {{
  type    = "uint256"
  default = 4
}}
input "compound_mode" {{
  type    = "string"
  default = "underweight_rebalance"
}}
locals {{
  sweep = plan_compound_sweep(
    input.reward_pool_usdc,
    input.marginal_gas_usdc,
    input.max_fee_drag_bps,
    input.max_recipients,
    input.compound_mode,
    [
      {{ id = "morpho_usdc", current_value = units("10000", asset.usdc_base), target_weight_bps = bps(3500), max_weight_bps = bps(5000), net_apy_bps = bps(950) }},
      {{ id = "aave_usdc", current_value = units("50000", asset.usdc_base), target_weight_bps = bps(2500), max_weight_bps = bps(4500), net_apy_bps = bps(650) }},
      {{ id = "aero_lp", current_value = units("20000", asset.usdc_base), target_weight_bps = bps(2500), max_weight_bps = bps(5000), net_apy_bps = bps(2600) }},
      {{ id = "moonwell_usdc", current_value = units("20000", asset.usdc_base), target_weight_bps = bps(1500), max_weight_bps = bps(4000), net_apy_bps = bps(1350) }}
    ]
  )
}}
"#
    )
}

fn multi_protocol_sweep_hcl() -> String {
    let part1 = multi_protocol_sweep_inputs_hcl();
    let part2 = format!(
        r#"
position "morpho_usdc" {{
  chain            = "base"
  protocol         = "metamorpho"
  base_currency    = asset.usdc_base
  receipt_asset    = asset.usdc_base
  pool_address     = "{MORPHO_VAULT}"
  receipt_standard = "erc4626"
}}
position "aave_usdc" {{
  chain            = "base"
  protocol         = "aave_v3"
  base_currency    = asset.usdc_base
  receipt_asset    = asset.usdc_base
  pool_address     = "{AAVE_POOL}"
  receipt_standard = "erc20"
}}
position "aero_lp" {{
  chain            = "base"
  protocol         = "beefy_v7"
  base_currency    = asset.usdc_base
  receipt_asset    = asset.usdc_base
  pool_address     = "{AERO_POOL}"
  receipt_standard = "erc4626"
}}
position "moonwell_usdc" {{
  chain            = "base"
  protocol         = "moonwell_metamorpho"
  base_currency    = asset.usdc_base
  receipt_asset    = asset.usdc_base
  pool_address     = "{MOONWELL_VAULT}"
  receipt_standard = "erc4626"
}}
deposit "compound_morpho" {{
  when     = local.sweep.execute && local.sweep.allocations.morpho_usdc > units("0", asset.usdc_base)
  position = position.morpho_usdc
  asset    = asset.usdc_base
  amount   = local.sweep.allocations.morpho_usdc
}}
deposit "compound_aave" {{
  when     = local.sweep.execute && local.sweep.allocations.aave_usdc > units("0", asset.usdc_base)
  position = position.aave_usdc
  asset    = asset.usdc_base
  amount   = local.sweep.allocations.aave_usdc
}}
deposit "compound_aero" {{
  when     = local.sweep.execute && local.sweep.allocations.aero_lp > units("0", asset.usdc_base)
  position = position.aero_lp
  asset    = asset.usdc_base
  amount   = local.sweep.allocations.aero_lp
}}
deposit "compound_moonwell" {{
  when     = local.sweep.execute && local.sweep.allocations.moonwell_usdc > units("0", asset.usdc_base)
  position = position.moonwell_usdc
  asset    = asset.usdc_base
  amount   = local.sweep.allocations.moonwell_usdc
}}
output "sweep_execute" {{ value = local.sweep.execute }}
output "selected_count" {{ value = local.sweep.selected_count }}
output "skipped_dust_count" {{ value = local.sweep.skipped_dust_count }}
output "min_economic_leg" {{ value = local.sweep.min_economic_leg }}
output "drift_before" {{ value = local.sweep.max_drift_before_bps }}
output "drift_after" {{ value = local.sweep.max_drift_after_bps }}
output "alloc_morpho" {{ value = local.sweep.allocations.morpho_usdc }}
output "alloc_aero" {{ value = local.sweep.allocations.aero_lp }}
"#
    );
    format!("{part1}\n{part2}")
}

#[test]
fn hcl_end_to_end_multi_protocol_sweep_and_when_gating() -> TestResult {
    let src = multi_protocol_sweep_hcl();

    // Regime A: sub-dust $20 reward pool -> execute = false, 0 deposit actions emitted!
    let mut opts_dust = CompileOptions::default();
    opts_dust
        .input_bindings
        .insert("reward_pool_usdc".to_owned(), "20".to_owned());
    let res_dust = compile_str("sweep.hcl", &src, None, &opts_dust);
    assert_no_errors(&res_dust)?;
    let prog_dust = res_dust
        .program
        .as_ref()
        .ok_or_else(|| "missing prog_dust".to_owned())?;
    ensure!(
        !get_output_bool(prog_dust, "sweep_execute")?
            && get_output_u256(prog_dust, "min_economic_leg")? == usdc(60)
            && count_deposit_nodes(prog_dust) == 0,
        "Regime A ($20) must defer execution and emit 0 deposit actions"
    );

    // Regime B: $200 small pool in proportional mode -> consolidates dust legs (2 funded, 2 skipped)!
    let mut opts_small = CompileOptions::default();
    opts_small
        .input_bindings
        .insert("reward_pool_usdc".to_owned(), "200".to_owned());
    opts_small
        .input_bindings
        .insert("compound_mode".to_owned(), "proportional".to_owned());
    let res_small = compile_str("sweep.hcl", &src, None, &opts_small);
    assert_no_errors(&res_small)?;
    let prog_small = res_small
        .program
        .as_ref()
        .ok_or_else(|| "missing prog_small".to_owned())?;
    ensure!(
        get_output_bool(prog_small, "sweep_execute")?
            && get_output_u256(prog_small, "selected_count")? == u(2)
            && get_output_u256(prog_small, "skipped_dust_count")? == u(2)
            && count_deposit_nodes(prog_small) == 2,
        "Regime B expected 2 funded / 2 skipped legs and 2 deposit actions"
    );

    // Regime C: $2,000 default underweight_rebalance -> routes to `morpho_usdc` & lowers drift!
    let res_rebal = compile_str("sweep.hcl", &src, None, &CompileOptions::default());
    assert_no_errors(&res_rebal)?;
    let prog_rebal = res_rebal
        .program
        .as_ref()
        .ok_or_else(|| "missing prog_rebal".to_owned())?;
    ensure!(
        get_output_bool(prog_rebal, "sweep_execute")?
            && get_output_u256(prog_rebal, "alloc_morpho")? == usdc(2_000)
            && get_output_u256(prog_rebal, "drift_after")?
                < get_output_u256(prog_rebal, "drift_before")?
            && count_deposit_nodes(prog_rebal) == 1,
        "Regime C must route $2k into underweight morpho_usdc with 1 deposit action and lower drift"
    );

    Ok(())
}

#[test]
fn hcl_compound_builtins_enforce_e3020_asset_mismatch() -> TestResult {
    let src = format!(
        r#"
workspace "asset_mismatch_check" {{
  default_backend = "weiroll"
  owner           = "{OWNER_EOA}"
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "{USDC_BASE}"
  decimals = 6
  symbol   = "USDC"
}}

asset "weth_base" {{
  chain    = "base"
  address  = "{WETH_BASE}"
  decimals = 18
  symbol   = "WETH"
}}

locals {{
  bad_opt = optimal_compound_cadence(
    units("10000", asset.usdc_base),
    bps(2500),
    bps(25),
    units("0.001", asset.weth_base)
  )
  bad_apy = compound_apy_bps(
    units("10000", asset.usdc_base),
    bps(2500),
    bps(25),
    units("0.001", asset.weth_base),
    52
  )
  bad_sweep = plan_compound_sweep(
    units("500", asset.usdc_base),
    units("0.15", asset.usdc_base),
    bps(25),
    2,
    "proportional",
    [
      {{
        id                = "mixed_leg"
        current_value     = units("10", asset.weth_base)
        target_weight_bps = bps(10000)
        max_weight_bps    = bps(10000)
        net_apy_bps       = bps(800)
      }}
    ]
  )
}}
"#
    );

    let res = compile_str("mismatch.hcl", &src, None, &CompileOptions::default());
    let e3020_count = res
        .diagnostics
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagCode::E3020)
        .count();
    ensure!(
        e3020_count == 3,
        "expected 3 E3020 AssetId mismatch diagnostics across all 3 builtins, got {e3020_count}: {:?}",
        res.diagnostics
            .diagnostics
            .iter()
            .map(|d| (d.code.as_str(), &d.message))
            .collect::<Vec<_>>()
    );
    Ok(())
}

#[test]
fn compound_apy_bps_wide_gas_drag_no_intermediate_overflow() -> TestResult {
    // `#458`: `principal = U256::MAX`, `gas = 2^255`, `n = 2`, `gross_apr = 10_000 bps (100%)`.
    // `n * gas = 2^256` overflows 256-bit multiplication, yet exact 512-bit wide multiply-divide
    // computes `drag_wad = ceil(2^256 * 1e18 / (2^256 - 1)) = 1e18 + 1`, yielding net APY
    // `floor((1.25e18 - (1e18 + 1)) / 1e14) = 2_499 bps` (NEVER `0 bps`!).
    let gas_half_plus_one = (U256::MAX >> 1usize) + U256::from(1u64);
    let net_apy = compound_apy_bps(U256::MAX, u(10_000), u(0), gas_half_plus_one, u(2))
        .map_err(|e| e.to_string())?;
    ensure!(
        net_apy == u(2_499),
        "wide 512-bit gas drag expected exact 2,499 bps (never 0 bps), got {net_apy}"
    );
    Ok(())
}

#[test]
fn optimal_compound_cadence_finds_exact_global_optimum_high_apr() -> TestResult {
    // `#458` exact high-APR global search regression:
    // `principal = 2_000_000`, `gross_apr_bps = 20_000 (200%)`, `swap_fee_bps = 0`, `gas = 1`
    // MUST find exact global optimum `63,836 bps` at `5,434` compounds/year!
    let res =
        optimal_compound_cadence(u(2_000_000), u(20_000), u(0), u(1)).map_err(|e| e.to_string())?;
    ensure!(
        res.should_compound
            && res.optimal_net_apy_bps == u(63_836)
            && res.optimal_compounds_per_year == u(5_434),
        "expected exact global optimum 63,836 bps @ 5,434 compounds, got {} bps @ {} compounds",
        res.optimal_net_apy_bps,
        res.optimal_compounds_per_year
    );

    // Exhaustive verification across ALL 0..=8_760 confirms no integer cadence beats `optimal_net_apy_bps`,
    // AND verifies a >400% APR case (`50_000 bps`, where inflection point `n_infl > 1`) matches brute-force!
    let cases = [
        (u(2_000_000), u(20_000), u(1)),
        (u(10_000_000), u(50_000), u(100)),
    ];
    let total_n = MAX_COMPOUNDS_PER_YEAR.saturating_add(1);
    let workers = std::thread::available_parallelism()
        .map_or(2, std::num::NonZeroUsize::get)
        .clamp(2, 16);
    let workers_u64 = u64::try_from(workers).unwrap_or(2);
    let chunk = total_n.div_ceil(workers_u64).max(1);

    let mut brute_max = [U256::ZERO; 2];
    let sweep_err: Option<String> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for w in 0..workers_u64 {
            let start = w.saturating_mul(chunk);
            if start > MAX_COMPOUNDS_PER_YEAR {
                break;
            }
            let end = start
                .saturating_add(chunk)
                .saturating_sub(1)
                .min(MAX_COMPOUNDS_PER_YEAR);
            handles.push(scope.spawn(move || -> Result<[U256; 2], String> {
                let mut local = [U256::ZERO; 2];
                for (slot, &(p, apr, gas)) in local.iter_mut().zip(cases.iter()) {
                    let mut best = U256::ZERO;
                    for n in start..=end {
                        let candidate = compound_apy_bps(p, apr, u(0), gas, u(u128::from(n)))
                            .map_err(|e| e.to_string())?;
                        if candidate > best {
                            best = candidate;
                        }
                    }
                    *slot = best;
                }
                Ok(local)
            }));
        }
        for handle in handles {
            match handle.join() {
                Ok(Ok(local)) => {
                    for (dst, val) in brute_max.iter_mut().zip(local.iter()) {
                        if *val > *dst {
                            *dst = *val;
                        }
                    }
                }
                Ok(Err(err)) => return Some(err),
                Err(_) => return Some("compound cadence sweep worker panicked".to_owned()),
            }
        }
        None
    });
    if let Some(err) = sweep_err {
        return Err(err);
    }

    for (&(p, apr, gas), &brute_max_bps) in cases.iter().zip(brute_max.iter()) {
        let opt = optimal_compound_cadence(p, apr, u(0), gas).map_err(|e| e.to_string())?;
        ensure!(
            opt.optimal_net_apy_bps == brute_max_bps,
            "global optimum mismatch for p={p}, apr={apr}, gas={gas}: got {} bps @ {}, brute max={brute_max_bps} bps",
            opt.optimal_net_apy_bps,
            opt.optimal_compounds_per_year
        );
    }
    Ok(())
}

#[test]
fn plan_compound_sweep_enforces_exact_post_sweep_concentration_caps() -> TestResult {
    // `#458` exact post-sweep concentration cap regression:
    // Two 100-unit sleeves, 100-unit reward pool, `max_weight_bps = 5_000` (50%):
    // - `max_recipients = 1` -> MUST NOT fund one sleeve to 150/250 (60%); MUST return `alloc = 0, execute = false`!
    // - `max_recipients = 2` -> MUST fund `50 / 50` (both at exact 150/300 = 50%!).
    let two_sleeves = vec![
        CompoundSweepLeg {
            id: "s1".to_owned(),
            current_value: u(100),
            target_weight_bps: u(5_000),
            max_weight_bps: u(5_000),
            net_apy_bps: u(1_200),
        },
        CompoundSweepLeg {
            id: "s2".to_owned(),
            current_value: u(100),
            target_weight_bps: u(5_000),
            max_weight_bps: u(5_000),
            net_apy_bps: u(1_000),
        },
    ];

    for mode in [
        CompoundSweepMode::UnderweightRebalance,
        CompoundSweepMode::HighestApy,
        CompoundSweepMode::Proportional,
        CompoundSweepMode::PerPosition,
    ] {
        let one_rec = plan_compound_sweep(u(100), u(0), u(25), 1, mode, &two_sleeves)
            .map_err(|e| e.to_string())?;
        ensure!(
            !one_rec.execute
                && one_rec.total_allocated.is_zero()
                && one_rec.unallocated_dust == u(100)
                && one_rec.allocations.iter().all(|(_, a)| a.is_zero()),
            "mode {mode:?} with max_recipients=1 violated 50% post-sweep cap: {one_rec:?}"
        );

        let two_rec = plan_compound_sweep(u(100), u(0), u(25), 2, mode, &two_sleeves)
            .map_err(|e| e.to_string())?;
        let map = allocations_map(&two_rec);
        ensure!(
            two_rec.execute
                && two_rec.total_allocated == u(100)
                && two_rec.unallocated_dust.is_zero()
                && map.get("s1").copied() == Some(u(50))
                && map.get("s2").copied() == Some(u(50)),
            "mode {mode:?} with max_recipients=2 expected exact 50/50 split: {two_rec:?}"
        );
    }

    // Partial single-recipient headroom check: s1=40, s2=60, pool=100, cap=50%, max_recipients=1
    // -> exact max legal single-recipient allocation is `floor((5000*100 - 10000*40)/5000) = 20`
    // (post-sweep s1 = 60/120 = 50.0%, NEVER 60 which would be 100/160 = 62.5%!).
    let partial = vec![
        CompoundSweepLeg {
            id: "s1".to_owned(),
            current_value: u(40),
            target_weight_bps: u(5_000),
            max_weight_bps: u(5_000),
            net_apy_bps: u(2_000),
        },
        CompoundSweepLeg {
            id: "s2".to_owned(),
            current_value: u(60),
            target_weight_bps: u(5_000),
            max_weight_bps: u(5_000),
            net_apy_bps: u(500),
        },
    ];
    let single_partial = plan_compound_sweep(
        u(100),
        u(0),
        u(25),
        1,
        CompoundSweepMode::UnderweightRebalance,
        &partial,
    )
    .map_err(|e| e.to_string())?;
    let pmap = allocations_map(&single_partial);
    ensure!(
        single_partial.execute
            && single_partial.total_allocated == u(20)
            && single_partial.unallocated_dust == u(80)
            && pmap.get("s1").copied() == Some(u(20))
            && pmap.get("s2").copied() == Some(u(0)),
        "single-recipient partial headroom expected exact 20 (50% of 120), got {single_partial:?}"
    );
    Ok(())
}

#[test]
fn plan_compound_sweep_knaster_tarski_breakpoint_50_5_45() -> TestResult {
    // `#465` exact breakpoint regression:
    // balances = [50, 5, 45] (total_current = 100), caps = [20%, 40%, 50%], reward = 400,
    // min_economic_leg = 50 (marginal_gas = 1, max_fee_drag_bps = 200 -> ceil(10_000/200) = 50),
    // max_recipients = 2 selecting sleeves 0 & 1!
    // Must stop at leg 0's zero-breakpoint (`T_bp = 254`), drop leg 0 cleanly to 0, and find the
    // exact greatest fixed point `allocs = [0, 58, 0]` (`execute = true`, `total_allocated = 58`)
    // instead of over-shrinking leg 1 below `min_economic_leg = 50`!
    let bp_legs = vec![
        CompoundSweepLeg {
            id: "s0".to_owned(),
            current_value: u(50),
            target_weight_bps: u(4_000),
            max_weight_bps: u(2_000),
            net_apy_bps: u(2_500),
        },
        CompoundSweepLeg {
            id: "s1".to_owned(),
            current_value: u(5),
            target_weight_bps: u(5_000),
            max_weight_bps: u(4_000),
            net_apy_bps: u(2_000),
        },
        CompoundSweepLeg {
            id: "s2".to_owned(),
            current_value: u(45),
            target_weight_bps: u(1_000),
            max_weight_bps: u(5_000),
            net_apy_bps: u(500),
        },
    ];

    for mode in [
        CompoundSweepMode::HighestApy,
        CompoundSweepMode::UnderweightRebalance,
        CompoundSweepMode::Proportional,
    ] {
        let plan = plan_compound_sweep(u(400), u(1), u(200), 2, mode, &bp_legs)
            .map_err(|e| e.to_string())?;
        let map = allocations_map(&plan);
        ensure!(
            plan.execute
                && plan.min_economic_leg == u(50)
                && plan.total_allocated == u(58)
                && plan.unallocated_dust == u(342)
                && map.get("s0").copied() == Some(U256::ZERO)
                && map.get("s1").copied() == Some(u(58))
                && map.get("s2").copied() == Some(U256::ZERO),
            "mode {mode:?} expected exact Knaster-Tarski greatest fixed point [0, 58, 0], got {plan:?}"
        );
        // Verify greatest fixed point maximality: adding +1 to s1 violates 40% cap (64/159 > 40%).
        let post_total = u(100) + plan.total_allocated;
        ensure!(
            (u(5) + u(58)) * u(10_000) <= post_total * u(4_000)
                && (u(5) + u(59)) * u(10_000) > (post_total + u(1)) * u(4_000),
            "s1=58 must be tight greatest fixed point"
        );
    }
    Ok(())
}

#[test]
fn plan_compound_sweep_caps_wide_zero_full_and_huge_u256() -> TestResult {
    // `W_A >= 10_000` (`60% / 60%` caps) + `cap = 0` + `cap = 10_000`:
    let wide_cap_legs = vec![
        CompoundSweepLeg {
            id: "a".to_owned(),
            current_value: u(100),
            target_weight_bps: u(5_000),
            max_weight_bps: u(6_000),
            net_apy_bps: u(1_500),
        },
        CompoundSweepLeg {
            id: "b".to_owned(),
            current_value: u(100),
            target_weight_bps: u(5_000),
            max_weight_bps: u(6_000),
            net_apy_bps: u(1_200),
        },
        CompoundSweepLeg {
            id: "zero_cap".to_owned(),
            current_value: u(50),
            target_weight_bps: u(0),
            max_weight_bps: u(0),
            net_apy_bps: u(9_999),
        },
    ];
    let wide_plan = plan_compound_sweep(
        u(100),
        u(0),
        u(25),
        3,
        CompoundSweepMode::HighestApy,
        &wide_cap_legs,
    )
    .map_err(|e| e.to_string())?;
    let wmap = allocations_map(&wide_plan);
    ensure!(
        wide_plan.execute
            && wide_plan.total_allocated == u(100)
            && wmap.get("zero_cap").copied() == Some(U256::ZERO)
            && wmap.get("a").copied() == Some(u(100)),
        "zero_cap must get 0 while 60%-capped leg a absorbs full 100 (200/350 = 57.1% <= 60%): {wide_plan:?}"
    );

    // `cap = 10_000` (100% uncapped) absorbs entire reward pool cleanly.
    let full_cap = vec![CompoundSweepLeg {
        id: "solo".to_owned(),
        current_value: u(100),
        target_weight_bps: u(10_000),
        max_weight_bps: u(10_000),
        net_apy_bps: u(800),
    }];
    let solo_plan = plan_compound_sweep(
        u(500),
        u(0),
        u(25),
        1,
        CompoundSweepMode::HighestApy,
        &full_cap,
    )
    .map_err(|e| e.to_string())?;
    ensure!(
        solo_plan.execute && solo_plan.total_allocated == u(500),
        "cap=10_000 must allow full allocation: {solo_plan:?}"
    );
    Ok(())
}

#[test]
fn plan_compound_sweep_huge_u256_no_overflow() -> TestResult {
    // Huge `U256` balances (`U256::MAX / 8` each, reward `U256::MAX / 16`): zero overflow & exact caps!
    let huge_val = U256::MAX >> 3usize;
    let huge_reward = U256::MAX >> 4usize;
    let huge_legs = vec![
        CompoundSweepLeg {
            id: "h1".to_owned(),
            current_value: huge_val,
            target_weight_bps: u(5_000),
            max_weight_bps: u(5_000),
            net_apy_bps: u(1_200),
        },
        CompoundSweepLeg {
            id: "h2".to_owned(),
            current_value: huge_val,
            target_weight_bps: u(5_000),
            max_weight_bps: u(5_000),
            net_apy_bps: u(1_000),
        },
    ];
    let huge_one = plan_compound_sweep(
        huge_reward,
        u(0),
        u(25),
        1,
        CompoundSweepMode::HighestApy,
        &huge_legs,
    )
    .map_err(|e| e.to_string())?;
    ensure!(
        !huge_one.execute && huge_one.total_allocated.is_zero(),
        "huge U256 1-recipient 50%-cap sweep must reject without overflow: {huge_one:?}"
    );
    let huge_two = plan_compound_sweep(
        huge_reward,
        u(0),
        u(25),
        2,
        CompoundSweepMode::Proportional,
        &huge_legs,
    )
    .map_err(|e| e.to_string())?;
    ensure!(
        huge_two.execute
            && huge_two.total_allocated + huge_two.unallocated_dust == huge_reward
            && huge_two.selected_count == u(2),
        "huge U256 2-recipient 50%-cap sweep must conserve reward without overflow: {huge_two:?}"
    );

    Ok(())
}
