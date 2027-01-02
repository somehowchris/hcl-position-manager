//! Pinned reserve refresh and reversible row mutations for extended AMM partitions.

#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-private hydration module shared with discovery and delta sync"
)]

use hpm_pool_state::{
    BalancerFlavor, CarbonOrder, ClmmFlavor, ClmmSoA, FluidDualCurve, PoolFlags, PoolStateError,
    TickWordCoverage, UniV2Flavor,
};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

use super::eligibility::{is_clmm_funded, is_pair_funded};
use super::{
    Address, BTreeMap, BTreeSet, BalancerVaultBinding, Cow, DEFAULT_ACTIVE_BIN_WINDOW,
    DiscreteBinSoA, ErpcClient, HYDRATION_MULTICALL_CONCURRENCY, HashMap, HydratedPoolData,
    HydrationStrictness, I256Bytes, IndexerError, PmmFlavor, PoolAdmission, PoolId, PoolKindTag,
    PoolSeed, PoolSnapshot, RangeU32, SnapshotHeader, SolCall, TokenId, TokenTables, U256Bytes,
    WooFiSecondBase, WrapperMode, append_pass1_calls, balancer_ext, decode_pass1_pool,
    hydrate_pass2_pages, is_native_clmm,
};
use super::{native, solidly_v2_ext, univ3_ext};
use crate::abi_ext::{pmm_ext, shifted_cp_ext};
use crate::store::PoolRefreshMeta;
use alloy_sol_types::SolValue;
use hpm_domain::ProtocolId;

/// Before/after state of an extended AMM row, including its executable eligibility.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ExtendedPoolDelta {
    pool: PoolId,
    previous: ExtendedPoolState,
    next: Option<ExtendedPoolState>,
    active_before: bool,
    active_after: bool,
    empty_optional_columns_before: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
#[expect(
    clippy::large_enum_variant,
    reason = "native SoA values are archived inline"
)]
enum ExtendedPoolState {
    NativeClmm(NativeClmmState),
    NativeV2 {
        reserves: [u128; 2],
        fees: [u32; 2],
        fee_bps: u16,
    },
    SolidlyFee {
        fee: u32,
        cap: u32,
    },
    CowBPool {
        balances: Vec<U256Bytes>,
        weights: Vec<U256Bytes>,
        fee: u64,
    },
    UniV4Fees {
        lp_fee: u32,
        protocol_fees: [u32; 2],
    },
    CurveMetadata {
        supply: U256Bytes,
        base_price: U256Bytes,
    },
    Depositor {
        supply: U256Bytes,
        entry: u16,
    },
    VaultSpreads {
        entry: u16,
        exit: u16,
    },
    ConvexBooster {
        supply: U256Bytes,
    },
    CurveCrypto {
        balances: Vec<U256Bytes>,
        price_scale: Vec<U256Bytes>,
        precisions: Vec<U256Bytes>,
        a: U256Bytes,
        gamma: U256Bytes,
        d: U256Bytes,
        mid_fee: u64,
        out_fee: u64,
        fee_gamma: U256Bytes,
        admin_fee: u64,
        future_a_gamma_time: u64,
    },
    GyroElliptic {
        balances: Vec<U256Bytes>,
        scaling_factors: Vec<U256Bytes>,
        swap_fee_wad: u64,
        c: I256Bytes,
        s: I256Bytes,
        alpha: I256Bytes,
        beta: I256Bytes,
        lambda: I256Bytes,
        tau_alpha_x: I256Bytes,
        tau_alpha_y: I256Bytes,
        tau_beta_x: I256Bytes,
        tau_beta_y: I256Bytes,
        u: I256Bytes,
        v: I256Bytes,
        w: I256Bytes,
        z: I256Bytes,
        d_sq: I256Bytes,
    },
    DiscreteBin {
        active_id: i32,
        bin_step: u16,
        base_factor: u16,
        var_fee_ctl: u32,
        vol_accum: u32,
        fee_a_in_ppm: u32,
        fee_b_in_ppm: u32,
        protocol_fees: [u32; 2],
        protocol_share_bps: u16,
        id_reference: i32,
        volatility_reference: u32,
        max_volatility_accumulator: u32,
        filter_period: u16,
        decay_period: u16,
        reduction_factor: u16,
        time_of_last_update: u64,
        bins: Vec<(i32, u128, u128)>,
    },
    ProactivePmm {
        reserve0: U256Bytes,
        reserve1: U256Bytes,
        guide_price_e18: U256Bytes,
        k_e18: U256Bytes,
        b0: U256Bytes,
        q0: U256Bytes,
        r_state: u8,
        lp_fee_e18: u64,
        mt_fee_e18: u64,
        spread_e18: u64,
        coeff_e18: u64,
        max_gamma_e18: u64,
        oracle_decimals: u8,
        fee_rate_e5: u16,
        max_notional_swap: U256Bytes,
        woofi_second_base: Option<WooFiSecondBase>,
    },
    ShiftedCp {
        real_r0: U256Bytes,
        real_r1: U256Bytes,
        virtual_r0: U256Bytes,
        virtual_r1: U256Bytes,
        fee_ppm_01: u32,
        fee_ppm_10: u32,
        strategy_id: u64,
        carbon_strategy_id: U256Bytes,
        max_out_0: U256Bytes,
        max_out_1: U256Bytes,
        carbon_orders: Option<[CarbonOrder; 2]>,
        fluid_curves: Option<FluidDualCurve>,
        smardex_fictitious: Option<[U256Bytes; 2]>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
struct NativeClmmState {
    sqrt_price: U256Bytes,
    tick: i32,
    liquidity: u128,
    ambient_liq: u128,
    fee_ppm: u32,
    fee_otz_ppm: u32,
    protocol_fees: [u32; 2],
    protocol_take: u8,
    tick_spacing: i32,
    coverage: TickWordCoverage,
    ticks: Vec<(i32, i128, u128)>,
}

impl NativeClmmState {
    fn read(table: &ClmmSoA, row: usize) -> Result<Self, IndexerError> {
        let range = *table.tick_page_range.get(row).ok_or_else(invalid_row)?;
        let (ticks, net, gross) = table.ticks.page_with_gross(range).ok_or_else(invalid_row)?;
        let fee_ppm = *table.fee_ppm.get(row).ok_or_else(invalid_row)?;
        Ok(Self {
            sqrt_price: *table.sqrt_price_x96.get(row).ok_or_else(invalid_row)?,
            tick: *table.tick.get(row).ok_or_else(invalid_row)?,
            liquidity: *table.liquidity.get(row).ok_or_else(invalid_row)?,
            ambient_liq: table.ambient_liq.get(row).copied().unwrap_or_default(),
            fee_ppm,
            fee_otz_ppm: table.fee_otz_ppm.get(row).copied().unwrap_or(fee_ppm),
            protocol_fees: [
                table
                    .protocol_fee_01_ppm
                    .get(row)
                    .copied()
                    .unwrap_or_default(),
                table
                    .protocol_fee_10_ppm
                    .get(row)
                    .copied()
                    .unwrap_or_default(),
            ],
            protocol_take: table.protocol_take.get(row).copied().unwrap_or_default(),
            tick_spacing: *table.tick_spacing.get(row).ok_or_else(invalid_row)?,
            coverage: *table
                .hydrated_word_bounds
                .get(row)
                .ok_or_else(invalid_row)?,
            ticks: ticks
                .iter()
                .zip(net)
                .zip(gross)
                .map(|((&tick, &net), &gross)| (tick, net, gross))
                .collect(),
        })
    }

    fn write(&self, table: &mut ClmmSoA, row: usize) -> Result<(), IndexerError> {
        *table.sqrt_price_x96.get_mut(row).ok_or_else(invalid_row)? = self.sqrt_price;
        *table.tick.get_mut(row).ok_or_else(invalid_row)? = self.tick;
        *table.liquidity.get_mut(row).ok_or_else(invalid_row)? = self.liquidity;
        *table.fee_ppm.get_mut(row).ok_or_else(invalid_row)? = self.fee_ppm;
        let rows = table.pool_ids.len();
        write_optional(
            &mut table.protocol_fee_01_ppm,
            rows,
            row,
            self.protocol_fees[0],
        )?;
        write_optional(
            &mut table.protocol_fee_10_ppm,
            rows,
            row,
            self.protocol_fees[1],
        )?;
        write_optional(&mut table.protocol_take, rows, row, self.protocol_take)?;
        if let Some(fee) = table.fee_otz_ppm.get_mut(row) {
            *fee = self.fee_otz_ppm;
        }
        if let Some(liquidity) = table.ambient_liq.get_mut(row) {
            *liquidity = self.ambient_liq;
        }
        *table.tick_spacing.get_mut(row).ok_or_else(invalid_row)? = self.tick_spacing;
        if let Some(spacing) = table.tick_spacing_ext.get_mut(row) {
            *spacing = u32::try_from(self.tick_spacing).map_err(|_| invalid_row())?;
        }
        *table
            .hydrated_word_bounds
            .get_mut(row)
            .ok_or_else(invalid_row)? = self.coverage;
        let std::ops::Range { start, end } =
            resize_page(&mut table.tick_page_range, row, self.ticks.len())?;
        drop(
            table
                .ticks
                .tick_idx
                .splice(start..end, self.ticks.iter().map(|tick| tick.0)),
        );
        drop(
            table
                .ticks
                .liquidity_net
                .splice(start..end, self.ticks.iter().map(|tick| tick.1)),
        );
        drop(
            table
                .ticks
                .liquidity_gross
                .splice(start..end, self.ticks.iter().map(|tick| tick.2)),
        );
        Ok(())
    }
}

impl ExtendedPoolState {
    #[expect(
        clippy::too_many_lines,
        reason = "captures each mutable SoA column for reversible journaling"
    )]
    fn read(snapshot: &PoolSnapshot, pool: PoolId) -> Result<Self, IndexerError> {
        let loc = snapshot.csr.locator(pool).ok_or_else(invalid_row)?;
        let row = usize::try_from(loc.row_index).map_err(|_| invalid_row())?;
        let state = match loc.protocol_tag {
            PoolKindTag::UniV2 => {
                let table = &snapshot.uni_v2;
                Self::NativeV2 {
                    reserves: [
                        *table.reserve0.get(row).ok_or_else(invalid_row)?,
                        *table.reserve1.get(row).ok_or_else(invalid_row)?,
                    ],
                    fees: [
                        table.fee_ppm_01_at(row).ok_or_else(invalid_row)?,
                        table.fee_ppm_10_at(row).ok_or_else(invalid_row)?,
                    ],
                    fee_bps: *table.fee_bps.get(row).ok_or_else(invalid_row)?,
                }
            }
            PoolKindTag::AeroV2 => {
                let table = &snapshot.aero_v2;
                let fee = *table.fee_ppm.get(row).ok_or_else(invalid_row)?;
                Self::SolidlyFee {
                    fee,
                    cap: table.fee_cap_ppm.get(row).copied().unwrap_or(fee),
                }
            }
            PoolKindTag::AeroCl => {
                let table = &snapshot.aero_cl;
                let fee = *table.fee_ppm.get(row).ok_or_else(invalid_row)?;
                Self::SolidlyFee {
                    fee,
                    cap: table.fee_cap_ppm.get(row).copied().unwrap_or(fee),
                }
            }
            PoolKindTag::UniV3 => Self::NativeClmm(NativeClmmState::read(&snapshot.uni_v3, row)?),
            PoolKindTag::UniV4 => {
                let table = &snapshot.uni_v4;
                Self::UniV4Fees {
                    lp_fee: *table.clmm.fee_ppm.get(row).ok_or_else(invalid_row)?,
                    protocol_fees: [
                        table
                            .protocol_fee_01_ppm
                            .get(row)
                            .copied()
                            .unwrap_or_default(),
                        table
                            .protocol_fee_10_ppm
                            .get(row)
                            .copied()
                            .unwrap_or_default(),
                    ],
                }
            }
            PoolKindTag::Balancer
                if snapshot.balancer.flavor_at(row) == Some(BalancerFlavor::CowBPool) =>
            {
                let table = &snapshot.balancer;
                let std::ops::Range { start, end } =
                    flat_range(*table.token_range.get(row).ok_or_else(invalid_row)?)?;
                Self::CowBPool {
                    balances: table
                        .balances
                        .get(start..end)
                        .ok_or_else(invalid_row)?
                        .to_vec(),
                    weights: table
                        .weights_wad
                        .get(start..end)
                        .ok_or_else(invalid_row)?
                        .to_vec(),
                    fee: *table.swap_fee_wad.get(row).ok_or_else(invalid_row)?,
                }
            }
            PoolKindTag::Erc4626
                if snapshot.erc4626.mode_at(row) == Some(WrapperMode::ConvexCurveBooster) =>
            {
                Self::ConvexBooster {
                    supply: *snapshot
                        .erc4626
                        .total_supply
                        .get(row)
                        .ok_or_else(invalid_row)?,
                }
            }
            PoolKindTag::Erc4626
                if snapshot.erc4626.mode_at(row) == Some(WrapperMode::OneWayMintOnly) =>
            {
                Self::Depositor {
                    supply: *snapshot
                        .erc4626
                        .total_supply
                        .get(row)
                        .ok_or_else(invalid_row)?,
                    entry: *snapshot
                        .erc4626
                        .entry_fee_bps
                        .get(row)
                        .ok_or_else(invalid_row)?,
                }
            }
            PoolKindTag::Erc4626 => Self::VaultSpreads {
                entry: *snapshot
                    .erc4626
                    .entry_fee_bps
                    .get(row)
                    .ok_or_else(invalid_row)?,
                exit: *snapshot
                    .erc4626
                    .exit_fee_bps
                    .get(row)
                    .ok_or_else(invalid_row)?,
            },
            PoolKindTag::CurveNg => Self::CurveMetadata {
                supply: snapshot
                    .curve_ng
                    .lp_total_supply
                    .get(row)
                    .copied()
                    .unwrap_or_default(),
                base_price: snapshot
                    .curve_ng
                    .base_virtual_price
                    .get(row)
                    .copied()
                    .unwrap_or_default(),
            },
            PoolKindTag::CurveCrypto => {
                let t = &snapshot.curve_crypto;
                let std::ops::Range { start, end } =
                    flat_range(*t.coin_range.get(row).ok_or_else(invalid_row)?)?;
                Self::CurveCrypto {
                    balances: t.balances.get(start..end).ok_or_else(invalid_row)?.to_vec(),
                    price_scale: t
                        .price_scale
                        .get(start..end)
                        .ok_or_else(invalid_row)?
                        .to_vec(),
                    precisions: t
                        .precisions
                        .get(start..end)
                        .ok_or_else(invalid_row)?
                        .to_vec(),
                    a: *t.a.get(row).ok_or_else(invalid_row)?,
                    gamma: *t.gamma.get(row).ok_or_else(invalid_row)?,
                    d: *t.d.get(row).ok_or_else(invalid_row)?,
                    mid_fee: *t.mid_fee.get(row).ok_or_else(invalid_row)?,
                    out_fee: *t.out_fee.get(row).ok_or_else(invalid_row)?,
                    fee_gamma: *t.fee_gamma.get(row).ok_or_else(invalid_row)?,
                    admin_fee: *t.admin_fee.get(row).ok_or_else(invalid_row)?,
                    future_a_gamma_time: t.future_a_gamma_time_at(row),
                }
            }
            PoolKindTag::GyroElliptic => {
                let t = &snapshot.gyro;
                let std::ops::Range { start, end } =
                    flat_range(*t.token_range.get(row).ok_or_else(invalid_row)?)?;
                Self::GyroElliptic {
                    balances: t.balances.get(start..end).ok_or_else(invalid_row)?.to_vec(),
                    scaling_factors: t
                        .scaling_factors
                        .get(start..end)
                        .ok_or_else(invalid_row)?
                        .to_vec(),
                    swap_fee_wad: *t.swap_fee_wad.get(row).ok_or_else(invalid_row)?,
                    c: *t.c.get(row).ok_or_else(invalid_row)?,
                    s: *t.s.get(row).ok_or_else(invalid_row)?,
                    alpha: *t.alpha.get(row).ok_or_else(invalid_row)?,
                    beta: *t.beta.get(row).ok_or_else(invalid_row)?,
                    lambda: *t.lambda.get(row).ok_or_else(invalid_row)?,
                    tau_alpha_x: *t.tau_alpha_x.get(row).ok_or_else(invalid_row)?,
                    tau_alpha_y: *t.tau_alpha_y.get(row).ok_or_else(invalid_row)?,
                    tau_beta_x: *t.tau_beta_x.get(row).ok_or_else(invalid_row)?,
                    tau_beta_y: *t.tau_beta_y.get(row).ok_or_else(invalid_row)?,
                    u: *t.u.get(row).ok_or_else(invalid_row)?,
                    v: *t.v.get(row).ok_or_else(invalid_row)?,
                    w: *t.w.get(row).ok_or_else(invalid_row)?,
                    z: *t.z.get(row).ok_or_else(invalid_row)?,
                    d_sq: *t.d_sq.get(row).ok_or_else(invalid_row)?,
                }
            }
            PoolKindTag::DiscreteBin => {
                let t = &snapshot.discrete_bin;
                Self::DiscreteBin {
                    active_id: *t.active_id.get(row).ok_or_else(invalid_row)?,
                    bin_step: *t.bin_step.get(row).ok_or_else(invalid_row)?,
                    base_factor: *t.base_factor.get(row).ok_or_else(invalid_row)?,
                    var_fee_ctl: *t.var_fee_ctl.get(row).ok_or_else(invalid_row)?,
                    vol_accum: *t.vol_accum.get(row).ok_or_else(invalid_row)?,
                    fee_a_in_ppm: *t.fee_a_in_ppm.get(row).ok_or_else(invalid_row)?,
                    fee_b_in_ppm: *t.fee_b_in_ppm.get(row).ok_or_else(invalid_row)?,
                    protocol_fees: [
                        t.protocol_fee_01_ppm.get(row).copied().unwrap_or_default(),
                        t.protocol_fee_10_ppm.get(row).copied().unwrap_or_default(),
                    ],
                    protocol_share_bps: t.protocol_share_bps.get(row).copied().unwrap_or_default(),
                    id_reference: t.id_reference.get(row).copied().unwrap_or_default(),
                    volatility_reference: t
                        .volatility_reference
                        .get(row)
                        .copied()
                        .unwrap_or_default(),
                    max_volatility_accumulator: t
                        .max_volatility_accumulator
                        .get(row)
                        .copied()
                        .unwrap_or_default(),
                    bins: read_bins(t, row)?,
                    filter_period: t.filter_period.get(row).copied().unwrap_or_default(),
                    decay_period: t.decay_period.get(row).copied().unwrap_or_default(),
                    reduction_factor: t.reduction_factor.get(row).copied().unwrap_or_default(),
                    time_of_last_update: t
                        .time_of_last_update
                        .get(row)
                        .copied()
                        .unwrap_or_default(),
                }
            }
            PoolKindTag::ProactivePmm => {
                let t = &snapshot.proactive_pmm;
                Self::ProactivePmm {
                    reserve0: *t.reserve0.get(row).ok_or_else(invalid_row)?,
                    reserve1: *t.reserve1.get(row).ok_or_else(invalid_row)?,
                    guide_price_e18: *t.guide_price_e18.get(row).ok_or_else(invalid_row)?,
                    k_e18: *t.k_e18.get(row).ok_or_else(invalid_row)?,
                    b0: *t.b0.get(row).ok_or_else(invalid_row)?,
                    q0: *t.q0.get(row).ok_or_else(invalid_row)?,
                    r_state: *t.r_state.get(row).ok_or_else(invalid_row)?,
                    lp_fee_e18: *t.lp_fee_e18.get(row).ok_or_else(invalid_row)?,
                    mt_fee_e18: *t.mt_fee_e18.get(row).ok_or_else(invalid_row)?,
                    spread_e18: *t.spread_e18.get(row).ok_or_else(invalid_row)?,
                    coeff_e18: *t.coeff_e18.get(row).ok_or_else(invalid_row)?,
                    max_gamma_e18: *t.max_gamma_e18.get(row).ok_or_else(invalid_row)?,
                    oracle_decimals: t.oracle_decimals.get(row).copied().unwrap_or_default(),
                    fee_rate_e5: t.fee_rate_e5.get(row).copied().unwrap_or_default(),
                    max_notional_swap: t.max_notional_swap.get(row).copied().unwrap_or_default(),
                    woofi_second_base: t.woofi_second_base.get(row).copied().unwrap_or_default(),
                }
            }
            PoolKindTag::ShiftedCp => {
                let t = &snapshot.shifted_cp;
                Self::ShiftedCp {
                    real_r0: *t.real_r0.get(row).ok_or_else(invalid_row)?,
                    real_r1: *t.real_r1.get(row).ok_or_else(invalid_row)?,
                    virtual_r0: *t.virtual_r0.get(row).ok_or_else(invalid_row)?,
                    virtual_r1: *t.virtual_r1.get(row).ok_or_else(invalid_row)?,
                    fee_ppm_01: *t.fee_ppm_01.get(row).ok_or_else(invalid_row)?,
                    fee_ppm_10: *t.fee_ppm_10.get(row).ok_or_else(invalid_row)?,
                    strategy_id: t.strategy_id.get(row).copied().unwrap_or_default(),
                    carbon_strategy_id: t.carbon_strategy_id.get(row).copied().unwrap_or_default(),
                    max_out_0: t.max_out_0.get(row).copied().unwrap_or_default(),
                    max_out_1: t.max_out_1.get(row).copied().unwrap_or_default(),
                    carbon_orders: t.carbon_orders_at(row),
                    fluid_curves: t.fluid_curves_at(row),
                    smardex_fictitious: t.smardex_fictitious.get(row).copied().flatten(),
                }
            }
            _ => return Err(invalid_row()),
        };
        Ok(state)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "applies each journaled field to its matching SoA column"
    )]
    fn write(&self, snapshot: &mut PoolSnapshot, pool: PoolId) -> Result<(), IndexerError> {
        let loc = snapshot.csr.locator(pool).ok_or_else(invalid_row)?;
        let row = usize::try_from(loc.row_index).map_err(|_| invalid_row())?;
        match (self, loc.protocol_tag) {
            (Self::NativeClmm(state), PoolKindTag::UniV3) => {
                state.write(&mut snapshot.uni_v3, row)?;
            }

            (
                Self::NativeV2 {
                    reserves,
                    fees,
                    fee_bps,
                },
                PoolKindTag::UniV2,
            ) => {
                let table = &mut snapshot.uni_v2;
                if table.fee_ppm_01.is_empty() {
                    table
                        .fee_ppm_01
                        .extend(table.fee_bps.iter().copied().map(super::bps_to_ppm));
                }
                if table.fee_ppm_10.is_empty() {
                    table.fee_ppm_10.extend_from_slice(&table.fee_ppm_01);
                }
                *table.reserve0.get_mut(row).ok_or_else(invalid_row)? = reserves[0];
                *table.reserve1.get_mut(row).ok_or_else(invalid_row)? = reserves[1];
                *table.fee_bps.get_mut(row).ok_or_else(invalid_row)? = *fee_bps;
                *table.fee_ppm_01.get_mut(row).ok_or_else(invalid_row)? = fees[0];
                *table.fee_ppm_10.get_mut(row).ok_or_else(invalid_row)? = fees[1];
            }
            (Self::SolidlyFee { fee, cap }, PoolKindTag::AeroV2 | PoolKindTag::AeroCl) => {
                let (fees, caps) = if loc.protocol_tag == PoolKindTag::AeroV2 {
                    (
                        &mut snapshot.aero_v2.fee_ppm,
                        &mut snapshot.aero_v2.fee_cap_ppm,
                    )
                } else {
                    (
                        &mut snapshot.aero_cl.fee_ppm,
                        &mut snapshot.aero_cl.fee_cap_ppm,
                    )
                };
                if caps.is_empty() {
                    caps.extend_from_slice(fees);
                }
                *fees.get_mut(row).ok_or_else(invalid_row)? = *fee;
                *caps.get_mut(row).ok_or_else(invalid_row)? = *cap;
            }
            (
                Self::UniV4Fees {
                    lp_fee,
                    protocol_fees,
                },
                PoolKindTag::UniV4,
            ) => {
                let table = &mut snapshot.uni_v4;
                let rows = table.clmm.pool_ids.len();
                // Legacy snapshots use the CLMM fee as the LP-fee fallback.
                if table.dynamic_lp_fee_ppm.is_empty() {
                    table
                        .dynamic_lp_fee_ppm
                        .extend_from_slice(&table.clmm.fee_ppm);
                }
                *table.clmm.fee_ppm.get_mut(row).ok_or_else(invalid_row)? = *lp_fee;
                *table
                    .dynamic_lp_fee_ppm
                    .get_mut(row)
                    .ok_or_else(invalid_row)? = *lp_fee;
                write_optional(&mut table.protocol_fee_01_ppm, rows, row, protocol_fees[0])?;
                write_optional(&mut table.protocol_fee_10_ppm, rows, row, protocol_fees[1])?;
            }
            (
                Self::CowBPool {
                    balances,
                    weights,
                    fee,
                },
                PoolKindTag::Balancer,
            ) => {
                let table = &mut snapshot.balancer;
                let RangeU32 { start, len } =
                    *table.token_range.get(row).ok_or_else(invalid_row)?;
                write_slice(
                    &mut table.balances,
                    flat_range(RangeU32 { start, len })?,
                    balances,
                )?;
                write_slice(
                    &mut table.weights_wad,
                    flat_range(RangeU32 { start, len })?,
                    weights,
                )?;
                *table.swap_fee_wad.get_mut(row).ok_or_else(invalid_row)? = *fee;
            }
            (Self::CurveMetadata { supply, base_price }, PoolKindTag::CurveNg) => {
                let table = &mut snapshot.curve_ng;
                let rows = table.pool_ids.len();
                write_optional(&mut table.lp_total_supply, rows, row, *supply)?;
                write_optional(&mut table.base_virtual_price, rows, row, *base_price)?;
            }
            (Self::Depositor { supply, entry }, PoolKindTag::Erc4626) => {
                let table = &mut snapshot.erc4626;
                *table.total_assets.get_mut(row).ok_or_else(invalid_row)? = *supply;
                *table.total_supply.get_mut(row).ok_or_else(invalid_row)? = *supply;
                *table.entry_fee_bps.get_mut(row).ok_or_else(invalid_row)? = *entry;
            }
            (Self::VaultSpreads { entry, exit }, PoolKindTag::Erc4626) => {
                *snapshot
                    .erc4626
                    .entry_fee_bps
                    .get_mut(row)
                    .ok_or_else(invalid_row)? = *entry;
                *snapshot
                    .erc4626
                    .exit_fee_bps
                    .get_mut(row)
                    .ok_or_else(invalid_row)? = *exit;
            }
            (Self::ConvexBooster { supply }, PoolKindTag::Erc4626)
                if snapshot.erc4626.mode_at(row) == Some(WrapperMode::ConvexCurveBooster) =>
            {
                let table = &mut snapshot.erc4626;
                *table.total_assets.get_mut(row).ok_or_else(invalid_row)? = *supply;
                *table.total_supply.get_mut(row).ok_or_else(invalid_row)? = *supply;
                *table.max_redeem.get_mut(row).ok_or_else(invalid_row)? = *supply;
            }
            (
                Self::CurveCrypto {
                    balances,
                    price_scale,
                    precisions,
                    a,
                    gamma,
                    d,
                    mid_fee,
                    out_fee,
                    fee_gamma,
                    admin_fee,
                    future_a_gamma_time,
                },
                PoolKindTag::CurveCrypto,
            ) => {
                let t = &mut snapshot.curve_crypto;
                write_optional(
                    &mut t.future_a_gamma_time,
                    t.pool_ids.len(),
                    row,
                    *future_a_gamma_time,
                )?;
                let std::ops::Range { start, end } =
                    flat_range(*t.coin_range.get(row).ok_or_else(invalid_row)?)?;
                write_slice(&mut t.balances, start..end, balances)?;
                write_slice(&mut t.price_scale, start..end, price_scale)?;
                write_slice(&mut t.precisions, start..end, precisions)?;
                *t.a.get_mut(row).ok_or_else(invalid_row)? = *a;
                *t.gamma.get_mut(row).ok_or_else(invalid_row)? = *gamma;
                *t.d.get_mut(row).ok_or_else(invalid_row)? = *d;
                *t.mid_fee.get_mut(row).ok_or_else(invalid_row)? = *mid_fee;
                *t.out_fee.get_mut(row).ok_or_else(invalid_row)? = *out_fee;
                *t.fee_gamma.get_mut(row).ok_or_else(invalid_row)? = *fee_gamma;
                *t.admin_fee.get_mut(row).ok_or_else(invalid_row)? = *admin_fee;
            }
            (
                Self::GyroElliptic {
                    balances,
                    scaling_factors,
                    swap_fee_wad,
                    c,
                    s,
                    alpha,
                    beta,
                    lambda,
                    tau_alpha_x,
                    tau_alpha_y,
                    tau_beta_x,
                    tau_beta_y,
                    u,
                    v,
                    w,
                    z,
                    d_sq,
                },
                PoolKindTag::GyroElliptic,
            ) => {
                let t = &mut snapshot.gyro;
                let std::ops::Range { start, end } =
                    flat_range(*t.token_range.get(row).ok_or_else(invalid_row)?)?;
                write_slice(&mut t.balances, start..end, balances)?;
                write_slice(&mut t.scaling_factors, start..end, scaling_factors)?;
                *t.swap_fee_wad.get_mut(row).ok_or_else(invalid_row)? = *swap_fee_wad;
                *t.c.get_mut(row).ok_or_else(invalid_row)? = *c;
                *t.s.get_mut(row).ok_or_else(invalid_row)? = *s;
                *t.alpha.get_mut(row).ok_or_else(invalid_row)? = *alpha;
                *t.beta.get_mut(row).ok_or_else(invalid_row)? = *beta;
                *t.lambda.get_mut(row).ok_or_else(invalid_row)? = *lambda;
                *t.tau_alpha_x.get_mut(row).ok_or_else(invalid_row)? = *tau_alpha_x;
                *t.tau_alpha_y.get_mut(row).ok_or_else(invalid_row)? = *tau_alpha_y;
                *t.tau_beta_x.get_mut(row).ok_or_else(invalid_row)? = *tau_beta_x;
                *t.tau_beta_y.get_mut(row).ok_or_else(invalid_row)? = *tau_beta_y;
                *t.u.get_mut(row).ok_or_else(invalid_row)? = *u;
                *t.v.get_mut(row).ok_or_else(invalid_row)? = *v;
                *t.w.get_mut(row).ok_or_else(invalid_row)? = *w;
                *t.z.get_mut(row).ok_or_else(invalid_row)? = *z;
                *t.d_sq.get_mut(row).ok_or_else(invalid_row)? = *d_sq;
            }
            (
                Self::DiscreteBin {
                    active_id,
                    bin_step,
                    base_factor,
                    var_fee_ctl,
                    vol_accum,
                    fee_a_in_ppm,
                    fee_b_in_ppm,
                    protocol_fees,
                    protocol_share_bps,
                    id_reference,
                    volatility_reference,
                    max_volatility_accumulator,
                    filter_period,
                    decay_period,
                    reduction_factor,
                    time_of_last_update,
                    bins,
                },
                PoolKindTag::DiscreteBin,
            ) => {
                let t = &mut snapshot.discrete_bin;
                let rows = t.pool_ids.len();
                write_optional(&mut t.protocol_fee_01_ppm, rows, row, protocol_fees[0])?;
                write_optional(&mut t.protocol_fee_10_ppm, rows, row, protocol_fees[1])?;
                write_optional(&mut t.protocol_share_bps, rows, row, *protocol_share_bps)?;
                write_optional(&mut t.filter_period, t.pool_ids.len(), row, *filter_period)?;
                write_optional(&mut t.decay_period, t.pool_ids.len(), row, *decay_period)?;
                write_optional(
                    &mut t.reduction_factor,
                    t.pool_ids.len(),
                    row,
                    *reduction_factor,
                )?;
                write_optional(
                    &mut t.time_of_last_update,
                    t.pool_ids.len(),
                    row,
                    *time_of_last_update,
                )?;
                *t.active_id.get_mut(row).ok_or_else(invalid_row)? = *active_id;
                *t.bin_step.get_mut(row).ok_or_else(invalid_row)? = *bin_step;
                *t.base_factor.get_mut(row).ok_or_else(invalid_row)? = *base_factor;
                *t.var_fee_ctl.get_mut(row).ok_or_else(invalid_row)? = *var_fee_ctl;
                *t.vol_accum.get_mut(row).ok_or_else(invalid_row)? = *vol_accum;
                *t.fee_a_in_ppm.get_mut(row).ok_or_else(invalid_row)? = *fee_a_in_ppm;
                *t.fee_b_in_ppm.get_mut(row).ok_or_else(invalid_row)? = *fee_b_in_ppm;
                write_optional(&mut t.id_reference, t.pool_ids.len(), row, *id_reference)?;
                write_optional(
                    &mut t.volatility_reference,
                    t.pool_ids.len(),
                    row,
                    *volatility_reference,
                )?;
                write_optional(
                    &mut t.max_volatility_accumulator,
                    t.pool_ids.len(),
                    row,
                    *max_volatility_accumulator,
                )?;
                replace_bins(t, row, bins)?;
            }
            (
                Self::ProactivePmm {
                    reserve0,
                    reserve1,
                    guide_price_e18,
                    k_e18,
                    b0,
                    q0,
                    r_state,
                    lp_fee_e18,
                    mt_fee_e18,
                    spread_e18,
                    coeff_e18,
                    max_gamma_e18,
                    oracle_decimals,
                    fee_rate_e5,
                    max_notional_swap,
                    woofi_second_base,
                },
                PoolKindTag::ProactivePmm,
            ) => {
                let t = &mut snapshot.proactive_pmm;
                *t.reserve0.get_mut(row).ok_or_else(invalid_row)? = *reserve0;
                *t.reserve1.get_mut(row).ok_or_else(invalid_row)? = *reserve1;
                *t.guide_price_e18.get_mut(row).ok_or_else(invalid_row)? = *guide_price_e18;
                *t.k_e18.get_mut(row).ok_or_else(invalid_row)? = *k_e18;
                *t.b0.get_mut(row).ok_or_else(invalid_row)? = *b0;
                *t.q0.get_mut(row).ok_or_else(invalid_row)? = *q0;
                *t.r_state.get_mut(row).ok_or_else(invalid_row)? = *r_state;
                *t.lp_fee_e18.get_mut(row).ok_or_else(invalid_row)? = *lp_fee_e18;
                *t.mt_fee_e18.get_mut(row).ok_or_else(invalid_row)? = *mt_fee_e18;
                *t.spread_e18.get_mut(row).ok_or_else(invalid_row)? = *spread_e18;
                *t.coeff_e18.get_mut(row).ok_or_else(invalid_row)? = *coeff_e18;
                *t.max_gamma_e18.get_mut(row).ok_or_else(invalid_row)? = *max_gamma_e18;
                write_optional(
                    &mut t.oracle_decimals,
                    t.pool_ids.len(),
                    row,
                    *oracle_decimals,
                )?;
                write_optional(&mut t.fee_rate_e5, t.pool_ids.len(), row, *fee_rate_e5)?;
                write_optional(
                    &mut t.max_notional_swap,
                    t.pool_ids.len(),
                    row,
                    *max_notional_swap,
                )?;
                write_optional(
                    &mut t.woofi_second_base,
                    t.pool_ids.len(),
                    row,
                    *woofi_second_base,
                )?;
            }
            (
                Self::ShiftedCp {
                    real_r0,
                    real_r1,
                    virtual_r0,
                    virtual_r1,
                    fee_ppm_01,
                    fee_ppm_10,
                    strategy_id,
                    carbon_strategy_id,
                    max_out_0,
                    max_out_1,
                    carbon_orders,
                    fluid_curves,
                    smardex_fictitious,
                },
                PoolKindTag::ShiftedCp,
            ) => {
                let t = &mut snapshot.shifted_cp;
                write_optional(&mut t.carbon_orders, t.pool_ids.len(), row, *carbon_orders)?;
                write_optional(&mut t.fluid_curves, t.pool_ids.len(), row, *fluid_curves)?;
                write_optional(
                    &mut t.smardex_fictitious,
                    t.pool_ids.len(),
                    row,
                    *smardex_fictitious,
                )?;
                *t.real_r0.get_mut(row).ok_or_else(invalid_row)? = *real_r0;
                *t.real_r1.get_mut(row).ok_or_else(invalid_row)? = *real_r1;
                *t.virtual_r0.get_mut(row).ok_or_else(invalid_row)? = *virtual_r0;
                *t.virtual_r1.get_mut(row).ok_or_else(invalid_row)? = *virtual_r1;
                *t.fee_ppm_01.get_mut(row).ok_or_else(invalid_row)? = *fee_ppm_01;
                *t.fee_ppm_10.get_mut(row).ok_or_else(invalid_row)? = *fee_ppm_10;
                write_optional(&mut t.strategy_id, t.pool_ids.len(), row, *strategy_id)?;
                write_optional(
                    &mut t.carbon_strategy_id,
                    t.pool_ids.len(),
                    row,
                    *carbon_strategy_id,
                )?;
                write_optional(&mut t.max_out_0, t.pool_ids.len(), row, *max_out_0)?;
                write_optional(&mut t.max_out_1, t.pool_ids.len(), row, *max_out_1)?;
            }
            _ => return Err(invalid_row()),
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "maps protocol hydration records to the journal layout"
    )]
    fn from_hydrated(data: HydratedPoolData) -> Option<Self> {
        let state = match data {
            HydratedPoolData::UniV2 {
                reserve0,
                reserve1,
                fees,
                fee_bps,
                ..
            } => Self::NativeV2 {
                reserves: [reserve0, reserve1],
                fees,
                fee_bps,
            },
            HydratedPoolData::Clmm {
                sqrt_price_x96,
                tick,
                liquidity,
                fee_ppm,
                tick_spacing,
                hydrated_word_bounds,
                ticks,
                identity,
                ..
            } => Self::NativeClmm(NativeClmmState {
                sqrt_price: sqrt_price_x96.into(),
                tick,
                liquidity,
                ambient_liq: identity.ambient_liq,
                fee_ppm,
                fee_otz_ppm: identity.fee_otz_ppm.unwrap_or(fee_ppm),
                protocol_fees: identity.protocol_fees,
                protocol_take: identity.protocol_take,
                tick_spacing,
                coverage: hydrated_word_bounds,
                ticks,
            }),

            HydratedPoolData::Balancer {
                flavor: BalancerFlavor::CowBPool,
                balances,
                weights_wad,
                swap_fee_wad,
                ..
            } => Self::CowBPool {
                balances: balances.into_iter().map(U256Bytes::from).collect(),
                weights: weights_wad.into_iter().map(U256Bytes::from).collect(),
                fee: swap_fee_wad,
            },
            HydratedPoolData::Erc4626 {
                mode: WrapperMode::OneWayMintOnly,
                total_supply,
                entry_fee_bps,
                ..
            } => Self::Depositor {
                supply: total_supply.into(),
                entry: entry_fee_bps,
            },
            HydratedPoolData::Erc4626 {
                mode: WrapperMode::ConvexCurveBooster,
                total_supply,
                ..
            } => Self::ConvexBooster {
                supply: U256Bytes::from(total_supply),
            },
            HydratedPoolData::CurveCrypto {
                balances,
                price_scale,
                precisions,
                a,
                gamma,
                d,
                mid_fee,
                out_fee,
                fee_gamma,
                admin_fee,
                future_a_gamma_time,
                ..
            } => Self::CurveCrypto {
                balances: balances.into_iter().map(U256Bytes::from).collect(),
                price_scale: price_scale.into_iter().map(U256Bytes::from).collect(),
                precisions: precisions.into_iter().map(U256Bytes::from).collect(),
                a: U256Bytes::from(a),
                gamma: U256Bytes::from(gamma),
                d: U256Bytes::from(d),
                mid_fee,
                out_fee,
                fee_gamma: U256Bytes::from(fee_gamma),
                admin_fee,
                future_a_gamma_time,
            },
            HydratedPoolData::GyroElliptic {
                balances,
                scaling_factors,
                swap_fee_wad,
                c,
                s,
                alpha,
                beta,
                lambda,
                tau_alpha_x,
                tau_alpha_y,
                tau_beta_x,
                tau_beta_y,
                u,
                v,
                w,
                z,
                d_sq,
                ..
            } => Self::GyroElliptic {
                balances: balances.into_iter().map(U256Bytes::from).collect(),
                scaling_factors: scaling_factors.into_iter().map(U256Bytes::from).collect(),
                swap_fee_wad,
                c: I256Bytes::from(c),
                s: I256Bytes::from(s),
                alpha: I256Bytes::from(alpha),
                beta: I256Bytes::from(beta),
                lambda: I256Bytes::from(lambda),
                tau_alpha_x: I256Bytes::from(tau_alpha_x),
                tau_alpha_y: I256Bytes::from(tau_alpha_y),
                tau_beta_x: I256Bytes::from(tau_beta_x),
                tau_beta_y: I256Bytes::from(tau_beta_y),
                u: I256Bytes::from(u),
                v: I256Bytes::from(v),
                w: I256Bytes::from(w),
                z: I256Bytes::from(z),
                d_sq: I256Bytes::from(d_sq),
            },
            HydratedPoolData::DiscreteBin {
                active_id,
                bin_step,
                base_factor,
                var_fee_ctl,
                vol_accum,
                fee_a_in_ppm,
                fee_b_in_ppm,
                protocol_fees,
                protocol_share_bps,
                id_reference,
                volatility_reference,
                max_volatility_accumulator,
                filter_period,
                decay_period,
                reduction_factor,
                time_of_last_update,
                bins,
                ..
            } => Self::DiscreteBin {
                active_id,
                bin_step,
                base_factor,
                var_fee_ctl,
                vol_accum,
                fee_a_in_ppm,
                fee_b_in_ppm,
                protocol_fees,
                protocol_share_bps,
                id_reference,
                volatility_reference,
                max_volatility_accumulator,
                bins,
                filter_period,
                decay_period,
                reduction_factor,
                time_of_last_update,
            },
            HydratedPoolData::ProactivePmm {
                reserve0,
                reserve1,
                guide_price_e18,
                k_e18,
                b0,
                q0,
                r_state,
                lp_fee_e18,
                mt_fee_e18,
                spread_e18,
                coeff_e18,
                max_gamma_e18,
                oracle_decimals,
                fee_rate_e5,
                max_notional_swap,
                woofi_second_base,
                ..
            } => Self::ProactivePmm {
                reserve0: U256Bytes::from(reserve0),
                reserve1: U256Bytes::from(reserve1),
                guide_price_e18: U256Bytes::from(guide_price_e18),
                k_e18: U256Bytes::from(k_e18),
                b0: U256Bytes::from(b0),
                q0: U256Bytes::from(q0),
                r_state,
                lp_fee_e18,
                mt_fee_e18,
                spread_e18,
                coeff_e18,
                max_gamma_e18,
                oracle_decimals,
                fee_rate_e5,
                max_notional_swap,
                woofi_second_base,
            },
            HydratedPoolData::ShiftedCp {
                real_r0,
                real_r1,
                virtual_r0,
                virtual_r1,
                fee_ppm_01,
                fee_ppm_10,
                strategy_id,
                max_out_0,
                max_out_1,
                carbon_orders,
                fluid_curves,
                smardex_fictitious,
                ..
            } => Self::ShiftedCp {
                real_r0: U256Bytes::from(real_r0),
                real_r1: U256Bytes::from(real_r1),
                virtual_r0: U256Bytes::from(virtual_r0),
                virtual_r1: U256Bytes::from(virtual_r1),
                fee_ppm_01,
                fee_ppm_10,
                strategy_id: strategy_id.as_limbs()[0],
                carbon_strategy_id: U256Bytes::from(strategy_id),
                max_out_0: U256Bytes::from(max_out_0),
                max_out_1: U256Bytes::from(max_out_1),
                carbon_orders,
                fluid_curves,
                smardex_fictitious,
            },
            _ => return None,
        };
        Some(state)
    }
}

const fn invalid_row() -> IndexerError {
    IndexerError::InvalidInput(Cow::Borrowed("invalid extended AMM row"))
}

fn flat_range(range: RangeU32) -> Result<std::ops::Range<usize>, IndexerError> {
    let start = usize::try_from(range.start).map_err(|_| invalid_row())?;
    let len = usize::try_from(range.len).map_err(|_| invalid_row())?;
    Ok(start..start.checked_add(len).ok_or_else(invalid_row)?)
}

fn write_slice<T: Copy>(
    column: &mut [T],
    range: std::ops::Range<usize>,
    values: &[T],
) -> Result<(), IndexerError> {
    column
        .get_mut(range)
        .filter(|target| target.len() == values.len())
        .ok_or_else(invalid_row)?
        .copy_from_slice(values);
    Ok(())
}

fn write_optional<T: Copy + Default + PartialEq>(
    column: &mut Vec<T>,
    rows: usize,
    row: usize,
    value: T,
) -> Result<(), IndexerError> {
    if column.is_empty() {
        if value == T::default() {
            return Ok(());
        }
        column.resize(rows, T::default());
    }
    *column.get_mut(row).ok_or_else(invalid_row)? = value;
    Ok(())
}

fn read_bins(table: &DiscreteBinSoA, row: usize) -> Result<Vec<(i32, u128, u128)>, IndexerError> {
    let range = *table.bin_page_range.get(row).ok_or_else(invalid_row)?;
    let (id, x, y) = table.bins.page(range).ok_or_else(invalid_row)?;
    Ok(id
        .iter()
        .zip(x)
        .zip(y)
        .map(|((&id, &x), &y)| (id, x, y))
        .collect())
}

fn resize_page(
    pages: &mut [RangeU32],
    row: usize,
    replacement_len: usize,
) -> Result<std::ops::Range<usize>, IndexerError> {
    let page = *pages.get(row).ok_or_else(invalid_row)?;
    let std::ops::Range { start, end } = flat_range(page)?;
    let len = u32::try_from(replacement_len).map_err(|_| invalid_row())?;
    let new_end = page.start.checked_add(len).ok_or_else(invalid_row)?;
    let old_end = page.start.checked_add(page.len).ok_or_else(invalid_row)?;
    if old_end == new_end {
        return Ok(start..end);
    }
    for (other_row, other) in pages.iter_mut().enumerate() {
        if other_row == row {
            other.len = len;
        } else if other.start >= old_end
            && (other.start > page.start || other_row > row || other.len > 0)
        {
            other.start = other
                .start
                .checked_sub(old_end)
                .and_then(|offset| new_end.checked_add(offset))
                .ok_or_else(invalid_row)?;
        }
    }
    Ok(start..end)
}

fn replace_bins(
    table: &mut DiscreteBinSoA,
    row: usize,
    replacement: &[(i32, u128, u128)],
) -> Result<(), IndexerError> {
    let std::ops::Range { start, end } =
        resize_page(&mut table.bin_page_range, row, replacement.len())?;
    drop(
        table
            .bins
            .bin_id
            .splice(start..end, replacement.iter().map(|b| b.0)),
    );
    drop(
        table
            .bins
            .reserve_x
            .splice(start..end, replacement.iter().map(|b| b.1)),
    );
    drop(
        table
            .bins
            .reserve_y
            .splice(start..end, replacement.iter().map(|b| b.2)),
    );
    Ok(())
}

impl ExtendedPoolDelta {
    pub(crate) const fn pool(&self) -> PoolId {
        self.pool
    }

    pub(crate) const fn is_native_clmm(&self) -> bool {
        matches!(self.previous, ExtendedPoolState::NativeClmm(_))
    }

    pub(crate) fn restore_optional_columns(&self, snapshot: &mut PoolSnapshot) {
        if self.empty_optional_columns_before == 0 {
            return;
        }
        for (index, was_empty) in optional_columns().into_iter().enumerate() {
            if self.empty_optional_columns_before & (1 << index) != 0 {
                was_empty(snapshot);
            }
        }
        snapshot.bump_state_revision();
    }

    #[cfg(test)]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "orders before and after values by replay direction"
    )]
    pub(crate) fn apply(
        &self,
        snapshot: &mut PoolSnapshot,
        reverse: bool,
    ) -> Result<(), IndexerError> {
        let next = self.next.as_ref().unwrap_or(&self.previous);
        let (expected, target, active_before, active_after) = if reverse {
            (next, &self.previous, self.active_after, self.active_before)
        } else {
            (&self.previous, next, self.active_before, self.active_after)
        };
        if snapshot.bitmaps.active_pools.contains(self.pool.0) != active_before
            || ExtendedPoolState::read(snapshot, self.pool)? != *expected
        {
            return Err(PoolStateError::JournalIntegrity(format!(
                "extended AMM row or eligibility mismatch for pool {}",
                self.pool.0,
            ))
            .into());
        }
        if expected != target {
            target.write(snapshot, self.pool)?;
        }
        if active_after {
            snapshot.bitmaps.active_pools.insert(self.pool.0);
        } else {
            snapshot.bitmaps.active_pools.remove(self.pool.0);
        }
        snapshot.bump_state_revision();
        Ok(())
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "reconstructs pinned refresh inputs from the snapshot's native pool identities"
)]
fn refresh_seed(
    snapshot: &PoolSnapshot,
    pool: PoolId,
    dependency: Option<Address>,
) -> Option<PoolSeed> {
    let loc = snapshot.csr.locator(pool)?;
    let row = usize::try_from(loc.row_index).ok()?;
    let currencies: Vec<Address> = snapshot
        .csr
        .tokens_for_pool(pool)?
        .iter()
        .map(|id| {
            snapshot
                .tokens
                .get(usize::try_from(id.0).ok()?)
                .map(|token| token.address.to_address())
        })
        .collect::<Option<_>>()?;
    let pair = || Some((*currencies.first()?, *currencies.get(1)?));
    Some(match loc.protocol_tag {
        PoolKindTag::UniV2 => {
            let table = &snapshot.uni_v2;
            let (token0, token1) = pair()?;
            PoolSeed::UniV2 {
                address: table.addresses.get(row)?.to_address(),
                token0,
                token1,
                fee_bps: *table.fee_bps.get(row)?,
                gas_overhead: *table.gas_overhead.get(row)?,
                expected_codehash: None,
            }
        }
        PoolKindTag::UniV3 => {
            let table = &snapshot.uni_v3;
            if let Some(Some(key)) = table.pancake_infinity_key.get(row) {
                return Some(PoolSeed::PancakeInfinityCl { key: *key });
            }
            let (token0, token1) = pair()?;
            let address = table.addresses.get(row)?.to_address();
            match table.flavor_at(row)? {
                ClmmFlavor::AmbientL => PoolSeed::Ambient {
                    dex: address,
                    query: table
                        .ambient_query
                        .get(row)
                        .map(|address| address.to_address())
                        .filter(|query| !query.is_zero())
                        .or(dependency)?,
                    base: token0,
                    quote: token1,
                    pool_idx: *table.ambient_pool_idx.get(row)?,
                },
                ClmmFlavor::EkuboQ128 => PoolSeed::Ekubo {
                    core: address,
                    token0,
                    token1,
                    fee: table.ekubo_fee_q64_at(row)?,
                    tick_spacing: u32::try_from(*table.tick_spacing.get(row)?).ok()?,
                    extension: table.ekubo_extension.get(row)?.to_address(),
                },
                _ if native_protocol(snapshot, pool).is_some() => PoolSeed::UniV3 {
                    address,
                    token0,
                    token1,
                    fee_ppm: *table.fee_ppm.get(row)?,
                    tick_spacing: *table.tick_spacing.get(row)?,
                    tick_window_words: super::DEFAULT_ACTIVE_TICK_WINDOW_WORDS,
                    expected_codehash: None,
                },
                _ => return None,
            }
        }

        PoolKindTag::Balancer
            if snapshot.balancer.flavor_at(row) == Some(BalancerFlavor::CowBPool) =>
        {
            PoolSeed::CowBPool {
                address: snapshot.balancer.addresses.get(row)?.to_address(),
                tokens: currencies,
            }
        }
        PoolKindTag::Erc4626
            if snapshot.erc4626.mode_at(row) == Some(WrapperMode::OneWayMintOnly) =>
        {
            let (asset, share) = pair()?;
            PoolSeed::Erc4626 {
                vault: snapshot.erc4626.vault_addresses.get(row)?.to_address(),
                asset,
                share,
                entry_fee_bps: 0,
                exit_fee_bps: 0,
                pause_state: super::VaultPauseState::RedemptionsPaused,
                expected_codehash: None,
            }
        }
        PoolKindTag::Erc4626
            if snapshot.erc4626.mode_at(row) == Some(WrapperMode::ConvexCurveBooster) =>
        {
            let table = &snapshot.erc4626;
            let (lp_token, deposit_token) = pair()?;
            PoolSeed::ConvexBooster {
                booster: table.vault_addresses.get(row)?.to_address(),
                pid: table.booster_pid_at(row)?,
                lp_token,
                deposit_token,
                underlying_curve_pool: Address::ZERO,
            }
        }
        PoolKindTag::CurveCrypto => PoolSeed::CurveCrypto {
            address: snapshot.curve_crypto.addresses.get(row)?.to_address(),
            coins: currencies,
            expected_codehash: None,
        },
        PoolKindTag::GyroElliptic => {
            let table = &snapshot.gyro;
            let vault = dependency?;
            let vault_binding = match table.vault_version.get(row)? {
                2 => BalancerVaultBinding::V2 {
                    vault,
                    pool_id: table.v2_pool_id.get(row)?.to_b256(),
                },
                3 => BalancerVaultBinding::V3 { vault },
                _ => return None,
            };
            PoolSeed::GyroElliptic {
                address: table.addresses.get(row)?.to_address(),
                vault_binding,
                flavor: *table.flavor.get(row)?,
                tokens: currencies,
                expected_codehash: None,
            }
        }
        PoolKindTag::DiscreteBin => {
            let table = &snapshot.discrete_bin;
            let bin_window = DEFAULT_ACTIVE_BIN_WINDOW;
            if let Some(Some(key)) = table.pancake_infinity_key.get(row) {
                return Some(PoolSeed::PancakeInfinityBin {
                    key: *key,
                    bin_window,
                });
            }
            let (token0, token1) = pair()?;
            PoolSeed::DiscreteBin {
                address: table.addresses.get(row)?.to_address(),
                token0,
                token1,
                flavor: *table.flavor.get(row)?,
                bin_step: *table.bin_step.get(row)?,
                pool_key_id: table.pool_key_id.get(row)?.to_b256(),
                bin_window,
                expected_codehash: None,
            }
        }
        PoolKindTag::ProactivePmm => {
            let table = &snapshot.proactive_pmm;
            let (base, quote) = pair()?;
            let address = table.addresses.get(row)?.to_address();
            match table.flavor.get(row)? {
                PmmFlavor::WooFiSpmm => PoolSeed::WooFi {
                    address,
                    base,
                    quote,
                    second_base: currencies.get(2).copied(),
                    oracle: dependency?,
                },
                PmmFlavor::Dodo => PoolSeed::ProactivePmm {
                    address,
                    token0: base,
                    token1: quote,
                    flavor: PmmFlavor::Dodo,
                    oracle: Address::ZERO,
                    expected_codehash: None,
                },
            }
        }
        PoolKindTag::ShiftedCp => {
            let table = &snapshot.shifted_cp;
            let (token0, token1) = pair()?;
            PoolSeed::ShiftedCp {
                address: table.addresses.get(row)?.to_address(),
                token0,
                token1,
                flavor: *table.flavor.get(row)?,
                fee_ppm_01: *table.fee_ppm_01.get(row)?,
                fee_ppm_10: *table.fee_ppm_10.get(row)?,
                expected_codehash: None,
            }
        }
        _ => return None,
    })
}

fn is_liquid(data: &HydratedPoolData) -> bool {
    match data {
        HydratedPoolData::Erc4626 {
            mode: WrapperMode::OneWayMintOnly,
            max_deposit,
            ..
        } => !max_deposit.is_zero(),
        HydratedPoolData::UniV2 {
            reserve0,
            reserve1,
            curve_supported,
            ..
        } => *curve_supported && is_pair_funded(*reserve0, *reserve1),
        HydratedPoolData::Balancer {
            flavor: BalancerFlavor::CowBPool,
            balances,
            ..
        } => balances.iter().all(|balance| !balance.is_zero()),
        HydratedPoolData::Clmm {
            sqrt_price_x96,
            liquidity,
            identity,
            hydrated_word_bounds,
            tick_spacing,
            ..
        } => {
            (is_clmm_funded(*sqrt_price_x96, *liquidity)
                || is_clmm_funded(*sqrt_price_x96, identity.ambient_liq))
                && identity.ekubo_extension.is_zero()
                && (identity.flavor != ClmmFlavor::EkuboQ128
                    || (identity.ekubo_fee_q64.is_some()
                        && (*tick_spacing == 0 || hydrated_word_bounds.bounds().is_some())))
        }

        HydratedPoolData::Erc4626 {
            mode: WrapperMode::ConvexCurveBooster,
            total_supply,
            ..
        } => !total_supply.is_zero(),
        HydratedPoolData::CurveCrypto { balances, .. }
        | HydratedPoolData::GyroElliptic { balances, .. } => {
            balances.iter().all(|balance| !balance.is_zero())
        }
        HydratedPoolData::DiscreteBin { bins, .. } => !bins.is_empty(),
        HydratedPoolData::ProactivePmm {
            reserve0,
            reserve1,
            guide_price_e18,
            ..
        } => !reserve0.is_zero() && !reserve1.is_zero() && !guide_price_e18.is_zero(),
        HydratedPoolData::ShiftedCp {
            real_r0,
            real_r1,
            carbon_orders,
            fluid_curves,
            ..
        } => super::shifted_cp_is_liquid(*real_r0, *real_r1, *carbon_orders, fluid_curves.as_ref()),
        _ => false,
    }
}

async fn refresh_dependencies(
    client: &ErpcClient,
    header: &SnapshotHeader,
    snapshot: &PoolSnapshot,
    refresh_meta: &HashMap<Address, PoolRefreshMeta>,
    only: Option<&BTreeSet<PoolId>>,
) -> Result<BTreeMap<PoolId, Address>, IndexerError> {
    let wanted = |pool: &PoolId| only.is_none_or(|only| only.contains(pool));
    let mut dependencies = BTreeMap::new();
    let mut calls = Vec::new();
    let mut pending = Vec::new();
    for (row, (&id, &dex)) in snapshot
        .uni_v3
        .pool_ids
        .iter()
        .zip(&snapshot.uni_v3.addresses)
        .enumerate()
    {
        if snapshot.uni_v3.flavor_at(row) == Some(ClmmFlavor::AmbientL)
            && snapshot
                .uni_v3
                .ambient_query
                .get(row)
                .is_none_or(|address| address.to_address().is_zero())
            && let Some(query) =
                hpm_protocols::amm_registry::venues_for_pool_kind(header.chain, PoolKindTag::UniV3)
                    .filter(|venue| venue.factory_or_vault == dex.to_address())
                    .find_map(|venue| venue.lens_or_quoter)
        {
            dependencies.insert(id, query);
        }
    }
    for (&id, &address) in snapshot.gyro.pool_ids.iter().zip(&snapshot.gyro.addresses) {
        if !wanted(&id) {
            continue;
        }
        let address = address.to_address();
        if let Some(binding) = refresh_meta
            .get(&address)
            .copied()
            .and_then(PoolRefreshMeta::balancer_vault_binding)
        {
            dependencies.insert(id, binding.vault_address());
        } else {
            pending.push(id);
            calls.push(hpm_rpc::MulticallRequest {
                target: address,
                call_data: bytes::Bytes::from_static(&balancer_ext::getVaultCall::SELECTOR),
                failure_policy: hpm_rpc::MulticallFailurePolicy::AllowIndividualFailure,
            });
        }
    }
    for ((&id, &address), flavor) in snapshot
        .proactive_pmm
        .pool_ids
        .iter()
        .zip(&snapshot.proactive_pmm.addresses)
        .zip(&snapshot.proactive_pmm.flavor)
    {
        if *flavor == PmmFlavor::WooFiSpmm && wanted(&id) {
            pending.push(id);
            calls.push(hpm_rpc::MulticallRequest {
                target: address.to_address(),
                call_data: bytes::Bytes::from_static(&pmm_ext::wooracleCall::SELECTOR),
                failure_policy: hpm_rpc::MulticallFailurePolicy::AllowIndividualFailure,
            });
        }
    }
    let results = client
        .multicall3_pinned_concurrent(header, &calls, HYDRATION_MULTICALL_CONCURRENCY)
        .await?;
    for (id, result) in pending.into_iter().zip(results) {
        if result.succeeded
            && let Ok(address) = balancer_ext::getVaultCall::abi_decode_returns(&result.return_data)
            && !address.is_zero()
        {
            dependencies.insert(id, address);
        }
    }
    Ok(dependencies)
}

fn carbon_strategy_id(
    snapshot: &PoolSnapshot,
    pool: PoolId,
    seed: &PoolSeed,
) -> Option<super::U256> {
    if let PoolSeed::ShiftedCp {
        flavor: super::ShiftedFlavor::CarbonAsym,
        ..
    } = seed
    {
        let row = usize::try_from(snapshot.csr.locator(pool)?.row_index).ok()?;
        let id = snapshot.shifted_cp.carbon_strategy_id.get(row)?.to_u256();
        return (!id.is_zero()).then_some(id);
    }
    None
}

pub(crate) fn native_protocol(snapshot: &PoolSnapshot, pool: PoolId) -> Option<ProtocolId> {
    let loc = snapshot.csr.locator(pool)?;
    let row = usize::try_from(loc.row_index).ok()?;
    let discovered = snapshot.venue_meta(pool).map(|meta| meta.protocol_id);
    match loc.protocol_tag {
        PoolKindTag::UniV2 => match snapshot.uni_v2.flavor_at(row) {
            Some(UniV2Flavor::AsymmetricFee) => Some(ProtocolId::CamelotV2),
            Some(UniV2Flavor::FraxswapTwamm) => Some(ProtocolId::Fraxswap),
            _ => discovered.filter(|protocol| {
                matches!(protocol, ProtocolId::CamelotV2 | ProtocolId::Fraxswap)
            }),
        },
        PoolKindTag::UniV3 => discovered
            .filter(|protocol| {
                matches!(
                    protocol,
                    ProtocolId::CamelotV3 | ProtocolId::SwapBasedV3 | ProtocolId::KyberSwapElastic
                )
            })
            .or_else(|| {
                (snapshot.uni_v3.flavor_at(row) == Some(ClmmFlavor::AlgebraDynFee))
                    .then_some(ProtocolId::CamelotV3)
            }),
        PoolKindTag::Erc4626
            if snapshot.erc4626.mode_at(row) == Some(WrapperMode::OneWayMintOnly) =>
        {
            Some(ProtocolId::Convex)
        }
        _ => None,
    }
}

#[derive(Default)]
pub(crate) struct PrefetchedExtendedPools {
    refreshed: Vec<(PoolId, Option<ExtendedPoolState>, bool)>,
    no_seed: Vec<PoolId>,
}

#[derive(Default)]
pub(crate) struct PrefetchedSolidlyFees {
    v2_pools: Vec<PoolId>,
    v2_fees: BTreeMap<PoolId, u32>,
    cl_rows: Vec<(usize, PoolId, std::ops::Range<usize>)>,
    cl_results: Vec<hpm_rpc::MulticallResult>,
}

#[derive(Default)]
pub(crate) struct PrefetchedV4Fees {
    rows: Vec<(usize, PoolId, hpm_pool_state::UniV4PoolKey)>,
    results: Vec<hpm_rpc::MulticallResult>,
}

pub(crate) fn has_extended_pools(snapshot: &PoolSnapshot) -> bool {
    !snapshot.curve_crypto.pool_ids.is_empty()
        || !snapshot.gyro.pool_ids.is_empty()
        || !snapshot.discrete_bin.pool_ids.is_empty()
        || !snapshot.proactive_pmm.pool_ids.is_empty()
        || !snapshot.shifted_cp.pool_ids.is_empty()
        || snapshot
            .balancer
            .pool_ids
            .iter()
            .enumerate()
            .any(|(row, _)| snapshot.balancer.flavor_at(row) == Some(BalancerFlavor::CowBPool))
        || snapshot
            .uni_v2
            .pool_ids
            .iter()
            .any(|&pool| native_protocol(snapshot, pool).is_some())
        || snapshot
            .uni_v3
            .pool_ids
            .iter()
            .enumerate()
            .any(|(row, pool)| {
                is_native_clmm(&snapshot.uni_v3, row) || native_protocol(snapshot, *pool).is_some()
            })
        || snapshot
            .erc4626
            .pool_ids
            .iter()
            .enumerate()
            .any(|(row, _)| {
                matches!(
                    snapshot.erc4626.mode_at(row),
                    Some(WrapperMode::ConvexCurveBooster | WrapperMode::OneWayMintOnly)
                )
            })
}

pub(crate) const fn has_solidly_fee_pools(snapshot: &PoolSnapshot) -> bool {
    !snapshot.aero_v2.pool_ids.is_empty() || !snapshot.aero_cl.pool_ids.is_empty()
}

pub(crate) const fn has_v4_fee_pools(snapshot: &PoolSnapshot) -> bool {
    !snapshot.uni_v4.clmm.pool_ids.is_empty()
}

fn build_extended_token_map(
    snapshot: &PoolSnapshot,
    pool_ids: &[PoolId],
) -> Result<HashMap<Address, TokenId>, IndexerError> {
    if snapshot.tokens.is_empty() {
        return Ok(HashMap::new());
    }
    let _ = u32::try_from(snapshot.tokens.len().saturating_sub(1)).map_err(|_| invalid_row())?;
    let cap = pool_ids.len().saturating_mul(2).min(snapshot.tokens.len());
    let mut map = HashMap::with_capacity(cap);
    for &pool in pool_ids {
        if let Some(tids) = snapshot.csr.tokens_for_pool(pool) {
            for &tid in tids {
                if let Ok(idx) = usize::try_from(tid.0)
                    && let Some(token) = snapshot.tokens.get(idx)
                {
                    map.insert(token.address.to_address(), tid);
                }
            }
        }
        // Defensively ensure PancakeInfinity currency addresses are mapped even if a synthetic
        // snapshot omits them from CSR adjacency.
        if let Some(loc) = snapshot.csr.locator(pool)
            && let Ok(row) = usize::try_from(loc.row_index)
        {
            let inf_key = match loc.protocol_tag {
                PoolKindTag::UniV3 => snapshot
                    .uni_v3
                    .pancake_infinity_key
                    .get(row)
                    .copied()
                    .flatten(),
                PoolKindTag::DiscreteBin => snapshot
                    .discrete_bin
                    .pancake_infinity_key
                    .get(row)
                    .copied()
                    .flatten(),
                _ => None,
            };
            if let Some(key) = inf_key {
                for addr in [key.currency0.to_address(), key.currency1.to_address()] {
                    if !map.contains_key(&addr)
                        && let Some((idx, _)) = snapshot
                            .tokens
                            .iter()
                            .enumerate()
                            .find(|(_, token)| token.address.to_address() == addr)
                        && let Ok(tid_u32) = u32::try_from(idx)
                    {
                        map.insert(addr, TokenId(tid_u32));
                    }
                }
            }
        }
    }
    Ok(map)
}

/// Reads every extended AMM pool at `header`'s pin, and the routable ones that could not be read
/// once more.
pub(crate) async fn prefetch_extended_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    snapshot: &PoolSnapshot,
    refresh_meta: &HashMap<Address, PoolRefreshMeta>,
) -> Result<PrefetchedExtendedPools, IndexerError> {
    let mut prefetched = read_extended_pools(client, header, snapshot, refresh_meta, None).await?;
    let mut failed = BTreeSet::new();
    let mut take_failed = |pool: PoolId| {
        let failed_active = snapshot.bitmaps.active_pools.contains(pool.0);
        if failed_active {
            failed.insert(pool);
        }
        !failed_active
    };
    prefetched
        .refreshed
        .retain(|(pool, next, _)| next.is_some() || take_failed(*pool));
    prefetched.no_seed.retain(|&pool| take_failed(pool));
    if !failed.is_empty() {
        let again =
            read_extended_pools(client, header, snapshot, refresh_meta, Some(&failed)).await?;
        prefetched.refreshed.extend(again.refreshed);
        prefetched.no_seed.extend(again.no_seed);
    }
    Ok(prefetched)
}

#[expect(
    clippy::too_many_lines,
    reason = "prefetches all extended AMM family RPC views purely read-only before reversible delta construction"
)]
async fn read_extended_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    snapshot: &PoolSnapshot,
    refresh_meta: &HashMap<Address, PoolRefreshMeta>,
    only: Option<&BTreeSet<PoolId>>,
) -> Result<PrefetchedExtendedPools, IndexerError> {
    let mut pool_ids = snapshot
        .curve_crypto
        .pool_ids
        .iter()
        .chain(
            snapshot
                .balancer
                .pool_ids
                .iter()
                .enumerate()
                .filter_map(|(row, pool)| {
                    (snapshot.balancer.flavor_at(row) == Some(BalancerFlavor::CowBPool))
                        .then_some(pool)
                }),
        )
        .chain(
            snapshot
                .uni_v2
                .pool_ids
                .iter()
                .filter(|&&pool| native_protocol(snapshot, pool).is_some()),
        )
        .chain(&snapshot.gyro.pool_ids)
        .chain(&snapshot.discrete_bin.pool_ids)
        .chain(&snapshot.proactive_pmm.pool_ids)
        .chain(&snapshot.shifted_cp.pool_ids)
        .chain(
            snapshot
                .uni_v3
                .pool_ids
                .iter()
                .enumerate()
                .filter_map(|(row, pool)| {
                    (is_native_clmm(&snapshot.uni_v3, row)
                        || native_protocol(snapshot, *pool).is_some())
                    .then_some(pool)
                }),
        )
        .chain(
            snapshot
                .erc4626
                .pool_ids
                .iter()
                .enumerate()
                .filter_map(|(row, pid)| {
                    matches!(
                        snapshot.erc4626.mode_at(row),
                        Some(WrapperMode::ConvexCurveBooster | WrapperMode::OneWayMintOnly)
                    )
                    .then_some(pid)
                }),
        );
    let mut pool_ids = pool_ids
        .by_ref()
        .filter(|&pool| only.is_none_or(|only| only.contains(pool)))
        .peekable();
    if pool_ids.peek().is_none() {
        return Ok(PrefetchedExtendedPools::default());
    }
    let dependencies = refresh_dependencies(client, header, snapshot, refresh_meta, only).await?;
    let pool_id_vec: Vec<PoolId> = pool_ids.copied().collect();
    let map = build_extended_token_map(snapshot, &pool_id_vec)?;
    let tables = TokenTables {
        map: &map,
        metas: &snapshot.tokens,
    };
    let admission = PoolAdmission {
        strictness: HydrationStrictness::FailClosed,
        fee_cap_ppm: Some(999_999),
    };
    let mut seeds = Vec::new();
    let mut calls = Vec::new();
    let mut no_seed = Vec::new();
    for pool in pool_id_vec {
        if let Some(seed) = refresh_seed(snapshot, pool, dependencies.get(&pool).copied()) {
            let start = calls.len();
            let protocol = native_protocol(snapshot, pool);
            let native = native::append_pool_calls(&seed, protocol, header.timestamp, &mut calls);
            if !native {
                append_pass1_calls(
                    &seed,
                    header.chain,
                    HydrationStrictness::FailClosed,
                    &mut calls,
                )?;
            }
            let strategy_id = carbon_strategy_id(snapshot, pool, &seed);
            if let Some(id) = strategy_id {
                calls.get_mut(start).ok_or_else(invalid_row)?.call_data =
                    shifted_cp_ext::strategyCall { id }.abi_encode().into();
            }
            seeds.push((
                pool,
                seed,
                start..calls.len(),
                strategy_id,
                protocol,
                native,
            ));
        } else {
            no_seed.push(pool);
        }
    }
    let (bancor, mut results) = tokio::try_join!(
        native::read_bancor_states(
            client,
            header,
            seeds
                .iter()
                .filter_map(|(_, seed, ..)| native::bancor_key(seed)),
        ),
        async {
            client
                .multicall3_pinned_concurrent(header, &calls, HYDRATION_MULTICALL_CONCURRENCY)
                .await
                .map_err(IndexerError::Rpc)
        },
    )?;
    let mut refreshed_ids = Vec::new();
    let mut refreshed = Vec::new();
    for (pool, seed, range, strategy_id, protocol, native) in seeds {
        let result = results.get_mut(range).ok_or_else(invalid_row)?;
        if let Some(id) = strategy_id {
            let first = result.first_mut().ok_or_else(invalid_row)?;
            if let Ok(strategy) =
                shifted_cp_ext::strategyCall::abi_decode_returns(&first.return_data)
                && first.succeeded
                && strategy.id == id
            {
                first.return_data = vec![strategy].abi_encode().into();
            } else {
                no_seed.push(pool);
                continue;
            }
        }
        // CryptoSwap and SmarDex each probe mutually exclusive fee getters.
        // Their decoders require the core state and one applicable fee view.
        let alternative_fee_views = seed.kind_tag() == PoolKindTag::CurveCrypto
            || matches!(
                seed,
                PoolSeed::ShiftedCp {
                    flavor: super::ShiftedFlavor::SmardexFictitious,
                    ..
                }
            );
        if !alternative_fee_views && result.iter().any(|r| !r.succeeded) {
            no_seed.push(pool);
            continue;
        }
        // Every SmarDex pair answers the legacy view. A pair that charged another fee before has the
        // newer one, so its failure is a failed read and not a legacy pair.
        if let PoolSeed::ShiftedCp {
            flavor: super::ShiftedFlavor::SmardexFictitious,
            fee_ppm_01,
            ..
        } = seed
            && fee_ppm_01 != super::LEGACY_SMARDEX_FEE_PPM
            && result.get(2).is_none_or(|fees| !fees.succeeded)
        {
            no_seed.push(pool);
            continue;
        }
        let pool_admission = if seed.kind_tag() == PoolKindTag::UniV3 {
            let loc = snapshot.csr.locator(pool).ok_or_else(invalid_row)?;
            let row = usize::try_from(loc.row_index).map_err(|_| invalid_row())?;
            PoolAdmission {
                fee_cap_ppm: snapshot.uni_v3.fee_cap_ppm.get(row).copied(),
                ..admission
            }
        } else {
            admission
        };
        let decoded = match (native::bancor_key(&seed), native) {
            (Some(key), _) => bancor
                .get(&key)
                .copied()
                .ok_or(super::PassOneFailure::Failed(Cow::Borrowed(
                    "unavailable live Bancor PoolCollection",
                )))
                .and_then(|state| native::decode_bancor(key, state, tables, pool_admission)),
            (None, true) => native::decode_pool(&seed, protocol, result, tables, pool_admission),
            (None, false) => {
                decode_pass1_pool(&seed, result, tables, pool_admission, header.timestamp)
            }
        };
        match decoded {
            Ok(data) => {
                refreshed_ids.push(pool);
                refreshed.push(data);
            }
            Err(failure) => {
                tracing::debug!(pool = pool.0, reason = %failure.record(&seed).reason, "pinned AMM refresh failed");
                no_seed.push(pool);
            }
        }
    }
    let failed_pages = hydrate_pass2_pages(client, header, &mut refreshed, true).await?;
    let mut entries = Vec::with_capacity(refreshed_ids.len());
    for (idx, (pool, data)) in refreshed_ids.into_iter().zip(refreshed).enumerate() {
        let page_failed = failed_pages.contains_key(&idx);
        let active = !page_failed && is_liquid(&data);
        let next = if page_failed {
            None
        } else {
            ExtendedPoolState::from_hydrated(data)
        };
        entries.push((pool, next, active));
    }
    Ok(PrefetchedExtendedPools {
        refreshed: entries,
        no_seed,
    })
}

pub(crate) fn build_extended_pool_deltas(
    snapshot: &PoolSnapshot,
    prefetched: PrefetchedExtendedPools,
) -> Result<Vec<ExtendedPoolDelta>, IndexerError> {
    let mut deltas = Vec::new();
    for (pool, next, active) in prefetched.refreshed {
        if let Some(delta) = build_delta(snapshot, pool, next, active)? {
            deltas.push(delta);
        }
    }
    for pool in prefetched.no_seed {
        if let Some(delta) = build_delta(snapshot, pool, None, false)? {
            deltas.push(delta);
        }
    }
    Ok(deltas)
}

pub(crate) async fn prefetch_solidly_fees(
    client: &ErpcClient,
    header: &SnapshotHeader,
    snapshot: &PoolSnapshot,
) -> Result<PrefetchedSolidlyFees, IndexerError> {
    let aero = &snapshot.aero_v2;
    let v2_rows: Vec<_> = aero
        .pool_ids
        .iter()
        .enumerate()
        .filter_map(|(row, &pool)| {
            let meta = snapshot.venue_meta(pool)?;
            let address = aero.addresses.get(row)?.to_address();
            let stable = *aero.curve_kind.get(row)? == super::SolidlyCurveKind::Stable;
            Some((pool, meta.venue_anchor.to_address(), address, stable))
        })
        .collect();
    let cl = &snapshot.aero_cl;
    let mut calls = Vec::with_capacity(cl.pool_ids.len().saturating_mul(2));
    let mut cl_rows = Vec::with_capacity(cl.pool_ids.len());
    let mut dyn_fee_buf = Vec::new();
    let mut dyn_fee_slots = Vec::new();
    for (row, (&pool, address)) in cl.pool_ids.iter().zip(&cl.addresses).enumerate() {
        let Some(meta) = snapshot.venue_meta(pool) else {
            continue;
        };
        let address = address.to_address();
        let start = calls.len();
        calls.push(hpm_rpc::MulticallRequest {
            target: address,
            call_data: bytes::Bytes::from_static(&univ3_ext::feeCall::SELECTOR),
            failure_policy: hpm_rpc::MulticallFailurePolicy::AllowIndividualFailure,
        });
        if meta.protocol_id == ProtocolId::AeroMetaDex && header.chain == super::Chain::Base {
            let offset = dyn_fee_buf.len();
            dyn_fee_buf.extend_from_slice(&solidly_v2_ext::dynamicFeeConfigCall::SELECTOR);
            dyn_fee_buf.extend_from_slice(&[0u8; 12]);
            dyn_fee_buf.extend_from_slice(address.as_slice());
            dyn_fee_slots.push((calls.len(), offset));
            calls.push(hpm_rpc::MulticallRequest {
                target: super::AERO_DYNAMIC_SWAP_FEE_HOOK_BASE,
                call_data: bytes::Bytes::new(),
                failure_policy: hpm_rpc::MulticallFailurePolicy::AllowIndividualFailure,
            });
        }
        cl_rows.push((row, pool, start..calls.len()));
    }
    if !dyn_fee_slots.is_empty() {
        let slab = bytes::Bytes::from(dyn_fee_buf);
        for (call_idx, offset) in dyn_fee_slots {
            if let Some(req) = calls.get_mut(call_idx) {
                req.call_data = slab.slice(offset..offset.saturating_add(36));
            }
        }
    }
    if v2_rows.is_empty() && calls.is_empty() {
        return Ok(PrefetchedSolidlyFees::default());
    }
    let (v2_fees, cl_results) = tokio::try_join!(
        read_solidly_v2_fees(client, header, snapshot, &v2_rows),
        async {
            if calls.is_empty() {
                return Ok(Vec::new());
            }
            let mut results = client
                .multicall3_pinned_concurrent(header, &calls, HYDRATION_MULTICALL_CONCURRENCY)
                .await?;
            let failed: Vec<_> = cl_rows
                .iter()
                .filter(|(_, pool, _)| snapshot.bitmaps.active_pools.contains(pool.0))
                .map(|(_, _, range)| (range.start, range.end))
                .filter(|&(start, end)| {
                    results
                        .get(start..end)
                        .is_none_or(|results| read_aero_cl_fee(results).is_none())
                })
                .flat_map(|(start, end)| start..end)
                .collect();
            retry_failed_reads(client, header, &calls, &mut results, &failed).await?;
            Ok::<_, IndexerError>(results)
        }
    )?;
    let v2_pools = v2_rows.into_iter().map(|(pool, ..)| pool).collect();
    Ok(PrefetchedSolidlyFees {
        v2_pools,
        v2_fees,
        cl_rows,
        cl_results,
    })
}

/// Reads the fees of the Solidly pools in `rows`, and those of routable pools that could not be read
/// once more.
async fn read_solidly_v2_fees(
    client: &ErpcClient,
    header: &SnapshotHeader,
    snapshot: &PoolSnapshot,
    rows: &[(PoolId, Address, Address, bool)],
) -> Result<BTreeMap<PoolId, u32>, IndexerError> {
    if rows.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut fees = native::read_solidly_fees(client, header, rows.iter().copied()).await?;
    let failed: Vec<_> = rows
        .iter()
        .copied()
        .filter(|(pool, ..)| {
            snapshot.bitmaps.active_pools.contains(pool.0) && !fees.contains_key(pool)
        })
        .collect();
    if !failed.is_empty() {
        fees.extend(native::read_solidly_fees(client, header, failed).await?);
    }
    Ok(fees)
}

/// Reads the calls at `failed` once more at the same pin and keeps the answers that succeed.
pub(crate) async fn retry_failed_reads(
    client: &ErpcClient,
    header: &SnapshotHeader,
    calls: &[hpm_rpc::MulticallRequest],
    results: &mut [hpm_rpc::MulticallResult],
    failed: &[usize],
) -> Result<(), IndexerError> {
    if failed.is_empty() {
        return Ok(());
    }
    let again: Vec<_> = failed
        .iter()
        .map(|&index| {
            let call = calls.get(index).ok_or_else(invalid_row)?;
            Ok(hpm_rpc::MulticallRequest {
                target: call.target,
                call_data: bytes::Bytes::clone(&call.call_data),
                failure_policy: call.failure_policy,
            })
        })
        .collect::<Result<_, IndexerError>>()?;
    let answers = client
        .multicall3_pinned_concurrent(header, &again, HYDRATION_MULTICALL_CONCURRENCY)
        .await?;
    for (&index, answer) in failed.iter().zip(answers) {
        if answer.succeeded {
            *results.get_mut(index).ok_or_else(invalid_row)? = answer;
        }
    }
    Ok(())
}

/// The live fee and, for a pool of the dynamic fee hook, the hook's cap (zero when it sets none).
/// `None` when either could not be read: an old cap must not stand in for an unreadable one.
fn read_aero_cl_fee(results: &[hpm_rpc::MulticallResult]) -> Option<(u32, u32)> {
    let fee = super::read_clmm_fee(results.first())?;
    if results.len() < 2 {
        return Some((fee, 0));
    }
    let config = native::read::<solidly_v2_ext::dynamicFeeConfigCall>(
        results,
        1,
        "Aero DynamicSwapFeeHook.dynamicFeeConfig",
    )
    .ok()?;
    Some((fee, config._feeCap.to::<u32>()))
}

pub(crate) fn build_solidly_fee_deltas(
    snapshot: &PoolSnapshot,
    mut prefetched: PrefetchedSolidlyFees,
) -> Result<Vec<ExtendedPoolDelta>, IndexerError> {
    let aero = &snapshot.aero_v2;
    let mut deltas = Vec::new();
    for pool in prefetched.v2_pools {
        let row = usize::try_from(
            snapshot
                .csr
                .locator(pool)
                .ok_or_else(invalid_row)?
                .row_index,
        )
        .map_err(|_| invalid_row())?;
        let cap = aero
            .fee_cap_ppm
            .get(row)
            .or_else(|| aero.fee_ppm.get(row))
            .copied()
            .ok_or_else(invalid_row)?;
        let next = prefetched
            .v2_fees
            .remove(&pool)
            .filter(|fee| *fee <= cap)
            .map(|fee| ExtendedPoolState::SolidlyFee { fee, cap });
        let liquid = aero
            .reserve0
            .get(row)
            .zip(aero.reserve1.get(row))
            .is_some_and(|(first, second)| {
                !first.to_u256().is_zero() && !second.to_u256().is_zero()
            });
        if let Some(delta) = build_delta(snapshot, pool, next, liquid)? {
            deltas.push(delta);
        }
    }
    let cl = &snapshot.aero_cl;
    for (row, pool, range) in prefetched.cl_rows {
        let results = prefetched.cl_results.get(range).ok_or_else(invalid_row)?;
        let known_cap = cl
            .fee_cap_ppm
            .get(row)
            .or_else(|| cl.fee_ppm.get(row))
            .copied()
            .ok_or_else(invalid_row)?;
        let next = read_aero_cl_fee(results).and_then(|(fee, hook_cap)| {
            let cap = if hook_cap == 0 { known_cap } else { hook_cap };
            (fee <= cap && cap < super::PPM_DENOMINATOR)
                .then_some(ExtendedPoolState::SolidlyFee { fee, cap })
        });
        let liquid = cl
            .liquidity
            .get(row)
            .zip(cl.sqrt_price_x96.get(row))
            .is_some_and(|(&liquidity, price)| liquidity > 0 && !price.to_u256().is_zero());
        if let Some(delta) = build_delta(snapshot, pool, next, liquid)? {
            deltas.push(delta);
        }
    }
    Ok(deltas)
}

/// The pinned metapool price and LP supply of a Curve pool, or `None` when a value it had before
/// could not be read.
fn curve_metadata_state(
    snapshot: &PoolSnapshot,
    pool: PoolId,
    state: Option<&super::curve::CurveMetadata>,
) -> Result<Option<ExtendedPoolState>, IndexerError> {
    let locator = snapshot.csr.locator(pool).ok_or_else(invalid_row)?;
    let row = usize::try_from(locator.row_index).map_err(|_| invalid_row())?;
    let table = &snapshot.curve_ng;
    let supply = table.lp_total_supply.get(row).copied().unwrap_or_default();
    let base_price = table
        .base_virtual_price
        .get(row)
        .copied()
        .unwrap_or_default();
    Ok(state.and_then(|state| {
        if (!supply.to_u256().is_zero() && state.lp_total_supply.is_none())
            || (!base_price.to_u256().is_zero() && state.base_virtual_price.is_zero())
        {
            return None;
        }
        Some(ExtendedPoolState::CurveMetadata {
            supply: state.lp_total_supply.map_or(supply, U256Bytes::from),
            base_price: state.base_virtual_price.into(),
        })
    }))
}

pub(crate) fn is_curve_metadata_readable(
    snapshot: &PoolSnapshot,
    pool: PoolId,
    state: Option<&super::curve::CurveMetadata>,
) -> Result<bool, IndexerError> {
    Ok(curve_metadata_state(snapshot, pool, state)?.is_some())
}

pub(crate) fn curve_metadata_delta(
    snapshot: &PoolSnapshot,
    pool: PoolId,
    state: Option<&super::curve::CurveMetadata>,
) -> Result<Option<ExtendedPoolDelta>, IndexerError> {
    let locator = snapshot.csr.locator(pool).ok_or_else(invalid_row)?;
    let row = usize::try_from(locator.row_index).map_err(|_| invalid_row())?;
    let table = &snapshot.curve_ng;
    let next = curve_metadata_state(snapshot, pool, state)?;
    let range = flat_range(*table.coin_range.get(row).ok_or_else(invalid_row)?)?;
    let liquid = table
        .balances
        .get(range)
        .ok_or_else(invalid_row)?
        .iter()
        .all(|balance| !balance.to_u256().is_zero());
    build_delta(snapshot, pool, next, liquid)
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "carries eligibility from the associated capacity refresh"
)]
pub(crate) fn vault_spread_delta(
    snapshot: &PoolSnapshot,
    pool: PoolId,
    results: &[hpm_rpc::MulticallResult],
    liquid: bool,
) -> Result<Option<ExtendedPoolDelta>, IndexerError> {
    let next = native::decode_vault_spreads(results)
        .ok()
        .map(|[entry, exit]| ExtendedPoolState::VaultSpreads { entry, exit });
    build_delta(snapshot, pool, next, liquid)
}

pub(crate) async fn prefetch_v4_fees(
    client: &ErpcClient,
    header: &SnapshotHeader,
    snapshot: &PoolSnapshot,
    refresh_meta: &HashMap<Address, PoolRefreshMeta>,
    configured_view: Option<Address>,
) -> Result<PrefetchedV4Fees, IndexerError> {
    let table = &snapshot.uni_v4;
    let mut call_targets = Vec::with_capacity(table.clmm.pool_ids.len());
    let mut call_buf = Vec::with_capacity(table.clmm.pool_ids.len().saturating_mul(36));
    let mut rows = Vec::with_capacity(table.clmm.pool_ids.len());
    for (row, (&pool, &key)) in table.clmm.pool_ids.iter().zip(&table.pool_keys).enumerate() {
        let manager = table
            .clmm
            .addresses
            .get(row)
            .ok_or_else(invalid_row)?
            .to_address();
        let view = refresh_meta
            .get(&manager)
            .copied()
            .and_then(PoolRefreshMeta::univ4_state_view)
            .or(configured_view)
            .or_else(|| {
                hpm_protocols::amm_registry::venue_by_factory_indexed(header.chain, manager)
                    .and_then(|venue| venue.lens_or_quoter)
            });
        let Some(view) = view else { continue };
        let pool_id = super::compute_univ4_pool_id(&key)?;
        call_buf.extend_from_slice(&super::uni_v4_abi::getSlot0Call::SELECTOR);
        call_buf.extend_from_slice(pool_id.as_slice());
        call_targets.push(view);
        rows.push((row, pool, key));
    }
    if call_targets.is_empty() {
        return Ok(PrefetchedV4Fees::default());
    }
    let slab = bytes::Bytes::from(call_buf);
    let mut requests = Vec::with_capacity(call_targets.len());
    let mut offset = 0usize;
    for target in call_targets {
        let end = offset.saturating_add(36);
        requests.push(hpm_rpc::MulticallRequest {
            target,
            call_data: slab.slice(offset..end),
            failure_policy: hpm_rpc::MulticallFailurePolicy::AllowIndividualFailure,
        });
        offset = end;
    }
    let mut results = client
        .multicall3_pinned_concurrent(header, &requests, HYDRATION_MULTICALL_CONCURRENCY)
        .await?;
    let failed: Vec<_> = rows
        .iter()
        .enumerate()
        .filter(|&(index, &(_, pool, _))| {
            snapshot.bitmaps.active_pools.contains(pool.0)
                && read_v4_slot0(&results, index).is_err()
        })
        .map(|(index, _)| index)
        .collect();
    retry_failed_reads(client, header, &requests, &mut results, &failed).await?;
    Ok(PrefetchedV4Fees { rows, results })
}

fn read_v4_slot0(
    results: &[hpm_rpc::MulticallResult],
    index: usize,
) -> Result<super::uni_v4_abi::getSlot0Return, super::PassOneFailure> {
    native::read::<super::uni_v4_abi::getSlot0Call>(results, index, "UniV4.getSlot0")
}

pub(crate) fn build_v4_fee_deltas(
    snapshot: &PoolSnapshot,
    prefetched: PrefetchedV4Fees,
) -> Result<Vec<ExtendedPoolDelta>, IndexerError> {
    let table = &snapshot.uni_v4;
    let mut deltas = Vec::new();
    for (index, (row, pool, key)) in prefetched.rows.into_iter().enumerate() {
        let admission = PoolAdmission {
            strictness: HydrationStrictness::FailClosed,
            fee_cap_ppm: table
                .fee_cap_ppm
                .get(row)
                .copied()
                .or_else(|| table.clmm.replay_fee_ppm(row)),
        };
        let next = read_v4_slot0(&prefetched.results, index).and_then(|slot| {
            let (lp_fee, protocol_fees) = super::decode_v4_fees(&key, &slot, admission)?;
            Ok(ExtendedPoolState::UniV4Fees {
                lp_fee,
                protocol_fees,
            })
        });
        let liquid = table
            .clmm
            .liquidity
            .get(row)
            .zip(table.clmm.sqrt_price_x96.get(row))
            .is_some_and(|(&liquidity, price)| liquidity > 0 && !price.to_u256().is_zero());
        if let Some(delta) = build_delta(snapshot, pool, next.ok(), liquid)? {
            deltas.push(delta);
        }
    }
    Ok(deltas)
}

fn previous_empty_columns(snapshot: &PoolSnapshot) -> u64 {
    let columns = [
        snapshot.discrete_bin.id_reference.is_empty(),
        snapshot.discrete_bin.volatility_reference.is_empty(),
        snapshot.discrete_bin.max_volatility_accumulator.is_empty(),
        snapshot.proactive_pmm.oracle_decimals.is_empty(),
        snapshot.proactive_pmm.fee_rate_e5.is_empty(),
        snapshot.proactive_pmm.max_notional_swap.is_empty(),
        snapshot.proactive_pmm.woofi_second_base.is_empty(),
        snapshot.shifted_cp.strategy_id.is_empty(),
        snapshot.shifted_cp.carbon_strategy_id.is_empty(),
        snapshot.shifted_cp.max_out_0.is_empty(),
        snapshot.shifted_cp.max_out_1.is_empty(),
        snapshot.curve_crypto.future_a_gamma_time.is_empty(),
        snapshot.discrete_bin.filter_period.is_empty(),
        snapshot.discrete_bin.decay_period.is_empty(),
        snapshot.discrete_bin.reduction_factor.is_empty(),
        snapshot.discrete_bin.time_of_last_update.is_empty(),
        snapshot.shifted_cp.carbon_orders.is_empty(),
        snapshot.shifted_cp.fluid_curves.is_empty(),
        snapshot.uni_v3.protocol_fee_01_ppm.is_empty(),
        snapshot.uni_v3.protocol_fee_10_ppm.is_empty(),
        snapshot.uni_v3.protocol_take.is_empty(),
        snapshot.discrete_bin.protocol_fee_01_ppm.is_empty(),
        snapshot.discrete_bin.protocol_fee_10_ppm.is_empty(),
        snapshot.discrete_bin.protocol_share_bps.is_empty(),
        snapshot.shifted_cp.smardex_fictitious.is_empty(),
        snapshot.uni_v4.protocol_fee_01_ppm.is_empty(),
        snapshot.uni_v4.protocol_fee_10_ppm.is_empty(),
        snapshot.uni_v4.dynamic_lp_fee_ppm.is_empty(),
        snapshot.uni_v2.fee_ppm_01.is_empty(),
        snapshot.uni_v2.fee_ppm_10.is_empty(),
        snapshot.curve_ng.base_virtual_price.is_empty(),
        snapshot.curve_ng.lp_total_supply.is_empty(),
        snapshot.aero_cl.fee_cap_ppm.is_empty(),
        snapshot.aero_v2.fee_cap_ppm.is_empty(),
    ];
    columns
        .into_iter()
        .enumerate()
        .fold(0, |bits, (index, empty)| bits | (u64::from(empty) << index))
}
const fn optional_columns() -> [fn(&mut PoolSnapshot); 34] {
    [
        |snapshot| snapshot.discrete_bin.id_reference.clear(),
        |snapshot| snapshot.discrete_bin.volatility_reference.clear(),
        |snapshot| snapshot.discrete_bin.max_volatility_accumulator.clear(),
        |snapshot| snapshot.proactive_pmm.oracle_decimals.clear(),
        |snapshot| snapshot.proactive_pmm.fee_rate_e5.clear(),
        |snapshot| snapshot.proactive_pmm.max_notional_swap.clear(),
        |snapshot| snapshot.proactive_pmm.woofi_second_base.clear(),
        |snapshot| snapshot.shifted_cp.strategy_id.clear(),
        |snapshot| snapshot.shifted_cp.carbon_strategy_id.clear(),
        |snapshot| snapshot.shifted_cp.max_out_0.clear(),
        |snapshot| snapshot.shifted_cp.max_out_1.clear(),
        |snapshot| snapshot.curve_crypto.future_a_gamma_time.clear(),
        |snapshot| snapshot.discrete_bin.filter_period.clear(),
        |snapshot| snapshot.discrete_bin.decay_period.clear(),
        |snapshot| snapshot.discrete_bin.reduction_factor.clear(),
        |snapshot| snapshot.discrete_bin.time_of_last_update.clear(),
        |snapshot| snapshot.shifted_cp.carbon_orders.clear(),
        |snapshot| snapshot.shifted_cp.fluid_curves.clear(),
        |snapshot| snapshot.uni_v3.protocol_fee_01_ppm.clear(),
        |snapshot| snapshot.uni_v3.protocol_fee_10_ppm.clear(),
        |snapshot| snapshot.uni_v3.protocol_take.clear(),
        |snapshot| snapshot.discrete_bin.protocol_fee_01_ppm.clear(),
        |snapshot| snapshot.discrete_bin.protocol_fee_10_ppm.clear(),
        |snapshot| snapshot.discrete_bin.protocol_share_bps.clear(),
        |snapshot| snapshot.shifted_cp.smardex_fictitious.clear(),
        |snapshot| snapshot.uni_v4.protocol_fee_01_ppm.clear(),
        |snapshot| snapshot.uni_v4.protocol_fee_10_ppm.clear(),
        |snapshot| snapshot.uni_v4.dynamic_lp_fee_ppm.clear(),
        |snapshot| snapshot.uni_v2.fee_ppm_01.clear(),
        |snapshot| snapshot.uni_v2.fee_ppm_10.clear(),
        |snapshot| snapshot.curve_ng.base_virtual_price.clear(),
        |snapshot| snapshot.curve_ng.lp_total_supply.clear(),
        |snapshot| snapshot.aero_cl.fee_cap_ppm.clear(),
        |snapshot| snapshot.aero_v2.fee_cap_ppm.clear(),
    ]
}

#[inline]
fn native_clmm_row_is_cleared(table: &ClmmSoA, row: usize) -> Result<bool, IndexerError> {
    let range = *table.tick_page_range.get(row).ok_or_else(invalid_row)?;
    let (ticks, _, _) = table.ticks.page_with_gross(range).ok_or_else(invalid_row)?;
    let _ = table.fee_ppm.get(row).ok_or_else(invalid_row)?;
    let sqrt_price = *table.sqrt_price_x96.get(row).ok_or_else(invalid_row)?;
    let _ = table.tick.get(row).ok_or_else(invalid_row)?;
    let liquidity = *table.liquidity.get(row).ok_or_else(invalid_row)?;
    let _ = table.tick_spacing.get(row).ok_or_else(invalid_row)?;
    let coverage = *table
        .hydrated_word_bounds
        .get(row)
        .ok_or_else(invalid_row)?;
    let ambient_liq = table.ambient_liq.get(row).copied().unwrap_or_default();
    Ok(sqrt_price == U256Bytes::default()
        && liquidity == 0
        && ambient_liq == 0
        && coverage == TickWordCoverage::None
        && ticks.is_empty())
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "records the eligibility derived from the refreshed pool state"
)]
fn build_delta(
    snapshot: &PoolSnapshot,
    pool: PoolId,
    mut next: Option<ExtendedPoolState>,
    liquid: bool,
) -> Result<Option<ExtendedPoolDelta>, IndexerError> {
    let loc = snapshot.csr.locator(pool).ok_or_else(invalid_row)?;
    let row = usize::try_from(loc.row_index).map_err(|_| invalid_row())?;
    let mut refresh_ok = next.is_some();

    if loc.protocol_tag == PoolKindTag::ShiftedCp
        && let Some(ExtendedPoolState::ShiftedCp {
            carbon_strategy_id: refreshed,
            ..
        }) = next.as_ref()
    {
        let prev_id = snapshot
            .shifted_cp
            .carbon_strategy_id
            .get(row)
            .copied()
            .unwrap_or_default();
        if !prev_id.to_u256().is_zero() && prev_id != *refreshed {
            // A routing edge identified by a confirmed Carbon strategy must never switch identities.
            next = None;
            refresh_ok = false;
        }
    }

    let flags = loc.flags;
    let active_before = snapshot.bitmaps.active_pools.contains(pool.0);
    let active_after = refresh_ok
        && liquid
        && flags.contains(PoolFlags::VERIFIED_CODEHASH)
        && !flags.contains(PoolFlags::PAUSED);

    // Zero-allocation fast path when eligibility is unchanged and the refreshed state matches the
    // existing snapshot row (common case for the majority of extended pools on every block).
    if active_before == active_after {
        match next.as_ref() {
            Some(state) => {
                if state.matches_snapshot(snapshot, pool)? {
                    return Ok(None);
                }
            }
            None if loc.protocol_tag != PoolKindTag::UniV3 => {
                ExtendedPoolState::validate_snapshot_row(snapshot, loc.protocol_tag, row)?;
                return Ok(None);
            }
            None => {
                if native_clmm_row_is_cleared(&snapshot.uni_v3, row)? {
                    return Ok(None);
                }
            }
        }
    }

    let previous = ExtendedPoolState::read(snapshot, pool)?;
    if next.is_none()
        && let ExtendedPoolState::NativeClmm(ref state) = previous
    {
        next = Some(ExtendedPoolState::NativeClmm(NativeClmmState {
            sqrt_price: U256Bytes::default(),
            tick: state.tick,
            liquidity: 0,
            ambient_liq: 0,
            fee_ppm: state.fee_ppm,
            fee_otz_ppm: state.fee_otz_ppm,
            protocol_fees: state.protocol_fees,
            protocol_take: state.protocol_take,
            tick_spacing: state.tick_spacing,
            coverage: TickWordCoverage::None,
            ticks: Vec::new(),
        }));
    }
    if active_before == active_after && next.as_ref().is_none_or(|state| *state == previous) {
        return Ok(None);
    }
    Ok(Some(ExtendedPoolDelta {
        pool,
        previous,
        next,
        active_before,
        active_after,
        empty_optional_columns_before: previous_empty_columns(snapshot),
    }))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExtendedDeltaDirection {
    Forward,
    Reverse,
}

#[derive(Clone, Copy)]
struct ExtendedUntouchedSpan {
    old_start: usize,
    old_end: usize,
    new_start: usize,
}

#[derive(Clone, Copy)]
struct ExtendedBorrowedWrite {
    row: usize,
    dst_start: usize,
    dst_end: usize,
    delta_idx: usize,
    new_len_u32: u32,
}

struct ExtendedPageBatchPlan {
    old_total: usize,
    new_total: usize,
    spans: Vec<ExtendedUntouchedSpan>,
    writes: Vec<ExtendedBorrowedWrite>,
}

fn is_contiguous_extended_ranges(ranges: &[RangeU32], total_entries: usize) -> bool {
    let mut cursor = 0usize;
    for range in ranges {
        let Ok(start) = usize::try_from(range.start) else {
            return false;
        };
        let Ok(len) = usize::try_from(range.len) else {
            return false;
        };
        if start != cursor {
            return false;
        }
        let Some(next) = cursor.checked_add(len) else {
            return false;
        };
        cursor = next;
    }
    cursor == total_entries
}

fn has_duplicate_extended_pool_ids(deltas: &[ExtendedPoolDelta]) -> bool {
    if deltas.len() <= 1 {
        return false;
    }
    let mut strictly_asc = true;
    let mut strictly_desc = true;
    let mut prev: Option<u32> = None;
    for delta in deltas {
        let cur = delta.pool.0;
        if let Some(p) = prev {
            if cur <= p {
                strictly_asc = false;
            }
            if cur >= p {
                strictly_desc = false;
            }
        }
        prev = Some(cur);
    }
    if strictly_asc || strictly_desc {
        return false;
    }
    let mut ids: Vec<u32> = Vec::with_capacity(deltas.len());
    for delta in deltas {
        ids.push(delta.pool.0);
    }
    ids.sort_unstable();
    ids.windows(2).any(|pair| matches!(pair, [a, b] if a == b))
}

impl NativeClmmState {
    fn matches_table(&self, table: &ClmmSoA, row: usize) -> Result<bool, IndexerError> {
        let range = *table.tick_page_range.get(row).ok_or_else(invalid_row)?;
        let (ticks, net, gross) = table.ticks.page_with_gross(range).ok_or_else(invalid_row)?;
        let fee_ppm = *table.fee_ppm.get(row).ok_or_else(invalid_row)?;
        let sqrt_price = *table.sqrt_price_x96.get(row).ok_or_else(invalid_row)?;
        let tick = *table.tick.get(row).ok_or_else(invalid_row)?;
        let liquidity = *table.liquidity.get(row).ok_or_else(invalid_row)?;
        let tick_spacing = *table.tick_spacing.get(row).ok_or_else(invalid_row)?;
        let coverage = *table
            .hydrated_word_bounds
            .get(row)
            .ok_or_else(invalid_row)?;
        let ambient_liq = table.ambient_liq.get(row).copied().unwrap_or_default();
        let fee_otz_ppm = table.fee_otz_ppm.get(row).copied().unwrap_or(fee_ppm);
        let protocol_fees = [
            table
                .protocol_fee_01_ppm
                .get(row)
                .copied()
                .unwrap_or_default(),
            table
                .protocol_fee_10_ppm
                .get(row)
                .copied()
                .unwrap_or_default(),
        ];
        let protocol_take = table.protocol_take.get(row).copied().unwrap_or_default();

        if self.sqrt_price != sqrt_price
            || self.tick != tick
            || self.liquidity != liquidity
            || self.ambient_liq != ambient_liq
            || self.fee_ppm != fee_ppm
            || self.fee_otz_ppm != fee_otz_ppm
            || self.protocol_fees != protocol_fees
            || self.protocol_take != protocol_take
            || self.tick_spacing != tick_spacing
            || self.coverage != coverage
            || ticks.len() != self.ticks.len()
        {
            return Ok(false);
        }
        Ok(ticks
            .iter()
            .zip(net)
            .zip(gross)
            .zip(self.ticks.iter())
            .all(|(((&t, &n), &g), &(et, en, eg))| t == et && n == en && g == eg))
    }

    fn write_scalars(&self, table: &mut ClmmSoA, row: usize) -> Result<(), IndexerError> {
        *table.sqrt_price_x96.get_mut(row).ok_or_else(invalid_row)? = self.sqrt_price;
        *table.tick.get_mut(row).ok_or_else(invalid_row)? = self.tick;
        *table.liquidity.get_mut(row).ok_or_else(invalid_row)? = self.liquidity;
        *table.fee_ppm.get_mut(row).ok_or_else(invalid_row)? = self.fee_ppm;
        let rows = table.pool_ids.len();
        write_optional(
            &mut table.protocol_fee_01_ppm,
            rows,
            row,
            self.protocol_fees[0],
        )?;
        write_optional(
            &mut table.protocol_fee_10_ppm,
            rows,
            row,
            self.protocol_fees[1],
        )?;
        write_optional(&mut table.protocol_take, rows, row, self.protocol_take)?;
        if let Some(fee) = table.fee_otz_ppm.get_mut(row) {
            *fee = self.fee_otz_ppm;
        }
        if let Some(liquidity) = table.ambient_liq.get_mut(row) {
            *liquidity = self.ambient_liq;
        }
        *table.tick_spacing.get_mut(row).ok_or_else(invalid_row)? = self.tick_spacing;
        if let Some(spacing) = table.tick_spacing_ext.get_mut(row) {
            *spacing = u32::try_from(self.tick_spacing).map_err(|_| invalid_row())?;
        }
        *table
            .hydrated_word_bounds
            .get_mut(row)
            .ok_or_else(invalid_row)? = self.coverage;
        Ok(())
    }
}

fn overwrite_clmm_ticks_same_len(
    table: &mut ClmmSoA,
    row: usize,
    replacement: &[(i32, i128, u128)],
) -> Result<(), IndexerError> {
    let range = *table.tick_page_range.get(row).ok_or_else(invalid_row)?;
    let std::ops::Range { start, end } = flat_range(range)?;
    let ticks = table
        .ticks
        .tick_idx
        .get_mut(start..end)
        .filter(|s| s.len() == replacement.len())
        .ok_or_else(invalid_row)?;
    let net = table
        .ticks
        .liquidity_net
        .get_mut(start..end)
        .filter(|s| s.len() == replacement.len())
        .ok_or_else(invalid_row)?;
    let gross = table
        .ticks
        .liquidity_gross
        .get_mut(start..end)
        .filter(|s| s.len() == replacement.len())
        .ok_or_else(invalid_row)?;
    for (((t, n), g), &(nt, nn, ng)) in ticks
        .iter_mut()
        .zip(net.iter_mut())
        .zip(gross.iter_mut())
        .zip(replacement.iter())
    {
        *t = nt;
        *n = nn;
        *g = ng;
    }
    Ok(())
}

fn overwrite_discrete_bins_same_len(
    table: &mut DiscreteBinSoA,
    row: usize,
    replacement: &[(i32, u128, u128)],
) -> Result<(), IndexerError> {
    let range = *table.bin_page_range.get(row).ok_or_else(invalid_row)?;
    let std::ops::Range { start, end } = flat_range(range)?;
    let ids = table
        .bins
        .bin_id
        .get_mut(start..end)
        .filter(|s| s.len() == replacement.len())
        .ok_or_else(invalid_row)?;
    let xs = table
        .bins
        .reserve_x
        .get_mut(start..end)
        .filter(|s| s.len() == replacement.len())
        .ok_or_else(invalid_row)?;
    let ys = table
        .bins
        .reserve_y
        .get_mut(start..end)
        .filter(|s| s.len() == replacement.len())
        .ok_or_else(invalid_row)?;
    for (((id, x), y), &(nid, nx, ny)) in ids
        .iter_mut()
        .zip(xs.iter_mut())
        .zip(ys.iter_mut())
        .zip(replacement.iter())
    {
        *id = nid;
        *x = nx;
        *y = ny;
    }
    Ok(())
}

impl ExtendedPoolState {
    #[expect(
        clippy::too_many_lines,
        reason = "validates required SoA row presence across all 14 extended pool families without allocating"
    )]
    fn validate_snapshot_row(
        snapshot: &PoolSnapshot,
        tag: PoolKindTag,
        row: usize,
    ) -> Result<(), IndexerError> {
        match tag {
            PoolKindTag::UniV2 => {
                let table = &snapshot.uni_v2;
                let _ = table.reserve0.get(row).ok_or_else(invalid_row)?;
                let _ = table.reserve1.get(row).ok_or_else(invalid_row)?;
                let _ = table.fee_ppm_01_at(row).ok_or_else(invalid_row)?;
                let _ = table.fee_ppm_10_at(row).ok_or_else(invalid_row)?;
                let _ = table.fee_bps.get(row).ok_or_else(invalid_row)?;
                Ok(())
            }
            PoolKindTag::AeroV2 => {
                let _ = snapshot.aero_v2.fee_ppm.get(row).ok_or_else(invalid_row)?;
                Ok(())
            }
            PoolKindTag::AeroCl => {
                let _ = snapshot.aero_cl.fee_ppm.get(row).ok_or_else(invalid_row)?;
                Ok(())
            }
            PoolKindTag::UniV3 => {
                let _ = native_clmm_row_is_cleared(&snapshot.uni_v3, row)?;
                Ok(())
            }
            PoolKindTag::UniV4 => {
                let _ = snapshot
                    .uni_v4
                    .clmm
                    .fee_ppm
                    .get(row)
                    .ok_or_else(invalid_row)?;
                Ok(())
            }
            PoolKindTag::Balancer
                if snapshot.balancer.flavor_at(row) == Some(BalancerFlavor::CowBPool) =>
            {
                let table = &snapshot.balancer;
                let std::ops::Range { start, end } =
                    flat_range(*table.token_range.get(row).ok_or_else(invalid_row)?)?;
                let _ = table.balances.get(start..end).ok_or_else(invalid_row)?;
                let _ = table.weights_wad.get(start..end).ok_or_else(invalid_row)?;
                let _ = table.swap_fee_wad.get(row).ok_or_else(invalid_row)?;
                Ok(())
            }
            PoolKindTag::Erc4626 => {
                let table = &snapshot.erc4626;
                match table.mode_at(row) {
                    Some(WrapperMode::ConvexCurveBooster) => {
                        let _ = table.total_supply.get(row).ok_or_else(invalid_row)?;
                    }
                    Some(WrapperMode::OneWayMintOnly) => {
                        let _ = table.total_supply.get(row).ok_or_else(invalid_row)?;
                        let _ = table.entry_fee_bps.get(row).ok_or_else(invalid_row)?;
                    }
                    _ => {
                        let _ = table.entry_fee_bps.get(row).ok_or_else(invalid_row)?;
                        let _ = table.exit_fee_bps.get(row).ok_or_else(invalid_row)?;
                    }
                }
                Ok(())
            }
            PoolKindTag::CurveNg => Ok(()),
            PoolKindTag::CurveCrypto => {
                let t = &snapshot.curve_crypto;
                let std::ops::Range { start, end } =
                    flat_range(*t.coin_range.get(row).ok_or_else(invalid_row)?)?;
                let _ = t.balances.get(start..end).ok_or_else(invalid_row)?;
                let _ = t.price_scale.get(start..end).ok_or_else(invalid_row)?;
                let _ = t.precisions.get(start..end).ok_or_else(invalid_row)?;
                let _ = t.a.get(row).ok_or_else(invalid_row)?;
                let _ = t.gamma.get(row).ok_or_else(invalid_row)?;
                let _ = t.d.get(row).ok_or_else(invalid_row)?;
                let _ = t.mid_fee.get(row).ok_or_else(invalid_row)?;
                let _ = t.out_fee.get(row).ok_or_else(invalid_row)?;
                let _ = t.fee_gamma.get(row).ok_or_else(invalid_row)?;
                let _ = t.admin_fee.get(row).ok_or_else(invalid_row)?;
                Ok(())
            }
            PoolKindTag::GyroElliptic => {
                let t = &snapshot.gyro;
                let std::ops::Range { start, end } =
                    flat_range(*t.token_range.get(row).ok_or_else(invalid_row)?)?;
                let _ = t.balances.get(start..end).ok_or_else(invalid_row)?;
                let _ = t.scaling_factors.get(start..end).ok_or_else(invalid_row)?;
                let _ = t.swap_fee_wad.get(row).ok_or_else(invalid_row)?;
                let _ = t.c.get(row).ok_or_else(invalid_row)?;
                let _ = t.s.get(row).ok_or_else(invalid_row)?;
                let _ = t.alpha.get(row).ok_or_else(invalid_row)?;
                let _ = t.beta.get(row).ok_or_else(invalid_row)?;
                let _ = t.lambda.get(row).ok_or_else(invalid_row)?;
                let _ = t.tau_alpha_x.get(row).ok_or_else(invalid_row)?;
                let _ = t.tau_alpha_y.get(row).ok_or_else(invalid_row)?;
                let _ = t.tau_beta_x.get(row).ok_or_else(invalid_row)?;
                let _ = t.tau_beta_y.get(row).ok_or_else(invalid_row)?;
                let _ = t.u.get(row).ok_or_else(invalid_row)?;
                let _ = t.v.get(row).ok_or_else(invalid_row)?;
                let _ = t.w.get(row).ok_or_else(invalid_row)?;
                let _ = t.z.get(row).ok_or_else(invalid_row)?;
                let _ = t.d_sq.get(row).ok_or_else(invalid_row)?;
                Ok(())
            }
            PoolKindTag::DiscreteBin => {
                let t = &snapshot.discrete_bin;
                let _ = t.active_id.get(row).ok_or_else(invalid_row)?;
                let _ = t.bin_step.get(row).ok_or_else(invalid_row)?;
                let _ = t.base_factor.get(row).ok_or_else(invalid_row)?;
                let _ = t.var_fee_ctl.get(row).ok_or_else(invalid_row)?;
                let _ = t.vol_accum.get(row).ok_or_else(invalid_row)?;
                let _ = t.fee_a_in_ppm.get(row).ok_or_else(invalid_row)?;
                let _ = t.fee_b_in_ppm.get(row).ok_or_else(invalid_row)?;
                let range = *t.bin_page_range.get(row).ok_or_else(invalid_row)?;
                let _ = t.bins.page(range).ok_or_else(invalid_row)?;
                Ok(())
            }
            PoolKindTag::ProactivePmm => {
                let t = &snapshot.proactive_pmm;
                let _ = t.reserve0.get(row).ok_or_else(invalid_row)?;
                let _ = t.reserve1.get(row).ok_or_else(invalid_row)?;
                let _ = t.guide_price_e18.get(row).ok_or_else(invalid_row)?;
                let _ = t.k_e18.get(row).ok_or_else(invalid_row)?;
                let _ = t.b0.get(row).ok_or_else(invalid_row)?;
                let _ = t.q0.get(row).ok_or_else(invalid_row)?;
                let _ = t.r_state.get(row).ok_or_else(invalid_row)?;
                let _ = t.lp_fee_e18.get(row).ok_or_else(invalid_row)?;
                let _ = t.mt_fee_e18.get(row).ok_or_else(invalid_row)?;
                let _ = t.spread_e18.get(row).ok_or_else(invalid_row)?;
                let _ = t.coeff_e18.get(row).ok_or_else(invalid_row)?;
                let _ = t.max_gamma_e18.get(row).ok_or_else(invalid_row)?;
                Ok(())
            }
            PoolKindTag::ShiftedCp => {
                let t = &snapshot.shifted_cp;
                let _ = t.real_r0.get(row).ok_or_else(invalid_row)?;
                let _ = t.real_r1.get(row).ok_or_else(invalid_row)?;
                let _ = t.virtual_r0.get(row).ok_or_else(invalid_row)?;
                let _ = t.virtual_r1.get(row).ok_or_else(invalid_row)?;
                let _ = t.fee_ppm_01.get(row).ok_or_else(invalid_row)?;
                let _ = t.fee_ppm_10.get(row).ok_or_else(invalid_row)?;
                Ok(())
            }
            _ => Err(invalid_row()),
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "zero-allocation structural equality against SoA columns across all 14 extended pool variants with full required-row validation"
    )]
    fn matches_snapshot(
        &self,
        snapshot: &PoolSnapshot,
        pool: PoolId,
    ) -> Result<bool, IndexerError> {
        let loc = snapshot.csr.locator(pool).ok_or_else(invalid_row)?;
        let row = usize::try_from(loc.row_index).map_err(|_| invalid_row())?;
        match (self, loc.protocol_tag) {
            (
                Self::NativeV2 {
                    reserves,
                    fees,
                    fee_bps,
                },
                PoolKindTag::UniV2,
            ) => {
                let table = &snapshot.uni_v2;
                let cur_reserves = [
                    *table.reserve0.get(row).ok_or_else(invalid_row)?,
                    *table.reserve1.get(row).ok_or_else(invalid_row)?,
                ];
                let cur_fees = [
                    table.fee_ppm_01_at(row).ok_or_else(invalid_row)?,
                    table.fee_ppm_10_at(row).ok_or_else(invalid_row)?,
                ];
                let cur_bps = *table.fee_bps.get(row).ok_or_else(invalid_row)?;
                Ok(*reserves == cur_reserves && *fees == cur_fees && *fee_bps == cur_bps)
            }
            (Self::SolidlyFee { fee, cap }, PoolKindTag::AeroV2) => {
                let table = &snapshot.aero_v2;
                let cur_fee = *table.fee_ppm.get(row).ok_or_else(invalid_row)?;
                let cur_cap = table.fee_cap_ppm.get(row).copied().unwrap_or(cur_fee);
                Ok(*fee == cur_fee && *cap == cur_cap)
            }
            (Self::SolidlyFee { fee, cap }, PoolKindTag::AeroCl) => {
                let table = &snapshot.aero_cl;
                let cur_fee = *table.fee_ppm.get(row).ok_or_else(invalid_row)?;
                let cur_cap = table.fee_cap_ppm.get(row).copied().unwrap_or(cur_fee);
                Ok(*fee == cur_fee && *cap == cur_cap)
            }
            (Self::NativeClmm(expected), PoolKindTag::UniV3) => {
                expected.matches_table(&snapshot.uni_v3, row)
            }
            (
                Self::UniV4Fees {
                    lp_fee,
                    protocol_fees,
                },
                PoolKindTag::UniV4,
            ) => {
                let table = &snapshot.uni_v4;
                let cur_lp = *table.clmm.fee_ppm.get(row).ok_or_else(invalid_row)?;
                let cur_pfees = [
                    table
                        .protocol_fee_01_ppm
                        .get(row)
                        .copied()
                        .unwrap_or_default(),
                    table
                        .protocol_fee_10_ppm
                        .get(row)
                        .copied()
                        .unwrap_or_default(),
                ];
                Ok(*lp_fee == cur_lp && *protocol_fees == cur_pfees)
            }
            (
                Self::CowBPool {
                    balances,
                    weights,
                    fee,
                },
                PoolKindTag::Balancer,
            ) if snapshot.balancer.flavor_at(row) == Some(BalancerFlavor::CowBPool) => {
                let table = &snapshot.balancer;
                let std::ops::Range { start, end } =
                    flat_range(*table.token_range.get(row).ok_or_else(invalid_row)?)?;
                let cur_balances = table.balances.get(start..end).ok_or_else(invalid_row)?;
                let cur_weights = table.weights_wad.get(start..end).ok_or_else(invalid_row)?;
                let cur_fee = *table.swap_fee_wad.get(row).ok_or_else(invalid_row)?;
                Ok(*fee == cur_fee
                    && balances.as_slice() == cur_balances
                    && weights.as_slice() == cur_weights)
            }
            (Self::ConvexBooster { supply }, PoolKindTag::Erc4626)
                if snapshot.erc4626.mode_at(row) == Some(WrapperMode::ConvexCurveBooster) =>
            {
                let cur_supply = *snapshot
                    .erc4626
                    .total_supply
                    .get(row)
                    .ok_or_else(invalid_row)?;
                Ok(*supply == cur_supply)
            }
            (Self::Depositor { supply, entry }, PoolKindTag::Erc4626)
                if snapshot.erc4626.mode_at(row) == Some(WrapperMode::OneWayMintOnly) =>
            {
                let table = &snapshot.erc4626;
                let cur_supply = *table.total_supply.get(row).ok_or_else(invalid_row)?;
                let cur_entry = *table.entry_fee_bps.get(row).ok_or_else(invalid_row)?;
                Ok(*supply == cur_supply && *entry == cur_entry)
            }
            (Self::VaultSpreads { entry, exit }, PoolKindTag::Erc4626)
                if !matches!(
                    snapshot.erc4626.mode_at(row),
                    Some(WrapperMode::ConvexCurveBooster | WrapperMode::OneWayMintOnly)
                ) =>
            {
                let table = &snapshot.erc4626;
                let cur_entry = *table.entry_fee_bps.get(row).ok_or_else(invalid_row)?;
                let cur_exit = *table.exit_fee_bps.get(row).ok_or_else(invalid_row)?;
                Ok(*entry == cur_entry && *exit == cur_exit)
            }
            (Self::CurveMetadata { supply, base_price }, PoolKindTag::CurveNg) => {
                let table = &snapshot.curve_ng;
                let cur_supply = table.lp_total_supply.get(row).copied().unwrap_or_default();
                let cur_base = table
                    .base_virtual_price
                    .get(row)
                    .copied()
                    .unwrap_or_default();
                Ok(*supply == cur_supply && *base_price == cur_base)
            }
            (
                Self::CurveCrypto {
                    balances,
                    price_scale,
                    precisions,
                    a,
                    gamma,
                    d,
                    mid_fee,
                    out_fee,
                    fee_gamma,
                    admin_fee,
                    future_a_gamma_time,
                },
                PoolKindTag::CurveCrypto,
            ) => {
                let t = &snapshot.curve_crypto;
                let std::ops::Range { start, end } =
                    flat_range(*t.coin_range.get(row).ok_or_else(invalid_row)?)?;
                let cur_balances = t.balances.get(start..end).ok_or_else(invalid_row)?;
                let cur_price_scale = t.price_scale.get(start..end).ok_or_else(invalid_row)?;
                let cur_precisions = t.precisions.get(start..end).ok_or_else(invalid_row)?;
                let cur_a = *t.a.get(row).ok_or_else(invalid_row)?;
                let cur_gamma = *t.gamma.get(row).ok_or_else(invalid_row)?;
                let cur_d = *t.d.get(row).ok_or_else(invalid_row)?;
                let cur_mid = *t.mid_fee.get(row).ok_or_else(invalid_row)?;
                let cur_out = *t.out_fee.get(row).ok_or_else(invalid_row)?;
                let cur_fg = *t.fee_gamma.get(row).ok_or_else(invalid_row)?;
                let cur_admin = *t.admin_fee.get(row).ok_or_else(invalid_row)?;
                let cur_future = t.future_a_gamma_time_at(row);
                Ok(*a == cur_a
                    && *gamma == cur_gamma
                    && *d == cur_d
                    && *mid_fee == cur_mid
                    && *out_fee == cur_out
                    && *fee_gamma == cur_fg
                    && *admin_fee == cur_admin
                    && *future_a_gamma_time == cur_future
                    && balances.as_slice() == cur_balances
                    && price_scale.as_slice() == cur_price_scale
                    && precisions.as_slice() == cur_precisions)
            }
            (
                Self::GyroElliptic {
                    balances,
                    scaling_factors,
                    swap_fee_wad,
                    c,
                    s,
                    alpha,
                    beta,
                    lambda,
                    tau_alpha_x,
                    tau_alpha_y,
                    tau_beta_x,
                    tau_beta_y,
                    u,
                    v,
                    w,
                    z,
                    d_sq,
                },
                PoolKindTag::GyroElliptic,
            ) => {
                let t = &snapshot.gyro;
                let std::ops::Range { start, end } =
                    flat_range(*t.token_range.get(row).ok_or_else(invalid_row)?)?;
                let cur_balances = t.balances.get(start..end).ok_or_else(invalid_row)?;
                let cur_scaling = t.scaling_factors.get(start..end).ok_or_else(invalid_row)?;
                let cur_fee = *t.swap_fee_wad.get(row).ok_or_else(invalid_row)?;
                let params_match = *c == *t.c.get(row).ok_or_else(invalid_row)?
                    && *s == *t.s.get(row).ok_or_else(invalid_row)?
                    && *alpha == *t.alpha.get(row).ok_or_else(invalid_row)?
                    && *beta == *t.beta.get(row).ok_or_else(invalid_row)?
                    && *lambda == *t.lambda.get(row).ok_or_else(invalid_row)?
                    && *tau_alpha_x == *t.tau_alpha_x.get(row).ok_or_else(invalid_row)?
                    && *tau_alpha_y == *t.tau_alpha_y.get(row).ok_or_else(invalid_row)?
                    && *tau_beta_x == *t.tau_beta_x.get(row).ok_or_else(invalid_row)?
                    && *tau_beta_y == *t.tau_beta_y.get(row).ok_or_else(invalid_row)?
                    && *u == *t.u.get(row).ok_or_else(invalid_row)?
                    && *v == *t.v.get(row).ok_or_else(invalid_row)?
                    && *w == *t.w.get(row).ok_or_else(invalid_row)?
                    && *z == *t.z.get(row).ok_or_else(invalid_row)?
                    && *d_sq == *t.d_sq.get(row).ok_or_else(invalid_row)?;
                // Always validate every required column even if an earlier scalar differed.
                Self::validate_snapshot_row(snapshot, PoolKindTag::GyroElliptic, row)?;
                Ok(*swap_fee_wad == cur_fee
                    && params_match
                    && balances.as_slice() == cur_balances
                    && scaling_factors.as_slice() == cur_scaling)
            }
            (
                Self::DiscreteBin {
                    active_id,
                    bin_step,
                    base_factor,
                    var_fee_ctl,
                    vol_accum,
                    fee_a_in_ppm,
                    fee_b_in_ppm,
                    protocol_fees,
                    protocol_share_bps,
                    id_reference,
                    volatility_reference,
                    max_volatility_accumulator,
                    filter_period,
                    decay_period,
                    reduction_factor,
                    time_of_last_update,
                    bins,
                },
                PoolKindTag::DiscreteBin,
            ) => {
                let t = &snapshot.discrete_bin;
                let cur_active = *t.active_id.get(row).ok_or_else(invalid_row)?;
                let cur_step = *t.bin_step.get(row).ok_or_else(invalid_row)?;
                let cur_base = *t.base_factor.get(row).ok_or_else(invalid_row)?;
                let cur_var = *t.var_fee_ctl.get(row).ok_or_else(invalid_row)?;
                let cur_vol = *t.vol_accum.get(row).ok_or_else(invalid_row)?;
                let cur_fee_a = *t.fee_a_in_ppm.get(row).ok_or_else(invalid_row)?;
                let cur_fee_b = *t.fee_b_in_ppm.get(row).ok_or_else(invalid_row)?;
                let range = *t.bin_page_range.get(row).ok_or_else(invalid_row)?;
                let (ids, xs, ys) = t.bins.page(range).ok_or_else(invalid_row)?;
                let cur_pfees = [
                    t.protocol_fee_01_ppm.get(row).copied().unwrap_or_default(),
                    t.protocol_fee_10_ppm.get(row).copied().unwrap_or_default(),
                ];
                let cur_pshare = t.protocol_share_bps.get(row).copied().unwrap_or_default();
                let cur_id_ref = t.id_reference.get(row).copied().unwrap_or_default();
                let cur_vol_ref = t.volatility_reference.get(row).copied().unwrap_or_default();
                let cur_max_vol = t
                    .max_volatility_accumulator
                    .get(row)
                    .copied()
                    .unwrap_or_default();
                let cur_filter = t.filter_period.get(row).copied().unwrap_or_default();
                let cur_decay = t.decay_period.get(row).copied().unwrap_or_default();
                let cur_red = t.reduction_factor.get(row).copied().unwrap_or_default();
                let cur_ts = t.time_of_last_update.get(row).copied().unwrap_or_default();

                if *active_id != cur_active
                    || *bin_step != cur_step
                    || *base_factor != cur_base
                    || *var_fee_ctl != cur_var
                    || *vol_accum != cur_vol
                    || *fee_a_in_ppm != cur_fee_a
                    || *fee_b_in_ppm != cur_fee_b
                    || *protocol_fees != cur_pfees
                    || *protocol_share_bps != cur_pshare
                    || *id_reference != cur_id_ref
                    || *volatility_reference != cur_vol_ref
                    || *max_volatility_accumulator != cur_max_vol
                    || *filter_period != cur_filter
                    || *decay_period != cur_decay
                    || *reduction_factor != cur_red
                    || *time_of_last_update != cur_ts
                    || ids.len() != bins.len()
                {
                    return Ok(false);
                }
                Ok(ids
                    .iter()
                    .zip(xs)
                    .zip(ys)
                    .zip(bins.iter())
                    .all(|(((&id, &x), &y), &(bid, bx, by))| id == bid && x == bx && y == by))
            }
            (
                Self::ProactivePmm {
                    reserve0,
                    reserve1,
                    guide_price_e18,
                    k_e18,
                    b0,
                    q0,
                    r_state,
                    lp_fee_e18,
                    mt_fee_e18,
                    spread_e18,
                    coeff_e18,
                    max_gamma_e18,
                    oracle_decimals,
                    fee_rate_e5,
                    max_notional_swap,
                    woofi_second_base,
                },
                PoolKindTag::ProactivePmm,
            ) => {
                Self::validate_snapshot_row(snapshot, PoolKindTag::ProactivePmm, row)?;
                let t = &snapshot.proactive_pmm;
                Ok(*reserve0 == *t.reserve0.get(row).ok_or_else(invalid_row)?
                    && *reserve1 == *t.reserve1.get(row).ok_or_else(invalid_row)?
                    && *guide_price_e18 == *t.guide_price_e18.get(row).ok_or_else(invalid_row)?
                    && *k_e18 == *t.k_e18.get(row).ok_or_else(invalid_row)?
                    && *b0 == *t.b0.get(row).ok_or_else(invalid_row)?
                    && *q0 == *t.q0.get(row).ok_or_else(invalid_row)?
                    && *r_state == *t.r_state.get(row).ok_or_else(invalid_row)?
                    && *lp_fee_e18 == *t.lp_fee_e18.get(row).ok_or_else(invalid_row)?
                    && *mt_fee_e18 == *t.mt_fee_e18.get(row).ok_or_else(invalid_row)?
                    && *spread_e18 == *t.spread_e18.get(row).ok_or_else(invalid_row)?
                    && *coeff_e18 == *t.coeff_e18.get(row).ok_or_else(invalid_row)?
                    && *max_gamma_e18 == *t.max_gamma_e18.get(row).ok_or_else(invalid_row)?
                    && *oracle_decimals == t.oracle_decimals.get(row).copied().unwrap_or_default()
                    && *fee_rate_e5 == t.fee_rate_e5.get(row).copied().unwrap_or_default()
                    && *max_notional_swap
                        == t.max_notional_swap.get(row).copied().unwrap_or_default()
                    && *woofi_second_base
                        == t.woofi_second_base.get(row).copied().unwrap_or_default())
            }
            (
                Self::ShiftedCp {
                    real_r0,
                    real_r1,
                    virtual_r0,
                    virtual_r1,
                    fee_ppm_01,
                    fee_ppm_10,
                    strategy_id,
                    carbon_strategy_id,
                    max_out_0,
                    max_out_1,
                    carbon_orders,
                    fluid_curves,
                    smardex_fictitious,
                },
                PoolKindTag::ShiftedCp,
            ) => {
                Self::validate_snapshot_row(snapshot, PoolKindTag::ShiftedCp, row)?;
                let t = &snapshot.shifted_cp;
                Ok(*real_r0 == *t.real_r0.get(row).ok_or_else(invalid_row)?
                    && *real_r1 == *t.real_r1.get(row).ok_or_else(invalid_row)?
                    && *virtual_r0 == *t.virtual_r0.get(row).ok_or_else(invalid_row)?
                    && *virtual_r1 == *t.virtual_r1.get(row).ok_or_else(invalid_row)?
                    && *fee_ppm_01 == *t.fee_ppm_01.get(row).ok_or_else(invalid_row)?
                    && *fee_ppm_10 == *t.fee_ppm_10.get(row).ok_or_else(invalid_row)?
                    && *strategy_id == t.strategy_id.get(row).copied().unwrap_or_default()
                    && *carbon_strategy_id
                        == t.carbon_strategy_id.get(row).copied().unwrap_or_default()
                    && *max_out_0 == t.max_out_0.get(row).copied().unwrap_or_default()
                    && *max_out_1 == t.max_out_1.get(row).copied().unwrap_or_default()
                    && *carbon_orders == t.carbon_orders_at(row)
                    && *fluid_curves == t.fluid_curves_at(row)
                    && *smardex_fictitious == t.smardex_fictitious.get(row).copied().flatten())
            }
            _ => {
                Self::validate_snapshot_row(snapshot, loc.protocol_tag, row)?;
                Ok(false)
            }
        }
    }

    fn validate_target_write_preconditions(
        &self,
        expected: &Self,
        snapshot: &PoolSnapshot,
        pool: PoolId,
    ) -> Result<(), IndexerError> {
        let loc = snapshot.csr.locator(pool).ok_or_else(invalid_row)?;
        let row = usize::try_from(loc.row_index).map_err(|_| invalid_row())?;
        if std::mem::discriminant(self) != std::mem::discriminant(expected) {
            return Err(invalid_row());
        }
        match (self, loc.protocol_tag) {
            (Self::DiscreteBin { bins, .. }, PoolKindTag::DiscreteBin) => {
                let _ = u32::try_from(bins.len()).map_err(|_| invalid_row())?;
                Ok(())
            }
            (Self::NativeClmm(state), PoolKindTag::UniV3) => {
                if snapshot.uni_v3.tick_spacing_ext.get(row).is_some() {
                    let _ = u32::try_from(state.tick_spacing).map_err(|_| invalid_row())?;
                }
                let _ = u32::try_from(state.ticks.len()).map_err(|_| invalid_row())?;
                Ok(())
            }
            (
                Self::CowBPool {
                    balances, weights, ..
                },
                PoolKindTag::Balancer,
            ) => {
                let range = *snapshot
                    .balancer
                    .token_range
                    .get(row)
                    .ok_or_else(invalid_row)?;
                let len = usize::try_from(range.len).map_err(|_| invalid_row())?;
                if balances.len() != len || weights.len() != len {
                    return Err(invalid_row());
                }
                Ok(())
            }
            (
                Self::CurveCrypto {
                    balances,
                    price_scale,
                    precisions,
                    ..
                },
                PoolKindTag::CurveCrypto,
            ) => {
                let range = *snapshot
                    .curve_crypto
                    .coin_range
                    .get(row)
                    .ok_or_else(invalid_row)?;
                let len = usize::try_from(range.len).map_err(|_| invalid_row())?;
                if balances.len() != len || price_scale.len() != len || precisions.len() != len {
                    return Err(invalid_row());
                }
                Ok(())
            }
            (
                Self::GyroElliptic {
                    balances,
                    scaling_factors,
                    ..
                },
                PoolKindTag::GyroElliptic,
            ) => {
                let range = *snapshot.gyro.token_range.get(row).ok_or_else(invalid_row)?;
                let len = usize::try_from(range.len).map_err(|_| invalid_row())?;
                if balances.len() != len || scaling_factors.len() != len {
                    return Err(invalid_row());
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn write_discrete_bin_scalars(
        &self,
        table: &mut DiscreteBinSoA,
        row: usize,
    ) -> Result<(), IndexerError> {
        let Self::DiscreteBin {
            active_id,
            bin_step,
            base_factor,
            var_fee_ctl,
            vol_accum,
            fee_a_in_ppm,
            fee_b_in_ppm,
            protocol_fees,
            protocol_share_bps,
            id_reference,
            volatility_reference,
            max_volatility_accumulator,
            filter_period,
            decay_period,
            reduction_factor,
            time_of_last_update,
            ..
        } = self
        else {
            return Err(invalid_row());
        };
        let rows = table.pool_ids.len();
        write_optional(&mut table.protocol_fee_01_ppm, rows, row, protocol_fees[0])?;
        write_optional(&mut table.protocol_fee_10_ppm, rows, row, protocol_fees[1])?;
        write_optional(
            &mut table.protocol_share_bps,
            rows,
            row,
            *protocol_share_bps,
        )?;
        write_optional(&mut table.filter_period, rows, row, *filter_period)?;
        write_optional(&mut table.decay_period, rows, row, *decay_period)?;
        write_optional(&mut table.reduction_factor, rows, row, *reduction_factor)?;
        write_optional(
            &mut table.time_of_last_update,
            rows,
            row,
            *time_of_last_update,
        )?;
        *table.active_id.get_mut(row).ok_or_else(invalid_row)? = *active_id;
        *table.bin_step.get_mut(row).ok_or_else(invalid_row)? = *bin_step;
        *table.base_factor.get_mut(row).ok_or_else(invalid_row)? = *base_factor;
        *table.var_fee_ctl.get_mut(row).ok_or_else(invalid_row)? = *var_fee_ctl;
        *table.vol_accum.get_mut(row).ok_or_else(invalid_row)? = *vol_accum;
        *table.fee_a_in_ppm.get_mut(row).ok_or_else(invalid_row)? = *fee_a_in_ppm;
        *table.fee_b_in_ppm.get_mut(row).ok_or_else(invalid_row)? = *fee_b_in_ppm;
        write_optional(&mut table.id_reference, rows, row, *id_reference)?;
        write_optional(
            &mut table.volatility_reference,
            rows,
            row,
            *volatility_reference,
        )?;
        write_optional(
            &mut table.max_volatility_accumulator,
            rows,
            row,
            *max_volatility_accumulator,
        )?;
        Ok(())
    }
}

fn prepare_extended_page_batch_plan(
    ranges: &[RangeU32],
    old_total: usize,
    mut row_ops: Vec<(usize, usize, usize)>,
) -> Result<ExtendedPageBatchPlan, IndexerError> {
    row_ops.sort_unstable_by_key(|&(row, _, _)| row);
    let mut spans = Vec::with_capacity(row_ops.len().saturating_add(1));
    let mut writes = Vec::with_capacity(row_ops.len());
    let mut prev_old_end = 0usize;
    let mut new_cursor = 0usize;

    for (row, delta_idx, new_len) in row_ops {
        let range = *ranges.get(row).ok_or_else(invalid_row)?;
        let std::ops::Range {
            start: old_start,
            end: old_end,
        } = flat_range(range)?;
        if old_start > prev_old_end {
            let span_len = old_start.saturating_sub(prev_old_end);
            spans.push(ExtendedUntouchedSpan {
                old_start: prev_old_end,
                old_end: old_start,
                new_start: new_cursor,
            });
            new_cursor = new_cursor.checked_add(span_len).ok_or_else(invalid_row)?;
        }
        let new_len_u32 = u32::try_from(new_len).map_err(|_| invalid_row())?;
        let dst_start = new_cursor;
        let dst_end = dst_start.checked_add(new_len).ok_or_else(invalid_row)?;
        writes.push(ExtendedBorrowedWrite {
            row,
            dst_start,
            dst_end,
            delta_idx,
            new_len_u32,
        });
        new_cursor = dst_end;
        prev_old_end = old_end;
    }

    if old_total > prev_old_end {
        let span_len = old_total.saturating_sub(prev_old_end);
        spans.push(ExtendedUntouchedSpan {
            old_start: prev_old_end,
            old_end: old_total,
            new_start: new_cursor,
        });
        new_cursor = new_cursor.checked_add(span_len).ok_or_else(invalid_row)?;
    }

    let _ = u32::try_from(new_cursor).map_err(|_| invalid_row())?;
    Ok(ExtendedPageBatchPlan {
        old_total,
        new_total: new_cursor,
        spans,
        writes,
    })
}

fn shift_column_two_sweep<T: Copy + Default>(
    col: &mut Vec<T>,
    old_total: usize,
    new_total: usize,
    spans: &[ExtendedUntouchedSpan],
) {
    if new_total > old_total {
        col.resize(new_total, T::default());
    }
    for span in spans {
        if span.new_start < span.old_start {
            col.copy_within(span.old_start..span.old_end, span.new_start);
        }
    }
    for span in spans.iter().rev() {
        if span.new_start > span.old_start {
            col.copy_within(span.old_start..span.old_end, span.new_start);
        }
    }
    if new_total < old_total {
        col.truncate(new_total);
    }
}

fn commit_discrete_bin_batch_plan(
    table: &mut DiscreteBinSoA,
    plan: &ExtendedPageBatchPlan,
    deltas: &[ExtendedPoolDelta],
    direction: ExtendedDeltaDirection,
) {
    shift_column_two_sweep(
        &mut table.bins.bin_id,
        plan.old_total,
        plan.new_total,
        &plan.spans,
    );
    shift_column_two_sweep(
        &mut table.bins.reserve_x,
        plan.old_total,
        plan.new_total,
        &plan.spans,
    );
    shift_column_two_sweep(
        &mut table.bins.reserve_y,
        plan.old_total,
        plan.new_total,
        &plan.spans,
    );

    for write in &plan.writes {
        let Some(delta) = deltas.get(write.delta_idx) else {
            continue;
        };
        let target = match direction {
            ExtendedDeltaDirection::Forward => delta.next.as_ref().unwrap_or(&delta.previous),
            ExtendedDeltaDirection::Reverse => &delta.previous,
        };
        if let ExtendedPoolState::DiscreteBin { bins, .. } = target
            && write.dst_end > write.dst_start
            && let (Some(dst_id), Some(dst_x), Some(dst_y)) = (
                table.bins.bin_id.get_mut(write.dst_start..write.dst_end),
                table.bins.reserve_x.get_mut(write.dst_start..write.dst_end),
                table.bins.reserve_y.get_mut(write.dst_start..write.dst_end),
            )
        {
            for (((id, x), y), &(bid, bx, by)) in dst_id
                .iter_mut()
                .zip(dst_x.iter_mut())
                .zip(dst_y.iter_mut())
                .zip(bins.iter())
            {
                *id = bid;
                *x = bx;
                *y = by;
            }
        }
        if let Some(slot) = table.bin_page_range.get_mut(write.row) {
            slot.len = write.new_len_u32;
        }
    }
    let mut cursor = 0u32;
    for range in &mut table.bin_page_range {
        range.start = cursor;
        cursor = cursor.saturating_add(range.len);
    }
}

fn commit_native_clmm_batch_plan(
    table: &mut ClmmSoA,
    plan: &ExtendedPageBatchPlan,
    deltas: &[ExtendedPoolDelta],
    direction: ExtendedDeltaDirection,
) {
    shift_column_two_sweep(
        &mut table.ticks.tick_idx,
        plan.old_total,
        plan.new_total,
        &plan.spans,
    );
    shift_column_two_sweep(
        &mut table.ticks.liquidity_net,
        plan.old_total,
        plan.new_total,
        &plan.spans,
    );
    shift_column_two_sweep(
        &mut table.ticks.liquidity_gross,
        plan.old_total,
        plan.new_total,
        &plan.spans,
    );

    for write in &plan.writes {
        let Some(delta) = deltas.get(write.delta_idx) else {
            continue;
        };
        let target = match direction {
            ExtendedDeltaDirection::Forward => delta.next.as_ref().unwrap_or(&delta.previous),
            ExtendedDeltaDirection::Reverse => &delta.previous,
        };
        if let ExtendedPoolState::NativeClmm(state) = target
            && write.dst_end > write.dst_start
            && let (Some(dst_t), Some(dst_n), Some(dst_g)) = (
                table.ticks.tick_idx.get_mut(write.dst_start..write.dst_end),
                table
                    .ticks
                    .liquidity_net
                    .get_mut(write.dst_start..write.dst_end),
                table
                    .ticks
                    .liquidity_gross
                    .get_mut(write.dst_start..write.dst_end),
            )
        {
            for (((t, n), g), &(nt, nn, ng)) in dst_t
                .iter_mut()
                .zip(dst_n.iter_mut())
                .zip(dst_g.iter_mut())
                .zip(state.ticks.iter())
            {
                *t = nt;
                *n = nn;
                *g = ng;
            }
        }
        if let Some(slot) = table.tick_page_range.get_mut(write.row) {
            slot.len = write.new_len_u32;
        }
    }
    let mut cursor = 0u32;
    for range in &mut table.tick_page_range {
        range.start = cursor;
        cursor = cursor.saturating_add(range.len);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChainedPageKind {
    None,
    DiscreteBin,
    NativeClmm,
}

struct ChainedPoolTrack {
    row: usize,
    initial_page_len: usize,
    last_idx: usize,
    last_write_idx: Option<usize>,
    last_active_after: bool,
    page_kind: ChainedPageKind,
}

#[inline]
fn state_matches_after_write(
    prev_target: &ExtendedPoolState,
    expected: &ExtendedPoolState,
    snapshot: &PoolSnapshot,
    row: usize,
) -> bool {
    match (prev_target, expected) {
        (ExtendedPoolState::NativeClmm(prev), ExtendedPoolState::NativeClmm(exp)) => {
            let eff_fee_otz = if snapshot.uni_v3.fee_otz_ppm.get(row).is_none() {
                prev.fee_ppm
            } else {
                prev.fee_otz_ppm
            };
            let eff_ambient = if snapshot.uni_v3.ambient_liq.get(row).is_none() {
                0
            } else {
                prev.ambient_liq
            };
            prev.sqrt_price == exp.sqrt_price
                && prev.tick == exp.tick
                && prev.liquidity == exp.liquidity
                && eff_ambient == exp.ambient_liq
                && prev.fee_ppm == exp.fee_ppm
                && eff_fee_otz == exp.fee_otz_ppm
                && prev.protocol_fees == exp.protocol_fees
                && prev.protocol_take == exp.protocol_take
                && prev.tick_spacing == exp.tick_spacing
                && prev.coverage == exp.coverage
                && prev.ticks == exp.ticks
        }
        _ => prev_target == expected,
    }
}

/// Atomic `O(T + P)` batch applier for chained duplicate-`PoolId` transitions (`A -> B -> C`).
///
/// Phase 1 validates every transition in strict replay order without mutating `snapshot` (so any
/// mid-batch mismatch leaves `snapshot` completely untouched with zero rollback work). Phase 2
/// collapses per-pool tick/bin page updates to each unique pool's final state in a single
/// two-sweep compaction while replaying O(1) scalar/optional-column writes in exact step order so
/// intermediate optional-column materializations match sequential replay bit-for-bit.
#[expect(
    clippy::too_many_lines,
    reason = "atomic read-only chain validation followed by collapsed O(T + P) page compaction and step-ordered scalar writes"
)]
fn apply_extended_pool_deltas_chained_batch(
    snapshot: &mut PoolSnapshot,
    deltas: &[ExtendedPoolDelta],
    direction: ExtendedDeltaDirection,
) -> Result<(), IndexerError> {
    let len = deltas.len();
    let reverse = matches!(direction, ExtendedDeltaDirection::Reverse);
    let mut chains: HashMap<PoolId, ChainedPoolTrack> = HashMap::with_capacity(len);
    let mut unique_pools: Vec<PoolId> = Vec::with_capacity(len);

    // Phase 1: strictly read-only chain validation across all steps before mutating `snapshot`.
    for step in 0..len {
        let idx = if reverse {
            len.saturating_sub(1).saturating_sub(step)
        } else {
            step
        };
        let Some(delta) = deltas.get(idx) else {
            continue;
        };
        let next = delta.next.as_ref().unwrap_or(&delta.previous);
        let (expected, target, active_before, active_after) = if reverse {
            (
                next,
                &delta.previous,
                delta.active_after,
                delta.active_before,
            )
        } else {
            (
                &delta.previous,
                next,
                delta.active_before,
                delta.active_after,
            )
        };

        match chains.entry(delta.pool) {
            hashbrown::hash_map::Entry::Vacant(slot) => {
                if snapshot.bitmaps.active_pools.contains(delta.pool.0) != active_before
                    || !expected.matches_snapshot(snapshot, delta.pool)?
                {
                    return Err(PoolStateError::JournalIntegrity(format!(
                        "extended AMM row or eligibility mismatch for pool {}",
                        delta.pool.0,
                    ))
                    .into());
                }
                let changed = expected != target;
                if changed {
                    target.validate_target_write_preconditions(expected, snapshot, delta.pool)?;
                }
                let loc = snapshot.csr.locator(delta.pool).ok_or_else(invalid_row)?;
                let row = usize::try_from(loc.row_index).map_err(|_| invalid_row())?;
                let (initial_page_len, page_kind) = match expected {
                    ExtendedPoolState::DiscreteBin { bins, .. } => {
                        (bins.len(), ChainedPageKind::DiscreteBin)
                    }
                    ExtendedPoolState::NativeClmm(state) => {
                        (state.ticks.len(), ChainedPageKind::NativeClmm)
                    }
                    _ => (0, ChainedPageKind::None),
                };
                unique_pools.push(delta.pool);
                slot.insert(ChainedPoolTrack {
                    row,
                    initial_page_len,
                    last_idx: idx,
                    last_write_idx: changed.then_some(idx),
                    last_active_after: active_after,
                    page_kind,
                });
            }
            hashbrown::hash_map::Entry::Occupied(mut entry) => {
                let track = entry.get_mut();
                let prev_delta = deltas.get(track.last_idx).ok_or_else(invalid_row)?;
                let prev_next = prev_delta.next.as_ref().unwrap_or(&prev_delta.previous);
                let prev_target = if reverse {
                    &prev_delta.previous
                } else {
                    prev_next
                };
                if track.last_active_after != active_before
                    || !state_matches_after_write(prev_target, expected, snapshot, track.row)
                {
                    return Err(PoolStateError::JournalIntegrity(format!(
                        "extended AMM row or eligibility mismatch for pool {}",
                        delta.pool.0,
                    ))
                    .into());
                }
                let changed = expected != target;
                if changed {
                    target.validate_target_write_preconditions(expected, snapshot, delta.pool)?;
                    track.last_write_idx = Some(idx);
                }
                track.last_idx = idx;
                track.last_active_after = active_after;
            }
        }
    }

    // Build collapsed O(T + P) in-place compaction plans (still strictly read-only!) using each
    // unique pool's final bin/tick page length vs its initial snapshot length.
    let mut bin_ops = Vec::new();
    let mut clmm_ops = Vec::new();
    for &pool in &unique_pools {
        let Some(track) = chains.get(&pool) else {
            continue;
        };
        let Some(final_idx) = track.last_write_idx else {
            continue;
        };
        let Some(final_delta) = deltas.get(final_idx) else {
            continue;
        };
        let final_target = if reverse {
            &final_delta.previous
        } else {
            final_delta.next.as_ref().unwrap_or(&final_delta.previous)
        };
        if track.page_kind == ChainedPageKind::DiscreteBin
            && let ExtendedPoolState::DiscreteBin { bins, .. } = final_target
            && bins.len() != track.initial_page_len
        {
            bin_ops.push((track.row, final_idx, bins.len()));
        } else if track.page_kind == ChainedPageKind::NativeClmm
            && let ExtendedPoolState::NativeClmm(state) = final_target
            && state.ticks.len() != track.initial_page_len
        {
            clmm_ops.push((track.row, final_idx, state.ticks.len()));
        }
    }

    let bin_plan = if bin_ops.len() >= 2
        && snapshot.discrete_bin.bins.bin_id.len() == snapshot.discrete_bin.bins.reserve_x.len()
        && snapshot.discrete_bin.bins.bin_id.len() == snapshot.discrete_bin.bins.reserve_y.len()
        && is_contiguous_extended_ranges(
            &snapshot.discrete_bin.bin_page_range,
            snapshot.discrete_bin.bins.bin_id.len(),
        ) {
        Some(prepare_extended_page_batch_plan(
            &snapshot.discrete_bin.bin_page_range,
            snapshot.discrete_bin.bins.bin_id.len(),
            bin_ops,
        )?)
    } else {
        None
    };

    let clmm_plan = if clmm_ops.len() >= 2
        && snapshot.uni_v3.ticks.tick_idx.len() == snapshot.uni_v3.ticks.liquidity_net.len()
        && snapshot.uni_v3.ticks.tick_idx.len() == snapshot.uni_v3.ticks.liquidity_gross.len()
        && is_contiguous_extended_ranges(
            &snapshot.uni_v3.tick_page_range,
            snapshot.uni_v3.ticks.tick_idx.len(),
        ) {
        Some(prepare_extended_page_batch_plan(
            &snapshot.uni_v3.tick_page_range,
            snapshot.uni_v3.ticks.tick_idx.len(),
            clmm_ops,
        )?)
    } else {
        None
    };

    // Phase 2: commit collapsed page compactions first, then replay O(1) scalar/optional writes in
    // exact step order, then commit remaining final bin/tick pages and active_pools bitmap once
    // per unique pool.
    let used_bin_batch = bin_plan.is_some();
    if let Some(plan) = &bin_plan {
        commit_discrete_bin_batch_plan(&mut snapshot.discrete_bin, plan, deltas, direction);
    }
    let used_clmm_batch = clmm_plan.is_some();
    if let Some(plan) = &clmm_plan {
        commit_native_clmm_batch_plan(&mut snapshot.uni_v3, plan, deltas, direction);
    }

    for step in 0..len {
        let idx = if reverse {
            len.saturating_sub(1).saturating_sub(step)
        } else {
            step
        };
        let Some(delta) = deltas.get(idx) else {
            continue;
        };
        let next = delta.next.as_ref().unwrap_or(&delta.previous);
        let (expected, target) = if reverse {
            (next, &delta.previous)
        } else {
            (&delta.previous, next)
        };
        if expected == target {
            continue;
        }
        let Some(track) = chains.get(&delta.pool) else {
            continue;
        };
        match target {
            ExtendedPoolState::DiscreteBin { .. } => {
                target.write_discrete_bin_scalars(&mut snapshot.discrete_bin, track.row)?;
            }
            ExtendedPoolState::NativeClmm(tgt_clmm) => {
                tgt_clmm.write_scalars(&mut snapshot.uni_v3, track.row)?;
            }
            _ => {
                target.write(snapshot, delta.pool)?;
            }
        }
    }

    for &pool in &unique_pools {
        let Some(track) = chains.get(&pool) else {
            continue;
        };
        if let Some(final_idx) = track.last_write_idx
            && let Some(final_delta) = deltas.get(final_idx)
        {
            let final_target = if reverse {
                &final_delta.previous
            } else {
                final_delta.next.as_ref().unwrap_or(&final_delta.previous)
            };
            match final_target {
                ExtendedPoolState::DiscreteBin { bins, .. } => {
                    if bins.len() == track.initial_page_len {
                        overwrite_discrete_bins_same_len(
                            &mut snapshot.discrete_bin,
                            track.row,
                            bins,
                        )?;
                    } else if !used_bin_batch {
                        replace_bins(&mut snapshot.discrete_bin, track.row, bins)?;
                    }
                }
                ExtendedPoolState::NativeClmm(tgt_clmm) => {
                    if tgt_clmm.ticks.len() == track.initial_page_len {
                        overwrite_clmm_ticks_same_len(
                            &mut snapshot.uni_v3,
                            track.row,
                            &tgt_clmm.ticks,
                        )?;
                    } else if !used_clmm_batch {
                        let std::ops::Range { start, end } = resize_page(
                            &mut snapshot.uni_v3.tick_page_range,
                            track.row,
                            tgt_clmm.ticks.len(),
                        )?;
                        drop(
                            snapshot
                                .uni_v3
                                .ticks
                                .tick_idx
                                .splice(start..end, tgt_clmm.ticks.iter().map(|t| t.0)),
                        );
                        drop(
                            snapshot
                                .uni_v3
                                .ticks
                                .liquidity_net
                                .splice(start..end, tgt_clmm.ticks.iter().map(|t| t.1)),
                        );
                        drop(
                            snapshot
                                .uni_v3
                                .ticks
                                .liquidity_gross
                                .splice(start..end, tgt_clmm.ticks.iter().map(|t| t.2)),
                        );
                    }
                }
                _ => {}
            }
        }
        if track.last_active_after {
            snapshot.bitmaps.active_pools.insert(pool.0);
        } else {
            snapshot.bitmaps.active_pools.remove(pool.0);
        }
    }
    snapshot.bump_state_revision();
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "atomic read-only precondition verification followed by O(T + P) in-place two-sweep compaction directly from borrowed delta slices"
)]
fn apply_extended_pool_deltas_batch(
    snapshot: &mut PoolSnapshot,
    deltas: &[ExtendedPoolDelta],
    direction: ExtendedDeltaDirection,
) -> Result<(), IndexerError> {
    if deltas.is_empty() {
        return Ok(());
    }
    if has_duplicate_extended_pool_ids(deltas) {
        return apply_extended_pool_deltas_chained_batch(snapshot, deltas, direction);
    }

    let len = deltas.len();
    let reverse = matches!(direction, ExtendedDeltaDirection::Reverse);
    let mut bin_len_changes = 0usize;
    let mut clmm_len_changes = 0usize;

    // Phase 1: strictly read-only precondition validation across every delta before mutating
    // any scalar, optional column, bitmap, bin, or tick in `snapshot`.
    for step in 0..len {
        let idx = if reverse {
            len.saturating_sub(1).saturating_sub(step)
        } else {
            step
        };
        let Some(delta) = deltas.get(idx) else {
            continue;
        };
        let next = delta.next.as_ref().unwrap_or(&delta.previous);
        let (expected, target, active_before) = if reverse {
            (next, &delta.previous, delta.active_after)
        } else {
            (&delta.previous, next, delta.active_before)
        };
        if snapshot.bitmaps.active_pools.contains(delta.pool.0) != active_before
            || !expected.matches_snapshot(snapshot, delta.pool)?
        {
            return Err(PoolStateError::JournalIntegrity(format!(
                "extended AMM row or eligibility mismatch for pool {}",
                delta.pool.0,
            ))
            .into());
        }
        if expected != target {
            target.validate_target_write_preconditions(expected, snapshot, delta.pool)?;
            match (expected, target) {
                (
                    ExtendedPoolState::DiscreteBin { bins: exp_bins, .. },
                    ExtendedPoolState::DiscreteBin { bins: tgt_bins, .. },
                ) if exp_bins.len() != tgt_bins.len() => {
                    bin_len_changes = bin_len_changes.saturating_add(1);
                }
                (
                    ExtendedPoolState::NativeClmm(exp_clmm),
                    ExtendedPoolState::NativeClmm(tgt_clmm),
                ) if exp_clmm.ticks.len() != tgt_clmm.ticks.len() => {
                    clmm_len_changes = clmm_len_changes.saturating_add(1);
                }
                _ => {}
            }
        }
    }

    // Build O(T + P) in-place compaction plans (still strictly read-only!) whenever >= 2
    // length-changing deltas target a contiguous row-ordered bin or CLMM tick table.
    let bin_plan = if bin_len_changes >= 2
        && snapshot.discrete_bin.bins.bin_id.len() == snapshot.discrete_bin.bins.reserve_x.len()
        && snapshot.discrete_bin.bins.bin_id.len() == snapshot.discrete_bin.bins.reserve_y.len()
        && is_contiguous_extended_ranges(
            &snapshot.discrete_bin.bin_page_range,
            snapshot.discrete_bin.bins.bin_id.len(),
        ) {
        let mut ops = Vec::with_capacity(bin_len_changes);
        for (idx, delta) in deltas.iter().enumerate() {
            let next = delta.next.as_ref().unwrap_or(&delta.previous);
            let (expected, target) = if reverse {
                (next, &delta.previous)
            } else {
                (&delta.previous, next)
            };
            if expected != target
                && let (
                    ExtendedPoolState::DiscreteBin { bins: exp_bins, .. },
                    ExtendedPoolState::DiscreteBin { bins: tgt_bins, .. },
                ) = (expected, target)
                && exp_bins.len() != tgt_bins.len()
            {
                let loc = snapshot.csr.locator(delta.pool).ok_or_else(invalid_row)?;
                let row = usize::try_from(loc.row_index).map_err(|_| invalid_row())?;
                ops.push((row, idx, tgt_bins.len()));
            }
        }
        Some(prepare_extended_page_batch_plan(
            &snapshot.discrete_bin.bin_page_range,
            snapshot.discrete_bin.bins.bin_id.len(),
            ops,
        )?)
    } else {
        None
    };

    let clmm_plan = if clmm_len_changes >= 2
        && snapshot.uni_v3.ticks.tick_idx.len() == snapshot.uni_v3.ticks.liquidity_net.len()
        && snapshot.uni_v3.ticks.tick_idx.len() == snapshot.uni_v3.ticks.liquidity_gross.len()
        && is_contiguous_extended_ranges(
            &snapshot.uni_v3.tick_page_range,
            snapshot.uni_v3.ticks.tick_idx.len(),
        ) {
        let mut ops = Vec::with_capacity(clmm_len_changes);
        for (idx, delta) in deltas.iter().enumerate() {
            let next = delta.next.as_ref().unwrap_or(&delta.previous);
            let (expected, target) = if reverse {
                (next, &delta.previous)
            } else {
                (&delta.previous, next)
            };
            if expected != target
                && let (
                    ExtendedPoolState::NativeClmm(exp_clmm),
                    ExtendedPoolState::NativeClmm(tgt_clmm),
                ) = (expected, target)
                && exp_clmm.ticks.len() != tgt_clmm.ticks.len()
            {
                let loc = snapshot.csr.locator(delta.pool).ok_or_else(invalid_row)?;
                let row = usize::try_from(loc.row_index).map_err(|_| invalid_row())?;
                ops.push((row, idx, tgt_clmm.ticks.len()));
            }
        }
        Some(prepare_extended_page_batch_plan(
            &snapshot.uni_v3.tick_page_range,
            snapshot.uni_v3.ticks.tick_idx.len(),
            ops,
        )?)
    } else {
        None
    };

    // Phase 2: commit all validated mutations in-place.
    let used_bin_batch = bin_plan.is_some();
    if let Some(plan) = &bin_plan {
        commit_discrete_bin_batch_plan(&mut snapshot.discrete_bin, plan, deltas, direction);
    }
    let used_clmm_batch = clmm_plan.is_some();
    if let Some(plan) = &clmm_plan {
        commit_native_clmm_batch_plan(&mut snapshot.uni_v3, plan, deltas, direction);
    }

    for step in 0..len {
        let idx = if reverse {
            len.saturating_sub(1).saturating_sub(step)
        } else {
            step
        };
        let Some(delta) = deltas.get(idx) else {
            continue;
        };
        let next = delta.next.as_ref().unwrap_or(&delta.previous);
        let (expected, target, active_after) = if reverse {
            (next, &delta.previous, delta.active_before)
        } else {
            (&delta.previous, next, delta.active_after)
        };
        if expected != target {
            match (expected, target) {
                (
                    ExtendedPoolState::DiscreteBin { bins: exp_bins, .. },
                    ExtendedPoolState::DiscreteBin { bins: tgt_bins, .. },
                ) => {
                    let loc = snapshot.csr.locator(delta.pool).ok_or_else(invalid_row)?;
                    let row = usize::try_from(loc.row_index).map_err(|_| invalid_row())?;
                    target.write_discrete_bin_scalars(&mut snapshot.discrete_bin, row)?;
                    if exp_bins.len() == tgt_bins.len() {
                        if exp_bins != tgt_bins {
                            overwrite_discrete_bins_same_len(
                                &mut snapshot.discrete_bin,
                                row,
                                tgt_bins,
                            )?;
                        }
                    } else if !used_bin_batch {
                        replace_bins(&mut snapshot.discrete_bin, row, tgt_bins)?;
                    }
                }
                (
                    ExtendedPoolState::NativeClmm(exp_clmm),
                    ExtendedPoolState::NativeClmm(tgt_clmm),
                ) => {
                    let loc = snapshot.csr.locator(delta.pool).ok_or_else(invalid_row)?;
                    let row = usize::try_from(loc.row_index).map_err(|_| invalid_row())?;
                    tgt_clmm.write_scalars(&mut snapshot.uni_v3, row)?;
                    if exp_clmm.ticks.len() == tgt_clmm.ticks.len() {
                        if exp_clmm.ticks != tgt_clmm.ticks {
                            overwrite_clmm_ticks_same_len(
                                &mut snapshot.uni_v3,
                                row,
                                &tgt_clmm.ticks,
                            )?;
                        }
                    } else if !used_clmm_batch {
                        let std::ops::Range { start, end } = resize_page(
                            &mut snapshot.uni_v3.tick_page_range,
                            row,
                            tgt_clmm.ticks.len(),
                        )?;
                        drop(
                            snapshot
                                .uni_v3
                                .ticks
                                .tick_idx
                                .splice(start..end, tgt_clmm.ticks.iter().map(|t| t.0)),
                        );
                        drop(
                            snapshot
                                .uni_v3
                                .ticks
                                .liquidity_net
                                .splice(start..end, tgt_clmm.ticks.iter().map(|t| t.1)),
                        );
                        drop(
                            snapshot
                                .uni_v3
                                .ticks
                                .liquidity_gross
                                .splice(start..end, tgt_clmm.ticks.iter().map(|t| t.2)),
                        );
                    }
                }
                _ => {
                    target.write(snapshot, delta.pool)?;
                }
            }
        }
        if active_after {
            snapshot.bitmaps.active_pools.insert(delta.pool.0);
        } else {
            snapshot.bitmaps.active_pools.remove(delta.pool.0);
        }
    }
    Ok(())
}

impl ExtendedPoolDelta {
    pub(crate) fn apply_batch_forward(
        deltas: &[Self],
        snapshot: &mut PoolSnapshot,
    ) -> Result<(), IndexerError> {
        apply_extended_pool_deltas_batch(snapshot, deltas, ExtendedDeltaDirection::Forward)
    }

    pub(crate) fn apply_batch_reverse(
        deltas: &[Self],
        snapshot: &mut PoolSnapshot,
    ) -> Result<(), IndexerError> {
        apply_extended_pool_deltas_batch(snapshot, deltas, ExtendedDeltaDirection::Reverse)
    }
}

#[cfg(test)]
mod extended_refresh_batch_tests {
    use alloy_primitives::{Address, B256, U256};
    use hpm_pool_state::{
        AddressBytes, B256Bytes, BinFlavor, BinPageStore, ClmmSoA, DiscreteBinSoA, PoolBitmaps,
        PoolFlags, PoolGraphCsr, PoolId, PoolKindTag, PoolLocator, PoolSnapshot,
        PoolSnapshotHeader, RangeU32, TickPageStore, TickWordCoverage, U256Bytes, UniV2SoA,
    };

    use super::{ExtendedPoolDelta, ExtendedPoolState, NativeClmmState, previous_empty_columns};

    fn test_addr(id: u32) -> AddressBytes {
        let mut b = [0u8; 20];
        if let Some(tail) = b.get_mut(16..20) {
            tail.copy_from_slice(&id.to_be_bytes());
        }
        AddressBytes::from(Address::from(b))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "constructs a realistic multi-partition snapshot fixture for DiscreteBin, NativeClmm, and UniV2"
    )]
    fn build_mixed_snapshot(
        bin_rows: &[&[(i32, u128, u128)]],
        clmm_rows: &[&[(i32, i128, u128)]],
        v2_count: usize,
    ) -> PoolSnapshot {
        let total_pools = bin_rows.len() + clmm_rows.len() + v2_count;
        let mut locators = Vec::with_capacity(total_pools);
        let mut bitmaps = PoolBitmaps::default();

        // DiscreteBin pools: PoolId(0..bin_rows.len())
        let mut bin_ids = Vec::with_capacity(bin_rows.len());
        let mut bin_addrs = Vec::with_capacity(bin_rows.len());
        let mut bin_ranges = Vec::with_capacity(bin_rows.len());
        let mut bin_store = BinPageStore::default();
        let mut cursor = 0u32;
        for (row, entries) in bin_rows.iter().enumerate() {
            let pid = PoolId(u32::try_from(locators.len()).unwrap_or(0));
            bin_ids.push(pid);
            bin_addrs.push(test_addr(pid.0));
            bitmaps.active_pools.insert(pid.0);
            locators.push(PoolLocator {
                protocol_tag: PoolKindTag::DiscreteBin,
                flags: PoolFlags::new(PoolFlags::VERIFIED_CODEHASH),
                row_index: u32::try_from(row).unwrap_or(0),
            });
            let len = u32::try_from(entries.len()).unwrap_or(0);
            bin_ranges.push(RangeU32 { start: cursor, len });
            cursor = cursor.saturating_add(len);
            for &(id, x, y) in *entries {
                bin_store.bin_id.push(id);
                bin_store.reserve_x.push(x);
                bin_store.reserve_y.push(y);
            }
        }

        // NativeClmm (UniV3) pools
        let mut clmm_ids = Vec::with_capacity(clmm_rows.len());
        let mut clmm_addrs = Vec::with_capacity(clmm_rows.len());
        let mut clmm_ranges = Vec::with_capacity(clmm_rows.len());
        let mut tick_store = TickPageStore::default();
        let mut tcursor = 0u32;
        for (row, entries) in clmm_rows.iter().enumerate() {
            let pid = PoolId(u32::try_from(locators.len()).unwrap_or(0));
            clmm_ids.push(pid);
            clmm_addrs.push(test_addr(pid.0));
            bitmaps.active_pools.insert(pid.0);
            locators.push(PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags: PoolFlags::new(PoolFlags::VERIFIED_CODEHASH),
                row_index: u32::try_from(row).unwrap_or(0),
            });
            let len = u32::try_from(entries.len()).unwrap_or(0);
            clmm_ranges.push(RangeU32 {
                start: tcursor,
                len,
            });
            tcursor = tcursor.saturating_add(len);
            for &(t, n, g) in *entries {
                tick_store.tick_idx.push(t);
                tick_store.liquidity_net.push(n);
                tick_store.liquidity_gross.push(g);
            }
        }

        // Non-extended UniV2 pools
        let mut v2_ids = Vec::with_capacity(v2_count);
        let mut v2_addrs = Vec::with_capacity(v2_count);
        for row in 0..v2_count {
            let pid = PoolId(u32::try_from(locators.len()).unwrap_or(0));
            v2_ids.push(pid);
            v2_addrs.push(test_addr(pid.0));
            bitmaps.active_pools.insert(pid.0);
            locators.push(PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags: PoolFlags::new(PoolFlags::VERIFIED_CODEHASH),
                row_index: u32::try_from(row).unwrap_or(0),
            });
        }

        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: 8453,
                block_number: 500,
                block_hash: B256Bytes::from(B256::ZERO),
                parent_hash: B256Bytes::from(B256::ZERO),
                state_root: B256Bytes::from(B256::ZERO),
                timestamp: 1_750_000_000,
            },
            Vec::new(),
            PoolGraphCsr {
                num_tokens: 0,
                num_pools: u32::try_from(total_pools).unwrap_or(0),
                token_offsets: vec![0],
                token_pool_indices: Vec::new(),
                pool_offsets: vec![0; total_pools + 1],
                pool_token_indices: Vec::new(),
                pool_locator: locators,
            },
            bitmaps,
        );
        snap.discrete_bin = DiscreteBinSoA {
            pool_ids: bin_ids,
            addresses: bin_addrs,
            pool_key_id: vec![B256Bytes::from(B256::ZERO); bin_rows.len()],
            flavor: vec![BinFlavor::LiquidityBook; bin_rows.len()],
            active_id: vec![8_388_608; bin_rows.len()],
            bin_step: vec![10; bin_rows.len()],
            base_factor: vec![5000; bin_rows.len()],
            var_fee_ctl: vec![0; bin_rows.len()],
            vol_accum: vec![0; bin_rows.len()],
            fee_a_in_ppm: vec![1000; bin_rows.len()],
            fee_b_in_ppm: vec![1000; bin_rows.len()],
            bin_page_range: bin_ranges,
            bins: bin_store,
            ..DiscreteBinSoA::default()
        };
        snap.uni_v3 = ClmmSoA {
            pool_ids: clmm_ids,
            addresses: clmm_addrs,
            sqrt_price_x96: vec![U256Bytes::from(U256::from(1u128 << 96)); clmm_rows.len()],
            tick: vec![0; clmm_rows.len()],
            liquidity: vec![1_000_000; clmm_rows.len()],
            fee_ppm: vec![500; clmm_rows.len()],
            tick_spacing: vec![60; clmm_rows.len()],
            hydrated_word_bounds: vec![TickWordCoverage::default(); clmm_rows.len()],
            tick_page_range: clmm_ranges,
            ticks: tick_store,
            ..ClmmSoA::default()
        };
        snap.uni_v2 = UniV2SoA {
            pool_ids: v2_ids,
            addresses: v2_addrs,
            reserve0: vec![1_000_000; v2_count],
            reserve1: vec![2_000_000; v2_count],
            fee_bps: vec![30; v2_count],
            ..UniV2SoA::default()
        };
        snap
    }

    #[derive(Clone, Copy)]
    enum ActiveAfter {
        Active,
        Inactive,
    }

    fn mk_bin_delta(
        snap: &PoolSnapshot,
        pool: PoolId,
        new_active_id: i32,
        new_bins: Vec<(i32, u128, u128)>,
        eligibility: ActiveAfter,
    ) -> ExtendedPoolDelta {
        let previous = ExtendedPoolState::read(snap, pool).expect("read discrete bin");
        let next = match &previous {
            ExtendedPoolState::DiscreteBin {
                bin_step,
                base_factor,
                var_fee_ctl,
                vol_accum,
                fee_a_in_ppm,
                fee_b_in_ppm,
                protocol_fees,
                protocol_share_bps,
                id_reference,
                volatility_reference,
                max_volatility_accumulator,
                filter_period,
                decay_period,
                reduction_factor,
                time_of_last_update,
                ..
            } => Some(ExtendedPoolState::DiscreteBin {
                active_id: new_active_id,
                bin_step: *bin_step,
                base_factor: *base_factor,
                var_fee_ctl: *var_fee_ctl,
                vol_accum: vol_accum.saturating_add(7),
                fee_a_in_ppm: *fee_a_in_ppm,
                fee_b_in_ppm: *fee_b_in_ppm,
                protocol_fees: *protocol_fees,
                protocol_share_bps: *protocol_share_bps,
                id_reference: *id_reference,
                volatility_reference: *volatility_reference,
                max_volatility_accumulator: *max_volatility_accumulator,
                filter_period: *filter_period,
                decay_period: *decay_period,
                reduction_factor: *reduction_factor,
                time_of_last_update: *time_of_last_update,
                bins: new_bins,
            }),
            _ => None,
        }
        .expect("expected DiscreteBin");
        let active_before = snap.bitmaps.active_pools.contains(pool.0);
        ExtendedPoolDelta {
            pool,
            previous,
            next: Some(next),
            active_before,
            active_after: matches!(eligibility, ActiveAfter::Active),
            empty_optional_columns_before: previous_empty_columns(snap),
        }
    }

    fn mk_clmm_delta(
        snap: &PoolSnapshot,
        pool: PoolId,
        new_tick: i32,
        new_ticks: Vec<(i32, i128, u128)>,
        eligibility: ActiveAfter,
    ) -> ExtendedPoolDelta {
        let previous = ExtendedPoolState::read(snap, pool).expect("read clmm");
        let next = match &previous {
            ExtendedPoolState::NativeClmm(st) => {
                Some(ExtendedPoolState::NativeClmm(NativeClmmState {
                    sqrt_price: st.sqrt_price,
                    tick: new_tick,
                    liquidity: st.liquidity.saturating_add(13),
                    ambient_liq: st.ambient_liq,
                    fee_ppm: st.fee_ppm,
                    fee_otz_ppm: st.fee_otz_ppm,
                    protocol_fees: st.protocol_fees,
                    protocol_take: st.protocol_take,
                    tick_spacing: st.tick_spacing,
                    coverage: st.coverage,
                    ticks: new_ticks,
                }))
            }
            _ => None,
        }
        .expect("expected NativeClmm");
        let active_before = snap.bitmaps.active_pools.contains(pool.0);
        ExtendedPoolDelta {
            pool,
            previous,
            next: Some(next),
            active_before,
            active_after: matches!(eligibility, ActiveAfter::Active),
            empty_optional_columns_before: previous_empty_columns(snap),
        }
    }

    fn mk_v2_delta(snap: &PoolSnapshot, pool: PoolId, r0: u128, r1: u128) -> ExtendedPoolDelta {
        let previous = ExtendedPoolState::read(snap, pool).expect("read v2");
        let active = snap.bitmaps.active_pools.contains(pool.0);
        ExtendedPoolDelta {
            pool,
            previous,
            next: Some(ExtendedPoolState::NativeV2 {
                reserves: [r0, r1],
                fees: [3000, 3000],
                fee_bps: 30,
            }),
            active_before: active,
            active_after: active,
            empty_optional_columns_before: previous_empty_columns(snap),
        }
    }

    fn assert_batch_vs_seq_parity(base: &PoolSnapshot, deltas: &[ExtendedPoolDelta], label: &str) {
        let mut batched = base.clone();
        let mut sequential = base.clone();
        assert!(
            ExtendedPoolDelta::apply_batch_forward(deltas, &mut batched).is_ok(),
            "{label}: batch forward must succeed"
        );
        for d in deltas {
            assert!(
                d.apply(&mut sequential, false).is_ok(),
                "{label}: sequential forward must succeed"
            );
        }
        assert_eq!(
            batched.to_rkyv_bytes().expect("batched rkyv").as_slice(),
            sequential
                .to_rkyv_bytes()
                .expect("sequential rkyv")
                .as_slice(),
            "{label}: forward full rkyv parity"
        );

        assert!(
            ExtendedPoolDelta::apply_batch_reverse(deltas, &mut batched).is_ok(),
            "{label}: batch reverse must succeed"
        );
        if let Some(first) = deltas.first() {
            first.restore_optional_columns(&mut batched);
        }
        for d in deltas.iter().rev() {
            assert!(
                d.apply(&mut sequential, true).is_ok(),
                "{label}: sequential reverse must succeed"
            );
        }
        if let Some(first) = deltas.first() {
            first.restore_optional_columns(&mut sequential);
        }
        assert_eq!(
            batched
                .to_rkyv_bytes()
                .expect("batched rev rkyv")
                .as_slice(),
            base.to_rkyv_bytes().expect("base rkyv").as_slice(),
            "{label}: reverse roundtrip must restore exact base snapshot"
        );
        assert_eq!(
            batched
                .to_rkyv_bytes()
                .expect("batched rev rkyv")
                .as_slice(),
            sequential.to_rkyv_bytes().expect("seq rev rkyv").as_slice(),
            "{label}: reverse parity vs sequential"
        );
    }

    #[test]
    fn mixed_grow_shrink_zero_shift_all_three_totals_for_discrete_bin() {
        let bin_rows: [&[(i32, u128, u128)]; 7] = [
            &[(10, 1, 2), (11, 3, 4), (12, 5, 6)],
            &[(20, 7, 8), (21, 9, 10)],
            &[(30, 11, 12), (31, 13, 14)],
            &[(40, 15, 16), (41, 17, 18), (42, 19, 20)],
            &[(50, 21, 22), (51, 23, 24)],
            &[(60, 25, 26)],
            &[(70, 27, 28), (71, 29, 30)],
        ];
        let base = build_mixed_snapshot(&bin_rows, &[], 0);
        let act = ActiveAfter::Active;
        let inact = ActiveAfter::Inactive;

        let bin_equal = vec![
            mk_bin_delta(&base, PoolId(0), 10, vec![(10, 9, 9)], act),
            mk_bin_delta(
                &base,
                PoolId(2),
                30,
                vec![(30, 1, 1), (31, 2, 2), (32, 3, 3), (33, 4, 4)],
                act,
            ),
            mk_bin_delta(
                &base,
                PoolId(4),
                50,
                vec![(50, 5, 5), (51, 6, 6), (52, 7, 7)],
                act,
            ),
            mk_bin_delta(&base, PoolId(6), 70, vec![(70, 8, 8)], act),
        ];
        let bin_grow = vec![
            mk_bin_delta(&base, PoolId(0), 10, vec![(10, 1, 1)], act),
            mk_bin_delta(
                &base,
                PoolId(2),
                30,
                vec![(30, 1, 1), (31, 2, 2), (32, 3, 3), (33, 4, 4), (34, 5, 5)],
                act,
            ),
            mk_bin_delta(
                &base,
                PoolId(4),
                50,
                vec![(50, 5, 5), (51, 6, 6), (52, 7, 7), (53, 8, 8)],
                act,
            ),
        ];
        let bin_shrink = vec![
            mk_bin_delta(
                &base,
                PoolId(0),
                10,
                vec![(10, 1, 1), (11, 2, 2), (12, 3, 3), (13, 4, 4)],
                act,
            ),
            mk_bin_delta(&base, PoolId(2), 30, vec![], inact),
            mk_bin_delta(&base, PoolId(4), 50, vec![], inact),
        ];
        assert_batch_vs_seq_parity(&base, &bin_equal, "bin_equal");
        assert_batch_vs_seq_parity(&base, &bin_grow, "bin_grow");
        assert_batch_vs_seq_parity(&base, &bin_shrink, "bin_shrink");
    }

    #[test]
    fn mixed_grow_shrink_zero_shift_all_three_totals_for_native_clmm() {
        let clmm_rows: [&[(i32, i128, u128)]; 7] = [
            &[(0, 10, 10), (60, 20, 20), (120, 30, 30)],
            &[(10, 100, 100), (20, 200, 200)],
            &[(0, 1, 1), (60, 2, 2)],
            &[(5, 50, 50), (15, 60, 60), (25, 70, 70)],
            &[(0, 7, 7), (60, 8, 8)],
            &[(100, 90, 90)],
            &[(0, 3, 3), (60, 4, 4)],
        ];
        let base = build_mixed_snapshot(&[], &clmm_rows, 0);
        let act = ActiveAfter::Active;
        let inact = ActiveAfter::Inactive;

        let clmm_equal = vec![
            mk_clmm_delta(&base, PoolId(0), 60, vec![(0, 10, 10)], act),
            mk_clmm_delta(
                &base,
                PoolId(2),
                60,
                vec![(0, 1, 1), (60, 2, 2), (120, 3, 3), (180, 4, 4)],
                act,
            ),
            mk_clmm_delta(
                &base,
                PoolId(4),
                60,
                vec![(0, 7, 7), (60, 8, 8), (120, 9, 9)],
                act,
            ),
            mk_clmm_delta(&base, PoolId(6), 60, vec![(0, 3, 3)], act),
        ];
        let clmm_grow = vec![
            mk_clmm_delta(&base, PoolId(0), 60, vec![(0, 11, 11)], act),
            mk_clmm_delta(
                &base,
                PoolId(2),
                60,
                vec![(0, 1, 1), (60, 2, 2), (120, 3, 3), (180, 4, 4), (240, 5, 5)],
                act,
            ),
            mk_clmm_delta(
                &base,
                PoolId(4),
                60,
                vec![(0, 7, 7), (60, 8, 8), (120, 9, 9), (180, 10, 10)],
                act,
            ),
        ];
        let clmm_shrink = vec![
            mk_clmm_delta(
                &base,
                PoolId(0),
                60,
                vec![(0, 10, 10), (60, 20, 20), (120, 30, 30), (180, 40, 40)],
                act,
            ),
            mk_clmm_delta(&base, PoolId(2), 60, vec![], inact),
            mk_clmm_delta(&base, PoolId(4), 60, vec![], inact),
        ];
        assert_batch_vs_seq_parity(&base, &clmm_equal, "clmm_equal");
        assert_batch_vs_seq_parity(&base, &clmm_grow, "clmm_grow");
        assert_batch_vs_seq_parity(&base, &clmm_shrink, "clmm_shrink");
    }

    #[test]
    fn same_len_and_mixed_bin_clmm_non_extended_batch_parity() {
        let base = build_mixed_snapshot(
            &[
                &[(10, 1, 2), (11, 3, 4)],
                &[(20, 5, 6), (21, 7, 8)],
                &[(30, 9, 10)],
            ],
            &[&[(0, 10, 10), (60, 20, 20)], &[(0, 30, 30)]],
            2,
        );
        let act = ActiveAfter::Active;
        let same_len_deltas = vec![
            mk_bin_delta(&base, PoolId(0), 11, vec![(10, 11, 12), (11, 13, 14)], act),
            mk_bin_delta(&base, PoolId(1), 21, vec![(20, 15, 16), (21, 17, 18)], act),
            mk_clmm_delta(
                &base,
                PoolId(3),
                60,
                vec![(0, 100, 100), (60, 200, 200)],
                act,
            ),
        ];
        assert_batch_vs_seq_parity(&base, &same_len_deltas, "same_len");

        let mixed_deltas = vec![
            mk_bin_delta(&base, PoolId(0), 11, vec![(10, 99, 99)], act),
            mk_v2_delta(&base, PoolId(5), 5_555_555, 6_666_666),
            mk_clmm_delta(
                &base,
                PoolId(3),
                60,
                vec![(0, 10, 10), (60, 20, 20), (120, 30, 30)],
                act,
            ),
            mk_bin_delta(&base, PoolId(1), 21, vec![(20, 50, 60), (21, 70, 80)], act),
            mk_bin_delta(
                &base,
                PoolId(2),
                31,
                vec![(30, 1, 2), (31, 3, 4), (32, 5, 6)],
                act,
            ),
            mk_clmm_delta(&base, PoolId(4), 120, vec![], ActiveAfter::Inactive),
            mk_v2_delta(&base, PoolId(6), 7_777_777, 8_888_888),
        ];
        assert_batch_vs_seq_parity(&base, &mixed_deltas, "mixed_variants");
    }

    #[test]
    fn duplicate_pool_id_chained_deltas_and_atomicity() {
        let base = build_mixed_snapshot(
            &[&[(10, 1, 2), (11, 3, 4)], &[(20, 5, 6)]],
            &[&[(0, 10, 10)]],
            0,
        );
        let act = ActiveAfter::Active;
        let d1 = mk_bin_delta(
            &base,
            PoolId(0),
            11,
            vec![(10, 10, 20), (11, 30, 40), (12, 50, 60)],
            act,
        );
        let mut mid = base.clone();
        assert!(d1.apply(&mut mid, false).is_ok(), "d1 apply");
        let d2 = mk_bin_delta(&mid, PoolId(0), 12, vec![(12, 500, 600)], act);
        let d_other = mk_bin_delta(&base, PoolId(1), 21, vec![(20, 9, 9), (21, 8, 8)], act);

        let chained = vec![d1.clone(), d_other.clone(), d2];
        assert_batch_vs_seq_parity(&base, &chained, "duplicate_pool_id_chained");

        let bad_d2 = mk_bin_delta(&base, PoolId(0), 99, vec![(99, 1, 1)], act);
        let bad_chain = vec![d1, d_other, bad_d2];
        let mut snap = base.clone();
        let err = ExtendedPoolDelta::apply_batch_forward(&bad_chain, &mut snap);
        assert!(err.is_err(), "broken A->B / A->X chain must error");
        assert_eq!(
            snap.to_rkyv_bytes().expect("snap rkyv").as_slice(),
            base.to_rkyv_bytes().expect("base rkyv").as_slice(),
            "duplicate-PoolId mid-batch error must leave snapshot completely untouched"
        );
    }

    #[test]
    fn mid_batch_mismatch_is_strictly_atomic_with_exact_error_parity() {
        let base = build_mixed_snapshot(
            &[&[(10, 1, 2), (11, 3, 4)], &[(20, 5, 6)], &[(30, 7, 8)]],
            &[&[(0, 10, 10)]],
            1,
        );
        let act = ActiveAfter::Active;
        let d0 = mk_bin_delta(
            &base,
            PoolId(0),
            11,
            vec![(10, 1, 1), (11, 2, 2), (12, 3, 3)],
            act,
        );
        let d1 = mk_bin_delta(&base, PoolId(1), 21, vec![(20, 9, 9), (21, 8, 8)], act);
        let mut bad_d2 = mk_bin_delta(&base, PoolId(2), 31, vec![(30, 4, 4)], act);
        bad_d2.active_before = false;

        let deltas = vec![d0, d1, bad_d2];
        let mut batched = base.clone();
        let batch_err = ExtendedPoolDelta::apply_batch_forward(&deltas, &mut batched);

        let mut seq = base.clone();
        let mut seq_err = Ok(());
        for d in &deltas {
            if let Err(e) = d.apply(&mut seq, false) {
                seq_err = Err(e);
                break;
            }
        }
        assert!(batch_err.is_err(), "mid-batch mismatch must fail");
        assert_eq!(
            batch_err.err().map(|e| e.to_string()),
            seq_err.err().map(|e| e.to_string()),
            "exact error message parity on mismatch"
        );
        assert_eq!(
            batched.to_rkyv_bytes().expect("batched rkyv").as_slice(),
            base.to_rkyv_bytes().expect("base rkyv").as_slice(),
            "snapshot must be completely untouched on mid-batch mismatch"
        );
    }

    #[test]
    fn non_contiguous_page_range_fallback_matches_sequential() {
        let mut base = build_mixed_snapshot(
            &[&[(10, 1, 2)], &[(20, 3, 4), (21, 5, 6)]],
            &[&[(0, 10, 10)], &[(0, 20, 20), (60, 30, 30)]],
            0,
        );
        base.discrete_bin.bin_page_range =
            vec![RangeU32 { start: 1, len: 2 }, RangeU32 { start: 0, len: 1 }];
        base.uni_v3.tick_page_range =
            vec![RangeU32 { start: 1, len: 2 }, RangeU32 { start: 0, len: 1 }];
        let act = ActiveAfter::Active;
        let deltas = vec![
            mk_bin_delta(
                &base,
                PoolId(0),
                21,
                vec![(20, 9, 9), (21, 8, 8), (22, 7, 7)],
                act,
            ),
            mk_bin_delta(&base, PoolId(1), 11, vec![(10, 5, 5), (11, 6, 6)], act),
            mk_clmm_delta(&base, PoolId(2), 60, vec![(0, 1, 1)], act),
            mk_clmm_delta(&base, PoolId(3), 60, vec![(0, 2, 2), (60, 3, 3)], act),
        ];
        assert_batch_vs_seq_parity(&base, &deltas, "non_contiguous_fallback");
    }

    #[test]
    fn chained_multi_block_aba_optional_columns_and_same_net_len_parity() {
        let mut base = build_mixed_snapshot(
            &[
                &[(10, 1, 2), (11, 3, 4)],
                &[(20, 5, 6), (21, 7, 8)],
                &[(30, 9, 10)],
            ],
            &[&[(0, 10, 10), (60, 20, 20)], &[(0, 30, 30)]],
            1,
        );
        // Ensure optional columns start empty so A -> B -> A materialization parity is exercised.
        base.discrete_bin.id_reference.clear();
        base.uni_v3.fee_otz_ppm.clear();
        base.uni_v3.ambient_liq.clear();

        let mut sim = base.clone();
        let act = ActiveAfter::Active;
        let inact = ActiveAfter::Inactive;

        // Step 1: Pool 0 grows 2 -> 4 and sets optional `id_reference = 42`.
        let mut d0_1 = mk_bin_delta(
            &sim,
            PoolId(0),
            11,
            vec![(10, 11, 12), (11, 13, 14), (12, 15, 16), (13, 17, 18)],
            inact,
        );
        if let Some(ExtendedPoolState::DiscreteBin { id_reference, .. }) = d0_1.next.as_mut() {
            *id_reference = 42;
        }
        assert!(d0_1.apply(&mut sim, false).is_ok());

        // Pool 1 grows 2 -> 3.
        let d1_1 = mk_bin_delta(
            &sim,
            PoolId(1),
            21,
            vec![(20, 50, 60), (21, 70, 80), (22, 90, 100)],
            act,
        );
        assert!(d1_1.apply(&mut sim, false).is_ok());

        // CLMM Pool 3 grows 2 -> 3.
        let d3_1 = mk_clmm_delta(
            &sim,
            PoolId(3),
            60,
            vec![(0, 11, 11), (60, 22, 22), (120, 33, 33)],
            act,
        );
        assert!(d3_1.apply(&mut sim, false).is_ok());

        // CLMM Pool 4 grows 1 -> 2.
        let d4_1 = mk_clmm_delta(&sim, PoolId(4), 60, vec![(0, 40, 40), (60, 50, 50)], act);
        assert!(d4_1.apply(&mut sim, false).is_ok());

        // NativeV2 Pool 5 updates twice.
        let d5_1 = mk_v2_delta(&sim, PoolId(5), 111, 222);
        assert!(d5_1.apply(&mut sim, false).is_ok());

        // Step 2: Pool 0 returns to 2 bins (initial_page_len == final_len!) and `id_reference = 0`
        // (A -> B -> A optional column materialization!) and toggles back to Active.
        let mut d0_2 = mk_bin_delta(
            &sim,
            PoolId(0),
            12,
            vec![(10, 99, 100), (11, 101, 102)],
            act,
        );
        if let Some(ExtendedPoolState::DiscreteBin { id_reference, .. }) = d0_2.next.as_mut() {
            *id_reference = 0;
        }
        assert!(d0_2.apply(&mut sim, false).is_ok());

        // Pool 1 shrinks 3 -> 1 (net length change vs initial 2).
        let d1_2 = mk_bin_delta(&sim, PoolId(1), 22, vec![(22, 555, 666)], act);
        assert!(d1_2.apply(&mut sim, false).is_ok());

        // Pool 2 grows 1 -> 3 so >= 2 unique bin pools change net length (triggers two-sweep plan).
        let d2_1 = mk_bin_delta(
            &sim,
            PoolId(2),
            31,
            vec![(30, 1, 2), (31, 3, 4), (32, 5, 6)],
            act,
        );
        assert!(d2_1.apply(&mut sim, false).is_ok());

        // CLMM Pool 3 shrinks 3 -> 1; Pool 4 grows 2 -> 3 (triggers CLMM two-sweep plan).
        let d3_2 = mk_clmm_delta(&sim, PoolId(3), 120, vec![(120, 77, 77)], act);
        assert!(d3_2.apply(&mut sim, false).is_ok());
        let d4_2 = mk_clmm_delta(
            &sim,
            PoolId(4),
            120,
            vec![(0, 41, 41), (60, 51, 51), (120, 61, 61)],
            act,
        );
        assert!(d4_2.apply(&mut sim, false).is_ok());

        let d5_2 = mk_v2_delta(&sim, PoolId(5), 333, 444);
        assert!(d5_2.apply(&mut sim, false).is_ok());

        let chained = vec![
            d0_1, d1_1, d3_1, d4_1, d5_1, d0_2, d1_2, d2_1, d3_2, d4_2, d5_2,
        ];
        assert_batch_vs_seq_parity(&base, &chained, "chained_multi_block_aba");
    }

    #[test]
    fn chained_mid_batch_broken_link_is_strictly_atomic_with_exact_error_parity() {
        let mut base = build_mixed_snapshot(
            &[&[(10, 1, 2), (11, 3, 4)], &[(20, 5, 6)]],
            &[&[(0, 10, 10)]],
            0,
        );
        base.discrete_bin.id_reference.clear();

        let mut sim = base.clone();
        let act = ActiveAfter::Active;
        let mut d0_1 = mk_bin_delta(
            &sim,
            PoolId(0),
            11,
            vec![(10, 10, 20), (11, 30, 40), (12, 50, 60)],
            act,
        );
        if let Some(ExtendedPoolState::DiscreteBin { id_reference, .. }) = d0_1.next.as_mut() {
            *id_reference = 77;
        }
        assert!(d0_1.apply(&mut sim, false).is_ok());
        let d1_1 = mk_bin_delta(&sim, PoolId(1), 21, vec![(20, 9, 9), (21, 8, 8)], act);
        assert!(d1_1.apply(&mut sim, false).is_ok());

        // Broken second link for Pool 0: active_before disagrees with d0_1.active_after.
        let mut bad_d0_2 = mk_bin_delta(&sim, PoolId(0), 12, vec![(12, 99, 99)], act);
        bad_d0_2.active_before = false;

        let bad_chain = vec![d0_1, d1_1, bad_d0_2];
        let mut batched = base.clone();
        let batch_err = ExtendedPoolDelta::apply_batch_forward(&bad_chain, &mut batched);

        let mut seq = base.clone();
        let mut seq_err = Ok(());
        for d in &bad_chain {
            if let Err(err) = d.apply(&mut seq, false) {
                seq_err = Err(err);
                break;
            }
        }
        assert!(batch_err.is_err(), "broken chained eligibility must error");
        assert_eq!(
            batch_err.err().map(|e| e.to_string()),
            seq_err.err().map(|e| e.to_string()),
            "exact error message parity on broken chained link"
        );
        assert_eq!(batched.discrete_bin.id_reference.len(), 0);
        assert_eq!(
            batched.state_revision(),
            base.state_revision(),
            "failed chained batch must not bump state_revision"
        );
        assert_eq!(
            batched.to_rkyv_bytes().expect("batched rkyv").as_slice(),
            base.to_rkyv_bytes().expect("base rkyv").as_slice(),
            "failed chained batch must leave snapshot byte-for-byte untouched"
        );
    }

    #[test]
    fn empty_and_single_delta_batch_parity() {
        let base = build_mixed_snapshot(
            &[&[(10, 1, 2), (11, 3, 4)]],
            &[&[(0, 10, 10), (60, 20, 20)]],
            1,
        );
        // Empty batch must be a strict no-op (including state_revision).
        let mut empty_snap = base.clone();
        assert!(ExtendedPoolDelta::apply_batch_forward(&[], &mut empty_snap).is_ok());
        assert!(ExtendedPoolDelta::apply_batch_reverse(&[], &mut empty_snap).is_ok());
        assert_eq!(empty_snap.state_revision(), base.state_revision());
        assert_eq!(
            empty_snap.to_rkyv_bytes().expect("empty rkyv").as_slice(),
            base.to_rkyv_bytes().expect("base rkyv").as_slice(),
        );

        // Single-delta batches across DiscreteBin, NativeClmm, and UniV2.
        let act = ActiveAfter::Active;
        let single_bin = vec![mk_bin_delta(
            &base,
            PoolId(0),
            12,
            vec![(10, 9, 9), (11, 8, 8), (12, 7, 7)],
            act,
        )];
        assert_batch_vs_seq_parity(&base, &single_bin, "single_bin");

        let single_clmm = vec![mk_clmm_delta(
            &base,
            PoolId(1),
            120,
            vec![(120, 44, 44)],
            ActiveAfter::Inactive,
        )];
        assert_batch_vs_seq_parity(&base, &single_clmm, "single_clmm");

        let single_v2 = vec![mk_v2_delta(&base, PoolId(2), 777, 888)];
        assert_batch_vs_seq_parity(&base, &single_v2, "single_v2");
    }

    #[test]
    fn chained_consecutive_grow_shrink_grow_and_native_clmm_optional_normalization() {
        let mut base = build_mixed_snapshot(
            &[&[(10, 1, 2), (11, 3, 4)], &[(20, 5, 6), (21, 7, 8)]],
            &[&[(0, 10, 10), (60, 20, 20)], &[(0, 30, 30), (60, 40, 40)]],
            0,
        );
        // Empty optional columns for NativeClmm fee_otz_ppm and ambient_liq.
        base.uni_v3.fee_otz_ppm.clear();
        base.uni_v3.ambient_liq.clear();
        base.uni_v3.protocol_fee_01_ppm.clear();
        base.discrete_bin.id_reference.clear();

        let mut sim = base.clone();
        let act = ActiveAfter::Active;

        // Same DiscreteBin PoolId(0): consecutive grow (2->5) -> shrink (5->1) -> grow (1->4)
        // plus A -> B -> A optional id_reference materialization.
        let mut b0_1 = mk_bin_delta(
            &sim,
            PoolId(0),
            11,
            vec![(10, 1, 1), (11, 2, 2), (12, 3, 3), (13, 4, 4), (14, 5, 5)],
            act,
        );
        if let Some(ExtendedPoolState::DiscreteBin { id_reference, .. }) = b0_1.next.as_mut() {
            *id_reference = 99;
        }
        assert!(b0_1.apply(&mut sim, false).is_ok());

        let mut b0_2 = mk_bin_delta(&sim, PoolId(0), 12, vec![(12, 50, 60)], act);
        if let Some(ExtendedPoolState::DiscreteBin { id_reference, .. }) = b0_2.next.as_mut() {
            *id_reference = 0;
        }
        assert!(b0_2.apply(&mut sim, false).is_ok());

        let b0_3 = mk_bin_delta(
            &sim,
            PoolId(0),
            13,
            vec![(10, 7, 8), (11, 9, 10), (12, 11, 12), (13, 13, 14)],
            act,
        );
        assert!(b0_3.apply(&mut sim, false).is_ok());

        // Second bin pool changes length too so >= 2 unique pools trigger two-sweep plan.
        let b1_1 = mk_bin_delta(&sim, PoolId(1), 21, vec![(20, 88, 99)], act);
        assert!(b1_1.apply(&mut sim, false).is_ok());

        // NativeClmm PoolId(2): grow (2->4) -> shrink (4->1) -> grow (1->3), with empty
        // `fee_otz_ppm` and `ambient_liq` columns and a step setting non-default values on `next`
        // (which `write_scalars` drops when the column is empty, so step 2 reads normalized values!).
        let mut c2_1 = mk_clmm_delta(
            &sim,
            PoolId(2),
            60,
            vec![(0, 1, 1), (60, 2, 2), (120, 3, 3), (180, 4, 4)],
            act,
        );
        if let Some(ExtendedPoolState::NativeClmm(st)) = c2_1.next.as_mut() {
            st.fee_ppm = 3000;
            st.fee_otz_ppm = 9999; // dropped because `fee_otz_ppm` column is empty!
            st.ambient_liq = 12345; // dropped because `ambient_liq` column is empty!
            st.protocol_fees = [50, 0]; // materializes `protocol_fee_01_ppm`!
        }
        assert!(c2_1.apply(&mut sim, false).is_ok());

        // Step 2 reads back normalized `fee_otz_ppm == 3000` and `ambient_liq == 0` from `sim`!
        let mut c2_2 = mk_clmm_delta(&sim, PoolId(2), 120, vec![(120, 77, 77)], act);
        if let Some(ExtendedPoolState::NativeClmm(st)) = c2_2.next.as_mut() {
            st.protocol_fees = [0, 0]; // A -> B -> A optional column materialization!
        }
        assert!(c2_2.apply(&mut sim, false).is_ok());

        let c2_3 = mk_clmm_delta(
            &sim,
            PoolId(2),
            180,
            vec![(0, 5, 5), (60, 6, 6), (120, 7, 7)],
            act,
        );
        assert!(c2_3.apply(&mut sim, false).is_ok());

        // Second CLMM pool changes length so CLMM two-sweep plan also engages.
        let c3_1 = mk_clmm_delta(&sim, PoolId(3), 60, vec![(60, 55, 55)], act);
        assert!(c3_1.apply(&mut sim, false).is_ok());

        let deltas = vec![b0_1, b0_2, b0_3, b1_1, c2_1, c2_2, c2_3, c3_1];
        // Note: forward parity holds even when step 1 had dropped `fee_otz_ppm`/`ambient_liq`;
        // reverse requires valid reverse chain (where `next` matches post-write state), so test
        // forward parity vs sequential directly here!
        let mut batched = base.clone();
        let mut sequential = base.clone();
        assert!(ExtendedPoolDelta::apply_batch_forward(&deltas, &mut batched).is_ok());
        for d in &deltas {
            assert!(d.apply(&mut sequential, false).is_ok());
        }
        assert_eq!(
            batched.to_rkyv_bytes().expect("batched rkyv").as_slice(),
            sequential
                .to_rkyv_bytes()
                .expect("sequential rkyv")
                .as_slice(),
            "forward parity with grow->shrink->grow and NativeClmm optional normalization"
        );
        assert!(
            batched.state_revision() > base.state_revision(),
            "chained batch must advance state_revision"
        );
    }

    #[test]
    fn chained_populated_clmm_optional_columns_and_non_contiguous_parity() {
        let mut pop_base = build_mixed_snapshot(
            &[&[(10, 1, 2), (11, 3, 4)], &[(20, 5, 6), (21, 7, 8)]],
            &[&[(0, 10, 10), (60, 20, 20)], &[(0, 30, 30), (60, 40, 40)]],
            0,
        );
        let act = ActiveAfter::Active;
        pop_base.uni_v3.fee_otz_ppm = vec![500, 500];
        pop_base.uni_v3.ambient_liq = vec![10, 20];
        let mut pop_sim = pop_base.clone();
        let mut p2_1 = mk_clmm_delta(
            &pop_sim,
            PoolId(2),
            60,
            vec![(0, 1, 1), (60, 2, 2), (120, 3, 3)],
            act,
        );
        if let Some(ExtendedPoolState::NativeClmm(st)) = p2_1.next.as_mut() {
            st.fee_ppm = 3000;
            st.fee_otz_ppm = 2500;
            st.ambient_liq = 777;
        }
        assert!(p2_1.apply(&mut pop_sim, false).is_ok());
        let mut p2_2 = mk_clmm_delta(&pop_sim, PoolId(2), 120, vec![(120, 9, 9)], act);
        if let Some(ExtendedPoolState::NativeClmm(st)) = p2_2.next.as_mut() {
            st.fee_otz_ppm = 1500;
            st.ambient_liq = 888;
        }
        assert!(p2_2.apply(&mut pop_sim, false).is_ok());
        let p2_3 = mk_clmm_delta(
            &pop_sim,
            PoolId(2),
            180,
            vec![(0, 11, 11), (60, 12, 12), (120, 13, 13), (180, 14, 14)],
            act,
        );
        assert!(p2_3.apply(&mut pop_sim, false).is_ok());
        let p3_1 = mk_clmm_delta(&pop_sim, PoolId(3), 60, vec![(0, 1, 1)], act);
        assert!(p3_1.apply(&mut pop_sim, false).is_ok());

        assert_batch_vs_seq_parity(
            &pop_base,
            &[p2_1, p2_2, p2_3, p3_1],
            "populated_clmm_chained_roundtrip",
        );

        // Chained duplicate PoolId on non-contiguous page ranges (fallback to splice).
        let mut nc_base = build_mixed_snapshot(
            &[&[(10, 1, 2)], &[(20, 3, 4), (21, 5, 6)]],
            &[&[(0, 10, 10)], &[(0, 20, 20), (60, 30, 30)]],
            0,
        );
        nc_base.discrete_bin.bin_page_range =
            vec![RangeU32 { start: 1, len: 2 }, RangeU32 { start: 0, len: 1 }];
        nc_base.uni_v3.tick_page_range =
            vec![RangeU32 { start: 1, len: 2 }, RangeU32 { start: 0, len: 1 }];
        let mut nc_sim = nc_base.clone();
        let bin_step_one = mk_bin_delta(
            &nc_sim,
            PoolId(0),
            21,
            vec![(20, 9, 9), (21, 8, 8), (22, 7, 7)],
            act,
        );
        assert!(bin_step_one.apply(&mut nc_sim, false).is_ok());
        let bin_step_two = mk_bin_delta(&nc_sim, PoolId(0), 22, vec![(22, 77, 88)], act);
        assert!(bin_step_two.apply(&mut nc_sim, false).is_ok());
        let clmm_step_one = mk_clmm_delta(&nc_sim, PoolId(2), 60, vec![(0, 1, 1)], act);
        assert!(clmm_step_one.apply(&mut nc_sim, false).is_ok());
        let clmm_step_two = mk_clmm_delta(
            &nc_sim,
            PoolId(2),
            120,
            vec![(0, 2, 2), (60, 3, 3), (120, 4, 4)],
            act,
        );
        assert!(clmm_step_two.apply(&mut nc_sim, false).is_ok());
        assert_batch_vs_seq_parity(
            &nc_base,
            &[bin_step_one, clmm_step_one, bin_step_two, clmm_step_two],
            "chained_non_contiguous_roundtrip",
        );
    }

    #[test]
    fn chained_mid_batch_error_atomicity_reverse_and_precondition_failure() {
        let mut base = build_mixed_snapshot(
            &[&[(10, 1, 2), (11, 3, 4)], &[(20, 5, 6)]],
            &[&[(0, 10, 10), (60, 20, 20)]],
            0,
        );
        base.uni_v3.tick_spacing_ext = vec![60];
        base.discrete_bin.id_reference.clear();

        let mut sim = base.clone();
        let act = ActiveAfter::Active;

        // 1. Precondition failure on step 2 of a chained CLMM pool (negative tick_spacing when
        //    tick_spacing_ext is populated): snapshot must remain 100% untouched.
        let mut d0_1 = mk_bin_delta(
            &sim,
            PoolId(0),
            11,
            vec![(10, 9, 9), (11, 8, 8), (12, 7, 7)],
            act,
        );
        if let Some(ExtendedPoolState::DiscreteBin { id_reference, .. }) = d0_1.next.as_mut() {
            *id_reference = 55;
        }
        assert!(d0_1.apply(&mut sim, false).is_ok());
        let c2_1 = mk_clmm_delta(&sim, PoolId(2), 60, vec![(0, 11, 11)], act);
        assert!(c2_1.apply(&mut sim, false).is_ok());
        let mut bad_c2_2 = mk_clmm_delta(&sim, PoolId(2), 120, vec![(0, 1, 1), (60, 2, 2)], act);
        if let Some(ExtendedPoolState::NativeClmm(st)) = bad_c2_2.next.as_mut() {
            st.tick_spacing = -1; // invalid for `u32::try_from` in `tick_spacing_ext`!
        }

        let bad_precond_batch = vec![d0_1.clone(), c2_1.clone(), bad_c2_2];
        let mut batched = base.clone();
        let err = ExtendedPoolDelta::apply_batch_forward(&bad_precond_batch, &mut batched);
        assert!(err.is_err(), "invalid step-2 precondition must error");
        assert_eq!(batched.discrete_bin.id_reference.len(), 0);
        assert_eq!(batched.state_revision(), base.state_revision());
        assert_eq!(
            batched.to_rkyv_bytes().expect("batched rkyv").as_slice(),
            base.to_rkyv_bytes().expect("base rkyv").as_slice(),
        );

        // 2. Reverse chained mid-batch mismatch: build valid forward end state, corrupt earlier
        //    link's `next` so reverse fails mid-batch, and verify end state is 100% untouched.
        let d0_2 = mk_bin_delta(&sim, PoolId(0), 12, vec![(12, 99, 99)], act);
        assert!(d0_2.apply(&mut sim, false).is_ok());
        let mut corrupt_rev_first = d0_1;
        if let Some(ExtendedPoolState::DiscreteBin { active_id, .. }) =
            corrupt_rev_first.next.as_mut()
        {
            *active_id = 999_999; // breaks reverse link from d0_2.previous -> d0_1.next!
        }
        let rev_batch = vec![corrupt_rev_first, c2_1, d0_2];
        let mut rev_snap = sim.clone();
        let rev_err = ExtendedPoolDelta::apply_batch_reverse(&rev_batch, &mut rev_snap);
        assert!(rev_err.is_err(), "broken reverse link must error");
        assert_eq!(rev_snap.state_revision(), sim.state_revision());
        assert_eq!(
            rev_snap.to_rkyv_bytes().expect("rev rkyv").as_slice(),
            sim.to_rkyv_bytes().expect("sim rkyv").as_slice(),
            "failed reverse chained batch must leave snapshot byte-for-byte untouched"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies zero-alloc matches_snapshot and build_delta parity plus corruption error parity across Vec-backed, scalar, and mismatched variants"
    )]
    fn zero_alloc_matches_and_build_delta_parity_and_corruption_errors() {
        use hpm_pool_state::{
            BalancerFlavor, BalancerSoA, CurveCryptoSoA, CustodyKind, GyroFlavor, GyroSoA,
            I256Bytes, ShiftedCpSoA, ShiftedFlavor, TokenFlags, TokenId, TokenMeta,
        };

        use super::build_delta;

        let flags = PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH);
        let tokens: Vec<TokenMeta> = (1u32..=6)
            .map(|i| TokenMeta {
                address: test_addr(i),
                decimals: 18,
                flags: TokenFlags::new(0),
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect();
        let locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::CurveCrypto,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::GyroElliptic,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::Balancer,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::ShiftedCp,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::Pendle,
                flags,
                row_index: 0,
            },
        ];
        let mut bitmaps = PoolBitmaps::default();
        for p in 0u32..4 {
            bitmaps.active_pools.insert(p);
        }
        // Pool 4 (UniV3) starts inactive & already cleared!
        let slices: [&[TokenId]; 6] = [
            &[TokenId(0), TokenId(1), TokenId(2)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(2), TokenId(3)],
            &[TokenId(4), TokenId(5)],
            &[TokenId(0), TokenId(5)],
            &[TokenId(1), TokenId(2)],
        ];
        let csr = PoolGraphCsr::build(6, &slices, locators).expect("csr");
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: 8453,
                block_number: 500,
                block_hash: B256Bytes::from(B256::ZERO),
                parent_hash: B256Bytes::from(B256::ZERO),
                state_root: B256Bytes::from(B256::ZERO),
                timestamp: 1_750_000_000,
            },
            tokens,
            csr,
            bitmaps,
        );

        let mut cc = CurveCryptoSoA::default();
        cc.pool_ids.push(PoolId(0));
        cc.addresses.push(test_addr(100));
        cc.token_count.push(3);
        cc.coin_range.push(RangeU32 { start: 0, len: 3 });
        for c in 1u64..=3 {
            cc.balances.push(U256Bytes::from(U256::from(c * 1000)));
            cc.price_scale.push(U256Bytes::from(U256::from(c * 2000)));
            cc.precisions.push(U256Bytes::from(U256::from(1u64)));
        }
        cc.a.push(U256Bytes::from(U256::from(400_000u64)));
        cc.gamma.push(U256Bytes::from(U256::from(145u64)));
        cc.d.push(U256Bytes::from(U256::from(999u64)));
        cc.mid_fee.push(3_000_000);
        cc.out_fee.push(30_000_000);
        cc.fee_gamma.push(U256Bytes::from(U256::from(230u64)));
        cc.admin_fee.push(5_000_000_000);
        cc.future_a_gamma_time.push(0);
        snap.curve_crypto = cc;

        let mut gy = GyroSoA::default();
        gy.pool_ids.push(PoolId(1));
        gy.addresses.push(test_addr(101));
        gy.flavor.push(GyroFlavor::Gyro2);
        gy.token_range.push(RangeU32 { start: 0, len: 2 });
        gy.balances.push(U256Bytes::from(U256::from(500u64)));
        gy.balances.push(U256Bytes::from(U256::from(600u64)));
        gy.scaling_factors.push(U256Bytes::from(U256::from(1u64)));
        gy.scaling_factors.push(U256Bytes::from(U256::from(1u64)));
        gy.swap_fee_wad.push(1_000);
        gy.vault_version.push(2);
        gy.v2_pool_id.push(B256Bytes::default());
        gy.c.push(I256Bytes::default());
        gy.s.push(I256Bytes::default());
        gy.alpha.push(I256Bytes::default());
        gy.beta.push(I256Bytes::default());
        gy.lambda.push(I256Bytes::default());
        gy.tau_alpha_x.push(I256Bytes::default());
        gy.tau_alpha_y.push(I256Bytes::default());
        gy.tau_beta_x.push(I256Bytes::default());
        gy.tau_beta_y.push(I256Bytes::default());
        gy.u.push(I256Bytes::default());
        gy.v.push(I256Bytes::default());
        gy.w.push(I256Bytes::default());
        gy.z.push(I256Bytes::default());
        gy.d_sq.push(I256Bytes::default());
        snap.gyro = gy;

        let mut bal = BalancerSoA::default();
        bal.pool_ids.push(PoolId(2));
        bal.addresses.push(test_addr(102));
        bal.token_range.push(RangeU32 { start: 0, len: 2 });
        bal.balances.push(U256Bytes::from(U256::from(700u64)));
        bal.balances.push(U256Bytes::from(U256::from(800u64)));
        bal.weights_wad.push(U256Bytes::from(U256::from(50u64)));
        bal.weights_wad.push(U256Bytes::from(U256::from(50u64)));
        bal.scaling_factors.push(U256Bytes::from(U256::from(1u64)));
        bal.scaling_factors.push(U256Bytes::from(U256::from(1u64)));
        bal.swap_fee_wad.push(2_000);
        bal.amplification.push(0);
        bal.flavor.push(BalancerFlavor::CowBPool);
        snap.balancer = bal;

        let mut scp = ShiftedCpSoA::default();
        scp.pool_ids.push(PoolId(3));
        scp.addresses.push(test_addr(103));
        scp.flavor.push(ShiftedFlavor::CarbonAsym);
        scp.real_r0.push(U256Bytes::from(U256::from(100u64)));
        scp.real_r1.push(U256Bytes::from(U256::from(200u64)));
        scp.virtual_r0.push(U256Bytes::default());
        scp.virtual_r1.push(U256Bytes::default());
        scp.fee_ppm_01.push(300);
        scp.fee_ppm_10.push(300);
        scp.strategy_id.push(77);
        scp.carbon_strategy_id
            .push(U256Bytes::from(U256::from(77u64)));
        snap.shifted_cp = scp;

        let mut clmm = ClmmSoA::default();
        clmm.pool_ids.push(PoolId(4));
        clmm.addresses.push(test_addr(104));
        clmm.sqrt_price_x96.push(U256Bytes::default());
        clmm.tick.push(0);
        clmm.liquidity.push(0);
        clmm.fee_ppm.push(500);
        clmm.fee_cap_ppm.push(10_000);
        clmm.tick_spacing.push(10);
        clmm.tick_page_range.push(RangeU32 { start: 0, len: 0 });
        clmm.hydrated_word_bounds.push(TickWordCoverage::None);
        snap.uni_v3 = clmm;

        // 1. Exact matches produce Ok(true) and build_delta == Ok(None) across all 4 active pools.
        for p in 0u32..4 {
            let pid = PoolId(p);
            let st = ExtendedPoolState::read(&snap, pid).expect("read");
            assert!(st.matches_snapshot(&snap, pid).expect("match"));
            assert!(
                build_delta(&snap, pid, Some(st), true)
                    .expect("delta")
                    .is_none()
            );
        }

        // 2. Single-element Vec mutation triggers Ok(false) and emits exact delta.
        let mut cc_mut = ExtendedPoolState::read(&snap, PoolId(0)).expect("cc");
        if let ExtendedPoolState::CurveCrypto { balances, .. } = &mut cc_mut
            && let Some(b) = balances.get_mut(2)
        {
            *b = U256Bytes::from(U256::from(999_999u64));
        }
        assert!(!cc_mut.matches_snapshot(&snap, PoolId(0)).expect("diff"));
        assert!(
            build_delta(&snap, PoolId(0), Some(cc_mut.clone()), true)
                .expect("delta")
                .is_some()
        );

        // 3. Mismatched variant against valid pool returns Ok(false); against unsupported Pendle returns Err.
        assert!(!cc_mut.matches_snapshot(&snap, PoolId(1)).expect("mismatch"));
        assert!(cc_mut.matches_snapshot(&snap, PoolId(5)).is_err());

        // 4. Confirmed Carbon strategy-ID switch forces fail-closed deactivation (`next = None`, `active_after = false`).
        let mut switched_carbon = ExtendedPoolState::read(&snap, PoolId(3)).expect("carbon");
        if let ExtendedPoolState::ShiftedCp {
            carbon_strategy_id, ..
        } = &mut switched_carbon
        {
            *carbon_strategy_id = U256Bytes::from(U256::from(88u64));
        }
        let carbon_delta = build_delta(&snap, PoolId(3), Some(switched_carbon), true)
            .expect("carbon delta")
            .expect("must emit deactivation delta");
        assert!(carbon_delta.next.is_none());
        assert!(carbon_delta.active_before);
        assert!(!carbon_delta.active_after);

        // 5. Already-cleared inactive NativeClmm with `next = None` returns Ok(None) cleanly;
        //    if liquidity becomes non-zero, `next = None` emits zeroing delta!
        assert!(
            build_delta(&snap, PoolId(4), None, false)
                .expect("cleared")
                .is_none()
        );
        if let Some(liq) = snap.uni_v3.liquidity.first_mut() {
            *liq = 123;
        }
        let clmm_zero_delta = build_delta(&snap, PoolId(4), None, false)
            .expect("uncleared")
            .expect("must synthesize zeroing NativeClmm delta");
        assert!(matches!(
            clmm_zero_delta.next,
            Some(ExtendedPoolState::NativeClmm(ref st)) if st.liquidity == 0
        ));

        // 6. Corrupt / truncated required column MUST still return Err(invalid_row()) even when
        //    an earlier field differs or variant mismatches!
        let mut corrupt_gyro = snap.clone();
        corrupt_gyro.gyro.d_sq.clear();
        let gy_st = ExtendedPoolState::read(&snap, PoolId(1)).expect("gy");
        assert!(gy_st.matches_snapshot(&corrupt_gyro, PoolId(1)).is_err());
        assert!(cc_mut.matches_snapshot(&corrupt_gyro, PoolId(1)).is_err());
        assert!(build_delta(&corrupt_gyro, PoolId(1), None, false).is_err());
    }

    #[test]
    fn build_extended_token_map_matches_full_scan_and_infinity_fallback() {
        use hpm_pool_state::{CustodyKind, PancakeInfinityPoolKey, TokenFlags, TokenId, TokenMeta};

        use super::build_extended_token_map;

        let tokens: Vec<TokenMeta> = (1u32..=200)
            .map(|i| TokenMeta {
                address: test_addr(i),
                decimals: 18,
                flags: TokenFlags::new(0),
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect();
        let flags = PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH);
        let locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::DiscreteBin,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags,
                row_index: 0,
            },
        ];
        // Pool 0 uses tokens 5 & 17; Pool 1 is a synthetic Infinity CL pool whose CSR has 0 tokens
        // so the defensive currency0/currency1 fallback scan is directly exercised!
        let slices: [&[TokenId]; 2] = [&[TokenId(5), TokenId(17)], &[]];
        let csr = PoolGraphCsr::build(200, &slices, locators).expect("csr");
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: 8453,
                block_number: 500,
                block_hash: B256Bytes::from(B256::ZERO),
                parent_hash: B256Bytes::from(B256::ZERO),
                state_root: B256Bytes::from(B256::ZERO),
                timestamp: 1_750_000_000,
            },
            tokens,
            csr,
            PoolBitmaps::default(),
        );
        snap.uni_v3.pool_ids.push(PoolId(1));
        snap.uni_v3
            .pancake_infinity_key
            .push(Some(PancakeInfinityPoolKey {
                currency0: test_addr(150),
                currency1: test_addr(199),
                hooks: AddressBytes::default(),
                pool_manager: test_addr(999),
                fee: 500,
                parameters: B256Bytes::default(),
            }));

        let scoped = build_extended_token_map(&snap, &[PoolId(0), PoolId(1)]).expect("scoped");
        assert_eq!(scoped.len(), 4);
        assert_eq!(scoped.get(&test_addr(6).to_address()), Some(&TokenId(5)));
        assert_eq!(scoped.get(&test_addr(18).to_address()), Some(&TokenId(17)));
        assert_eq!(
            scoped.get(&test_addr(150).to_address()),
            Some(&TokenId(149))
        );
        assert_eq!(
            scoped.get(&test_addr(199).to_address()),
            Some(&TokenId(198))
        );
    }
}
