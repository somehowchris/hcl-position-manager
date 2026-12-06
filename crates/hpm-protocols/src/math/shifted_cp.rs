//! Exact `U256`/`U512` shifted and virtual-reserve constant-product AMM kernel.
//!
//! Models `(real_r0 + virtual_r0) * (real_r1 + virtual_r1) = k` with strict real-reserve output
//! cap (`amount_out < real_r_out`) and directional asymmetric fees (`fee_ppm_01`, `fee_ppm_10`).
//!
//! Includes native order and dual-curve pricing for Carbon `DeFi` and Fluid DEX T1.
//! Shifted CP pricing serves `KyberSwap` DMM, `SmarDex`, Bancor v3, and Balancer v3 `ReClamm`.

use alloy_primitives::{U256, U512};
use hpm_kernel::{KernelMathError, Rounding};
use hpm_pool_state::{CarbonOrder, FluidDualCurve, ShiftedFlavor, U256Bytes};

use crate::error::ProtocolError;
use crate::math::clmm::SwapDirection;
use crate::math::fixed::{
    PPM_DENOM, WAD, WAD_U512, div_ceil_u512, isqrt_u512, mul_div_down, mul_div_u512, mul_div_up,
    mul_wad_up, u256_to_u512, u512_to_u256,
};

/// Estimated gas for a shifted/virtual constant-product swap leg.
pub const SHIFTED_CP_SWAP_GAS: u64 = 125_000;

/// Borrowed parameters for a shifted/virtual constant-product pool matching `ShiftedCpSoA`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShiftedCpPoolView {
    /// Curve flavor for the shifted constant-product kernel.
    pub flavor: ShiftedFlavor,
    /// Real withdrawable token0 reserve (`x_real`).
    pub real_r0: U256,
    /// Real withdrawable token1 reserve (`y_real`).
    pub real_r1: U256,
    /// Virtual token0 reserve shift (`v_x`).
    pub virtual_r0: U256,
    /// Virtual token1 reserve shift (`v_y`).
    pub virtual_r1: U256,
    /// Directional swap fee for `0 -> 1` in ppm (`1_000_000 = 100%`).
    pub fee_ppm_01: u32,
    /// Directional swap fee for `1 -> 0` in ppm (`1_000_000 = 100%`).
    pub fee_ppm_10: u32,
    /// Strategy identity retained for view compatibility. Native Carbon takes the ID directly.
    pub strategy_id: U256,
    /// Additional directional limit for token0 output, in token0 atomic units.
    pub max_out_0: U256,
    /// Additional directional limit for token1 output, in token1 atomic units.
    pub max_out_1: U256,
}

/// Exact output and updated real reserves of a shifted constant-product swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShiftedCpQuote {
    /// Exact input amount consumed.
    pub amount_in: U256,
    /// Exact output in raw units after the venue's fee and rounding.
    pub amount_out: U256,
    /// Swap fee paid in source units for Fluid and shifted CP, or target units for Carbon.
    pub fee_paid: U256,
    /// Post-swap real token0 reserve, or available output capacity for Fluid.
    pub new_real_r0: U256,
    /// Post-swap real token1 reserve, or available output capacity for Fluid.
    pub new_real_r1: U256,
    /// Estimated execution gas for this flavor.
    pub estimated_gas: u64,
}

/// Quotes an exact-input shifted/virtual constant-product swap with ppm fees.
///
/// Guarantees:
/// - Output strictly rounded DOWN (`Rounding::Down`) and fee strictly rounded UP (`Rounding::Up`).
/// - Virtual invariant conservation:
///   `(new_real_r0 + virtual_r0) * (new_real_r1 + virtual_r1) >= (real_r0 + virtual_r0) * (real_r1 + virtual_r1)`.
/// - Output must be strictly below the real output reserve and at most the directional limit
///   when that limit is nonzero.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], or [`ProtocolError::Math`].
pub fn quote_shifted_cp_exact_in(
    view: &ShiftedCpPoolView,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ShiftedCpQuote, ProtocolError> {
    quote_shifted_cp(view, direction, amount_in, None)
}

/// Quotes a `SmarDex` constant-product step from native fictitious reserves in token order.
///
/// The real reserves bound withdrawals while the fictitious reserves set the price.
///
/// # Errors
///
/// Returns an error for invalid parameters, insufficient reserves, or arithmetic failure.
pub fn quote_smardex_exact_in(
    view: &ShiftedCpPoolView,
    fictitious: [U256; 2],
    direction: SwapDirection,
    amount_in: U256,
) -> Result<(ShiftedCpQuote, [U256; 2]), ProtocolError> {
    if view.flavor != ShiftedFlavor::SmardexFictitious {
        return Err(ProtocolError::InvalidParameters("expected SmarDex pool"));
    }
    let quote = quote_shifted_cp(view, direction, amount_in, Some(fictitious))?;
    let [r0, r1] = fictitious;
    let (add, sub) = match direction {
        SwapDirection::ZeroForOne => (r0, r1),
        SwapDirection::OneForZero => (r1, r0),
    };
    let next_in = add
        .checked_add(amount_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let next_out = sub
        .checked_sub(quote.amount_out)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let next = match direction {
        SwapDirection::ZeroForOne => [next_in, next_out],
        SwapDirection::OneForZero => [next_out, next_in],
    };
    Ok((quote, next))
}

fn quote_shifted_cp(
    view: &ShiftedCpPoolView,
    direction: SwapDirection,
    amount_in: U256,
    fictitious: Option<[U256; 2]>,
) -> Result<ShiftedCpQuote, ProtocolError> {
    if matches!(
        view.flavor,
        ShiftedFlavor::CarbonAsym | ShiftedFlavor::FluidDex
    ) {
        return Err(ProtocolError::InvalidParameters(
            "Carbon and Fluid require native order or curve state",
        ));
    }

    let (real_in, real_out, virt_in, virt_out, fee_ppm, max_out) = match direction {
        SwapDirection::ZeroForOne => (
            view.real_r0,
            view.real_r1,
            view.virtual_r0,
            view.virtual_r1,
            view.fee_ppm_01,
            view.max_out_1,
        ),
        SwapDirection::OneForZero => (
            view.real_r1,
            view.real_r0,
            view.virtual_r1,
            view.virtual_r0,
            view.fee_ppm_10,
            view.max_out_0,
        ),
    };

    let fee_factor = u256_to_u512(checked_fee_factor(amount_in, fee_ppm)?);
    if real_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero real output reserve in shifted constant-product pool",
        });
    }

    let (eff_in, eff_out) = if let Some([r0, r1]) = fictitious {
        match direction {
            SwapDirection::ZeroForOne => (u256_to_u512(r0), u256_to_u512(r1)),
            SwapDirection::OneForZero => (u256_to_u512(r1), u256_to_u512(r0)),
        }
    } else {
        (
            u256_to_u512(real_in) + u256_to_u512(virt_in),
            u256_to_u512(real_out) + u256_to_u512(virt_out),
        )
    };
    if eff_in.is_zero() || eff_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero effective reserve in shifted constant-product pool",
        });
    }

    let fee_paid = mul_div_up(amount_in, U256::from(fee_ppm), PPM_DENOM)?;
    let ppm_512 = u256_to_u512(PPM_DENOM);

    // Exact 512-bit shifted constant-product formula:
    // amount_out = floor((amount_in * (1_000_000 - fee_ppm) * eff_out) / (eff_in * 1_000_000 + amount_in * (1_000_000 - fee_ppm)))
    let dx_with_fee = u256_to_u512(amount_in)
        .checked_mul(fee_factor)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let eff_in_scaled = eff_in
        .checked_mul(ppm_512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let denom = eff_in_scaled
        .checked_add(dx_with_fee)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    let amount_out = if let Ok(out_512) = mul_div_u512(dx_with_fee, eff_out, denom, Rounding::Down)
    {
        u512_to_u256(out_512)?
    } else {
        // Fallback when `dx_with_fee * eff_out` exceeds 512 bits: conservatively deduct fee first.
        let dx_net = amount_in
            .checked_sub(fee_paid)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
        let eff_in_u256 = u512_to_u256(eff_in)?;
        let eff_out_u256 = u512_to_u256(eff_out)?;
        let denom_u256 = eff_in_u256
            .checked_add(dx_net)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        mul_div_down(dx_net, eff_out_u256, denom_u256)?
    };

    if amount_out >= real_out || (!max_out.is_zero() && amount_out > max_out) {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "shifted constant-product output exceeds withdrawable liquidity",
        });
    }

    let new_real_in = real_in
        .checked_add(amount_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let new_real_out = real_out
        .checked_sub(amount_out)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    let (new_real_r0, new_real_r1) = match direction {
        SwapDirection::ZeroForOne => (new_real_in, new_real_out),
        SwapDirection::OneForZero => (new_real_out, new_real_in),
    };

    Ok(ShiftedCpQuote {
        amount_in,
        amount_out,
        fee_paid,
        new_real_r0,
        new_real_r1,
        estimated_gas: gas_for_shifted_flavor(view.flavor),
    })
}

/// Expands a Carbon order's packed floating-point rate to its 48-bit fixed-point representation.
///
/// # Errors
///
/// Returns an error if the exponent exceeds the maximum accepted by Carbon.
pub fn decode_carbon_rate(encoded: u64) -> Result<u128, ProtocolError> {
    let exponent = encoded >> 48;
    if exponent > 48 {
        return Err(ProtocolError::InvalidParameters(
            "invalid Carbon rate exponent",
        ));
    }
    Ok(u128::from(encoded & ((1u64 << 48) - 1)) << exponent)
}

const CARBON_ONE: U256 = U256::from_limbs([1u64 << 48, 0, 0, 0]);
const OVERFLOW: ProtocolError = ProtocolError::Math(KernelMathError::Overflow);
const UNDERFLOW: ProtocolError = ProtocolError::Math(KernelMathError::Underflow);

fn carbon_min_factor(product: U512) -> Result<U256, ProtocolError> {
    let factor = div_ceil_u512(product, u256_to_u512(U256::MAX))?;
    u512_to_u256(factor.max(U512::ONE))
}

/// Computes the gross target amount of a Carbon `tradeBySourceAmount` action.
///
/// # Errors
///
/// Returns an error for a disabled or invalid order, a trade above inventory or an overflow.
pub fn carbon_trade_by_source_amount(
    order: CarbonOrder,
    source_amount: u128,
) -> Result<u128, ProtocolError> {
    if order.y > order.z || order.a >= (1u128 << 96) || order.b >= (1u128 << 96) {
        return Err(ProtocolError::InvalidParameters("invalid Carbon order"));
    }
    let input = U256::from(source_amount);
    let a = U256::from(order.a);
    let b = U256::from(order.b);
    let output = if a.is_zero() {
        if b.is_zero() {
            return Err(ProtocolError::InvalidParameters(
                "Carbon target order is disabled",
            ));
        }
        mul_div_down(input, b * b, CARBON_ONE * CARBON_ONE)?
    } else {
        let inventory = U256::from(order.y);
        let capacity = U256::from(order.z);
        let scaled_capacity = capacity * CARBON_ONE;
        let rate = inventory * a + capacity * b;
        let weighted_input = rate.checked_mul(input).ok_or(OVERFLOW)?;
        let capacity_sq = u256_to_u512(scaled_capacity) * u256_to_u512(scaled_capacity);
        let variable = u256_to_u512(weighted_input) * u256_to_u512(a);
        let factor = carbon_min_factor(capacity_sq.max(variable))?;
        let fixed = mul_div_up(scaled_capacity, scaled_capacity, factor)?;
        let variable = mul_div_up(weighted_input, a, factor)?;
        if let Some(denominator) = fixed.checked_add(variable) {
            mul_div_down(rate, weighted_input / factor, denominator)?
        } else {
            let scale = mul_div_up(scaled_capacity, scaled_capacity, weighted_input)?;
            rate / a.checked_add(scale).ok_or(OVERFLOW)?
        }
    };
    if output > U256::from(order.y) {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Carbon output exceeds the target order's inventory",
        });
    }
    u128::try_from(output).map_err(|_| OVERFLOW)
}

/// Quotes a Carbon exact-input strategy swap and returns both post-swap orders.
///
/// # Errors
///
/// Returns an error for missing strategy identity, invalid input or insufficient order inventory.
pub fn quote_carbon_exact_in(
    orders: [CarbonOrder; 2],
    strategy_id: U256,
    fee_ppm: u32,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<(ShiftedCpQuote, [CarbonOrder; 2]), ProtocolError> {
    if strategy_id.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Carbon execution requires a verified strategy ID",
        ));
    }
    let fee_factor = checked_fee_factor(amount_in, fee_ppm)?;
    let dx = u128::try_from(amount_in).map_err(|_| OVERFLOW)?;
    let [mut first, mut second] = orders;
    let (source, target) = match direction {
        SwapDirection::ZeroForOne => (&mut first, &mut second),
        SwapDirection::OneForZero => (&mut second, &mut first),
    };
    if target.y == 0 {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Carbon target order has no inventory",
        });
    }
    let gross = carbon_trade_by_source_amount(*target, dx)?;
    target.y -= gross;
    source.y = source.y.checked_add(dx).ok_or(OVERFLOW)?;
    source.z = source.z.max(source.y);

    // The controller charges trade-by-source fees on target output after updating the orders.
    let gross = U256::from(gross);
    let amount_out = mul_div_down(gross, fee_factor, PPM_DENOM)?;
    Ok((
        ShiftedCpQuote {
            amount_in,
            amount_out,
            fee_paid: gross - amount_out,
            new_real_r0: U256::from(first.y),
            new_real_r1: U256::from(second.y),
            estimated_gas: gas_for_shifted_flavor(ShiftedFlavor::CarbonAsym),
        },
        [first, second],
    ))
}

#[derive(Clone, Copy)]
struct FluidCurve {
    reserve_in: U256,
    reserve_out: U256,
    cap: U256,
    enabled: bool,
}

impl FluidCurve {
    fn from_pair(
        reserves: [U256Bytes; 2],
        caps: [U256Bytes; 2],
        enabled_bit: u8,
        direction: SwapDirection,
    ) -> Result<Self, ProtocolError> {
        let [reserve_in, reserve_out] =
            directional_pair(reserves, direction).map(U256Bytes::to_u256);
        let [_, cap] = directional_pair(caps, direction).map(U256Bytes::to_u256);
        let enabled = enabled_bit != 0;
        if enabled && (reserve_in.is_zero() || reserve_out.is_zero()) {
            return Err(ProtocolError::InvalidParameters(
                "enabled Fluid curve lacks imaginary reserves",
            ));
        }
        Ok(Self {
            reserve_in,
            reserve_out,
            cap,
            enabled,
        })
    }

    fn amount_out(self, net: U256) -> Result<U256, ProtocolError> {
        if net.is_zero() {
            return Ok(U256::ZERO);
        }
        mul_div_down(
            net,
            self.reserve_out,
            self.reserve_in.checked_add(net).ok_or(OVERFLOW)?,
        )
    }

    fn max_input(self, amount: U256, fee_factor: U256) -> Result<U256, ProtocolError> {
        if !self.enabled || self.cap.is_zero() {
            return Ok(U256::ZERO);
        }
        let net = mul_div_down(amount, fee_factor, PPM_DENOM)?;
        if self.amount_out(net)? <= self.cap {
            return Ok(amount);
        }
        // Invert the floor of the output, then invert the per-curve fee floor.
        let first_forbidden_out = self.cap + U256::ONE;
        let first_forbidden_net = mul_div_up(
            first_forbidden_out,
            self.reserve_in,
            self.reserve_out - first_forbidden_out,
        )?;
        Ok(mul_div_up(first_forbidden_net, PPM_DENOM, fee_factor)? - U256::ONE)
    }

    fn root(self) -> Result<U512, ProtocolError> {
        let product = u256_to_u512(self.reserve_in) * u256_to_u512(self.reserve_out);
        Ok(isqrt_u512(product.checked_mul(WAD_U512).ok_or(OVERFLOW)?))
    }

    fn swap(
        self,
        input: U256,
        fee_factor: U256,
        retained_factor: U256,
    ) -> Result<(Self, U256, U256), ProtocolError> {
        let net = mul_div_down(input, fee_factor, PPM_DENOM)?;
        let output = self.amount_out(net)?;
        let retained = mul_div_down(input, retained_factor, U256::from(100_000_000))?;
        Ok((
            Self {
                reserve_in: self.reserve_in.checked_add(retained).ok_or(OVERFLOW)?,
                reserve_out: self.reserve_out.checked_sub(output).ok_or(UNDERFLOW)?,
                cap: self.cap.checked_sub(output).ok_or(UNDERFLOW)?,
                enabled: self.enabled,
            },
            output,
            input - net,
        ))
    }
}

const fn directional_pair<T: Copy>([first, second]: [T; 2], direction: SwapDirection) -> [T; 2] {
    match direction {
        SwapDirection::ZeroForOne => [first, second],
        SwapDirection::OneForZero => [second, first],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FluidSplitPolicy {
    Constrained,
    OnChain,
}

fn fluid_split(
    collateral: FluidCurve,
    debt: FluidCurve,
    amount: U256,
    fee_factor: U256,
    policy: FluidSplitPolicy,
) -> Result<U256, ProtocolError> {
    let upper = collateral.max_input(amount, fee_factor)?;
    let lower = amount - debt.max_input(amount, fee_factor)?;
    if upper < lower {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Fluid input exceeds combined directional capacity",
        });
    }
    if lower == upper && policy == FluidSplitPolicy::Constrained {
        return Ok(lower);
    }

    let ideal = match (collateral.enabled, debt.enabled) {
        (false, _) => U256::ZERO,
        (true, false) => amount,
        (true, true) => fluid_routing_in(collateral, debt, amount)?,
    };
    if policy == FluidSplitPolicy::OnChain && !(lower..=upper).contains(&ideal) {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Fluid's on-chain split exceeds a directional cap",
        });
    }
    Ok(ideal.clamp(lower, upper))
}

fn fluid_routing_in(
    collateral: FluidCurve,
    debt: FluidCurve,
    amount: U256,
) -> Result<U256, ProtocolError> {
    let col_root = collateral.root()?;
    let debt_root = debt.root()?;
    let left = (u256_to_u512(debt.reserve_in) + u256_to_u512(amount))
        .checked_mul(col_root)
        .ok_or(OVERFLOW)?;
    let right = u256_to_u512(collateral.reserve_in)
        .checked_mul(debt_root)
        .ok_or(OVERFLOW)?;
    let ideal = left.saturating_sub(right) / (col_root + debt_root);
    u512_to_u256(ideal.min(u256_to_u512(amount)))
}

/// Quotes a Fluid DEX T1 swap against its two imaginary reserve curves and directional caps.
///
/// Amounts are in raw token units and the returned curves remain in the DEX's 12-decimal units.
/// The normal optimal split follows the resolver. When it exceeds a cap this computes a
/// capacity-constrained split. The core independently applies its own split and execution guards.
///
/// # Errors
///
/// Returns an error for missing liquidity, invalid input, or arithmetic overflow.
pub fn quote_fluid_t1_exact_in(
    curves: FluidDualCurve,
    token_decimals: [u8; 2],
    fee_ppm: u32,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<(ShiftedCpQuote, FluidDualCurve), ProtocolError> {
    quote_fluid_t1_with_policy(
        curves,
        token_decimals,
        fee_ppm,
        direction,
        amount_in,
        FluidSplitPolicy::Constrained,
    )
}

pub(super) fn quote_fluid_t1_with_policy(
    mut curves: FluidDualCurve,
    token_decimals: [u8; 2],
    fee_ppm: u32,
    direction: SwapDirection,
    amount_in: U256,
    policy: FluidSplitPolicy,
) -> Result<(ShiftedCpQuote, FluidDualCurve), ProtocolError> {
    let fee_factor = checked_fee_factor(amount_in, fee_ppm)?;
    if curves.revenue_cut_percent > 100 {
        return Err(ProtocolError::InvalidParameters(
            "invalid Fluid revenue cut",
        ));
    }
    let retained_factor = U256::from(100_000_000 - fee_ppm * u32::from(curves.revenue_cut_percent));
    let [in_decimals, out_decimals] = directional_pair(token_decimals, direction);
    let amount = adjust_fluid_t1_reserve(amount_in, in_decimals)?;
    if amount.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    let collateral = FluidCurve::from_pair(
        [curves.col_r0, curves.col_r1],
        [curves.col_max_out_0, curves.col_max_out_1],
        curves.flags & FluidDualCurve::COLLATERAL_ENABLED,
        direction,
    )?;
    let debt = FluidCurve::from_pair(
        [curves.debt_r0, curves.debt_r1],
        [curves.debt_max_out_0, curves.debt_max_out_1],
        curves.flags & FluidDualCurve::DEBT_ENABLED,
        direction,
    )?;
    if policy == FluidSplitPolicy::OnChain {
        check_fluid_execution_input(amount_in, amount, collateral, debt)?;
    }
    let col_in = fluid_split(collateral, debt, amount, fee_factor, policy)?;
    let (col, col_out, col_fee) = collateral.swap(col_in, fee_factor, retained_factor)?;
    let (debt, debt_out, debt_fee) = debt.swap(amount - col_in, fee_factor, retained_factor)?;

    [curves.col_r0, curves.col_r1] =
        directional_pair([col.reserve_in, col.reserve_out], direction).map(U256Bytes::from);
    [curves.debt_r0, curves.debt_r1] =
        directional_pair([debt.reserve_in, debt.reserve_out], direction).map(U256Bytes::from);
    match direction {
        SwapDirection::ZeroForOne => {
            curves.col_max_out_1 = col.cap.into();
            curves.debt_max_out_1 = debt.cap.into();
        }
        SwapDirection::OneForZero => {
            curves.col_max_out_0 = col.cap.into();
            curves.debt_max_out_0 = debt.cap.into();
        }
    }

    // The core converts each curve's output independently before summing.
    let amount_out = normalize_fluid_t1_reserve(col_out, out_decimals)?
        .checked_add(normalize_fluid_t1_reserve(debt_out, out_decimals)?)
        .ok_or(OVERFLOW)?;
    let fee_paid = normalize_fluid_t1_reserve(col_fee + debt_fee, in_decimals)?;
    let reserve0 = curves
        .col_max_out_0
        .to_u256()
        .checked_add(curves.debt_max_out_0.to_u256())
        .ok_or(OVERFLOW)?;
    let reserve1 = curves
        .col_max_out_1
        .to_u256()
        .checked_add(curves.debt_max_out_1.to_u256())
        .ok_or(OVERFLOW)?;
    let [decimals0, decimals1] = token_decimals;
    Ok((
        ShiftedCpQuote {
            amount_in,
            amount_out,
            fee_paid,
            new_real_r0: normalize_fluid_t1_reserve(reserve0, decimals0)?,
            new_real_r1: normalize_fluid_t1_reserve(reserve1, decimals1)?,
            estimated_gas: gas_for_shifted_flavor(ShiftedFlavor::FluidDex),
        },
        curves,
    ))
}

fn check_fluid_execution_input(
    raw: U256,
    adjusted: U256,
    collateral: FluidCurve,
    debt: FluidCurve,
) -> Result<(), ProtocolError> {
    if raw < U256::from(100)
        || raw.bit_len() > 128
        || adjusted < U256::from(1_000_000)
        || adjusted.bit_len() > 96
    {
        return Err(ProtocolError::InvalidParameters(
            "Fluid input is outside the core's raw or adjusted amount range",
        ));
    }
    let enabled_reserve = |curve: FluidCurve| {
        if curve.enabled {
            u256_to_u512(curve.reserve_in)
        } else {
            U512::ZERO
        }
    };
    let total = enabled_reserve(collateral) + enabled_reserve(debt);
    if u256_to_u512(adjusted) > total / U512::from(2) {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Fluid input exceeds half the enabled imaginary input reserves",
        });
    }
    Ok(())
}

fn checked_fee_factor(amount: U256, fee_ppm: u32) -> Result<U256, ProtocolError> {
    if amount.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if fee_ppm >= 1_000_000 {
        return Err(ProtocolError::InvalidParameters(
            "swap fee_ppm must be < 1_000_000",
        ));
    }
    Ok(PPM_DENOM - U256::from(fee_ppm))
}

/// Converts raw token units to the Fluid DEX T1 core's adjusted 12-decimal units.
///
/// # Errors
///
/// Returns an arithmetic error if conversion overflows.
pub fn adjust_fluid_t1_reserve(raw: U256, token_decimals: u8) -> Result<U256, ProtocolError> {
    rescale_fluid_t1(raw, 12, token_decimals)
}

fn rescale_fluid_t1(
    amount: U256,
    to_decimals: u8,
    from_decimals: u8,
) -> Result<U256, ProtocolError> {
    let factor = U256::from(10)
        .checked_pow(U256::from(to_decimals.abs_diff(from_decimals)))
        .ok_or(OVERFLOW)?;
    if to_decimals < from_decimals {
        Ok(amount / factor)
    } else {
        amount.checked_mul(factor).ok_or(OVERFLOW)
    }
}

/// Converts a Fluid DEX T1 core reserve from 12-decimal adjusted units to token atomic units.
///
/// Use adjusted reserves from the DEX core or the resolver's adjusted-reserve endpoint.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] if the conversion overflows.
pub fn normalize_fluid_t1_reserve(
    adjusted: U256,
    token_decimals: u8,
) -> Result<U256, ProtocolError> {
    rescale_fluid_t1(adjusted, token_decimals, 12)
}

/// Quotes an exact-input shifted constant-product swap with an exact `1e18` WAD swap fee
/// (used by Balancer v3 `ReClamm` virtual-balance pools).
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], or [`ProtocolError::Math`].
pub fn quote_shifted_cp_wad_fee(
    real_in: U256,
    real_out: U256,
    virt_in: U256,
    virt_out: U256,
    amount_in: U256,
    swap_fee_wad: u64,
) -> Result<(U256, U256, U256, U256), ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    let fee_wad = U256::from(swap_fee_wad);
    if fee_wad >= WAD {
        return Err(ProtocolError::InvalidParameters(
            "shifted constant-product swap_fee_wad must be < 1e18",
        ));
    }
    if real_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero real output reserve in ReClamm pool",
        });
    }
    let eff_in = u256_to_u512(real_in)
        .checked_add(u256_to_u512(virt_in))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let eff_out = u256_to_u512(real_out)
        .checked_add(u256_to_u512(virt_out))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if eff_in.is_zero() || eff_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero effective reserve in ReClamm pool",
        });
    }

    let fee_paid = mul_wad_up(amount_in, fee_wad)?;
    let dx_net = amount_in
        .checked_sub(fee_paid)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    if dx_net.is_zero() {
        let new_in = real_in
            .checked_add(amount_in)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        return Ok((U256::ZERO, fee_paid, new_in, real_out));
    }

    let dx_512 = u256_to_u512(dx_net);
    let denom = eff_in
        .checked_add(dx_512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let amount_out = u512_to_u256(mul_div_u512(dx_512, eff_out, denom, Rounding::Down)?)?;

    if amount_out >= real_out {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "ReClamm output exceeds real withdrawable reserve",
        });
    }

    let new_real_in = real_in
        .checked_add(amount_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let new_real_out = real_out
        .checked_sub(amount_out)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    Ok((amount_out, fee_paid, new_real_in, new_real_out))
}

/// Default estimated gas by [`ShiftedFlavor`].
#[must_use]
pub const fn gas_for_shifted_flavor(flavor: ShiftedFlavor) -> u64 {
    match flavor {
        ShiftedFlavor::FluidDex => 135_000,
        ShiftedFlavor::KyberDmm | ShiftedFlavor::SmardexFictitious => 118_000,
        ShiftedFlavor::BancorV3 | ShiftedFlavor::CarbonAsym => 130_000,
    }
}

#[cfg(test)]
mod smardex_tests {
    use super::*;

    #[test]
    fn fictitious_reserves_below_real_reserves_set_the_price() {
        let view = ShiftedCpPoolView {
            flavor: ShiftedFlavor::SmardexFictitious,
            real_r0: U256::from(2_000u16),
            real_r1: U256::from(3_000u16),
            virtual_r0: U256::ZERO,
            virtual_r1: U256::ZERO,
            fee_ppm_01: 0,
            fee_ppm_10: 0,
            strategy_id: U256::ZERO,
            max_out_0: U256::ZERO,
            max_out_1: U256::ZERO,
        };
        let fictitious = [U256::from(100u8), U256::from(200u8)];
        let (q, next) = quote_smardex_exact_in(
            &view,
            fictitious,
            SwapDirection::ZeroForOne,
            U256::from(100u8),
        )
        .unwrap();
        assert_eq!(q.amount_out, U256::from(100u8));
        assert_eq!(
            [q.new_real_r0, q.new_real_r1],
            [U256::from(2_100u16), U256::from(2_900u16)]
        );
        assert_eq!(next, [U256::from(200u8), U256::from(100u8)]);
        assert!(
            quote_smardex_exact_in(
                &ShiftedCpPoolView {
                    real_r1: U256::from(100u8),
                    ..view
                },
                fictitious,
                SwapDirection::ZeroForOne,
                U256::from(100u8),
            )
            .is_err()
        );
    }
}
