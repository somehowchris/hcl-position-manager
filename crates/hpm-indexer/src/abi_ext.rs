//! Clean-room `alloy-sol-types` view & event interfaces complementing `hpm_protocols::abi`
//! for live pool hydration across all 9 `PoolKindTag` families and incremental log delta sync.
//!
//! Zero BUSL-1.1 source code is vendored (`ADR-017`).

/// Additional Uniswap v2 pair view/event interfaces.
pub mod univ2_ext {
    use alloy_sol_types::sol;

    sol! {
        /// Canonical AMM pool `token0()` getter (`UniV2`, `SolidlyV2`, `UniV3`, `AeroCL`).
        function token0() external view returns (address);
        /// Canonical AMM pool `token1()` getter (`UniV2`, `SolidlyV2`, `UniV3`, `AeroCL`).
        function token1() external view returns (address);
        /// `UniswapV2Pair.Mint`.
        event Mint(address indexed sender, uint256 amount0, uint256 amount1);
        /// `UniswapV2Pair.Burn`.
        event Burn(address indexed sender, uint256 amount0, uint256 amount1, address indexed to);
    }
}

/// Additional Solidly / Aerodrome v2 pool view interfaces.
pub mod solidly_v2_ext {
    use alloy_sol_types::sol;

    sol! {
        /// `SolidlyPool.stable()` (pools that predate the `POOL_TYPE()` label).
        function stable() external view returns (bool);
        /// `POOL_TYPE()`: a pool's kind as a left-aligned ASCII `bytes32` label, `V2_STABLE` or
        /// `V2_VOLATILE` for a Solidly v2 pool (concentrated-liquidity pools report `CL`).
        function POOL_TYPE() external view returns (bytes32);
    }
}

/// Additional Uniswap v3 pool view & event interfaces (`liquidity`, `fee`, `tickSpacing`,
/// `tickBitmap`, `ticks`, `Mint`, `Burn`).
pub mod univ3_ext {
    use alloy_sol_types::sol;

    sol! {
        /// `UniswapV3Pool.liquidity()`.
        function liquidity() external view returns (uint128);
        /// `UniswapV3Pool.fee()`.
        function fee() external view returns (uint24);
        /// `UniswapV3Pool.tickSpacing()`.
        function tickSpacing() external view returns (int24);
        /// `UniswapV3Pool.tickBitmap(int16)`.
        function tickBitmap(int16 wordPosition) external view returns (uint256);
        /// `UniswapV3Pool.ticks(int24)`.
        function ticks(int24 tick)
            external
            view
            returns (
                uint128 liquidityGross,
                int128 liquidityNet,
                uint256 feeGrowthOutside0X128,
                uint256 feeGrowthOutside1X128,
                int56 tickCumulativeOutside,
                uint160 secondsPerLiquidityOutsideX128,
                uint32 secondsOutside,
                bool initialized
            );
        /// `UniswapV3Pool.Mint`.
        event Mint(
            address sender,
            address indexed owner,
            int24 indexed tickLower,
            int24 indexed tickUpper,
            uint128 amount,
            uint256 amount0,
            uint256 amount1
        );
        /// `UniswapV3Pool.Burn`.
        event Burn(
            address indexed owner,
            int24 indexed tickLower,
            int24 indexed tickUpper,
            uint128 amount,
            uint256 amount0,
            uint256 amount1
        );
    }
}

/// Aerodrome / Velodrome Slipstream CL pool view interfaces (6-field `slot0()` without `feeProtocol`).
pub mod slipstream_ext {
    use alloy_sol_types::sol;

    sol! {
        /// `CLPool.slot0()` (6 fields: omits `UniV3` `feeProtocol`).
        function slot0()
            external
            view
            returns (
                uint160 sqrtPriceX96,
                int24 tick,
                uint16 observationIndex,
                uint16 observationCardinality,
                uint16 observationCardinalityNext,
                bool unlocked
            );
        /// `CLPool.ticks(int24)`.
        function ticks(int24 tick)
            external
            view
            returns (
                uint128 liquidityGross,
                int128 liquidityNet,
                int128 stakedLiquidityNet,
                uint256 feeGrowthOutside0X128,
                uint256 feeGrowthOutside1X128,
                uint256 rewardGrowthOutsideX128,
                int56 tickCumulativeOutside,
                uint160 secondsPerLiquidityOutsideX128,
                uint32 secondsOutside,
                bool initialized
            );
    }
}

/// Curve StableSwap-NG view interfaces for exact `CurveNgSoA` hydration.
pub mod curve_ng_ext {
    use alloy_sol_types::sol;

    sol! {
        /// `StableSwapNG.coins(uint256)`.
        function coins(uint256 i) external view returns (address);
        /// Curve meta/lending pool `underlying_coins(uint256)`.
        function underlying_coins(uint256 i) external view returns (address);
        /// `StableSwapNG.balances(uint256)`.
        function balances(uint256 i) external view returns (uint256);
        /// `StableSwapNG.stored_rates()`.
        function stored_rates() external view returns (uint256[] memory);
        /// `StableSwapNG.initial_A()`.
        function initial_A() external view returns (uint256);
        /// `StableSwapNG.future_A()`.
        function future_A() external view returns (uint256);
        /// `StableSwapNG.initial_A_time()`.
        function initial_A_time() external view returns (uint256);
        /// `StableSwapNG.future_A_time()`.
        function future_A_time() external view returns (uint256);
        /// `StableSwapNG.fee()`.
        function fee() external view returns (uint256);
        /// `StableSwapNG.offpeg_fee_multiplier()`.
        function offpeg_fee_multiplier() external view returns (uint256);
        /// `StableSwapNG.admin_fee()`.
        function admin_fee() external view returns (uint256);
        /// Curve `TokenExchangeUnderlying` event for meta/lending pool swaps (`R3-M6`).
        event TokenExchangeUnderlying(
            address indexed buyer,
            int128 sold_id,
            uint256 tokens_sold,
            int128 bought_id,
            uint256 tokens_bought
        );
    }
}

/// Balancer v2 (`IVault`) & v3 (`IVaultExtension`) view interfaces for exact `BalancerSoA`
/// hydration (`M16`).
pub mod balancer_ext {
    use alloy_sol_types::sol;

    sol! {
        /// Balancer V2 `BasePool.getVault()`.
        function getVault() external view returns (address);
        /// Balancer V2 `BasePool.getPoolId()`.
        function getPoolId() external view returns (bytes32);
        /// Balancer V2 `IVault.getPoolTokens(bytes32)` (canonical V2 balance getter).
        function getPoolTokens(bytes32 poolId)
            external
            view
            returns (
                address[] memory tokens,
                uint256[] memory balances,
                uint256 lastChangeBlock
            );
        /// Balancer V3 `IVaultExtension.TokenInfo` metadata struct.
        #[derive(Debug, PartialEq, Eq)]
        struct TokenInfo {
            uint8 tokenType;
            address rateProvider;
            bool paysYieldFees;
        }
        /// Balancer V3 `IVaultExtension.getPoolTokenInfo(address)` (canonical V3 balance getter).
        function getPoolTokenInfo(address pool)
            external
            view
            returns (
                address[] memory tokens,
                TokenInfo[] memory tokenInfo,
                uint256[] memory balancesRaw,
                uint256[] memory lastBalancesLiveScaled18
            );
        /// Balancer V3 `IVaultExtension.getPoolTokenRates(address)`.
        function getPoolTokenRates(address pool)
            external
            view
            returns (
                uint256[] memory decimalScalingFactors,
                uint256[] memory tokenRates
            );
        /// Balancer V3 `IVaultExtension.getStaticSwapFeePercentage(address)`.
        function getStaticSwapFeePercentage(address pool) external view returns (uint256);
        /// `WeightedPool.getNormalizedWeights()`.
        function getNormalizedWeights() external view returns (uint256[] memory);
        /// Balancer V2 `BalancerPool.getScalingFactors()`.
        function getScalingFactors() external view returns (uint256[] memory);
        /// Balancer V2 `BalancerPool.getSwapFeePercentage()`.
        function getSwapFeePercentage() external view returns (uint256);
        /// `StablePool.getAmplificationParameter()`.
        function getAmplificationParameter() external view returns (uint256 value, bool isUpdating, uint256 precision);
        /// Balancer V2 `IVault.Swap(bytes32,address,address,uint256,uint256)` (`R3-M6`).
        event Swap(
            bytes32 indexed poolId,
            address indexed tokenIn,
            address indexed tokenOut,
            uint256 amountIn,
            uint256 amountOut
        );
    }
}

/// Pendle v3/v4 Market structured `readState(address)` view interface matching `MarketState`.
pub mod pendle_ext {
    use alloy_sol_types::sol;

    sol! {
        /// Canonical Pendle v3/v4 `MarketState` struct returned by `readState(address)`.
        #[derive(Debug, PartialEq, Eq)]
        struct MarketState {
            int256 totalPt;
            int256 totalSy;
            int256 totalLp;
            address treasury;
            int256 scalarRoot;
            uint256 expiry;
            uint256 lnFeeRateRoot;
            uint256 reserveFeePercent;
            uint256 lastLnImpliedRate;
        }

        /// `PendleMarketV3.readState(address)` with structured `MarketState` return tuple.
        function readState(address router) external view returns (MarketState memory state);
    }
}

/// Protocol incentive claim event signatures for generalized wallet discovery.
pub mod rewards_ext {
    use alloy_sol_types::sol;

    sol! {
        /// Solidly / Velodrome / Aerodrome Gauge `ClaimRewards(address,uint256)`.
        event ClaimRewards(address indexed from, uint256 amount);
    }
}
