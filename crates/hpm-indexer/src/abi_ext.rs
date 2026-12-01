//! Clean-room `alloy-sol-types` view & event interfaces complementing `hpm_protocols::abi`
//! for live pool hydration across all 9 `PoolKindTag` families and incremental log delta sync.
//!
//! Zero BUSL-1.1 source code is vendored (`ADR-017`).

/// Additional ERC-20 metadata views for RPC-only token discovery.
pub mod erc20_ext {
    use alloy_sol_types::sol;

    sol! {
        /// `IERC20Metadata.decimals()`.
        function decimals() external view returns (uint8);
        /// `IERC20Metadata.symbol()`.
        function symbol() external view returns (string memory);
    }
}

/// Additional Uniswap v2 pair & factory view/event interfaces.
pub mod univ2_ext {
    use alloy_sol_types::sol;

    sol! {
        /// Canonical AMM pool `token0()` getter (`UniV2`, `SolidlyV2`, `UniV3`, `AeroCL`).
        function token0() external view returns (address);
        /// Canonical AMM pool `token1()` getter (`UniV2`, `SolidlyV2`, `UniV3`, `AeroCL`).
        function token1() external view returns (address);
        /// `UniswapV2Factory.allPairsLength()`.
        function allPairsLength() external view returns (uint256);
        /// `UniswapV2Factory.allPairs(uint256)`.
        function allPairs(uint256 index) external view returns (address);
        /// `UniswapV2Pair.Mint`.
        event Mint(address indexed sender, uint256 amount0, uint256 amount1);
        /// `UniswapV2Pair.Burn`.
        event Burn(address indexed sender, uint256 amount0, uint256 amount1, address indexed to);
    }
}

/// Additional Solidly / Aerodrome v2 pool & factory view interfaces.
pub mod solidly_v2_ext {
    use alloy_sol_types::sol;

    sol! {
        /// `SolidlyPool.stable()` (pools that predate the `POOL_TYPE()` label).
        function stable() external view returns (bool);
        /// `POOL_TYPE()`: a pool's kind as a left-aligned ASCII `bytes32` label, `V2_STABLE` or
        /// `V2_VOLATILE` for a Solidly v2 pool (concentrated-liquidity pools report `CL`).
        function POOL_TYPE() external view returns (bytes32);
        /// `PoolFactory.allPools(uint256)`.
        function allPools(uint256 index) external view returns (address);
        /// `PoolFactory.getFee(address,bool)` (fee in 1e4 bps scale on Aerodrome/Velodrome v2).
        function getFee(address pool, bool stable) external view returns (uint256);
    }
}

/// Additional Uniswap v3 pool view & event interfaces (`liquidity`, `fee`, `tickSpacing`,
/// `tickBitmap`, `ticks`, `Mint`, `Burn`).
pub mod univ3_ext {
    use alloy_sol_types::sol;

    sol! {
        /// `UniswapV3Factory.getPool(address,address,uint24)`.
        function getPool(address tokenA, address tokenB, uint24 fee) external view returns (address);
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
        /// `CLFactory.allPoolsLength()`.
        function allPoolsLength() external view returns (uint256);
        /// `CLFactory.allPools(uint256)`.
        function allPools(uint256 index) external view returns (address);
    }
}

/// Curve StableSwap-NG pool & factory view/event interfaces for exact `CurveNgSoA` hydration,
/// factory discovery, and delta sync.
pub mod curve_ng_ext {
    use alloy_sol_types::sol;

    sol! {
        /// `CurveStableSwapNGFactory.pool_count()`.
        function pool_count() external view returns (uint256);
        /// `CurveStableSwapNGFactory.pool_list(uint256)`.
        function pool_list(uint256 index) external view returns (address);
        /// `CurveStableSwapNGFactory.get_n_coins(address)`.
        function get_n_coins(address pool) external view returns (uint256);
        /// `CurveStableSwapNGFactory.get_coins(address)`.
        function get_coins(address pool) external view returns (address[] memory);
        /// `CurveStableSwapNGFactory.is_meta(address)`.
        function is_meta(address pool) external view returns (bool);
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
        /// Curve `StableSwapNG.AddLiquidity`.
        event AddLiquidity(
            address indexed provider,
            uint256[] token_amounts,
            uint256[] fees,
            uint256 invariant,
            uint256 token_supply
        );
        /// Curve `StableSwapNG.RemoveLiquidity`.
        event RemoveLiquidity(
            address indexed provider,
            uint256[] token_amounts,
            uint256[] fees,
            uint256 token_supply
        );
        /// Curve `StableSwapNG.RemoveLiquidityOne`.
        event RemoveLiquidityOne(
            address indexed provider,
            int128 token_id,
            uint256 token_amount,
            uint256 coin_amount,
            uint256 token_supply
        );
        /// Curve `StableSwapNG.RemoveLiquidityImbalance`.
        event RemoveLiquidityImbalance(
            address indexed provider,
            uint256[] token_amounts,
            uint256[] fees,
            uint256 invariant,
            uint256 token_supply
        );
        /// Curve `StableSwapNG.RampA`.
        event RampA(uint256 old_A, uint256 new_A, uint256 initial_time, uint256 future_time);
        /// Curve `StableSwapNG.ApplyNewFee`.
        event ApplyNewFee(uint256 fee, uint256 offpeg_fee_multiplier);
        /// Curve StableSwap-NG Factory `MetaPoolDeployed`.
        event MetaPoolDeployed(address coin, address base_pool, uint256 A, uint256 fee, address deployer);
    }
}

/// Balancer v2 (`IVault`) & v3 (`IVaultExtension`) view & event interfaces for exact `BalancerSoA`
/// hydration (`M16`), discovery, and delta sync.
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
        /// Balancer V2 `IVault.PoolBalanceChanged`.
        event PoolBalanceChanged(
            bytes32 indexed poolId,
            address indexed liquidityProvider,
            address[] tokens,
            int256[] deltas,
            uint256[] protocolFeeAmounts
        );
        /// Balancer V2 `IVault.PoolRegistered`.
        event PoolRegistered(bytes32 indexed poolId, address indexed poolAddress, uint8 specialization);
        /// Balancer V3 `IVault.PoolInitialized(address)`.
        event PoolInitialized(address indexed pool);
        /// Balancer V3 `IVault.LiquidityAdded`.
        event LiquidityAdded(
            address indexed pool,
            address indexed liquidityProvider,
            uint8 indexed kind,
            uint256 totalSupply,
            uint256[] amountsAddedRaw,
            uint256[] swapFeeAmountsRaw
        );
        /// Balancer V3 `IVault.LiquidityRemoved`.
        event LiquidityRemoved(
            address indexed pool,
            address indexed liquidityProvider,
            uint8 indexed kind,
            uint256 totalSupply,
            uint256[] amountsRemovedRaw,
            uint256[] swapFeeAmountsRaw
        );
        /// Balancer V3 `IVault.AggregateSwapFeePercentageChanged`.
        event AggregateSwapFeePercentageChanged(
            address indexed pool,
            uint256 aggregateSwapFeePercentage
        );
    }
}

/// Pendle v3/v4 Market structured `readState(address)` view & event interfaces matching `MarketState`.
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
        /// `PendleMarketV3.Mint`.
        event Mint(address indexed receiver, uint256 netLpMinted, uint256 netSyUsed, uint256 netPtUsed);
        /// `PendleMarketV3.Burn`.
        event Burn(
            address indexed receiverSy,
            address indexed receiverPt,
            uint256 netLpBurned,
            uint256 netSyOut,
            uint256 netPtOut
        );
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
