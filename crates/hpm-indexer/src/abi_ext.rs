//! Clean-room `alloy-sol-types` view & event interfaces complementing `hpm_protocols::abi`
//! for live pool hydration across all 14 `PoolKindTag` families (29 verified protocols) and
//! incremental log delta sync.
//!
//! Zero BUSL-1.1 source code is vendored (`ADR-017`).

use alloy_primitives::{B256, LogData};
use alloy_sol_types::{Result, SolEvent as _};
use hpm_protocols::abi::uniswap_v3;

/// `Swap` of Uniswap v3 style pools, as the registered forks emit it.
///
/// A fork that adds a field to an event gives it another `topic0`. Logs are requested by `topic0`,
/// so an event missing here never arrives, and the pool silently keeps its old state.
pub(crate) const V3_SWAP_TOPIC0S: [B256; 2] = [
    uniswap_v3::Swap::SIGNATURE_HASH,
    pancake_v3_ext::Swap::SIGNATURE_HASH,
];

/// `Mint` of Uniswap v3 style pools, like [`V3_SWAP_TOPIC0S`].
pub(crate) const V3_MINT_TOPIC0S: [B256; 2] = [
    univ3_ext::Mint::SIGNATURE_HASH,
    ramses_v3_ext::Mint::SIGNATURE_HASH,
];

/// The swap that `log` reports, or `None` if it is another event.
pub(crate) fn decode_v3_swap(log: &LogData) -> Option<Result<uniswap_v3::Swap>> {
    let topic0 = *log.topics().first()?;
    if topic0 == uniswap_v3::Swap::SIGNATURE_HASH {
        Some(uniswap_v3::Swap::decode_log_data(log))
    } else if topic0 == pancake_v3_ext::Swap::SIGNATURE_HASH {
        Some(
            pancake_v3_ext::Swap::decode_log_data(log).map(|swap| uniswap_v3::Swap {
                sender: swap.sender,
                recipient: swap.recipient,
                amount0: swap.amount0,
                amount1: swap.amount1,
                sqrtPriceX96: swap.sqrtPriceX96,
                liquidity: swap.liquidity,
                tick: swap.tick,
            }),
        )
    } else {
        None
    }
}

/// The mint that `log` reports, or `None` if it is another event.
pub(crate) fn decode_v3_mint(log: &LogData) -> Option<Result<univ3_ext::Mint>> {
    let topic0 = *log.topics().first()?;
    if topic0 == univ3_ext::Mint::SIGNATURE_HASH {
        Some(univ3_ext::Mint::decode_log_data(log))
    } else if topic0 == ramses_v3_ext::Mint::SIGNATURE_HASH {
        Some(
            ramses_v3_ext::Mint::decode_log_data(log).map(|mint| univ3_ext::Mint {
                sender: mint.sender,
                owner: mint.owner,
                tickLower: mint.tickLower,
                tickUpper: mint.tickUpper,
                amount: mint.amount,
                amount0: mint.amount0,
                amount1: mint.amount1,
            }),
        )
    } else {
        None
    }
}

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
        /// `UniswapV2Factory.getPair(address,address)`.
        function getPair(address tokenA, address tokenB) external view returns (address);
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
        /// `PoolFactory.getPool(address,address,bool)`.
        function getPool(address tokenA, address tokenB, bool stable) external view returns (address);
        /// `FactoryRegistry.poolFactories()`.
        function poolFactories() external view returns (address[] memory);
        /// Aero.xyz registry of authorized target factories.
        function targetFactories() external view returns (address[] memory);
        /// `PoolFactory.getFee(address,bool)` (fee in 1e4 bps scale on Aerodrome/Velodrome v2).
        function getFee(address pool, bool stable) external view returns (uint256);
        /// Aero.xyz `DynamicSwapFeeHook.dynamicFeeConfig(address)`.
        function dynamicFeeConfig(address _pool)
            external
            view
            returns (
                uint24 _baseFee,
                uint24 _feeCap,
                uint64 _scalingFactor,
                bool _initialFeeEnabled,
                uint24 _initialFee
            );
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
        /// `ITickLens.PopulatedTick` returned by `TickLens.getPopulatedTicksInWord(address,int16)`.
        #[derive(Debug, PartialEq, Eq)]
        struct PopulatedTick {
            int24 tick;
            int128 liquidityNet;
            uint128 liquidityGross;
        }
        /// `ITickLens.getPopulatedTicksInWord(address,int16)` (returns populated ticks in
        /// descending tick order within the requested 256-bit bitmap word).
        function getPopulatedTicksInWord(address pool, int16 tickBitmapIndex)
            external
            view
            returns (PopulatedTick[] memory populatedTicks);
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

/// `PancakeSwap` v3 pool event that differs from Uniswap v3. `Mint` and `Burn` are the same.
pub mod pancake_v3_ext {
    use alloy_sol_types::sol;

    sol! {
        /// `PancakeV3Pool.Swap`: the event of Uniswap v3 with two protocol fee fields appended.
        event Swap(
            address indexed sender,
            address indexed recipient,
            int256 amount0,
            int256 amount1,
            uint160 sqrtPriceX96,
            uint128 liquidity,
            int24 tick,
            uint128 protocolFeesToken0,
            uint128 protocolFeesToken1
        );
    }
}

/// Ramses v3 CL pool event that differs from Uniswap v3. `Swap` and `Burn` are the same.
pub mod ramses_v3_ext {
    use alloy_sol_types::sol;

    sol! {
        /// `RamsesV3Pool.Mint`: the event of Uniswap v3 with the position index added.
        event Mint(
            address sender,
            address indexed owner,
            uint256 index,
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
        /// `CLFactory.getPool(address,address,int24)`.
        function getPool(address tokenA, address tokenB, int24 tickSpacing) external view returns (address);
    }
}

/// Curve `StableSwap`-NG pool & factory view/event interfaces for exact `CurveNgSoA` hydration,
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
        /// Curve factory or `MetaRegistry` base pool address.
        function get_base_pool(address pool) external view returns (address);
        /// Native stable metapool base pool address.
        function base_pool() external view returns (address);
        /// Curve `MetaRegistry` underlying coin slots.
        function get_underlying_coins(address pool) external view returns (address[8] memory);
        /// Curve `MetaRegistry` exchange indices, with underlying marker.
        function get_coin_indices(address pool, address from, address to) external view
            returns (int128 i, int128 j, bool underlying);
        /// Curve `MetaRegistry` LP token.
        function get_lp_token(address pool) external view returns (address);
        /// Timestamp at which a legacy metapool last cached its base virtual price.
        function base_cache_updated() external view returns (uint256);
        /// Curve metapool cached virtual price of the base pool.
        function base_virtual_price() external view returns (uint256);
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
        /// Curve `StableSwap`-NG Factory `MetaPoolDeployed`.
        event MetaPoolDeployed(address coin, address base_pool, uint256 A, uint256 fee, address deployer);
        /// Curve `AddressProviderNG.get_address(uint256)`.
        function get_address(uint256 id) external view returns (address);
        /// Factory pair lookup by index within matching pools.
        function find_pool_for_coins(address from, address to, uint256 index) external view returns (address);
        /// Curve `MetaRegistry.find_pools_for_coins(address,address)`.
        function find_pools_for_coins(address _from, address _to) external view returns (address[] memory);
        /// Curve `MetaRegistry.get_pool_from_lp_token(address)`.
        function get_pool_from_lp_token(address _token) external view returns (address);
        /// Curve `StableSwap.A_precise()`.
        function A_precise() external view returns (uint256);
        /// Curve `StableSwap.A()` / `CryptoSwap.A()`.
        function A() external view returns (uint256);
        /// Curve `StableSwap.get_virtual_price()`.
        function get_virtual_price() external view returns (uint256);
    }
}

/// Legacy Vyper `StableSwap` pools take signed coin indices.
pub mod curve_legacy {
    use alloy_sol_types::sol;

    sol! {
        /// Wrapped coin at the native signed index.
        function coins(int128 index) external view returns (address);
        /// Swap-accounted reserve at the native signed index.
        function balances(int128 index) external view returns (uint256);
    }
}

/// Curve `CryptoSwap` v2 / TwoCrypto-NG / TriCrypto-NG view interfaces.
pub mod curve_crypto_ext {
    use alloy_sol_types::sol;

    sol! {
        /// `TwoCryptoNG.gamma()` / `TriCryptoNG.gamma()`.
        function gamma() external view returns (uint256);
        /// `TwoCryptoNG.D()` / `TriCryptoNG.D()`.
        function D() external view returns (uint256);
        /// End timestamp of the active A/gamma ramp.
        function future_A_gamma_time() external view returns (uint256);
        /// Fixed admin fee of `CryptoSwap` NG pools.
        function ADMIN_FEE() external view returns (uint256);
        /// `TwoCryptoNG.price_scale()` (2-coin zero-arg getter).
        function price_scale() external view returns (uint256);
        /// `TwoCryptoNG.mid_fee()` / `TriCryptoNG.mid_fee()`.
        function mid_fee() external view returns (uint256);
        /// `TwoCryptoNG.out_fee()` / `TriCryptoNG.out_fee()`.
        function out_fee() external view returns (uint256);
        /// `TwoCryptoNG.fee_gamma()` / `TriCryptoNG.fee_gamma()`.
        function fee_gamma() external view returns (uint256);
    }

    /// 3-coin indexed `price_scale(uint256)` getter (separated to avoid overload collision).
    pub mod indexed_price_scale {
        use alloy_sol_types::sol;

        sol! {
            /// `TriCryptoNG.price_scale(uint256)`.
            function price_scale(uint256 k) external view returns (uint256);
        }
    }
}

/// Convex Finance `Booster` view interfaces linking Curve LP tokens to underlying Curve pools.
pub mod convex_ext {
    use alloy_sol_types::sol;

    sol! {
        /// `Booster.poolLength()`.
        function poolLength() external view returns (uint256);
        /// `Booster.poolInfo(uint256)`.
        function poolInfo(uint256 pid)
            external
            view
            returns (
                address lptoken,
                address token,
                address gauge,
                address crvRewards,
                address stash,
                bool shutdown
            );
        /// Depositor input token.
        function crv() external view returns (address);
        /// Depositor receipt token.
        function minter() external view returns (address);
        /// Fee paid on a deposit that defers locking, in basis points.
        function lockIncentive() external view returns (uint256);
    }

    /// Convex sidechain-platform Booster ABI deployed on Arbitrum.
    pub mod sidechain {
        use alloy_sol_types::sol;

        sol! {
            /// LP token, gauge, rewards receipt, shutdown flag, and Curve factory.
            function poolInfo(uint256 pid) external view returns (
                address lptoken, address gauge, address crvRewards, bool shutdown, address factory
            );
        }
    }
}

/// Algebra v1.9 / Integral dynamic-fee CLMM factory & pool view/event interfaces.
pub mod algebra_ext {
    use alloy_sol_types::sol;

    sol! {
        /// `AlgebraFactory.poolByPair(address,address)`.
        function poolByPair(address tokenA, address tokenB) external view returns (address);
        /// `AlgebraPool.globalState()` (Algebra v1.9: Camelot v3 / `SwapBased`).
        function globalState()
            external
            view
            returns (
                uint160 price,
                int24 tick,
                uint16 feeZto,
                uint16 feeOtz,
                uint16 timepointIndex,
                uint8 communityFeeToken0,
                uint8 communityFeeToken1,
                bool unlocked
            );
        /// Compressed Algebra v1 tick bitmap.
        function tickTable(int16 word) external view returns (uint256);
        /// `AlgebraFactory.Pool(address,address,address)`.
        event Pool(address indexed token0, address indexed token1, address pool);
    }

    /// Algebra Integral 6-field `globalState()` variant.
    pub mod integral {
        use alloy_sol_types::sol;

        sol! {
            /// `AlgebraIntegralPool.globalState()`.
            function globalState()
                external
                view
                returns (
                    uint160 price,
                    int24 tick,
                    uint16 lastFee,
                    uint8 pluginConfig,
                    uint16 communityFee,
                    bool unlocked
                );
        }
    }
}

/// Alternate Solidly factory fee interface.
pub mod solidly_single_fee {
    use alloy_sol_types::sol;

    sol! {
        /// Factory fee for a single pool in basis points.
        function getFee(address pool) external view returns (uint256);
    }
}

/// Camelot and Fraxswap constant-product family state.
pub mod specialized_v2 {
    use alloy_sol_types::sol;

    sol! {
        /// Camelot's current curve selector.
        function stableSwap() external view returns (bool);
        /// Camelot fee units for token 0 input (1e5 = 100%).
        function token0FeePercent() external view returns (uint16);
        /// Camelot fee units for token 1 input (1e5 = 100%).
        function token1FeePercent() external view returns (uint16);
        /// Fraxswap input multiplier in basis points.
        function fee() external view returns (uint256);
        /// Native pool factory address.
        function factory() external view returns (address);
    }
}

/// `KyberSwap` Elastic pool state.
pub mod kyber_elastic {
    use alloy_sol_types::sol;

    sol! {
        /// Native price state, with nearest initialized tick and lock flag.
        function getPoolState() external view returns (
            uint160 sqrtP, int24 currentTick, int24 nearestCurrentTick, bool locked
        );
        /// Native base and reinvestment liquidity.
        function getLiquidityState() external view returns (uint128 baseL, uint128 reinvestL, uint128 reinvestLLast);
        /// Swap fee in Kyber's 100,000-unit scale.
        function swapFeeUnits() external view returns (uint24);
        /// Native tick interval.
        function tickDistance() external view returns (int24);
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
        /// Balancer V3 Vault hooks and callback flags for a registered pool.
        function getHooksConfig(address pool) external view returns (
            bool enableHookAdjustedAmounts,
            bool shouldCallBeforeInitialize,
            bool shouldCallAfterInitialize,
            bool shouldCallComputeDynamicSwapFee,
            bool shouldCallBeforeSwap,
            bool shouldCallAfterSwap,
            bool shouldCallBeforeAddLiquidity,
            bool shouldCallAfterAddLiquidity,
            bool shouldCallBeforeRemoveLiquidity,
            bool shouldCallAfterRemoveLiquidity,
            address hooksContract
        );
        /// Balancer V3 `StableSurgeHook.getMaxSurgeFeePercentage(address)`.
        function getMaxSurgeFeePercentage(address pool) external view returns (uint256);
        /// Balancer V3 `StableSurgeHook.getSurgeThresholdPercentage(address)`.
        function getSurgeThresholdPercentage(address pool) external view returns (uint256);
        /// Balancer V3 `ReClammPool.computeCurrentVirtualBalances()`.
        function computeCurrentVirtualBalances()
            external
            view
            returns (
                uint256 currentVirtualBalanceA,
                uint256 currentVirtualBalanceB,
                bool changed
            );
        /// Gyroscope 2-CLP `getSqrtParameters()`.
        function getSqrtParameters() external view returns (uint256 sqrtAlpha, uint256 sqrtBeta);
        /// Gyroscope 3-CLP `getRoot3Alpha()`.
        function getRoot3Alpha() external view returns (uint256 root3Alpha);
        /// Gyroscope E-CLP `Params` struct (`1e18` signed fixed-point).
        #[derive(Debug, PartialEq, Eq)]
        struct EclpParams {
            int256 alpha;
            int256 beta;
            int256 c;
            int256 s;
            int256 lambda;
        }
        /// Gyroscope E-CLP `DerivedParams` struct (`1e38` signed fixed-point).
        #[derive(Debug, PartialEq, Eq)]
        struct EclpDerivedParams {
            int256 tauAlphaX;
            int256 tauAlphaY;
            int256 tauBetaX;
            int256 tauBetaY;
            int256 u;
            int256 v;
            int256 w;
            int256 z;
            int256 dSq;
        }
        /// Gyroscope E-CLP `getECLPParams()`.
        function getECLPParams()
            external
            view
            returns (EclpParams memory params, EclpDerivedParams memory d);
        /// `CoW` AMM `BCoWFactory.LOG_NEW_POOL`.
        event LOG_NEW_POOL(address indexed caller, address indexed pool);
        /// Whether the native pool is finalized.
        function isFinalized() external view returns (bool);
        /// `CoW` AMM `BCoWPool.getFinalTokens()`.
        function getFinalTokens() external view returns (address[] memory);
        /// `CoW` AMM `BCoWPool.getBalance(address)`.
        function getBalance(address token) external view returns (uint256);
        /// `CoW` AMM `BCoWPool.getNormalizedWeight(address)`.
        function getNormalizedWeight(address token) external view returns (uint256);
        /// `CoW` AMM `BCoWPool.getSwapFee()`.
        function getSwapFee() external view returns (uint256);
    }
}

/// Discrete-bin AMM view & discovery interfaces (Trader Joe / LFJ Liquidity Book v2.1/v2.2 &
/// Maverick v1/v2).
pub mod discrete_bin_ext {
    use alloy_sol_types::sol;

    sol! {
        /// Trader Joe / LFJ `ILBFactory.LBPairInformation`.
        #[derive(Debug, PartialEq, Eq)]
        struct LBPairInformation {
            uint16 binStep;
            address lbPair;
            bool createdByOwner;
            bool ignoredForRouting;
        }

        /// `ILBFactory.getNumberOfLBPairs()`.
        function getNumberOfLBPairs() external view returns (uint256);
        /// `ILBFactory.getLBPairAtIndex(uint256)`.
        function getLBPairAtIndex(uint256 index) external view returns (address);
        /// `ILBFactory.getAllLBPairs(address,address)`.
        function getAllLBPairs(address tokenX, address tokenY)
            external
            view
            returns (LBPairInformation[] memory lbPairsAvailable);
        /// `ILBPair.getTokenX()`.
        function getTokenX() external view returns (address);
        /// `ILBPair.getTokenY()`.
        function getTokenY() external view returns (address);
        /// `ILBPair.getActiveId()`.
        function getActiveId() external view returns (uint24);
        /// `ILBPair.getBinStep()`.
        function getBinStep() external view returns (uint16);
        /// `ILBPair.getStaticFeeParameters()`.
        function getStaticFeeParameters()
            external
            view
            returns (
                uint16 baseFactor,
                uint16 filterPeriod,
                uint16 decayPeriod,
                uint16 reductionFactor,
                uint24 variableFeeControl,
                uint16 protocolShare,
                uint24 maxVolatilityAccumulator
            );
        /// `ILBPair.getVariableFeeParameters()`.
        function getVariableFeeParameters()
            external
            view
            returns (
                uint24 volatilityAccumulator,
                uint24 volatilityReference,
                uint24 idReference,
                uint40 timeOfLastUpdate
            );
        /// `ILBPair.getBin(uint24)`.
        function getBin(uint24 id) external view returns (uint128 binReserveX, uint128 binReserveY);
        /// `ILBPair.getNextNonEmptyBin(bool,uint24)`.
        function getNextNonEmptyBin(bool swapForY, uint24 id) external view returns (uint24 nextId);

        /// `IMaverickV2Factory.poolCount()`.
        function poolCount() external view returns (uint256);
        /// `IMaverickV2Factory.lookup(uint256,uint256)`.
        function lookup(uint256 startIndex, uint256 endIndex) external view returns (address[] memory);
        /// `IMaverickV2Pool.tokenA()`.
        function tokenA() external view returns (address);
        /// `IMaverickV2Pool.tokenB()`.
        function tokenB() external view returns (address);
        /// `IMaverickV2Pool.tickSpacing()`.
        function tickSpacing() external view returns (uint256);
        /// `IMaverickV2Pool.fee(bool)`.
        function fee(bool tokenAIn) external view returns (uint256);
        /// `IMaverickV2Pool.getState()`.
        function getState()
            external
            view
            returns (
                uint128 reserveA,
                uint128 reserveB,
                int64 lastTwaD8,
                int64 lastLogPriceD8,
                uint40 lastTimestamp,
                int32 activeTick,
                bool isLocked,
                uint32 binCounter,
                uint8 protocolFeeRatioD3
            );
        /// `IMaverickV2Pool.getTick(int32)`.
        function getTick(int32 tick)
            external
            view
            returns (
                uint128 reserveA,
                uint128 reserveB,
                uint128 totalSupply,
                uint32[4] binIdsByTick
            );
    }

    /// Pair-scoped `IMaverickV2Factory.lookup(address,address,uint256,uint256)` overload.
    pub mod maverick_pair_lookup {
        use alloy_sol_types::sol;

        sol! {
            /// `IMaverickV2Factory.lookup(address,address,uint256,uint256)`.
            function lookup(
                address tokenA,
                address tokenB,
                uint256 startIndex,
                uint256 endIndex
            ) external view returns (address[] memory);
        }
    }
}

/// Proactive / oracle-guided market maker view & event interfaces (DODO DVM/DSP & `WOOFi` sPMM).
pub mod pmm_ext {
    use alloy_sol_types::sol;

    sol! {
        /// `IDodoFactory.getDODOPool(address,address)`.
        function getDODOPool(address baseToken, address quoteToken)
            external
            view
            returns (address[] memory machines);
        /// `IDodoPool._BASE_TOKEN_()`.
        function _BASE_TOKEN_() external view returns (address);
        /// `IDodoPool._QUOTE_TOKEN_()`.
        function _QUOTE_TOKEN_() external view returns (address);
        /// `IDodoPool.getPMMState()`.
        function getPMMState()
            external
            view
            returns (
                uint256 i,
                uint256 K,
                uint256 B,
                uint256 Q,
                uint256 B0,
                uint256 Q0,
                uint256 R
            );
        /// Native DODO v2 state view with a flat ABI return tuple.
        function getPMMStateForCall() external view returns (
            uint256 i, uint256 K, uint256 B, uint256 Q, uint256 B0, uint256 Q0, uint256 R
        );
        /// LP and maintainer fee for the default trader, in WAD.
        function getUserFeeRate(address trader) external view returns (uint256 lpFeeRate, uint256 mtFeeRate);
        /// `IDodoPool._LP_FEE_RATE_()`.
        function _LP_FEE_RATE_() external view returns (uint256);
        /// `IDodoPool._MT_FEE_RATE_()`.
        function _MT_FEE_RATE_() external view returns (uint256);
        /// `IDVMFactory.NewDVM`.
        event NewDVM(address baseToken, address quoteToken, address creator, address dvm);
        /// `IDSPFactory.NewDSP`.
        event NewDSP(address baseToken, address quoteToken, address creator, address dsp);

        /// `IWooRouterV2.wooPool()`.
        function wooPool() external view returns (address);
        /// `IWooPPV2.quoteToken()`.
        function quoteToken() external view returns (address);
        /// `IWooPPV2.wooracle()`.
        function wooracle() external view returns (address);
        /// `IWooPPV2.tokenInfos(address)`.
        function tokenInfos(address token) external view returns (uint192 reserve, uint16 feeRate, uint128 maxGamma, uint128 maxNotionalSwap);
        /// Wooracle V2 effective state including its reference-price feasibility check.
        function state(address base)
            external view returns (uint128 price, uint64 spread, uint64 coeff, bool woFeasible);
        /// Precision of the raw Wooracle price.
        function decimals(address base) external view returns (uint8);
        /// `IWooracleV2.woState(address)`.
        function woState(address base)
            external
            view
            returns (uint128 price, uint64 spread, uint64 coeff, bool woFeasible);
    }
}

/// Shifted constant-product & singleton view/event interfaces (Fluid DEX, `KyberSwap` DMM,
/// `SmarDex`, Fraxswap TWAMM, Bancor v3, Carbon `DeFi`, Ambient, Ekubo).
pub mod shifted_cp_ext {
    use alloy_sol_types::sol;

    sol! {
        /// Resolver collateral curve reserves scaled to 1e12.
        struct FluidCollateralReserves { uint256 real0; uint256 real1; uint256 imaginary0; uint256 imaginary1; }
        /// Resolver debt curve reserves scaled to 1e12.
        struct FluidDebtReserves { uint256 debt0; uint256 debt1; uint256 real0; uint256 real1; uint256 imaginary0; uint256 imaginary1; }
        /// Current and expanded availability, in atomic token units.
        struct FluidTokenLimit { uint256 available; uint256 expandsTo; uint256 expandDuration; }
        /// Per-token collateral withdrawal and debt borrowing limits.
        struct FluidDexLimits {
            FluidTokenLimit withdrawable0;
            FluidTokenLimit withdrawable1;
            FluidTokenLimit borrowable0;
            FluidTokenLimit borrowable1;
        }
        /// Snapshot of a Fluid DEX T1 pool and both curves.
        struct FluidPoolReserves {
            address pool;
            address token0;
            address token1;
            uint256 fee;
            uint256 centerPrice;
            FluidCollateralReserves collateral;
            FluidDebtReserves debt;
            FluidDexLimits limits;
        }
        /// Verified `DexReservesResolver` view (simulated with pinned `eth_call`).
        function getPoolReservesAdjusted(address pool) external returns (FluidPoolReserves memory);
        /// Native Fluid DEX storage accessor.
        function readFromStorage(bytes32 slot) external view returns (uint256);
        /// Ordered Fluid DEX tokens from the deployed resolver.
        function getPoolTokens(address pool) external view returns (address token0, address token1);
        /// Current Fluid DEX fee in ppm from the deployed resolver.
        function getPoolFee(address pool) external view returns (uint256);
        /// Curve parameters and inventory of one Carbon strategy order.
        struct CarbonOrder { uint128 y; uint128 z; uint64 A; uint64 B; }
        /// Carbon Controller strategy keyed by its full uint256 ID.
        struct CarbonStrategy { uint256 id; address owner; address[2] tokens; CarbonOrder[2] orders; }
        /// Paginates the strategies in a verified pair.
        function strategiesByPair(address token0, address token1, uint256 startIndex, uint256 endIndex)
            external view returns (CarbonStrategy[] memory);
        /// Refreshes an existing Carbon strategy by its full ID.
        function strategy(uint256 id) external view returns (CarbonStrategy memory);
        /// Per-pair Carbon trading fee in ppm.
        function pairTradingFeePPM(address token0, address token1) external view returns (uint32);
        /// `IFluidDexFactory.totalDexes()`.
        function totalDexes() external view returns (uint256);
        /// `IFluidDexFactory.getDexAddress(uint256)`.
        function getDexAddress(uint256 dexId) external view returns (address);
        /// `IFluidDex.constantsView()` (compact head fields).
        function constantsView()
            external
            view
            returns (
                uint256 dexId,
                address liquidity,
                address factory,
                address adminImplementation,
                address deployerContract,
                address token0,
                address token1,
                uint256 fee
            );
        /// `IKyberDmmFactory.getPools(address,address)`.
        function getPools(address token0, address token1) external view returns (address[] memory);
        /// `IKyberDmmPool.getTradeInfo()`.
        function getTradeInfo()
            external
            view
            returns (
                uint112 _vReserve0,
                uint112 _vReserve1,
                uint112 reserve0,
                uint112 reserve1,
                uint256 feeInPrecision
            );
        /// `IFraxswapPair.getReserveAfterTwamm(uint256)`.
        function getReserveAfterTwamm(uint256 blockTimestamp)
            external
            view
            returns (
                uint112 _reserve0,
                uint112 _reserve1,
                uint256 lastVirtualOrderTimestamp,
                uint112 _twammReserve0,
                uint112 _twammReserve1
            );
        /// `IBancorNetwork.liquidityPools()`.
        function liquidityPools() external view returns (address[] memory);
        /// `PoolCollection` supporting a Bancor Network base token.
        function collectionByPool(address pool) external view returns (address);
        /// Current fee for an enabled `PoolCollection` base token.
        function tradingFeePPM(address pool) external view returns (uint32);
        /// Bancor `PoolCollection` trading inventory and total staked balance.
        function poolLiquidity(address pool) external view returns (
            uint128 bntTradingLiquidity, uint128 baseTokenTradingLiquidity, uint256 stakedBalance
        );
        /// Whether the `PoolCollection` allows spot trading.
        function tradingEnabled(address pool) external view returns (bool);
        /// `IBancorNetwork.tradingLiquidity(address)`.
        function tradingLiquidity(address pool)
            external
            view
            returns (uint128 bntTradingLiquidity, uint128 baseTokenTradingLiquidity);
        /// `ICarbonController.pairs()`.
        function pairs() external view returns (address[2][] memory);
        /// `ICrocQuery.queryPrice(address,address,uint256)`.
        function queryPrice(address base, address quote, uint256 poolIdx)
            external
            view
            returns (uint128);
        /// `ICrocQuery.queryLiquidity(address,address,uint256)`.
        function queryLiquidity(address base, address quote, uint256 poolIdx)
            external
            view
            returns (uint128);
        /// `IEkuboCore.PoolInitialized` (indexed `poolId`).
        event PoolInitialized(bytes32 poolId, address token0, address token1, int32 tick, uint192 sqrtRatio);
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

/// Native AMM singleton pool identities and pinned view calls.
pub mod singleton_ext {
    use alloy_sol_types::sol;

    sol! {
        /// Ambient `CrocQuery` liquidity curve.
        function queryCurve(address base, address quote, uint256 poolIdx)
            external view returns (uint128 priceRoot, uint128 ambientSeeds, uint128 concLiq,
                uint64 seedDeflator, uint64 concGrowth);
        /// Ambient's active liquidity, including inflated ambient liquidity.
        function queryLiquidity(address base, address quote, uint256 poolIdx) external view returns (uint128);
        /// Ambient's native tick.
        function queryCurveTick(address base, address quote, uint256 poolIdx) external view returns (int24);
        /// Ambient's current fee and tick-size parameters.
        function queryPoolParams(address base, address quote, uint256 poolIdx)
            external view returns (uint8 schema, uint16 feeRate, uint8 protocolTake, uint16 tickSize,
                uint8 jitThresh, uint8 knockoutBits, uint8 oracleFlags);

        /// Ekubo EVM Core pool key.
        struct EkuboPoolKey { address token0; address token1; bytes32 config; }
        /// Ekubo EVM Core registration event.
        event PoolInitialized(bytes32 poolId, EkuboPoolKey poolKey, int32 tick, uint96 sqrtRatio);

        /// Infinity CL pool liquidity.
        function getLiquidity(bytes32 id) external view returns (uint128);
        /// Infinity CL pool bitmap word.
        function getPoolBitmapInfo(bytes32 id, int16 word) external view returns (uint256);
        /// Infinity CL pool tick.
        function getPoolTickInfo(bytes32 id, int24 tick) external view
            returns (uint128 liquidityGross, int128 liquidityNet, uint256 feeGrowth0, uint256 feeGrowth1);
        /// Infinity Bin pool reserves.
        function getBin(bytes32 id, uint24 binId) external view
            returns (uint128 binReserveX, uint128 binReserveY, uint256 binLiquidity, uint256 totalShares);
    }

    /// Infinity CL registration and price state.
    pub mod infinity_cl {
        use alloy_sol_types::sol;

        sol! {
            /// Pool key registration.
            event Initialize(bytes32 indexed id, address indexed currency0, address indexed currency1,
                address hooks, uint24 fee, bytes32 parameters, uint160 sqrtPriceX96, int24 tick);
            /// Price, tick and combined fee components from the CL manager.
            function getSlot0(bytes32 id) external view
                returns (uint160 sqrtPriceX96, int24 tick, uint24 protocolFee, uint24 lpFee);
        }
    }

    /// Infinity Bin registration and active ID.
    pub mod infinity_bin {
        use alloy_sol_types::sol;

        sol! {
            /// Pool key registration.
            event Initialize(bytes32 indexed id, address indexed currency0, address indexed currency1,
                address hooks, uint24 fee, bytes32 parameters, uint24 activeId);
            /// Active bin and combined fee components from the Bin manager.
            function getSlot0(bytes32 id) external view
                returns (uint24 activeId, uint24 protocolFee, uint24 lpFee);
        }
    }
}
