//! Clean-room `alloy-sol-types` ABI interfaces matching `contracts/abis/` 1:1.
//!
//! Every contract namespace lives in its own module so overloaded Solidity signatures (`deposit`,
//! `withdraw`, `supply`, `borrow`, `repay`, `redeem`, `Swap`, `PoolCreated`) preserve their exact
//! canonical 4-byte selectors and 32-byte event `topic0` hashes byte-for-byte.
//! Zero BUSL-1.1 source code is vendored (`ADR-017`).

/// Standard ERC-20 interface (`contracts/abis/standards/ERC20.json`).
pub mod erc20 {
    use alloy_sol_types::sol;

    sol! {
        /// `IERC20.balanceOf(address)`.
        function balanceOf(address account) external view returns (uint256);
        /// `IERC20.totalSupply()`.
        function totalSupply() external view returns (uint256);
        /// `IERC20.approve(address,uint256)`.
        function approve(address spender, uint256 value) external returns (bool);
        /// `IERC20.transfer(address,uint256)`.
        function transfer(address to, uint256 value) external returns (bool);
        /// `IERC20.allowance(address,address)`.
        function allowance(address owner, address spender) external view returns (uint256);
        /// `IERC20.Transfer(address,address,uint256)`.
        event Transfer(address indexed from, address indexed to, uint256 value);
    }
}

/// Canonical WETH9 interface (`contracts/abis/weth/WETH9.json`).
pub mod weth {
    use alloy_sol_types::sol;

    sol! {
        /// `WETH9.deposit()` payable (1:1 ETH -> WETH).
        function deposit() external payable;
        /// `WETH9.withdraw(uint256 wad)` (1:1 WETH -> ETH).
        function withdraw(uint256 wad) external;
        /// `WETH9.Deposit(address,uint256)`.
        event Deposit(address indexed dst, uint256 wad);
        /// `WETH9.Withdrawal(address,uint256)`.
        event Withdrawal(address indexed src, uint256 wad);
    }
}

/// Standard ERC-4626 tokenized vault interface (`contracts/abis/standards/ERC4626.json`).
pub mod erc4626 {
    use alloy_sol_types::sol;

    sol! {
        /// `IERC4626.asset()`.
        function asset() external view returns (address);
        /// `IERC4626.totalAssets()`.
        function totalAssets() external view returns (uint256);
        /// `IERC4626.convertToShares(uint256)`.
        function convertToShares(uint256 assets) external view returns (uint256);
        /// `IERC4626.convertToAssets(uint256)`.
        function convertToAssets(uint256 shares) external view returns (uint256);
        /// `IERC4626.maxDeposit(address)`.
        function maxDeposit(address receiver) external view returns (uint256);
        /// `IERC4626.maxRedeem(address)`.
        function maxRedeem(address owner) external view returns (uint256);
        /// `IERC4626.previewDeposit(uint256)`.
        function previewDeposit(uint256 assets) external view returns (uint256);
        /// `IERC4626.previewRedeem(uint256)`.
        function previewRedeem(uint256 shares) external view returns (uint256);
        /// `IERC4626.deposit(uint256,address)`.
        function deposit(uint256 assets, address receiver) external returns (uint256 shares);
        /// `IERC4626.withdraw(uint256,address,address)`.
        function withdraw(uint256 assets, address receiver, address owner) external returns (uint256 shares);
        /// `IERC4626.redeem(uint256,address,address)`.
        function redeem(uint256 shares, address receiver, address owner) external returns (uint256 assets);
        /// `IERC4626.Deposit(address,address,uint256,uint256)`.
        event Deposit(address indexed sender, address indexed owner, uint256 assets, uint256 shares);
        /// `IERC4626.Withdraw(address,address,address,uint256,uint256)`.
        event Withdraw(
            address indexed sender,
            address indexed receiver,
            address indexed owner,
            uint256 assets,
            uint256 shares
        );
    }
}

/// Standard ERC-721 NFT interface (`contracts/abis/standards/ERC721.json`).
pub mod erc721 {
    use alloy_sol_types::sol;

    sol! {
        /// `IERC721.balanceOf(address)`.
        function balanceOf(address owner) external view returns (uint256);
        /// `IERC721.ownerOf(uint256)`.
        function ownerOf(uint256 tokenId) external view returns (address);
        /// `IERC721.Transfer(address,address,uint256)`.
        event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    }
}

/// Canonical Multicall3 interface (`contracts/abis/standards/Multicall3.json`).
pub mod multicall3 {
    use alloy_sol_types::sol;

    sol! {
        /// `Multicall3.Call3`.
        #[derive(Debug, PartialEq, Eq)]
        struct Call3 {
            address target;
            bool allowFailure;
            bytes callData;
        }

        /// `Multicall3.Result`.
        #[derive(Debug, PartialEq, Eq)]
        struct Result3 {
            bool success;
            bytes returnData;
        }

        /// `Multicall3.aggregate3(Call3[])`.
        function aggregate3(Call3[] calldata calls) external payable returns (Result3[] memory returnData);
    }
}

/// Aerodrome & Velodrome Solidly v2 AMM + Gauge + Factory interfaces.
pub mod solidly_v2 {
    use alloy_sol_types::sol;

    sol! {
        /// Solidly v2 `Router.Route` hop tuple.
        #[derive(Debug, PartialEq, Eq)]
        struct Route {
            address from;
            address to;
            bool stable;
            address factory;
        }

        /// `Router.addLiquidity`.
        function addLiquidity(
            address tokenA,
            address tokenB,
            bool stable,
            uint256 amountADesired,
            uint256 amountBDesired,
            uint256 amountAMin,
            uint256 amountBMin,
            address to,
            uint256 deadline
        ) external returns (uint256 amountA, uint256 amountB, uint256 liquidity);

        /// `Router.removeLiquidity`.
        function removeLiquidity(
            address tokenA,
            address tokenB,
            bool stable,
            uint256 liquidity,
            uint256 amountAMin,
            uint256 amountBMin,
            address to,
            uint256 deadline
        ) external returns (uint256 amountA, uint256 amountB);

        /// `Router.swapExactTokensForTokens`.
        function swapExactTokensForTokens(
            uint256 amountIn,
            uint256 amountOutMin,
            Route[] calldata routes,
            address to,
            uint256 deadline
        ) external returns (uint256[] memory amounts);

        /// `Pool.getReserves()`.
        function getReserves() external view returns (uint256 reserve0, uint256 reserve1, uint256 blockTimestampLast);
        /// `Pool.getAmountOut(uint256,address)`.
        function getAmountOut(uint256 amountIn, address tokenIn) external view returns (uint256);
        /// `Pool.claimFees()`.
        function claimFees() external returns (uint256 claimed0, uint256 claimed1);
        /// `FactoryRegistry.poolFactories()`.
        function poolFactories() external view returns (address[] memory);
        /// `PoolFactory.allPoolsLength()`.
        function allPoolsLength() external view returns (uint256);
        /// `PoolFactory.getPool(address,address,bool)`.
        function getPool(address tokenA, address tokenB, bool stable) external view returns (address);
        /// `Voter.gauges(address)`.
        function gauges(address pool) external view returns (address);

        /// `Gauge.deposit(uint256)`.
        function deposit(uint256 amount) external;
        /// `Gauge.withdraw(uint256)`.
        function withdraw(uint256 amount) external;
        /// `Gauge.getReward(address)`.
        function getReward(address account) external;
        /// `Gauge.earned(address)`.
        function earned(address account) external view returns (uint256);

        /// `PoolFactory.PoolCreated`.
        event PoolCreated(address indexed token0, address indexed token1, bool indexed stable, address pool, uint256);
        /// `Pool.Sync`.
        event Sync(uint256 reserve0, uint256 reserve1);
        /// `Pool.Swap`.
        event Swap(
            address indexed sender,
            address indexed to,
            uint256 amount0In,
            uint256 amount1In,
            uint256 amount0Out,
            uint256 amount1Out
        );
        /// `Gauge.Deposit(address,address,uint256)`.
        event Deposit(address indexed from, address indexed to, uint256 amount);
        /// `Gauge.Withdraw(address,uint256)`.
        event Withdraw(address indexed from, uint256 amount);
    }
}

/// Aerodrome & Velodrome Slipstream CL interfaces.
pub mod solidly_cl {
    use alloy_sol_types::sol;

    sol! {
        /// Slipstream `CLNonfungiblePositionManager.MintParams` (12 fields: `int24 tickSpacing` + `uint160 sqrtPriceX96`).
        #[derive(Debug, PartialEq, Eq)]
        struct MintParams {
            address token0;
            address token1;
            int24 tickSpacing;
            int24 tickLower;
            int24 tickUpper;
            uint256 amount0Desired;
            uint256 amount1Desired;
            uint256 amount0Min;
            uint256 amount1Min;
            address recipient;
            uint256 deadline;
            uint160 sqrtPriceX96;
        }

        /// Slipstream `DecreaseLiquidityParams`.
        #[derive(Debug, PartialEq, Eq)]
        struct DecreaseLiquidityParams {
            uint256 tokenId;
            uint128 liquidity;
            uint256 amount0Min;
            uint256 amount1Min;
            uint256 deadline;
        }

        /// Slipstream `CollectParams`.
        #[derive(Debug, PartialEq, Eq)]
        struct CollectParams {
            uint256 tokenId;
            address recipient;
            uint128 amount0Max;
            uint128 amount1Max;
        }

        /// Slipstream `CLSwapRouter.ExactInputSingleParams` (`int24 tickSpacing` + `deadline`).
        #[derive(Debug, PartialEq, Eq)]
        struct ExactInputSingleParams {
            address tokenIn;
            address tokenOut;
            int24 tickSpacing;
            address recipient;
            uint256 deadline;
            uint256 amountIn;
            uint256 amountOutMinimum;
            uint160 sqrtPriceLimitX96;
        }

        /// `CLNonfungiblePositionManager.mint`.
        function mint(MintParams calldata params)
            external
            payable
            returns (uint256 tokenId, uint128 liquidity, uint256 amount0, uint256 amount1);
        /// `CLNonfungiblePositionManager.decreaseLiquidity`.
        function decreaseLiquidity(DecreaseLiquidityParams calldata params)
            external
            payable
            returns (uint256 amount0, uint256 amount1);
        /// `CLNonfungiblePositionManager.collect`.
        function collect(CollectParams calldata params)
            external
            payable
            returns (uint256 amount0, uint256 amount1);
        /// `CLNonfungiblePositionManager.burn(uint256)`.
        function burn(uint256 tokenId) external payable;
        /// `CLNonfungiblePositionManager.positions(uint256)`.
        function positions(uint256 tokenId)
            external
            view
            returns (
                uint96 nonce,
                address operator,
                address token0,
                address token1,
                int24 tickSpacing,
                int24 tickLower,
                int24 tickUpper,
                uint128 liquidity,
                uint256 feeGrowthInside0LastX128,
                uint256 feeGrowthInside1LastX128,
                uint128 tokensOwed0,
                uint128 tokensOwed1
            );
        /// `CLSwapRouter.exactInputSingle`.
        function exactInputSingle(ExactInputSingleParams calldata params)
            external
            payable
            returns (uint256 amountOut);
        /// `CLFactory.getPool(address,address,int24)`.
        function getPool(address tokenA, address tokenB, int24 tickSpacing) external view returns (address);
        /// `CLFactory.PoolCreated(address,address,int24,address)`.
        event PoolCreated(address indexed token0, address indexed token1, int24 indexed tickSpacing, address pool);
    }
}

/// Aave v2 & v3 Pool / `DataProvider` interfaces.
pub mod aave_v3 {
    use alloy_sol_types::sol;

    sol! {
        /// Aave v2 `LendingPool.deposit(address,uint256,address,uint16)`.
        function deposit(address asset, uint256 amount, address onBehalfOf, uint16 referralCode) external;
        /// Aave v3 `Pool.supply(address,uint256,address,uint16)`.
        function supply(address asset, uint256 amount, address onBehalfOf, uint16 referralCode) external;
        /// Aave v2 & v3 `withdraw(address,uint256,address)`.
        function withdraw(address asset, uint256 amount, address to) external returns (uint256);
        /// Aave v2 & v3 `borrow(address,uint256,uint256,uint16,address)`.
        function borrow(
            address asset,
            uint256 amount,
            uint256 interestRateMode,
            uint16 referralCode,
            address onBehalfOf
        ) external;
        /// Aave v2 & v3 `repay(address,uint256,uint256,address)`.
        function repay(
            address asset,
            uint256 amount,
            uint256 interestRateMode,
            address onBehalfOf
        ) external returns (uint256);
        /// Aave v2 & v3 `getUserAccountData(address)`.
        function getUserAccountData(address user)
            external
            view
            returns (
                uint256 totalCollateralBase,
                uint256 totalDebtBase,
                uint256 availableBorrowsBase,
                uint256 currentLiquidationThreshold,
                uint256 ltv,
                uint256 healthFactor
            );
        /// Aave v3 `PoolDataProvider.getUserReserveData(address,address)`.
        function getUserReserveData(address asset, address user)
            external
            view
            returns (
                uint256 currentATokenBalance,
                uint256 currentStableDebt,
                uint256 currentVariableDebt,
                uint256 principalStableDebt,
                uint256 scaledVariableDebt,
                uint256 stableBorrowRate,
                uint256 liquidityRate,
                uint40 stableRateLastUpdated,
                bool usageAsCollateralEnabled
            );
        /// Aave v3 `Pool.getReservesList()`.
        function getReservesList() external view returns (address[] memory);

        /// Aave v2 `Deposit` event.
        event Deposit(address indexed reserve, address user, address indexed onBehalfOf, uint256 amount, uint16 indexed referralCode);
        /// Aave v3 `Supply` event.
        event Supply(address indexed reserve, address user, address indexed onBehalfOf, uint256 amount, uint16 indexed referralCode);
        /// Aave v3 `Borrow` event.
        event Borrow(
            address indexed reserve,
            address user,
            address indexed onBehalfOf,
            uint256 amount,
            uint8 interestRateMode,
            uint256 borrowRate,
            uint16 indexed referralCode
        );
        /// Aave v3 `Withdraw` event.
        event Withdraw(address indexed reserve, address indexed user, address indexed to, uint256 amount);
        /// Aave v3 `Repay` event.
        event Repay(address indexed reserve, address indexed user, address indexed repayer, uint256 amount, bool useATokens);
    }
}

/// Aave v4 Liquidity Hub & Spoke interfaces (`contracts/abis/aave/AaveV4{Hub,Spoke}.json`).
pub mod aave_v4 {
    use alloy_sol_types::sol;

    sol! {
        /// `Spoke.supply(uint256,uint256,address)`.
        function supply(uint256 reserveId, uint256 amount, address onBehalfOf)
            external
            returns (uint256 shares, uint256 assets);
        /// `Spoke.withdraw(uint256,uint256,address)`.
        function withdraw(uint256 reserveId, uint256 amount, address onBehalfOf)
            external
            returns (uint256 shares, uint256 assets);
        /// `Spoke.borrow(uint256,uint256,address)`.
        function borrow(uint256 reserveId, uint256 amount, address onBehalfOf)
            external
            returns (uint256 shares, uint256 assets);
        /// `Spoke.repay(uint256,uint256,address)`.
        function repay(uint256 reserveId, uint256 amount, address onBehalfOf)
            external
            returns (uint256 shares, uint256 assets);
        /// Canonical `ISpoke.UserAccountData` struct returned by `Spoke.getUserAccountData(address)`.
        ///
        /// NOTE: `totalDebtValueRay` is scaled by `1e27` (`RAY`), whereas `totalCollateralValue` is
        /// unscaled base-value units (`contracts/abis/aave/AaveV4Spoke.json`). Callers MUST divide
        /// `totalDebtValueRay` by `DEBT_VALUE_RAY_SCALE` (`1e27`, rounded up) before comparing or
        /// combining with `totalCollateralValue`.
        #[derive(Debug, PartialEq, Eq)]
        struct UserAccountData {
            uint256 riskPremium;
            uint256 avgCollateralFactor;
            uint256 healthFactor;
            uint256 totalCollateralValue;
            uint256 totalDebtValueRay;
            uint256 activeCollateralCount;
            uint256 borrowCount;
        }

        /// `Spoke.getUserAccountData(address)` (wire-identical static 7-word `UserAccountData` tuple).
        ///
        /// WARNING: `totalDebtValue` on-chain is `totalDebtValueRay` (scaled by `1e27`). Use
        /// [`getUserAccountDataReturn::total_debt_value_unscaled_ceil`] instead of raw
        /// `totalDebtValue` when comparing against `totalCollateralValue`.
        function getUserAccountData(address user)
            external
            view
            returns (uint256 riskPremium, uint256 avgCollateralFactor, uint256 healthFactor, uint256 totalCollateralValue, uint256 totalDebtValue, uint256 activeCollateralCount, uint256 borrowedCount);
        /// `Spoke.getUserPosition(uint256,address)`.
        function getUserPosition(uint256 reserveId, address user)
            external
            view
            returns (uint120 drawnShares, uint120 premiumShares, int200 premiumOffsetRay, uint120 suppliedShares, uint32 dynamicConfigKey);
        /// `Spoke.getUserLastRiskPremium(address)`.
        function getUserLastRiskPremium(address user) external view returns (uint256);
        /// `Spoke.setUserPositionManager(address,bool)`.
        function setUserPositionManager(address positionManager, bool approve) external;
        /// `Hub.getAssetLiquidity(uint256)`.
        function getAssetLiquidity(uint256 assetId) external view returns (uint256);
        /// `Hub.getSpokeDrawnShares(uint256,address)`.
        function getSpokeDrawnShares(uint256 assetId, address spoke) external view returns (uint256);
        /// `Hub.getAddedShares(uint256)`.
        function getAddedShares(uint256 assetId) external view returns (uint256);

        /// `Spoke.Supply(uint256,address,address,uint256,uint256)`.
        event Supply(uint256 indexed reserveId, address indexed caller, address indexed user, uint256 suppliedShares, uint256 suppliedAmount);
        /// `Spoke.Borrow(uint256,address,address,uint256,uint256)`.
        event Borrow(uint256 indexed reserveId, address indexed caller, address indexed user, uint256 drawnShares, uint256 drawnAmount);
        /// `Spoke.Withdraw(uint256,address,address,uint256,uint256)`.
        event Withdraw(uint256 indexed reserveId, address indexed caller, address indexed user, uint256 withdrawnShares, uint256 withdrawnAmount);
    }

    /// RAY fixed-point denominator (`10^27`) applied to `ISpoke.UserAccountData.totalDebtValueRay`.
    pub const DEBT_VALUE_RAY_SCALE: u128 = 1_000_000_000_000_000_000_000_000_000;

    /// Normalized 64-bit odd-factor divisor `D = 2 * 5^27` (`2^63 <= D < 2^64`), factoring
    /// `10^27 = 2^26 * D` for Möller & Granlund (2011, Algorithm 4) `div_2by1`.
    const NORM_FIVE_27_DIVISOR: u64 = 14_901_161_193_847_656_250;

    /// Möller-Granlund precomputed 64-bit reciprocal `floor((2^128 - 1) / D) - 2^64`.
    const NORM_FIVE_27_RECIP: u64 = 4_389_219_009_585_806_480;

    /// Exact 2-by-1 limb division `((u1 << 64) | u0) / D` and remainder for `u1 < D`
    /// (Möller & Granlund 2011, Algorithm 4 — zero hardware `div` instructions).
    #[inline]
    fn div_2by1_norm_five_27(u1: u64, u0: u64) -> (u64, u64) {
        let prod = u128::from(u1) * u128::from(NORM_FIVE_27_RECIP);
        let p_lo = u64::try_from(prod & 0xFFFF_FFFF_FFFF_FFFF).unwrap_or(0);
        let p_hi = u64::try_from(prod >> 64).unwrap_or(0);
        let (q0_low, c0) = p_lo.overflowing_add(u0);
        let q1 = p_hi.wrapping_add(u1).wrapping_add(u64::from(c0));
        let mut q = q1.wrapping_add(1);
        let mut r = u0.wrapping_sub(q.wrapping_mul(NORM_FIVE_27_DIVISOR));
        if r > q0_low {
            q = q.wrapping_sub(1);
            r = r.wrapping_add(NORM_FIVE_27_DIVISOR);
        }
        if r >= NORM_FIVE_27_DIVISOR {
            q = q.wrapping_add(1);
            r = r.wrapping_sub(NORM_FIVE_27_DIVISOR);
        }
        (q, r)
    }

    /// Divides a `1e27`-scaled RAY debt value down to base value units, rounded UP conservatively
    /// so liabilities are never understated.
    #[inline]
    #[must_use]
    pub fn unscale_debt_value_ray_ceil(
        total_debt_value_ray: alloy_primitives::U256,
    ) -> alloy_primitives::U256 {
        if total_debt_value_ray.is_zero() {
            return alloy_primitives::U256::ZERO;
        }
        // `10^27 = 2^26 * (2 * 5^27)`. For every `x > 0`:
        // `ceil(x / 10^27) = floor(((x - 1) >> 26) / (2 * 5^27)) + 1`.
        let [x0, x1, x2, x3] = *total_debt_value_ray.as_limbs();
        let (d0, b0) = x0.overflowing_sub(1);
        let (d1, b1) = x1.overflowing_sub(u64::from(b0));
        let (d2, b2) = x2.overflowing_sub(u64::from(b1));
        let d3 = x3.wrapping_sub(u64::from(b2));

        let z0 = (d0 >> 26) | (d1 << 38);
        let z1 = (d1 >> 26) | (d2 << 38);
        let z2 = (d2 >> 26) | (d3 << 38);
        let z3 = d3 >> 26;

        // Since `z3 < 2^38 < NORM_FIVE_27_DIVISOR`, `q3` is always `0` and every `div_2by1`
        // precondition `u1 < D` holds unconditionally across all `2^256 - 1` non-zero inputs.
        let (q0, q1, q2) = if z3 == 0 {
            if z2 == 0 {
                let (q1, r1) = if z1 >= NORM_FIVE_27_DIVISOR {
                    (1u64, z1.wrapping_sub(NORM_FIVE_27_DIVISOR))
                } else {
                    (0u64, z1)
                };
                let (q0, _) = div_2by1_norm_five_27(r1, z0);
                (q0, q1, 0u64)
            } else {
                let (q2, r2) = if z2 >= NORM_FIVE_27_DIVISOR {
                    (1u64, z2.wrapping_sub(NORM_FIVE_27_DIVISOR))
                } else {
                    (0u64, z2)
                };
                let (q1, r1) = div_2by1_norm_five_27(r2, z1);
                let (q0, _) = div_2by1_norm_five_27(r1, z0);
                (q0, q1, q2)
            }
        } else {
            let (q2, r2) = div_2by1_norm_five_27(z3, z2);
            let (q1, r1) = div_2by1_norm_five_27(r2, z1);
            let (q0, _) = div_2by1_norm_five_27(r1, z0);
            (q0, q1, q2)
        };

        let (r0, c0) = q0.overflowing_add(1);
        let (r1, c1) = q1.overflowing_add(u64::from(c0));
        let r2 = q2.wrapping_add(u64::from(c1));
        alloy_primitives::U256::from_limbs([r0, r1, r2, 0])
    }

    impl getUserAccountDataReturn {
        /// Returns the raw `1e27`-scaled `totalDebtValueRay` from `Spoke.getUserAccountData`.
        #[must_use]
        pub const fn total_debt_value_ray(&self) -> alloy_primitives::U256 {
            self.totalDebtValue
        }

        /// Converts `totalDebtValueRay` (`1e27`-scaled) into base value units matching
        /// `totalCollateralValue`, rounded UP conservatively.
        #[inline]
        #[must_use]
        pub fn total_debt_value_unscaled_ceil(&self) -> alloy_primitives::U256 {
            unscale_debt_value_ray_ceil(self.totalDebtValue)
        }

        /// Converts into the canonical named [`UserAccountData`] struct.
        #[must_use]
        pub const fn into_user_account_data(self) -> UserAccountData {
            UserAccountData {
                riskPremium: self.riskPremium,
                avgCollateralFactor: self.avgCollateralFactor,
                healthFactor: self.healthFactor,
                totalCollateralValue: self.totalCollateralValue,
                totalDebtValueRay: self.totalDebtValue,
                activeCollateralCount: self.activeCollateralCount,
                borrowCount: self.borrowedCount,
            }
        }
    }

    impl UserAccountData {
        /// Converts `totalDebtValueRay` (`1e27`-scaled) into base value units matching
        /// `totalCollateralValue`, rounded UP conservatively.
        #[inline]
        #[must_use]
        pub fn total_debt_value_unscaled_ceil(&self) -> alloy_primitives::U256 {
            unscale_debt_value_ray_ceil(self.totalDebtValueRay)
        }
    }
}

/// Moonwell Compound-v2 Comptroller, mToken, and `MultiRewardDistributor` interfaces.
pub mod moonwell {
    use alloy_sol_types::sol;

    sol! {
        /// `Comptroller.enterMarkets(address[])`.
        function enterMarkets(address[] calldata mTokens) external returns (uint256[] memory);
        /// `Comptroller.getAccountLiquidity(address)`.
        function getAccountLiquidity(address account) external view returns (uint256 err, uint256 liquidity, uint256 shortfall);
        /// `Comptroller.claimReward(address)`.
        function claimReward(address holder) external;
        /// `MErc20Delegator.mint(uint256)`.
        function mint(uint256 mintAmount) external returns (uint256);
        /// `MErc20Delegator.redeem(uint256)`.
        function redeem(uint256 redeemTokens) external returns (uint256);
        /// `MErc20Delegator.redeemUnderlying(uint256)`.
        function redeemUnderlying(uint256 redeemAmount) external returns (uint256);
        /// `MErc20Delegator.borrow(uint256)`.
        function borrow(uint256 borrowAmount) external returns (uint256);
        /// `MErc20Delegator.repayBorrow(uint256)`.
        function repayBorrow(uint256 repayAmount) external returns (uint256);
        /// `MErc20Delegator.exchangeRateStored()`.
        function exchangeRateStored() external view returns (uint256);
        /// `MErc20Delegator.borrowBalanceStored(address)`.
        function borrowBalanceStored(address account) external view returns (uint256);
        /// `MultiRewardDistributorCommon.RewardInfo`.
        #[derive(Debug, PartialEq, Eq)]
        struct RewardInfo {
            address emissionToken;
            uint256 totalAmount;
            uint256 supplySide;
            uint256 borrowSide;
        }
        /// `MultiRewardDistributorCommon.RewardWithMToken`.
        #[derive(Debug, PartialEq, Eq)]
        struct RewardWithMToken {
            address mToken;
            RewardInfo[] rewards;
        }
        /// `MultiRewardDistributor.getOutstandingRewardsForUser(address)`.
        function getOutstandingRewardsForUser(address user) external view returns (RewardWithMToken[] memory);

        /// `MErc20Delegator.Mint`.
        event Mint(address minter, uint256 mintAmount, uint256 mintTokens);
        /// `MErc20Delegator.Borrow`.
        event Borrow(address borrower, uint256 borrowAmount, uint256 accountBorrows, uint256 totalBorrows);
        /// `MErc20Delegator.RepayBorrow`.
        event RepayBorrow(address payer, address borrower, uint256 repayAmount, uint256 accountBorrows, uint256 totalBorrows);
    }
}

/// Beefy `VaultV7` interface (`contracts/abis/beefy/BeefyVaultV7.json`).
pub mod beefy_v7 {
    use alloy_sol_types::sol;

    sol! {
        /// `BeefyVaultV7.deposit(uint256)`.
        function deposit(uint256 amount) external;
        /// `BeefyVaultV7.depositAll()`.
        function depositAll() external;
        /// `BeefyVaultV7.withdraw(uint256)`.
        function withdraw(uint256 shares) external;
        /// `BeefyVaultV7.withdrawAll()`.
        function withdrawAll() external;
        /// `BeefyVaultV7.getPricePerFullShare()`.
        function getPricePerFullShare() external view returns (uint256);
    }
}

/// Beefy CLM (`BeefyVaultConcLiq`) interface (`contracts/abis/beefy/BeefyVaultConcLiq.json`).
pub mod beefy_clm {
    use alloy_sol_types::sol;

    sol! {
        /// `BeefyVaultConcLiq.deposit(uint256,uint256,uint256)`.
        function deposit(uint256 amount0, uint256 amount1, uint256 minShares) external;
        /// `BeefyVaultConcLiq.withdraw(uint256,uint256,uint256)`.
        function withdraw(uint256 shares, uint256 minAmount0, uint256 minAmount1) external;
        /// `BeefyVaultConcLiq.previewDeposit(uint256,uint256)`.
        function previewDeposit(uint256 amount0, uint256 amount1)
            external
            view
            returns (uint256 shares, uint256 used0, uint256 used1, uint256 fee0, uint256 fee1);
        /// `BeefyVaultConcLiq.previewWithdraw(uint256)`.
        function previewWithdraw(uint256 shares) external view returns (uint256 amount0, uint256 amount1);
        /// `BeefyVaultConcLiq.Deposit`.
        event Deposit(address indexed user, uint256 shares, uint256 amount0, uint256 amount1, uint256 fee0, uint256 fee1);
        /// `BeefyVaultConcLiq.Withdraw`.
        event Withdraw(address indexed user, uint256 shares, uint256 amount0, uint256 amount1);
    }
}

/// Pendle v3/v4 Router Diamond, Market, SY, PT, and YT interfaces.
pub mod pendle {
    use alloy_sol_types::sol;

    sol! {
        /// `PendleRouterV4.ApproxParams` bracket for logit AMM inversion.
        #[derive(Debug, PartialEq, Eq)]
        struct ApproxParams {
            uint256 guessMin;
            uint256 guessMax;
            uint256 guessOffchain;
            uint256 maxIteration;
            uint256 eps;
        }

        /// `PendleRouterV4.SwapData`.
        #[derive(Debug, PartialEq, Eq)]
        struct SwapData {
            uint8 swapType;
            address extRouter;
            bytes extCalldata;
            bool needScale;
        }

        /// `PendleRouterV4.TokenInput`.
        #[derive(Debug, PartialEq, Eq)]
        struct TokenInput {
            address tokenIn;
            uint256 netTokenIn;
            address tokenMintSy;
            address pendleSwap;
            SwapData swapData;
        }

        /// `PendleRouterV4.TokenOutput`.
        #[derive(Debug, PartialEq, Eq)]
        struct TokenOutput {
            address tokenOut;
            uint256 minTokenOut;
            address tokenRedeemSy;
            address pendleSwap;
            SwapData swapData;
        }

        /// `PendleRouterV4.swapExactSyForPtSimple`.
        function swapExactSyForPtSimple(
            address receiver,
            address market,
            uint256 exactSyIn,
            uint256 minPtOut
        ) external returns (uint256 netPtOut, uint256 netSyFee);

        /// `PendleRouterV4.addLiquidityDualSyAndPt`.
        function addLiquidityDualSyAndPt(
            address receiver,
            address market,
            uint256 netSyDesired,
            uint256 netPtDesired,
            uint256 minLpOut
        ) external returns (uint256 netLpOut, uint256 netSyUsed, uint256 netPtUsed);

        /// `PendleRouterV4.removeLiquidityDualSyAndPt`.
        function removeLiquidityDualSyAndPt(
            address receiver,
            address market,
            uint256 netLpToRemove,
            uint256 minSyOut,
            uint256 minPtOut
        ) external returns (uint256 netSyOut, uint256 netPtOut);

        /// `PendleRouterV4.mintPyFromSy`.
        function mintPyFromSy(
            address receiver,
            address yt,
            uint256 netSyIn,
            uint256 minPyOut
        ) external returns (uint256 netPyOut);

        /// `PendleRouterV4.redeemPyToSy`.
        function redeemPyToSy(
            address receiver,
            address yt,
            uint256 netPyIn,
            uint256 minSyOut
        ) external returns (uint256 netSyOut);

        /// `PendleRouterV4.mintPyFromToken`.
        function mintPyFromToken(
            address receiver,
            address yt,
            uint256 minPyOut,
            TokenInput calldata input
        ) external payable returns (uint256 netPyOut, uint256 netSyInterm);

        /// `PendleRouterV4.redeemPyToToken`.
        function redeemPyToToken(
            address receiver,
            address yt,
            uint256 netPyIn,
            TokenOutput calldata output
        ) external returns (uint256 netTokenOut, uint256 netSyInterm);

        /// `PendleRouterV4.redeemDueInterestAndRewards`.
        function redeemDueInterestAndRewards(
            address user,
            address[] calldata sys,
            address[] calldata yts,
            address[] calldata markets
        ) external;

        /// Canonical Pendle v3/v4 `MarketState` struct returned by `PendleMarketV3.readState(address)`.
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
        /// `PendleMarketV3.readState(address)`.
        function readState(address router) external view returns (MarketState memory market);
        /// `PendleMarketV3.readTokens()`.
        function readTokens() external view returns (address sy, address pt, address yt);
        /// `PendleMarketV3.expiry()`.
        function expiry() external view returns (uint256);
        /// `PendleStandardizedYield.exchangeRate()`.
        function exchangeRate() external view returns (uint256);

        /// `PendleMarketFactoryV3.CreateNewMarket`.
        event CreateNewMarket(address indexed market, address indexed pt, int256 scalarRoot, int256 initialAnchor, uint256 lnFeeRateRoot);
        /// `PendleMarketV3.Swap`.
        event Swap(address indexed caller, address indexed receiver, int256 netPtOut, int256 netSyOut, uint256 netSyFee, uint256 netSyToReserve);
        /// `PendleRouterV4.MintPyFromSy`.
        event MintPyFromSy(address indexed caller, address indexed receiver, address indexed yt, uint256 netSyIn, uint256 netPyOut);
    }
}

/// Spectra v2 `PrincipalToken`, Registry, and Router interfaces.
pub mod spectra {
    use alloy_sol_types::sol;

    sol! {
        /// `SpectraPrincipalToken.depositIBT(uint256,address,address)`.
        function depositIBT(uint256 ibts, address ptReceiver, address ytReceiver) external returns (uint256 shares);
        /// `SpectraPrincipalToken.deposit(uint256,address,address)`.
        function deposit(uint256 assets, address ptReceiver, address ytReceiver) external returns (uint256 shares);
        /// `SpectraPrincipalToken.redeem(uint256,address,address)`.
        function redeem(uint256 shares, address receiver, address owner) external returns (uint256 assets);
        /// `SpectraPrincipalToken.redeemForIBT(uint256,address,address)`.
        function redeemForIBT(uint256 shares, address receiver, address owner) external returns (uint256 ibts);
        /// `SpectraPrincipalToken.claimYield(address,uint256)`.
        function claimYield(address receiver, uint256 minAssets) external returns (uint256 assets);
        /// `SpectraPrincipalToken.claimYieldInIBT(address,uint256)`.
        function claimYieldInIBT(address receiver, uint256 minIBTs) external returns (uint256 ibts);
        /// `SpectraPrincipalToken.maturity()`.
        function maturity() external view returns (uint256);
        /// `SpectraPrincipalToken.getIBTRate()`.
        function getIBTRate() external view returns (uint256);
        /// `SpectraPrincipalToken.convertToPrincipal(uint256)`.
        function convertToPrincipal(uint256 assets) external view returns (uint256);
        /// `SpectraPrincipalToken.convertToUnderlying(uint256)`.
        function convertToUnderlying(uint256 principal) external view returns (uint256);
        /// `SpectraRegistry.pTCount()`.
        function pTCount() external view returns (uint256);
        /// `SpectraRegistry.getPTAt(uint256)`.
        function getPTAt(uint256 index) external view returns (address);
        /// `SpectraRouter.execute(bytes,bytes[],uint256)`.
        function execute(bytes calldata commands, bytes[] calldata inputs, uint256 deadline) external payable;
        /// `SpectraPrincipalToken.Mint`.
        event Mint(address indexed from, address indexed to, uint256 amount);
    }
}

/// Makina Machine / Depositor / Redeemer / Caliber interfaces (`ADR-017`).
pub mod makina {
    use alloy_sol_types::sol;

    sol! {
        /// `Machine.deposit` & `Depositor.deposit`.
        function deposit(uint256 assets, address receiver, uint256 minShares, bytes32 referralCode)
            external
            returns (uint256 shares);
        /// `Machine.redeem(uint256,address,uint256)`.
        function redeem(uint256 shares, address receiver, uint256 minAssets) external returns (uint256 assets);
        /// `Machine.convertToAssets(uint256)`.
        function convertToAssets(uint256 shares) external view returns (uint256);
        /// `Machine.convertToShares(uint256)`.
        function convertToShares(uint256 assets) external view returns (uint256);
        /// `Machine.lastTotalAum()`.
        function lastTotalAum() external view returns (uint256);
        /// `Machine.shareToken()`.
        function shareToken() external view returns (address);
        /// `Machine.hubCaliber()`.
        function hubCaliber() external view returns (address);
        /// `Redeemer.requestRedeem(uint256,address,uint256)`.
        function requestRedeem(uint256 shares, address receiver, uint256 minAssets) external returns (uint256 requestId);
        /// `Redeemer.claimAssets(uint256)`.
        function claimAssets(uint256 requestId) external returns (uint256 assets);
        /// `Redeemer.getClaimableAssets(uint256)`.
        function getClaimableAssets(uint256 requestId) external view returns (uint256);
        /// `Caliber.getNetAum()`.
        function getNetAum() external view returns (uint256);
        /// `Caliber.allowedInstrRoot()`.
        function allowedInstrRoot() external view returns (bytes32);
        /// `Machine.Deposit`.
        event Deposit(address indexed sender, address indexed receiver, uint256 assets, uint256 shares, bytes32 indexed referralKey);
    }
}

/// Makina `SecurityModule` interface (`contracts/abis/makina/SecurityModule.json`).
pub mod makina_sm {
    use alloy_sol_types::sol;

    sol! {
        /// `SecurityModule.lock(uint256,address,uint256)`.
        function lock(uint256 shares, address receiver, uint256 minOut) external returns (uint256 smShares);
        /// `SecurityModule.startCooldown(uint256,address)`.
        function startCooldown(uint256 shares, address receiver) external returns (uint256 cooldownShares, uint256 unlockTime, uint256 receiptId);
        /// `SecurityModule.redeem(uint256,uint256)`.
        function redeem(uint256 receiptId, uint256 minAssets) external returns (uint256 assets);
        /// `SecurityModule.cooldownDuration()`.
        function cooldownDuration() external view returns (uint256);
        /// `SecurityModule.maxSlashableBps()`.
        function maxSlashableBps() external view returns (uint256);
        /// `SecurityModule.convertToAssets(uint256)`.
        function convertToAssets(uint256 shares) external view returns (uint256);
    }
}

/// Uniswap v2 Router02, Factory, and Pair interfaces.
pub mod uniswap_v2 {
    use alloy_sol_types::sol;

    sol! {
        /// `UniswapV2Router02.swapExactTokensForTokens`.
        function swapExactTokensForTokens(
            uint256 amountIn,
            uint256 amountOutMin,
            address[] calldata path,
            address to,
            uint256 deadline
        ) external returns (uint256[] memory amounts);
        /// `UniswapV2Router02.addLiquidity`.
        function addLiquidity(
            address tokenA,
            address tokenB,
            uint256 amountADesired,
            uint256 amountBDesired,
            uint256 amountAMin,
            uint256 amountBMin,
            address to,
            uint256 deadline
        ) external returns (uint256 amountA, uint256 amountB, uint256 liquidity);
        /// `UniswapV2Router02.removeLiquidity`.
        function removeLiquidity(
            address tokenA,
            address tokenB,
            uint256 liquidity,
            uint256 amountAMin,
            uint256 amountBMin,
            address to,
            uint256 deadline
        ) external returns (uint256 amountA, uint256 amountB);
        /// `UniswapV2Pair.getReserves()`.
        function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
        /// `UniswapV2Factory.PairCreated`.
        event PairCreated(address indexed token0, address indexed token1, address pair, uint256);
        /// `UniswapV2Pair.Sync`.
        event Sync(uint112 reserve0, uint112 reserve1);
        /// `UniswapV2Pair.Swap`.
        event Swap(
            address indexed sender,
            uint256 amount0In,
            uint256 amount1In,
            uint256 amount0Out,
            uint256 amount1Out,
            address indexed to
        );
    }
}

/// `SmarDex` pair and router interfaces shared by the Ethereum, Base, and Arbitrum deployments.
pub mod smardex {
    use alloy_sol_types::sol;

    sol! {
        /// Real reserves in token order, net of accrued protocol fees.
        function getReserves() external view returns (uint256 reserve0, uint256 reserve1);
        /// Fictive reserves in token order.
        function getFictiveReserves() external view returns (uint256 reserve0, uint256 reserve1);
        /// Configurable LP and protocol fee numerators in parts per million.
        function getPairFees() external view returns (uint128 feesLP, uint128 feesPool);
        /// Legacy pair getter for accrued token amounts. Legacy swap fees are fixed at 700 ppm.
        function getFees() external view returns (uint256 fees0, uint256 fees1);
        /// Exact-input token swap returning the final output amount.
        function swapExactTokensForTokens(
            uint256 amountIn,
            uint256 amountOutMin,
            address[] calldata path,
            address to,
            uint256 deadline
        ) external returns (uint256 amountOut);
        /// Exact-output token swap returning the input amount spent.
        function swapTokensForExactTokens(
            uint256 amountOut,
            uint256 amountInMax,
            address[] calldata path,
            address to,
            uint256 deadline
        ) external returns (uint256 amountIn);
    }
}

/// Uniswap v3 Factory, Pool, `SwapRouter02`, and NFPM interfaces.
pub mod uniswap_v3 {
    use alloy_sol_types::sol;

    sol! {
        /// `UniswapV3SwapRouter02.ExactInputSingleParams` (`uint24 fee`, no `deadline`).
        #[derive(Debug, PartialEq, Eq)]
        struct ExactInputSingleParams {
            address tokenIn;
            address tokenOut;
            uint24 fee;
            address recipient;
            uint256 amountIn;
            uint256 amountOutMinimum;
            uint160 sqrtPriceLimitX96;
        }

        /// `UniswapV3NFPM.MintParams` (11 fields, `uint24 fee`).
        #[derive(Debug, PartialEq, Eq)]
        struct MintParams {
            address token0;
            address token1;
            uint24 fee;
            int24 tickLower;
            int24 tickUpper;
            uint256 amount0Desired;
            uint256 amount1Desired;
            uint256 amount0Min;
            uint256 amount1Min;
            address recipient;
            uint256 deadline;
        }

        /// `UniswapV3NFPM.DecreaseLiquidityParams`.
        #[derive(Debug, PartialEq, Eq)]
        struct DecreaseLiquidityParams {
            uint256 tokenId;
            uint128 liquidity;
            uint256 amount0Min;
            uint256 amount1Min;
            uint256 deadline;
        }

        /// `UniswapV3NFPM.CollectParams`.
        #[derive(Debug, PartialEq, Eq)]
        struct CollectParams {
            uint256 tokenId;
            address recipient;
            uint128 amount0Max;
            uint128 amount1Max;
        }

        /// `UniswapV3SwapRouter02.exactInputSingle`.
        function exactInputSingle(ExactInputSingleParams calldata params)
            external
            payable
            returns (uint256 amountOut);
        /// `UniswapV3NFPM.mint`.
        function mint(MintParams calldata params)
            external
            payable
            returns (uint256 tokenId, uint128 liquidity, uint256 amount0, uint256 amount1);
        /// `UniswapV3NFPM.decreaseLiquidity`.
        function decreaseLiquidity(DecreaseLiquidityParams calldata params)
            external
            payable
            returns (uint256 amount0, uint256 amount1);
        /// `UniswapV3NFPM.collect`.
        function collect(CollectParams calldata params)
            external
            payable
            returns (uint256 amount0, uint256 amount1);
        /// `UniswapV3NFPM.burn(uint256)`.
        function burn(uint256 tokenId) external payable;
        /// `UniswapV3NFPM.positions(uint256)`.
        function positions(uint256 tokenId)
            external
            view
            returns (
                uint96 nonce,
                address operator,
                address token0,
                address token1,
                uint24 fee,
                int24 tickLower,
                int24 tickUpper,
                uint128 liquidity,
                uint256 feeGrowthInside0LastX128,
                uint256 feeGrowthInside1LastX128,
                uint128 tokensOwed0,
                uint128 tokensOwed1
            );
        /// `UniswapV3Pool.slot0()`.
        function slot0()
            external
            view
            returns (
                uint160 sqrtPriceX96,
                int24 tick,
                uint16 observationIndex,
                uint16 observationCardinality,
                uint16 observationCardinalityNext,
                uint8 feeProtocol,
                bool unlocked
            );
        /// `UniswapV3Factory.PoolCreated`.
        event PoolCreated(address indexed token0, address indexed token1, uint24 indexed fee, int24 tickSpacing, address pool);
        /// `UniswapV3Pool.Swap`.
        event Swap(
            address indexed sender,
            address indexed recipient,
            int256 amount0,
            int256 amount1,
            uint160 sqrtPriceX96,
            uint128 liquidity,
            int24 tick
        );
    }
}

/// Uniswap v4 `PoolManager`, `StateView`, and `PositionManager` interfaces.
pub mod uniswap_v4 {
    use alloy_sol_types::sol;

    sol! {
        /// Uniswap v4 `PoolKey` (`PoolId = keccak256(abi.encode(PoolKey))`).
        #[derive(Debug, PartialEq, Eq)]
        struct PoolKey {
            address currency0;
            address currency1;
            uint24 fee;
            int24 tickSpacing;
            address hooks;
        }

        /// Uniswap v4 `SwapParams`.
        #[derive(Debug, PartialEq, Eq)]
        struct SwapParams {
            bool zeroForOne;
            int256 amountSpecified;
            uint160 sqrtPriceLimitX96;
        }

        /// `PoolManager.swap`.
        function swap(PoolKey calldata key, SwapParams calldata params, bytes calldata hookData)
            external
            returns (int256 delta);
        /// `PoolManager.extsload(bytes32)`.
        function extsload(bytes32 slot) external view returns (bytes32 value);
        /// `StateView.getSlot0(bytes32)`.
        function getSlot0(bytes32 poolId)
            external
            view
            returns (uint160 sqrtPriceX96, int24 tick, uint24 protocolFee, uint24 lpFee);
        /// `StateView.getLiquidity(bytes32)`.
        function getLiquidity(bytes32 poolId) external view returns (uint128 liquidity);
        /// `StateView.getTickBitmap(bytes32,int16)`.
        function getTickBitmap(bytes32 poolId, int16 tick) external view returns (uint256 tickBitmap);
        /// `StateView.getTickInfo(bytes32,int24)`.
        function getTickInfo(bytes32 poolId, int24 tick)
            external
            view
            returns (
                uint128 liquidityGross,
                int128 liquidityNet,
                uint256 feeGrowthOutside0X128,
                uint256 feeGrowthOutside1X128
            );
        /// `PositionManager.getPoolAndPositionInfo(uint256)`.
        function getPoolAndPositionInfo(uint256 tokenId)
            external
            view
            returns (PoolKey memory poolKey, uint256 info);
        /// `PositionManager.modifyLiquidities(bytes,uint256)`.
        function modifyLiquidities(bytes calldata unlockData, uint256 deadline) external payable;

        /// `PoolManager.Initialize`.
        event Initialize(
            bytes32 indexed id,
            address indexed currency0,
            address indexed currency1,
            uint24 fee,
            int24 tickSpacing,
            address hooks,
            uint160 sqrtPriceX96,
            int24 tick
        );
        /// `PoolManager.Swap`.
        event Swap(
            bytes32 indexed id,
            address indexed sender,
            int128 amount0,
            int128 amount1,
            uint160 sqrtPriceX96,
            uint128 liquidity,
            int24 tick,
            uint24 fee
        );
        /// `PoolManager.ModifyLiquidity`.
        event ModifyLiquidity(
            bytes32 indexed id,
            address indexed sender,
            int24 tickLower,
            int24 tickUpper,
            int256 liquidityDelta,
            bytes32 salt
        );
    }
}

/// Tier-2 production protocol interfaces (Curve StableSwap-NG, Balancer v3, Morpho Blue, Lido wstETH).
pub mod tier2 {
    use alloy_sol_types::sol;

    sol! {
        /// Curve StableSwap-NG `exchange(int128,int128,uint256,uint256,address)`.
        function exchange(int128 i, int128 j, uint256 dx, uint256 minDy, address receiver)
            external
            returns (uint256);
        /// Curve StableSwap-NG `get_dy(int128,int128,uint256)`.
        function get_dy(int128 i, int128 j, uint256 dx) external view returns (uint256);
        /// Curve StableSwap-NG `get_virtual_price()`.
        function get_virtual_price() external view returns (uint256);
        /// Curve StableSwap-NG `TokenExchange`.
        event TokenExchange(
            address indexed buyer,
            int128 sold_id,
            uint256 tokens_sold,
            int128 bought_id,
            uint256 tokens_bought
        );
        /// Curve StableSwap-NG Factory `PlainPoolDeployed`.
        event PlainPoolDeployed(address[] coins, uint256 A, uint256 fee, address deployer);

        /// Balancer v3 `VaultSwapParams`.
        #[derive(Debug, PartialEq, Eq)]
        struct VaultSwapParams {
            uint8 kind;
            address pool;
            address tokenIn;
            address tokenOut;
            uint256 amountGivenRaw;
            uint256 limitRaw;
            bytes userData;
        }
        /// Balancer v3 `Vault.swap(VaultSwapParams)`.
        function swap(VaultSwapParams calldata params)
            external
            returns (uint256 amountCalculatedRaw, uint256 amountInRaw, uint256 amountOutRaw);
        /// Balancer v3 `Vault.Swap`.
        event Swap(
            address indexed pool,
            address indexed tokenIn,
            address indexed tokenOut,
            uint256 amountIn,
            uint256 amountOut,
            uint256 swapFeePercentage,
            uint256 swapFeeAmount
        );

        /// Morpho Blue `MarketParams`.
        #[derive(Debug, PartialEq, Eq)]
        struct MarketParams {
            address loanToken;
            address collateralToken;
            address oracle;
            address irm;
            uint256 lltv;
        }
        /// Morpho Blue `supply`.
        function supply(
            MarketParams calldata marketParams,
            uint256 assets,
            uint256 shares,
            address onBehalf,
            bytes calldata data
        ) external returns (uint256 assetsSupplied, uint256 sharesSupplied);
        /// Morpho Blue `withdraw`.
        function withdraw(
            MarketParams calldata marketParams,
            uint256 assets,
            uint256 shares,
            address onBehalf,
            address receiver
        ) external returns (uint256 assetsWithdrawn, uint256 sharesWithdrawn);
        /// Morpho Blue `borrow`.
        function borrow(
            MarketParams calldata marketParams,
            uint256 assets,
            uint256 shares,
            address onBehalf,
            address receiver
        ) external returns (uint256 assetsBorrowed, uint256 sharesBorrowed);
        /// Morpho Blue `repay`.
        function repay(
            MarketParams calldata marketParams,
            uint256 assets,
            uint256 shares,
            address onBehalf,
            bytes calldata data
        ) external returns (uint256 assetsRepaid, uint256 sharesRepaid);
        /// Morpho Blue `position(bytes32,address)`.
        function position(bytes32 id, address user)
            external
            view
            returns (uint256 supplyShares, uint128 borrowShares, uint128 collateral);
        /// Morpho Blue `market(bytes32)`.
        function market(bytes32 id)
            external
            view
            returns (
                uint128 totalSupplyAssets,
                uint128 totalSupplyShares,
                uint128 totalBorrowAssets,
                uint128 totalBorrowShares,
                uint128 lastUpdate,
                uint128 fee
            );

        /// Lido `wstETH.wrap(uint256)`.
        function wrap(uint256 stETHAmount) external returns (uint256);
        /// Lido `wstETH.unwrap(uint256)`.
        function unwrap(uint256 wstETHAmount) external returns (uint256);
        /// Lido `wstETH.stEthPerToken()`.
        function stEthPerToken() external view returns (uint256);
        /// Lido `wstETH.getStETHByWstETH(uint256)`.
        function getStETHByWstETH(uint256 wstETHAmount) external view returns (uint256);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, B256, I256, LogData, U256};
    use alloy_sol_types::{SolCall, SolEvent, SolValue};

    #[test]
    fn aave_v4_get_user_account_data_unscales_total_debt_value_ray_conservatively() {
        let ray = U256::from(aave_v4::DEBT_VALUE_RAY_SCALE);
        let raw_ret = aave_v4::getUserAccountDataCall::abi_encode_returns(
            &aave_v4::getUserAccountDataReturn {
                riskPremium: U256::from(100u64),
                avgCollateralFactor: U256::from(8_000u64),
                healthFactor: U256::from(1_500_000_000_000_000_000u128),
                totalCollateralValue: U256::from(5_000_000_000u64),
                totalDebtValue: U256::from(2_000_000_000u64) * ray + U256::from(1u64),
                activeCollateralCount: U256::from(1u64),
                borrowedCount: U256::from(1u64),
            },
        );
        let decoded =
            aave_v4::getUserAccountDataCall::abi_decode_returns(&raw_ret).expect("decode");
        assert_eq!(
            decoded.total_debt_value_unscaled_ceil(),
            U256::from(2_000_000_001u64),
            "1e27-scaled totalDebtValueRay MUST unscale with ceiling rounding"
        );
        let uad = decoded.into_user_account_data();
        assert_eq!(
            uad.total_debt_value_unscaled_ceil(),
            U256::from(2_000_000_001u64)
        );
    }

    #[test]
    fn aave_v4_unscale_debt_value_ray_ceil_exact_parity_across_all_u256_tiers() {
        let ray = U256::from(aave_v4::DEBT_VALUE_RAY_SCALE);
        let reference = |x: U256| {
            let (q, r) = x.div_rem(ray);
            if r.is_zero() {
                q
            } else {
                q.saturating_add(U256::from(1u64))
            }
        };

        // Explicit boundaries: 0, 1, 2^27±1, k*10^27±{0,1,2}, u128/2^154 fast-path seam, 2^k±1, U256::MAX-k.
        let mut cases = vec![U256::ZERO, U256::from(1u64), U256::from(2u64), U256::MAX];
        for shift in [
            27usize, 63, 64, 90, 127, 128, 153, 154, 155, 191, 192, 228, 229, 255,
        ] {
            let base = U256::from(1u64) << shift;
            cases.push(base.saturating_sub(U256::from(2u64)));
            cases.push(base.saturating_sub(U256::from(1u64)));
            cases.push(base);
            cases.push(base.saturating_add(U256::from(1u64)));
            cases.push(base.saturating_add(U256::from(2u64)));
        }
        let max_q = U256::MAX / ray;
        for k in [
            U256::from(1u64),
            U256::from(2u64),
            U256::from(10u64).pow(U256::from(8u64)),
            U256::from(10u64).pow(U256::from(18u64)),
            U256::from(10u64).pow(U256::from(26u64)),
            U256::from(10u64).pow(U256::from(36u64)),
            max_q.saturating_sub(U256::from(1u64)),
            max_q,
        ] {
            let prod = k.saturating_mul(ray);
            for delta in [0u64, 1, 2] {
                cases.push(prod.saturating_sub(U256::from(delta)));
                cases.push(prod.saturating_add(U256::from(delta)));
            }
        }
        for offset in 0u64..64 {
            cases.push(U256::MAX.saturating_sub(U256::from(offset)));
        }
        // Deterministic SplitMix64 stream covering 2-limb, realistic 3-limb Aave v4, and full 4-limb U256.
        let mut s = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next_u64 = || {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        for i in 0u32..16_384 {
            let w0 = next_u64();
            let w1 = next_u64();
            let w2 = next_u64();
            let w3 = next_u64();
            let val = match i % 4 {
                0 => U256::from_limbs([w0, w1, 0, 0]),
                1 => U256::from_limbs([w0, w1, w2 & ((1u64 << 26) - 1), 0]),
                2 => U256::from_limbs([w0, w1, w2, 0]),
                _ => U256::from_limbs([w0, w1, w2, w3]),
            };
            cases.push(val);
        }

        for x in cases {
            assert_eq!(
                aave_v4::unscale_debt_value_ray_ceil(x),
                reference(x),
                "exact parity mismatch for total_debt_value_ray={x}"
            );
        }
    }

    #[test]
    fn makina_deposit_event_matches_indexed_referral_key_layout() {
        let sender = Address::repeat_byte(0x11);
        let receiver = Address::repeat_byte(0x22);
        let referral_key = B256::repeat_byte(0x33);
        let assets = U256::from(1_000_000u64);
        let shares = U256::from(990_000u64);
        // Verified Machine.json layout: 3 indexed topics + 64-byte non-indexed (assets, shares)
        let data_bytes = (assets, shares).abi_encode();
        assert_eq!(data_bytes.len(), 64);
        let log_data = LogData::new(
            vec![
                makina::Deposit::SIGNATURE_HASH,
                sender.into_word(),
                receiver.into_word(),
                referral_key,
            ],
            data_bytes.into(),
        )
        .expect("valid log");
        let ev = makina::Deposit::decode_log_data(&log_data).expect("decodes 4-topic Deposit");
        assert_eq!(ev.sender, sender);
        assert_eq!(ev.receiver, receiver);
        assert_eq!(ev.assets, assets);
        assert_eq!(ev.shares, shares);
        assert_eq!(ev.referralKey, referral_key);
    }

    #[test]
    fn pendle_moonwell_and_makina_sm_return_abi_bindings_roundtrip() {
        let state = pendle::MarketState {
            totalPt: I256::try_from(100u64).expect("i256"),
            totalSy: I256::try_from(200u64).expect("i256"),
            totalLp: I256::try_from(300u64).expect("i256"),
            treasury: Address::repeat_byte(0x44),
            scalarRoot: I256::try_from(50u64).expect("i256"),
            expiry: U256::from(1_800_000_000u64),
            lnFeeRateRoot: U256::from(10u64),
            reserveFeePercent: U256::from(80u64),
            lastLnImpliedRate: U256::from(5u64),
        };
        let encoded_state = pendle::readStateCall::abi_encode_returns(&state);
        assert_eq!(encoded_state.len(), 9 * 32);
        assert_eq!(
            pendle::readStateCall::abi_decode_returns(&encoded_state).expect("MarketState"),
            state
        );

        let rewards = vec![moonwell::RewardWithMToken {
            mToken: Address::repeat_byte(0x55),
            rewards: vec![moonwell::RewardInfo {
                emissionToken: Address::repeat_byte(0x66),
                totalAmount: U256::from(500u64),
                supplySide: U256::from(300u64),
                borrowSide: U256::from(200u64),
            }],
        }];
        let encoded_rewards =
            moonwell::getOutstandingRewardsForUserCall::abi_encode_returns(&rewards);
        assert_eq!(
            moonwell::getOutstandingRewardsForUserCall::abi_decode_returns(&encoded_rewards)
                .expect("RewardWithMToken[]"),
            rewards
        );

        let cooldown_ret = makina_sm::startCooldownReturn {
            cooldownShares: U256::from(100u64),
            unlockTime: U256::from(1_900_000_000u64),
            receiptId: U256::from(7u64),
        };
        let encoded_cd = makina_sm::startCooldownCall::abi_encode_returns(&cooldown_ret);
        assert_eq!(encoded_cd.len(), 3 * 32);
        let decoded_cd =
            makina_sm::startCooldownCall::abi_decode_returns(&encoded_cd).expect("3-word tuple");
        assert_eq!(decoded_cd.cooldownShares, U256::from(100u64));
        assert_eq!(decoded_cd.unlockTime, U256::from(1_900_000_000u64));
        assert_eq!(decoded_cd.receiptId, U256::from(7u64));
    }
}
