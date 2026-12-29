//! Multi-venue swap-batch calldata lowering across all generalized AMM/DEX wire-ABI families.
//!
//! Covers `UniV2`, `AeroV2`, `UniV3` (Router02 & v1), `AeroCl`, `AeroMetaRouter`, `AlgebraV3`,
//! `UniV4`, Pancake Infinity CL/Bin, Curve (v1/v2/NG/Underlying), `BalancerV2Vault`, `Balancer` v3,
//! `LiquidityBook`, `MaverickV2`, `FluidDex`, `AmbientCroc`, `EkuboCore`, `DodoProxy`,
//! `WooFiRouter`, `ShiftedDirect`, `Pendle`, `Erc4626`, and `ConvexBooster`.
//!
//! Shared as the single canonical encoder between `hpm-lowering`, `hpm-runtime`, and
//! `bins/hpm-cli` (`plan --compare-1inch`), eliminating encoder drift and guaranteeing:
//! - **Zero allowance to permissionless public `Multicall3`**
//!   (`0xcA11bde05977b3631167028862bE2a173976CA11`): canonical `Multicall3` is unconditionally
//!   rejected as a token-pulling batch executor. EOA routes (`executor == holder`) lower to
//!   holder-originated direct sequential calls (`DirectRawCall` / `DirectHolderSequence`) where
//!   intermediate and final outputs remain strictly in `holder`'s custody at all times.
//! - Explicit recipient delivery when available, including
//!   Curve StableSwap-NG 5-arg `exchange(int128,int128,uint256,uint256,address)`,
//!   with bounded settlement transfers for venues that deliver strictly to `msg.sender`.
//! - Exact intermediate-token quantity conservation across legs (rejecting double-spend of
//!   intermediate outputs fail-closed).
//! - Bounded Permit2 funding (`ERC20.approve(permit2, exact)` + `Permit2.approve(token, router,
//!   u160(exact), u48(deadline))`) for Balancer V3 and Pancake Infinity.
//! - Explicit `requires_external_guard` tagging on [`SwapOutputFloor`] whenever a leg lacks an
//!   on-chain `minAmountOut` parameter (e.g., ERC-4626 `deposit`/`redeem` or Convex `Booster`) so
//!   callers enforce every floor fail-closed.
//! - Exact-sum ERC-20 approvals capped strictly to the sum of leg inputs per `(token, spender)`
//!   (`INV-DS-06`, never `U256::MAX`), with mandatory `approve(spender, 0)` reset prepended for
//!   zero-reset tokens such as Ethereum Mainnet USDT.
//! - Zero first-party `dyn`, zero `unsafe`, zero floating-point math, and zero panics.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{BuildHasherDefault, Hash, Hasher};

#[cfg(test)]
use alloy_primitives::Uint;
use alloy_primitives::{Address, B256, U256, address, keccak256};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::{AssetId, AssetKind, Chain};
use hpm_pool_state::PancakeInfinityPoolKey;
use hpm_registry::ContractRegistry;
use smallvec::SmallVec;

use crate::makina::{abi_padded_len, write_abi_address, write_abi_usize};

mod additional_venues;
mod settlement;

pub use settlement::{
    RoutedSwapProgram, SwapBatchBackend, SwapBatchEnvelopeEstimate, SwapOutputCapture,
    SwapVmConfig, estimate_swap_batch_envelope, lower_ordered_swap_batches,
    lower_swap_batch_to_holder, lower_swap_batch_to_makina, lower_swap_batch_to_multicall,
    lower_swap_batch_to_weiroll, prepare_vm_swap_batch,
};

pub use additional_venues::CurveLiquidityAbi;

use crate::multicall3::{
    ERC20_APPROVE_SELECTOR, ERC20_TRANSFER_FROM_SELECTOR, ERC20_TRANSFER_SELECTOR,
    MULTICALL3_ADDRESS,
};
use crate::spec::{
    ArgMutability, CallArg, CallArgRole, CallFailureMode, CallKind, CallerContextRequirement,
    LoweringCall, MAINNET_USDT_ADDRESS, ReturnCaptureMode,
};

/// Canonical Uniswap Permit2 allowance router address (`contracts/manifest.toml`: `permit2_eth`,
/// `permit2_base`), required for Balancer V3 `RouterCommon` ERC-20 input settlement.
pub const CANONICAL_PERMIT2_ADDRESS: Address = address!("000000000022D473030F116dDEE9F6B43aC78BA3");

/// 4-byte selector for `Permit2.approve(address,address,uint160,uint48)` (`0x87517c45`).
pub const PERMIT2_APPROVE_SELECTOR: [u8; 4] = approveCall::SELECTOR;

/// Maximum unsigned 160-bit allowance accepted by `Permit2.approve` (`2^160 - 1`).
const MAX_PERMIT2_AMOUNT_U160: U256 =
    U256::from_limbs([u64::MAX, u64::MAX, 0x0000_0000_ffff_ffff, 0]);

/// Maximum unsigned 48-bit expiration timestamp accepted by `Permit2.approve` (`2^48 - 1`).
const MAX_PERMIT2_EXPIRATION_U48: u64 = (1u64 << 48) - 1;

/// 4-byte selector for `UniswapV2Router02.swapExactTokensForTokens(uint256,uint256,address[],address,uint256)`.
pub const UNIV2_SWAP_EXACT_TOKENS_SELECTOR: [u8; 4] = swapExactTokensForTokens_0Call::SELECTOR;
/// 4-byte selector for `AerodromeRouter.swapExactTokensForTokens(uint256,uint256,(address,address,bool,address)[],address,uint256)`.
pub const AEROV2_SWAP_EXACT_TOKENS_SELECTOR: [u8; 4] = swapExactTokensForTokens_1Call::SELECTOR;
/// 4-byte selector for `UniswapV3SwapRouter02.exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))`.
pub const UNIV3_EXACT_INPUT_SINGLE_SELECTOR: [u8; 4] = exactInputSingle_0Call::SELECTOR;
/// 4-byte selector for `UniswapV3SwapRouter` v1 `exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))` (with `deadline`).
pub const UNIV3_V1_EXACT_INPUT_SINGLE_SELECTOR: [u8; 4] =
    IUniV3SwapRouterV1::exactInputSingleCall::SELECTOR;
/// 4-byte selector for `AerodromeCLSwapRouter.exactInputSingle((address,address,int24,address,uint256,uint256,uint256,uint160))`.
pub const AEROCL_EXACT_INPUT_SINGLE_SELECTOR: [u8; 4] = exactInputSingle_1Call::SELECTOR;
/// 4-byte selector for Aero.xyz `MetaRouter.execute(bytes,bytes[],uint256)`.
pub const AERO_METAROUTER_EXECUTE_SELECTOR: [u8; 4] = executeCall::SELECTOR;
/// Aero.xyz `MetaRouter` command byte for `CL_SWAP_EXACT_IN` (`0x00`).
pub const AERO_METAROUTER_CMD_CL_SWAP_EXACT_IN: u8 = 0x00;
/// Aero.xyz `MetaRouter` command byte for `V2_SWAP_EXACT_IN` (`0x08`).
pub const AERO_METAROUTER_CMD_V2_SWAP_EXACT_IN: u8 = 0x08;
/// 4-byte selector for Algebra v1.9 / Integral `SwapRouter.exactInputSingle((address,address,address,uint256,uint256,uint256,uint160))`.
pub const ALGEBRA_V3_EXACT_INPUT_SINGLE_SELECTOR: [u8; 4] =
    IAlgebraSwapRouter::exactInputSingleCall::SELECTOR;
/// 4-byte selector for Curve v1 4-arg `exchange(int128,int128,uint256,uint256)`.
pub const CURVE_V1_EXCHANGE_INT128_SELECTOR: [u8; 4] = ICurveV1Pool::exchangeCall::SELECTOR;
/// 4-byte selector for Curve `CryptoSwap` v2 4-arg `exchange(uint256,uint256,uint256,uint256)`.
pub const CURVE_V2_EXCHANGE_UINT256_SELECTOR: [u8; 4] = ICurveCryptoV2Pool::exchangeCall::SELECTOR;
/// 4-byte selector for Curve StableSwap-NG 5-arg `exchange(int128,int128,uint256,uint256,address)`
/// delivering output directly to explicit `_receiver` (NEVER trapped in `Multicall3`).
pub const CURVE_NG_EXCHANGE_5ARG_SELECTOR: [u8; 4] = exchangeCall::SELECTOR;
/// 4-byte selector for Curve `CryptoSwap` NG `exchange(uint256,uint256,uint256,uint256,address)`.
pub const CURVE_CRYPTO_EXCHANGE_5ARG_SELECTOR: [u8; 4] = ICurveCryptoNgPool::exchangeCall::SELECTOR;
/// 4-byte selector for Curve `MetaPool` / Lending `exchange_underlying(int128,int128,uint256,uint256)`.
pub const CURVE_EXCHANGE_UNDERLYING_4ARG_SELECTOR: [u8; 4] =
    ICurveMetaPool::exchange_underlyingCall::SELECTOR;
/// 4-byte selector for `ERC4626.deposit(uint256,address)`.
pub const ERC4626_DEPOSIT_SELECTOR: [u8; 4] = [0x6e, 0x55, 0x3f, 0x65];
/// 4-byte selector for `ERC4626.redeem(uint256,address,address)`.
pub const ERC4626_REDEEM_SELECTOR: [u8; 4] = [0xba, 0x08, 0x76, 0x52];
/// 4-byte selector for `PendleRouterV4.swapExactSyForPtSimple(address,address,uint256,uint256)`.
pub const PENDLE_SWAP_EXACT_SY_FOR_PT_SIMPLE_SELECTOR: [u8; 4] =
    swapExactSyForPtSimpleCall::SELECTOR;
/// 4-byte selector for `PendleRouterV4.swapExactPtForSy(address,address,uint256,uint256,(address,uint256,((uint256,uint256,uint256,uint8,address,address,address,address,uint256,uint256,uint256,bytes),bytes,uint256)[],((uint256,uint256,uint256,uint8,address,address,address,address,uint256,uint256,uint256,bytes),bytes,uint256)[],bytes))`.
pub const PENDLE_SWAP_EXACT_PT_FOR_SY_SELECTOR: [u8; 4] = swapExactPtForSyCall::SELECTOR;
/// 4-byte selector for Balancer v2 `Vault.swap((bytes32,uint8,address,address,uint256,bytes),(address,bool,address,bool),uint256,uint256)`.
pub const BALANCER_V2_VAULT_SWAP_SELECTOR: [u8; 4] = IBalancerV2Vault::swapCall::SELECTOR;
/// 4-byte selector for `BalancerV3Router.swapSingleTokenExactIn(address,address,address,uint256,uint256,uint256,bool,bytes)`.
pub const BALANCER_V3_SWAP_SINGLE_EXACT_IN_SELECTOR: [u8; 4] = swapSingleTokenExactInCall::SELECTOR;
/// 4-byte selector for `UniversalRouter.execute(bytes,bytes[],uint256)`.
pub const UNIV4_UNIVERSAL_ROUTER_EXECUTE_SELECTOR: [u8; 4] = executeCall::SELECTOR;
/// 4-byte selector for Trader Joe / LFJ `LBRouter.swapExactTokensForTokens(uint256,uint256,(uint256[],uint8[],address[]),address,uint256)`.
pub const LIQUIDITY_BOOK_SWAP_EXACT_TOKENS_SELECTOR: [u8; 4] =
    ILbRouter::swapExactTokensForTokensCall::SELECTOR;
/// 4-byte selector for Maverick v2 `Router.exactInputSingle(address,address,bool,uint256,uint256)`.
pub const MAVERICK_V2_EXACT_INPUT_SINGLE_SELECTOR: [u8; 4] =
    IMaverickV2Router::exactInputSingleCall::SELECTOR;
/// 4-byte selector for Instadapp Fluid DEX `swapIn(bool,uint256,uint256,address)`.
pub const FLUID_DEX_SWAP_IN_SELECTOR: [u8; 4] = IFluidDexT1::swapInCall::SELECTOR;
/// 4-byte selector for Ambient / `CrocSwap` `CrocSwapDex.swap(address,address,uint256,bool,bool,uint128,uint16,uint128,uint128,uint8)`.
pub const AMBIENT_CROC_SWAP_SELECTOR: [u8; 4] = IAmbientCrocDex::swapCall::SELECTOR;
/// 4-byte selector for the Ambient proxy entrypoint `CrocSwapDex.userCmd(uint16,bytes)`.
pub const AMBIENT_CROC_USER_CMD_SELECTOR: [u8; 4] = IAmbientCrocDex::userCmdCall::SELECTOR;
/// 4-byte selector for Ekubo V2 `Router.swap((address,address,bytes32),bool,int128,uint96,uint256,int256,address)`.
pub const EKUBO_CORE_SWAP_SELECTOR: [u8; 4] = IEkuboRouter::swapCall::SELECTOR;
/// 4-byte selector for DODO v2 `DODOV2Proxy.dodoSwapV2TokenToToken(address,address,uint256,uint256,address[],uint256,bool,uint256)`.
pub const DODO_V2_PROXY_SWAP_SELECTOR: [u8; 4] = IDodoV2Proxy::dodoSwapV2TokenToTokenCall::SELECTOR;
/// 4-byte selector for `WOOFi` `WooRouterV2.swap(address,address,uint256,uint256,address,address)`.
pub const WOOFI_ROUTER_SWAP_SELECTOR: [u8; 4] = IWooRouterV2::swapCall::SELECTOR;
/// 4-byte selector for `KyberSwap` Classic `DMMRouter02.swapExactTokensForTokens(uint256,uint256,address[],address[],address,uint256)`.
pub const KYBER_DMM_SWAP_EXACT_TOKENS_SELECTOR: [u8; 4] =
    IKyberDmmRouter::swapExactTokensForTokensCall::SELECTOR;
/// 4-byte selector for Bancor v3 `BancorNetwork.tradeBySourceAmount(address,address,uint256,uint256,uint256,address)`.
pub const BANCOR_V3_TRADE_BY_SOURCE_SELECTOR: [u8; 4] =
    IBancorV3Network::tradeBySourceAmountCall::SELECTOR;
/// 4-byte selector for Bancor Carbon `DeFi` `CarbonController.tradeBySourceAmount(address,address,(uint256,uint128)[],uint256,uint128)`.
pub const CARBON_TRADE_BY_SOURCE_SELECTOR: [u8; 4] =
    ICarbonController::tradeBySourceAmountCall::SELECTOR;
/// 4-byte selector for `CoW` AMM `BCoWPool.swapExactAmountIn(address,uint256,address,uint256,uint256)`.
pub const COW_AMM_SWAP_EXACT_AMOUNT_IN_SELECTOR: [u8; 4] =
    ICowAmmPool::swapExactAmountInCall::SELECTOR;
/// 4-byte selector for Convex `Booster.deposit(uint256,uint256,bool)`.
pub const CONVEX_BOOSTER_DEPOSIT_SELECTOR: [u8; 4] = IConvexBooster::depositCall::SELECTOR;
/// 4-byte selector for Convex `Booster.withdraw(uint256,uint256)`.
pub const CONVEX_BOOSTER_WITHDRAW_SELECTOR: [u8; 4] = IConvexBooster::withdrawCall::SELECTOR;

/// Aero.xyz `MetaRouter` exact-amount `BalanceSpend.mode` (`0`).
const AERO_METAROUTER_SPEND_EXACT: u8 = 0;
/// Ambient / `CrocSwap` swap sidecar index for `userCmd`.
const AMBIENT_SWAP_PROXY: u16 = 1;
/// Ambient / `CrocSwap` Q64.64 minimum swap sqrt-price limit.
const AMBIENT_MIN_SQRT_PRICE: u128 = 65_538;
/// Ambient / `CrocSwap` Q64.64 maximum swap sqrt-price limit (`MAX_SQRT_PRICE - 1`).
const AMBIENT_MAX_SQRT_PRICE: u128 = 21_267_430_153_580_247_136_652_501_917_186_561_137;

/// `UniversalRouter` command byte for `V4_SWAP` (`0x10`).
const UNIV4_CMD_V4_SWAP: u8 = 0x10;
/// Uniswap v4 `Actions.SWAP_EXACT_IN_SINGLE` (`0x06`).
const UNIV4_ACTION_SWAP_EXACT_IN_SINGLE: u8 = 0x06;
/// Uniswap v4 `Actions.SETTLE` (`0x0b`) with `(currency, amount, payerIsUser)`.
const UNIV4_ACTION_SETTLE: u8 = 0x0b;
/// Uniswap v4 `Actions.TAKE` (`0x0e`) with `(currency, recipient, amount)`.
const UNIV4_ACTION_TAKE: u8 = 0x0e;

/// Pancake Infinity Universal Router `Commands.INFI_SWAP`.
const PANCAKE_INFINITY_CMD_SWAP: u8 = 0x10;
/// Pancake Infinity `Actions.CL_SWAP_EXACT_IN_SINGLE`.
const PANCAKE_INFINITY_CL_SWAP_EXACT_IN_SINGLE: u8 = 0x06;
/// Pancake Infinity `Actions.BIN_SWAP_EXACT_IN_SINGLE`.
const PANCAKE_INFINITY_BIN_SWAP_EXACT_IN_SINGLE: u8 = 0x1c;
/// Pancake Infinity `Actions.SETTLE`.
const PANCAKE_INFINITY_SETTLE: u8 = 0x0b;
/// Pancake Infinity `Actions.TAKE`.
const PANCAKE_INFINITY_TAKE: u8 = 0x0e;

sol! {
    /// Aerodrome / Velodrome v2 `Route` struct from `contracts/abis/aerodrome/Router.json`.
    #[derive(Debug, PartialEq, Eq)]
    struct SolidlyRoute {
        address from;
        address to;
        bool stable;
        address factory;
    }

    /// `PendleRouterV4.Order` tuple (used strictly for empty `LimitOrderData` ABI parity).
    #[derive(Debug, PartialEq, Eq)]
    struct SolPendleOrder {
        uint256 salt;
        uint256 expiry;
        uint256 nonce;
        uint8 orderType;
        address token;
        address yt;
        address maker;
        address receiver;
        uint256 makingAmount;
        uint256 lnImpliedRate;
        uint256 failSafeRate;
        bytes permit;
    }

    /// `PendleRouterV4.FillOrderParams` tuple.
    #[derive(Debug, PartialEq, Eq)]
    struct SolPendleFillOrderParams {
        SolPendleOrder order;
        bytes signature;
        uint256 makingAmount;
    }

    /// `PendleRouterV4.LimitOrderData` tuple.
    #[derive(Debug, PartialEq, Eq)]
    struct SolPendleLimitOrderData {
        address limitRouter;
        uint256 epsSkipMarket;
        SolPendleFillOrderParams[] normalFills;
        SolPendleFillOrderParams[] flashFills;
        bytes optData;
    }

    /// `UniswapV3SwapRouter02.ExactInputSingleParams`.
    #[derive(Debug, PartialEq, Eq)]
    struct SolUniV3ExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        uint24 fee;
        address recipient;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }

    /// `AerodromeCLSwapRouter.ExactInputSingleParams`.
    #[derive(Debug, PartialEq, Eq)]
    struct SolAeroClExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        int24 tickSpacing;
        address recipient;
        uint256 deadline;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }

    /// `UniswapV3SwapRouter02.exactInputSingle`.
    function exactInputSingle(SolUniV3ExactInputSingleParams params) external payable returns (uint256 amountOut);

    /// `AerodromeCLSwapRouter.exactInputSingle`.
    function exactInputSingle(SolAeroClExactInputSingleParams params) external payable returns (uint256 amountOut);

    /// `UniswapV2Router02.swapExactTokensForTokens` for ABI test parity.
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address[] path,
        address to,
        uint256 deadline
    ) external returns (uint256[] amounts);

    /// `AerodromeRouter.swapExactTokensForTokens` for ABI test parity.
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        SolidlyRoute[] routes,
        address to,
        uint256 deadline
    ) external returns (uint256[] amounts);

    /// Curve StableSwap-NG 5-arg `exchange` with explicit `_receiver`.
    function exchange(
        int128 i,
        int128 j,
        uint256 _dx,
        uint256 _min_dy,
        address _receiver
    ) external returns (uint256);

    /// `PendleRouterV4.swapExactSyForPtSimple`.
    function swapExactSyForPtSimple(
        address receiver,
        address market,
        uint256 exactSyIn,
        uint256 minPtOut
    ) external returns (uint256 netPtOut, uint256 netSyFee);

    /// `PendleRouterV4.swapExactPtForSy`.
    function swapExactPtForSy(
        address receiver,
        address market,
        uint256 exactPtIn,
        uint256 minSyOut,
        SolPendleLimitOrderData limit
    ) external returns (uint256 netSyOut, uint256 netSyFee);

    /// `BalancerV3Router.swapSingleTokenExactIn`.
    function swapSingleTokenExactIn(
        address pool,
        address tokenIn,
        address tokenOut,
        uint256 exactAmountIn,
        uint256 minAmountOut,
        uint256 deadline,
        bool wethIsEth,
        bytes userData
    ) external payable returns (uint256 amountCalculated);

    /// `UniversalRouter.execute(bytes,bytes[],uint256)`.
    function execute(bytes commands, bytes[] inputs, uint256 deadline) external payable;

    /// Canonical `Permit2.approve(address token, address spender, uint160 amount, uint48 expiration)`.
    function approve(address token, address spender, uint160 amount, uint48 expiration) external;
}

mod wire_sol {
    use alloy_sol_types::sol;

    sol! {
        /// Uniswap v3 `SwapRouter` v1 (`ExactInputSingleParams` with `deadline`).
        interface IUniV3SwapRouterV1 {
            #[derive(Debug, PartialEq, Eq)]
            struct ExactInputSingleParams {
                address tokenIn;
                address tokenOut;
                uint24 fee;
                address recipient;
                uint256 deadline;
                uint256 amountIn;
                uint256 amountOutMinimum;
                uint160 sqrtPriceLimitX96;
            }
            function exactInputSingle(ExactInputSingleParams params) external payable returns (uint256 amountOut);
        }

        /// Aero.xyz `MetaRouter` command-payload structs (`contracts/abis/aero/IMetarouter.json`).
        #[derive(Debug, PartialEq, Eq)]
        struct SolAeroBalanceSpend {
            uint8 mode;
            uint256 value;
        }

        #[derive(Debug, PartialEq, Eq)]
        struct SolAeroMetaSwapExactInParams {
            address[] pools;
            address tokenIn;
            SolAeroBalanceSpend amountIn;
            bool payerIsUser;
            uint256 minAmountOut;
            address recipient;
        }

        /// Algebra v1.9 / Integral `SwapRouter` (no `fee` field; dynamic per-pool fee).
        interface IAlgebraSwapRouter {
            #[derive(Debug, PartialEq, Eq)]
            struct ExactInputSingleParams {
                address tokenIn;
                address tokenOut;
                address recipient;
                uint256 deadline;
                uint256 amountIn;
                uint256 amountOutMinimum;
                uint160 limitSqrtPrice;
            }
            function exactInputSingle(ExactInputSingleParams params) external payable returns (uint256 amountOut);
        }

        /// Curve v1 4-arg `exchange(int128,int128,uint256,uint256)`.
        interface ICurveV1Pool {
            function exchange(int128 i, int128 j, uint256 dx, uint256 min_dy) external returns (uint256);
        }

        /// Curve `CryptoSwap` v2 4-arg `exchange(uint256,uint256,uint256,uint256)`.
        interface ICurveCryptoV2Pool {
            function exchange(uint256 i, uint256 j, uint256 dx, uint256 min_dy) external returns (uint256);
        }

        /// Curve `CryptoSwap` NG 5-arg `exchange` with explicit receiver.
        interface ICurveCryptoNgPool {
            function exchange(uint256 i, uint256 j, uint256 dx, uint256 min_dy, address receiver) external returns (uint256);
        }

        /// Curve `MetaPool` / Lending 4-arg `exchange_underlying`.
        interface ICurveMetaPool {
            function exchange_underlying(
                int128 i,
                int128 j,
                uint256 _dx,
                uint256 _min_dy
            ) external returns (uint256);
        }

        /// Balancer v2 `Vault.swap(SingleSwap, FundManagement, limit, deadline)`.
        interface IBalancerV2Vault {
            #[derive(Debug, PartialEq, Eq)]
            struct SingleSwap {
                bytes32 poolId;
                uint8 kind;
                address assetIn;
                address assetOut;
                uint256 amount;
                bytes userData;
            }

            #[derive(Debug, PartialEq, Eq)]
            struct FundManagement {
                address sender;
                bool fromInternalBalance;
                address recipient;
                bool toInternalBalance;
            }

            function swap(
                SingleSwap singleSwap,
                FundManagement funds,
                uint256 limit,
                uint256 deadline
            ) external payable returns (uint256 amountCalculated);
        }

        /// Trader Joe / LFJ `LBRouter` v2.1 / v2.2 `swapExactTokensForTokens`.
        interface ILbRouter {
            #[derive(Debug, PartialEq, Eq)]
            struct Path {
                uint256[] pairBinSteps;
                uint8[] versions;
                address[] tokenPath;
            }

            function swapExactTokensForTokens(
                uint256 amountIn,
                uint256 amountOutMin,
                Path path,
                address to,
                uint256 deadline
            ) external returns (uint256 amountOut);
        }

        /// Maverick v2 `Router.exactInputSingle`.
        interface IMaverickV2Router {
            function exactInputSingle(
                address recipient,
                address pool,
                bool tokenAIn,
                uint256 amountIn,
                uint256 amountOutMinimum
            ) external payable returns (uint256 amountOut);
        }

        /// Instadapp Fluid DEX T1 `swapIn`.
        interface IFluidDexT1 {
            function swapIn(
                bool swap0to1,
                uint256 amountIn,
                uint256 amountOutMin,
                address to
            ) external payable returns (uint256 amountOut);
        }

        /// Ambient / `CrocSwap` singleton `CrocSwapDex.swap`.
        interface IAmbientCrocDex {
            function swap(
                address base,
                address quote,
                uint256 poolIdx,
                bool isBuy,
                bool inBaseQty,
                uint128 qty,
                uint16 tip,
                uint128 limitPrice,
                uint128 minOut,
                uint8 reserveFlags
            ) external payable returns (int128 baseFlow, int128 quoteFlow);
            function userCmd(uint16 callpath, bytes cmd) external payable returns (bytes);
        }

        /// Ekubo V2 router single-hop `swap` with explicit recipient.
        interface IEkuboRouter {
            struct PoolKey {
                address token0;
                address token1;
                bytes32 config;
            }

            function swap(
                PoolKey poolKey,
                bool isToken1,
                int128 amount,
                uint96 sqrtRatioLimit,
                uint256 skipAhead,
                int256 calculatedAmountThreshold,
                address recipient
            ) external payable returns (int128 delta0, int128 delta1);
        }

        /// DODO v2 `DODOV2Proxy.dodoSwapV2TokenToToken`.
        interface IDodoV2Proxy {
            function dodoSwapV2TokenToToken(
                address fromToken,
                address toToken,
                uint256 fromTokenAmount,
                uint256 minReturnAmount,
                address[] dodoPairs,
                uint256 directions,
                bool isIncentive,
                uint256 deadLine
            ) external returns (uint256 returnAmount);
        }

        /// `WOOFi` `WooRouterV2.swap`.
        interface IWooRouterV2 {
            function swap(
                address fromToken,
                address toToken,
                uint256 fromAmount,
                uint256 minToAmount,
                address to,
                address rebateTo
            ) external payable returns (uint256 realToAmount);
        }

        /// `KyberSwap` Classic `DMMRouter02.swapExactTokensForTokens`.
        interface IKyberDmmRouter {
            function swapExactTokensForTokens(
                uint256 amountIn,
                uint256 amountOutMin,
                address[] poolsPath,
                address[] path,
                address to,
                uint256 deadline
            ) external returns (uint256[] amounts);
        }

        /// Bancor v3 `BancorNetwork.tradeBySourceAmount`.
        interface IBancorV3Network {
            function tradeBySourceAmount(
                address sourceToken,
                address targetToken,
                uint256 sourceAmount,
                uint256 minReturnAmount,
                uint256 deadline,
                address beneficiary
            ) external payable returns (uint256);
        }

        /// Bancor Carbon `DeFi` `CarbonController.tradeBySourceAmount`.
        interface ICarbonController {
            #[derive(Debug, PartialEq, Eq)]
            struct TradeAction {
                uint256 strategyId;
                uint128 amount;
            }

            function tradeBySourceAmount(
                address sourceToken,
                address targetToken,
                TradeAction[] tradeActions,
                uint256 deadline,
                uint128 minReturn
            ) external payable returns (uint128);
        }

        /// `CoW` AMM `BCoWPool.swapExactAmountIn`.
        interface ICowAmmPool {
            function swapExactAmountIn(
                address tokenIn,
                uint256 tokenAmountIn,
                address tokenOut,
                uint256 minAmountOut,
                uint256 maxPrice
            ) external returns (uint256 tokenAmountOut, uint256 spotPriceAfter);
        }

        /// Convex `Booster` 1:1 LP deposit & withdraw.
        interface IConvexBooster {
            function deposit(uint256 pid, uint256 amount, bool stake) external returns (bool);
            function withdraw(uint256 pid, uint256 amount) external returns (bool);
        }
    }
}

use wire_sol::{
    IAlgebraSwapRouter, IAmbientCrocDex, IBalancerV2Vault, IBancorV3Network, ICarbonController,
    IConvexBooster, ICowAmmPool, ICurveCryptoNgPool, ICurveCryptoV2Pool, ICurveMetaPool,
    ICurveV1Pool, IDodoV2Proxy, IEkuboRouter, IFluidDexT1, IKyberDmmRouter, ILbRouter,
    IMaverickV2Router, IUniV3SwapRouterV1, IWooRouterV2,
};
#[cfg(test)]
use wire_sol::{SolAeroBalanceSpend, SolAeroMetaSwapExactInParams};

/// Errors returned when validating or encoding a multi-venue swap batch.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed swap-batch lowering refusal taxonomy"
)]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SwapBatchError {
    /// Swap batch contained zero executable legs.
    #[error("swap batch has zero legs")]
    EmptyLegs,
    /// Holder or executor address was `address(0)`.
    #[error("{label} address must be non-zero")]
    ZeroAddress {
        /// Human-readable role label (`holder`, `executor`, `router`, `pool`).
        label: &'static str,
    },
    /// Canonical permissionless public `Multicall3` was supplied as a batch `executor`.
    ///
    /// Granting ERC-20 allowance or emitting `transferFrom(holder, Multicall3, ...)` on
    /// permissionless public `Multicall3` allows any third party to front-run and drain `holder`.
    #[error(
        "unsafe permissionless public Multicall3 ({executor:#x}) cannot be used as a token-pulling swap batch executor; use holder-originated direct calls (executor == holder) or a private holder-gated executor"
    )]
    UnsafePublicMulticall3Executor {
        /// Rejected public `Multicall3` address.
        executor: Address,
    },
    /// A venue uses public `Multicall3` as an approval spender or funding target.
    #[error("unsafe public Multicall3 {address:#x} cannot be used as a swap or approval target")]
    UnsafePublicMulticall3Approval {
        /// Rejected public `Multicall3` address.
        address: Address,
    },
    /// Top-level or per-leg input/output amount was zero or exceeded bounds.
    #[error("invalid swap amount at leg {leg_index}: {detail}")]
    InvalidAmount {
        /// Zero-based leg index (`0` for plan-level errors).
        leg_index: usize,
        /// Actionable explanation.
        detail: String,
    },
    /// Token chain mismatched the plan chain, or input/output tokens were identical.
    #[error("invalid token configuration at leg {leg_index}: {detail}")]
    InvalidToken {
        /// Zero-based leg index.
        leg_index: usize,
        /// Actionable explanation.
        detail: String,
    },
    /// Sum of root input leg amounts did not equal `plan.total_amount_in`, or an intermediate hop
    /// consumed a token never produced by an earlier leg.
    #[error("swap batch conservation error: {detail}")]
    ConservationMismatch {
        /// Actionable explanation.
        detail: String,
    },
    /// Venue cannot forward terminal outputs to a requested non-caller recipient.
    #[error(
        "venue `{venue}` cannot safely deliver terminal output to holder inside Multicall3 (no explicit recipient parameter)"
    )]
    UnsupportedMultiLegRecipient {
        /// Venue identifier.
        venue: &'static str,
    },
    /// Venue encoding parameters were invalid or out of ABI integer range (e.g. `uint24`, `int24`,
    /// `uint128`).
    #[error("invalid venue parameters at leg {leg_index} ({venue}): {detail}")]
    InvalidVenueParams {
        /// Zero-based leg index.
        leg_index: usize,
        /// Venue identifier.
        venue: &'static str,
        /// Actionable explanation.
        detail: String,
    },
    /// Exact approval summation overflowed or reached `U256::MAX` (violating `INV-DS-06`).
    #[error("approval amount overflow or uncapped U256::MAX for token {token} spender {spender}")]
    ApprovalCapViolation {
        /// ERC-20 token address.
        token: Address,
        /// Approved spender address.
        spender: Address,
    },
    /// Native ETH swap leg is not directly encodable through ERC-20-only swap batch legs.
    #[error("leg {leg_index} uses native asset without wrapped ERC-20 token address")]
    UnsupportedNativeAsset {
        /// Zero-based leg index.
        leg_index: usize,
    },
    /// Calldata serialization failed because a call lacked a pinned selector or used unsupported args.
    #[error("failed encoding swap call calldata: {detail}")]
    CalldataEncoding {
        /// Actionable explanation.
        detail: String,
    },
}

/// Concrete Curve pool exchange selector family for [`SwapVenueEncoding::CurveExchange`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Curve exchange wire-ABI selector family"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CurveSelectorKind {
    /// Curve v1 4-arg `exchange(int128 i, int128 j, uint256 dx, uint256 min_dy)` (`msg.sender` output).
    V1Int128 = 0,
    /// Curve `CryptoSwap` v2 4-arg `exchange(uint256 i, uint256 j, uint256 dx, uint256 min_dy)` (`msg.sender` output).
    V2Uint256 = 1,
    /// Curve StableSwap-NG 5-arg `exchange(int128 i, int128 j, uint256 _dx, uint256 _min_dy, address _receiver)`.
    NgReceiver = 2,
    /// Curve `MetaPool` / Lending 4-arg `exchange_underlying` (`msg.sender` output).
    Underlying = 3,
    /// Curve `CryptoSwap` NG 5-arg `exchange(uint256,uint256,uint256,uint256,address)`.
    CryptoReceiver = 4,
}

impl CurveSelectorKind {
    /// Returns the selector of this deployed Curve exchange overload.
    #[must_use]
    pub const fn selector(self) -> [u8; 4] {
        match self {
            Self::V1Int128 => CURVE_V1_EXCHANGE_INT128_SELECTOR,
            Self::NgReceiver => CURVE_NG_EXCHANGE_5ARG_SELECTOR,
            Self::V2Uint256 => CURVE_V2_EXCHANGE_UINT256_SELECTOR,
            Self::CryptoReceiver => CURVE_CRYPTO_EXCHANGE_5ARG_SELECTOR,
            Self::Underlying => CURVE_EXCHANGE_UNDERLYING_4ARG_SELECTOR,
        }
    }
}

/// Concrete direct-router / pool wire-ABI family for [`SwapVenueEncoding::ShiftedDirect`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 5-variant shifted-CP and CoW AMM direct wire-ABI taxonomy"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShiftedWireKind {
    /// `SmarDex` router `swapExactTokensForTokens(uint256,uint256,address[],address,uint256)`.
    SmarDex = 0,
    /// `KyberSwap` Classic `DMMRouter02.swapExactTokensForTokens(uint256,uint256,address[],address[],address,uint256)`.
    KyberDmm = 1,
    /// Bancor v3 `BancorNetwork.tradeBySourceAmount(address,address,uint256,uint256,uint256,address)`.
    BancorV3 = 2,
    /// Bancor Carbon `DeFi` `CarbonController.tradeBySourceAmount(address,address,(uint256,uint128)[],uint256,uint128)`.
    Carbon {
        /// Full-width nonzero strategy ID from the `CarbonController`.
        strategy_id: U256,
    } = 3,
    /// `CoW` AMM `BCoWPool.swapExactAmountIn(address,uint256,address,uint256,uint256)`.
    CowAmm = 4,
}

/// Venue-specific ABI encoding parameters for a single swap leg (closed generalized wire-ABI enum, `Copy`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed generalized AMM/DEX swap venue wire-ABI ontology matching SwapWireAbi"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapVenueEncoding {
    /// Uniswap v2 style `Router02.swapExactTokensForTokens` (Uniswap v2, `SushiSwap` v2,
    /// `PancakeSwap` v2, `AlienBase` v2, `BaseSwap` v2, `SwapBased` v2, Fraxswap).
    UniV2 {
        /// Manifest- or registry-verified Uniswap v2 style router address.
        router: Address,
    },
    /// Aerodrome / Velodrome / Ramses / Equalizer v2 `Router.swapExactTokensForTokens` with typed `Route[]`.
    AeroV2 {
        /// Manifest- or registry-verified Solidly v2 router address.
        router: Address,
        /// Manifest- or registry-verified Solidly v2 pool factory address.
        factory: Address,
        /// `true` for Stable (`x^3 y + y^3 x = k`), `false` for Volatile (`x * y = k`).
        stable: bool,
    },
    /// Uniswap v3 style `exactInputSingle` supporting both `SwapRouter02` (`has_deadline = false`)
    /// and `SwapRouter` v1 (`has_deadline = true`) across Uniswap v3, `SushiSwap` v3,
    /// `PancakeSwap` v3, `AlienBase` v3, `BaseSwap` v3, and Ramses CL.
    UniV3 {
        /// Manifest- or registry-verified Uniswap v3 style router address.
        router: Address,
        /// Pool fee tier in parts per million (`uint24`, e.g., `500`, `3000`).
        fee_ppm: u32,
        /// `false` for `SwapRouter02` (7-field params, no `deadline`); `true` for `SwapRouter` v1
        /// (8-field params with explicit `deadline`).
        has_deadline: bool,
    },
    /// Aerodrome / Velodrome Slipstream `CLSwapRouter.exactInputSingle`.
    AeroCl {
        /// Manifest- or registry-verified Slipstream `CLSwapRouter` address.
        router: Address,
        /// Pool tick spacing (`int24`, e.g., `1`, `10`, `50`, `100`, `200`).
        tick_spacing: i32,
    },
    /// Curve StableSwap-NG 5-argument `exchange(int128 i, int128 j, uint256 dx, uint256 min_dy, address receiver)`.
    ///
    /// Preserved for backwards compatibility alongside [`Self::CurveExchange`].
    CurveNg {
        /// Input coin index `i`.
        i: i128,
        /// Output coin index `j`.
        j: i128,
    },
    /// Direct ERC-4626 vault `deposit(assets, receiver)` or `redeem(shares, receiver, owner)`.
    Erc4626 {
        /// `true` for `asset -> share` (`deposit`), `false` for `share -> asset` (`redeem`).
        is_deposit: bool,
    },
    /// Pendle v4 router `swapExactSyForPtSimple` (`SY -> PT`) or `swapExactPtForSy` (`PT -> SY`).
    Pendle {
        /// Manifest-verified `PendleRouterV4` address.
        router: Address,
        /// Pendle market address (`leg.pool_address`).
        market: Address,
        /// `true` for `SY -> PT`, `false` for `PT -> SY`.
        sy_to_pt: bool,
    },
    /// Balancer v3 router `swapSingleTokenExactIn` funded via canonical Permit2.
    ///
    /// Standard Balancer v3 `RouterCommon` pulls ERC-20 input through canonical Permit2
    /// (`0x000000000022D473030F116dDEE9F6B43aC78BA3`) via `ERC20.approve(permit2, exact)` +
    /// `Permit2.approve(token, router, u160(exact), u48(deadline))`. Output is delivered directly
    /// to `msg.sender`, so it is permitted for direct holder calls (`executor == holder`) and
    /// intermediate hops on a private executor. A terminal private-executor leg forwards a
    /// bounded amount to the holder after checking leg-local production.
    Balancer {
        /// Manifest- or registry-verified Balancer v3 router address.
        router: Address,
        /// Balancer pool address (`leg.pool_address`).
        pool: Address,
        /// Manifest-verified canonical Permit2 contract address.
        permit2: Address,
    },
    /// Uniswap v4 `UniversalRouter.execute([V4_SWAP], [abi.encode([SWAP_EXACT_IN_SINGLE, SETTLE, TAKE], ...)], deadline)`.
    UniV4 {
        /// Manifest- or registry-verified `UniversalRouter` address.
        universal_router: Address,
        /// Canonical `PoolKey.currency0` (`currency0 < currency1`).
        currency0: Address,
        /// Canonical `PoolKey.currency1`.
        currency1: Address,
        /// Pool fee (`uint24`).
        fee_ppm: u32,
        /// Pool tick spacing (`int24`).
        tick_spacing: i32,
        /// Hook contract address (`Address::ZERO` for hookless pools).
        hooks: Address,
    },
    /// `PancakeSwap` Infinity CL `UniversalRouter.execute` with `CL_SWAP_EXACT_IN_SINGLE`.
    PancakeInfinityCl {
        /// Verified Pancake Infinity Universal Router.
        universal_router: Address,
        /// Verified Permit2 deployment configured in the router.
        permit2: Address,
        /// Native Infinity CL pool key.
        pool_key: PancakeInfinityPoolKey,
    },
    /// `PancakeSwap` Infinity Bin `UniversalRouter.execute` with `BIN_SWAP_EXACT_IN_SINGLE`.
    PancakeInfinityBin {
        /// Verified Pancake Infinity Universal Router.
        universal_router: Address,
        /// Verified Permit2 deployment configured in the router.
        permit2: Address,
        /// Native Infinity Bin pool key.
        pool_key: PancakeInfinityPoolKey,
    },
    /// Aero.xyz `MetaRouter.execute([CL_SWAP_EXACT_IN | V2_SWAP_EXACT_IN], [abi.encode(SwapExactInParams)], deadline)`.
    AeroMetaRouter {
        /// Manifest-verified Aero.xyz `MetaRouter` address.
        router: Address,
        /// Target Aero.xyz CL or V2 pool address.
        pool: Address,
        /// `true` for `CL_SWAP_EXACT_IN` (`0x00`), `false` for `V2_SWAP_EXACT_IN` (`0x08`).
        is_cl: bool,
    },
    /// Algebra v1.9 / Integral `SwapRouter.exactInputSingle` without `fee` field (Camelot v3, `SwapBased` v3).
    AlgebraV3 {
        /// Verified Algebra `SwapRouter` address.
        router: Address,
    },
    /// Generalized Curve pool swap covering v1 `int128`, `CryptoSwap` v2 `uint256`, StableSwap-NG
    /// and CryptoSwap-NG 5-arg receiver forms, and 4-arg `exchange_underlying`.
    CurveExchange {
        /// Curve pool contract address.
        pool: Address,
        /// Exact Curve exchange selector family.
        selector_kind: CurveSelectorKind,
        /// Input coin index `i` (non-negative).
        i: i128,
        /// Output coin index `j` (non-negative, `!= i`).
        j: i128,
    },
    /// Balancer v2 singleton `Vault.swap(SingleSwap, FundManagement, limit, deadline)` (also hosts
    /// Balancer v2 Gyroscope 2-CLP / 3-CLP / E-CLP pools).
    BalancerV2Vault {
        /// Canonical Balancer v2 `Vault` address (`0xBA12222222228d8Ba445958a75a0704d566BF2C8`).
        vault: Address,
        /// Non-zero Balancer v2 `bytes32` pool ID.
        pool_id: B256,
    },
    /// Trader Joe / LFJ Liquidity Book v2.1 / v2.2 `LBRouter.swapExactTokensForTokens`.
    LiquidityBook {
        /// Verified `LBRouter` address.
        router: Address,
        /// Pool bin step in basis points (`> 0`).
        bin_step: u16,
        /// `LBRouter.Version` enum byte (`0 = V1, 1 = V2, 2 = V2_1, 3 = V2_2`).
        version: u8,
    },
    /// Maverick v2 `Router.exactInputSingle(recipient, pool, tokenAIn, amountIn, amountOutMinimum)`.
    MaverickV2 {
        /// Verified Maverick v2 router address.
        router: Address,
        /// Target Maverick v2 pool address.
        pool: Address,
    },
    /// Instadapp Fluid DEX T1 `swapIn(swap0to1, amountIn, amountOutMin, to)`.
    FluidDex {
        /// Target Fluid DEX pool address.
        pool: Address,
    },
    /// Ambient / `CrocSwap` singleton `CrocSwapDex.userCmd(1, abi.encode(swap_args))`.
    AmbientCroc {
        /// Verified `CrocSwapDex` singleton contract address.
        dex: Address,
        /// Non-zero Ambient pool template index (`poolIdx`, e.g. `420`).
        pool_idx: U256,
    },
    /// Ekubo V2 stateless router `swap` with the singleton pool's packed configuration.
    EkuboCore {
        /// Verified Ekubo V2 stateless router address.
        router: Address,
        /// Native Q0.64 pool fee.
        fee: u64,
        /// Native tick spacing (`0` for full-range pools).
        tick_spacing: u32,
        /// Pool extension address (`Address::ZERO` for the base pool).
        extension: Address,
    },
    /// DODO v2 `DODOV2Proxy.dodoSwapV2TokenToToken`.
    DodoProxy {
        /// Verified `DODOV2Proxy` router address.
        proxy: Address,
        /// Target DODO DVM/DSP pool address.
        pool: Address,
    },
    /// DODO V2 proxy with the observed approval contract and base-token direction.
    DodoProxyWithFunding {
        /// Verified `DODOV2Proxy` router.
        proxy: Address,
        /// Target DODO DVM/DSP pool.
        pool: Address,
        /// Verified contract performing the ERC-20 pull for this router.
        approval_spender: Address,
        /// True for the pool's base token as input.
        sell_base: bool,
    },
    /// `WOOFi` `WooRouterV2.swap(fromToken, toToken, fromAmount, minToAmount, to, rebateTo)`.
    WooFiRouter {
        /// Verified `WooRouterV2` address.
        router: Address,
    },
    /// Direct shifted-CP / `CoW` AMM router or pool call (`SmarDex`, `KyberSwap` Classic DMM,
    /// Bancor v3, Carbon `DeFi`, `CoW` AMM `BCoWPool`).
    ShiftedDirect {
        /// Target router address (or `BCoWPool` address for [`ShiftedWireKind::CowAmm`]).
        router: Address,
        /// Concrete protocol wire-ABI dialect.
        wire_kind: ShiftedWireKind,
    },
    /// Convex `Booster` 1:1 Curve LP wrap/unwrap (`deposit(pid, amount, false)` / `withdraw(pid, amount)`).
    ConvexBooster {
        /// Verified Convex `Booster` contract address.
        booster: Address,
        /// Convex `Booster` pool identifier (`pid`).
        pid: u32,
        /// `true` for `CurveLP -> cvxDepositToken` (`deposit`), `false` for `withdraw`.
        is_deposit: bool,
    },
    /// Sidechain Convex Booster deposit or reward-pool withdrawal.
    ConvexSidechainBooster {
        /// Booster that accepts deposits.
        booster: Address,
        /// Reward pool token that redeems the underlying LP.
        reward_pool: Address,
        /// Pool identifier on the Booster.
        pid: u32,
        /// Selects Booster deposit or reward-pool withdrawal.
        is_deposit: bool,
    },
    /// One-way CRV to cvxCRV conversion.
    ConvexCrvDepositor {
        /// Verified CRV depositor.
        depositor: Address,
        /// Locks CRV immediately when enabled.
        lock: bool,
    },
    /// Single-coin mint or burn of Curve LP tokens.
    CurveLiquidity {
        /// Pool handling the LP mint or burn.
        pool: Address,
        /// ABI of the pool's liquidity functions.
        abi: CurveLiquidityAbi,
        /// Index of the coin being deposited or withdrawn.
        coin_index: u8,
        /// Number of pool coins.
        coin_count: u8,
        /// Selects mint into LP or one-coin burn.
        is_deposit: bool,
    },
    /// Camelot V2 fee-on-transfer-compatible swap.
    CamelotV2 {
        /// Verified Camelot V2 router.
        router: Address,
        /// Referral address, or zero to omit.
        referrer: Address,
    },
    /// Maverick V1's single-pool router.
    MaverickV1 {
        /// Verified Maverick V1 router.
        router: Address,
        /// Verified Maverick V1 pool.
        pool: Address,
        /// D18 square-root price limit.
        sqrt_price_limit_d18: U256,
    },
    /// `KyberSwap` Elastic single-pool swap.
    KyberElastic {
        /// Verified Elastic router.
        router: Address,
        /// Native Elastic pool fee units.
        fee: u32,
        /// Square-root price limit, checked to fit uint160.
        limit_sqrt_p: U256,
    },
    /// LFJ V2.0 router with separate bin-step and token path arrays.
    LiquidityBookV20 {
        /// Verified V2.0 router.
        router: Address,
        /// Bin step in basis points.
        bin_step: u16,
    },
}

impl SwapVenueEncoding {
    /// Human-readable canonical venue name.
    #[inline]
    #[must_use]
    pub const fn venue_name(self) -> &'static str {
        match self {
            Self::UniV2 { .. } => "uni_v2",
            Self::AeroV2 { .. } => "aero_v2",
            Self::UniV3 { .. } => "uni_v3",
            Self::AeroCl { .. } => "aero_cl",
            Self::CurveNg { .. } => "curve_ng",
            Self::Erc4626 { .. } => "erc4626",
            Self::Pendle { .. } => "pendle",
            Self::Balancer { .. } => "balancer",
            Self::UniV4 { .. } => "uni_v4",
            Self::PancakeInfinityCl { .. } => "pancake_infinity_cl",
            Self::PancakeInfinityBin { .. } => "pancake_infinity_bin",
            Self::AeroMetaRouter { .. } => "aero_meta_router",
            Self::AlgebraV3 { .. } => "algebra_v3",
            Self::CurveExchange { .. } => "curve_exchange",
            Self::BalancerV2Vault { .. } => "balancer_v2_vault",
            Self::LiquidityBook { .. } => "liquidity_book",
            Self::MaverickV2 { .. } => "maverick_v2",
            Self::FluidDex { .. } => "fluid_dex",
            Self::AmbientCroc { .. } => "ambient_croc",
            Self::EkuboCore { .. } => "ekubo_core",
            Self::DodoProxy { .. } | Self::DodoProxyWithFunding { .. } => "dodo_proxy",
            Self::WooFiRouter { .. } => "woofi_router",
            Self::ShiftedDirect { .. } => "shifted_direct",
            Self::ConvexBooster { .. } => "convex_booster",
            Self::ConvexSidechainBooster { .. } => "convex_sidechain_booster",
            Self::ConvexCrvDepositor { .. } => "convex_crv_depositor",
            Self::CurveLiquidity { .. } => "curve_liquidity",
            Self::CamelotV2 { .. } => "camelot_v2",
            Self::MaverickV1 { .. } => "maverick_v1",
            Self::KyberElastic { .. } => "kyber_elastic",
            Self::LiquidityBookV20 { .. } => "liquidity_book_v20",
        }
    }

    /// Returns the execution target contract for this leg.
    #[inline]
    #[must_use]
    pub const fn target(self, pool_address: Address) -> Address {
        match self {
            Self::UniV2 { router }
            | Self::CamelotV2 { router, .. }
            | Self::MaverickV1 { router, .. }
            | Self::KyberElastic { router, .. }
            | Self::LiquidityBookV20 { router, .. }
            | Self::AeroV2 { router, .. }
            | Self::UniV3 { router, .. }
            | Self::AeroCl { router, .. }
            | Self::Pendle { router, .. }
            | Self::Balancer { router, .. }
            | Self::AeroMetaRouter { router, .. }
            | Self::AlgebraV3 { router }
            | Self::LiquidityBook { router, .. }
            | Self::MaverickV2 { router, .. }
            | Self::EkuboCore { router, .. }
            | Self::WooFiRouter { router }
            | Self::ShiftedDirect { router, .. } => router,
            Self::CurveNg { .. } | Self::Erc4626 { .. } => pool_address,
            Self::CurveExchange { pool, .. }
            | Self::CurveLiquidity { pool, .. }
            | Self::FluidDex { pool } => pool,
            Self::ConvexCrvDepositor { depositor, .. } => depositor,
            Self::ConvexSidechainBooster {
                booster,
                is_deposit: true,
                ..
            }
            | Self::ConvexBooster { booster, .. } => booster,
            Self::ConvexSidechainBooster {
                reward_pool,
                is_deposit: false,
                ..
            } => reward_pool,
            Self::BalancerV2Vault { vault, .. } => vault,
            Self::AmbientCroc { dex, .. } => dex,
            Self::DodoProxy { proxy, .. } | Self::DodoProxyWithFunding { proxy, .. } => proxy,
            Self::UniV4 {
                universal_router, ..
            }
            | Self::PancakeInfinityCl {
                universal_router, ..
            }
            | Self::PancakeInfinityBin {
                universal_router, ..
            } => universal_router,
        }
    }

    /// Returns `true` iff this venue accepts an explicit `recipient` parameter so terminal outputs
    /// can be delivered directly to `holder` even when invoked by a non-holder private executor.
    #[inline]
    #[must_use]
    pub const fn supports_explicit_recipient(self) -> bool {
        match self {
            Self::UniV2 { .. }
            | Self::CamelotV2 { .. }
            | Self::MaverickV1 { .. }
            | Self::KyberElastic { .. }
            | Self::LiquidityBookV20 { .. }
            | Self::AeroV2 { .. }
            | Self::UniV3 { .. }
            | Self::AeroCl { .. }
            | Self::CurveNg { .. }
            | Self::CurveExchange {
                selector_kind: CurveSelectorKind::NgReceiver | CurveSelectorKind::CryptoReceiver,
                ..
            }
            | Self::Erc4626 { .. }
            | Self::Pendle { .. }
            | Self::UniV4 { .. }
            | Self::PancakeInfinityCl { .. }
            | Self::PancakeInfinityBin { .. }
            | Self::AeroMetaRouter { .. }
            | Self::AlgebraV3 { .. }
            | Self::BalancerV2Vault { .. }
            | Self::LiquidityBook { .. }
            | Self::MaverickV2 { .. }
            | Self::FluidDex { .. }
            | Self::EkuboCore { .. }
            | Self::WooFiRouter { .. }
            | Self::ShiftedDirect {
                wire_kind:
                    ShiftedWireKind::SmarDex | ShiftedWireKind::KyberDmm | ShiftedWireKind::BancorV3,
                ..
            } => true,
            Self::CurveLiquidity { abi, .. } => abi.has_receiver(),
            Self::Balancer { .. }
            | Self::CurveExchange {
                selector_kind:
                    CurveSelectorKind::V1Int128
                    | CurveSelectorKind::V2Uint256
                    | CurveSelectorKind::Underlying,
                ..
            }
            | Self::AmbientCroc { .. }
            | Self::DodoProxy { .. }
            | Self::DodoProxyWithFunding { .. }
            | Self::ShiftedDirect {
                wire_kind: ShiftedWireKind::Carbon { .. } | ShiftedWireKind::CowAmm,
                ..
            }
            | Self::ConvexSidechainBooster { .. }
            | Self::ConvexCrvDepositor { .. }
            | Self::ConvexBooster { .. } => false,
        }
    }

    /// Returns `true` iff this venue lacks an on-chain `minAmountOut` revert argument and MUST be
    /// paired with an external post-condition balance floor guard (`HpmPostConditionGuard`).
    #[inline]
    #[must_use]
    pub const fn requires_external_output_guard(self) -> bool {
        matches!(
            self,
            Self::Erc4626 { .. }
                | Self::ConvexBooster { .. }
                | Self::ConvexSidechainBooster { .. }
                | Self::ConvexCrvDepositor { .. }
        )
    }

    /// Returns the contract that pulls the input token for this venue.
    #[inline]
    #[must_use]
    pub const fn approval_spender(self, pool_address: Address) -> Address {
        match self {
            Self::DodoProxyWithFunding {
                approval_spender, ..
            } => approval_spender,
            _ => self.target(pool_address),
        }
    }

    /// Returns `true` iff this venue accepts a full-width `uint256` runtime-piped input amount
    /// through a single top-level [`CallArgRole::BoundedAmount`] slot under an ERC-20 approval or
    /// burn-from-caller funding mode.
    ///
    /// Venues funded via `Permit2` (`uint160` cap), venues encoding narrow `uint128`/`int128`
    /// amounts (`AmbientCroc`, `EkuboCore`, Carbon `DeFi`), and venues whose input amount lives
    /// inside a dynamic ABI tail (`AeroMetaRouter`, `BalancerV2Vault`, `CurveLiquidity`
    /// StableSwap-NG deposits, `UniV4`, `PancakeInfinity*`) return `false`.
    #[inline]
    #[must_use]
    pub const fn supports_runtime_piped_amount(self) -> bool {
        match self {
            Self::UniV2 { .. }
            | Self::AeroV2 { .. }
            | Self::UniV3 { .. }
            | Self::AeroCl { .. }
            | Self::CurveNg { .. }
            | Self::Erc4626 { .. }
            | Self::Pendle { .. }
            | Self::AlgebraV3 { .. }
            | Self::CurveExchange { .. }
            | Self::LiquidityBook { .. }
            | Self::MaverickV2 { .. }
            | Self::FluidDex { .. }
            | Self::DodoProxy { .. }
            | Self::DodoProxyWithFunding { .. }
            | Self::WooFiRouter { .. }
            | Self::ShiftedDirect {
                wire_kind:
                    ShiftedWireKind::SmarDex
                    | ShiftedWireKind::KyberDmm
                    | ShiftedWireKind::BancorV3
                    | ShiftedWireKind::CowAmm,
                ..
            }
            | Self::ConvexBooster { .. }
            | Self::ConvexSidechainBooster { .. }
            | Self::ConvexCrvDepositor { .. }
            | Self::CamelotV2 { .. }
            | Self::MaverickV1 { .. }
            | Self::KyberElastic { .. }
            | Self::LiquidityBookV20 { .. }
            | Self::CurveLiquidity {
                is_deposit: false, ..
            }
            | Self::CurveLiquidity {
                abi:
                    CurveLiquidityAbi::StableLegacy { .. }
                    | CurveLiquidityAbi::CryptoLegacy
                    | CurveLiquidityAbi::CryptoNg
                    | CurveLiquidityAbi::TricryptoNgWeth,
                is_deposit: true,
                ..
            } => true,
            Self::Balancer { .. }
            | Self::UniV4 { .. }
            | Self::PancakeInfinityCl { .. }
            | Self::PancakeInfinityBin { .. }
            | Self::AeroMetaRouter { .. }
            | Self::BalancerV2Vault { .. }
            | Self::AmbientCroc { .. }
            | Self::EkuboCore { .. }
            | Self::ShiftedDirect {
                wire_kind: ShiftedWireKind::Carbon { .. },
                ..
            }
            | Self::CurveLiquidity {
                abi: CurveLiquidityAbi::StableNg,
                is_deposit: true,
                ..
            } => false,
        }
    }

    /// How input tokens must be funded to the target prior to calling this leg.
    #[inline]
    #[must_use]
    const fn funding_mode(self) -> LegFundingMode {
        match self {
            Self::UniV2 { .. }
            | Self::CamelotV2 { .. }
            | Self::MaverickV1 { .. }
            | Self::KyberElastic { .. }
            | Self::LiquidityBookV20 { .. }
            | Self::AeroV2 { .. }
            | Self::UniV3 { .. }
            | Self::AeroCl { .. }
            | Self::CurveNg { .. }
            | Self::CurveExchange { .. }
            | Self::Erc4626 { is_deposit: true }
            | Self::CurveLiquidity {
                is_deposit: true, ..
            }
            | Self::ConvexCrvDepositor { .. }
            | Self::ConvexSidechainBooster {
                is_deposit: true, ..
            }
            | Self::ConvexBooster {
                is_deposit: true, ..
            }
            | Self::Pendle { .. }
            | Self::AeroMetaRouter { .. }
            | Self::AlgebraV3 { .. }
            | Self::BalancerV2Vault { .. }
            | Self::LiquidityBook { .. }
            | Self::MaverickV2 { .. }
            | Self::FluidDex { .. }
            | Self::AmbientCroc { .. }
            | Self::EkuboCore { .. }
            | Self::DodoProxy { .. }
            | Self::DodoProxyWithFunding { .. }
            | Self::WooFiRouter { .. }
            | Self::ShiftedDirect { .. } => LegFundingMode::ApproveSpender,
            // Balancer V3 `RouterCommon` pulls ERC-20 input through canonical Permit2.
            Self::Balancer { permit2, .. } => LegFundingMode::Permit2Allowance { permit2 },
            Self::UniV4 { .. } => LegFundingMode::Permit2Allowance {
                permit2: CANONICAL_PERMIT2_ADDRESS,
            },
            Self::PancakeInfinityCl { permit2, .. } | Self::PancakeInfinityBin { permit2, .. } => {
                LegFundingMode::Permit2Allowance { permit2 }
            }
            // `redeem(shares, receiver, owner)` and Convex `Booster.withdraw(pid, amount)` burn
            // directly from `msg.sender`; self-approving is unnecessary and reverts on strict ERC-20s.
            Self::Erc4626 { is_deposit: false }
            | Self::CurveLiquidity {
                is_deposit: false, ..
            }
            | Self::ConvexSidechainBooster {
                is_deposit: false, ..
            }
            | Self::ConvexBooster {
                is_deposit: false, ..
            } => LegFundingMode::BurnFromCaller,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LegFundingMode {
    ApproveSpender,
    Permit2Allowance { permit2: Address },
    BurnFromCaller,
}

/// One executable swap leg in a multi-venue swap batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapBatchLeg {
    /// Onchain pool, market, or vault contract address.
    pub pool_address: Address,
    /// Input token asset.
    pub token_in: AssetId,
    /// Output token asset.
    pub token_out: AssetId,
    /// Exact input amount for this leg in raw smallest token units.
    pub amount_in: U256,
    /// Strict minimum acceptable output for this leg in raw smallest token units.
    pub min_amount_out: U256,
    /// Venue-specific ABI encoding parameters.
    pub venue: SwapVenueEncoding,
}

/// Complete multi-venue swap batch plan translated into verified calldata.
#[derive(Clone, Copy, Debug)]
pub struct SwapBatchPlan<'a> {
    /// Target EVM chain.
    pub chain: Chain,
    /// Beneficial holder supplying input tokens and receiving all terminal output tokens.
    pub holder: Address,
    /// Execution account: `plan.holder` for direct holder-originated sequential calls (recommended
    /// for EOAs), OR a private holder-owned/holder-gated executor contract. Canonical public
    /// `Multicall3` (`0xcA11bde05977b3631167028862bE2a173976CA11`) is strictly forbidden!
    pub executor: Address,
    /// Root input asset supplied by `holder`.
    pub token_in: AssetId,
    /// Terminal output asset delivered to `holder`.
    pub token_out: AssetId,
    /// Exact total root input amount supplied by `holder` across all root legs.
    pub total_amount_in: U256,
    /// Inclusion deadline in Unix seconds.
    pub deadline: u64,
    /// Topologically ordered swap legs (single-hop, multi-hop, or split multi-leg).
    pub legs: &'a [SwapBatchLeg],
    /// Tokens requiring an explicit `approve(spender, 0)` reset before setting a non-zero allowance.
    pub zero_reset_tokens: &'a BTreeSet<(Chain, Address)>,
}

/// Exact-sum ERC-20 approval required for a `(token, spender)` pair (`INV-DS-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapApprovalPlan {
    /// ERC-20 token contract address.
    pub token: Address,
    /// Approved spender (router, pool, vault, or canonical Permit2).
    pub spender: Address,
    /// Exact sum of input amounts across all legs consuming `(token, spender)` (strictly `< U256::MAX`).
    pub exact_amount: U256,
    /// Whether `approve(spender, 0)` must be emitted prior to `approve(spender, exact_amount)`.
    pub requires_zero_reset: bool,
}

/// Exact-sum canonical Permit2 allowance (`Permit2.approve(token, spender, uint160, uint48)`)
/// required for Balancer V3 `RouterCommon` settlement (`INV-DS-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapPermit2ApprovalPlan {
    /// Canonical Permit2 contract address (`0x000000000022D473030F116dDEE9F6B43aC78BA3`).
    pub permit2: Address,
    /// ERC-20 token contract address.
    pub token: Address,
    /// Approved venue router (e.g., Balancer V3 router).
    pub spender: Address,
    /// Exact sum of input amounts (verified `<= uint160::MAX`).
    pub exact_amount: U256,
    /// Permit2 expiration Unix timestamp (verified `1..=uint48::MAX`).
    pub expiration: u64,
}

/// Aggregated minimum output delivered to `recipient` for guard/floor verification.
///
/// Whenever [`Self::requires_external_guard`] is `true` (e.g., ERC-4626 `deposit`/`redeem` calls,
/// which carry no on-chain `minAmountOut` argument), callers **MUST** enforce this floor via an
/// on-chain `HpmPostConditionGuard` `BalanceFloorCheck` and/or fail-closed post-simulation delta
/// check, and MUST NEVER discard `output_floors`!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapOutputFloor {
    /// Output recipient (`plan.holder` for terminal outputs and all direct-holder legs).
    pub recipient: Address,
    /// Output asset.
    pub token: AssetId,
    /// Exact sum of `min_amount_out` across all contributing legs delivering `token` to `recipient`.
    pub min_amount_out: U256,
    /// `true` whenever any contributing leg lacks an on-chain `minAmountOut` revert parameter
    /// (such as ERC-4626 `deposit`/`redeem`) and therefore requires external guard/floor enforcement.
    pub requires_external_guard: bool,
}

/// Result of lowering a [`SwapBatchPlan`] into verified swap calldata.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed direct-single-call vs direct-holder-sequence vs private-executor-batch result"
)]
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncodedSwapBatch {
    /// Single-leg swap invoked directly from `holder` without an intermediary wrapper.
    DirectRawCall {
        /// Target router, pool, or vault address.
        target: Address,
        /// Pinned 4-byte function selector.
        selector: [u8; 4],
        /// Exact ABI-encoded calldata (`selector || head || tail`).
        calldata: Vec<u8>,
        /// Native ETH forwarded (`U256::ZERO` for ERC-20 swaps).
        native_value: U256,
        /// Typed `LoweringCall` representation of the single swap leg.
        call: LoweringCall,
        /// Funding calls to execute from the holder before the swap.
        funding_calls: Vec<LoweringCall>,
        /// Exact-sum ERC-20 approval(s) required from `holder` prior to this call (`INV-DS-06`).
        approvals: Vec<SwapApprovalPlan>,
        /// Minimum output floor(s) delivered directly to `holder`.
        output_floors: Vec<SwapOutputFloor>,
        /// `true` when at least one `output_floors` entry requires caller/guard enforcement (e.g.
        /// ERC-4626 `deposit`/`redeem` lacking an on-chain `minAmountOut` parameter).
        requires_output_floor_guard: bool,
    },
    /// Multi-leg or multi-step swap sequence executed directly from `holder` (`msg.sender == holder`)
    /// with ZERO allowance to permissionless public `Multicall3` and all intermediate/final tokens
    /// remaining strictly in `holder`'s custody at all times.
    DirectHolderSequence {
        /// Ordered holder-originated calls: exact-sum `ERC20.approve` / `Permit2.approve` /
        /// `ERC20.transfer` (`UniV4`) + venue swaps delivering directly to `holder`.
        direct_calls: Vec<LoweringCall>,
        /// Deduplicated 4-byte selectors per target address for `SealedCodePin` construction.
        target_selectors: BTreeMap<Address, Vec<[u8; 4]>>,
        /// Total native ETH forwarded across all calls.
        total_native_value: U256,
        /// Exact-sum ERC-20 approvals executed directly by `holder` (`INV-DS-06`).
        approvals: Vec<SwapApprovalPlan>,
        /// Exact-sum Permit2 allowances executed directly by `holder` (`INV-DS-06`).
        permit2_approvals: Vec<SwapPermit2ApprovalPlan>,
        /// Aggregated minimum output floor(s) delivered directly to `holder`.
        output_floors: Vec<SwapOutputFloor>,
        /// Per-leg production checks for outputs that are consumed before settlement.
        intermediate_checks: Vec<SwapIntermediateCheck>,
        /// `true` when at least one `output_floors` entry requires caller/guard enforcement.
        requires_output_floor_guard: bool,
    },
    /// Multi-leg atomic swap batch executed via an explicit private holder-owned / holder-gated
    /// executor contract (strictly NEVER canonical public `Multicall3`).
    PrivateExecutorBatch {
        /// Verified private holder-gated executor address (`!= MULTICALL3_ADDRESS`).
        executor: Address,
        /// Ordered atomic calls: `transferFrom` + exact-sum approvals/transfers + swaps + residual
        /// intermediate sweep to `holder`.
        calls: Vec<LoweringCall>,
        /// Deduplicated 4-byte selectors per target address for `SealedCodePin` construction.
        target_selectors: BTreeMap<Address, Vec<[u8; 4]>>,
        /// Total native ETH forwarded across all calls.
        total_native_value: U256,
        /// Exact-sum ERC-20 approvals executed inside the batch (`INV-DS-06`).
        approvals: Vec<SwapApprovalPlan>,
        /// Exact-sum Permit2 allowances executed inside the batch (`INV-DS-06`).
        permit2_approvals: Vec<SwapPermit2ApprovalPlan>,
        /// Aggregated minimum output floor(s) delivered to `holder`.
        output_floors: Vec<SwapOutputFloor>,
        /// Per-leg production checks before an intermediate output is spent or forwarded.
        intermediate_checks: Vec<SwapIntermediateCheck>,
        /// `true` when at least one `output_floors` entry requires caller/guard enforcement.
        requires_output_floor_guard: bool,
    },
}

/// Minimum production to enforce around the identified swap call in an atomic batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapIntermediateCheck {
    /// Index of the swap in the ordered call list.
    pub call_index: usize,
    /// Account receiving the intermediate output.
    pub recipient: Address,
    /// Intermediate asset.
    pub token: AssetId,
    /// Minimum increase in the recipient's balance across this call.
    pub min_amount_out: U256,
}

impl EncodedSwapBatch {
    /// Consumes the encoding and returns every call in execution order.
    #[must_use]
    pub fn into_calls(self) -> Vec<LoweringCall> {
        match self {
            Self::DirectRawCall {
                mut funding_calls,
                call,
                ..
            } => {
                funding_calls.push(call);
                funding_calls
            }
            Self::DirectHolderSequence { direct_calls, .. }
            | Self::PrivateExecutorBatch {
                calls: direct_calls,
                ..
            } => direct_calls,
        }
    }

    /// Returns the leg-local production checks required by the encoding.
    #[must_use]
    pub fn intermediate_checks(&self) -> &[SwapIntermediateCheck] {
        match self {
            Self::DirectRawCall { .. } => &[],
            Self::DirectHolderSequence {
                intermediate_checks,
                ..
            }
            | Self::PrivateExecutorBatch {
                intermediate_checks,
                ..
            } => intermediate_checks,
        }
    }

    /// Returns all required output floors that callers must enforce (never silently discarded).
    #[must_use]
    pub fn output_floors(&self) -> &[SwapOutputFloor] {
        match self {
            Self::DirectRawCall { output_floors, .. }
            | Self::DirectHolderSequence { output_floors, .. }
            | Self::PrivateExecutorBatch { output_floors, .. } => output_floors,
        }
    }

    /// Returns `true` if any leg lacks an on-chain `minAmountOut` revert parameter (e.g., ERC-4626)
    /// and therefore requires explicit external guard / post-condition balance floor enforcement.
    #[must_use]
    pub const fn requires_output_floor_guard(&self) -> bool {
        match self {
            Self::DirectRawCall {
                requires_output_floor_guard,
                ..
            }
            | Self::DirectHolderSequence {
                requires_output_floor_guard,
                ..
            }
            | Self::PrivateExecutorBatch {
                requires_output_floor_guard,
                ..
            } => *requires_output_floor_guard,
        }
    }
}

/// Stateless zero-`dyn` multi-venue swap-batch lowering namespace.
#[derive(Clone, Copy, Debug)]
pub struct SwapBatchLowering;

impl SwapBatchLowering {
    /// Translates a validated [`SwapBatchPlan`] into verified calldata
    /// ([`EncodedSwapBatch::DirectRawCall`], [`EncodedSwapBatch::DirectHolderSequence`], or
    /// [`EncodedSwapBatch::PrivateExecutorBatch`]).
    ///
    /// # Errors
    ///
    /// Returns [`SwapBatchError`] on empty legs, zero addresses, unsafe public `Multicall3`
    /// executor, conservation mismatch, uncapped approval overflow, unsafe multi-leg recipient
    /// semantics, or invalid venue/Permit2 parameters.
    pub fn encode_route_plan_calls(
        plan: &SwapBatchPlan<'_>,
    ) -> Result<EncodedSwapBatch, SwapBatchError> {
        encode_route_plan_calls(plan)
    }
}

/// Looks up the manifest-verified contract address matching `(chain, abi_path)` in `contracts`.
#[must_use]
pub fn resolve_manifest_router(
    contracts: &ContractRegistry,
    chain: Chain,
    abi_path: &str,
) -> Option<Address> {
    contracts
        .get_by_abi_path(chain.chain_id(), abi_path)
        .map(|c| c.address)
}

/// Translates a validated [`SwapBatchPlan`] into verified calldata across all 9 routed
/// protocol families (`UniV2`, `AeroV2`, `UniV3`, `AeroCl`, `CurveNg`, `Erc4626`, `Pendle`,
/// `Balancer`, `UniV4`).
///
/// # Errors
///
/// Returns [`SwapBatchError`] if any invariant fails (fail-closed).
pub fn encode_route_plan_calls(
    plan: &SwapBatchPlan<'_>,
) -> Result<EncodedSwapBatch, SwapBatchError> {
    let ledger = validate_plan_invariants(plan)?;
    let in_addr = erc20_addr(plan.token_in, 0)?;

    if plan.executor == plan.holder {
        // Direct holder EOA execution: single-leg venues that require at most a standard ERC-20
        // approval (or self-burn on ERC-4626 redeem) emit `DirectRawCall`; multi-leg routes,
        // Balancer V3 (ERC20.approve(permit2) + Permit2.approve(router) + swap), and UniV4
        // (ERC20.transfer + UniversalRouter.execute) emit `DirectHolderSequence` directly from
        // `holder` with ZERO allowance to public `Multicall3`!
        if let [single] = plan.legs
            && matches!(
                single.venue.funding_mode(),
                LegFundingMode::ApproveSpender | LegFundingMode::BurnFromCaller
            )
        {
            return encode_single_direct_leg(plan, single);
        }
        return encode_direct_holder_sequence(plan);
    }

    encode_private_executor_batch(plan, in_addr, &ledger)
}

fn encode_single_direct_leg(
    plan: &SwapBatchPlan<'_>,
    single: &SwapBatchLeg,
) -> Result<EncodedSwapBatch, SwapBatchError> {
    let leg_call = encode_swap_leg_call(0, single, plan.holder, plan.holder, plan.deadline)?;
    let calldata = encode_lowering_call_calldata(&leg_call)?;
    let selector = leg_call
        .selector
        .ok_or_else(|| SwapBatchError::CalldataEncoding {
            detail: "encoded swap leg missing selector".to_owned(),
        })?;
    let (approvals, _permit2_approvals) =
        collect_exact_approvals(plan.chain, plan.legs, plan.deadline, plan.zero_reset_tokens)?;
    let mut funding_calls = Vec::with_capacity(2);
    for approval in &approvals {
        if approval.requires_zero_reset {
            funding_calls.push(build_erc20_approve_call(
                approval.token,
                approval.spender,
                U256::ZERO,
            ));
        }
        funding_calls.push(build_erc20_approve_call(
            approval.token,
            approval.spender,
            approval.exact_amount,
        ));
    }
    let requires_external_guard = single.venue.requires_external_output_guard();
    let output_floors = vec![SwapOutputFloor {
        recipient: plan.holder,
        token: single.token_out,
        min_amount_out: single.min_amount_out,
        requires_external_guard,
    }];
    Ok(EncodedSwapBatch::DirectRawCall {
        target: leg_call.target,
        selector,
        calldata,
        native_value: leg_call.native_value,
        call: leg_call,
        funding_calls,
        approvals,
        output_floors,
        requires_output_floor_guard: requires_external_guard,
    })
}

fn encode_direct_holder_sequence(
    plan: &SwapBatchPlan<'_>,
) -> Result<EncodedSwapBatch, SwapBatchError> {
    let (approvals, permit2_approvals) =
        collect_exact_approvals(plan.chain, plan.legs, plan.deadline, plan.zero_reset_tokens)?;
    let mut approval_state = ApprovalEmissionState::new(&approvals, &permit2_approvals);

    let mut direct_calls = Vec::with_capacity(plan.legs.len().saturating_mul(3));
    let mut target_selectors: BTreeMap<Address, Vec<[u8; 4]>> = BTreeMap::new();
    let mut total_native_value = U256::ZERO;
    let mut floor_acc = OutputFloorAccumulator::default();

    for (leg_idx, leg) in plan.legs.iter().enumerate() {
        // Direct holder execution delivers BOTH intermediate and terminal outputs directly to
        // `plan.holder` so funds and any favorable slippage surplus remain strictly in `holder`'s
        // custody at all times.
        let leg_call = encode_swap_leg_call(leg_idx, leg, plan.holder, plan.holder, plan.deadline)?;
        let leg_in_addr = erc20_addr(leg.token_in, leg_idx)?;

        approval_state.emit_leg_funding_calls(
            leg,
            leg_in_addr,
            leg_call.target,
            Some(&mut target_selectors),
            &mut direct_calls,
        );

        if let Some(sel) = leg_call.selector {
            record_selector(&mut target_selectors, leg_call.target, sel);
        }
        total_native_value = total_native_value
            .checked_add(leg_call.native_value)
            .ok_or_else(|| SwapBatchError::InvalidAmount {
                leg_index: leg_idx,
                detail: "total native ETH value overflowed U256".to_owned(),
            })?;
        floor_acc.record_leg(
            leg_idx,
            leg,
            plan.token_out,
            plan.holder,
            direct_calls.len(),
            false,
        )?;
        direct_calls.push(leg_call);
    }

    let (output_floors, intermediate_checks) = floor_acc.finish();
    let requires_output_floor_guard =
        !intermediate_checks.is_empty() || output_floors.iter().any(|f| f.requires_external_guard);

    Ok(EncodedSwapBatch::DirectHolderSequence {
        direct_calls,
        target_selectors,
        total_native_value,
        approvals,
        permit2_approvals,
        output_floors,
        intermediate_checks,
        requires_output_floor_guard,
    })
}

fn encode_private_executor_batch(
    plan: &SwapBatchPlan<'_>,
    in_addr: Address,
    ledger: &ValidatedBatchLedger,
) -> Result<EncodedSwapBatch, SwapBatchError> {
    let (approvals, permit2_approvals) =
        collect_exact_approvals(plan.chain, plan.legs, plan.deadline, plan.zero_reset_tokens)?;
    let mut approval_state = ApprovalEmissionState::new(&approvals, &permit2_approvals);

    let mut calls = Vec::with_capacity(plan.legs.len().saturating_mul(3).saturating_add(1));
    let mut target_selectors: BTreeMap<Address, Vec<[u8; 4]>> = BTreeMap::new();
    let mut total_native_value = U256::ZERO;
    let mut floor_acc = OutputFloorAccumulator::default();

    // 1. Pull exact `total_amount_in` from `holder` into the private holder-gated `executor`.
    record_selector(&mut target_selectors, in_addr, ERC20_TRANSFER_FROM_SELECTOR);
    calls.push(build_erc20_transfer_from_call(
        in_addr,
        plan.holder,
        plan.executor,
        plan.total_amount_in,
    ));

    // 2. Emit exact-sum approvals, Permit2 approvals and swap legs in order.
    for (leg_idx, leg) in plan.legs.iter().enumerate() {
        let is_terminal = leg.token_out == plan.token_out;
        let settle_to_holder = is_terminal && !leg.venue.supports_explicit_recipient();
        let leg_recipient = if is_terminal && !settle_to_holder {
            plan.holder
        } else {
            plan.executor
        };
        let leg_call =
            encode_swap_leg_call(leg_idx, leg, leg_recipient, plan.executor, plan.deadline)?;
        let leg_in_addr = erc20_addr(leg.token_in, leg_idx)?;

        approval_state.emit_leg_funding_calls(
            leg,
            leg_in_addr,
            leg_call.target,
            Some(&mut target_selectors),
            &mut calls,
        );

        if let Some(sel) = leg_call.selector {
            record_selector(&mut target_selectors, leg_call.target, sel);
        }
        total_native_value = total_native_value
            .checked_add(leg_call.native_value)
            .ok_or_else(|| SwapBatchError::InvalidAmount {
                leg_index: leg_idx,
                detail: "total native ETH value overflowed U256".to_owned(),
            })?;
        if settle_to_holder {
            floor_acc.intermediate_checks.push(SwapIntermediateCheck {
                call_index: calls.len(),
                recipient: plan.executor,
                token: leg.token_out,
                min_amount_out: leg.min_amount_out,
            });
        }
        let checked_recipient = if is_terminal {
            plan.holder
        } else {
            leg_recipient
        };
        floor_acc.record_leg(
            leg_idx,
            leg,
            plan.token_out,
            checked_recipient,
            calls.len(),
            settle_to_holder,
        )?;
        calls.push(leg_call);
        if settle_to_holder {
            let token = erc20_addr(leg.token_out, leg_idx)?;
            record_selector(&mut target_selectors, token, ERC20_TRANSFER_SELECTOR);
            calls.push(build_erc20_transfer_call(
                token,
                plan.holder,
                leg.min_amount_out,
            ));
        }
    }

    // 3. Sweep any guaranteed unconsumed intermediate minimum back to `plan.holder` so static
    //    intermediate residual balances are never stranded on the private executor.
    ledger.for_each_remaining(|inter_addr, remaining_min| {
        record_selector(&mut target_selectors, inter_addr, ERC20_TRANSFER_SELECTOR);
        calls.push(build_erc20_transfer_call(
            inter_addr,
            plan.holder,
            remaining_min,
        ));
    });

    let (output_floors, intermediate_checks) = floor_acc.finish();
    let requires_output_floor_guard =
        !intermediate_checks.is_empty() || output_floors.iter().any(|f| f.requires_external_guard);

    Ok(EncodedSwapBatch::PrivateExecutorBatch {
        executor: plan.executor,
        calls,
        target_selectors,
        total_native_value,
        approvals,
        permit2_approvals,
        output_floors,
        intermediate_checks,
        requires_output_floor_guard,
    })
}

#[derive(Default)]
struct OutputFloorAccumulator {
    entries: SmallVec<[SwapOutputFloor; 2]>,
    intermediate_checks: Vec<SwapIntermediateCheck>,
}

impl OutputFloorAccumulator {
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "whether a transfer settles the output affects guard selection"
    )]
    fn record_leg(
        &mut self,
        leg_idx: usize,
        leg: &SwapBatchLeg,
        plan_token_out: AssetId,
        recipient: Address,
        call_index: usize,
        transferred: bool,
    ) -> Result<(), SwapBatchError> {
        let requires_guard = leg.venue.requires_external_output_guard();
        if leg.token_out != plan_token_out {
            if requires_guard {
                self.intermediate_checks.push(SwapIntermediateCheck {
                    call_index,
                    recipient,
                    token: leg.token_out,
                    min_amount_out: leg.min_amount_out,
                });
            }
            return Ok(());
        }
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|floor| floor.recipient == recipient && floor.token == leg.token_out)
        {
            entry.min_amount_out = entry
                .min_amount_out
                .checked_add(leg.min_amount_out)
                .ok_or_else(|| SwapBatchError::InvalidAmount {
                    leg_index: leg_idx,
                    detail: "output floor min_amount_out sum overflowed U256".to_owned(),
                })?;
            entry.requires_external_guard |= requires_guard || transferred;
        } else {
            self.entries.push(SwapOutputFloor {
                recipient,
                token: leg.token_out,
                min_amount_out: leg.min_amount_out,
                requires_external_guard: requires_guard || transferred,
            });
        }
        Ok(())
    }

    fn finish(mut self) -> (Vec<SwapOutputFloor>, Vec<SwapIntermediateCheck>) {
        if self.entries.len() > 1 {
            self.entries
                .sort_unstable_by_key(|floor| (floor.recipient, floor.token));
        }
        (self.entries.into_vec(), self.intermediate_checks)
    }
}

/// Zero-BTree sorted-slice + inline `SmallVec<[bool; 16]>` approval emission tracker.
///
/// Expects `approvals` sorted ascending by `(token, spender)` and `permit2_approvals` sorted
/// ascending by `(token, permit2, spender)` (guaranteed by [`collect_exact_approvals`]).
struct ApprovalEmissionState<'a> {
    approvals: &'a [SwapApprovalPlan],
    permit2_approvals: &'a [SwapPermit2ApprovalPlan],
    emitted_erc20: SmallVec<[bool; 16]>,
    emitted_permit2: SmallVec<[bool; 16]>,
}

impl<'a> ApprovalEmissionState<'a> {
    fn new(
        approvals: &'a [SwapApprovalPlan],
        permit2_approvals: &'a [SwapPermit2ApprovalPlan],
    ) -> Self {
        let mut emitted_erc20 = SmallVec::with_capacity(approvals.len());
        emitted_erc20.resize(approvals.len(), false);
        let mut emitted_permit2 = SmallVec::with_capacity(permit2_approvals.len());
        emitted_permit2.resize(permit2_approvals.len(), false);
        Self {
            approvals,
            permit2_approvals,
            emitted_erc20,
            emitted_permit2,
        }
    }

    fn find_erc20(&self, token: Address, spender: Address) -> Option<(usize, SwapApprovalPlan)> {
        let idx = self
            .approvals
            .binary_search_by_key(&(token, spender), |a| (a.token, a.spender))
            .ok()?;
        self.approvals.get(idx).copied().map(|plan| (idx, plan))
    }

    fn find_permit2(
        &self,
        token: Address,
        permit2: Address,
        spender: Address,
    ) -> Option<(usize, SwapPermit2ApprovalPlan)> {
        let idx = self
            .permit2_approvals
            .binary_search_by_key(&(token, permit2, spender), |p| {
                (p.token, p.permit2, p.spender)
            })
            .ok()?;
        self.permit2_approvals
            .get(idx)
            .copied()
            .map(|plan| (idx, plan))
    }

    fn emit_leg_funding_calls(
        &mut self,
        leg: &SwapBatchLeg,
        leg_in_addr: Address,
        target: Address,
        mut target_selectors: Option<&mut BTreeMap<Address, Vec<[u8; 4]>>>,
        calls: &mut Vec<LoweringCall>,
    ) {
        match leg.venue.funding_mode() {
            LegFundingMode::ApproveSpender => {
                self.emit_erc20_approval_if_needed(
                    leg_in_addr,
                    leg.venue.approval_spender(leg.pool_address),
                    target_selectors,
                    calls,
                );
            }
            LegFundingMode::Permit2Allowance { permit2 } => {
                self.emit_erc20_approval_if_needed(
                    leg_in_addr,
                    permit2,
                    target_selectors.as_deref_mut(),
                    calls,
                );
                if let Some((idx, p2)) = self.find_permit2(leg_in_addr, permit2, target)
                    && let Some(emitted) = self.emitted_permit2.get_mut(idx)
                    && !*emitted
                {
                    *emitted = true;
                    if let Some(selectors) = target_selectors {
                        record_selector(selectors, p2.permit2, PERMIT2_APPROVE_SELECTOR);
                    }
                    calls.push(build_permit2_approve_call(
                        p2.permit2,
                        p2.token,
                        p2.spender,
                        p2.exact_amount,
                        p2.expiration,
                    ));
                }
            }
            LegFundingMode::BurnFromCaller => {}
        }
    }

    fn emit_erc20_approval_if_needed(
        &mut self,
        token: Address,
        spender: Address,
        target_selectors: Option<&mut BTreeMap<Address, Vec<[u8; 4]>>>,
        calls: &mut Vec<LoweringCall>,
    ) {
        if let Some((idx, appr)) = self.find_erc20(token, spender)
            && let Some(emitted) = self.emitted_erc20.get_mut(idx)
            && !*emitted
        {
            *emitted = true;
            if let Some(selectors) = target_selectors {
                record_selector(selectors, appr.token, ERC20_APPROVE_SELECTOR);
            }
            if appr.requires_zero_reset {
                calls.push(build_erc20_approve_call(
                    appr.token,
                    appr.spender,
                    U256::ZERO,
                ));
            }
            calls.push(build_erc20_approve_call(
                appr.token,
                appr.spender,
                appr.exact_amount,
            ));
        }
    }
}

fn validate_swap_leg_call_inputs(
    leg_index: usize,
    leg: &SwapBatchLeg,
    recipient: Address,
    owner: Address,
) -> Result<(Address, Address), SwapBatchError> {
    reject_public_multicall3_approval(leg.venue.target(leg.pool_address))?;
    reject_public_multicall3_approval(recipient)?;
    reject_public_multicall3_approval(owner)?;
    if recipient.is_zero() {
        return Err(SwapBatchError::ZeroAddress { label: "recipient" });
    }
    if owner.is_zero() {
        return Err(SwapBatchError::ZeroAddress { label: "owner" });
    }
    if leg.pool_address.is_zero() {
        return Err(SwapBatchError::ZeroAddress { label: "pool" });
    }
    if leg.amount_in.is_zero() {
        return Err(SwapBatchError::InvalidAmount {
            leg_index,
            detail: "leg amount_in must be > 0".to_owned(),
        });
    }
    if leg.min_amount_out.is_zero() {
        return Err(SwapBatchError::InvalidAmount {
            leg_index,
            detail: "leg min_amount_out must be > 0 (zero slippage floor forbidden)".to_owned(),
        });
    }
    let in_addr = erc20_addr(leg.token_in, leg_index)?;
    let out_addr = erc20_addr(leg.token_out, leg_index)?;
    reject_public_multicall3_approval(in_addr)?;
    reject_public_multicall3_approval(out_addr)?;
    if in_addr == out_addr {
        return Err(SwapBatchError::InvalidToken {
            leg_index,
            detail: "leg token_in and token_out must be distinct".to_owned(),
        });
    }
    Ok((in_addr, out_addr))
}

/// Encodes a single [`SwapBatchLeg`] into a typed [`LoweringCall`] with pinned security roles
/// (`CallArgRole::Recipient`, `TokenAddress`, `BoundedAmount`, `MinOutput`, `Deadline`).
///
/// # Errors
///
/// Returns [`SwapBatchError`] on invalid addresses, zero amounts, or out-of-range ABI parameters.
#[expect(
    clippy::too_many_lines,
    reason = "closed exhaustive dispatch over all generalized SwapVenueEncoding wire families"
)]
pub fn encode_swap_leg_call(
    leg_index: usize,
    leg: &SwapBatchLeg,
    recipient: Address,
    owner: Address,
    deadline: u64,
) -> Result<LoweringCall, SwapBatchError> {
    let (in_addr, out_addr) = validate_swap_leg_call_inputs(leg_index, leg, recipient, owner)?;
    if recipient != owner && !leg.venue.supports_explicit_recipient() {
        return Err(SwapBatchError::UnsupportedMultiLegRecipient {
            venue: leg.venue.venue_name(),
        });
    }
    let target = leg.venue.target(leg.pool_address);
    let _ = validate_venue_and_calldata_len(leg_index, leg, target, in_addr, out_addr, deadline)?;

    match &leg.venue {
        &SwapVenueEncoding::UniV2 { router } => Ok(encode_univ2_leg(
            leg, in_addr, out_addr, recipient, deadline, router,
        )),
        &SwapVenueEncoding::AeroV2 {
            router,
            factory,
            stable,
        } => {
            let style = if stable {
                SolidlyPoolStyle::Stable
            } else {
                SolidlyPoolStyle::Volatile
            };
            Ok(encode_aerov2_leg(
                leg, in_addr, out_addr, recipient, deadline, router, factory, style,
            ))
        }
        &SwapVenueEncoding::UniV3 {
            router,
            fee_ppm,
            has_deadline,
        } => Ok(encode_univ3_leg(
            leg,
            in_addr,
            out_addr,
            recipient,
            deadline,
            router,
            fee_ppm,
            has_deadline,
        )),
        &SwapVenueEncoding::AeroCl {
            router,
            tick_spacing,
        } => Ok(encode_aerocl_leg(
            leg,
            in_addr,
            out_addr,
            recipient,
            deadline,
            router,
            tick_spacing,
        )),
        &SwapVenueEncoding::CurveNg { i, j } => Ok(encode_curve_exchange_leg(
            leg,
            recipient,
            leg.pool_address,
            CurveSelectorKind::NgReceiver,
            i,
            j,
        )),
        &SwapVenueEncoding::Erc4626 { is_deposit } => {
            Ok(encode_erc4626_leg(leg, recipient, owner, is_deposit))
        }
        &SwapVenueEncoding::Pendle {
            router,
            market,
            sy_to_pt,
        } => Ok(encode_pendle_leg(leg, recipient, router, market, sy_to_pt)),
        &SwapVenueEncoding::Balancer { router, pool, .. } => Ok(encode_balancer_leg(
            leg, in_addr, out_addr, deadline, router, pool,
        )),
        &SwapVenueEncoding::UniV4 {
            universal_router,
            currency0,
            currency1,
            fee_ppm,
            tick_spacing,
            hooks,
        } => encode_univ4_leg_call(
            leg_index,
            leg,
            in_addr,
            out_addr,
            recipient,
            deadline,
            universal_router,
            currency0,
            currency1,
            fee_ppm,
            tick_spacing,
            hooks,
        ),
        &SwapVenueEncoding::PancakeInfinityCl {
            universal_router,
            pool_key,
            ..
        }
        | &SwapVenueEncoding::PancakeInfinityBin {
            universal_router,
            pool_key,
            ..
        } => encode_pancake_infinity_leg(
            leg_index,
            leg,
            (in_addr, out_addr),
            recipient,
            deadline,
            universal_router,
            pool_key,
        ),
        &SwapVenueEncoding::AeroMetaRouter {
            router,
            pool,
            is_cl,
        } => Ok(encode_aero_metarouter_leg(
            leg, in_addr, recipient, deadline, router, pool, is_cl,
        )),
        &SwapVenueEncoding::AlgebraV3 { router } => Ok(encode_algebra_v3_leg(
            leg, in_addr, out_addr, recipient, deadline, router,
        )),
        &SwapVenueEncoding::CurveExchange {
            pool,
            selector_kind,
            i,
            j,
        } => Ok(encode_curve_exchange_leg(
            leg,
            recipient,
            pool,
            selector_kind,
            i,
            j,
        )),
        &SwapVenueEncoding::BalancerV2Vault { vault, pool_id } => Ok(encode_balancer_v2_vault_leg(
            leg, in_addr, out_addr, recipient, owner, deadline, vault, pool_id,
        )),
        &SwapVenueEncoding::LiquidityBook {
            router,
            bin_step,
            version,
        } => Ok(encode_liquidity_book_leg(
            leg, in_addr, out_addr, recipient, deadline, router, bin_step, version,
        )),
        &SwapVenueEncoding::MaverickV2 { router, pool } => Ok(encode_maverick_v2_leg(
            leg, in_addr, out_addr, recipient, router, pool,
        )),
        &SwapVenueEncoding::FluidDex { pool } => Ok(encode_fluid_dex_leg(
            leg, in_addr, out_addr, recipient, pool,
        )),
        &SwapVenueEncoding::AmbientCroc { dex, pool_idx } => {
            encode_ambient_croc_leg(leg_index, leg, in_addr, out_addr, dex, pool_idx)
        }
        &SwapVenueEncoding::EkuboCore {
            router,
            fee,
            tick_spacing,
            extension,
        } => encode_ekubo_core_leg(
            leg_index,
            leg,
            (in_addr, out_addr),
            recipient,
            router,
            fee,
            tick_spacing,
            extension,
        ),
        &SwapVenueEncoding::DodoProxy { proxy, pool } => Ok(encode_dodo_proxy_leg(
            leg,
            (in_addr, out_addr),
            deadline,
            proxy,
            pool,
            u8::from(in_addr > out_addr),
        )),
        &SwapVenueEncoding::DodoProxyWithFunding {
            proxy,
            pool,
            sell_base,
            ..
        } => Ok(encode_dodo_proxy_leg(
            leg,
            (in_addr, out_addr),
            deadline,
            proxy,
            pool,
            u8::from(!sell_base),
        )),
        &SwapVenueEncoding::WooFiRouter { router } => Ok(encode_woofi_router_leg(
            leg, in_addr, out_addr, recipient, router,
        )),
        &SwapVenueEncoding::ShiftedDirect { router, wire_kind } => encode_shifted_direct_leg(
            leg_index, leg, in_addr, out_addr, recipient, deadline, router, wire_kind,
        ),
        SwapVenueEncoding::CamelotV2 { .. }
        | SwapVenueEncoding::MaverickV1 { .. }
        | SwapVenueEncoding::KyberElastic { .. }
        | SwapVenueEncoding::LiquidityBookV20 { .. }
        | SwapVenueEncoding::CurveLiquidity { .. }
        | SwapVenueEncoding::ConvexSidechainBooster { .. }
        | SwapVenueEncoding::ConvexCrvDepositor { .. } => {
            additional_venues::encode(leg_index, leg, in_addr, out_addr, recipient, deadline)
        }
        &SwapVenueEncoding::ConvexBooster {
            booster,
            pid,
            is_deposit,
        } => Ok(encode_convex_booster_leg(leg, booster, pid, is_deposit)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SolidlyPoolStyle {
    Volatile,
    Stable,
}

fn encode_univ2_leg(
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    deadline: u64,
    router: Address,
) -> LoweringCall {
    let path_tail = encode_address_array_tail(&[in_addr, out_addr]);
    build_call(
        router,
        UNIV2_SWAP_EXACT_TOKENS_SELECTOR,
        vec![
            static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
            static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
            pinned_dynamic_tail(path_tail, CallArgRole::GenericStaticWord),
            static_word(b256_address(recipient), CallArgRole::Recipient),
            static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
        ],
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit Solidly v2 leg fields avoid temporary wrapper allocation"
)]
fn encode_aerov2_leg(
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    deadline: u64,
    router: Address,
    factory: Address,
    style: SolidlyPoolStyle,
) -> LoweringCall {
    let routes_tail = encode_solidly_single_route_tail(in_addr, out_addr, style, factory);
    build_call(
        router,
        AEROV2_SWAP_EXACT_TOKENS_SELECTOR,
        vec![
            static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
            static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
            pinned_dynamic_tail(routes_tail, CallArgRole::GenericStaticWord),
            static_word(b256_address(recipient), CallArgRole::Recipient),
            static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
        ],
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit UniV3 leg fields distinguish Router02 vs RouterV1 without wrapper allocation"
)]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "the venue flag selects the deadline-bearing ABI overload"
)]
fn encode_univ3_leg(
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    deadline: u64,
    router: Address,
    fee_ppm: u32,
    has_deadline: bool,
) -> LoweringCall {
    if has_deadline {
        build_call(
            router,
            UNIV3_V1_EXACT_INPUT_SINGLE_SELECTOR,
            vec![
                static_word(b256_address(in_addr), CallArgRole::TokenAddress),
                static_word(b256_address(out_addr), CallArgRole::TokenAddress),
                static_word(b256_u256(U256::from(fee_ppm)), CallArgRole::TickOrParam),
                static_word(b256_address(recipient), CallArgRole::Recipient),
                static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
                static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
                static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
                static_word(b256_u256(U256::ZERO), CallArgRole::TickOrParam),
            ],
        )
    } else {
        build_call(
            router,
            UNIV3_EXACT_INPUT_SINGLE_SELECTOR,
            vec![
                static_word(b256_address(in_addr), CallArgRole::TokenAddress),
                static_word(b256_address(out_addr), CallArgRole::TokenAddress),
                static_word(b256_u256(U256::from(fee_ppm)), CallArgRole::TickOrParam),
                static_word(b256_address(recipient), CallArgRole::Recipient),
                static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
                static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
                static_word(b256_u256(U256::ZERO), CallArgRole::TickOrParam),
            ],
        )
    }
}

fn encode_aerocl_leg(
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    deadline: u64,
    router: Address,
    tick_spacing: i32,
) -> LoweringCall {
    build_call(
        router,
        AEROCL_EXACT_INPUT_SINGLE_SELECTOR,
        vec![
            static_word(b256_address(in_addr), CallArgRole::TokenAddress),
            static_word(b256_address(out_addr), CallArgRole::TokenAddress),
            static_word(
                b256_signed_i128(i128::from(tick_spacing)),
                CallArgRole::TickOrParam,
            ),
            static_word(b256_address(recipient), CallArgRole::Recipient),
            static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
            static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
            static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
            static_word(b256_u256(U256::ZERO), CallArgRole::TickOrParam),
        ],
    )
}

fn encode_curve_exchange_leg(
    leg: &SwapBatchLeg,
    recipient: Address,
    pool: Address,
    selector_kind: CurveSelectorKind,
    i: i128,
    j: i128,
) -> LoweringCall {
    let (i_word, j_word) = match selector_kind {
        CurveSelectorKind::V2Uint256 | CurveSelectorKind::CryptoReceiver => (
            b256_u256(U256::from(i.unsigned_abs())),
            b256_u256(U256::from(j.unsigned_abs())),
        ),
        _ => (b256_signed_i128(i), b256_signed_i128(j)),
    };
    let mut args = vec![
        static_word(i_word, CallArgRole::TickOrParam),
        static_word(j_word, CallArgRole::TickOrParam),
        static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
        static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
    ];
    if matches!(
        selector_kind,
        CurveSelectorKind::NgReceiver | CurveSelectorKind::CryptoReceiver
    ) {
        args.push(static_word(b256_address(recipient), CallArgRole::Recipient));
    }
    build_call(pool, selector_kind.selector(), args)
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "the venue flag selects deposit or redeem"
)]
fn encode_erc4626_leg(
    leg: &SwapBatchLeg,
    recipient: Address,
    owner: Address,
    is_deposit: bool,
) -> LoweringCall {
    if is_deposit {
        build_call(
            leg.pool_address,
            ERC4626_DEPOSIT_SELECTOR,
            vec![
                static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
                static_word(b256_address(recipient), CallArgRole::Recipient),
            ],
        )
    } else {
        build_call(
            leg.pool_address,
            ERC4626_REDEEM_SELECTOR,
            vec![
                static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
                static_word(b256_address(recipient), CallArgRole::Recipient),
                static_word(b256_address(owner), CallArgRole::TargetAddress),
            ],
        )
    }
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "the direction flag selects the deployed Pendle ABI overload"
)]
fn encode_pendle_leg(
    leg: &SwapBatchLeg,
    recipient: Address,
    router: Address,
    market: Address,
    sy_to_pt: bool,
) -> LoweringCall {
    if sy_to_pt {
        build_call(
            router,
            PENDLE_SWAP_EXACT_SY_FOR_PT_SIMPLE_SELECTOR,
            vec![
                static_word(b256_address(recipient), CallArgRole::Recipient),
                static_word(b256_address(market), CallArgRole::TargetAddress),
                static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
                static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
            ],
        )
    } else {
        let empty_limit_tail = encode_empty_pendle_limit_order_tail();
        build_call(
            router,
            PENDLE_SWAP_EXACT_PT_FOR_SY_SELECTOR,
            vec![
                static_word(b256_address(recipient), CallArgRole::Recipient),
                static_word(b256_address(market), CallArgRole::TargetAddress),
                static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
                static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
                pinned_dynamic_tail(empty_limit_tail, CallArgRole::GenericStaticWord),
            ],
        )
    }
}

fn encode_balancer_leg(
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    deadline: u64,
    router: Address,
    pool: Address,
) -> LoweringCall {
    build_call(
        router,
        BALANCER_V3_SWAP_SINGLE_EXACT_IN_SELECTOR,
        vec![
            static_word(b256_address(pool), CallArgRole::TargetAddress),
            static_word(b256_address(in_addr), CallArgRole::TokenAddress),
            static_word(b256_address(out_addr), CallArgRole::TokenAddress),
            static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
            static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
            static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
            static_word(b256_u256(U256::ZERO), CallArgRole::GenericStaticWord),
            CallArg::DynamicBytes {
                data: Bytes::new(),
                role: CallArgRole::RawBytesPayload,
                mutability: ArgMutability::Pinned,
            },
        ],
    )
}

/// Serializes any static/dynamic [`LoweringCall`] built by this module into exact EVM ABI calldata
/// (`selector (4B) || head || tail`) in a single allocation.
///
/// # Errors
///
/// Returns [`SwapBatchError::CalldataEncoding`] if the call lacks a selector or uses non-static
/// runtime return wiring.
pub fn encode_lowering_call_calldata(call: &LoweringCall) -> Result<Vec<u8>, SwapBatchError> {
    let selector = call
        .selector
        .ok_or_else(|| SwapBatchError::CalldataEncoding {
            detail: "call missing 4-byte selector".to_owned(),
        })?;
    let head_bytes = call.args.len().saturating_mul(32);
    let mut tail_bytes: usize = 0;

    for arg in &call.args {
        match arg {
            CallArg::StaticWord { .. } => {}
            CallArg::DynamicBytes { data, .. } => {
                tail_bytes = tail_bytes
                    .saturating_add(32)
                    .saturating_add(abi_padded_len(data.len()));
            }
            CallArg::AbiEncodedDynamicTail { data, .. } => {
                tail_bytes = tail_bytes.saturating_add(data.len());
            }
            CallArg::RuntimeReturn { .. } | CallArg::AfterReceiptRef { .. } => {
                return Err(SwapBatchError::CalldataEncoding {
                    detail: "direct calldata serialization cannot encode runtime/receipt args"
                        .to_owned(),
                });
            }
        }
    }

    let mut out = Vec::with_capacity(4usize.saturating_add(head_bytes).saturating_add(tail_bytes));
    out.extend_from_slice(&selector);
    let mut tail_cursor: usize = 0;
    for arg in &call.args {
        match arg {
            CallArg::StaticWord { word, .. } => out.extend_from_slice(word.as_slice()),
            CallArg::DynamicBytes { data, .. } => {
                let offset = head_bytes.saturating_add(tail_cursor);
                write_abi_usize(&mut out, offset);
                tail_cursor = tail_cursor
                    .saturating_add(32)
                    .saturating_add(abi_padded_len(data.len()));
            }
            CallArg::AbiEncodedDynamicTail { data, .. } => {
                let offset = head_bytes.saturating_add(tail_cursor);
                write_abi_usize(&mut out, offset);
                tail_cursor = tail_cursor.saturating_add(data.len());
            }
            CallArg::RuntimeReturn { .. } | CallArg::AfterReceiptRef { .. } => {}
        }
    }
    if tail_bytes > 0 {
        for arg in &call.args {
            match arg {
                CallArg::DynamicBytes { data, .. } => {
                    crate::makina::write_abi_bytes_padded(&mut out, data);
                }
                CallArg::AbiEncodedDynamicTail { data, .. } => {
                    out.extend_from_slice(data);
                }
                CallArg::StaticWord { .. }
                | CallArg::RuntimeReturn { .. }
                | CallArg::AfterReceiptRef { .. } => {}
            }
        }
    }

    if crate::approval::unsafe_approval_calldata(call.target, Address::ZERO, &out) {
        return Err(SwapBatchError::UnsafePublicMulticall3Approval {
            address: MULTICALL3_ADDRESS,
        });
    }
    Ok(out)
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit UniV4 PoolKey fields avoid temporary wrapper allocation"
)]
fn encode_univ4_leg_call(
    leg_index: usize,
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    deadline: u64,
    universal_router: Address,
    currency0: Address,
    currency1: Address,
    fee_ppm: u32,
    tick_spacing: i32,
    hooks: Address,
) -> Result<LoweringCall, SwapBatchError> {
    let amount_in_u128 = u128::try_from(leg.amount_in).map_err(|_| {
        invalid_amount_err(
            leg_index,
            "UniV4 exactInputSingle amountIn overflows uint128",
        )
    })?;
    let min_out_u128 = u128::try_from(leg.min_amount_out).map_err(|_| {
        invalid_amount_err(
            leg_index,
            "UniV4 exactInputSingle amountOutMinimum overflows uint128",
        )
    })?;

    Ok(encode_action_router_call(
        universal_router,
        &[UNIV4_CMD_V4_SWAP],
        [
            UNIV4_ACTION_SWAP_EXACT_IN_SINGLE,
            UNIV4_ACTION_SETTLE,
            UNIV4_ACTION_TAKE,
        ],
        ActionRouterSwapParams::UniV4 {
            currency0,
            currency1,
            fee_ppm,
            tick_spacing,
            hooks,
            zero_for_one: in_addr == currency0,
            amount_in: amount_in_u128,
            min_out: min_out_u128,
        },
        (in_addr, out_addr),
        recipient,
        ActionRouterPayer::User,
        deadline,
    ))
}

fn encode_pancake_infinity_leg(
    leg_index: usize,
    leg: &SwapBatchLeg,
    tokens: (Address, Address),
    recipient: Address,
    deadline: u64,
    universal_router: Address,
    pool_key: PancakeInfinityPoolKey,
) -> Result<LoweringCall, SwapBatchError> {
    let currency0 = Address::from(pool_key.currency0.0);
    let currency1 = Address::from(pool_key.currency1.0);
    let is_bin = matches!(leg.venue, SwapVenueEncoding::PancakeInfinityBin { .. });
    let amount_in = u128::try_from(leg.amount_in).map_err(|_| {
        invalid_amount_err(leg_index, "Infinity exact-input amount overflows uint128")
    })?;
    let min_out = u128::try_from(leg.min_amount_out)
        .map_err(|_| invalid_amount_err(leg_index, "Infinity minimum output overflows uint128"))?;
    let swap_action = if is_bin {
        PANCAKE_INFINITY_BIN_SWAP_EXACT_IN_SINGLE
    } else {
        PANCAKE_INFINITY_CL_SWAP_EXACT_IN_SINGLE
    };
    Ok(encode_action_router_call(
        universal_router,
        &[PANCAKE_INFINITY_CMD_SWAP],
        [swap_action, PANCAKE_INFINITY_SETTLE, PANCAKE_INFINITY_TAKE],
        ActionRouterSwapParams::PancakeInfinity {
            currency0,
            currency1,
            hooks: Address::from(pool_key.hooks.0),
            pool_manager: Address::from(pool_key.pool_manager.0),
            fee_ppm: pool_key.fee,
            parameters: B256::from(pool_key.parameters.0),
            direction: tokens.0 == currency0,
            amount_in,
            min_out,
        },
        tokens,
        recipient,
        ActionRouterPayer::User,
        deadline,
    ))
}

#[derive(Clone, Copy)]
enum ActionRouterPayer {
    User,
}

#[derive(Clone, Copy)]
enum ActionRouterSwapParams {
    UniV4 {
        currency0: Address,
        currency1: Address,
        fee_ppm: u32,
        tick_spacing: i32,
        hooks: Address,
        zero_for_one: bool,
        amount_in: u128,
        min_out: u128,
    },
    PancakeInfinity {
        currency0: Address,
        currency1: Address,
        hooks: Address,
        pool_manager: Address,
        fee_ppm: u32,
        parameters: B256,
        direction: bool,
        amount_in: u128,
        min_out: u128,
    },
}

impl ActionRouterSwapParams {
    const fn abi_len(self) -> usize {
        match self {
            Self::UniV4 { .. } => 352,
            Self::PancakeInfinity { .. } => 384,
        }
    }

    fn write_abi(self, out: &mut Vec<u8>) {
        match self {
            Self::UniV4 {
                currency0,
                currency1,
                fee_ppm,
                tick_spacing,
                hooks,
                zero_for_one,
                amount_in,
                min_out,
            } => {
                // Dynamic tuple `SolUniV4ExactInputSingleParams`: outer offset 0x20 + 9 head words
                // (5-word PoolKey, bool, uint128, uint128, hookData offset 0x120) + empty bytes len
                write_abi_u64(out, 32);
                write_abi_address(out, currency0);
                write_abi_address(out, currency1);
                write_abi_u64(out, u64::from(fee_ppm));
                out.extend_from_slice(b256_signed_i128(i128::from(tick_spacing)).as_slice());
                write_abi_address(out, hooks);
                write_abi_u64(out, u64::from(u8::from(zero_for_one)));
                write_abi_u128(out, amount_in);
                write_abi_u128(out, min_out);
                write_abi_u64(out, 288);
                write_abi_zero(out);
            }
            Self::PancakeInfinity {
                currency0,
                currency1,
                hooks,
                pool_manager,
                fee_ppm,
                parameters,
                direction,
                amount_in,
                min_out,
            } => {
                // Dynamic tuple `SolPancakeInfinityExactInputSingleParams`: outer offset 0x20 + 10
                // head words (6-word PoolKey, bool, uint128, uint128, hookData offset 0x140) + 0
                write_abi_u64(out, 32);
                write_abi_address(out, currency0);
                write_abi_address(out, currency1);
                write_abi_address(out, hooks);
                write_abi_address(out, pool_manager);
                write_abi_u64(out, u64::from(fee_ppm));
                out.extend_from_slice(parameters.as_slice());
                write_abi_u64(out, u64::from(u8::from(direction)));
                write_abi_u128(out, amount_in);
                write_abi_u128(out, min_out);
                write_abi_u64(out, 320);
                write_abi_zero(out);
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared router command and settlement parameters"
)]
fn encode_action_router_call(
    router: Address,
    command: &'static [u8],
    actions: [u8; 3],
    swap: ActionRouterSwapParams,
    (token_in, token_out): (Address, Address),
    recipient: Address,
    payer: ActionRouterPayer,
    deadline: u64,
) -> LoweringCall {
    // Single-buffer encoding of `bytes[]` (len=1) wrapping `(bytes actions, bytes[] params)`
    // where `params = [swap, settle(token_in, OPEN_DELTA, payerIsUser), take(token_out, recipient, OPEN_DELTA)]`.
    let swap_len = swap.abi_len();
    let input_len = 544usize.saturating_add(swap_len);
    let total_len = 96usize.saturating_add(input_len);
    let mut buf = Vec::with_capacity(total_len);

    // Outer `bytes[]` tail: len=1, offset=0x20, inputs[0].len=input_len
    write_abi_u64(&mut buf, 1);
    write_abi_u64(&mut buf, 32);
    write_abi_usize(&mut buf, input_len);

    // Inner `(bytes actions, bytes[] params)` head + `actions` (3 bytes, padded to 32)
    write_abi_u64(&mut buf, 64);
    write_abi_u64(&mut buf, 128);
    write_abi_u64(&mut buf, 3);
    let mut actions_word = [0u8; 32];
    if let Some(prefix) = actions_word.get_mut(..3) {
        prefix.copy_from_slice(&actions);
    }
    buf.extend_from_slice(&actions_word);

    // Inner `params` (len=3) offsets table: [96, 128 + swap_len, 256 + swap_len]
    write_abi_u64(&mut buf, 3);
    write_abi_u64(&mut buf, 96);
    write_abi_usize(&mut buf, 128usize.saturating_add(swap_len));
    write_abi_usize(&mut buf, 256usize.saturating_add(swap_len));

    // params[0]: swap
    write_abi_usize(&mut buf, swap_len);
    swap.write_abi(&mut buf);

    // params[1]: settle = (token_in, OPEN_DELTA = 0, payer_is_user)
    let payer_flag = match payer {
        ActionRouterPayer::User => 1u64,
    };
    write_abi_u64(&mut buf, 96);
    write_abi_address(&mut buf, token_in);
    write_abi_zero(&mut buf);
    write_abi_u64(&mut buf, payer_flag);

    // params[2]: take = (token_out, recipient, OPEN_DELTA = 0)
    write_abi_u64(&mut buf, 96);
    write_abi_address(&mut buf, token_out);
    write_abi_address(&mut buf, recipient);
    write_abi_zero(&mut buf);

    build_call(
        router,
        UNIV4_UNIVERSAL_ROUTER_EXECUTE_SELECTOR,
        vec![
            CallArg::DynamicBytes {
                data: Bytes::from_static(command),
                role: CallArgRole::RawBytesPayload,
                mutability: ArgMutability::Pinned,
            },
            pinned_dynamic_tail(Bytes::from(buf), CallArgRole::RawBytesPayload),
            static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
        ],
    )
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "the venue flag selects the CL or V2 command"
)]
fn encode_aero_metarouter_leg(
    leg: &SwapBatchLeg,
    in_addr: Address,
    recipient: Address,
    deadline: u64,
    router: Address,
    pool: Address,
    is_cl: bool,
) -> LoweringCall {
    let cmd_byte: &'static [u8] = if is_cl {
        &[AERO_METAROUTER_CMD_CL_SWAP_EXACT_IN]
    } else {
        &[AERO_METAROUTER_CMD_V2_SWAP_EXACT_IN]
    };
    // Single-buffer `bytes[]` (len=1) wrapping `SolAeroMetaSwapExactInParams` (10 words = 320B):
    // 3 outer words (len=1, offset=0x20, item_len=320) + 10 inner words = 416 bytes.
    let mut buf = Vec::with_capacity(416);
    write_abi_u64(&mut buf, 1);
    write_abi_u64(&mut buf, 32);
    write_abi_u64(&mut buf, 320);
    // SolAeroMetaSwapExactInParams.abi_encode(): outer offset 0x20, pools offset 0xe0,
    // tokenIn, amountIn.mode, amountIn.value, payerIsUser=true, minAmountOut, recipient,
    // pools.len=1, pools[0]=pool
    write_abi_u64(&mut buf, 32);
    write_abi_u64(&mut buf, 224);
    write_abi_address(&mut buf, in_addr);
    write_abi_u64(&mut buf, u64::from(AERO_METAROUTER_SPEND_EXACT));
    buf.extend_from_slice(&leg.amount_in.to_be_bytes::<32>());
    write_abi_u64(&mut buf, 1);
    buf.extend_from_slice(&leg.min_amount_out.to_be_bytes::<32>());
    write_abi_address(&mut buf, recipient);
    write_abi_u64(&mut buf, 1);
    write_abi_address(&mut buf, pool);

    build_call(
        router,
        AERO_METAROUTER_EXECUTE_SELECTOR,
        vec![
            CallArg::DynamicBytes {
                data: Bytes::from_static(cmd_byte),
                role: CallArgRole::RawBytesPayload,
                mutability: ArgMutability::Pinned,
            },
            pinned_dynamic_tail(Bytes::from(buf), CallArgRole::RawBytesPayload),
            static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
        ],
    )
}

fn encode_algebra_v3_leg(
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    deadline: u64,
    router: Address,
) -> LoweringCall {
    build_call(
        router,
        ALGEBRA_V3_EXACT_INPUT_SINGLE_SELECTOR,
        vec![
            static_word(b256_address(in_addr), CallArgRole::TokenAddress),
            static_word(b256_address(out_addr), CallArgRole::TokenAddress),
            static_word(b256_address(recipient), CallArgRole::Recipient),
            static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
            static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
            static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
            static_word(b256_u256(U256::ZERO), CallArgRole::TickOrParam),
        ],
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit Balancer v2 Vault swap fields avoid temporary wrapper allocation"
)]
fn encode_balancer_v2_vault_leg(
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    owner: Address,
    deadline: u64,
    vault: Address,
    pool_id: B256,
) -> LoweringCall {
    // Single-buffer `IBalancerV2Vault::SingleSwap` tail body (7 words = 224 bytes):
    // poolId, kind=0 (GIVEN_IN), assetIn, assetOut, amount, userData offset=0xc0, userData.len=0.
    let mut buf = Vec::with_capacity(224);
    buf.extend_from_slice(pool_id.as_slice());
    write_abi_zero(&mut buf);
    write_abi_address(&mut buf, in_addr);
    write_abi_address(&mut buf, out_addr);
    buf.extend_from_slice(&leg.amount_in.to_be_bytes::<32>());
    write_abi_u64(&mut buf, 192);
    write_abi_zero(&mut buf);
    build_call(
        vault,
        BALANCER_V2_VAULT_SWAP_SELECTOR,
        vec![
            pinned_dynamic_tail(Bytes::from(buf), CallArgRole::GenericStaticWord),
            // Inline static `FundManagement(sender, fromInternalBalance, recipient, toInternalBalance)`
            static_word(b256_address(owner), CallArgRole::TargetAddress),
            static_word(b256_u256(U256::ZERO), CallArgRole::GenericStaticWord),
            static_word(b256_address(recipient), CallArgRole::Recipient),
            static_word(b256_u256(U256::ZERO), CallArgRole::GenericStaticWord),
            static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
            static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
        ],
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit Liquidity Book leg fields avoid temporary wrapper allocation"
)]
fn encode_liquidity_book_leg(
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    deadline: u64,
    router: Address,
    bin_step: u16,
    version: u8,
) -> LoweringCall {
    // Single-buffer `ILbRouter::Path` tail body (10 words = 320 bytes):
    // offsets [0x60, 0xa0, 0xe0], pairBinSteps=[bin_step], versions=[version], tokenPath=[in, out].
    let mut buf = Vec::with_capacity(320);
    write_abi_u64(&mut buf, 96);
    write_abi_u64(&mut buf, 160);
    write_abi_u64(&mut buf, 224);
    write_abi_u64(&mut buf, 1);
    write_abi_u64(&mut buf, u64::from(bin_step));
    write_abi_u64(&mut buf, 1);
    write_abi_u64(&mut buf, u64::from(version));
    write_abi_u64(&mut buf, 2);
    write_abi_address(&mut buf, in_addr);
    write_abi_address(&mut buf, out_addr);
    build_call(
        router,
        LIQUIDITY_BOOK_SWAP_EXACT_TOKENS_SELECTOR,
        vec![
            static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
            static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
            pinned_dynamic_tail(Bytes::from(buf), CallArgRole::GenericStaticWord),
            static_word(b256_address(recipient), CallArgRole::Recipient),
            static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
        ],
    )
}

fn encode_maverick_v2_leg(
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    router: Address,
    pool: Address,
) -> LoweringCall {
    let token_a_in = u8::from(in_addr < out_addr);
    build_call(
        router,
        MAVERICK_V2_EXACT_INPUT_SINGLE_SELECTOR,
        vec![
            static_word(b256_address(recipient), CallArgRole::Recipient),
            static_word(b256_address(pool), CallArgRole::TargetAddress),
            static_word(b256_u256(U256::from(token_a_in)), CallArgRole::TickOrParam),
            static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
            static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
        ],
    )
}

fn encode_fluid_dex_leg(
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    pool: Address,
) -> LoweringCall {
    // The Fluid DEX T1 factory requires its pool currencies in ascending address order.
    let swap0_to_1 = u8::from(in_addr < out_addr);
    build_call(
        pool,
        FLUID_DEX_SWAP_IN_SELECTOR,
        vec![
            static_word(b256_u256(U256::from(swap0_to_1)), CallArgRole::TickOrParam),
            static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
            static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
            static_word(b256_address(recipient), CallArgRole::Recipient),
        ],
    )
}

fn encode_ambient_croc_leg(
    leg_index: usize,
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    dex: Address,
    pool_idx: U256,
) -> Result<LoweringCall, SwapBatchError> {
    let qty_u128 = u128::try_from(leg.amount_in)
        .map_err(|_| invalid_amount_err(leg_index, "Ambient CrocSwap qty overflows uint128"))?;
    let min_out_u128 = u128::try_from(leg.min_amount_out)
        .map_err(|_| invalid_amount_err(leg_index, "Ambient CrocSwap minOut overflows uint128"))?;
    let is_buy = in_addr < out_addr;
    let (base, quote) = if is_buy {
        (in_addr, out_addr)
    } else {
        (out_addr, in_addr)
    };
    let limit_price = if is_buy {
        AMBIENT_MAX_SQRT_PRICE
    } else {
        AMBIENT_MIN_SQRT_PRICE
    };
    // Ethereum's direct swap entrypoint is disabled. The sidecar consumes the same ten ABI words.
    let mut swap_args = Vec::with_capacity(320);
    IAmbientCrocDex::swapCall {
        base,
        quote,
        poolIdx: pool_idx,
        isBuy: is_buy,
        inBaseQty: is_buy,
        qty: qty_u128,
        tip: 0,
        limitPrice: limit_price,
        minOut: min_out_u128,
        reserveFlags: 0,
    }
    .abi_encode_raw(&mut swap_args);
    Ok(build_call(
        dex,
        AMBIENT_CROC_USER_CMD_SELECTOR,
        vec![
            static_word(
                b256_u256(U256::from(AMBIENT_SWAP_PROXY)),
                CallArgRole::TickOrParam,
            ),
            CallArg::DynamicBytes {
                data: Bytes::from(swap_args),
                role: CallArgRole::RawBytesPayload,
                mutability: ArgMutability::Pinned,
            },
        ],
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "native Ekubo pool key and swap parameters"
)]
fn encode_ekubo_core_leg(
    leg_index: usize,
    leg: &SwapBatchLeg,
    (in_addr, out_addr): (Address, Address),
    recipient: Address,
    router: Address,
    fee: u64,
    tick_spacing: u32,
    extension: Address,
) -> Result<LoweringCall, SwapBatchError> {
    let amount = i128::try_from(leg.amount_in)
        .map_err(|_| invalid_amount_err(leg_index, "Ekubo exact-input amount overflows int128"))?;
    let min_out = i128::try_from(leg.min_amount_out).map_err(|_| {
        invalid_amount_err(
            leg_index,
            "Ekubo output floor exceeds the int128 swap delta range",
        )
    })?;
    let (token0, token1) = (in_addr.min(out_addr), in_addr.max(out_addr));
    let mut config = B256::ZERO;
    config.0[..20].copy_from_slice(extension.as_slice());
    config.0[20..28].copy_from_slice(&fee.to_be_bytes());
    config.0[28..].copy_from_slice(&tick_spacing.to_be_bytes());
    Ok(build_call(
        router,
        EKUBO_CORE_SWAP_SELECTOR,
        vec![
            static_word(b256_address(token0), CallArgRole::TokenAddress),
            static_word(b256_address(token1), CallArgRole::TokenAddress),
            static_word(config, CallArgRole::TickOrParam),
            static_word(
                b256_u256(U256::from(u8::from(in_addr == token1))),
                CallArgRole::TickOrParam,
            ),
            static_word(b256_signed_i128(amount), CallArgRole::BoundedAmount),
            // A zero limit lets Router choose the direction-specific price boundary.
            static_word(B256::ZERO, CallArgRole::TickOrParam),
            // No initial tick-search skip.
            static_word(B256::ZERO, CallArgRole::TickOrParam),
            static_word(b256_signed_i128(min_out), CallArgRole::MinOutput),
            static_word(b256_address(recipient), CallArgRole::Recipient),
        ],
    ))
}

fn encode_dodo_proxy_leg(
    leg: &SwapBatchLeg,
    (in_addr, out_addr): (Address, Address),
    deadline: u64,
    proxy: Address,
    pool: Address,
    directions: u8,
) -> LoweringCall {
    let pairs_tail = encode_address_array_tail(&[pool]);
    // DODO direction bitmask: 0 = sell base (token0), 1 = sell quote (token1).
    build_call(
        proxy,
        DODO_V2_PROXY_SWAP_SELECTOR,
        vec![
            static_word(b256_address(in_addr), CallArgRole::TokenAddress),
            static_word(b256_address(out_addr), CallArgRole::TokenAddress),
            static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
            static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
            pinned_dynamic_tail(pairs_tail, CallArgRole::GenericStaticWord),
            static_word(b256_u256(U256::from(directions)), CallArgRole::TickOrParam),
            static_word(b256_u256(U256::ZERO), CallArgRole::GenericStaticWord),
            static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
        ],
    )
}

fn encode_woofi_router_leg(
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    router: Address,
) -> LoweringCall {
    build_call(
        router,
        WOOFI_ROUTER_SWAP_SELECTOR,
        vec![
            static_word(b256_address(in_addr), CallArgRole::TokenAddress),
            static_word(b256_address(out_addr), CallArgRole::TokenAddress),
            static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
            static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
            static_word(b256_address(recipient), CallArgRole::Recipient),
            // `rebateTo = address(0)` uses `GenericStaticWord` so FC-03 address-role non-zero check passes.
            static_word(b256_address(Address::ZERO), CallArgRole::GenericStaticWord),
        ],
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit shifted-CP / CoW AMM leg fields avoid temporary wrapper allocation"
)]
fn encode_shifted_direct_leg(
    leg_index: usize,
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    deadline: u64,
    router: Address,
    wire_kind: ShiftedWireKind,
) -> Result<LoweringCall, SwapBatchError> {
    match wire_kind {
        ShiftedWireKind::SmarDex => {
            let path_tail = encode_address_array_tail(&[in_addr, out_addr]);
            // The parameter ABI is identical to Uniswap V2. SmarDex returns a scalar.
            Ok(build_call(
                router,
                UNIV2_SWAP_EXACT_TOKENS_SELECTOR,
                vec![
                    static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
                    static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
                    pinned_dynamic_tail(path_tail, CallArgRole::GenericStaticWord),
                    static_word(b256_address(recipient), CallArgRole::Recipient),
                    static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
                ],
            ))
        }
        ShiftedWireKind::KyberDmm => {
            let pools_tail = encode_address_array_tail(&[leg.pool_address]);
            let path_tail = encode_address_array_tail(&[in_addr, out_addr]);
            Ok(build_call(
                router,
                KYBER_DMM_SWAP_EXACT_TOKENS_SELECTOR,
                vec![
                    static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
                    static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
                    pinned_dynamic_tail(pools_tail, CallArgRole::GenericStaticWord),
                    pinned_dynamic_tail(path_tail, CallArgRole::GenericStaticWord),
                    static_word(b256_address(recipient), CallArgRole::Recipient),
                    static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
                ],
            ))
        }
        ShiftedWireKind::BancorV3 => Ok(build_call(
            router,
            BANCOR_V3_TRADE_BY_SOURCE_SELECTOR,
            vec![
                static_word(b256_address(in_addr), CallArgRole::TokenAddress),
                static_word(b256_address(out_addr), CallArgRole::TokenAddress),
                static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
                static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
                static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
                static_word(b256_address(recipient), CallArgRole::Recipient),
            ],
        )),
        ShiftedWireKind::Carbon { strategy_id } => {
            let amount_u128 = u128::try_from(leg.amount_in).map_err(|_| {
                invalid_amount_err(
                    leg_index,
                    "Carbon tradeBySourceAmount amount overflows uint128",
                )
            })?;
            let min_return_u128 = u128::try_from(leg.min_amount_out).map_err(|_| {
                invalid_amount_err(
                    leg_index,
                    "Carbon tradeBySourceAmount minReturn overflows uint128",
                )
            })?;
            let actions_tail = encode_carbon_single_trade_action_tail(strategy_id, amount_u128);
            Ok(build_call(
                router,
                CARBON_TRADE_BY_SOURCE_SELECTOR,
                vec![
                    static_word(b256_address(in_addr), CallArgRole::TokenAddress),
                    static_word(b256_address(out_addr), CallArgRole::TokenAddress),
                    pinned_dynamic_tail(actions_tail, CallArgRole::GenericStaticWord),
                    static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
                    static_word(
                        b256_u256(U256::from(min_return_u128)),
                        CallArgRole::MinOutput,
                    ),
                ],
            ))
        }
        ShiftedWireKind::CowAmm => Ok(build_call(
            router,
            COW_AMM_SWAP_EXACT_AMOUNT_IN_SELECTOR,
            vec![
                static_word(b256_address(in_addr), CallArgRole::TokenAddress),
                static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
                static_word(b256_address(out_addr), CallArgRole::TokenAddress),
                static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
                static_word(b256_u256(U256::MAX), CallArgRole::TickOrParam),
            ],
        )),
    }
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "the venue flag selects deposit or withdraw"
)]
fn encode_convex_booster_leg(
    leg: &SwapBatchLeg,
    booster: Address,
    pid: u32,
    is_deposit: bool,
) -> LoweringCall {
    if is_deposit {
        build_call(
            booster,
            CONVEX_BOOSTER_DEPOSIT_SELECTOR,
            vec![
                static_word(b256_u256(U256::from(pid)), CallArgRole::TickOrParam),
                static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
                // `_stake = false` delivers 1:1 transferable Convex deposit token directly to caller.
                static_word(b256_u256(U256::ZERO), CallArgRole::GenericStaticWord),
            ],
        )
    } else {
        build_call(
            booster,
            CONVEX_BOOSTER_WITHDRAW_SELECTOR,
            vec![
                static_word(b256_u256(U256::from(pid)), CallArgRole::TickOrParam),
                static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
            ],
        )
    }
}

fn encode_carbon_single_trade_action_tail(strategy_id: U256, amount: u128) -> Bytes {
    let mut buf = Vec::with_capacity(3usize.saturating_mul(32));
    buf.extend_from_slice(&U256::from(1u64).to_be_bytes::<32>());
    buf.extend_from_slice(&strategy_id.to_be_bytes::<32>());
    buf.extend_from_slice(&U256::from(amount).to_be_bytes::<32>());
    Bytes::from(buf)
}

enum IntermediateBalances {
    Small(SmallVec<[(Address, U256); 2]>),
    Large(BTreeMap<Address, U256>),
}

impl IntermediateBalances {
    fn new() -> Self {
        Self::Small(SmallVec::new())
    }

    fn consume(&mut self, token: Address, amount: U256) -> Result<(), U256> {
        match self {
            Self::Small(entries) => {
                if let Some(pos) = entries.iter().position(|(addr, _)| *addr == token)
                    && let Some((_, observed)) = entries.get_mut(pos)
                {
                    let Some(remaining) = observed.checked_sub(amount) else {
                        return Err(*observed);
                    };
                    if remaining.is_zero() {
                        entries.swap_remove(pos);
                    } else {
                        *observed = remaining;
                    }
                    Ok(())
                } else {
                    Err(U256::ZERO)
                }
            }
            Self::Large(map) => {
                let observed = map.get(&token).copied().unwrap_or(U256::ZERO);
                let Some(remaining) = observed.checked_sub(amount) else {
                    return Err(observed);
                };
                if remaining.is_zero() {
                    map.remove(&token);
                } else if let Some(slot) = map.get_mut(&token) {
                    *slot = remaining;
                }
                Ok(())
            }
        }
    }

    fn produce(&mut self, token: Address, amount: U256) -> Option<()> {
        match self {
            Self::Small(entries) => {
                if let Some((_, bal)) = entries.iter_mut().find(|(addr, _)| *addr == token) {
                    *bal = bal.checked_add(amount)?;
                } else if entries.len() < 2 {
                    entries.push((token, amount));
                } else {
                    let mut map = BTreeMap::new();
                    for (addr, bal) in entries.drain(..) {
                        map.insert(addr, bal);
                    }
                    map.insert(token, amount);
                    *self = Self::Large(map);
                }
            }
            Self::Large(map) => {
                let entry = map.entry(token).or_insert(U256::ZERO);
                *entry = entry.checked_add(amount)?;
            }
        }
        Some(())
    }

    fn finalize(&mut self) {
        if let Self::Small(entries) = self
            && entries.len() > 1
        {
            entries.sort_unstable_by_key(|(addr, _)| *addr);
        }
    }
}

struct ValidatedBatchLedger {
    remaining_intermediate: IntermediateBalances,
}

impl ValidatedBatchLedger {
    fn for_each_remaining(&self, mut f: impl FnMut(Address, U256)) {
        match &self.remaining_intermediate {
            IntermediateBalances::Small(entries) => {
                for &(addr, amount) in entries {
                    if !amount.is_zero() {
                        f(addr, amount);
                    }
                }
            }
            IntermediateBalances::Large(map) => {
                for (&addr, &amount) in map {
                    if !amount.is_zero() {
                        f(addr, amount);
                    }
                }
            }
        }
    }
}

fn validate_plan_header(plan: &SwapBatchPlan<'_>) -> Result<(), SwapBatchError> {
    if plan.legs.is_empty() {
        return Err(SwapBatchError::EmptyLegs);
    }
    if plan.holder.is_zero() {
        return Err(SwapBatchError::ZeroAddress { label: "holder" });
    }
    if plan.executor.is_zero() {
        return Err(SwapBatchError::ZeroAddress { label: "executor" });
    }
    if plan.executor == MULTICALL3_ADDRESS || plan.holder == MULTICALL3_ADDRESS {
        return Err(SwapBatchError::UnsafePublicMulticall3Executor {
            executor: MULTICALL3_ADDRESS,
        });
    }
    if plan.total_amount_in.is_zero() {
        return Err(SwapBatchError::InvalidAmount {
            leg_index: 0,
            detail: "plan total_amount_in must be > 0".to_owned(),
        });
    }
    if plan.token_in.chain != plan.chain || plan.token_out.chain != plan.chain {
        return Err(SwapBatchError::InvalidToken {
            leg_index: 0,
            detail: "plan token_in/token_out chain disagrees with plan.chain".to_owned(),
        });
    }
    if plan.token_in == plan.token_out {
        return Err(SwapBatchError::InvalidToken {
            leg_index: 0,
            detail: "plan token_in and token_out must be distinct".to_owned(),
        });
    }
    Ok(())
}

fn validate_plan_invariants(
    plan: &SwapBatchPlan<'_>,
) -> Result<ValidatedBatchLedger, SwapBatchError> {
    validate_plan_header(plan)?;

    let mut root_in_sum = U256::ZERO;
    let mut available_intermediate = IntermediateBalances::new();
    let mut has_terminal_leg = false;

    for (leg_idx, leg) in plan.legs.iter().enumerate() {
        validate_leg_basics(leg_idx, leg, plan)?;
        let leg_in_addr = erc20_addr(leg.token_in, leg_idx)?;
        let leg_out_addr = erc20_addr(leg.token_out, leg_idx)?;

        if leg.token_in == plan.token_in {
            root_in_sum = root_in_sum.checked_add(leg.amount_in).ok_or_else(|| {
                SwapBatchError::InvalidAmount {
                    leg_index: leg_idx,
                    detail: "root input sum overflowed U256".to_owned(),
                }
            })?;
        } else if let Err(observed) = available_intermediate.consume(leg_in_addr, leg.amount_in) {
            return Err(SwapBatchError::ConservationMismatch {
                detail: format!(
                    "leg {leg_idx} consumes {} of intermediate token {leg_in_addr:#x}, exceeding available quantity {observed} produced by earlier legs",
                    leg.amount_in
                ),
            });
        }

        if leg.token_out == plan.token_in {
            return Err(SwapBatchError::ConservationMismatch {
                detail: format!(
                    "leg {leg_idx} cycles output back into root input token {}",
                    plan.token_in
                ),
            });
        }
        if leg.token_out == plan.token_out {
            has_terminal_leg = true;
        } else if available_intermediate
            .produce(leg_out_addr, leg.min_amount_out)
            .is_none()
        {
            return Err(SwapBatchError::InvalidAmount {
                leg_index: leg_idx,
                detail: format!("intermediate output sum overflowed U256 for {leg_out_addr:#x}"),
            });
        }
    }

    if root_in_sum != plan.total_amount_in {
        return Err(SwapBatchError::ConservationMismatch {
            detail: format!(
                "sum of root input legs ({root_in_sum}) != plan total_amount_in ({})",
                plan.total_amount_in
            ),
        });
    }
    if !has_terminal_leg {
        return Err(SwapBatchError::ConservationMismatch {
            detail: format!(
                "swap batch produces zero legs delivering terminal output {}",
                plan.token_out
            ),
        });
    }
    available_intermediate.finalize();
    Ok(ValidatedBatchLedger {
        remaining_intermediate: available_intermediate,
    })
}

fn validate_leg_basics(
    leg_idx: usize,
    leg: &SwapBatchLeg,
    plan: &SwapBatchPlan<'_>,
) -> Result<(), SwapBatchError> {
    if leg.token_in.chain != plan.chain || leg.token_out.chain != plan.chain {
        return Err(SwapBatchError::InvalidToken {
            leg_index: leg_idx,
            detail: "leg token chain disagrees with plan.chain".to_owned(),
        });
    }
    if leg.token_in == leg.token_out {
        return Err(SwapBatchError::InvalidToken {
            leg_index: leg_idx,
            detail: "leg cannot swap a token into itself".to_owned(),
        });
    }
    if leg.amount_in.is_zero() {
        return Err(SwapBatchError::InvalidAmount {
            leg_index: leg_idx,
            detail: "leg amount_in must be > 0".to_owned(),
        });
    }
    if leg.min_amount_out.is_zero() {
        return Err(SwapBatchError::InvalidAmount {
            leg_index: leg_idx,
            detail: "leg min_amount_out must be > 0".to_owned(),
        });
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn canonical_permit2_err(leg_index: usize, permit2: Address) -> SwapBatchError {
    if permit2.is_zero() {
        SwapBatchError::InvalidVenueParams {
            leg_index,
            venue: "balancer",
            detail: "canonical Permit2 contract address is required (address(0) refused)"
                .to_owned(),
        }
    } else {
        SwapBatchError::InvalidVenueParams {
            leg_index,
            venue: "balancer",
            detail: format!(
                "Balancer V3 Permit2 address {permit2:#x} does not match canonical Permit2 {CANONICAL_PERMIT2_ADDRESS:#x}"
            ),
        }
    }
}

#[inline]
fn validate_canonical_permit2(leg_index: usize, permit2: Address) -> Result<(), SwapBatchError> {
    if permit2 != CANONICAL_PERMIT2_ADDRESS {
        return Err(canonical_permit2_err(leg_index, permit2));
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn permit2_bounds_err(leg_index: usize, amount: U256, expiration: u64) -> SwapBatchError {
    if amount >= MAX_PERMIT2_AMOUNT_U160 {
        SwapBatchError::InvalidAmount {
            leg_index,
            detail: format!(
                "Permit2 allowance amount {amount} must be below the unlimited uint160::MAX sentinel ({MAX_PERMIT2_AMOUNT_U160})"
            ),
        }
    } else {
        SwapBatchError::InvalidAmount {
            leg_index,
            detail: format!(
                "Permit2 expiration {expiration} outside valid uint48 range (1..={MAX_PERMIT2_EXPIRATION_U48})"
            ),
        }
    }
}

#[inline]
fn validate_permit2_bounds(
    leg_index: usize,
    amount: U256,
    expiration: u64,
) -> Result<(), SwapBatchError> {
    if amount >= MAX_PERMIT2_AMOUNT_U160
        || expiration == 0
        || expiration > MAX_PERMIT2_EXPIRATION_U48
    {
        return Err(permit2_bounds_err(leg_index, amount, expiration));
    }
    Ok(())
}

#[inline]
fn accumulate_erc20_approval(
    totals: &mut FastApprovalTotals<(Address, Address)>,
    token: Address,
    spender: Address,
    amount: U256,
) -> Result<(), SwapBatchError> {
    reject_public_multicall3_approval(token)?;
    reject_public_multicall3_approval(spender)?;
    let next = totals
        .add_checked(
            (token, spender),
            addr_tail_u64(token) ^ addr_tail_u64(spender),
            amount,
        )
        .ok_or(SwapBatchError::ApprovalCapViolation { token, spender })?;
    if next == U256::MAX {
        return Err(SwapBatchError::ApprovalCapViolation { token, spender });
    }
    Ok(())
}

fn collect_exact_approvals(
    chain: Chain,
    legs: &[SwapBatchLeg],
    deadline: u64,
    zero_reset_tokens: &BTreeSet<(Chain, Address)>,
) -> Result<(Vec<SwapApprovalPlan>, Vec<SwapPermit2ApprovalPlan>), SwapBatchError> {
    let mut erc20_totals: FastApprovalTotals<(Address, Address)> = FastApprovalTotals::new();
    let mut permit2_totals: FastApprovalTotals<(Address, Address, Address)> =
        FastApprovalTotals::new();

    for (leg_idx, leg) in legs.iter().enumerate() {
        match leg.venue.funding_mode() {
            LegFundingMode::ApproveSpender => {
                let token = erc20_addr(leg.token_in, leg_idx)?;
                let spender = leg.venue.approval_spender(leg.pool_address);
                accumulate_erc20_approval(&mut erc20_totals, token, spender, leg.amount_in)?;
            }
            LegFundingMode::Permit2Allowance { permit2 } => {
                let router = leg.venue.target(leg.pool_address);
                reject_public_multicall3_approval(router)?;
                reject_public_multicall3_approval(permit2)?;
                require_nonzero_venue_addr(permit2, leg_idx, leg.venue.venue_name(), "permit2")?;
                if matches!(leg.venue, SwapVenueEncoding::Balancer { .. }) {
                    validate_canonical_permit2(leg_idx, permit2)?;
                }
                let token = erc20_addr(leg.token_in, leg_idx)?;
                accumulate_erc20_approval(&mut erc20_totals, token, permit2, leg.amount_in)?;
                let next = permit2_totals
                    .add_checked(
                        (token, permit2, router),
                        addr_tail_u64(token) ^ addr_tail_u64(permit2) ^ addr_tail_u64(router),
                        leg.amount_in,
                    )
                    .ok_or(SwapBatchError::ApprovalCapViolation {
                        token,
                        spender: router,
                    })?;
                validate_permit2_bounds(leg_idx, next, deadline)?;
            }
            LegFundingMode::BurnFromCaller => {}
        }
    }

    let mut approvals = erc20_totals.into_vec(|(token, spender), exact_amount| SwapApprovalPlan {
        token,
        spender,
        exact_amount,
        requires_zero_reset: (!zero_reset_tokens.is_empty()
            && zero_reset_tokens.contains(&(chain, token)))
            || (chain == Chain::EthereumMainnet && token == MAINNET_USDT_ADDRESS),
    });
    if approvals.len() > 1 {
        approvals.sort_unstable_by_key(|a| (a.token, a.spender));
    }

    let mut permit2_approvals =
        permit2_totals.into_vec(|(token, permit2, spender), exact_amount| {
            SwapPermit2ApprovalPlan {
                permit2,
                token,
                spender,
                exact_amount,
                expiration: deadline,
            }
        });
    if permit2_approvals.len() > 1 {
        permit2_approvals.sort_unstable_by_key(|p| (p.token, p.permit2, p.spender));
    }

    Ok((approvals, permit2_approvals))
}

#[inline]
fn reject_public_multicall3_approval(address: Address) -> Result<(), SwapBatchError> {
    if address == MULTICALL3_ADDRESS {
        return Err(SwapBatchError::UnsafePublicMulticall3Approval { address });
    }
    Ok(())
}

#[inline]
fn erc20_addr(asset: AssetId, leg_index: usize) -> Result<Address, SwapBatchError> {
    match asset.kind {
        AssetKind::Erc20(addr) => {
            if addr.is_zero() {
                Err(SwapBatchError::ZeroAddress { label: "token" })
            } else {
                Ok(addr)
            }
        }
        AssetKind::Native => Err(SwapBatchError::UnsupportedNativeAsset { leg_index }),
    }
}

#[cold]
#[inline(never)]
fn nonzero_venue_addr_err(
    leg_index: usize,
    venue: &'static str,
    field: &'static str,
) -> SwapBatchError {
    SwapBatchError::InvalidVenueParams {
        leg_index,
        venue,
        detail: format!("{field} address must be non-zero"),
    }
}

#[inline]
fn require_nonzero_venue_addr(
    addr: Address,
    leg_index: usize,
    venue: &'static str,
    field: &'static str,
) -> Result<(), SwapBatchError> {
    if addr.is_zero() {
        return Err(nonzero_venue_addr_err(leg_index, venue, field));
    }
    Ok(())
}

const fn build_call(target: Address, selector: [u8; 4], args: Vec<CallArg>) -> LoweringCall {
    LoweringCall {
        target,
        selector: Some(selector),
        raw_calldata_override: None,
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args,
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    }
}

fn build_erc20_transfer_from_call(
    token: Address,
    from: Address,
    to: Address,
    amount: U256,
) -> LoweringCall {
    build_call(
        token,
        ERC20_TRANSFER_FROM_SELECTOR,
        vec![
            static_word(b256_address(from), CallArgRole::TargetAddress),
            static_word(b256_address(to), CallArgRole::Recipient),
            static_word(b256_u256(amount), CallArgRole::BoundedAmount),
        ],
    )
}

fn build_erc20_approve_call(token: Address, spender: Address, amount: U256) -> LoweringCall {
    build_call(
        token,
        ERC20_APPROVE_SELECTOR,
        vec![
            static_word(b256_address(spender), CallArgRole::Spender),
            static_word(b256_u256(amount), CallArgRole::BoundedAmount),
        ],
    )
}

fn build_permit2_approve_call(
    permit2: Address,
    token: Address,
    spender: Address,
    amount: U256,
    expiration: u64,
) -> LoweringCall {
    build_call(
        permit2,
        PERMIT2_APPROVE_SELECTOR,
        vec![
            static_word(b256_address(token), CallArgRole::TokenAddress),
            static_word(b256_address(spender), CallArgRole::Spender),
            static_word(b256_u256(amount), CallArgRole::BoundedAmount),
            static_word(b256_u256(U256::from(expiration)), CallArgRole::Deadline),
        ],
    )
}

fn build_erc20_transfer_call(token: Address, to: Address, amount: U256) -> LoweringCall {
    build_call(
        token,
        ERC20_TRANSFER_SELECTOR,
        vec![
            static_word(b256_address(to), CallArgRole::Recipient),
            static_word(b256_u256(amount), CallArgRole::BoundedAmount),
        ],
    )
}

const fn static_word(word: B256, role: CallArgRole) -> CallArg {
    CallArg::StaticWord {
        word,
        role,
        mutability: ArgMutability::Pinned,
    }
}

const fn pinned_dynamic_tail(data: Bytes, role: CallArgRole) -> CallArg {
    CallArg::AbiEncodedDynamicTail {
        data,
        role,
        mutability: ArgMutability::Pinned,
    }
}

fn b256_address(addr: Address) -> B256 {
    B256::left_padding_from(addr.as_slice())
}

fn b256_u256(value: U256) -> B256 {
    B256::from(value.to_be_bytes::<32>())
}

fn b256_signed_i128(value: i128) -> B256 {
    let mut bytes = [if value < 0 { 0xffu8 } else { 0x00u8 }; 32];
    if let Some(tail) = bytes.get_mut(16..32) {
        tail.copy_from_slice(&value.to_be_bytes());
    }
    B256::from(bytes)
}

#[inline]
fn write_abi_zero(out: &mut Vec<u8>) {
    out.extend_from_slice(&[0u8; 32]);
}

#[inline]
fn write_abi_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&[0u8; 24]);
    out.extend_from_slice(&value.to_be_bytes());
}

#[inline]
fn write_abi_u128(out: &mut Vec<u8>, value: u128) {
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&value.to_be_bytes());
}

fn encode_address_array_tail(addrs: &[Address]) -> Bytes {
    let mut buf = Vec::with_capacity(addrs.len().saturating_add(1).saturating_mul(32));
    write_abi_usize(&mut buf, addrs.len());
    for &addr in addrs {
        write_abi_address(&mut buf, addr);
    }
    Bytes::from(buf)
}

fn encode_solidly_single_route_tail(
    from: Address,
    to: Address,
    style: SolidlyPoolStyle,
    factory: Address,
) -> Bytes {
    let stable_flag: u64 = match style {
        SolidlyPoolStyle::Volatile => 0,
        SolidlyPoolStyle::Stable => 1,
    };
    let mut buf = Vec::with_capacity(5usize.saturating_mul(32));
    write_abi_u64(&mut buf, 1);
    write_abi_address(&mut buf, from);
    write_abi_address(&mut buf, to);
    write_abi_u64(&mut buf, stable_flag);
    write_abi_address(&mut buf, factory);
    Bytes::from(buf)
}

/// Static 256-byte ABI-encoded tail body of an empty `PendleRouterV4.LimitOrderData` tuple:
/// 5 head words (`address(0)`, `0`, `0xa0`, `0xc0`, `0xe0`) followed by 3 zero-length words
/// (`normalFills`, `flashFills`, `optData`).
const EMPTY_PENDLE_LIMIT_ORDER_TAIL: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0,
];

const fn encode_empty_pendle_limit_order_tail() -> Bytes {
    Bytes::from_static(&EMPTY_PENDLE_LIMIT_ORDER_TAIL)
}

fn record_selector(map: &mut BTreeMap<Address, Vec<[u8; 4]>>, target: Address, selector: [u8; 4]) {
    let entry = map.entry(target).or_default();
    if !entry.contains(&selector) {
        entry.push(selector);
    }
}

/// Computes the 4-byte EVM selector of `signature` (`keccak256(sig)[..4]`).
#[must_use]
pub fn selector_of(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    let mut out = [0u8; 4];
    if let Some(prefix) = hash.as_slice().get(..4) {
        out.copy_from_slice(prefix);
    }
    out
}

/// Deterministic non-cryptographic hasher for internal `Address` tuple maps in swap-batch
/// lowering (avoids `SipHash` overhead on fixed-width 20-byte EVM addresses).
#[derive(Default)]
pub(super) struct FastAddrHasher(u64);

impl Hasher for FastAddrHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = self.0;
        let (chunks, rem) = bytes.as_chunks::<8>();
        for &arr in chunks {
            h = (h.rotate_left(5) ^ u64::from_ne_bytes(arr)).wrapping_mul(K);
        }
        if let Ok(arr) = <[u8; 4]>::try_from(rem) {
            h = (h.rotate_left(5) ^ u64::from(u32::from_ne_bytes(arr))).wrapping_mul(K);
        } else {
            for &b in rem {
                h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
            }
        }
        self.0 = h;
    }
}

pub(super) type FastAddrMap<K, V> = HashMap<K, V, BuildHasherDefault<FastAddrHasher>>;

#[inline]
fn addr_tail_u64(addr: Address) -> u64 {
    addr.as_slice()
        .get(12..20)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map_or(0, u64::from_ne_bytes)
}

/// Inline 32-slot open-addressed table for `<= 16` unique approval keys (zero heap allocation on
/// multi-leg splits), with out-of-line `#[cold]` spill to [`FastAddrMap`].
#[expect(
    clippy::large_enum_variant,
    reason = "short-lived stack-only accumulator avoids heap allocation for <= 16 unique approval keys"
)]
enum FastApprovalTotals<K> {
    Small {
        index: [u8; 32],
        keys: SmallVec<[K; 16]>,
        totals: SmallVec<[U256; 16]>,
    },
    Large(FastAddrMap<K, U256>),
}

impl<K: Copy + Eq + Hash> FastApprovalTotals<K> {
    #[inline]
    fn new() -> Self {
        Self::Small {
            index: [0u8; 32],
            keys: SmallVec::new(),
            totals: SmallVec::new(),
        }
    }

    #[inline]
    fn add_checked(&mut self, key: K, hash_mix: u64, amount: U256) -> Option<U256> {
        let Self::Small {
            index,
            keys,
            totals,
        } = self
        else {
            return self.add_checked_large(key, amount);
        };
        let mut slot =
            usize::try_from(hash_mix.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 59).unwrap_or(0);
        for _ in 0..32usize {
            let tag = index.get(slot).copied().unwrap_or(0);
            if tag == 0 {
                if keys.len() < 16 {
                    let idx = keys.len();
                    keys.push(key);
                    totals.push(amount);
                    if let Some(cell) = index.get_mut(slot) {
                        *cell = u8::try_from(idx.saturating_add(1)).unwrap_or(0);
                    }
                    return Some(amount);
                }
                return Some(self.spill_and_insert(key, amount));
            }
            let idx = usize::from(tag.saturating_sub(1));
            if keys.get(idx).is_some_and(|existing| *existing == key) {
                let total = totals.get_mut(idx)?;
                let next = total.checked_add(amount)?;
                *total = next;
                return Some(next);
            }
            slot = slot.saturating_add(1) & 31;
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn spill_and_insert(&mut self, key: K, amount: U256) -> U256 {
        if let Self::Small { keys, totals, .. } = self {
            let mut map = FastAddrMap::with_capacity_and_hasher(64, BuildHasherDefault::default());
            for (k, v) in keys.drain(..).zip(totals.drain(..)) {
                map.insert(k, v);
            }
            map.insert(key, amount);
            *self = Self::Large(map);
        }
        amount
    }

    #[inline(never)]
    fn add_checked_large(&mut self, key: K, amount: U256) -> Option<U256> {
        let Self::Large(map) = self else {
            return None;
        };
        let entry = map.entry(key).or_insert(U256::ZERO);
        let next = entry.checked_add(amount)?;
        *entry = next;
        Some(next)
    }

    fn len(&self) -> usize {
        match self {
            Self::Small { keys, .. } => keys.len(),
            Self::Large(map) => map.len(),
        }
    }

    fn into_vec<T>(self, mut f: impl FnMut(K, U256) -> T) -> Vec<T> {
        match self {
            Self::Small { keys, totals, .. } => {
                keys.into_iter().zip(totals).map(|(k, v)| f(k, v)).collect()
            }
            Self::Large(map) => map.into_iter().map(|(k, v)| f(k, v)).collect(),
        }
    }
}

/// Summary produced by a single fused pass over [`SwapBatchPlan::legs`] with zero call,
/// argument, or ABI-tail allocations.
pub(super) struct SwapBatchPlanEstimate {
    pub(super) approval_call_count: usize,
    pub(super) permit2_call_count: usize,
    pub(super) direct_swap_calldata_bytes: usize,
    pub(super) multicall_padded_swap_bytes: usize,
    pub(super) local_boundary_count: usize,
    pub(super) settle_transfer_count: usize,
    pub(super) residual_sweep_count: usize,
    pub(super) requires_output_floor_guard: bool,
}

#[cold]
#[inline(never)]
fn invalid_venue_err(leg_index: usize, venue: &'static str, detail: &str) -> SwapBatchError {
    SwapBatchError::InvalidVenueParams {
        leg_index,
        venue,
        detail: detail.to_owned(),
    }
}

#[cold]
#[inline(never)]
fn invalid_amount_err(leg_index: usize, detail: &str) -> SwapBatchError {
    SwapBatchError::InvalidAmount {
        leg_index,
        detail: detail.to_owned(),
    }
}

#[cold]
#[inline(never)]
const fn conservation_err(detail: String) -> SwapBatchError {
    SwapBatchError::ConservationMismatch { detail }
}

const fn curve_liquidity_accepts_coins(abi: CurveLiquidityAbi, count: u8) -> bool {
    match abi {
        CurveLiquidityAbi::StableNg => count >= 2 && count <= 8,
        CurveLiquidityAbi::StableLegacy { fixed_coins } => {
            count >= 2 && count <= 4 && count == fixed_coins
        }
        CurveLiquidityAbi::CryptoLegacy | CurveLiquidityAbi::CryptoNg => count == 2 || count == 3,
        CurveLiquidityAbi::TricryptoNgWeth => count == 3,
    }
}

/// Single-source-of-truth venue validation and exact ABI calldata byte sizing across all 31
/// [`SwapVenueEncoding`] variants (shared by [`encode_swap_leg_call`] and
/// [`estimate_swap_batch_plan_shape`]).
#[expect(
    clippy::too_many_lines,
    reason = "closed exhaustive venue validation and exact ABI byte sizing across all 31 variants"
)]
#[inline]
fn validate_venue_and_calldata_len(
    leg_index: usize,
    leg: &SwapBatchLeg,
    target: Address,
    in_addr: Address,
    out_addr: Address,
    deadline: u64,
) -> Result<usize, SwapBatchError> {
    if target.is_zero() {
        return Err(nonzero_venue_addr_err(
            leg_index,
            leg.venue.venue_name(),
            "target",
        ));
    }
    let chk_bits = |val: U256, max_bits: usize| -> Result<(), SwapBatchError> {
        if val.bit_len() > max_bits {
            return Err(invalid_amount_err(
                leg_index,
                "amount overflows narrow ABI int",
            ));
        }
        Ok(())
    };
    let len = match &leg.venue {
        SwapVenueEncoding::UniV2 { .. } => 260,
        SwapVenueEncoding::AlgebraV3 { .. } => 228,
        SwapVenueEncoding::WooFiRouter { .. } => 196,
        SwapVenueEncoding::FluidDex { .. } => 132,
        SwapVenueEncoding::ConvexCrvDepositor { .. } => 68,
        SwapVenueEncoding::Erc4626 { is_deposit } => {
            if *is_deposit {
                68
            } else {
                100
            }
        }
        SwapVenueEncoding::ConvexBooster { is_deposit, .. } => {
            if *is_deposit {
                100
            } else {
                68
            }
        }
        SwapVenueEncoding::AeroV2 { factory: b, .. }
        | SwapVenueEncoding::Pendle { market: b, .. }
        | SwapVenueEncoding::AeroMetaRouter { pool: b, .. }
        | SwapVenueEncoding::MaverickV2 { pool: b, .. }
        | SwapVenueEncoding::MaverickV1 { pool: b, .. }
        | SwapVenueEncoding::DodoProxy { pool: b, .. } => {
            if b.is_zero() {
                return Err(nonzero_venue_addr_err(
                    leg_index,
                    leg.venue.venue_name(),
                    "pool",
                ));
            }
            match &leg.venue {
                SwapVenueEncoding::AeroV2 { .. } | SwapVenueEncoding::DodoProxy { .. } => 324,
                SwapVenueEncoding::Pendle { sy_to_pt: true, .. } => 132,
                SwapVenueEncoding::Pendle {
                    sy_to_pt: false, ..
                } => 420,
                SwapVenueEncoding::AeroMetaRouter { .. } => 580,
                SwapVenueEncoding::MaverickV2 { .. } => 164,
                _ => 260,
            }
        }
        SwapVenueEncoding::DodoProxyWithFunding {
            pool,
            approval_spender,
            ..
        } => {
            reject_public_multicall3_approval(*approval_spender)?;
            require_nonzero_venue_addr(
                *approval_spender,
                leg_index,
                "dodo_proxy",
                "approval spender",
            )?;
            require_nonzero_venue_addr(*pool, leg_index, "dodo_proxy", "pool")?;
            324
        }
        SwapVenueEncoding::UniV3 {
            fee_ppm,
            has_deadline,
            ..
        } => {
            if *fee_ppm == 0 || *fee_ppm > 0x00ff_ffff {
                return Err(invalid_venue_err(
                    leg_index,
                    "uni_v3",
                    "fee_ppm out of uint24 range",
                ));
            }
            if *has_deadline { 260 } else { 228 }
        }
        SwapVenueEncoding::AeroCl { tick_spacing, .. } => {
            if *tick_spacing <= 0 || *tick_spacing > 0x007f_ffff {
                return Err(invalid_venue_err(
                    leg_index,
                    "aero_cl",
                    "tick_spacing out of int24 range",
                ));
            }
            260
        }
        SwapVenueEncoding::CurveNg { i, j } => {
            if *i < 0 || *j < 0 || *i == *j {
                return Err(invalid_venue_err(
                    leg_index,
                    "curve_ng",
                    "invalid Curve coin indices",
                ));
            }
            164
        }
        SwapVenueEncoding::CurveExchange {
            selector_kind,
            i,
            j,
            ..
        } => {
            if *i < 0 || *j < 0 || *i == *j {
                return Err(invalid_venue_err(
                    leg_index,
                    "curve_exchange",
                    "invalid Curve coin indices",
                ));
            }
            if matches!(
                selector_kind,
                CurveSelectorKind::NgReceiver | CurveSelectorKind::CryptoReceiver
            ) {
                164
            } else {
                132
            }
        }
        SwapVenueEncoding::Balancer { pool, permit2, .. } => {
            require_nonzero_venue_addr(*pool, leg_index, "balancer", "pool")?;
            validate_canonical_permit2(leg_index, *permit2)?;
            validate_permit2_bounds(leg_index, leg.amount_in, deadline)?;
            292
        }
        SwapVenueEncoding::UniV4 {
            currency0,
            currency1,
            fee_ppm,
            tick_spacing,
            ..
        } => {
            if *currency0 >= *currency1
                || ((in_addr, out_addr) != (*currency0, *currency1)
                    && (in_addr, out_addr) != (*currency1, *currency0))
                || *fee_ppm > 0x00ff_ffff
                || !(-0x0080_0000..=0x007f_ffff).contains(tick_spacing)
            {
                return Err(invalid_venue_err(
                    leg_index,
                    "uni_v4",
                    "invalid UniV4 PoolKey",
                ));
            }
            chk_bits(leg.amount_in, 128)?;
            chk_bits(leg.min_amount_out, 128)?;
            1156
        }
        SwapVenueEncoding::PancakeInfinityCl {
            permit2, pool_key, ..
        }
        | SwapVenueEncoding::PancakeInfinityBin {
            permit2, pool_key, ..
        } => {
            let is_bin = matches!(&leg.venue, SwapVenueEncoding::PancakeInfinityBin { .. });
            let venue = if is_bin {
                "pancake_infinity_bin"
            } else {
                "pancake_infinity_cl"
            };
            let pm = Address::from(pool_key.pool_manager.0);
            reject_public_multicall3_approval(*permit2)?;
            require_nonzero_venue_addr(*permit2, leg_index, venue, "permit2")?;
            require_nonzero_venue_addr(pm, leg_index, venue, "pool_manager")?;
            reject_public_multicall3_approval(pm)?;
            let (c0, c1) = (
                Address::from(pool_key.currency0.0),
                Address::from(pool_key.currency1.0),
            );
            if c0 >= c1
                || ((in_addr, out_addr) != (c0, c1) && (in_addr, out_addr) != (c1, c0))
                || pool_key.fee > 0x00ff_ffff
            {
                return Err(invalid_venue_err(
                    leg_index,
                    venue,
                    "invalid Infinity PoolKey",
                ));
            }
            chk_bits(leg.amount_in, if is_bin { 127 } else { 128 })?;
            chk_bits(leg.min_amount_out, 128)?;
            1188
        }
        SwapVenueEncoding::BalancerV2Vault { pool_id, .. } => {
            if pool_id.is_zero() {
                return Err(invalid_venue_err(
                    leg_index,
                    "balancer_v2_vault",
                    "zero pool_id",
                ));
            }
            452
        }
        SwapVenueEncoding::LiquidityBook {
            bin_step, version, ..
        } => {
            if *bin_step == 0 || *version > 3 {
                return Err(invalid_venue_err(
                    leg_index,
                    "liquidity_book",
                    "invalid bin_step/version",
                ));
            }
            484
        }
        SwapVenueEncoding::AmbientCroc { pool_idx, .. } => {
            if pool_idx.is_zero() {
                return Err(invalid_venue_err(
                    leg_index,
                    "ambient_croc",
                    "pool_idx must be > 0",
                ));
            }
            chk_bits(leg.amount_in, 128)?;
            chk_bits(leg.min_amount_out, 128)?;
            420
        }
        SwapVenueEncoding::EkuboCore { tick_spacing, .. } => {
            if *tick_spacing > 698_605 {
                return Err(invalid_venue_err(
                    leg_index,
                    "ekubo_core",
                    "tick_spacing > MAX_TICK_SPACING",
                ));
            }
            chk_bits(leg.amount_in, 127)?;
            chk_bits(leg.min_amount_out, 127)?;
            292
        }
        SwapVenueEncoding::ShiftedDirect { wire_kind, .. } => match wire_kind {
            ShiftedWireKind::SmarDex => 260,
            ShiftedWireKind::KyberDmm => 356,
            ShiftedWireKind::BancorV3 => 196,
            ShiftedWireKind::Carbon { strategy_id } => {
                if strategy_id.is_zero() {
                    return Err(invalid_venue_err(
                        leg_index,
                        "shifted_direct",
                        "zero strategy_id",
                    ));
                }
                chk_bits(leg.amount_in, 128)?;
                chk_bits(leg.min_amount_out, 128)?;
                260
            }
            ShiftedWireKind::CowAmm => 164,
        },
        SwapVenueEncoding::CamelotV2 { referrer, .. } => {
            reject_public_multicall3_approval(*referrer)?;
            292
        }
        SwapVenueEncoding::KyberElastic {
            fee, limit_sqrt_p, ..
        } => {
            if *fee > 0x00ff_ffff || limit_sqrt_p.bit_len() > 160 {
                return Err(invalid_venue_err(
                    leg_index,
                    "kyber_elastic",
                    "fee/limit_sqrt_p out of range",
                ));
            }
            260
        }
        SwapVenueEncoding::LiquidityBookV20 { bin_step, .. } => {
            if *bin_step == 0 {
                return Err(invalid_venue_err(
                    leg_index,
                    "liquidity_book_v20",
                    "bin_step must be > 0",
                ));
            }
            356
        }
        SwapVenueEncoding::ConvexSidechainBooster {
            booster,
            reward_pool,
            is_deposit,
            ..
        } => {
            require_nonzero_venue_addr(*booster, leg_index, "convex_sidechain_booster", "booster")?;
            require_nonzero_venue_addr(
                *reward_pool,
                leg_index,
                "convex_sidechain_booster",
                "reward pool",
            )?;
            if (if *is_deposit { out_addr } else { in_addr }) != *reward_pool {
                return Err(invalid_venue_err(
                    leg_index,
                    "convex_sidechain_booster",
                    "receipt != reward_pool",
                ));
            }
            68
        }
        SwapVenueEncoding::CurveLiquidity {
            abi,
            coin_index,
            coin_count,
            is_deposit,
            ..
        } => {
            if *coin_index >= *coin_count || !curve_liquidity_accepts_coins(*abi, *coin_count) {
                return Err(invalid_venue_err(
                    leg_index,
                    "curve_liquidity",
                    "invalid Curve coin params",
                ));
            }
            let extra = usize::from(*abi == CurveLiquidityAbi::TricryptoNgWeth)
                .saturating_add(usize::from(abi.has_receiver()));
            if !*is_deposit {
                4usize.saturating_add(3usize.saturating_add(extra).saturating_mul(32))
            } else if *abi == CurveLiquidityAbi::StableNg {
                100usize.saturating_add(
                    usize::from(*coin_count)
                        .saturating_add(1)
                        .saturating_mul(32),
                )
            } else {
                4usize.saturating_add(
                    usize::from(*coin_count)
                        .saturating_add(1)
                        .saturating_add(extra)
                        .saturating_mul(32),
                )
            }
        }
    };
    Ok(len)
}

/// Validates every conservation, approval-cap, and venue precondition of `plan` in a single fused
/// pass over `plan.legs` and returns exact envelope byte/call counts with zero call allocations.
#[expect(
    clippy::too_many_lines,
    reason = "single-pass fused plan validation, approval accounting, and closed-form sizing"
)]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "single boolean selects DirectHolder vs PrivateExecutor settlement accounting"
)]
pub(super) fn estimate_swap_batch_plan_shape(
    plan: &SwapBatchPlan<'_>,
    is_private_executor: bool,
) -> Result<SwapBatchPlanEstimate, SwapBatchError> {
    validate_plan_header(plan)?;
    let _in_addr = erc20_addr(plan.token_in, 0)?;
    let _out_addr = erc20_addr(plan.token_out, 0)?;

    let mut root_in_sum = U256::ZERO;
    let mut available_intermediate = IntermediateBalances::new();
    let mut has_terminal_leg = false;
    let mut terminal_floor_sum = U256::ZERO;
    let mut erc20_totals: FastApprovalTotals<(Address, Address)> = FastApprovalTotals::new();
    let mut permit2_totals: FastApprovalTotals<(Address, Address, Address)> =
        FastApprovalTotals::new();
    let mut direct_swap_calldata_bytes: usize = 0;
    let mut multicall_padded_swap_bytes: usize = 0;
    let mut local_boundary_count: usize = 0;
    let mut settle_transfer_count: usize = 0;
    let mut requires_output_floor_guard = false;

    for (leg_idx, leg) in plan.legs.iter().enumerate() {
        validate_leg_basics(leg_idx, leg, plan)?;
        let in_addr = erc20_addr(leg.token_in, leg_idx)?;
        let out_addr = erc20_addr(leg.token_out, leg_idx)?;
        reject_public_multicall3_approval(in_addr)?;
        reject_public_multicall3_approval(out_addr)?;
        if in_addr == out_addr {
            return Err(SwapBatchError::InvalidToken {
                leg_index: leg_idx,
                detail: "leg token_in and token_out must be distinct".to_owned(),
            });
        }
        if leg.pool_address.is_zero() {
            return Err(SwapBatchError::ZeroAddress { label: "pool" });
        }

        if leg.token_in == plan.token_in {
            root_in_sum = root_in_sum
                .checked_add(leg.amount_in)
                .ok_or_else(|| invalid_amount_err(leg_idx, "root input sum overflowed U256"))?;
        } else if let Err(observed) = available_intermediate.consume(in_addr, leg.amount_in) {
            return Err(conservation_err(format!(
                "leg {leg_idx} consumes {} of intermediate token {in_addr:#x}, exceeding {observed}",
                leg.amount_in
            )));
        }

        if leg.token_out == plan.token_in {
            return Err(conservation_err(format!(
                "leg {leg_idx} cycles output back into root input token {}",
                plan.token_in
            )));
        }
        let is_terminal = leg.token_out == plan.token_out;
        if is_terminal {
            has_terminal_leg = true;
            terminal_floor_sum = terminal_floor_sum
                .checked_add(leg.min_amount_out)
                .ok_or_else(|| invalid_amount_err(leg_idx, "output floor sum overflowed U256"))?;
        } else if available_intermediate
            .produce(out_addr, leg.min_amount_out)
            .is_none()
        {
            return Err(invalid_amount_err(
                leg_idx,
                "intermediate output sum overflowed U256",
            ));
        }

        let target = leg.venue.target(leg.pool_address);
        reject_public_multicall3_approval(target)?;
        let calldata_len = validate_venue_and_calldata_len(
            leg_idx,
            leg,
            target,
            in_addr,
            out_addr,
            plan.deadline,
        )?;

        match leg.venue.funding_mode() {
            LegFundingMode::ApproveSpender => {
                let spender = leg.venue.approval_spender(leg.pool_address);
                accumulate_erc20_approval(&mut erc20_totals, in_addr, spender, leg.amount_in)?;
            }
            LegFundingMode::Permit2Allowance { permit2 } => {
                accumulate_erc20_approval(&mut erc20_totals, in_addr, permit2, leg.amount_in)?;
                let next_p2 = permit2_totals
                    .add_checked(
                        (in_addr, permit2, target),
                        addr_tail_u64(in_addr) ^ addr_tail_u64(permit2) ^ addr_tail_u64(target),
                        leg.amount_in,
                    )
                    .ok_or(SwapBatchError::ApprovalCapViolation {
                        token: in_addr,
                        spender: target,
                    })?;
                validate_permit2_bounds(leg_idx, next_p2, plan.deadline)?;
            }
            LegFundingMode::BurnFromCaller => {}
        }

        let ext_guard = leg.venue.requires_external_output_guard();
        requires_output_floor_guard |= ext_guard;
        if is_private_executor {
            let settle_to_holder = is_terminal && !leg.venue.supports_explicit_recipient();
            if settle_to_holder || (!is_terminal && ext_guard) {
                local_boundary_count = local_boundary_count.saturating_add(1);
            }
            if settle_to_holder {
                settle_transfer_count = settle_transfer_count.saturating_add(1);
            }
            multicall_padded_swap_bytes =
                multicall_padded_swap_bytes.saturating_add(abi_padded_len(calldata_len));
        } else {
            direct_swap_calldata_bytes = direct_swap_calldata_bytes.saturating_add(calldata_len);
        }
    }

    if root_in_sum != plan.total_amount_in {
        return Err(conservation_err(format!(
            "sum of root input legs ({root_in_sum}) != plan total_amount_in ({})",
            plan.total_amount_in
        )));
    }
    if !has_terminal_leg {
        return Err(conservation_err(format!(
            "swap batch produces zero legs delivering terminal output {}",
            plan.token_out
        )));
    }

    let check_reset = |token: Address| -> usize {
        let needs_reset = (!plan.zero_reset_tokens.is_empty()
            && plan.zero_reset_tokens.contains(&(plan.chain, token)))
            || (plan.chain == Chain::EthereumMainnet && token == MAINNET_USDT_ADDRESS);
        if needs_reset { 2 } else { 1 }
    };
    let approval_call_count: usize = match &erc20_totals {
        FastApprovalTotals::Small { keys, .. } => {
            keys.iter().map(|(token, _)| check_reset(*token)).sum()
        }
        FastApprovalTotals::Large(map) => map.keys().map(|(token, _)| check_reset(*token)).sum(),
    };
    let residual_sweep_count = match &available_intermediate {
        IntermediateBalances::Small(entries) => {
            entries.iter().filter(|(_, a)| !a.is_zero()).count()
        }
        IntermediateBalances::Large(map) => map.values().filter(|a| !a.is_zero()).count(),
    };

    Ok(SwapBatchPlanEstimate {
        approval_call_count,
        permit2_call_count: permit2_totals.len(),
        direct_swap_calldata_bytes,
        multicall_padded_swap_bytes,
        local_boundary_count,
        settle_transfer_count,
        residual_sweep_count,
        requires_output_floor_guard,
    })
}

/// Sentinel default executor (`Address::ZERO`).
///
/// Callers MUST explicitly pass `plan.holder` (direct holder-originated sequential EOA execution)
/// or a verified private holder-gated executor contract. Canonical permissionless public
/// `Multicall3` is strictly refused.
pub const DEFAULT_SWAP_BATCH_EXECUTOR: Address = Address::ZERO;

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "unit tests combine ? propagation with assert_eq! diagnostics"
)]
mod tests {
    use super::*;
    use alloy_primitives::{Bytes as AlloyBytes, address};
    use alloy_sol_types::SolValue;

    mod remediation;

    const HOLDER: Address = address!("1111111111111111111111111111111111111111");
    /// Private holder-owned/holder-gated executor (NEVER canonical public `Multicall3`).
    const PRIVATE_EXECUTOR: Address = address!("5555555555555555555555555555555555555555");
    const WETH: Address = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
    const USDC: Address = address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
    const WSTETH: Address = address!("7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0");
    const UNIV2_ROUTER: Address = address!("7a250d5630B4cF539739dF2C5dAcb4c659F2488D");
    const UNIV3_ROUTER: Address = address!("68b3465833fb72A70ecDF485E0e4C7bD8665Fc45");
    const AERO_V2_ROUTER: Address = address!("cF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43");
    const AERO_V2_FACTORY: Address = address!("420DD381b31aEf6683db6B902084cB0FFECe40Da");
    const AERO_CL_ROUTER: Address = address!("BE6D8f0d05cC4be24d5167a3eF062215bE6D18a5");
    const CURVE_POOL: Address = address!("36DfE783603522566C046Ba1Fa403C8c6F569220");
    const PENDLE_ROUTER: Address = address!("888888888889758F76e7103c6CbF23ABbF58F946");
    const PENDLE_MARKET: Address = address!("cDd26Eb5EB2Ce0f203a84553853667aE69Ca29Ce");
    const BALANCER_ROUTER: Address = address!("AE563E3f82195219505E2F33B5736Fa536Fe1B84");
    const BALANCER_POOL: Address = address!("9999999999999999999999999999999999999999");
    const UNIV4_ROUTER: Address = address!("66a9893cC07D91D95644AEDD05D03f95e1dBA8Af");
    const POOL_A: Address = address!("2222222222222222222222222222222222222222");
    const POOL_B: Address = address!("3333333333333333333333333333333333333333");

    #[test]
    fn canonical_selectors_match_solidity_signatures() {
        assert_eq!(
            UNIV2_SWAP_EXACT_TOKENS_SELECTOR,
            swapExactTokensForTokens_0Call::SELECTOR
        );
        assert_eq!(
            AEROV2_SWAP_EXACT_TOKENS_SELECTOR,
            swapExactTokensForTokens_1Call::SELECTOR
        );
        assert_eq!(
            UNIV3_EXACT_INPUT_SINGLE_SELECTOR,
            selector_of(
                "exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))"
            )
        );
        assert_eq!(
            AEROCL_EXACT_INPUT_SINGLE_SELECTOR,
            selector_of(
                "exactInputSingle((address,address,int24,address,uint256,uint256,uint256,uint160))"
            )
        );
        assert_eq!(CURVE_NG_EXCHANGE_5ARG_SELECTOR, exchangeCall::SELECTOR);
        assert_eq!(
            ERC4626_DEPOSIT_SELECTOR,
            selector_of("deposit(uint256,address)")
        );
        assert_eq!(
            ERC4626_REDEEM_SELECTOR,
            selector_of("redeem(uint256,address,address)")
        );
        assert_eq!(
            PENDLE_SWAP_EXACT_SY_FOR_PT_SIMPLE_SELECTOR,
            swapExactSyForPtSimpleCall::SELECTOR
        );
        assert_eq!(
            PENDLE_SWAP_EXACT_PT_FOR_SY_SELECTOR,
            swapExactPtForSyCall::SELECTOR
        );
        assert_eq!(
            BALANCER_V3_SWAP_SINGLE_EXACT_IN_SELECTOR,
            swapSingleTokenExactInCall::SELECTOR
        );
        assert_eq!(
            UNIV4_UNIVERSAL_ROUTER_EXECUTE_SELECTOR,
            executeCall::SELECTOR
        );
        assert_eq!(
            PERMIT2_APPROVE_SELECTOR,
            selector_of("approve(address,address,uint160,uint48)")
        );
    }

    #[test]
    fn abi_byte_parity_univ2_aerov2_curve5arg() -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let deadline = 1_800_000_000u64;
        let empty_zero_reset = BTreeSet::new();

        // 1. UniV2 byte-for-byte parity with `sol!`
        let v2_leg = SwapBatchLeg {
            pool_address: POOL_A,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            amount_in: U256::from(1_000_000u64),
            min_amount_out: U256::from(990_000u64),
            venue: SwapVenueEncoding::UniV2 {
                router: UNIV2_ROUTER,
            },
        };
        let encoded_v2 = SwapBatchLowering::encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: HOLDER,
            token_in: v2_leg.token_in,
            token_out: v2_leg.token_out,
            total_amount_in: v2_leg.amount_in,
            deadline,
            legs: &[v2_leg],
            zero_reset_tokens: &empty_zero_reset,
        })
        .map_err(|e| format!("encode UniV2 failed: {e}"))?;
        let EncodedSwapBatch::DirectRawCall { calldata, .. } = encoded_v2 else {
            return Err("expected DirectRawCall for single UniV2 leg".to_owned());
        };
        let expected_v2 = swapExactTokensForTokens_0Call {
            amountIn: v2_leg.amount_in,
            amountOutMin: v2_leg.min_amount_out,
            path: vec![WETH, USDC],
            to: HOLDER,
            deadline: U256::from(deadline),
        }
        .abi_encode();
        assert_eq!(calldata, expected_v2);

        // 2. AeroV2 byte-for-byte parity with `sol!`
        let aero_leg = SwapBatchLeg {
            pool_address: POOL_A,
            token_in: AssetId::erc20(Chain::Base, WETH),
            token_out: AssetId::erc20(Chain::Base, USDC),
            amount_in: U256::from(5_000u64),
            min_amount_out: U256::from(4_900u64),
            venue: SwapVenueEncoding::AeroV2 {
                router: AERO_V2_ROUTER,
                factory: AERO_V2_FACTORY,
                stable: true,
            },
        };
        let call_aero = encode_swap_leg_call(0, &aero_leg, HOLDER, HOLDER, deadline)
            .map_err(|e| format!("encode AeroV2: {e}"))?;
        let expected_aero = swapExactTokensForTokens_1Call {
            amountIn: aero_leg.amount_in,
            amountOutMin: aero_leg.min_amount_out,
            routes: vec![SolidlyRoute {
                from: WETH,
                to: USDC,
                stable: true,
                factory: AERO_V2_FACTORY,
            }],
            to: HOLDER,
            deadline: U256::from(deadline),
        }
        .abi_encode();
        assert_eq!(
            encode_lowering_call_calldata(&call_aero).map_err(|e| e.to_string())?,
            expected_aero
        );

        // 3. Curve NG 5-arg exchange(..., _receiver = HOLDER) byte-for-byte parity
        let curve_leg = SwapBatchLeg {
            pool_address: CURVE_POOL,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            amount_in: U256::from(10_000u64),
            min_amount_out: U256::from(9_950u64),
            venue: SwapVenueEncoding::CurveNg { i: 0, j: 1 },
        };
        let call_curve = encode_swap_leg_call(0, &curve_leg, HOLDER, HOLDER, deadline)
            .map_err(|e| format!("encode CurveNg: {e}"))?;
        let expected_curve = exchangeCall {
            i: 0,
            j: 1,
            _dx: curve_leg.amount_in,
            _min_dy: curve_leg.min_amount_out,
            _receiver: HOLDER,
        }
        .abi_encode();
        assert_eq!(
            encode_lowering_call_calldata(&call_curve).map_err(|e| e.to_string())?,
            expected_curve
        );
        Ok(())
    }

    #[test]
    fn abi_byte_parity_pendle_and_balancer() -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let deadline = 1_800_000_000u64;

        // Pendle PT -> SY byte-for-byte parity with empty LimitOrderData
        let pendle_leg = SwapBatchLeg {
            pool_address: PENDLE_MARKET,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            amount_in: U256::from(2_000u64),
            min_amount_out: U256::from(1_950u64),
            venue: SwapVenueEncoding::Pendle {
                router: PENDLE_ROUTER,
                market: PENDLE_MARKET,
                sy_to_pt: false,
            },
        };
        let call_pendle = encode_swap_leg_call(0, &pendle_leg, HOLDER, HOLDER, deadline)
            .map_err(|e| format!("encode Pendle: {e}"))?;
        let expected_pendle = swapExactPtForSyCall {
            receiver: HOLDER,
            market: PENDLE_MARKET,
            exactPtIn: pendle_leg.amount_in,
            minSyOut: pendle_leg.min_amount_out,
            limit: SolPendleLimitOrderData {
                limitRouter: Address::ZERO,
                epsSkipMarket: U256::ZERO,
                normalFills: Vec::new(),
                flashFills: Vec::new(),
                optData: AlloyBytes::new(),
            },
        }
        .abi_encode();
        assert_eq!(
            encode_lowering_call_calldata(&call_pendle).map_err(|e| e.to_string())?,
            expected_pendle
        );

        // Balancer V3 Router byte-for-byte parity
        let bal_leg = SwapBatchLeg {
            pool_address: BALANCER_POOL,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            amount_in: U256::from(7_000u64),
            min_amount_out: U256::from(6_900u64),
            venue: SwapVenueEncoding::Balancer {
                router: BALANCER_ROUTER,
                pool: BALANCER_POOL,
                permit2: CANONICAL_PERMIT2_ADDRESS,
            },
        };
        let call_bal = encode_swap_leg_call(0, &bal_leg, HOLDER, HOLDER, deadline)
            .map_err(|e| format!("encode Balancer: {e}"))?;
        let expected_bal = swapSingleTokenExactInCall {
            pool: BALANCER_POOL,
            tokenIn: WETH,
            tokenOut: USDC,
            exactAmountIn: bal_leg.amount_in,
            minAmountOut: bal_leg.min_amount_out,
            deadline: U256::from(deadline),
            wethIsEth: false,
            userData: AlloyBytes::new(),
        }
        .abi_encode();
        assert_eq!(
            encode_lowering_call_calldata(&call_bal).map_err(|e| e.to_string())?,
            expected_bal
        );
        Ok(())
    }

    #[test]
    fn multi_hop_weth_to_usdc_to_wsteth_routes_intermediate_to_executor_and_final_to_holder()
    -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let zero_reset = BTreeSet::new();
        let legs = [
            SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(1_000_000_000_000_000_000u128),
                min_amount_out: U256::from(2_950_000_000u64),
                venue: SwapVenueEncoding::UniV3 {
                    router: UNIV3_ROUTER,
                    fee_ppm: 500,
                    has_deadline: false,
                },
            },
            SwapBatchLeg {
                pool_address: POOL_B,
                token_in: AssetId::erc20(chain, USDC),
                token_out: AssetId::erc20(chain, WSTETH),
                amount_in: U256::from(2_950_000_000u64),
                min_amount_out: U256::from(850_000_000_000_000_000u128),
                venue: SwapVenueEncoding::UniV2 {
                    router: UNIV2_ROUTER,
                },
            },
        ];

        let encoded = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: PRIVATE_EXECUTOR,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, WSTETH),
            total_amount_in: U256::from(1_000_000_000_000_000_000u128),
            deadline: 1_900_000_000,
            legs: &legs,
            zero_reset_tokens: &zero_reset,
        })
        .map_err(|e| format!("multi-hop encode failed: {e}"))?;

        let EncodedSwapBatch::PrivateExecutorBatch {
            executor,
            calls,
            approvals,
            output_floors,
            ..
        } = encoded
        else {
            return Err("expected PrivateExecutorBatch for multi-hop private executor".to_owned());
        };
        assert_eq!(executor, PRIVATE_EXECUTOR);

        assert_eq!(calls.len(), 5);
        assert_eq!(
            calls.first().and_then(|c| c.selector),
            Some(ERC20_TRANSFER_FROM_SELECTOR)
        );
        assert_eq!(calls.first().map(|c| c.target), Some(WETH));
        assert_eq!(
            calls.get(1).and_then(|c| c.selector),
            Some(ERC20_APPROVE_SELECTOR)
        );
        assert_eq!(
            calls.get(2).and_then(|c| c.selector),
            Some(UNIV3_EXACT_INPUT_SINGLE_SELECTOR)
        );
        assert_eq!(
            calls.get(2).and_then(|c| c.args.get(3)),
            Some(&static_word(
                b256_address(PRIVATE_EXECUTOR),
                CallArgRole::Recipient
            ))
        );
        assert_eq!(
            calls.get(3).and_then(|c| c.selector),
            Some(ERC20_APPROVE_SELECTOR)
        );
        assert_eq!(
            calls.get(4).and_then(|c| c.selector),
            Some(UNIV2_SWAP_EXACT_TOKENS_SELECTOR)
        );
        assert_eq!(
            calls.get(4).and_then(|c| c.args.get(3)),
            Some(&static_word(b256_address(HOLDER), CallArgRole::Recipient))
        );

        assert_eq!(approvals.len(), 2);
        assert_eq!(
            output_floors,
            vec![SwapOutputFloor {
                recipient: HOLDER,
                token: AssetId::erc20(chain, WSTETH),
                min_amount_out: U256::from(850_000_000_000_000_000u128),
                requires_external_guard: false,
            }]
        );
        Ok(())
    }

    #[test]
    fn split_multi_leg_univ3_aerocl_curveng_delivers_all_outputs_to_holder_and_caps_approvals()
    -> Result<(), String> {
        let chain = Chain::Base;
        let zero_reset = BTreeSet::new();
        let legs = [
            SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(300u64),
                min_amount_out: U256::from(890u64),
                venue: SwapVenueEncoding::UniV3 {
                    router: UNIV3_ROUTER,
                    fee_ppm: 500,
                    has_deadline: false,
                },
            },
            SwapBatchLeg {
                pool_address: POOL_B,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(200u64),
                min_amount_out: U256::from(595u64),
                venue: SwapVenueEncoding::UniV3 {
                    router: UNIV3_ROUTER,
                    fee_ppm: 3_000,
                    has_deadline: false,
                },
            },
            SwapBatchLeg {
                pool_address: address!("4444444444444444444444444444444444444444"),
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(250u64),
                min_amount_out: U256::from(740u64),
                venue: SwapVenueEncoding::AeroCl {
                    router: AERO_CL_ROUTER,
                    tick_spacing: 100,
                },
            },
            SwapBatchLeg {
                pool_address: CURVE_POOL,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(250u64),
                min_amount_out: U256::from(745u64),
                venue: SwapVenueEncoding::CurveNg { i: 0, j: 1 },
            },
        ];

        let encoded = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: HOLDER,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            total_amount_in: U256::from(1_000u64),
            deadline: 1_900_000_000,
            legs: &legs,
            zero_reset_tokens: &zero_reset,
        })
        .map_err(|e| format!("split route encode failed: {e}"))?;

        let EncodedSwapBatch::DirectHolderSequence {
            direct_calls,
            approvals,
            output_floors,
            ..
        } = encoded
        else {
            return Err("expected DirectHolderSequence for 4-leg EOA split route".to_owned());
        };

        // ZERO transferFrom and ZERO allowance to canonical public Multicall3!
        assert!(
            direct_calls
                .iter()
                .all(|c| c.selector != Some(ERC20_TRANSFER_FROM_SELECTOR))
        );
        assert!(approvals.iter().all(|a| a.spender != MULTICALL3_ADDRESS));

        // INV-DS-06 exact-sum coalesced approvals: two UniV3 legs coalesce to exact 500 (never MAX!)
        let v3_appr = approvals
            .iter()
            .find(|a| a.spender == UNIV3_ROUTER)
            .ok_or_else(|| "missing UniV3 approval".to_owned())?;
        assert_eq!(v3_appr.exact_amount, U256::from(500u64));
        assert!(approvals.iter().all(|a| a.exact_amount < U256::MAX));

        // Curve NG leg MUST encode 5-arg `exchange(i, j, dx, min_dy, HOLDER)` (NOT 4-arg!)
        let curve_call = direct_calls
            .iter()
            .find(|c| c.target == CURVE_POOL && c.selector == Some(CURVE_NG_EXCHANGE_5ARG_SELECTOR))
            .ok_or_else(|| "missing Curve NG 5-arg exchange call".to_owned())?;
        assert_eq!(curve_call.args.len(), 5);
        assert_eq!(
            curve_call.args.get(4),
            Some(&static_word(b256_address(HOLDER), CallArgRole::Recipient))
        );

        assert_eq!(
            output_floors.first().map(|f| f.min_amount_out),
            Some(U256::from(2_970u64))
        );
        Ok(())
    }

    #[test]
    fn mainnet_usdt_prepends_zero_approval_reset_and_caps_exact_sum() -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let zero_reset = BTreeSet::new();
        let legs = [
            SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, MAINNET_USDT_ADDRESS),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(400u64),
                min_amount_out: U256::from(398u64),
                venue: SwapVenueEncoding::CurveNg { i: 2, j: 1 },
            },
            SwapBatchLeg {
                pool_address: POOL_B,
                token_in: AssetId::erc20(chain, MAINNET_USDT_ADDRESS),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(600u64),
                min_amount_out: U256::from(597u64),
                venue: SwapVenueEncoding::UniV3 {
                    router: UNIV3_ROUTER,
                    fee_ppm: 100,
                    has_deadline: false,
                },
            },
        ];

        let encoded = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: HOLDER,
            token_in: AssetId::erc20(chain, MAINNET_USDT_ADDRESS),
            token_out: AssetId::erc20(chain, USDC),
            total_amount_in: U256::from(1_000u64),
            deadline: 1_900_000_000,
            legs: &legs,
            zero_reset_tokens: &zero_reset,
        })
        .map_err(|e| format!("usdt batch encode failed: {e}"))?;

        let EncodedSwapBatch::DirectHolderSequence {
            direct_calls,
            approvals,
            ..
        } = encoded
        else {
            return Err("expected DirectHolderSequence batch".to_owned());
        };

        assert!(approvals.iter().all(|a| a.requires_zero_reset));
        let zero_approves = direct_calls
            .iter()
            .filter(|c| {
                c.selector == Some(ERC20_APPROVE_SELECTOR)
                    && c.args.get(1)
                        == Some(&static_word(
                            b256_u256(U256::ZERO),
                            CallArgRole::BoundedAmount,
                        ))
            })
            .count();
        assert_eq!(zero_approves, 2);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies UniV4 Permit2 funding and Balancer terminal settlement"
    )]
    fn univ4_uses_permit2_and_balancer_private_executor_settles_to_holder() -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let zero_reset = BTreeSet::new();

        // Single-leg UniV4 on private executor emits transferFrom, ERC-20 approval, Permit2 approval, and execute
        let v4_leg = SwapBatchLeg {
            pool_address: POOL_A,
            token_in: AssetId::erc20(chain, USDC),
            token_out: AssetId::erc20(chain, WETH),
            amount_in: U256::from(5_000u64),
            min_amount_out: U256::from(1_500u64),
            venue: SwapVenueEncoding::UniV4 {
                universal_router: UNIV4_ROUTER,
                currency0: USDC,
                currency1: WETH,
                fee_ppm: 500,
                tick_spacing: 10,
                hooks: Address::ZERO,
            },
        };
        let encoded_v4 = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: PRIVATE_EXECUTOR,
            token_in: v4_leg.token_in,
            token_out: v4_leg.token_out,
            total_amount_in: v4_leg.amount_in,
            deadline: 1_900_000_000,
            legs: &[v4_leg],
            zero_reset_tokens: &zero_reset,
        })
        .map_err(|e| format!("UniV4 encode failed: {e}"))?;
        let EncodedSwapBatch::PrivateExecutorBatch {
            calls, approvals, ..
        } = encoded_v4
        else {
            return Err(
                "UniV4 single leg on private executor must use PrivateExecutorBatch".to_owned(),
            );
        };
        assert_eq!(approvals.len(), 1);
        assert_eq!(
            approvals.first().map(|approval| approval.spender),
            Some(CANONICAL_PERMIT2_ADDRESS)
        );
        assert_eq!(calls.len(), 4);
        assert_eq!(
            calls.first().and_then(|c| c.selector),
            Some(ERC20_TRANSFER_FROM_SELECTOR)
        );
        assert_eq!(
            calls.get(1).and_then(|c| c.selector),
            Some(ERC20_APPROVE_SELECTOR)
        );
        assert_eq!(
            calls.get(2).and_then(|c| c.selector),
            Some(PERMIT2_APPROVE_SELECTOR)
        );
        let exec_call = calls
            .get(3)
            .ok_or_else(|| "missing execute call".to_owned())?;
        assert_eq!(
            exec_call.selector,
            Some(UNIV4_UNIVERSAL_ROUTER_EXECUTE_SELECTOR)
        );
        let raw = encode_lowering_call_calldata(exec_call).map_err(|e| e.to_string())?;
        let decoded = executeCall::abi_decode(&raw).map_err(|e| format!("abi_decode: {e}"))?;
        assert_eq!(decoded.commands.as_ref(), &[UNIV4_CMD_V4_SWAP]);
        assert_eq!(decoded.inputs.len(), 1);
        assert_eq!(decoded.deadline, U256::from(1_900_000_000u64));

        // Balancer delivers to the executor, which transfers the minimum to the holder.
        let bal_split = [
            SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(500u64),
                min_amount_out: U256::from(1_400u64),
                venue: SwapVenueEncoding::UniV3 {
                    router: UNIV3_ROUTER,
                    fee_ppm: 500,
                    has_deadline: false,
                },
            },
            SwapBatchLeg {
                pool_address: BALANCER_POOL,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(500u64),
                min_amount_out: U256::from(1_400u64),
                venue: SwapVenueEncoding::Balancer {
                    router: BALANCER_ROUTER,
                    pool: BALANCER_POOL,
                    permit2: CANONICAL_PERMIT2_ADDRESS,
                },
            },
        ];
        let encoded = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: PRIVATE_EXECUTOR,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            total_amount_in: U256::from(1_000u64),
            deadline: 1_900_000_000,
            legs: &bal_split,
            zero_reset_tokens: &zero_reset,
        })
        .map_err(|e| e.to_string())?;
        assert!(encoded.requires_output_floor_guard());
        assert_eq!(encoded.intermediate_checks().len(), 1);
        assert_eq!(
            encoded
                .output_floors()
                .first()
                .map(|floor| floor.min_amount_out),
            Some(U256::from(2_800u64))
        );
        let calls = encoded.into_calls();
        assert_eq!(
            calls.last(),
            Some(&build_erc20_transfer_call(
                USDC,
                HOLDER,
                U256::from(1_400u64)
            ))
        );
        Ok(())
    }

    #[test]
    fn erc4626_redeem_skips_self_approval_and_unroutable_conservation_fails_closed()
    -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let zero_reset = BTreeSet::new();
        let redeem_leg = SwapBatchLeg {
            pool_address: WSTETH,
            token_in: AssetId::erc20(chain, WSTETH),
            token_out: AssetId::erc20(chain, WETH),
            amount_in: U256::from(500u64),
            min_amount_out: U256::from(550u64),
            venue: SwapVenueEncoding::Erc4626 { is_deposit: false },
        };
        let encoded = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: HOLDER,
            token_in: redeem_leg.token_in,
            token_out: redeem_leg.token_out,
            total_amount_in: redeem_leg.amount_in,
            deadline: 1_900_000_000,
            legs: &[redeem_leg],
            zero_reset_tokens: &zero_reset,
        })
        .map_err(|e| format!("redeem encode failed: {e}"))?;
        let EncodedSwapBatch::DirectRawCall {
            approvals,
            output_floors,
            requires_output_floor_guard,
            ..
        } = encoded
        else {
            return Err("expected DirectRawCall for single ERC-4626 redeem".to_owned());
        };
        assert_eq!(approvals.len(), 0);
        assert!(requires_output_floor_guard);
        assert_eq!(
            output_floors,
            vec![SwapOutputFloor {
                recipient: HOLDER,
                token: AssetId::erc20(chain, WETH),
                min_amount_out: U256::from(550u64),
                requires_external_guard: true,
            }]
        );

        let err = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: HOLDER,
            token_in: redeem_leg.token_in,
            token_out: redeem_leg.token_out,
            total_amount_in: U256::from(999u64),
            deadline: 1_900_000_000,
            legs: &[redeem_leg],
            zero_reset_tokens: &zero_reset,
        })
        .err();
        assert!(matches!(
            err,
            Some(SwapBatchError::ConservationMismatch { .. })
        ));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively verifies Multicall3 FC-03 parity across all 9 swap venue families"
    )]
    fn multicall3_fc03_encoder_accepts_every_venue_and_matches_direct_calldata()
    -> Result<(), String> {
        use hpm_domain::ExecutionTarget;

        use crate::multicall3::encode_static_calldata;
        use crate::spec::LoweringPolicy;

        let chain = Chain::EthereumMainnet;
        let deadline = 1_900_000_000u64;
        let policy = LoweringPolicy::default();

        let sample_legs = [
            SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(990u64),
                venue: SwapVenueEncoding::UniV2 {
                    router: UNIV2_ROUTER,
                },
            },
            SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(990u64),
                venue: SwapVenueEncoding::AeroV2 {
                    router: AERO_V2_ROUTER,
                    factory: AERO_V2_FACTORY,
                    stable: false,
                },
            },
            SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(990u64),
                venue: SwapVenueEncoding::UniV3 {
                    router: UNIV3_ROUTER,
                    fee_ppm: 500,
                    has_deadline: false,
                },
            },
            SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(990u64),
                venue: SwapVenueEncoding::AeroCl {
                    router: AERO_CL_ROUTER,
                    tick_spacing: 10,
                },
            },
            SwapBatchLeg {
                pool_address: CURVE_POOL,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(990u64),
                venue: SwapVenueEncoding::CurveNg { i: 0, j: 1 },
            },
            SwapBatchLeg {
                pool_address: WSTETH,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, WSTETH),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(900u64),
                venue: SwapVenueEncoding::Erc4626 { is_deposit: true },
            },
            SwapBatchLeg {
                pool_address: PENDLE_MARKET,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(990u64),
                venue: SwapVenueEncoding::Pendle {
                    router: PENDLE_ROUTER,
                    market: PENDLE_MARKET,
                    sy_to_pt: false,
                },
            },
            SwapBatchLeg {
                pool_address: BALANCER_POOL,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(990u64),
                venue: SwapVenueEncoding::Balancer {
                    router: BALANCER_ROUTER,
                    pool: BALANCER_POOL,
                    permit2: CANONICAL_PERMIT2_ADDRESS,
                },
            },
            SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, USDC),
                token_out: AssetId::erc20(chain, WETH),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(300u64),
                venue: SwapVenueEncoding::UniV4 {
                    universal_router: UNIV4_ROUTER,
                    currency0: USDC,
                    currency1: WETH,
                    fee_ppm: 500,
                    tick_spacing: 10,
                    hooks: Address::ZERO,
                },
            },
        ];

        for (idx, leg) in sample_legs.iter().enumerate() {
            let call = encode_swap_leg_call(idx, leg, HOLDER, HOLDER, deadline)
                .map_err(|e| format!("leg {idx} encode failed: {e}"))?;
            let direct = encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?;
            let (mc3_bytes, sel) =
                encode_static_calldata(idx, &call, ExecutionTarget::Multicall3, &policy)
                    .map_err(|e| format!("leg {idx} Multicall3 FC-03 failed: {e}"))?;
            assert_eq!(sel, call.selector);
            assert_eq!(mc3_bytes.as_ref(), direct.as_slice());
        }
        Ok(())
    }

    #[test]
    fn p0_public_multicall3_executor_fails_closed_and_eoa_emits_direct_holder_sequence()
    -> Result<(), String> {
        let chain = Chain::Base;
        let zero_reset = BTreeSet::new();
        let multi_legs = [
            SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(2_900u64),
                venue: SwapVenueEncoding::UniV3 {
                    router: UNIV3_ROUTER,
                    fee_ppm: 500,
                    has_deadline: false,
                },
            },
            SwapBatchLeg {
                pool_address: POOL_B,
                token_in: AssetId::erc20(chain, USDC),
                token_out: AssetId::erc20(chain, WSTETH),
                amount_in: U256::from(2_900u64),
                min_amount_out: U256::from(880u64),
                venue: SwapVenueEncoding::UniV2 {
                    router: UNIV2_ROUTER,
                },
            },
        ];

        // 1. Canonical public Multicall3 as batch executor MUST fail closed (multi-leg & single-leg!)
        let err_multi = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: MULTICALL3_ADDRESS,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, WSTETH),
            total_amount_in: U256::from(1_000u64),
            deadline: 1_900_000_000,
            legs: &multi_legs,
            zero_reset_tokens: &zero_reset,
        })
        .err();
        assert_eq!(
            err_multi,
            Some(SwapBatchError::UnsafePublicMulticall3Executor {
                executor: MULTICALL3_ADDRESS
            })
        );

        let err_single = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: MULTICALL3_ADDRESS,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            total_amount_in: U256::from(1_000u64),
            deadline: 1_900_000_000,
            legs: &multi_legs[..1],
            zero_reset_tokens: &zero_reset,
        })
        .err();
        assert_eq!(
            err_single,
            Some(SwapBatchError::UnsafePublicMulticall3Executor {
                executor: MULTICALL3_ADDRESS
            })
        );

        // 2. Multi-leg EOA route (`executor == HOLDER`) emits direct holder-originated calls with
        //    ZERO transferFrom, ZERO Multicall3 allowance, and recipient == HOLDER on EVERY leg!
        let encoded = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: HOLDER,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, WSTETH),
            total_amount_in: U256::from(1_000u64),
            deadline: 1_900_000_000,
            legs: &multi_legs,
            zero_reset_tokens: &zero_reset,
        })
        .map_err(|e| format!("direct holder multi-hop encode failed: {e}"))?;

        let EncodedSwapBatch::DirectHolderSequence {
            direct_calls,
            approvals,
            ..
        } = encoded
        else {
            return Err("expected DirectHolderSequence for multi-leg EOA route".to_owned());
        };
        assert_eq!(direct_calls.len(), 4);
        assert!(
            direct_calls
                .iter()
                .all(|c| c.selector != Some(ERC20_TRANSFER_FROM_SELECTOR))
        );
        assert!(direct_calls.iter().all(|c| c.target != MULTICALL3_ADDRESS));
        assert!(approvals.iter().all(|a| a.spender != MULTICALL3_ADDRESS));
        // Both intermediate UniV3 leg AND terminal UniV2 leg deliver directly to HOLDER!
        assert_eq!(
            direct_calls.get(1).and_then(|c| c.args.get(3)),
            Some(&static_word(b256_address(HOLDER), CallArgRole::Recipient))
        );
        assert_eq!(
            direct_calls.get(3).and_then(|c| c.args.get(3)),
            Some(&static_word(b256_address(HOLDER), CallArgRole::Recipient))
        );
        Ok(())
    }

    #[test]
    fn p1_intermediate_token_double_spend_fails_closed_and_private_executor_sweeps_surplus()
    -> Result<(), String> {
        let chain = Chain::Base;
        let zero_reset = BTreeSet::new();

        // Double-spend: leg 0 produces min 2_000 USDC, but legs 1 + 2 attempt to spend 1_200 + 1_200 = 2_400 USDC!
        let double_spend_legs = [
            SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(2_000u64),
                venue: SwapVenueEncoding::UniV3 {
                    router: UNIV3_ROUTER,
                    fee_ppm: 500,
                    has_deadline: false,
                },
            },
            SwapBatchLeg {
                pool_address: POOL_B,
                token_in: AssetId::erc20(chain, USDC),
                token_out: AssetId::erc20(chain, WSTETH),
                amount_in: U256::from(1_200u64),
                min_amount_out: U256::from(350u64),
                venue: SwapVenueEncoding::UniV2 {
                    router: UNIV2_ROUTER,
                },
            },
            SwapBatchLeg {
                pool_address: CURVE_POOL,
                token_in: AssetId::erc20(chain, USDC),
                token_out: AssetId::erc20(chain, WSTETH),
                amount_in: U256::from(1_200u64),
                min_amount_out: U256::from(350u64),
                venue: SwapVenueEncoding::CurveNg { i: 0, j: 1 },
            },
        ];
        let err = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: HOLDER,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, WSTETH),
            total_amount_in: U256::from(1_000u64),
            deadline: 1_900_000_000,
            legs: &double_spend_legs,
            zero_reset_tokens: &zero_reset,
        })
        .err();
        assert!(
            matches!(err, Some(SwapBatchError::ConservationMismatch { .. })),
            "intermediate double-spend must fail closed, got {err:?}"
        );

        // Partial intermediate consumption on private executor sweeps guaranteed residual to HOLDER!
        let partial_legs = [
            double_spend_legs[0],
            SwapBatchLeg {
                pool_address: POOL_B,
                token_in: AssetId::erc20(chain, USDC),
                token_out: AssetId::erc20(chain, WSTETH),
                amount_in: U256::from(1_500u64),
                min_amount_out: U256::from(450u64),
                venue: SwapVenueEncoding::UniV2 {
                    router: UNIV2_ROUTER,
                },
            },
        ];
        let encoded = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: PRIVATE_EXECUTOR,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, WSTETH),
            total_amount_in: U256::from(1_000u64),
            deadline: 1_900_000_000,
            legs: &partial_legs,
            zero_reset_tokens: &zero_reset,
        })
        .map_err(|e| format!("partial intermediate encode failed: {e}"))?;
        let EncodedSwapBatch::PrivateExecutorBatch { calls, .. } = encoded else {
            return Err("expected PrivateExecutorBatch".to_owned());
        };
        let sweep_call = calls
            .last()
            .ok_or_else(|| "missing sweep call".to_owned())?;
        assert_eq!(sweep_call.target, USDC);
        assert_eq!(sweep_call.selector, Some(ERC20_TRANSFER_SELECTOR));
        assert_eq!(
            sweep_call.args.first(),
            Some(&static_word(b256_address(HOLDER), CallArgRole::Recipient))
        );
        assert_eq!(
            sweep_call.args.get(1),
            Some(&static_word(
                b256_u256(U256::from(500u64)),
                CallArgRole::BoundedAmount
            ))
        );
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "P1 regression verifying Balancer V3 canonical Permit2 approval, ABI parity, and bounds"
    )]
    fn p1_balancer_v3_approves_canonical_permit2_and_issues_permit2_approve_to_router()
    -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let deadline = 1_900_000_000u64;
        let zero_reset = BTreeSet::new();

        let bal_leg = SwapBatchLeg {
            pool_address: BALANCER_POOL,
            token_in: AssetId::erc20(chain, MAINNET_USDT_ADDRESS),
            token_out: AssetId::erc20(chain, USDC),
            amount_in: U256::from(50_000u64),
            min_amount_out: U256::from(49_500u64),
            venue: SwapVenueEncoding::Balancer {
                router: BALANCER_ROUTER,
                pool: BALANCER_POOL,
                permit2: CANONICAL_PERMIT2_ADDRESS,
            },
        };
        let encoded = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: HOLDER,
            token_in: bal_leg.token_in,
            token_out: bal_leg.token_out,
            total_amount_in: bal_leg.amount_in,
            deadline,
            legs: &[bal_leg],
            zero_reset_tokens: &zero_reset,
        })
        .map_err(|e| format!("Balancer V3 Permit2 encode failed: {e}"))?;

        let EncodedSwapBatch::DirectHolderSequence {
            direct_calls,
            approvals,
            permit2_approvals,
            ..
        } = encoded
        else {
            return Err("Balancer V3 leg must emit DirectHolderSequence with Permit2".to_owned());
        };

        // 1. ERC-20 approval targets canonical Permit2 (NEVER directly BALANCER_ROUTER!)
        assert_eq!(
            approvals,
            vec![SwapApprovalPlan {
                token: MAINNET_USDT_ADDRESS,
                spender: CANONICAL_PERMIT2_ADDRESS,
                exact_amount: U256::from(50_000u64),
                requires_zero_reset: true,
            }]
        );
        assert_eq!(
            permit2_approvals,
            vec![SwapPermit2ApprovalPlan {
                permit2: CANONICAL_PERMIT2_ADDRESS,
                token: MAINNET_USDT_ADDRESS,
                spender: BALANCER_ROUTER,
                exact_amount: U256::from(50_000u64),
                expiration: deadline,
            }]
        );

        // 2. Call sequence: USDT.approve(permit2, 0), USDT.approve(permit2, 50_000),
        //    Permit2.approve(USDT, BALANCER_ROUTER, 50_000, deadline), BalancerV3.swapSingleTokenExactIn
        assert_eq!(direct_calls.len(), 4);
        assert_eq!(
            direct_calls.first().and_then(|c| c.selector),
            Some(ERC20_APPROVE_SELECTOR)
        );
        assert_eq!(
            direct_calls.get(1).and_then(|c| c.args.first()),
            Some(&static_word(
                b256_address(CANONICAL_PERMIT2_ADDRESS),
                CallArgRole::Spender
            ))
        );
        let p2_call = direct_calls
            .get(2)
            .ok_or_else(|| "missing Permit2.approve call".to_owned())?;
        assert_eq!(p2_call.target, CANONICAL_PERMIT2_ADDRESS);
        assert_eq!(p2_call.selector, Some(PERMIT2_APPROVE_SELECTOR));
        let p2_raw = encode_lowering_call_calldata(p2_call).map_err(|e| e.to_string())?;
        let p2_expected = approveCall {
            token: MAINNET_USDT_ADDRESS,
            spender: BALANCER_ROUTER,
            amount: Uint::<160, 3>::from(50_000u64),
            expiration: Uint::<48, 1>::from(deadline),
        }
        .abi_encode();
        assert_eq!(p2_raw, p2_expected);
        assert_eq!(
            direct_calls.get(3).and_then(|c| c.selector),
            Some(BALANCER_V3_SWAP_SINGLE_EXACT_IN_SELECTOR)
        );

        // 3. Non-canonical/zero Permit2 AND amounts > uint160::MAX MUST fail closed!
        let mut bad_p2_leg = bal_leg;
        bad_p2_leg.venue = SwapVenueEncoding::Balancer {
            router: BALANCER_ROUTER,
            pool: BALANCER_POOL,
            permit2: Address::ZERO,
        };
        assert!(matches!(
            encode_route_plan_calls(&SwapBatchPlan {
                chain,
                holder: HOLDER,
                executor: HOLDER,
                token_in: bad_p2_leg.token_in,
                token_out: bad_p2_leg.token_out,
                total_amount_in: bad_p2_leg.amount_in,
                deadline,
                legs: &[bad_p2_leg],
                zero_reset_tokens: &zero_reset,
            })
            .err(),
            Some(SwapBatchError::InvalidVenueParams {
                venue: "balancer",
                ..
            })
        ));

        let over_u160 = MAX_PERMIT2_AMOUNT_U160.saturating_add(U256::from(1u64));
        let mut huge_leg = bal_leg;
        huge_leg.amount_in = over_u160;
        assert!(matches!(
            encode_route_plan_calls(&SwapBatchPlan {
                chain,
                holder: HOLDER,
                executor: HOLDER,
                token_in: huge_leg.token_in,
                token_out: huge_leg.token_out,
                total_amount_in: over_u160,
                deadline,
                legs: &[huge_leg],
                zero_reset_tokens: &zero_reset,
            })
            .err(),
            Some(SwapBatchError::InvalidAmount { .. })
        ));
        Ok(())
    }

    #[test]
    fn p1_erc4626_tags_output_floors_as_requiring_external_guard() -> Result<(), String> {
        let chain = Chain::Base;
        let zero_reset = BTreeSet::new();
        let deposit_leg = SwapBatchLeg {
            pool_address: WSTETH,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, WSTETH),
            amount_in: U256::from(1_000u64),
            min_amount_out: U256::from(920u64),
            venue: SwapVenueEncoding::Erc4626 { is_deposit: true },
        };
        let encoded = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: HOLDER,
            token_in: deposit_leg.token_in,
            token_out: deposit_leg.token_out,
            total_amount_in: deposit_leg.amount_in,
            deadline: 1_900_000_000,
            legs: &[deposit_leg],
            zero_reset_tokens: &zero_reset,
        })
        .map_err(|e| format!("ERC-4626 deposit encode failed: {e}"))?;
        assert!(encoded.requires_output_floor_guard());
        assert_eq!(
            encoded.output_floors(),
            &[SwapOutputFloor {
                recipient: HOLDER,
                token: AssetId::erc20(chain, WSTETH),
                min_amount_out: U256::from(920u64),
                requires_external_guard: true,
            }]
        );
        Ok(())
    }

    #[test]
    fn generalized_wire_abi_selectors_match_solidity_signatures() {
        assert_eq!(
            UNIV3_V1_EXACT_INPUT_SINGLE_SELECTOR,
            selector_of(
                "exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))"
            )
        );
        assert_eq!(
            AERO_METAROUTER_EXECUTE_SELECTOR,
            selector_of("execute(bytes,bytes[],uint256)")
        );
        assert_eq!(
            ALGEBRA_V3_EXACT_INPUT_SINGLE_SELECTOR,
            selector_of(
                "exactInputSingle((address,address,address,uint256,uint256,uint256,uint160))"
            )
        );
        assert_eq!(
            CURVE_V1_EXCHANGE_INT128_SELECTOR,
            selector_of("exchange(int128,int128,uint256,uint256)")
        );
        assert_eq!(
            CURVE_V2_EXCHANGE_UINT256_SELECTOR,
            selector_of("exchange(uint256,uint256,uint256,uint256)")
        );
        assert_eq!(
            CURVE_EXCHANGE_UNDERLYING_4ARG_SELECTOR,
            selector_of("exchange_underlying(int128,int128,uint256,uint256)")
        );
        assert_eq!(
            BALANCER_V2_VAULT_SWAP_SELECTOR,
            selector_of(
                "swap((bytes32,uint8,address,address,uint256,bytes),(address,bool,address,bool),uint256,uint256)"
            )
        );
        assert_eq!(
            LIQUIDITY_BOOK_SWAP_EXACT_TOKENS_SELECTOR,
            selector_of(
                "swapExactTokensForTokens(uint256,uint256,(uint256[],uint8[],address[]),address,uint256)"
            )
        );
        assert_eq!(
            MAVERICK_V2_EXACT_INPUT_SINGLE_SELECTOR,
            selector_of("exactInputSingle(address,address,bool,uint256,uint256)")
        );
        assert_eq!(
            FLUID_DEX_SWAP_IN_SELECTOR,
            selector_of("swapIn(bool,uint256,uint256,address)")
        );
        assert_eq!(
            AMBIENT_CROC_SWAP_SELECTOR,
            selector_of(
                "swap(address,address,uint256,bool,bool,uint128,uint16,uint128,uint128,uint8)"
            )
        );
        assert_eq!(
            EKUBO_CORE_SWAP_SELECTOR,
            selector_of(
                "swap((address,address,bytes32),bool,int128,uint96,uint256,int256,address)"
            )
        );
        assert_eq!(
            DODO_V2_PROXY_SWAP_SELECTOR,
            selector_of(
                "dodoSwapV2TokenToToken(address,address,uint256,uint256,address[],uint256,bool,uint256)"
            )
        );
        assert_eq!(
            WOOFI_ROUTER_SWAP_SELECTOR,
            selector_of("swap(address,address,uint256,uint256,address,address)")
        );
        assert_eq!(
            KYBER_DMM_SWAP_EXACT_TOKENS_SELECTOR,
            selector_of(
                "swapExactTokensForTokens(uint256,uint256,address[],address[],address,uint256)"
            )
        );
        assert_eq!(
            BANCOR_V3_TRADE_BY_SOURCE_SELECTOR,
            selector_of("tradeBySourceAmount(address,address,uint256,uint256,uint256,address)")
        );
        assert_eq!(
            CARBON_TRADE_BY_SOURCE_SELECTOR,
            selector_of("tradeBySourceAmount(address,address,(uint256,uint128)[],uint256,uint128)")
        );
        assert_eq!(
            COW_AMM_SWAP_EXACT_AMOUNT_IN_SELECTOR,
            selector_of("swapExactAmountIn(address,uint256,address,uint256,uint256)")
        );
        assert_eq!(
            CONVEX_BOOSTER_DEPOSIT_SELECTOR,
            selector_of("deposit(uint256,uint256,bool)")
        );
        assert_eq!(
            CONVEX_BOOSTER_WITHDRAW_SELECTOR,
            selector_of("withdraw(uint256,uint256)")
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies byte-for-byte Solidity ABI parity across UniV3 v1/02, AeroMetaRouter, AlgebraV3, CurveExchange (all kinds), and BalancerV2Vault"
    )]
    fn abi_byte_parity_univ3_v1_aero_metarouter_algebra_curve_balancer_v2() -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let deadline = 1_900_000_000u64;
        let router = address!("6666666666666666666666666666666666666666");
        let bal_v2_vault = address!("BA12222222228d8Ba445958a75a0704d566BF2C8");
        let bal_pool_id = B256::repeat_byte(0x42);

        // 1. UniV3 SwapRouter v1 (with deadline)
        let v3_v1_leg = SwapBatchLeg {
            pool_address: POOL_A,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            amount_in: U256::from(10_000u64),
            min_amount_out: U256::from(9_900u64),
            venue: SwapVenueEncoding::UniV3 {
                router,
                fee_ppm: 3_000,
                has_deadline: true,
            },
        };
        let call = encode_swap_leg_call(0, &v3_v1_leg, HOLDER, HOLDER, deadline)
            .map_err(|e| format!("encode UniV3 v1: {e}"))?;
        let raw = encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?;
        let expected = IUniV3SwapRouterV1::exactInputSingleCall {
            params: IUniV3SwapRouterV1::ExactInputSingleParams {
                tokenIn: WETH,
                tokenOut: USDC,
                fee: Uint::<24, 1>::from(3_000u32),
                recipient: HOLDER,
                deadline: U256::from(deadline),
                amountIn: v3_v1_leg.amount_in,
                amountOutMinimum: v3_v1_leg.min_amount_out,
                sqrtPriceLimitX96: Uint::<160, 3>::ZERO,
            },
        }
        .abi_encode();
        assert_eq!(raw, expected);

        // 2. AeroMetaRouter CL (`0x00`) and V2 (`0x08`)
        for (is_cl, expected_cmd) in [
            (true, AERO_METAROUTER_CMD_CL_SWAP_EXACT_IN),
            (false, AERO_METAROUTER_CMD_V2_SWAP_EXACT_IN),
        ] {
            let aero_meta_leg = SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(Chain::Base, USDC),
                token_out: AssetId::erc20(Chain::Base, WETH),
                amount_in: U256::from(100_000_000u64),
                min_amount_out: U256::from(1u64),
                venue: SwapVenueEncoding::AeroMetaRouter {
                    router,
                    pool: POOL_A,
                    is_cl,
                },
            };
            let call = encode_swap_leg_call(0, &aero_meta_leg, HOLDER, HOLDER, deadline)
                .map_err(|e| format!("encode AeroMetaRouter (is_cl={is_cl}): {e}"))?;
            let raw = encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?;
            let inner = SolAeroMetaSwapExactInParams {
                pools: vec![POOL_A],
                tokenIn: USDC,
                amountIn: SolAeroBalanceSpend {
                    mode: 0,
                    value: aero_meta_leg.amount_in,
                },
                payerIsUser: true,
                minAmountOut: aero_meta_leg.min_amount_out,
                recipient: HOLDER,
            }
            .abi_encode();
            let expected = executeCall {
                commands: AlloyBytes::from(vec![expected_cmd]),
                inputs: vec![AlloyBytes::from(inner.clone())],
                deadline: U256::from(deadline),
            }
            .abi_encode();
            assert_eq!(raw, expected);
            let decoded =
                executeCall::abi_decode(&raw).map_err(|e| format!("decode MetaRouter: {e}"))?;
            assert_eq!(decoded.commands.as_ref(), &[expected_cmd]);
            assert_eq!(
                decoded.inputs.first().map(AsRef::as_ref),
                Some(inner.as_slice())
            );
        }

        // 3. AlgebraV3 (no fee tier field)
        let alg_leg = SwapBatchLeg {
            pool_address: POOL_A,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            amount_in: U256::from(50_000u64),
            min_amount_out: U256::from(49_000u64),
            venue: SwapVenueEncoding::AlgebraV3 { router },
        };
        let call = encode_swap_leg_call(0, &alg_leg, HOLDER, HOLDER, deadline)
            .map_err(|e| format!("encode AlgebraV3: {e}"))?;
        let expected_alg = IAlgebraSwapRouter::exactInputSingleCall {
            params: IAlgebraSwapRouter::ExactInputSingleParams {
                tokenIn: WETH,
                tokenOut: USDC,
                recipient: HOLDER,
                deadline: U256::from(deadline),
                amountIn: alg_leg.amount_in,
                amountOutMinimum: alg_leg.min_amount_out,
                limitSqrtPrice: Uint::<160, 3>::ZERO,
            },
        }
        .abi_encode();
        assert_eq!(
            encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?,
            expected_alg
        );

        // 4. CurveExchange (all selector kinds)
        let curve_cases = [
            (
                CurveSelectorKind::V1Int128,
                ICurveV1Pool::exchangeCall {
                    i: 0,
                    j: 2,
                    dx: U256::from(12_000u64),
                    min_dy: U256::from(11_900u64),
                }
                .abi_encode(),
            ),
            (
                CurveSelectorKind::V2Uint256,
                ICurveCryptoV2Pool::exchangeCall {
                    i: U256::from(0u64),
                    j: U256::from(2u64),
                    dx: U256::from(12_000u64),
                    min_dy: U256::from(11_900u64),
                }
                .abi_encode(),
            ),
            (
                CurveSelectorKind::NgReceiver,
                exchangeCall {
                    i: 0,
                    j: 2,
                    _dx: U256::from(12_000u64),
                    _min_dy: U256::from(11_900u64),
                    _receiver: HOLDER,
                }
                .abi_encode(),
            ),
            (
                CurveSelectorKind::Underlying,
                ICurveMetaPool::exchange_underlyingCall {
                    i: 0,
                    j: 2,
                    _dx: U256::from(12_000u64),
                    _min_dy: U256::from(11_900u64),
                }
                .abi_encode(),
            ),
            (
                CurveSelectorKind::CryptoReceiver,
                ICurveCryptoNgPool::exchangeCall {
                    i: U256::ZERO,
                    j: U256::from(2u64),
                    dx: U256::from(12_000u64),
                    min_dy: U256::from(11_900u64),
                    receiver: HOLDER,
                }
                .abi_encode(),
            ),
        ];
        for (selector_kind, expected_bytes) in curve_cases {
            let leg = SwapBatchLeg {
                pool_address: CURVE_POOL,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(12_000u64),
                min_amount_out: U256::from(11_900u64),
                venue: SwapVenueEncoding::CurveExchange {
                    pool: CURVE_POOL,
                    selector_kind,
                    i: 0,
                    j: 2,
                },
            };
            let call = encode_swap_leg_call(0, &leg, HOLDER, HOLDER, deadline)
                .map_err(|e| format!("encode CurveExchange {selector_kind:?}: {e}"))?;
            assert_eq!(
                encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?,
                expected_bytes
            );
        }

        // 5. BalancerV2Vault (`SingleSwap` + `FundManagement`)
        let bal_v2_leg = SwapBatchLeg {
            pool_address: BALANCER_POOL,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            amount_in: U256::from(25_000u64),
            min_amount_out: U256::from(24_500u64),
            venue: SwapVenueEncoding::BalancerV2Vault {
                vault: bal_v2_vault,
                pool_id: bal_pool_id,
            },
        };
        let call = encode_swap_leg_call(0, &bal_v2_leg, HOLDER, PRIVATE_EXECUTOR, deadline)
            .map_err(|e| format!("encode BalancerV2Vault: {e}"))?;
        let expected_bal_v2 = IBalancerV2Vault::swapCall {
            singleSwap: IBalancerV2Vault::SingleSwap {
                poolId: bal_pool_id,
                kind: 0,
                assetIn: WETH,
                assetOut: USDC,
                amount: bal_v2_leg.amount_in,
                userData: AlloyBytes::new(),
            },
            funds: IBalancerV2Vault::FundManagement {
                sender: PRIVATE_EXECUTOR,
                fromInternalBalance: false,
                recipient: HOLDER,
                toInternalBalance: false,
            },
            limit: bal_v2_leg.min_amount_out,
            deadline: U256::from(deadline),
        }
        .abi_encode();
        assert_eq!(
            encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?,
            expected_bal_v2
        );
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies byte-for-byte Solidity ABI parity across LiquidityBook, MaverickV2, FluidDex, AmbientCroc, EkuboCore, DodoProxy, WooFiRouter, ShiftedDirect (all 5), and ConvexBooster"
    )]
    fn abi_byte_parity_bins_pmm_shifted_singleton_and_convex() -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let deadline = 1_900_000_000u64;
        let router = address!("7777777777777777777777777777777777777777");
        let booster = address!("F403C135812408BFbE8713b5A23a04b3D48AAE31");

        // 1. LiquidityBook v2.1 & v2.2
        let lb_leg = SwapBatchLeg {
            pool_address: POOL_A,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            amount_in: U256::from(8_000u64),
            min_amount_out: U256::from(7_900u64),
            venue: SwapVenueEncoding::LiquidityBook {
                router,
                bin_step: 15,
                version: 3, // V2_2
            },
        };
        let call = encode_swap_leg_call(0, &lb_leg, HOLDER, HOLDER, deadline)
            .map_err(|e| format!("encode LB: {e}"))?;
        let expected_lb = ILbRouter::swapExactTokensForTokensCall {
            amountIn: lb_leg.amount_in,
            amountOutMin: lb_leg.min_amount_out,
            path: ILbRouter::Path {
                pairBinSteps: vec![U256::from(15u64)],
                versions: vec![3],
                tokenPath: vec![WETH, USDC],
            },
            to: HOLDER,
            deadline: U256::from(deadline),
        }
        .abi_encode();
        assert_eq!(
            encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?,
            expected_lb
        );

        // 2. MaverickV2 (`USDC < WETH` => `tokenAIn = true` for USDC->WETH)
        let mav_leg = SwapBatchLeg {
            pool_address: POOL_A,
            token_in: AssetId::erc20(chain, USDC),
            token_out: AssetId::erc20(chain, WETH),
            amount_in: U256::from(4_000u64),
            min_amount_out: U256::from(3_900u64),
            venue: SwapVenueEncoding::MaverickV2 {
                router,
                pool: POOL_A,
            },
        };
        let call = encode_swap_leg_call(0, &mav_leg, HOLDER, HOLDER, deadline)
            .map_err(|e| format!("encode MaverickV2: {e}"))?;
        let expected_mav = IMaverickV2Router::exactInputSingleCall {
            recipient: HOLDER,
            pool: POOL_A,
            tokenAIn: true,
            amountIn: mav_leg.amount_in,
            amountOutMinimum: mav_leg.min_amount_out,
        }
        .abi_encode();
        assert_eq!(
            encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?,
            expected_mav
        );

        // 3. FluidDex (`WETH > USDC` => `swap0to1 = false` for WETH->USDC)
        let fluid_leg = SwapBatchLeg {
            pool_address: POOL_A,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            amount_in: U256::from(9_000u64),
            min_amount_out: U256::from(8_800u64),
            venue: SwapVenueEncoding::FluidDex { pool: POOL_A },
        };
        let call = encode_swap_leg_call(0, &fluid_leg, HOLDER, HOLDER, deadline)
            .map_err(|e| format!("encode FluidDex: {e}"))?;
        let expected_fluid = IFluidDexT1::swapInCall {
            swap0to1: false,
            amountIn: fluid_leg.amount_in,
            amountOutMin: fluid_leg.min_amount_out,
            to: HOLDER,
        }
        .abi_encode();
        assert_eq!(
            encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?,
            expected_fluid
        );

        // 4. AmbientCroc uses the native swap arguments through its deployed proxy path.
        let ambient_index = U256::from_limbs([420, 0, 1, 0]);
        for (token_in, token_out, is_buy, limit_price) in [
            (
                USDC,
                WETH,
                true,
                21_267_430_153_580_247_136_652_501_917_186_561_137,
            ),
            (WETH, USDC, false, 65_538),
        ] {
            let leg = SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, token_in),
                token_out: AssetId::erc20(chain, token_out),
                amount_in: U256::from(3_000u64),
                min_amount_out: U256::from(2_900u64),
                venue: SwapVenueEncoding::AmbientCroc {
                    dex: router,
                    pool_idx: ambient_index,
                },
            };
            let call = encode_swap_leg_call(0, &leg, HOLDER, HOLDER, deadline)
                .map_err(|e| format!("encode Ambient: {e}"))?;
            let hot_swap = IAmbientCrocDex::swapCall {
                base: USDC,
                quote: WETH,
                poolIdx: ambient_index,
                isBuy: is_buy,
                inBaseQty: is_buy,
                qty: 3_000,
                tip: 0,
                limitPrice: limit_price,
                minOut: 2_900,
                reserveFlags: 0,
            }
            .abi_encode();
            let (_, swap_args) = hot_swap
                .split_first_chunk::<4>()
                .ok_or_else(|| "Ambient swap ABI must include a selector".to_owned())?;
            let expected = IAmbientCrocDex::userCmdCall {
                callpath: 1,
                cmd: AlloyBytes::copy_from_slice(swap_args),
            }
            .abi_encode();
            assert_eq!(call.target, router);
            assert_eq!(
                encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?,
                expected
            );
        }

        // 5. Ekubo V2 Router uses a signed exact-input amount and a packed native pool key.
        for (token_in, token_out, is_token1) in [(USDC, WETH, false), (WETH, USDC, true)] {
            let leg = SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, token_in),
                token_out: AssetId::erc20(chain, token_out),
                amount_in: U256::from(6_000u64),
                min_amount_out: U256::from(5_900u64),
                venue: SwapVenueEncoding::EkuboCore {
                    router,
                    fee: 0x1234_5678_90ab_cdef,
                    tick_spacing: 256,
                    extension: address!("11223344556677889900aabbccddeeff00112233"),
                },
            };
            let call = encode_swap_leg_call(0, &leg, HOLDER, HOLDER, deadline)
                .map_err(|e| format!("encode Ekubo: {e}"))?;
            let expected = IEkuboRouter::swapCall {
                poolKey: IEkuboRouter::PoolKey {
                    token0: USDC,
                    token1: WETH,
                    config: alloy_primitives::b256!(
                        "11223344556677889900aabbccddeeff001122331234567890abcdef00000100"
                    ),
                },
                isToken1: is_token1,
                amount: 6_000,
                sqrtRatioLimit: Uint::<96, 2>::ZERO,
                skipAhead: U256::ZERO,
                calculatedAmountThreshold: alloy_primitives::I256::try_from(5_900i64)
                    .map_err(|e| e.to_string())?,
                recipient: HOLDER,
            }
            .abi_encode();
            assert_eq!(call.target, router);
            assert_eq!(
                encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?,
                expected
            );
        }

        // 6. DodoProxy (`WETH > USDC` => `directions = 1`)
        let dodo_leg = SwapBatchLeg {
            pool_address: POOL_A,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            amount_in: U256::from(7_000u64),
            min_amount_out: U256::from(6_800u64),
            venue: SwapVenueEncoding::DodoProxy {
                proxy: router,
                pool: POOL_A,
            },
        };
        let call = encode_swap_leg_call(0, &dodo_leg, HOLDER, HOLDER, deadline)
            .map_err(|e| format!("encode DodoProxy: {e}"))?;
        let expected_dodo = IDodoV2Proxy::dodoSwapV2TokenToTokenCall {
            fromToken: WETH,
            toToken: USDC,
            fromTokenAmount: dodo_leg.amount_in,
            minReturnAmount: dodo_leg.min_amount_out,
            dodoPairs: vec![POOL_A],
            directions: U256::from(1u64),
            isIncentive: false,
            deadLine: U256::from(deadline),
        }
        .abi_encode();
        assert_eq!(
            encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?,
            expected_dodo
        );

        // 7. WooFiRouter
        let woofi_leg = SwapBatchLeg {
            pool_address: POOL_A,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            amount_in: U256::from(5_500u64),
            min_amount_out: U256::from(5_400u64),
            venue: SwapVenueEncoding::WooFiRouter { router },
        };
        let call = encode_swap_leg_call(0, &woofi_leg, HOLDER, HOLDER, deadline)
            .map_err(|e| format!("encode WooFi: {e}"))?;
        let expected_woofi = IWooRouterV2::swapCall {
            fromToken: WETH,
            toToken: USDC,
            fromAmount: woofi_leg.amount_in,
            minToAmount: woofi_leg.min_amount_out,
            to: HOLDER,
            rebateTo: Address::ZERO,
        }
        .abi_encode();
        assert_eq!(
            encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?,
            expected_woofi
        );

        // 8. ShiftedDirect (all 5 wire kinds: SmarDex, KyberDmm, BancorV3, Carbon, CowAmm)
        let shifted_cases = [
            (
                ShiftedWireKind::SmarDex,
                swapExactTokensForTokens_0Call {
                    amountIn: U256::from(1_500u64),
                    amountOutMin: U256::from(1_450u64),
                    path: vec![WETH, USDC],
                    to: HOLDER,
                    deadline: U256::from(deadline),
                }
                .abi_encode(),
            ),
            (
                ShiftedWireKind::KyberDmm,
                IKyberDmmRouter::swapExactTokensForTokensCall {
                    amountIn: U256::from(1_500u64),
                    amountOutMin: U256::from(1_450u64),
                    poolsPath: vec![POOL_A],
                    path: vec![WETH, USDC],
                    to: HOLDER,
                    deadline: U256::from(deadline),
                }
                .abi_encode(),
            ),
            (
                ShiftedWireKind::BancorV3,
                IBancorV3Network::tradeBySourceAmountCall {
                    sourceToken: WETH,
                    targetToken: USDC,
                    sourceAmount: U256::from(1_500u64),
                    minReturnAmount: U256::from(1_450u64),
                    deadline: U256::from(deadline),
                    beneficiary: HOLDER,
                }
                .abi_encode(),
            ),
            (
                ShiftedWireKind::Carbon {
                    strategy_id: U256::from_limbs([7, 0, 9, 1]),
                },
                ICarbonController::tradeBySourceAmountCall {
                    sourceToken: WETH,
                    targetToken: USDC,
                    tradeActions: vec![ICarbonController::TradeAction {
                        strategyId: U256::from_limbs([7, 0, 9, 1]),
                        amount: 1_500u128,
                    }],
                    deadline: U256::from(deadline),
                    minReturn: 1_450u128,
                }
                .abi_encode(),
            ),
            (
                ShiftedWireKind::CowAmm,
                ICowAmmPool::swapExactAmountInCall {
                    tokenIn: WETH,
                    tokenAmountIn: U256::from(1_500u64),
                    tokenOut: USDC,
                    minAmountOut: U256::from(1_450u64),
                    maxPrice: U256::MAX,
                }
                .abi_encode(),
            ),
        ];
        for (wire_kind, expected_bytes) in shifted_cases {
            let leg = SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(1_500u64),
                min_amount_out: U256::from(1_450u64),
                venue: SwapVenueEncoding::ShiftedDirect { router, wire_kind },
            };
            let call = encode_swap_leg_call(0, &leg, HOLDER, HOLDER, deadline)
                .map_err(|e| format!("encode ShiftedDirect {wire_kind:?}: {e}"))?;
            assert_eq!(
                encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?,
                expected_bytes
            );
        }

        // 9. ConvexBooster deposit (exact approve + external guard) & withdraw (burn-from-caller)
        let zero_reset = BTreeSet::new();
        let cvx_deposit = SwapBatchLeg {
            pool_address: CURVE_POOL,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, WSTETH),
            amount_in: U256::from(2_000u64),
            min_amount_out: U256::from(2_000u64),
            venue: SwapVenueEncoding::ConvexBooster {
                booster,
                pid: 42,
                is_deposit: true,
            },
        };
        let enc_dep = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: HOLDER,
            token_in: cvx_deposit.token_in,
            token_out: cvx_deposit.token_out,
            total_amount_in: cvx_deposit.amount_in,
            deadline,
            legs: &[cvx_deposit],
            zero_reset_tokens: &zero_reset,
        })
        .map_err(|e| format!("Convex deposit: {e}"))?;
        let EncodedSwapBatch::DirectRawCall {
            calldata: dep_cd,
            approvals: dep_approvals,
            requires_output_floor_guard: dep_guard,
            ..
        } = enc_dep
        else {
            return Err("expected DirectRawCall for Convex deposit".to_owned());
        };
        assert_eq!(
            dep_cd,
            IConvexBooster::depositCall {
                pid: U256::from(42u64),
                amount: U256::from(2_000u64),
                stake: false,
            }
            .abi_encode()
        );
        assert_eq!(dep_approvals.len(), 1);
        assert_eq!(dep_approvals.first().map(|a| a.spender), Some(booster));
        assert!(dep_guard);

        let cvx_withdraw = SwapBatchLeg {
            pool_address: CURVE_POOL,
            token_in: AssetId::erc20(chain, WSTETH),
            token_out: AssetId::erc20(chain, WETH),
            amount_in: U256::from(2_000u64),
            min_amount_out: U256::from(2_000u64),
            venue: SwapVenueEncoding::ConvexBooster {
                booster,
                pid: 42,
                is_deposit: false,
            },
        };
        let enc_wd = encode_route_plan_calls(&SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: HOLDER,
            token_in: cvx_withdraw.token_in,
            token_out: cvx_withdraw.token_out,
            total_amount_in: cvx_withdraw.amount_in,
            deadline,
            legs: &[cvx_withdraw],
            zero_reset_tokens: &zero_reset,
        })
        .map_err(|e| format!("Convex withdraw: {e}"))?;
        let EncodedSwapBatch::DirectRawCall {
            calldata: wd_cd,
            approvals: wd_approvals,
            requires_output_floor_guard: wd_guard,
            ..
        } = enc_wd
        else {
            return Err("expected DirectRawCall for Convex withdraw".to_owned());
        };
        assert_eq!(
            wd_cd,
            IConvexBooster::withdrawCall {
                pid: U256::from(42u64),
                amount: U256::from(2_000u64),
            }
            .abi_encode()
        );
        assert_eq!(wd_approvals.len(), 0);
        assert!(wd_guard);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies Multicall3 FC-03 parity, private-executor recipient safety, and negative parameter bounds across all new wire families"
    )]
    fn generalized_wire_families_pass_fc03_and_enforce_recipient_and_param_guards()
    -> Result<(), String> {
        use hpm_domain::ExecutionTarget;

        use crate::multicall3::encode_static_calldata;
        use crate::spec::LoweringPolicy;

        let chain = Chain::EthereumMainnet;
        let deadline = 1_900_000_000u64;
        let policy = LoweringPolicy::default();
        let router = address!("8888888888888888888888888888888888888888");
        let booster = address!("F403C135812408BFbE8713b5A23a04b3D48AAE31");
        let bal_v2_vault = address!("BA12222222228d8Ba445958a75a0704d566BF2C8");

        let all_new_venues = [
            SwapVenueEncoding::UniV3 {
                router,
                fee_ppm: 500,
                has_deadline: true,
            },
            SwapVenueEncoding::AeroMetaRouter {
                router,
                pool: POOL_A,
                is_cl: true,
            },
            SwapVenueEncoding::AeroMetaRouter {
                router,
                pool: POOL_A,
                is_cl: false,
            },
            SwapVenueEncoding::AlgebraV3 { router },
            SwapVenueEncoding::CurveExchange {
                pool: CURVE_POOL,
                selector_kind: CurveSelectorKind::V1Int128,
                i: 0,
                j: 1,
            },
            SwapVenueEncoding::CurveExchange {
                pool: CURVE_POOL,
                selector_kind: CurveSelectorKind::V2Uint256,
                i: 0,
                j: 1,
            },
            SwapVenueEncoding::CurveExchange {
                pool: CURVE_POOL,
                selector_kind: CurveSelectorKind::NgReceiver,
                i: 0,
                j: 1,
            },
            SwapVenueEncoding::CurveExchange {
                pool: CURVE_POOL,
                selector_kind: CurveSelectorKind::Underlying,
                i: 0,
                j: 1,
            },
            SwapVenueEncoding::BalancerV2Vault {
                vault: bal_v2_vault,
                pool_id: B256::repeat_byte(0x11),
            },
            SwapVenueEncoding::LiquidityBook {
                router,
                bin_step: 20,
                version: 2,
            },
            SwapVenueEncoding::MaverickV2 {
                router,
                pool: POOL_A,
            },
            SwapVenueEncoding::FluidDex { pool: POOL_A },
            SwapVenueEncoding::AmbientCroc {
                dex: router,
                pool_idx: U256::from(420u64),
            },
            SwapVenueEncoding::EkuboCore {
                router,
                fee: 0x1234_5678_90ab_cdef,
                tick_spacing: 256,
                extension: POOL_A,
            },
            SwapVenueEncoding::DodoProxy {
                proxy: router,
                pool: POOL_A,
            },
            SwapVenueEncoding::WooFiRouter { router },
            SwapVenueEncoding::ShiftedDirect {
                router,
                wire_kind: ShiftedWireKind::SmarDex,
            },
            SwapVenueEncoding::ShiftedDirect {
                router,
                wire_kind: ShiftedWireKind::KyberDmm,
            },
            SwapVenueEncoding::ShiftedDirect {
                router,
                wire_kind: ShiftedWireKind::BancorV3,
            },
            SwapVenueEncoding::ShiftedDirect {
                router,
                wire_kind: ShiftedWireKind::Carbon {
                    strategy_id: U256::from_limbs([7, 0, 9, 1]),
                },
            },
            SwapVenueEncoding::ShiftedDirect {
                router,
                wire_kind: ShiftedWireKind::CowAmm,
            },
            SwapVenueEncoding::ConvexBooster {
                booster,
                pid: 7,
                is_deposit: true,
            },
            SwapVenueEncoding::ConvexBooster {
                booster,
                pid: 7,
                is_deposit: false,
            },
        ];

        for (idx, venue) in all_new_venues.into_iter().enumerate() {
            let leg = SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(950u64),
                venue,
            };
            let call = encode_swap_leg_call(idx, &leg, HOLDER, HOLDER, deadline)
                .map_err(|e| format!("new venue #{idx} ({venue:?}) encode failed: {e}"))?;
            let direct = encode_lowering_call_calldata(&call).map_err(|e| e.to_string())?;
            let (mc3_bytes, sel) =
                encode_static_calldata(idx, &call, ExecutionTarget::Multicall3, &policy)
                    .map_err(|e| format!("new venue #{idx} ({venue:?}) FC-03 failed: {e}"))?;
            assert_eq!(sel, call.selector);
            assert_eq!(mc3_bytes.as_ref(), direct.as_slice());

            // Verify private-executor terminal recipient safety matches `supports_explicit_recipient`!
            let zero_reset = BTreeSet::new();
            let batch_res = encode_route_plan_calls(&SwapBatchPlan {
                chain,
                holder: HOLDER,
                executor: PRIVATE_EXECUTOR,
                token_in: leg.token_in,
                token_out: leg.token_out,
                total_amount_in: leg.amount_in,
                deadline,
                legs: &[leg],
                zero_reset_tokens: &zero_reset,
            });
            let batch = batch_res.map_err(|e| format!("private executor {venue:?}: {e}"))?;
            if !venue.supports_explicit_recipient() {
                assert!(batch.requires_output_floor_guard());
                assert_eq!(
                    batch
                        .intermediate_checks()
                        .first()
                        .map(|check| check.recipient),
                    Some(PRIVATE_EXECUTOR)
                );
                let calls = batch.into_calls();
                assert_eq!(
                    calls.last(),
                    Some(&build_erc20_transfer_call(USDC, HOLDER, leg.min_amount_out))
                );
            }
        }

        // Negative parameter validation checks
        let invalid_venues = [
            SwapVenueEncoding::BalancerV2Vault {
                vault: bal_v2_vault,
                pool_id: B256::ZERO,
            },
            SwapVenueEncoding::LiquidityBook {
                router,
                bin_step: 0,
                version: 2,
            },
            SwapVenueEncoding::LiquidityBook {
                router,
                bin_step: 15,
                version: 4,
            },
            SwapVenueEncoding::AmbientCroc {
                dex: router,
                pool_idx: U256::ZERO,
            },
            SwapVenueEncoding::FluidDex {
                pool: Address::ZERO,
            },
            SwapVenueEncoding::ConvexBooster {
                booster: Address::ZERO,
                pid: 1,
                is_deposit: true,
            },
        ];
        for venue in invalid_venues {
            let leg = SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(950u64),
                venue,
            };
            assert!(
                matches!(
                    encode_swap_leg_call(0, &leg, HOLDER, HOLDER, deadline),
                    Err(SwapBatchError::InvalidVenueParams { .. })
                ),
                "invalid venue params {venue:?} must fail closed"
            );
        }

        // uint128 overflow checks for AmbientCroc, EkuboCore, and Carbon
        let huge = U256::from(u128::MAX).saturating_add(U256::from(1u64));
        for venue in [
            SwapVenueEncoding::AmbientCroc {
                dex: router,
                pool_idx: U256::from(420u64),
            },
            SwapVenueEncoding::EkuboCore {
                router,
                fee: 0x1234_5678_90ab_cdef,
                tick_spacing: 256,
                extension: POOL_A,
            },
            SwapVenueEncoding::ShiftedDirect {
                router,
                wire_kind: ShiftedWireKind::Carbon {
                    strategy_id: U256::from_limbs([7, 0, 9, 1]),
                },
            },
        ] {
            let leg = SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, WETH),
                token_out: AssetId::erc20(chain, USDC),
                amount_in: huge,
                min_amount_out: U256::from(1u64),
                venue,
            };
            assert!(
                matches!(
                    encode_swap_leg_call(0, &leg, HOLDER, HOLDER, deadline),
                    Err(SwapBatchError::InvalidAmount { .. })
                ),
                "u128 overflow on {venue:?} must fail closed"
            );
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively verifies supports_runtime_piped_amount across every SwapVenueEncoding variant"
    )]
    #[test]
    fn supports_runtime_piped_amount_exhaustive_parity_with_encoder() -> Result<(), String> {
        use hpm_pool_state::{AddressBytes, B256Bytes};

        let chain = Chain::Base;
        let deadline = 1_900_000_000u64;
        let router = address!("8888888888888888888888888888888888888888");
        let booster = address!("F403C135812408BFbE8713b5A23a04b3D48AAE31");
        let bal_v2_vault = address!("BA12222222228d8Ba445958a75a0704d566BF2C8");
        let pool_mgr = address!("a0FfB9c1CE1Fe56963B0321B32E7A0302114058b");
        let guard = Address::repeat_byte(0x9a);
        let math = Address::repeat_byte(0x9b);
        let token_root = address!("00000000000000000000000000000000000000a1");
        let token_mid = USDC;
        let token_end = WETH;
        let (c0, c1) = (token_mid.min(token_end), token_mid.max(token_end));
        let inf_key = PancakeInfinityPoolKey {
            currency0: AddressBytes(c0.0.0),
            currency1: AddressBytes(c1.0.0),
            hooks: AddressBytes(Address::ZERO.0.0),
            pool_manager: AddressBytes(pool_mgr.0.0),
            fee: 500,
            parameters: B256Bytes([0x12; 32]),
        };

        // Compile-time guard: fails to compile if a new SwapVenueEncoding variant is added without
        // covering it in the exhaustive parity list below.
        let assert_exhaustive = |v: SwapVenueEncoding| match v {
            SwapVenueEncoding::UniV2 { .. }
            | SwapVenueEncoding::AeroV2 { .. }
            | SwapVenueEncoding::UniV3 { .. }
            | SwapVenueEncoding::AeroCl { .. }
            | SwapVenueEncoding::CurveNg { .. }
            | SwapVenueEncoding::Erc4626 { .. }
            | SwapVenueEncoding::Pendle { .. }
            | SwapVenueEncoding::Balancer { .. }
            | SwapVenueEncoding::UniV4 { .. }
            | SwapVenueEncoding::PancakeInfinityCl { .. }
            | SwapVenueEncoding::PancakeInfinityBin { .. }
            | SwapVenueEncoding::AeroMetaRouter { .. }
            | SwapVenueEncoding::AlgebraV3 { .. }
            | SwapVenueEncoding::CurveExchange { .. }
            | SwapVenueEncoding::BalancerV2Vault { .. }
            | SwapVenueEncoding::LiquidityBook { .. }
            | SwapVenueEncoding::MaverickV2 { .. }
            | SwapVenueEncoding::FluidDex { .. }
            | SwapVenueEncoding::AmbientCroc { .. }
            | SwapVenueEncoding::EkuboCore { .. }
            | SwapVenueEncoding::DodoProxy { .. }
            | SwapVenueEncoding::DodoProxyWithFunding { .. }
            | SwapVenueEncoding::WooFiRouter { .. }
            | SwapVenueEncoding::ShiftedDirect { .. }
            | SwapVenueEncoding::ConvexBooster { .. }
            | SwapVenueEncoding::ConvexSidechainBooster { .. }
            | SwapVenueEncoding::ConvexCrvDepositor { .. }
            | SwapVenueEncoding::CurveLiquidity { .. }
            | SwapVenueEncoding::CamelotV2 { .. }
            | SwapVenueEncoding::MaverickV1 { .. }
            | SwapVenueEncoding::KyberElastic { .. }
            | SwapVenueEncoding::LiquidityBookV20 { .. } => {}
        };

        let all_venues = [
            SwapVenueEncoding::UniV2 { router },
            SwapVenueEncoding::AeroV2 {
                router,
                factory: AERO_V2_FACTORY,
                stable: false,
            },
            SwapVenueEncoding::AeroV2 {
                router,
                factory: AERO_V2_FACTORY,
                stable: true,
            },
            SwapVenueEncoding::UniV3 {
                router,
                fee_ppm: 500,
                has_deadline: false,
            },
            SwapVenueEncoding::UniV3 {
                router,
                fee_ppm: 3_000,
                has_deadline: true,
            },
            SwapVenueEncoding::AeroCl {
                router,
                tick_spacing: 10,
            },
            SwapVenueEncoding::CurveNg { i: 0, j: 1 },
            SwapVenueEncoding::Erc4626 { is_deposit: true },
            SwapVenueEncoding::Erc4626 { is_deposit: false },
            SwapVenueEncoding::Pendle {
                router: PENDLE_ROUTER,
                market: PENDLE_MARKET,
                sy_to_pt: true,
            },
            SwapVenueEncoding::Pendle {
                router: PENDLE_ROUTER,
                market: PENDLE_MARKET,
                sy_to_pt: false,
            },
            SwapVenueEncoding::Balancer {
                router: BALANCER_ROUTER,
                pool: BALANCER_POOL,
                permit2: CANONICAL_PERMIT2_ADDRESS,
            },
            SwapVenueEncoding::UniV4 {
                universal_router: UNIV4_ROUTER,
                currency0: c0,
                currency1: c1,
                fee_ppm: 500,
                tick_spacing: 10,
                hooks: Address::ZERO,
            },
            SwapVenueEncoding::PancakeInfinityCl {
                universal_router: UNIV4_ROUTER,
                permit2: CANONICAL_PERMIT2_ADDRESS,
                pool_key: inf_key,
            },
            SwapVenueEncoding::PancakeInfinityBin {
                universal_router: UNIV4_ROUTER,
                permit2: CANONICAL_PERMIT2_ADDRESS,
                pool_key: inf_key,
            },
            SwapVenueEncoding::AeroMetaRouter {
                router,
                pool: POOL_A,
                is_cl: true,
            },
            SwapVenueEncoding::AeroMetaRouter {
                router,
                pool: POOL_A,
                is_cl: false,
            },
            SwapVenueEncoding::AlgebraV3 { router },
            SwapVenueEncoding::CurveExchange {
                pool: CURVE_POOL,
                selector_kind: CurveSelectorKind::V1Int128,
                i: 0,
                j: 1,
            },
            SwapVenueEncoding::CurveExchange {
                pool: CURVE_POOL,
                selector_kind: CurveSelectorKind::V2Uint256,
                i: 0,
                j: 1,
            },
            SwapVenueEncoding::CurveExchange {
                pool: CURVE_POOL,
                selector_kind: CurveSelectorKind::NgReceiver,
                i: 0,
                j: 1,
            },
            SwapVenueEncoding::CurveExchange {
                pool: CURVE_POOL,
                selector_kind: CurveSelectorKind::Underlying,
                i: 0,
                j: 1,
            },
            SwapVenueEncoding::CurveExchange {
                pool: CURVE_POOL,
                selector_kind: CurveSelectorKind::CryptoReceiver,
                i: 0,
                j: 1,
            },
            SwapVenueEncoding::BalancerV2Vault {
                vault: bal_v2_vault,
                pool_id: B256::repeat_byte(0x22),
            },
            SwapVenueEncoding::LiquidityBook {
                router,
                bin_step: 20,
                version: 2,
            },
            SwapVenueEncoding::MaverickV2 {
                router,
                pool: POOL_A,
            },
            SwapVenueEncoding::FluidDex { pool: POOL_A },
            SwapVenueEncoding::AmbientCroc {
                dex: router,
                pool_idx: U256::from(420u64),
            },
            SwapVenueEncoding::EkuboCore {
                router,
                fee: 100,
                tick_spacing: 60,
                extension: Address::ZERO,
            },
            SwapVenueEncoding::DodoProxy {
                proxy: router,
                pool: POOL_A,
            },
            SwapVenueEncoding::DodoProxyWithFunding {
                proxy: router,
                pool: POOL_A,
                approval_spender: POOL_B,
                sell_base: true,
            },
            SwapVenueEncoding::DodoProxyWithFunding {
                proxy: router,
                pool: POOL_A,
                approval_spender: POOL_B,
                sell_base: false,
            },
            SwapVenueEncoding::WooFiRouter { router },
            SwapVenueEncoding::ShiftedDirect {
                router,
                wire_kind: ShiftedWireKind::SmarDex,
            },
            SwapVenueEncoding::ShiftedDirect {
                router,
                wire_kind: ShiftedWireKind::KyberDmm,
            },
            SwapVenueEncoding::ShiftedDirect {
                router,
                wire_kind: ShiftedWireKind::BancorV3,
            },
            SwapVenueEncoding::ShiftedDirect {
                router,
                wire_kind: ShiftedWireKind::Carbon {
                    strategy_id: U256::from(9u64),
                },
            },
            SwapVenueEncoding::ShiftedDirect {
                router,
                wire_kind: ShiftedWireKind::CowAmm,
            },
            SwapVenueEncoding::ConvexBooster {
                booster,
                pid: 7,
                is_deposit: true,
            },
            SwapVenueEncoding::ConvexBooster {
                booster,
                pid: 7,
                is_deposit: false,
            },
            SwapVenueEncoding::ConvexSidechainBooster {
                booster,
                reward_pool: token_end,
                pid: 5,
                is_deposit: true,
            },
            SwapVenueEncoding::ConvexSidechainBooster {
                booster,
                reward_pool: token_mid,
                pid: 5,
                is_deposit: false,
            },
            SwapVenueEncoding::ConvexCrvDepositor {
                depositor: router,
                lock: false,
            },
            SwapVenueEncoding::ConvexCrvDepositor {
                depositor: router,
                lock: true,
            },
            SwapVenueEncoding::CurveLiquidity {
                pool: CURVE_POOL,
                abi: CurveLiquidityAbi::StableNg,
                coin_index: 0,
                coin_count: 3,
                is_deposit: true,
            },
            SwapVenueEncoding::CurveLiquidity {
                pool: CURVE_POOL,
                abi: CurveLiquidityAbi::StableNg,
                coin_index: 0,
                coin_count: 3,
                is_deposit: false,
            },
            SwapVenueEncoding::CurveLiquidity {
                pool: CURVE_POOL,
                abi: CurveLiquidityAbi::StableLegacy { fixed_coins: 3 },
                coin_index: 1,
                coin_count: 3,
                is_deposit: true,
            },
            SwapVenueEncoding::CurveLiquidity {
                pool: CURVE_POOL,
                abi: CurveLiquidityAbi::StableLegacy { fixed_coins: 3 },
                coin_index: 1,
                coin_count: 3,
                is_deposit: false,
            },
            SwapVenueEncoding::CurveLiquidity {
                pool: CURVE_POOL,
                abi: CurveLiquidityAbi::CryptoLegacy,
                coin_index: 0,
                coin_count: 2,
                is_deposit: true,
            },
            SwapVenueEncoding::CurveLiquidity {
                pool: CURVE_POOL,
                abi: CurveLiquidityAbi::CryptoLegacy,
                coin_index: 0,
                coin_count: 2,
                is_deposit: false,
            },
            SwapVenueEncoding::CurveLiquidity {
                pool: CURVE_POOL,
                abi: CurveLiquidityAbi::CryptoNg,
                coin_index: 0,
                coin_count: 2,
                is_deposit: true,
            },
            SwapVenueEncoding::CurveLiquidity {
                pool: CURVE_POOL,
                abi: CurveLiquidityAbi::CryptoNg,
                coin_index: 0,
                coin_count: 2,
                is_deposit: false,
            },
            SwapVenueEncoding::CurveLiquidity {
                pool: CURVE_POOL,
                abi: CurveLiquidityAbi::TricryptoNgWeth,
                coin_index: 2,
                coin_count: 3,
                is_deposit: true,
            },
            SwapVenueEncoding::CurveLiquidity {
                pool: CURVE_POOL,
                abi: CurveLiquidityAbi::TricryptoNgWeth,
                coin_index: 2,
                coin_count: 3,
                is_deposit: false,
            },
            SwapVenueEncoding::CamelotV2 {
                router,
                referrer: Address::ZERO,
            },
            SwapVenueEncoding::MaverickV1 {
                router,
                pool: POOL_A,
                sqrt_price_limit_d18: U256::ZERO,
            },
            SwapVenueEncoding::KyberElastic {
                router,
                fee: 50,
                limit_sqrt_p: U256::ZERO,
            },
            SwapVenueEncoding::LiquidityBookV20 {
                router,
                bin_step: 20,
            },
        ];

        let zero_reset = BTreeSet::new();
        let config = SwapVmConfig {
            guard,
            delta_math: Some(math),
        };

        for venue in all_venues {
            assert_exhaustive(venue);
            let consumer_leg = SwapBatchLeg {
                pool_address: POOL_A,
                token_in: AssetId::erc20(chain, token_mid),
                token_out: AssetId::erc20(chain, token_end),
                amount_in: U256::from(950u64),
                min_amount_out: U256::from(900u64),
                venue,
            };
            let call = encode_swap_leg_call(1, &consumer_leg, HOLDER, HOLDER, deadline)
                .map_err(|e| format!("encode {venue:?}: {e}"))?;
            let bounded_amount_count = call
                .args
                .iter()
                .filter(|arg| {
                    matches!(
                        arg,
                        CallArg::StaticWord {
                            role: CallArgRole::BoundedAmount,
                            ..
                        }
                    )
                })
                .count();
            let is_narrow_amount_venue = matches!(
                venue,
                SwapVenueEncoding::AmbientCroc { .. }
                    | SwapVenueEncoding::EkuboCore { .. }
                    | SwapVenueEncoding::ShiftedDirect {
                        wire_kind: ShiftedWireKind::Carbon { .. },
                        ..
                    }
            );
            let expected = matches!(
                venue.funding_mode(),
                LegFundingMode::ApproveSpender | LegFundingMode::BurnFromCaller
            ) && !is_narrow_amount_venue
                && bounded_amount_count == 1;
            assert_eq!(
                venue.supports_runtime_piped_amount(),
                expected,
                "supports_runtime_piped_amount mismatch for {venue:?}"
            );

            // End-to-end check: placing `venue` as consumer after a UniV3 producer pipes iff true.
            let producer_leg = SwapBatchLeg {
                pool_address: POOL_B,
                token_in: AssetId::erc20(chain, token_root),
                token_out: AssetId::erc20(chain, token_mid),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(950u64),
                venue: SwapVenueEncoding::UniV3 {
                    router: UNIV3_ROUTER,
                    fee_ppm: 500,
                    has_deadline: false,
                },
            };
            let legs = [producer_leg, consumer_leg];
            let plan = SwapBatchPlan {
                chain,
                holder: HOLDER,
                executor: HOLDER,
                token_in: producer_leg.token_in,
                token_out: consumer_leg.token_out,
                total_amount_in: producer_leg.amount_in,
                deadline,
                legs: &legs,
                zero_reset_tokens: &zero_reset,
            };
            let prog = prepare_vm_swap_batch(&plan, config)
                .map_err(|e| format!("prepare_vm {venue:?}: {e}"))?;
            let consumer_call = prog
                .calls
                .iter()
                .find(|c| c.target == call.target && c.selector == call.selector)
                .ok_or_else(|| format!("missing encoded consumer call for {venue:?}"))?;
            let has_runtime_amount = consumer_call.args.iter().any(|arg| {
                matches!(
                    arg,
                    CallArg::RuntimeReturn {
                        role: CallArgRole::BoundedAmount,
                        ..
                    }
                )
            });
            assert_eq!(
                has_runtime_amount, expected,
                "prepare_vm_swap_batch runtime piping mismatch for {venue:?}"
            );
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies Pendle empty vs non-empty LimitOrderData and UniV4 negative tick ABI parity"
    )]
    #[test]
    fn pendle_empty_vs_non_empty_limit_order_and_univ4_negative_tick_abi_parity()
    -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let deadline = 1_900_000_000u64;

        // 1. Static 256-byte Pendle empty LimitOrderData tail matches `alloy_sol_types` byte-for-byte.
        let empty_limit = SolPendleLimitOrderData {
            limitRouter: Address::ZERO,
            epsSkipMarket: U256::ZERO,
            normalFills: Vec::new(),
            flashFills: Vec::new(),
            optData: AlloyBytes::new(),
        };
        let encoded_empty_tuple = empty_limit.abi_encode();
        let expected_empty_tail = encoded_empty_tuple
            .get(32..)
            .ok_or_else(|| "empty Pendle tuple missing outer offset".to_owned())?;
        let static_tail = encode_empty_pendle_limit_order_tail();
        assert_eq!(static_tail.len(), 256);
        assert_eq!(static_tail.as_ref(), expected_empty_tail);

        let pendle_leg = SwapBatchLeg {
            pool_address: PENDLE_MARKET,
            token_in: AssetId::erc20(chain, WETH),
            token_out: AssetId::erc20(chain, USDC),
            amount_in: U256::from(5_000u64),
            min_amount_out: U256::from(4_900u64),
            venue: SwapVenueEncoding::Pendle {
                router: PENDLE_ROUTER,
                market: PENDLE_MARKET,
                sy_to_pt: false,
            },
        };
        let call_empty = encode_swap_leg_call(0, &pendle_leg, HOLDER, HOLDER, deadline)
            .map_err(|e| format!("encode Pendle PT->SY: {e}"))?;
        let calldata_empty =
            encode_lowering_call_calldata(&call_empty).map_err(|e| e.to_string())?;
        let sol_empty = swapExactPtForSyCall {
            receiver: HOLDER,
            market: PENDLE_MARKET,
            exactPtIn: pendle_leg.amount_in,
            minSyOut: pendle_leg.min_amount_out,
            limit: empty_limit,
        }
        .abi_encode();
        assert_eq!(calldata_empty, sol_empty);

        // 2. Compare against a populated non-empty `SolPendleLimitOrderData`: identical 4B selector
        //    and 5-word head (limit offset = 0xa0), strictly larger tail, and both round-trip via
        //    `abi_decode_validate`.
        let non_empty_limit = SolPendleLimitOrderData {
            limitRouter: address!("1234567890123456789012345678901234567890"),
            epsSkipMarket: U256::from(10_000u64),
            normalFills: vec![SolPendleFillOrderParams {
                order: SolPendleOrder {
                    salt: U256::from(1u64),
                    expiry: U256::from(deadline),
                    nonce: U256::from(2u64),
                    orderType: 1,
                    token: WETH,
                    yt: USDC,
                    maker: HOLDER,
                    receiver: HOLDER,
                    makingAmount: U256::from(500u64),
                    lnImpliedRate: U256::from(50_000u64),
                    failSafeRate: U256::from(10_000u64),
                    permit: AlloyBytes::from_static(&[0xaa, 0xbb]),
                },
                signature: AlloyBytes::from_static(&[0xcc; 65]),
                makingAmount: U256::from(500u64),
            }],
            flashFills: Vec::new(),
            optData: AlloyBytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
        };
        let sol_non_empty = swapExactPtForSyCall {
            receiver: HOLDER,
            market: PENDLE_MARKET,
            exactPtIn: pendle_leg.amount_in,
            minSyOut: pendle_leg.min_amount_out,
            limit: non_empty_limit,
        }
        .abi_encode();
        assert_eq!(calldata_empty.get(..164), sol_non_empty.get(..164));
        assert!(sol_non_empty.len() > calldata_empty.len());
        let decoded_empty = swapExactPtForSyCall::abi_decode_validate(&calldata_empty)
            .map_err(|e| format!("decode empty Pendle call: {e}"))?;
        let decoded_non_empty = swapExactPtForSyCall::abi_decode_validate(&sol_non_empty)
            .map_err(|e| format!("decode non-empty Pendle call: {e}"))?;
        assert_eq!(decoded_empty.limit.normalFills.len(), 0);
        assert_eq!(decoded_empty.limit.flashFills.len(), 0);
        assert_eq!(decoded_empty.limit.optData.len(), 0);
        assert_eq!(decoded_non_empty.limit.normalFills.len(), 1);
        assert_eq!(
            decoded_non_empty.limit.optData.as_ref(),
            &[0xde, 0xad, 0xbe, 0xef]
        );

        // 3. UniV4 single-buffer ABI parity including negative `int24` tick_spacing.
        let (c0, c1) = (USDC.min(WETH), USDC.max(WETH));
        let v4_leg = SwapBatchLeg {
            pool_address: POOL_A,
            token_in: AssetId::erc20(chain, c1),
            token_out: AssetId::erc20(chain, c0),
            amount_in: U256::from(123_456u64),
            min_amount_out: U256::from(120_000u64),
            venue: SwapVenueEncoding::UniV4 {
                universal_router: UNIV4_ROUTER,
                currency0: c0,
                currency1: c1,
                fee_ppm: 3_000,
                tick_spacing: -60,
                hooks: POOL_B,
            },
        };
        let v4_call = encode_swap_leg_call(0, &v4_leg, HOLDER, HOLDER, deadline)
            .map_err(|e| format!("encode UniV4 negative tick: {e}"))?;
        let v4_cd = encode_lowering_call_calldata(&v4_call).map_err(|e| e.to_string())?;
        let expected_v4_swap = (
            (
                c0,
                c1,
                Uint::<24, 1>::from(3_000u32),
                alloy_primitives::Signed::<24, 1>::try_from(-60i32).map_err(|e| e.to_string())?,
                POOL_B,
            ),
            false,
            123_456u128,
            120_000u128,
            AlloyBytes::new(),
        )
            .abi_encode();
        let expected_v4 = executeCall {
            commands: AlloyBytes::from_static(&[UNIV4_CMD_V4_SWAP]),
            inputs: vec![AlloyBytes::from(
                (
                    AlloyBytes::from_static(&[
                        UNIV4_ACTION_SWAP_EXACT_IN_SINGLE,
                        UNIV4_ACTION_SETTLE,
                        UNIV4_ACTION_TAKE,
                    ]),
                    vec![
                        AlloyBytes::from(expected_v4_swap),
                        AlloyBytes::from((c1, U256::ZERO, true).abi_encode_params()),
                        AlloyBytes::from((c0, HOLDER, U256::ZERO).abi_encode_params()),
                    ],
                )
                    .abi_encode_params(),
            )],
            deadline: U256::from(deadline),
        }
        .abi_encode();
        assert_eq!(v4_cd, expected_v4);
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies approval coalescing, sorting, and single emission for both <=16 and >16 unique pairs"
    )]
    #[test]
    fn repeated_token_spender_approvals_below_and_above_16_unique_pairs() -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let deadline = 1_900_000_000u64;
        let addr_of = |seed: u32| {
            let mut b = [0u8; 20];
            if let Some(first) = b.first_mut() {
                *first = 0x20;
            }
            if let Some(tail) = b.get_mut(16..20) {
                tail.copy_from_slice(&seed.to_be_bytes());
            }
            Address::from(b)
        };

        for (unique_pairs, use_permit2) in [(6usize, false), (24usize, false), (20usize, true)] {
            let root = addr_of(1);
            let term = addr_of(9_999);
            let mut zero_reset = BTreeSet::new();
            zero_reset.insert((chain, root));

            // Repeat every unique (token, spender) pair twice in reverse router order to test
            // exact-sum coalescing, deterministic ascending sort, and single emission across both
            // inline SmallVec<[bool; 16]> and heap-spilled >16 paths.
            let mut legs = Vec::with_capacity(unique_pairs.saturating_mul(2));
            let mut total_in = U256::ZERO;
            for pass in 0u64..2 {
                for idx in (0..unique_pairs).rev() {
                    let seed = u32::try_from(idx.saturating_add(100))
                        .map_err(|_| "seed overflow".to_owned())?;
                    let router = addr_of(seed);
                    let amt = U256::from(100u64.saturating_add(pass.saturating_mul(50)));
                    total_in = total_in.saturating_add(amt);
                    let venue = if use_permit2 {
                        SwapVenueEncoding::Balancer {
                            router,
                            pool: addr_of(seed.saturating_add(5_000)),
                            permit2: CANONICAL_PERMIT2_ADDRESS,
                        }
                    } else {
                        SwapVenueEncoding::UniV2 { router }
                    };
                    legs.push(SwapBatchLeg {
                        pool_address: addr_of(seed.saturating_add(2_000)),
                        token_in: AssetId::erc20(chain, root),
                        token_out: AssetId::erc20(chain, term),
                        amount_in: amt,
                        min_amount_out: U256::from(90u64),
                        venue,
                    });
                }
            }

            let plan = SwapBatchPlan {
                chain,
                holder: HOLDER,
                executor: PRIVATE_EXECUTOR,
                token_in: AssetId::erc20(chain, root),
                token_out: AssetId::erc20(chain, term),
                total_amount_in: total_in,
                deadline,
                legs: &legs,
                zero_reset_tokens: &zero_reset,
            };

            let encoded = encode_route_plan_calls(&plan)
                .map_err(|e| format!("encode ({unique_pairs}, permit2={use_permit2}): {e}"))?;
            let EncodedSwapBatch::PrivateExecutorBatch {
                calls,
                approvals,
                permit2_approvals,
                ..
            } = encoded
            else {
                return Err("expected PrivateExecutorBatch".to_owned());
            };

            // Strictly sorted ascending by key
            assert!(
                approvals.windows(2).all(|w| match (w.first(), w.get(1)) {
                    (Some(a), Some(b)) => (a.token, a.spender) < (b.token, b.spender),
                    _ => true,
                }),
                "ERC-20 approvals must be strictly sorted ascending"
            );
            assert!(
                permit2_approvals
                    .windows(2)
                    .all(|w| match (w.first(), w.get(1)) {
                        (Some(a), Some(b)) => {
                            (a.token, a.permit2, a.spender) < (b.token, b.permit2, b.spender)
                        }
                        _ => true,
                    }),
                "Permit2 approvals must be strictly sorted ascending"
            );

            let erc20_approve_calls = calls
                .iter()
                .filter(|c| c.selector == Some(ERC20_APPROVE_SELECTOR))
                .count();
            let permit2_approve_calls = calls
                .iter()
                .filter(|c| c.selector == Some(PERMIT2_APPROVE_SELECTOR))
                .count();

            if use_permit2 {
                // Single coalesced ERC-20 approval to Permit2 (with zero reset => 2 calls) +
                // exactly `unique_pairs` Permit2 approvals (1 per router, exact sum = 250).
                assert_eq!(approvals.len(), 1);
                assert_eq!(approvals.first().map(|a| a.exact_amount), Some(total_in));
                assert_eq!(erc20_approve_calls, 2);
                assert_eq!(permit2_approvals.len(), unique_pairs);
                assert!(
                    permit2_approvals
                        .iter()
                        .all(|p| p.exact_amount == U256::from(250u64))
                );
                assert_eq!(permit2_approve_calls, unique_pairs);
            } else {
                // Exactly `unique_pairs` ERC-20 approvals, each with exact sum = 250 and zero reset
                // => 2 * unique_pairs emitted approve calls (never duplicated on repeated legs!).
                assert_eq!(approvals.len(), unique_pairs);
                assert!(
                    approvals
                        .iter()
                        .all(|a| a.exact_amount == U256::from(250u64) && a.requires_zero_reset)
                );
                assert_eq!(erc20_approve_calls, unique_pairs.saturating_mul(2));
                assert_eq!(permit2_approve_calls, 0);
            }

            // Verify `prepare_vm_swap_batch` emits the exact same deduplicated approval counts too.
            let vm = prepare_vm_swap_batch(
                &plan,
                SwapVmConfig {
                    guard: Address::repeat_byte(0x9a),
                    delta_math: Some(Address::repeat_byte(0x9b)),
                },
            )
            .map_err(|e| format!("prepare_vm ({unique_pairs}, permit2={use_permit2}): {e}"))?;
            let vm_erc20 = vm
                .calls
                .iter()
                .filter(|c| c.selector == Some(ERC20_APPROVE_SELECTOR))
                .count();
            let vm_p2 = vm
                .calls
                .iter()
                .filter(|c| c.selector == Some(PERMIT2_APPROVE_SELECTOR))
                .count();
            assert_eq!(vm_erc20, erc20_approve_calls);
            assert_eq!(vm_p2, permit2_approve_calls);
        }
        Ok(())
    }
}
