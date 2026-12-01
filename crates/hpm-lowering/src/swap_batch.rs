//! Multi-venue swap-batch calldata lowering across all 9 routed protocol families
//! (`UniV2`, `AeroV2`, `UniV3`, `AeroCl`, `CurveNg`, `Erc4626`, `Pendle`, `Balancer`, `UniV4`).
//!
//! Shared as the single canonical encoder between `hpm-lowering` and `bins/hpm-cli` (`plan
//! --compare-1inch`), eliminating encoder drift and guaranteeing:
//! - **Zero allowance to permissionless public `Multicall3`**
//!   (`0xcA11bde05977b3631167028862bE2a173976CA11`): canonical `Multicall3` is unconditionally
//!   rejected as a token-pulling batch executor. EOA routes (`executor == holder`) lower to
//!   holder-originated direct sequential calls (`DirectRawCall` / `DirectHolderSequence`) where
//!   intermediate and final outputs remain strictly in `holder`'s custody at all times.
//! - Explicit recipient delivery (`recipient = holder` on every terminal output leg, including
//!   Curve StableSwap-NG 5-arg `exchange(int128,int128,uint256,uint256,address)`).
//! - Exact intermediate-token quantity conservation across legs (rejecting double-spend of
//!   intermediate outputs fail-closed).
//! - Canonical Permit2 funding (`ERC20.approve(permit2, exact)` + `Permit2.approve(token, router,
//!   u160(exact), u48(deadline))`) for Balancer V3 legs.
//! - Explicit `requires_external_guard` tagging on [`SwapOutputFloor`] whenever an ERC-4626
//!   `deposit`/`redeem` leg lacks an on-chain `minAmountOut` parameter so callers enforce every
//!   floor fail-closed.
//! - Exact-sum ERC-20 approvals capped strictly to the sum of leg inputs per `(token, spender)`
//!   (`INV-DS-06`, never `U256::MAX`), with mandatory `approve(spender, 0)` reset prepended for
//!   zero-reset tokens such as Ethereum Mainnet USDT.
//! - Zero first-party `dyn`, zero `unsafe`, zero floating-point math, and zero panics.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256, Uint, address, keccak256};
use alloy_sol_types::{SolCall, SolValue, sol};
use bytes::Bytes;
use hpm_domain::{AssetId, AssetKind, Chain};
use hpm_registry::ContractRegistry;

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
/// 4-byte selector for `AerodromeCLSwapRouter.exactInputSingle((address,address,int24,address,uint256,uint256,uint256,uint160))`.
pub const AEROCL_EXACT_INPUT_SINGLE_SELECTOR: [u8; 4] = exactInputSingle_1Call::SELECTOR;
/// 4-byte selector for Curve StableSwap-NG 5-arg `exchange(int128,int128,uint256,uint256,address)`
/// delivering output directly to explicit `_receiver` (NEVER trapped in `Multicall3`).
pub const CURVE_NG_EXCHANGE_5ARG_SELECTOR: [u8; 4] = exchangeCall::SELECTOR;
/// 4-byte selector for `ERC4626.deposit(uint256,address)`.
pub const ERC4626_DEPOSIT_SELECTOR: [u8; 4] = [0x6e, 0x55, 0x3f, 0x65];
/// 4-byte selector for `ERC4626.redeem(uint256,address,address)`.
pub const ERC4626_REDEEM_SELECTOR: [u8; 4] = [0xba, 0x08, 0x76, 0x52];
/// 4-byte selector for `PendleRouterV4.swapExactSyForPtSimple(address,address,uint256,uint256)`.
pub const PENDLE_SWAP_EXACT_SY_FOR_PT_SIMPLE_SELECTOR: [u8; 4] =
    swapExactSyForPtSimpleCall::SELECTOR;
/// 4-byte selector for `PendleRouterV4.swapExactPtForSy(address,address,uint256,uint256,(address,uint256,((uint256,uint256,uint256,uint8,address,address,address,address,uint256,uint256,uint256,bytes),bytes,uint256)[],((uint256,uint256,uint256,uint8,address,address,address,address,uint256,uint256,uint256,bytes),bytes,uint256)[],bytes))`.
pub const PENDLE_SWAP_EXACT_PT_FOR_SY_SELECTOR: [u8; 4] = swapExactPtForSyCall::SELECTOR;
/// 4-byte selector for `BalancerV3Router.swapSingleTokenExactIn(address,address,address,uint256,uint256,uint256,bool,bytes)`.
pub const BALANCER_V3_SWAP_SINGLE_EXACT_IN_SELECTOR: [u8; 4] = swapSingleTokenExactInCall::SELECTOR;
/// 4-byte selector for `UniversalRouter.execute(bytes,bytes[],uint256)`.
pub const UNIV4_UNIVERSAL_ROUTER_EXECUTE_SELECTOR: [u8; 4] = executeCall::SELECTOR;

/// `UniversalRouter` command byte for `V4_SWAP` (`0x10`).
const UNIV4_CMD_V4_SWAP: u8 = 0x10;
/// Uniswap v4 `Actions.SWAP_EXACT_IN_SINGLE` (`0x06`).
const UNIV4_ACTION_SWAP_EXACT_IN_SINGLE: u8 = 0x06;
/// Uniswap v4 `Actions.SETTLE` (`0x0b`) with `(currency, amount, payerIsUser)`.
const UNIV4_ACTION_SETTLE: u8 = 0x0b;
/// Uniswap v4 `Actions.TAKE` (`0x0e`) with `(currency, recipient, amount)`.
const UNIV4_ACTION_TAKE: u8 = 0x0e;

sol! {
    /// Aerodrome / Velodrome v2 `Route` struct from `contracts/abis/aerodrome/Router.json`.
    #[derive(Debug, PartialEq, Eq)]
    struct SolidlyRoute {
        address from;
        address to;
        bool stable;
        address factory;
    }

    /// Uniswap v4 singleton `PoolKey`.
    #[derive(Debug, PartialEq, Eq)]
    struct SolUniV4PoolKey {
        address currency0;
        address currency1;
        uint24 fee;
        int24 tickSpacing;
        address hooks;
    }

    /// Uniswap v4 `IV4Router.ExactInputSingleParams`.
    #[derive(Debug, PartialEq, Eq)]
    struct SolUniV4ExactInputSingleParams {
        SolUniV4PoolKey poolKey;
        bool zeroForOne;
        uint128 amountIn;
        uint128 amountOutMinimum;
        bytes hookData;
    }

    /// Uniswap v4 `V4_SWAP` command payload `(bytes actions, bytes[] params)`.
    #[derive(Debug, PartialEq, Eq)]
    struct SolUniV4SwapInput {
        bytes actions;
        bytes[] params;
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
    /// Venue does not support safe multi-leg recipient forwarding inside `Multicall3` (would trap
    /// output tokens in `Multicall3` `msg.sender`).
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

/// Venue-specific ABI encoding parameters for a single swap leg (closed 9-protocol enum, `Copy`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 9-family protocol swap venue ontology matching PoolKindTag"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SwapVenueEncoding {
    /// Uniswap v2 `UniswapV2Router02.swapExactTokensForTokens`.
    UniV2 {
        /// Manifest-verified Uniswap v2 router address.
        router: Address,
    },
    /// Aerodrome / Velodrome v2 `Router.swapExactTokensForTokens` with typed `Route[]`.
    AeroV2 {
        /// Manifest-verified Solidly v2 router address.
        router: Address,
        /// Manifest-verified Solidly v2 pool factory address.
        factory: Address,
        /// `true` for Stable (`x^3 y + y^3 x = k`), `false` for Volatile (`x * y = k`).
        stable: bool,
    },
    /// Uniswap v3 `SwapRouter02.exactInputSingle`.
    UniV3 {
        /// Manifest-verified Uniswap v3 `SwapRouter02` address.
        router: Address,
        /// Pool fee tier in parts per million (`uint24`, e.g., `500`, `3000`).
        fee_ppm: u32,
    },
    /// Aerodrome Slipstream `CLSwapRouter.exactInputSingle`.
    AeroCl {
        /// Manifest-verified Aerodrome `CLSwapRouter` address.
        router: Address,
        /// Pool tick spacing (`int24`, e.g., `1`, `10`, `50`, `100`, `200`).
        tick_spacing: i32,
    },
    /// Curve StableSwap-NG 5-argument `exchange(int128 i, int128 j, uint256 dx, uint256 min_dy, address receiver)`.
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
    /// intermediate hops on a private executor, and fails closed for terminal legs on a non-holder
    /// executor.
    Balancer {
        /// Manifest-verified Balancer v3 router address.
        router: Address,
        /// Balancer pool address (`leg.pool_address`).
        pool: Address,
        /// Manifest-verified canonical Permit2 contract address.
        permit2: Address,
    },
    /// Uniswap v4 `UniversalRouter.execute([V4_SWAP], [abi.encode([SWAP_EXACT_IN_SINGLE, SETTLE, TAKE], ...)], deadline)`.
    UniV4 {
        /// Manifest-verified Uniswap `UniversalRouter` address.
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
}

impl SwapVenueEncoding {
    /// Human-readable canonical venue name.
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
        }
    }

    /// Returns the execution target contract for this leg.
    #[must_use]
    pub const fn target(self, pool_address: Address) -> Address {
        match self {
            Self::UniV2 { router }
            | Self::AeroV2 { router, .. }
            | Self::UniV3 { router, .. }
            | Self::AeroCl { router, .. }
            | Self::Pendle { router, .. }
            | Self::Balancer { router, .. } => router,
            Self::CurveNg { .. } | Self::Erc4626 { .. } => pool_address,
            Self::UniV4 {
                universal_router, ..
            } => universal_router,
        }
    }

    /// How input tokens must be funded to the target prior to calling this leg.
    #[must_use]
    const fn funding_mode(self) -> LegFundingMode {
        match self {
            Self::UniV2 { .. }
            | Self::AeroV2 { .. }
            | Self::UniV3 { .. }
            | Self::AeroCl { .. }
            | Self::CurveNg { .. }
            | Self::Erc4626 { is_deposit: true }
            | Self::Pendle { .. } => LegFundingMode::ApproveSpender,
            // Balancer V3 `RouterCommon` pulls ERC-20 input through canonical Permit2.
            Self::Balancer { permit2, .. } => LegFundingMode::Permit2Allowance { permit2 },
            // `redeem(shares, receiver, owner)` burns directly from `owner == msg.sender`;
            // self-approving the vault share token is unnecessary and reverts on strict ERC-20s.
            Self::Erc4626 { is_deposit: false } => LegFundingMode::BurnFromCaller,
            // UniversalRouter `SETTLE(..., payerIsUser = false)` settles from router's balance.
            Self::UniV4 { .. } => LegFundingMode::TransferToTarget,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LegFundingMode {
    ApproveSpender,
    Permit2Allowance { permit2: Address },
    BurnFromCaller,
    TransferToTarget,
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
        /// `true` when at least one `output_floors` entry requires caller/guard enforcement.
        requires_output_floor_guard: bool,
    },
}

impl EncodedSwapBatch {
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
        .iter_contracts()
        .find(|c| c.chain_id == chain.chain_id() && c.abi_path == abi_path)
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
    let requires_external_guard = matches!(single.venue, SwapVenueEncoding::Erc4626 { .. });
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
    let approval_map = index_erc20_approvals(&approvals);
    let permit2_map = index_permit2_approvals(&permit2_approvals);
    let mut emitted_erc20: BTreeSet<(Address, Address)> = BTreeSet::new();
    let mut emitted_permit2: BTreeSet<(Address, Address, Address)> = BTreeSet::new();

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

        emit_leg_funding_calls(
            leg,
            leg_in_addr,
            leg_call.target,
            &approval_map,
            &permit2_map,
            &mut emitted_erc20,
            &mut emitted_permit2,
            &mut target_selectors,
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
        floor_acc.record_leg(leg_idx, leg, plan.token_out, plan.holder)?;
        direct_calls.push(leg_call);
    }

    let output_floors = floor_acc.finish();
    let requires_output_floor_guard = output_floors.iter().any(|f| f.requires_external_guard);

    Ok(EncodedSwapBatch::DirectHolderSequence {
        direct_calls,
        target_selectors,
        total_native_value,
        approvals,
        permit2_approvals,
        output_floors,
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
    let approval_map = index_erc20_approvals(&approvals);
    let permit2_map = index_permit2_approvals(&permit2_approvals);
    let mut emitted_erc20: BTreeSet<(Address, Address)> = BTreeSet::new();
    let mut emitted_permit2: BTreeSet<(Address, Address, Address)> = BTreeSet::new();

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

    // 2. Emit exact-sum approvals / Permit2 approvals / pre-fund transfers and swap legs in order.
    for (leg_idx, leg) in plan.legs.iter().enumerate() {
        let is_terminal = leg.token_out == plan.token_out;
        if is_terminal && matches!(leg.venue, SwapVenueEncoding::Balancer { .. }) {
            return Err(SwapBatchError::UnsupportedMultiLegRecipient { venue: "balancer" });
        }

        let leg_recipient = if is_terminal {
            plan.holder
        } else {
            plan.executor
        };
        let leg_call =
            encode_swap_leg_call(leg_idx, leg, leg_recipient, plan.executor, plan.deadline)?;
        let leg_in_addr = erc20_addr(leg.token_in, leg_idx)?;

        emit_leg_funding_calls(
            leg,
            leg_in_addr,
            leg_call.target,
            &approval_map,
            &permit2_map,
            &mut emitted_erc20,
            &mut emitted_permit2,
            &mut target_selectors,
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
        floor_acc.record_leg(leg_idx, leg, plan.token_out, leg_recipient)?;
        calls.push(leg_call);
    }

    // 3. Sweep any guaranteed unconsumed intermediate minimum back to `plan.holder` so static
    //    intermediate residual balances are never stranded on the private executor.
    for (&inter_addr, &remaining_min) in &ledger.remaining_intermediate {
        if !remaining_min.is_zero() {
            record_selector(&mut target_selectors, inter_addr, ERC20_TRANSFER_SELECTOR);
            calls.push(build_erc20_transfer_call(
                inter_addr,
                plan.holder,
                remaining_min,
            ));
        }
    }

    let output_floors = floor_acc.finish();
    let requires_output_floor_guard = output_floors.iter().any(|f| f.requires_external_guard);

    Ok(EncodedSwapBatch::PrivateExecutorBatch {
        executor: plan.executor,
        calls,
        target_selectors,
        total_native_value,
        approvals,
        permit2_approvals,
        output_floors,
        requires_output_floor_guard,
    })
}

#[derive(Default)]
struct OutputFloorAccumulator {
    entries: BTreeMap<(Address, AssetId), (U256, bool)>,
}

impl OutputFloorAccumulator {
    fn record_leg(
        &mut self,
        leg_idx: usize,
        leg: &SwapBatchLeg,
        plan_token_out: AssetId,
        recipient: Address,
    ) -> Result<(), SwapBatchError> {
        let is_terminal = leg.token_out == plan_token_out;
        let is_erc4626 = matches!(leg.venue, SwapVenueEncoding::Erc4626 { .. });
        if !is_terminal && !is_erc4626 {
            return Ok(());
        }
        let entry = self
            .entries
            .entry((recipient, leg.token_out))
            .or_insert((U256::ZERO, false));
        entry.0 = entry.0.checked_add(leg.min_amount_out).ok_or_else(|| {
            SwapBatchError::InvalidAmount {
                leg_index: leg_idx,
                detail: "output floor min_amount_out sum overflowed U256".to_owned(),
            }
        })?;
        if is_erc4626 {
            entry.1 = true;
        }
        Ok(())
    }

    fn finish(self) -> Vec<SwapOutputFloor> {
        self.entries
            .into_iter()
            .map(
                |((recipient, token), (min_amount_out, requires_external_guard))| SwapOutputFloor {
                    recipient,
                    token,
                    min_amount_out,
                    requires_external_guard,
                },
            )
            .collect()
    }
}

fn index_erc20_approvals(
    approvals: &[SwapApprovalPlan],
) -> BTreeMap<(Address, Address), SwapApprovalPlan> {
    approvals
        .iter()
        .copied()
        .map(|a| ((a.token, a.spender), a))
        .collect()
}

fn index_permit2_approvals(
    permit2_approvals: &[SwapPermit2ApprovalPlan],
) -> BTreeMap<(Address, Address, Address), SwapPermit2ApprovalPlan> {
    permit2_approvals
        .iter()
        .copied()
        .map(|p| ((p.token, p.permit2, p.spender), p))
        .collect()
}

#[expect(
    clippy::too_many_arguments,
    reason = "emits coalesced ERC-20, Permit2, or UniV4 transfer funding calls in place"
)]
fn emit_leg_funding_calls(
    leg: &SwapBatchLeg,
    leg_in_addr: Address,
    target: Address,
    approval_map: &BTreeMap<(Address, Address), SwapApprovalPlan>,
    permit2_map: &BTreeMap<(Address, Address, Address), SwapPermit2ApprovalPlan>,
    emitted_erc20: &mut BTreeSet<(Address, Address)>,
    emitted_permit2: &mut BTreeSet<(Address, Address, Address)>,
    target_selectors: &mut BTreeMap<Address, Vec<[u8; 4]>>,
    calls: &mut Vec<LoweringCall>,
) {
    match leg.venue.funding_mode() {
        LegFundingMode::ApproveSpender => {
            emit_erc20_approval_if_needed(
                leg_in_addr,
                target,
                approval_map,
                emitted_erc20,
                target_selectors,
                calls,
            );
        }
        LegFundingMode::Permit2Allowance { permit2 } => {
            emit_erc20_approval_if_needed(
                leg_in_addr,
                permit2,
                approval_map,
                emitted_erc20,
                target_selectors,
                calls,
            );
            let p2_key = (leg_in_addr, permit2, target);
            if emitted_permit2.insert(p2_key)
                && let Some(p2) = permit2_map.get(&p2_key)
            {
                record_selector(target_selectors, p2.permit2, PERMIT2_APPROVE_SELECTOR);
                calls.push(build_permit2_approve_call(
                    p2.permit2,
                    p2.token,
                    p2.spender,
                    p2.exact_amount,
                    p2.expiration,
                ));
            }
        }
        LegFundingMode::TransferToTarget => {
            record_selector(target_selectors, leg_in_addr, ERC20_TRANSFER_SELECTOR);
            calls.push(build_erc20_transfer_call(
                leg_in_addr,
                target,
                leg.amount_in,
            ));
        }
        LegFundingMode::BurnFromCaller => {}
    }
}

fn emit_erc20_approval_if_needed(
    token: Address,
    spender: Address,
    approval_map: &BTreeMap<(Address, Address), SwapApprovalPlan>,
    emitted_erc20: &mut BTreeSet<(Address, Address)>,
    target_selectors: &mut BTreeMap<Address, Vec<[u8; 4]>>,
    calls: &mut Vec<LoweringCall>,
) {
    let key = (token, spender);
    if emitted_erc20.insert(key)
        && let Some(appr) = approval_map.get(&key)
    {
        record_selector(target_selectors, appr.token, ERC20_APPROVE_SELECTOR);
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

fn validate_swap_leg_call_inputs(
    leg_index: usize,
    leg: &SwapBatchLeg,
    recipient: Address,
    owner: Address,
) -> Result<(Address, Address), SwapBatchError> {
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
pub fn encode_swap_leg_call(
    leg_index: usize,
    leg: &SwapBatchLeg,
    recipient: Address,
    owner: Address,
    deadline: u64,
) -> Result<LoweringCall, SwapBatchError> {
    let (in_addr, out_addr) = validate_swap_leg_call_inputs(leg_index, leg, recipient, owner)?;

    match leg.venue {
        SwapVenueEncoding::UniV2 { router } => encode_univ2_leg(
            leg_index, leg, in_addr, out_addr, recipient, deadline, router,
        ),
        SwapVenueEncoding::AeroV2 {
            router,
            factory,
            stable,
        } => {
            let style = if stable {
                SolidlyPoolStyle::Stable
            } else {
                SolidlyPoolStyle::Volatile
            };
            encode_aerov2_leg(
                leg_index, leg, in_addr, out_addr, recipient, deadline, router, factory, style,
            )
        }
        SwapVenueEncoding::UniV3 { router, fee_ppm } => encode_univ3_leg(
            leg_index, leg, in_addr, out_addr, recipient, router, fee_ppm,
        ),
        SwapVenueEncoding::AeroCl {
            router,
            tick_spacing,
        } => encode_aerocl_leg(
            leg_index,
            leg,
            in_addr,
            out_addr,
            recipient,
            deadline,
            router,
            tick_spacing,
        ),
        SwapVenueEncoding::CurveNg { i, j } => encode_curve_ng_leg(leg_index, leg, recipient, i, j),
        SwapVenueEncoding::Erc4626 { is_deposit } => {
            Ok(encode_erc4626_leg(leg, recipient, owner, is_deposit))
        }
        SwapVenueEncoding::Pendle {
            router,
            market,
            sy_to_pt,
        } => encode_pendle_leg(leg_index, leg, recipient, router, market, sy_to_pt),
        SwapVenueEncoding::Balancer {
            router,
            pool,
            permit2,
        } => encode_balancer_leg(
            leg_index, leg, in_addr, out_addr, deadline, router, pool, permit2,
        ),
        SwapVenueEncoding::UniV4 {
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
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SolidlyPoolStyle {
    Volatile,
    Stable,
}

fn encode_univ2_leg(
    leg_index: usize,
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    deadline: u64,
    router: Address,
) -> Result<LoweringCall, SwapBatchError> {
    require_nonzero_venue_addr(router, leg_index, "uni_v2", "router")?;
    let path_tail = encode_address_array_tail(&[in_addr, out_addr]);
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

#[expect(
    clippy::too_many_arguments,
    reason = "explicit Solidly v2 leg fields avoid temporary wrapper allocation"
)]
fn encode_aerov2_leg(
    leg_index: usize,
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    deadline: u64,
    router: Address,
    factory: Address,
    style: SolidlyPoolStyle,
) -> Result<LoweringCall, SwapBatchError> {
    require_nonzero_venue_addr(router, leg_index, "aero_v2", "router")?;
    require_nonzero_venue_addr(factory, leg_index, "aero_v2", "factory")?;
    let routes_tail = encode_solidly_single_route_tail(in_addr, out_addr, style, factory);
    Ok(build_call(
        router,
        AEROV2_SWAP_EXACT_TOKENS_SELECTOR,
        vec![
            static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
            static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
            pinned_dynamic_tail(routes_tail, CallArgRole::GenericStaticWord),
            static_word(b256_address(recipient), CallArgRole::Recipient),
            static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
        ],
    ))
}

fn encode_univ3_leg(
    leg_index: usize,
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    router: Address,
    fee_ppm: u32,
) -> Result<LoweringCall, SwapBatchError> {
    require_nonzero_venue_addr(router, leg_index, "uni_v3", "router")?;
    if fee_ppm == 0 || fee_ppm > 0x00ff_ffff {
        return Err(SwapBatchError::InvalidVenueParams {
            leg_index,
            venue: "uni_v3",
            detail: format!("fee_ppm {fee_ppm} outside valid uint24 range (1..=16777215)"),
        });
    }
    Ok(build_call(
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
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit Slipstream CL leg fields avoid temporary wrapper allocation"
)]
fn encode_aerocl_leg(
    leg_index: usize,
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    recipient: Address,
    deadline: u64,
    router: Address,
    tick_spacing: i32,
) -> Result<LoweringCall, SwapBatchError> {
    require_nonzero_venue_addr(router, leg_index, "aero_cl", "router")?;
    if tick_spacing <= 0 || tick_spacing > 0x007f_ffff {
        return Err(SwapBatchError::InvalidVenueParams {
            leg_index,
            venue: "aero_cl",
            detail: format!("tick_spacing {tick_spacing} outside positive int24 range"),
        });
    }
    Ok(build_call(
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
    ))
}

fn encode_curve_ng_leg(
    leg_index: usize,
    leg: &SwapBatchLeg,
    recipient: Address,
    i: i128,
    j: i128,
) -> Result<LoweringCall, SwapBatchError> {
    if i < 0 || j < 0 || i == j {
        return Err(SwapBatchError::InvalidVenueParams {
            leg_index,
            venue: "curve_ng",
            detail: format!("invalid Curve NG coin indices i={i}, j={j}"),
        });
    }
    Ok(build_call(
        leg.pool_address,
        CURVE_NG_EXCHANGE_5ARG_SELECTOR,
        vec![
            static_word(b256_signed_i128(i), CallArgRole::TickOrParam),
            static_word(b256_signed_i128(j), CallArgRole::TickOrParam),
            static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
            static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
            static_word(b256_address(recipient), CallArgRole::Recipient),
        ],
    ))
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "matches SwapVenueEncoding::Erc4626 { is_deposit } directly"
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
    reason = "matches SwapVenueEncoding::Pendle { sy_to_pt } directly"
)]
fn encode_pendle_leg(
    leg_index: usize,
    leg: &SwapBatchLeg,
    recipient: Address,
    router: Address,
    market: Address,
    sy_to_pt: bool,
) -> Result<LoweringCall, SwapBatchError> {
    require_nonzero_venue_addr(router, leg_index, "pendle", "router")?;
    require_nonzero_venue_addr(market, leg_index, "pendle", "market")?;
    if sy_to_pt {
        Ok(build_call(
            router,
            PENDLE_SWAP_EXACT_SY_FOR_PT_SIMPLE_SELECTOR,
            vec![
                static_word(b256_address(recipient), CallArgRole::Recipient),
                static_word(b256_address(market), CallArgRole::TargetAddress),
                static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
                static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
            ],
        ))
    } else {
        let empty_limit_tail = encode_empty_pendle_limit_order_tail();
        Ok(build_call(
            router,
            PENDLE_SWAP_EXACT_PT_FOR_SY_SELECTOR,
            vec![
                static_word(b256_address(recipient), CallArgRole::Recipient),
                static_word(b256_address(market), CallArgRole::TargetAddress),
                static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount),
                static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput),
                pinned_dynamic_tail(empty_limit_tail, CallArgRole::GenericStaticWord),
            ],
        ))
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit Balancer v3 leg fields avoid temporary wrapper allocation"
)]
fn encode_balancer_leg(
    leg_index: usize,
    leg: &SwapBatchLeg,
    in_addr: Address,
    out_addr: Address,
    deadline: u64,
    router: Address,
    pool: Address,
    permit2: Address,
) -> Result<LoweringCall, SwapBatchError> {
    require_nonzero_venue_addr(router, leg_index, "balancer", "router")?;
    require_nonzero_venue_addr(pool, leg_index, "balancer", "pool")?;
    validate_canonical_permit2(leg_index, permit2)?;
    validate_permit2_bounds(leg_index, leg.amount_in, deadline)?;
    Ok(build_call(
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
    ))
}

/// Serializes any static/dynamic [`LoweringCall`] built by this module into exact EVM ABI calldata
/// (`selector (4B) || head || tail`).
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
    let mut head: Vec<u8> = Vec::with_capacity(head_bytes);
    let mut tail: Vec<u8> = Vec::new();

    for arg in &call.args {
        match arg {
            CallArg::StaticWord { word, .. } => head.extend_from_slice(word.as_slice()),
            CallArg::DynamicBytes { data, .. } => {
                let offset = head_bytes.saturating_add(tail.len());
                head.extend_from_slice(&U256::from(offset).to_be_bytes::<32>());
                tail.extend_from_slice(&U256::from(data.len()).to_be_bytes::<32>());
                tail.extend_from_slice(data);
                let rem = data.len() % 32;
                if rem != 0 {
                    let pad = 32usize.saturating_sub(rem);
                    tail.resize(tail.len().saturating_add(pad), 0u8);
                }
            }
            CallArg::AbiEncodedDynamicTail { data, .. } => {
                let offset = head_bytes.saturating_add(tail.len());
                head.extend_from_slice(&U256::from(offset).to_be_bytes::<32>());
                tail.extend_from_slice(data);
            }
            CallArg::RuntimeReturn { .. } | CallArg::AfterReceiptRef { .. } => {
                return Err(SwapBatchError::CalldataEncoding {
                    detail: "direct calldata serialization cannot encode runtime/receipt args"
                        .to_owned(),
                });
            }
        }
    }

    let mut out = Vec::with_capacity(4usize.saturating_add(head.len()).saturating_add(tail.len()));
    out.extend_from_slice(&selector);
    out.extend_from_slice(&head);
    out.extend_from_slice(&tail);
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
    require_nonzero_venue_addr(universal_router, leg_index, "uni_v4", "universal_router")?;
    if currency0 >= currency1 {
        return Err(SwapBatchError::InvalidVenueParams {
            leg_index,
            venue: "uni_v4",
            detail: "PoolKey requires canonical ordering currency0 < currency1".to_owned(),
        });
    }
    let zero_for_one = if in_addr == currency0 && out_addr == currency1 {
        true
    } else if in_addr == currency1 && out_addr == currency0 {
        false
    } else {
        return Err(SwapBatchError::InvalidVenueParams {
            leg_index,
            venue: "uni_v4",
            detail: "leg token_in/token_out do not match UniV4 PoolKey currencies".to_owned(),
        });
    };
    let fee_u24 =
        Uint::<24, 1>::try_from(fee_ppm).map_err(|_| SwapBatchError::InvalidVenueParams {
            leg_index,
            venue: "uni_v4",
            detail: format!("fee_ppm {fee_ppm} overflows uint24"),
        })?;
    let tick_i24 = alloy_primitives::Signed::<24, 1>::try_from(tick_spacing).map_err(|_| {
        SwapBatchError::InvalidVenueParams {
            leg_index,
            venue: "uni_v4",
            detail: format!("tick_spacing {tick_spacing} overflows int24"),
        }
    })?;
    let amount_in_u128 =
        u128::try_from(leg.amount_in).map_err(|_| SwapBatchError::InvalidAmount {
            leg_index,
            detail: "UniV4 exactInputSingle amountIn overflows uint128".to_owned(),
        })?;
    let min_out_u128 =
        u128::try_from(leg.min_amount_out).map_err(|_| SwapBatchError::InvalidAmount {
            leg_index,
            detail: "UniV4 exactInputSingle amountOutMinimum overflows uint128".to_owned(),
        })?;

    let swap_params = SolUniV4ExactInputSingleParams {
        poolKey: SolUniV4PoolKey {
            currency0,
            currency1,
            fee: fee_u24,
            tickSpacing: tick_i24,
            hooks,
        },
        zeroForOne: zero_for_one,
        amountIn: amount_in_u128,
        amountOutMinimum: min_out_u128,
        hookData: AlloyBytes::new(),
    };
    let swap_param_bytes = AlloyBytes::from(swap_params.abi_encode());
    // SETTLE(currency, amount = 0 (OPEN_DELTA), payerIsUser = false -> settle from router balance)
    let settle_param_bytes = AlloyBytes::from((in_addr, U256::ZERO, false).abi_encode_params());
    // TAKE(currency, recipient, amount = 0 (OPEN_DELTA) -> send entire swap output to recipient)
    let take_param_bytes = AlloyBytes::from((out_addr, recipient, U256::ZERO).abi_encode_params());

    let v4_input = SolUniV4SwapInput {
        actions: AlloyBytes::from_static(&[
            UNIV4_ACTION_SWAP_EXACT_IN_SINGLE,
            UNIV4_ACTION_SETTLE,
            UNIV4_ACTION_TAKE,
        ]),
        params: vec![swap_param_bytes, settle_param_bytes, take_param_bytes],
    };
    let v4_input_bytes = AlloyBytes::from(v4_input.abi_encode_params());
    let inputs_tail = encode_bytes_array_tail(&[v4_input_bytes.as_ref()]);

    Ok(build_call(
        universal_router,
        UNIV4_UNIVERSAL_ROUTER_EXECUTE_SELECTOR,
        vec![
            CallArg::DynamicBytes {
                data: Bytes::from_static(&[UNIV4_CMD_V4_SWAP]),
                role: CallArgRole::RawBytesPayload,
                mutability: ArgMutability::Pinned,
            },
            pinned_dynamic_tail(inputs_tail, CallArgRole::RawBytesPayload),
            static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline),
        ],
    ))
}

struct ValidatedBatchLedger {
    remaining_intermediate: BTreeMap<Address, U256>,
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
    if plan.executor == MULTICALL3_ADDRESS {
        return Err(SwapBatchError::UnsafePublicMulticall3Executor {
            executor: plan.executor,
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
    let mut available_intermediate: BTreeMap<Address, U256> = BTreeMap::new();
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
        } else {
            let observed = available_intermediate
                .get(&leg_in_addr)
                .copied()
                .unwrap_or(U256::ZERO);
            let Some(remaining) = observed.checked_sub(leg.amount_in) else {
                return Err(SwapBatchError::ConservationMismatch {
                    detail: format!(
                        "leg {leg_idx} consumes {} of intermediate token {leg_in_addr:#x}, exceeding available quantity {observed} produced by earlier legs",
                        leg.amount_in
                    ),
                });
            };
            if let Some(slot) = available_intermediate.get_mut(&leg_in_addr) {
                *slot = remaining;
            }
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
        } else {
            let entry = available_intermediate
                .entry(leg_out_addr)
                .or_insert(U256::ZERO);
            *entry = entry.checked_add(leg.min_amount_out).ok_or_else(|| {
                SwapBatchError::InvalidAmount {
                    leg_index: leg_idx,
                    detail: format!(
                        "intermediate output sum overflowed U256 for {leg_out_addr:#x}"
                    ),
                }
            })?;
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

fn validate_canonical_permit2(leg_index: usize, permit2: Address) -> Result<(), SwapBatchError> {
    if permit2.is_zero() {
        return Err(SwapBatchError::InvalidVenueParams {
            leg_index,
            venue: "balancer",
            detail: "canonical Permit2 contract address is required (address(0) refused)"
                .to_owned(),
        });
    }
    if permit2 != CANONICAL_PERMIT2_ADDRESS {
        return Err(SwapBatchError::InvalidVenueParams {
            leg_index,
            venue: "balancer",
            detail: format!(
                "Balancer V3 Permit2 address {permit2:#x} does not match canonical Permit2 {CANONICAL_PERMIT2_ADDRESS:#x}"
            ),
        });
    }
    Ok(())
}

fn validate_permit2_bounds(
    leg_index: usize,
    amount: U256,
    expiration: u64,
) -> Result<(), SwapBatchError> {
    if amount > MAX_PERMIT2_AMOUNT_U160 {
        return Err(SwapBatchError::InvalidAmount {
            leg_index,
            detail: format!(
                "Permit2 allowance amount {amount} exceeds uint160::MAX ({MAX_PERMIT2_AMOUNT_U160})"
            ),
        });
    }
    if expiration == 0 || expiration > MAX_PERMIT2_EXPIRATION_U48 {
        return Err(SwapBatchError::InvalidAmount {
            leg_index,
            detail: format!(
                "Permit2 expiration {expiration} outside valid uint48 range (1..={MAX_PERMIT2_EXPIRATION_U48})"
            ),
        });
    }
    Ok(())
}

fn collect_exact_approvals(
    chain: Chain,
    legs: &[SwapBatchLeg],
    deadline: u64,
    zero_reset_tokens: &BTreeSet<(Chain, Address)>,
) -> Result<(Vec<SwapApprovalPlan>, Vec<SwapPermit2ApprovalPlan>), SwapBatchError> {
    let mut erc20_totals: BTreeMap<(Address, Address), U256> = BTreeMap::new();
    let mut permit2_totals: BTreeMap<(Address, Address, Address), (U256, usize)> = BTreeMap::new();

    for (leg_idx, leg) in legs.iter().enumerate() {
        match leg.venue.funding_mode() {
            LegFundingMode::ApproveSpender => {
                let token = erc20_addr(leg.token_in, leg_idx)?;
                let spender = leg.venue.target(leg.pool_address);
                accumulate_bounded_approval(&mut erc20_totals, token, spender, leg.amount_in)?;
            }
            LegFundingMode::Permit2Allowance { permit2 } => {
                validate_canonical_permit2(leg_idx, permit2)?;
                let token = erc20_addr(leg.token_in, leg_idx)?;
                let router = leg.venue.target(leg.pool_address);
                // 1. ERC-20 approval targets canonical Permit2 (NEVER directly Balancer V3 router!)
                accumulate_bounded_approval(&mut erc20_totals, token, permit2, leg.amount_in)?;
                // 2. Permit2 allowance targets Balancer V3 router (strictly <= uint160::MAX)
                let entry = permit2_totals
                    .entry((token, permit2, router))
                    .or_insert((U256::ZERO, leg_idx));
                let next = entry.0.checked_add(leg.amount_in).ok_or(
                    SwapBatchError::ApprovalCapViolation {
                        token,
                        spender: router,
                    },
                )?;
                validate_permit2_bounds(leg_idx, next, deadline)?;
                entry.0 = next;
            }
            LegFundingMode::BurnFromCaller | LegFundingMode::TransferToTarget => {}
        }
    }

    let mut approvals = Vec::with_capacity(erc20_totals.len());
    for ((token, spender), exact_amount) in erc20_totals {
        let requires_zero_reset = zero_reset_tokens.contains(&(chain, token))
            || (chain == Chain::EthereumMainnet && token == MAINNET_USDT_ADDRESS);
        approvals.push(SwapApprovalPlan {
            token,
            spender,
            exact_amount,
            requires_zero_reset,
        });
    }

    let mut permit2_approvals = Vec::with_capacity(permit2_totals.len());
    for ((token, permit2, spender), (exact_amount, _)) in permit2_totals {
        permit2_approvals.push(SwapPermit2ApprovalPlan {
            permit2,
            token,
            spender,
            exact_amount,
            expiration: deadline,
        });
    }

    Ok((approvals, permit2_approvals))
}

fn accumulate_bounded_approval(
    totals: &mut BTreeMap<(Address, Address), U256>,
    token: Address,
    spender: Address,
    amount: U256,
) -> Result<(), SwapBatchError> {
    let entry = totals.entry((token, spender)).or_insert(U256::ZERO);
    let next = entry
        .checked_add(amount)
        .ok_or(SwapBatchError::ApprovalCapViolation { token, spender })?;
    if next == U256::MAX {
        return Err(SwapBatchError::ApprovalCapViolation { token, spender });
    }
    *entry = next;
    Ok(())
}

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

fn require_nonzero_venue_addr(
    addr: Address,
    leg_index: usize,
    venue: &'static str,
    field: &'static str,
) -> Result<(), SwapBatchError> {
    if addr.is_zero() {
        return Err(SwapBatchError::InvalidVenueParams {
            leg_index,
            venue,
            detail: format!("{field} address must be non-zero"),
        });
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

fn encode_address_array_tail(addrs: &[Address]) -> Bytes {
    let mut buf = Vec::with_capacity(addrs.len().saturating_add(1).saturating_mul(32));
    buf.extend_from_slice(&U256::from(addrs.len()).to_be_bytes::<32>());
    for &addr in addrs {
        buf.extend_from_slice(b256_address(addr).as_slice());
    }
    Bytes::from(buf)
}

fn encode_solidly_single_route_tail(
    from: Address,
    to: Address,
    style: SolidlyPoolStyle,
    factory: Address,
) -> Bytes {
    let stable_flag: u8 = match style {
        SolidlyPoolStyle::Volatile => 0,
        SolidlyPoolStyle::Stable => 1,
    };
    let mut buf = Vec::with_capacity(5usize.saturating_mul(32));
    buf.extend_from_slice(&U256::from(1u64).to_be_bytes::<32>());
    buf.extend_from_slice(b256_address(from).as_slice());
    buf.extend_from_slice(b256_address(to).as_slice());
    buf.extend_from_slice(&U256::from(stable_flag).to_be_bytes::<32>());
    buf.extend_from_slice(b256_address(factory).as_slice());
    Bytes::from(buf)
}

fn encode_empty_pendle_limit_order_tail() -> Bytes {
    let empty = SolPendleLimitOrderData {
        limitRouter: Address::ZERO,
        epsSkipMarket: U256::ZERO,
        normalFills: Vec::new(),
        flashFills: Vec::new(),
        optData: AlloyBytes::new(),
    };
    // `abi_encode` wraps a single dynamic tuple with an outer 32-byte offset (0x20); strip that
    // outer head pointer so `CallArg::AbiEncodedDynamicTail` carries the exact tuple tail body.
    let full = empty.abi_encode();
    let body = full.get(32..).unwrap_or(&[]);
    Bytes::copy_from_slice(body)
}

fn encode_bytes_array_tail(items: &[&[u8]]) -> Bytes {
    let mut tail_words = Vec::new();
    // Array length word
    tail_words.extend_from_slice(&U256::from(items.len()).to_be_bytes::<32>());
    // Relative offsets from start of element table (immediately after length word)
    let offsets_table_len = items.len().saturating_mul(32);
    let mut element_bodies: Vec<u8> = Vec::new();
    for item in items {
        let rel_offset = offsets_table_len.saturating_add(element_bodies.len());
        tail_words.extend_from_slice(&U256::from(rel_offset).to_be_bytes::<32>());
        element_bodies.extend_from_slice(&U256::from(item.len()).to_be_bytes::<32>());
        element_bodies.extend_from_slice(item);
        let rem = item.len() % 32;
        if rem != 0 {
            let pad = 32usize.saturating_sub(rem);
            element_bodies.resize(element_bodies.len().saturating_add(pad), 0u8);
        }
    }
    tail_words.extend_from_slice(&element_bodies);
    Bytes::from(tail_words)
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
    use alloy_primitives::address;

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
        reason = "verifies UniV4 prefund sequence and Balancer terminal private-executor guard"
    )]
    fn univ4_uses_prefund_sequence_and_balancer_private_executor_terminal_fails_closed()
    -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let zero_reset = BTreeSet::new();

        // Single-leg UniV4 on private executor emits transferFrom + transfer + execute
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
        assert_eq!(approvals.len(), 0);
        assert_eq!(calls.len(), 3);
        assert_eq!(
            calls.first().and_then(|c| c.selector),
            Some(ERC20_TRANSFER_FROM_SELECTOR)
        );
        assert_eq!(
            calls.get(1).and_then(|c| c.selector),
            Some(ERC20_TRANSFER_SELECTOR)
        );
        let exec_call = calls
            .get(2)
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

        // Balancer terminal leg on non-holder private executor MUST fail closed (no explicit recipient param)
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
        let err = encode_route_plan_calls(&SwapBatchPlan {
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
        .err();
        assert_eq!(
            err,
            Some(SwapBatchError::UnsupportedMultiLegRecipient { venue: "balancer" })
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
}
