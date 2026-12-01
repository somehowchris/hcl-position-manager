//! Solidity interfaces the harness, the funding legs and the fee accrual drive (design §11.3).
//!
//! Only the calls these modules make are declared; each fact proof declares the protocol calls it
//! asserts on next to its assertions. The selectors were checked against the deployed code at the
//! pinned Base block (design Appendix A: every selector a `PUSH4` in the runtime code).

use alloy_sol_types::sol;

/// `CL_SWAP_EXACT_IN`: an exact-input swap through concentrated-liquidity pools (design §9.3).
pub const CL_SWAP_EXACT_IN: u8 = 0x00;

/// `V2_SWAP_EXACT_IN`: an exact-input swap through constant-product pools (design §9.3).
pub const V2_SWAP_EXACT_IN: u8 = 0x08;

/// `BALANCE_CHECK`: reverts the whole batch unless `owner` holds at least `minBalance` of `asset`
/// (asset zero is native ETH; design §9.3).
pub const BALANCE_CHECK: u8 = 0x0e;

/// [`BalanceSpend`] mode 0: the command spends exactly `value` (mode 1, a pip share of the
/// router's own balance, is refused for a pull from the user; no proof uses it).
pub const SPEND_EXACT: u8 = 0;

sol! {
    /// Standard ERC-20 `balanceOf(address)` view call.
    function balanceOf(address account) external view returns (uint256);
    /// Standard ERC-20 `allowance(address,address)` view call.
    function allowance(address owner, address spender) external view returns (uint256);
    /// Standard ERC-20 `approve(address,uint256)` mutating call.
    function approve(address spender, uint256 amount) external returns (bool);
    /// Standard ERC-20 `transfer(address,uint256)` mutating call.
    function transfer(address to, uint256 amount) external returns (bool);
    /// Standard WETH9 `deposit()` payable call.
    function deposit() external payable;
    /// Standard ERC-4626 `deposit(uint256,address)` mutating call.
    function deposit(uint256 assets, address receiver) external returns (uint256 shares);
    /// Standard ERC-4626 `totalAssets()` view call.
    function totalAssets() external view returns (uint256);

    /// Standard ERC-20 transfer event (also an ERC-721 transfer when the third topic is the id).
    event Transfer(address indexed from, address indexed to, uint256 value);
}

sol! {
    /// Uniswap v3 `SwapRouter02.exactInputSingle` parameters (no deadline field in router 02).
    struct ExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        uint24 fee;
        address recipient;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }

    /// Uniswap v3 `SwapRouter02.exactInputSingle`; paying with native value wraps it as WETH9.
    function exactInputSingle(ExactInputSingleParams params) external payable returns (uint256 amountOut);
}

sol! {
    /// How a Metarouter command spends an input balance: `mode` 0 is an exact amount, 1 a pip
    /// share of the router's own balance (refused for a pull from the user).
    struct BalanceSpend {
        uint8 mode;
        uint256 value;
    }

    /// Input of `CL_SWAP_EXACT_IN` and `V2_SWAP_EXACT_IN`: forward-ordered pools, the first
    /// pool's input token, the spend, whether the caller pays (a plain `transferFrom` under an
    /// exact approval), the minimum the recipient receives, and the recipient.
    struct SwapExactInParams {
        address[] pools;
        address tokenIn;
        BalanceSpend amountIn;
        bool payerIsUser;
        uint256 minAmountOut;
        address recipient;
    }

    /// Input of `BALANCE_CHECK`: an absolute floor on `owner`'s balance of `asset`.
    struct BalanceCheckParams {
        address asset;
        address owner;
        uint256 minBalance;
    }

    /// Metarouter entry point: one command byte per input, all executed or the batch reverts.
    function execute(bytes commands, bytes[] inputs, uint256 deadline) external payable;

    /// A Metarouter balance check failed.
    error InsufficientBalance(address asset);
}

sol! {
    /// A concentrated-liquidity pool's price slot.
    function slot0() external view returns (uint160 sqrtPriceX96, int24 tick, uint16 observationIndex, uint16 observationCardinality, uint16 observationCardinalityNext, bool unlocked);
    /// The pool's first token.
    function token0() external view returns (address);
    /// Trading fees owed to the pool's gauge for its staked liquidity, which the gauge forwards
    /// to the voters' rewards manager.
    function gaugeFees() external view returns (uint128 token0, uint128 token1);
    /// Tick and liquidity cumulatives `secondsAgos` before the latest block (TWAP reads).
    function observe(uint32[] secondsAgos) external view returns (int56[] tickCumulatives, uint160[] secondsPerLiquidityCumulativeX128s);
}

sol! {
    /// A stake's fees not yet claimed from one voting-rewards manager, per pool token.
    function earnedFees(uint256 tokenId, uint256 maxCheckpoints) external view returns (uint256 amount0, uint256 amount1);
}
