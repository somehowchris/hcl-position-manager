use alloy_primitives::{Address, U256, Uint};
use alloy_sol_types::{SolCall, SolValue, sol};
use bytes::Bytes;

use super::{
    SwapBatchError, SwapBatchLeg, SwapVenueEncoding, b256_address, b256_u256, build_call,
    encode_address_array_tail, pinned_dynamic_tail, require_nonzero_venue_addr, static_word,
};
use crate::spec::{CallArg, CallArgRole, LoweringCall};

sol! {
    function swapExactTokensForTokensSupportingFeeOnTransferTokens(
        uint256 amountIn, uint256 amountOutMin, address[] path, address to,
        address referrer, uint256 deadline
    ) external;
    function exactInputSingle((address,address,address,address,uint256,uint256,uint256,uint256) params)
        external payable returns (uint256);
    function swapExactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160) params)
        external payable returns (uint256);
    function swapExactTokensForTokens(
        uint256 amountIn, uint256 amountOutMin, uint256[] pairBinSteps, address[] tokenPath,
        address to, uint256 deadline
    ) external returns (uint256);
    interface ISidechainBooster {
        function deposit(uint256 pid, uint256 amount) external returns (bool);
    }
    interface ISidechainRewardPool {
        function withdraw(uint256 amount, bool claim) external returns (bool);
    }
    interface ICrvDepositor {
        function deposit(uint256 amount, bool lock) external;
    }
    interface IStableNg {
        function add_liquidity(uint256[] amounts, uint256 minMint, address receiver)
            external returns (uint256);
        function remove_liquidity_one_coin(uint256 amount, int128 i, uint256 minOut, address receiver)
            external returns (uint256);
    }
    interface IStableLegacy {
        function add_liquidity(uint256[2] amounts, uint256 minMint) external;
        function add_liquidity(uint256[3] amounts, uint256 minMint) external;
        function add_liquidity(uint256[4] amounts, uint256 minMint) external;
        function remove_liquidity_one_coin(uint256 amount, int128 i, uint256 minOut) external;
    }
    interface ICryptoLegacy {
        function remove_liquidity_one_coin(uint256 amount, uint256 i, uint256 minOut) external;
    }
    interface ICryptoNg {
        function add_liquidity(uint256[2] amounts, uint256 minMint, address receiver)
            external returns (uint256);
        function add_liquidity(uint256[3] amounts, uint256 minMint, address receiver)
            external returns (uint256);
        function remove_liquidity_one_coin(uint256 amount, uint256 i, uint256 minOut, address receiver)
            external returns (uint256);
    }
    interface ITricryptoNgWeth {
        function add_liquidity(uint256[3] amounts, uint256 minMint, bool useEth, address receiver)
            external returns (uint256);
        function remove_liquidity_one_coin(
            uint256 amount, uint256 i, uint256 minOut, bool useEth, address receiver
        ) external returns (uint256);
    }

}

/// Curve liquidity ABI for one-coin minting and burning.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of Curve liquidity ABIs"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CurveLiquidityAbi {
    /// Dynamic coin amounts and an explicit receiver.
    StableNg,
    /// Fixed-size coin amounts and caller settlement.
    StableLegacy {
        /// Legacy pools encode the mint as a fixed-size array of this length.
        fixed_coins: u8,
    },
    /// Two- or three-coin `CryptoSwap` pool with caller settlement and a uint256 coin index.
    CryptoLegacy,
    /// TwoCrypto-NG or TriCrypto-NG pool with explicit receiver and ERC-20 settlement.
    CryptoNg,
    /// TriCrypto-NG WETH pool, settling through ERC-20 with `use_eth = false`.
    TricryptoNgWeth,
}

impl CurveLiquidityAbi {
    pub(super) const fn has_receiver(self) -> bool {
        matches!(
            self,
            Self::StableNg | Self::CryptoNg | Self::TricryptoNgWeth
        )
    }

    fn accepts_coin_count(self, count: u8) -> bool {
        match self {
            Self::StableNg => (2..=8).contains(&count),
            Self::StableLegacy { fixed_coins } => (2..=4).contains(&count) && count == fixed_coins,
            Self::CryptoLegacy | Self::CryptoNg => matches!(count, 2 | 3),
            Self::TricryptoNgWeth => count == 3,
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "checks and emits seven dedicated wire ABIs"
)]
pub(super) fn encode(
    index: usize,
    leg: &SwapBatchLeg,
    input: Address,
    output: Address,
    recipient: Address,
    deadline: u64,
) -> Result<LoweringCall, SwapBatchError> {
    let target = leg.venue.target(leg.pool_address);
    let venue = leg.venue.venue_name();
    let invalid = |detail: &str| SwapBatchError::InvalidVenueParams {
        leg_index: index,
        venue,
        detail: detail.to_owned(),
    };
    require_nonzero_venue_addr(target, index, venue, "call target")?;
    let amount = static_word(b256_u256(leg.amount_in), CallArgRole::BoundedAmount);
    let minimum = static_word(b256_u256(leg.min_amount_out), CallArgRole::MinOutput);
    let token_in = static_word(b256_address(input), CallArgRole::TokenAddress);
    let token_out = static_word(b256_address(output), CallArgRole::TokenAddress);
    let receiver = static_word(b256_address(recipient), CallArgRole::Recipient);
    let expiry = static_word(b256_u256(U256::from(deadline)), CallArgRole::Deadline);
    let path = || {
        pinned_dynamic_tail(
            encode_address_array_tail(&[input, output]),
            CallArgRole::GenericStaticWord,
        )
    };
    let (selector, args) = match leg.venue {
        SwapVenueEncoding::CamelotV2 { referrer, .. } => {
            super::reject_public_multicall3_approval(referrer)?;
            (
                swapExactTokensForTokensSupportingFeeOnTransferTokensCall::SELECTOR,
                vec![
                    amount,
                    minimum,
                    path(),
                    receiver,
                    static_word(b256_address(referrer), CallArgRole::GenericStaticWord),
                    expiry,
                ],
            )
        }
        SwapVenueEncoding::MaverickV1 {
            pool,
            sqrt_price_limit_d18,
            ..
        } => {
            require_nonzero_venue_addr(pool, index, venue, "pool")?;
            (
                exactInputSingleCall::SELECTOR,
                vec![
                    token_in,
                    token_out,
                    static_word(b256_address(pool), CallArgRole::TargetAddress),
                    receiver,
                    expiry,
                    amount,
                    minimum,
                    static_word(b256_u256(sqrt_price_limit_d18), CallArgRole::TickOrParam),
                ],
            )
        }
        SwapVenueEncoding::KyberElastic {
            fee, limit_sqrt_p, ..
        } => {
            Uint::<24, 1>::try_from(fee).map_err(|_| invalid("fee exceeds uint24"))?;
            if limit_sqrt_p.bit_len() > 160 {
                return Err(invalid("limit_sqrt_p exceeds uint160"));
            }
            (
                swapExactInputSingleCall::SELECTOR,
                vec![
                    token_in,
                    token_out,
                    static_word(b256_u256(U256::from(fee)), CallArgRole::TickOrParam),
                    receiver,
                    expiry,
                    amount,
                    minimum,
                    static_word(b256_u256(limit_sqrt_p), CallArgRole::TickOrParam),
                ],
            )
        }
        SwapVenueEncoding::LiquidityBookV20 { bin_step, .. } => {
            if bin_step == 0 {
                return Err(invalid("bin_step must be positive"));
            }
            let bins = (vec![U256::from(bin_step)],).abi_encode_params();
            let tail = bins
                .get(32..)
                .ok_or_else(|| invalid("missing bin steps tail"))?;
            (
                swapExactTokensForTokensCall::SELECTOR,
                vec![
                    amount,
                    minimum,
                    pinned_dynamic_tail(
                        Bytes::copy_from_slice(tail),
                        CallArgRole::GenericStaticWord,
                    ),
                    path(),
                    receiver,
                    expiry,
                ],
            )
        }
        SwapVenueEncoding::ConvexSidechainBooster {
            booster,
            reward_pool,
            pid,
            is_deposit,
        } => {
            require_nonzero_venue_addr(booster, index, venue, "booster")?;
            require_nonzero_venue_addr(reward_pool, index, venue, "reward pool")?;
            let receipt = if is_deposit { output } else { input };
            if receipt != reward_pool {
                return Err(invalid("receipt token must be the sidechain reward pool"));
            }
            // Booster.withdrawTo authenticates the reward pool. The holder burns shares through
            // the reward pool's public withdraw, which calls Booster.withdrawTo internally.
            if is_deposit {
                (
                    ISidechainBooster::depositCall::SELECTOR,
                    vec![
                        static_word(b256_u256(U256::from(pid)), CallArgRole::TickOrParam),
                        amount,
                    ],
                )
            } else {
                (
                    ISidechainRewardPool::withdrawCall::SELECTOR,
                    vec![
                        amount,
                        static_word(b256_u256(U256::ZERO), CallArgRole::GenericStaticWord),
                    ],
                )
            }
        }
        SwapVenueEncoding::ConvexCrvDepositor { lock, .. } => (
            ICrvDepositor::depositCall::SELECTOR,
            vec![
                amount,
                static_word(
                    b256_u256(U256::from(u8::from(lock))),
                    CallArgRole::GenericStaticWord,
                ),
            ],
        ),
        SwapVenueEncoding::CurveLiquidity {
            abi,
            coin_index,
            coin_count,
            is_deposit,
            ..
        } => {
            if coin_index >= coin_count || !abi.accepts_coin_count(coin_count) {
                return Err(invalid(
                    "coin index or coin count is invalid for this Curve ABI",
                ));
            }
            curve_liquidity(
                abi, coin_index, coin_count, is_deposit, amount, minimum, receiver,
            )
        }
        _ => return Err(invalid("unknown dedicated wire ABI")),
    };
    Ok(build_call(target, selector, args))
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "the venue flag selects a Curve mint or burn"
)]
fn curve_liquidity(
    abi: CurveLiquidityAbi,
    coin_index: u8,
    coin_count: u8,
    is_deposit: bool,
    amount: CallArg,
    minimum: CallArg,
    receiver: CallArg,
) -> ([u8; 4], Vec<CallArg>) {
    let zero = || static_word(b256_u256(U256::ZERO), CallArgRole::GenericStaticWord);
    if !is_deposit {
        let mut args = vec![
            amount,
            static_word(b256_u256(U256::from(coin_index)), CallArgRole::TickOrParam),
            minimum,
        ];
        if abi == CurveLiquidityAbi::TricryptoNgWeth {
            args.push(zero());
        }
        if abi.has_receiver() {
            args.push(receiver);
        }
        let selector = match abi {
            CurveLiquidityAbi::StableNg => IStableNg::remove_liquidity_one_coinCall::SELECTOR,
            CurveLiquidityAbi::StableLegacy { .. } => {
                IStableLegacy::remove_liquidity_one_coinCall::SELECTOR
            }
            CurveLiquidityAbi::CryptoLegacy => {
                ICryptoLegacy::remove_liquidity_one_coinCall::SELECTOR
            }
            CurveLiquidityAbi::CryptoNg => ICryptoNg::remove_liquidity_one_coinCall::SELECTOR,
            CurveLiquidityAbi::TricryptoNgWeth => {
                ITricryptoNgWeth::remove_liquidity_one_coinCall::SELECTOR
            }
        };
        return (selector, args);
    }
    let mut amounts: Vec<_> = (0..coin_count).map(|_| zero()).collect();
    if let Some(coin) = amounts.get_mut(usize::from(coin_index)) {
        *coin = amount;
    }
    if abi == CurveLiquidityAbi::StableNg {
        let mut tail =
            Vec::with_capacity(32usize.saturating_mul(usize::from(coin_count).saturating_add(1)));
        tail.extend_from_slice(&U256::from(coin_count).to_be_bytes::<32>());
        for amount in amounts {
            if let CallArg::StaticWord { word, .. } = amount {
                tail.extend_from_slice(word.as_slice());
            }
        }
        return (
            IStableNg::add_liquidityCall::SELECTOR,
            vec![
                pinned_dynamic_tail(Bytes::from(tail), CallArgRole::GenericStaticWord),
                minimum,
                receiver,
            ],
        );
    }
    amounts.push(minimum);
    if abi == CurveLiquidityAbi::TricryptoNgWeth {
        amounts.push(zero());
    }
    if abi.has_receiver() {
        amounts.push(receiver);
    }
    let selector = match (abi, coin_count) {
        (CurveLiquidityAbi::TricryptoNgWeth, _) => ITricryptoNgWeth::add_liquidityCall::SELECTOR,
        (CurveLiquidityAbi::CryptoNg, 2) => ICryptoNg::add_liquidity_0Call::SELECTOR,
        (CurveLiquidityAbi::CryptoNg, _) => ICryptoNg::add_liquidity_1Call::SELECTOR,
        (_, 2) => IStableLegacy::add_liquidity_0Call::SELECTOR,
        (_, 3) => IStableLegacy::add_liquidity_1Call::SELECTOR,
        _ => IStableLegacy::add_liquidity_2Call::SELECTOR,
    };
    (selector, amounts)
}
