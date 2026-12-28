//! Fee accrual by a trader key (design §11.3, ADR-003 C7).
//!
//! Trading fees accrue in a proof only through real swaps signed by a second fresh key, the trader,
//! and the blocks those swaps mine: this module never moves the clock. [`trade`] runs round trips
//! through one pinned concentrated-liquidity pool by Metarouter `CL_SWAP_EXACT_IN` commands, each
//! paid under an exact approval, and reports the volume and the pool's fees owed to its gauge
//! (`gaugeFees()`), the voters' share of the trading fees.
//!
//! [`fee_yield`] turns a stake's fee revenue and the volume that earned it into a yield per unit
//! of volume, in parts per billion; the `sAERO` fact proof records it for low-vote stock-pool gauges
//! so the DS-4b fixtures can size the volume that crosses their threshold (task 10.2, PR-57).

use alloy_primitives::{Address, Bytes, U256, U512};
use alloy_sol_types::SolCall;
use hpm_rpc::SnapshotHeader;

use crate::BlockStamp;
use crate::abi::{CL_SWAP_EXACT_IN, approveCall, gaugeFeesCall, token0Call};
use crate::accounts::{ProofRole, admit_account};
use crate::error::ForkProofError;
use crate::funding::{FreshKey, metarouter_execute_call, swap_exact_in_input};
use crate::harness::EphemeralAnvilHarness;
use crate::pins::PinnedContract;

/// Seconds a trader swap stays valid after the head it was built at.
const TRADE_DEADLINE_SECS: u64 = 3_600;

/// Parts per billion: the unit of [`FeeYield::yield_ppb`].
const PPB: u64 = 1_000_000_000;

/// A pool a trader swaps through, and the two tokens it trades.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TradeRoute {
    /// The router row (the Metarouter).
    pub router: &'static PinnedContract,
    /// The CL pool row.
    pub pool: &'static PinnedContract,
    /// The token the trader holds and sells first.
    pub token_a: &'static PinnedContract,
    /// The token the trader buys, then sells back.
    pub token_b: &'static PinnedContract,
}

impl TradeRoute {
    /// Round trips `token_a` → `token_b` → `token_a` through `pool` by `router`.
    #[must_use]
    pub const fn new(
        router: &'static PinnedContract,
        pool: &'static PinnedContract,
        token_a: &'static PinnedContract,
        token_b: &'static PinnedContract,
    ) -> Self {
        Self {
            router,
            pool,
            token_a,
            token_b,
        }
    }
}

/// Fees a pool owes its gauge, per pool token (`gaugeFees()`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct GaugeFees {
    /// Owed in the pool's `token0`.
    pub token0: u128,
    /// Owed in the pool's `token1`.
    pub token1: u128,
}

/// What a trader's round trips did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccrualReport {
    /// Swaps sent (two per round trip).
    pub swaps: u32,
    /// `token_a` sold into the pool, summed over the swaps.
    pub sold_a: U256,
    /// `token_b` sold into the pool, summed over the swaps.
    pub sold_b: U256,
    /// Whether `token_a` is the pool's `token0`.
    pub a_is_token0: bool,
    /// The pool's fees owed to its gauge before the first swap.
    pub gauge_fees_before: GaugeFees,
    /// The same after the last swap.
    pub gauge_fees_after: GaugeFees,
    /// The head before the first swap.
    pub first: BlockStamp,
    /// The head after the last swap.
    pub last: BlockStamp,
}

impl AccrualReport {
    /// The gauge's fees that the swaps accrued, per pool token. A gauge that collected in between
    /// would show less; nothing collects during [`trade`].
    #[must_use]
    pub const fn accrued(&self) -> GaugeFees {
        GaugeFees {
            token0: self
                .gauge_fees_after
                .token0
                .saturating_sub(self.gauge_fees_before.token0),
            token1: self
                .gauge_fees_after
                .token1
                .saturating_sub(self.gauge_fees_before.token1),
        }
    }

    /// Whether the voters' share of the fees grew in both pool tokens.
    #[must_use]
    pub const fn fees_grew_in_both_tokens(&self) -> bool {
        let accrued = self.accrued();
        accrued.token0 > 0 && accrued.token1 > 0
    }
}

/// Fee revenue per unit of trading volume, both in one quote token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FeeYield {
    /// Volume traded, valued in the quote token.
    pub volume_quote: U256,
    /// Fees earned over that volume, valued in the quote token.
    pub earned_quote: U256,
    /// `⌊earned · 10⁹ / volume⌋`: fee revenue per unit of volume, in parts per billion.
    pub yield_ppb: U256,
}

/// The yield of `earned_quote` over `volume_quote` (design §14, "`sAERO` fee revenue for a fresh
/// stake is tiny"; the spike earned about 0.0002 USDC for about $28k of volume).
///
/// # Errors
///
/// Returns [`ForkProofError::AssertionFailed`] for zero volume or an overflowing product.
pub fn fee_yield(volume_quote: U256, earned_quote: U256) -> Result<FeeYield, ForkProofError> {
    let yield_ppb = earned_quote
        .checked_mul(U256::from(PPB))
        .and_then(|scaled| scaled.checked_div(volume_quote))
        .ok_or_else(|| ForkProofError::AssertionFailed {
            detail: format!("no fee yield for {earned_quote} over a volume of {volume_quote}"),
        })?;
    Ok(FeeYield {
        volume_quote,
        earned_quote,
        yield_ppb,
    })
}

/// Which pool token a value is expressed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "a pool has exactly two tokens")]
pub enum QuoteToken {
    /// The pool's `token0`.
    Token0,
    /// The pool's `token1`.
    Token1,
}

/// The value of `amount0` of `token0` plus `amount1` of `token1` in the `quote` token.
///
/// The pool price is `sqrt_price_x96` (`√(token1 per token0) · 2⁹⁶`), and the value is rounded
/// down. `None` on overflow or a zero price, in either quote token.
#[must_use]
pub fn quote_value(
    amount0: U256,
    amount1: U256,
    sqrt_price_x96: U256,
    quote: QuoteToken,
) -> Option<U256> {
    if sqrt_price_x96.is_zero() {
        return None;
    }
    let price_x192 = U512::from(sqrt_price_x96).checked_mul(U512::from(sqrt_price_x96))?;
    let q192 = U512::from(1_u8).checked_shl(192)?;
    let converted = match quote {
        // token0 per token1 = 2¹⁹² / sqrtP².
        QuoteToken::Token0 => U512::from(amount1)
            .checked_mul(q192)?
            .checked_div(price_x192)?,
        // token1 per token0 = sqrtP² / 2¹⁹².
        QuoteToken::Token1 => U512::from(amount0)
            .checked_mul(price_x192)?
            .checked_div(q192)?,
    };
    let own = match quote {
        QuoteToken::Token0 => amount0,
        QuoteToken::Token1 => amount1,
    };
    U256::checked_from_limbs_slice(converted.as_limbs())?.checked_add(own)
}

/// The pool's fees owed to its gauge at block `at` (`gaugeFees()`).
async fn gauge_fees_at(
    harness: &EphemeralAnvilHarness,
    pool: Address,
    at: BlockStamp,
) -> Result<GaugeFees, ForkProofError> {
    let fees = harness.read_at(pool, &gaugeFeesCall {}, at).await?;
    Ok(GaugeFees {
        token0: fees.token0,
        token1: fees.token1,
    })
}

/// A header's block number, hash and timestamp.
const fn stamp(head: &SnapshotHeader) -> BlockStamp {
    BlockStamp::new(head.block_number, head.block_hash, head.timestamp)
}

/// Runs `rounds` round trips through `route` from `trader`: each sells the trader's whole balance
/// of `token_a` for `token_b`, then the whole balance of `token_b` back, under exact approvals.
///
/// The trader must already hold `token_a` (funded by [`crate::funding::fund`]). No clock RPC is
/// sent: fees accrue only through these signed swaps and the blocks they mine (ADR-003 C7).
///
/// # Errors
///
/// Returns [`ForkProofError::AccountRefused`] when the trader is not admitted as a trader,
/// [`ForkProofError::AssertionFailed`] when a pinned contract differs from its pin, the trader
/// holds nothing to sell, a swap reverts or delivers nothing, and RPC errors as they come.
pub async fn trade(
    harness: &EphemeralAnvilHarness,
    trader: &FreshKey,
    route: &TradeRoute,
    rounds: u16,
) -> Result<AccrualReport, ForkProofError> {
    admit_account(trader.address(), ProofRole::Trader)?;
    let head = harness.latest_header().await?;
    let first = stamp(&head);
    let pins = [route.router, route.pool, route.token_a, route.token_b];
    let (pins_res, token0_res, gauge_fees_before_res) = tokio::join!(
        PinnedContract::check_all_live_at(&pins, harness, &head),
        harness.read_at(route.pool.address, &token0Call {}, first),
        gauge_fees_at(harness, route.pool.address, first),
    );
    pins_res?;
    let swaps =
        u32::from(rounds)
            .checked_mul(2)
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: format!("{rounds} round trips overflow the swap count"),
            })?;
    let token0 = token0_res?;
    let gauge_fees_before = gauge_fees_before_res?;
    let mut sold = (U256::ZERO, U256::ZERO);
    for _ in 0..rounds {
        let a = swap_all(harness, trader, route, route.token_a).await?;
        let b = swap_all(harness, trader, route, route.token_b).await?;
        sold = (checked_sum(sold.0, a)?, checked_sum(sold.1, b)?);
    }
    let last = stamp(&harness.latest_header().await?);
    let gauge_fees_after = gauge_fees_at(harness, route.pool.address, last).await?;
    let report = AccrualReport {
        swaps,
        sold_a: sold.0,
        sold_b: sold.1,
        a_is_token0: token0 == route.token_a.address,
        gauge_fees_before,
        gauge_fees_after,
        first,
        last,
    };
    tracing::info!(?report, pool = route.pool.name, "trader round trips done");
    Ok(report)
}

/// Sells the trader's whole balance of `sell` through the route's pool; returns the amount sold.
async fn swap_all(
    harness: &EphemeralAnvilHarness,
    trader: &FreshKey,
    route: &TradeRoute,
    sell: &PinnedContract,
) -> Result<U256, ForkProofError> {
    let head = harness.latest_header().await?;
    let amount = harness
        .query_erc20_balance(&head, sell.address, trader.address())
        .await?;
    if amount.is_zero() {
        return Err(ForkProofError::AssertionFailed {
            detail: format!("the trader holds no {} to sell", sell.name),
        });
    }
    let approve = approveCall {
        spender: route.router.address,
        amount,
    };
    harness
        .send_ok(
            trader.signer(),
            sell.address,
            Bytes::from(approve.abi_encode()),
            U256::ZERO,
        )
        .await?;
    let call = metarouter_execute_call(
        &[CL_SWAP_EXACT_IN],
        vec![swap_exact_in_input(
            vec![route.pool.address],
            sell.address,
            amount,
            U256::from(1_u8),
            trader.address(),
        )],
        head.timestamp.saturating_add(TRADE_DEADLINE_SECS),
    );
    harness
        .send_ok(trader.signer(), route.router.address, call, U256::ZERO)
        .await?;
    Ok(amount)
}

fn checked_sum(sum: U256, add: U256) -> Result<U256, ForkProofError> {
    sum.checked_add(add)
        .ok_or_else(|| ForkProofError::AssertionFailed {
            detail: String::from("trade volume overflows"),
        })
}

#[cfg(test)]
mod tests {
    use alloy_primitives::B256;

    use super::*;
    use crate::funding::{FundingLeg, fund};
    use crate::pins::{ForkScenario, base};

    /// `sqrtPriceX96` of the USDC / `NVDAc` pool at the pin (token0 USDC, 6 decimals; token1 `NVDAc`,
    /// 8 decimals): about 0.6608 `NVDAc` units per USDC unit, `NVDAc` near 151 USDC.
    const NVDA_SQRT_PRICE_X96: u128 = 64_401_628_626_314_348_690_678_508_489;

    #[test]
    fn accrual_fee_yield_is_parts_per_billion_of_volume() {
        // The spike: about 0.0002 USDC (200 units) earned on about $28k (28e9 units) of volume.
        let spike = fee_yield(U256::from(28_000_000_000_u64), U256::from(200_u64)).unwrap();
        assert_eq!(
            spike.yield_ppb,
            U256::from(7_u8),
            "200 / 28e9 = 7.1 ppb, rounded down"
        );
        assert_eq!(
            fee_yield(U256::from(1_000_u64), U256::from(1_000_u64))
                .unwrap()
                .yield_ppb,
            U256::from(PPB),
            "all of the volume is a billion parts per billion"
        );
        assert!(
            fee_yield(U256::ZERO, U256::from(1_u8)).is_err(),
            "no volume"
        );
        assert!(fee_yield(U256::from(1_u8), U256::MAX).is_err(), "overflow");
    }

    #[test]
    fn accrual_quote_value_prices_the_other_token_at_the_pool_price() {
        let sqrt = U256::from(NVDA_SQRT_PRICE_X96);
        // 1 NVDAc (1e8 units) in USDC units: 1e8 · 2^192 / sqrtP² ≈ 151.3 USDC.
        let one_nvda = quote_value(
            U256::ZERO,
            U256::from(100_000_000_u64),
            sqrt,
            QuoteToken::Token0,
        )
        .unwrap();
        assert!(
            (150_000_000_u64..153_000_000).contains(&one_nvda.to::<u64>()),
            "{one_nvda}"
        );
        // 151.3 USDC back in NVDAc units is about 1e8, rounded down twice at most.
        let back = quote_value(one_nvda, U256::ZERO, sqrt, QuoteToken::Token1).unwrap();
        assert!(
            (99_999_990_u64..=100_000_000).contains(&back.to::<u64>()),
            "{back}"
        );
        // The quote token's own amount is added as is.
        assert_eq!(
            quote_value(U256::from(5_u8), U256::ZERO, sqrt, QuoteToken::Token0),
            Some(U256::from(5_u8))
        );
        assert_eq!(
            quote_value(
                U256::from(1_u8),
                U256::from(1_u8),
                U256::ZERO,
                QuoteToken::Token0
            ),
            None,
            "a zero price values nothing"
        );
        assert_eq!(
            quote_value(
                U256::from(1_u8),
                U256::from(1_u8),
                U256::ZERO,
                QuoteToken::Token1
            ),
            None,
            "a zero price values nothing in token1 either"
        );
        assert_eq!(
            quote_value(U256::MAX, U256::ZERO, U256::MAX, QuoteToken::Token1),
            None,
            "an overflowing value is refused"
        );
    }

    #[test]
    fn accrual_report_accrues_saturating_per_token() {
        let report = AccrualReport {
            swaps: 4,
            sold_a: U256::from(10_u8),
            sold_b: U256::from(20_u8),
            a_is_token0: true,
            gauge_fees_before: GaugeFees {
                token0: 7,
                token1: 9,
            },
            gauge_fees_after: GaugeFees {
                token0: 12,
                token1: 9,
            },
            first: BlockStamp::new(1, B256::repeat_byte(1), 10),
            last: BlockStamp::new(9, B256::repeat_byte(9), 26),
        };
        assert_eq!(
            report.accrued(),
            GaugeFees {
                token0: 5,
                token1: 0
            }
        );
        assert!(!report.fees_grew_in_both_tokens());
        let collected = AccrualReport {
            gauge_fees_after: GaugeFees {
                token0: 1,
                token1: 10,
            },
            ..report
        };
        assert_eq!(
            collected.accrued().token0,
            0,
            "a collection never underflows"
        );
        assert!(!collected.fees_grew_in_both_tokens());
    }

    /// The module moves time only by the blocks its signed swaps mine: it names no clock control
    /// (ADR-003 C7). The needles are built at run time so this test does not name them either.
    #[test]
    fn accrual_sends_no_clock_rpc() {
        let source = include_str!("accrual.rs");
        let code = source.split("#[cfg(test)]").next().unwrap_or_default();
        for needle in [
            ["Chain", "Clock"].concat(),
            ["crate::", "clock"].concat(),
            ["evm", "_"].concat(),
            ["anvil", "_"].concat(),
        ] {
            assert!(!code.contains(&needle), "accrual.rs names {needle}");
        }
    }

    /// Ether the trader starts with.
    const TRADER_WEI: u128 = 3_000_000_000_000_000_000;
    /// Ether the trader turns into USDC.
    const TRADER_USDC_WEI: u128 = 2_000_000_000_000_000_000;

    /// Fees on a chosen pool grow after real swaps by a second fresh key, the trader, with no clock
    /// RPC: only signed swaps and the blocks they mine (design §11.3, ADR-003 C7).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "live network RPC fork"]
    async fn accrual_live_trader_swaps_grow_the_pools_gauge_fees() {
        let cfg = ForkScenario::FeeAccrual.launch_config().unwrap();
        let harness = EphemeralAnvilHarness::spawn(cfg).await.unwrap();
        let holder = FreshKey::generate(ProofRole::Holder).unwrap();
        let trader = FreshKey::generate(ProofRole::Trader).unwrap();
        assert_ne!(holder.address(), trader.address(), "a second fresh key");
        fund(
            &harness,
            &trader,
            &[
                FundingLeg::Native {
                    wei: U256::from(TRADER_WEI),
                },
                FundingLeg::UniswapV3ExactIn {
                    router: &base::SWAP_ROUTER02,
                    token_in: &base::WETH9,
                    token_out: &base::USDC,
                    fee: 500,
                    amount: U256::from(TRADER_USDC_WEI),
                    min_out: U256::from(1_000_000_000_u64),
                },
            ],
        )
        .await
        .unwrap();
        let route = TradeRoute::new(
            &base::METAROUTER,
            &base::USDC_NVDAC_CL_POOL,
            &base::USDC,
            &base::NVDAC,
        );
        let report = trade(&harness, &trader, &route, 2).await.unwrap();
        println!("{report:?}");
        assert_eq!(report.swaps, 4);
        assert!(report.a_is_token0, "USDC is the pool's token0");
        assert!(
            report.fees_grew_in_both_tokens(),
            "the voters' share grew in both tokens: {:?}",
            report.accrued()
        );
        assert_eq!(
            report.last.number,
            report.first.number + 8,
            "eight signed transactions (an approval and a swap per swap) mined eight blocks, nothing else"
        );
        assert!(
            report.last.timestamp >= report.first.timestamp,
            "time never runs backward"
        );
        assert!(
            report.last.timestamp - report.first.timestamp < 3_600,
            "the swaps' blocks span wall-clock seconds, no clock move"
        );
    }
}
