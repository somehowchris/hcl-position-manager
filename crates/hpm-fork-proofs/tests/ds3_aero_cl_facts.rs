//! The post-merger CL gauge facts on a pinned Base fork, from fresh keys (design §9.5, DD-26,
//! §11.8; task 10.4).
//!
//! Example 02 (DS-4) compounds a staked USDC / USDT position, and DS-3's `aero.cl_position`
//! provider manages it. Before either depends on the post-merger gauge, this proof executes what
//! they assume, on the pool and gauge pinned for them ([`measured::DS4_COMPOUND_FIXTURE`]):
//!
//! - the gauge is registered, activated and funded (an emission cap), a clone of the pinned
//!   implementation, and its rewards manager is the one the registry attests;
//! - a fresh key mints an in-range position and stakes it;
//! - staked liquidity earns per-second emissions while the pool's trading fees go to the voters:
//!   a trader key's swaps grow the gauge's fees, and the position collects none (its balances
//!   and its `tokensOwed` stay at zero across the unstake and the increase);
//! - a claim or withdrawal within `minStakeBlocks` of a deposit forfeits every emission
//!   (`penaltyRate` 100 % at the pin), so `earned` reads zero in a later block inside the window;
//!   every restake starts the count again, and a claim right after one pays nothing and emits
//!   the penalty for what accrued;
//! - one [`ChainClock::advance`] with `ThresholdCrossed { max_secs }` evidence takes the position
//!   from "nothing due" to a due harvest under `threshold_optimal` (DD-08), costed as design
//!   §5.4.2 does (base fee plus priority fee per gas, plus the L1 data fee); the clock refuses an
//!   advance beyond the fixture's bound before it moves (ADR-003 C5 (c));
//! - `claimEmissions(holder, holder)` pays AERO by a mint (a `Transfer` from the zero address,
//!   equal to the gauge's `EmissionsClaimed`), not by a transfer from the gauge;
//! - `gauge.withdraw(id)` pays the accrued emissions the same way; `increaseLiquidity` on a
//!   staked position reverts with `NG` even under exact allowances, while the same call returns
//!   once the position is unstaked; unstake → `increaseLiquidity` → restake succeeds;
//! - `CL_SWAP_EXACT_IN` through two pools in one command.
//!
//! Every contract is a [`pins::base`] row checked live against its codehash. The clock moves once,
//! through [`ChainClock`]; everything else is signed transactions and the blocks they mine.
//!
//! Environment: `HPM_BASE_FORK_URL` (default `https://mainnet.base.org`) and the pinned base-anvil
//! build from `scripts/base-anvil/install.sh`.

#![expect(
    clippy::expect_used,
    reason = "a live fork proof asserts its setup invariants loudly"
)]
#![expect(
    clippy::print_stdout,
    reason = "the proof prints its ledger of checks and its measurements"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use alloy_primitives::aliases::{I24, U160};
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_rpc_types_eth::TransactionReceipt;
use alloy_sol_types::{Revert, SolCall, SolError, SolEvent};
use hpm_domain::Bps;
use hpm_fork_proofs::abi::{
    BALANCE_CHECK, CL_SWAP_EXACT_IN, Transfer, approveCall, balanceOfCall, slot0Call,
};
use hpm_fork_proofs::accrual::{QuoteToken, TradeRoute, quote_value, trade};
use hpm_fork_proofs::funding::{
    FreshKey, FundingLeg, Spend, balance_check_input, fund, metarouter_execute_call,
    swap_exact_in_input,
};
use hpm_fork_proofs::pins::{BASE_DENIM_PIN_TIMESTAMP, PinnedContract, base, measured};
use hpm_fork_proofs::{
    BlockReads, BlockStamp, CallOutcome, ChainClock, EphemeralAnvilHarness, ForkProofError,
    ForkScenario, GateDirection, GateEvidence, GateObservation, GateProbe, GateReading,
    PlanExpectation, ProofRole,
};

/// The fixture this proof measures.
const FIXTURE: measured::ClCompoundFixture = measured::DS4_COMPOUND_FIXTURE;
/// Ether the holder starts with (the fixture's funding plus gas).
const HOLDER_WEI: u128 = 3_000_000_000_000_000_000;
/// Ether the trader starts with, and how much of it becomes USDC.
const TRADER_WEI: u128 = 2_000_000_000_000_000_000;
const TRADER_USDC_WEI: u128 = 1_000_000_000_000_000_000;
/// Seconds a router or position call stays valid after the head it was built at.
const DEADLINE_SECS: u64 = 3_600;
/// Seconds base-anvil must stamp between the deposit and the rate estimate. The fork's clock
/// runs at wall-clock speed, so the proof waits out whatever the trader's blocks did not span.
const MIN_RATE_WINDOW_SECS: u64 = 3;
/// Seconds base-anvil stamps between a deposit and the block in which `earned` must still read
/// zero, so the read is not the deposit's own block.
const WINDOW_READ_SECS: u64 = 2;
/// The advance overshoots the estimated crossing by this many percent, plus a minute.
const ADVANCE_MARGIN_PERCENT: u64 = 5;
const ADVANCE_MARGIN_SECS: u64 = 60;
/// Parts per million: the unit of the position's staked share.
const PPM: u64 = 1_000_000;
/// Bytes an unsigned EIP-1559 transaction adds to its calldata, at most: the type byte, the list
/// header, chain id, nonce, both fees, gas limit, recipient, value, the data header and an empty
/// access list. `getL1FeeUpperBound` adds the signature itself.
const UNSIGNED_TX_ENVELOPE_BYTES: usize = 140;

/// The protocol calls this proof asserts on, declared next to their assertions (`src/abi.rs`).
mod iface {
    use alloy_sol_types::sol;

    sol! {
        /// The CL position manager (an ERC-721 of positions).
        interface INfpm {
            struct MintParams { address token0; address token1; int24 tickSpacing; int24 tickLower; int24 tickUpper; uint256 amount0Desired; uint256 amount1Desired; uint256 amount0Min; uint256 amount1Min; address recipient; uint256 deadline; uint160 sqrtPriceX96; }
            struct IncreaseLiquidityParams { uint256 tokenId; uint256 amount0Desired; uint256 amount1Desired; uint256 amount0Min; uint256 amount1Min; uint256 deadline; }
            function mint(MintParams params) external payable returns (uint256 tokenId, uint128 liquidity, uint256 amount0, uint256 amount1);
            function increaseLiquidity(IncreaseLiquidityParams params) external payable returns (uint128 liquidity, uint256 amount0, uint256 amount1);
            function positions(uint256 tokenId) external view returns (uint96 nonce, address operator, address token0, address token1, int24 tickSpacing, int24 tickLower, int24 tickUpper, uint128 liquidity, uint256 feeGrowthInside0LastX128, uint256 feeGrowthInside1LastX128, uint128 tokensOwed0, uint128 tokensOwed1);
            function ownerOf(uint256 tokenId) external view returns (address);
            function approve(address to, uint256 tokenId) external;
            event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
            event IncreaseLiquidity(uint256 indexed tokenId, uint128 liquidity, uint256 amount0, uint256 amount1, int24 tickLower, int24 tickUpper);
        }

        /// The post-merger CL gauge.
        interface IClGauge {
            function deposit(uint256 tokenId) external;
            function withdraw(uint256 tokenId) external;
            function claimEmissions(address account, address recipient) external;
            function earned(address account) external view returns (uint256);
            function depositBlock(uint256 tokenId) external view returns (uint256);
            function stakedContains(address depositor, uint256 tokenId) external view returns (bool);
            function pool() external view returns (address);
            function votingRewardsManager() external view returns (address);
            event EmissionsClaimed(address indexed account, uint256 indexed tokenId, address indexed recipient, uint256 rewardAmount);
            event EarlyWithdrawPenalty(address indexed account, uint256 indexed tokenId, uint256 penalty);
        }

        /// The CL gauge factory's early-claim penalty.
        interface IClGaugeFactory {
            struct PenaltyConfig { uint256 minStakeBlocks; uint256 penaltyRate; }
            function effectivePenaltyConfig(address gauge) external view returns (PenaltyConfig memory);
            function MAX_PIPS() external view returns (uint256);
        }

        /// The registry that maps pools to gauges and caps their emissions.
        interface IFactoryRegistry {
            function targetToGauge(address target) external view returns (address);
            function gaugeToRewards(address gauge) external view returns (address);
            function emissionCap(address gauge) external view returns (uint128);
        }

        /// The `LeafVoter`'s gauge status.
        interface ILeafVoter {
            function isActivated(address gauge) external view returns (bool);
        }

        /// A CL pool's staked liquidity.
        interface IClPool {
            function stakedLiquidity() external view returns (uint128);
            function tickSpacing() external view returns (int24);
        }

        /// The OP-stack L1 data fee oracle.
        interface IGasPriceOracle {
            function getL1FeeUpperBound(uint256 unsignedTxSize) external view returns (uint256);
        }
    }
}

use iface::{
    IClGauge, IClGaugeFactory, IClPool, IFactoryRegistry, IGasPriceOracle, ILeafVoter, INfpm,
};

// ------------------------------------------------------------------ pure helpers (unit-tested)

/// `threshold_optimal` (DD-08): harvest iff `accrued² ≥ cost · (2 · principal + cost)`. `None`
/// on overflow.
///
/// Mirrors `hpm_kernel::compound_threshold_met` (Kernel D, Z3/Creusot-verified); this crate has
/// no `hpm-kernel` dependency (PR-10 defect D6), and the follow-up that adds it calls the kernel
/// here and re-derives [`measured::ClCompoundFixture::threshold_max_secs`] through it.
fn harvest_due(accrued: U256, cost: U256, principal: U256) -> Option<bool> {
    let lhs = accrued.checked_mul(accrued)?;
    let rhs = cost.checked_mul(principal.checked_mul(U256::from(2_u8))?.checked_add(cost)?)?;
    Some(lhs >= rhs)
}

/// The least `accrued` that makes a harvest due: `⌈√(cost · (2 · principal + cost))⌉`, the
/// inverse of [`harvest_due`] (the same kernel mirror). `None` on overflow.
fn harvest_threshold(cost: U256, principal: U256) -> Option<U256> {
    let product = cost.checked_mul(principal.checked_mul(U256::from(2_u8))?.checked_add(cost)?)?;
    let root = product.root(2);
    if root.checked_mul(root)? == product {
        Some(root)
    } else {
        root.checked_add(U256::from(1_u8))
    }
}

/// The harvest's cost in wei (design §5.4.2): `gas · (base fee + priority fee) + l1_fee`. `None`
/// on overflow.
fn harvest_cost_wei(gas: u64, base_fee: u128, priority_fee: u128, l1_fee: u128) -> Option<U256> {
    let price = U256::from(base_fee).checked_add(U256::from(priority_fee))?;
    U256::from(gas)
        .checked_mul(price)?
        .checked_add(U256::from(l1_fee))
}

/// Seconds of accrual at `rate` per second that take `earned` to `needed`, with the proof's
/// margin: `⌈(needed − earned) / rate⌉ · (100 + m) / 100 + 60`. `None` when the rate is zero.
fn advance_secs(needed: U256, earned: U256, rate: U256) -> Option<u64> {
    if rate.is_zero() {
        return None;
    }
    let secs = needed.saturating_sub(earned).div_ceil(rate);
    let padded = secs
        .checked_mul(U256::from(100 + ADVANCE_MARGIN_PERCENT))?
        .checked_div(U256::from(100_u8))?
        .checked_add(U256::from(ADVANCE_MARGIN_SECS))?;
    u64::try_from(padded).ok()
}

/// `after − before` for a balance or an accrual that may only grow here: a shrink fails with
/// `what` instead of wrapping (U256 `-` wraps silently).
const fn grew(after: U256, before: U256, what: &str) -> U256 {
    after.checked_sub(before).expect(what)
}

/// Whether `outcome` is a revert with the Solidity reason string `reason` (`Error(string)`).
fn reverted_with_reason(outcome: &CallOutcome, reason: &str) -> bool {
    matches!(outcome, CallOutcome::Reverted(data)
        if Revert::abi_decode(data).is_ok_and(|revert| revert.reason == reason))
}

/// The AERO amounts minted to `recipient` in `receipt` (`Transfer` from the zero address).
fn aero_minted_to(receipt: &TransactionReceipt, recipient: Address) -> U256 {
    receipt
        .logs()
        .iter()
        .filter(|log| log.address() == base::AERO.address)
        .filter_map(|log| Transfer::decode_log_data(log.data()).ok())
        .filter(|event| event.from.is_zero() && event.to == recipient)
        .map(|event| event.value)
        .sum()
}

/// AERO transferred out of `from` in `receipt`.
fn aero_sent_by(receipt: &TransactionReceipt, from: Address) -> U256 {
    receipt
        .logs()
        .iter()
        .filter(|log| log.address() == base::AERO.address)
        .filter_map(|log| Transfer::decode_log_data(log.data()).ok())
        .filter(|event| event.from == from)
        .map(|event| event.value)
        .sum()
}

/// The gauge's `EmissionsClaimed` amounts for `id` paid to `recipient` in `receipt`.
fn emissions_claimed(receipt: &TransactionReceipt, id: U256, recipient: Address) -> U256 {
    receipt
        .logs()
        .iter()
        .filter(|log| log.address() == FIXTURE.gauge.address)
        .filter_map(|log| IClGauge::EmissionsClaimed::decode_log_data(log.data()).ok())
        .filter(|event| event.tokenId == id && event.recipient == recipient)
        .map(|event| event.rewardAmount)
        .sum()
}

// ------------------------------------------------------------------ the fork and its parties

/// The proof's ledger: every named check that passed, in order, and the harvest path it paid.
#[derive(Debug, Default)]
struct Ledger {
    checks: Vec<&'static str>,
    /// Gas of the EOA harvest path's transactions.
    harvest_gas: u64,
    /// The harvest path's transactions, for their L1 data fee.
    harvest_txs: Vec<B256>,
}

impl Ledger {
    fn ok(&mut self, check: &'static str) {
        self.checks.push(check);
        println!("   ok {:>2}  {check}", self.checks.len());
    }

    fn harvest(&mut self, receipt: &TransactionReceipt) {
        self.harvest_gas = self.harvest_gas.saturating_add(receipt.gas_used);
        self.harvest_txs.push(receipt.transaction_hash);
    }
}

/// Bound on concurrent read-only pin/view RPCs issued in a parallel wave.
const MAX_CONCURRENT_READS: usize = 16;

/// The harness's typed reads and signed sends, failing loudly.
struct Fork {
    harness: Arc<EphemeralAnvilHarness>,
}

impl Fork {
    fn harness_ref(&self) -> &EphemeralAnvilHarness {
        self.harness.as_ref()
    }

    async fn call_from<C: SolCall + Sync>(
        &self,
        from: Address,
        to: Address,
        call: &C,
    ) -> CallOutcome {
        self.harness
            .call(from, to, Bytes::from(call.abi_encode()), U256::ZERO)
            .await
            .expect("the node answers eth_call")
    }

    async fn read<C: SolCall + Sync>(&self, to: Address, call: &C) -> C::Return {
        self.harness
            .read(to, call)
            .await
            .expect("the read returns and decodes")
    }

    async fn send(&self, key: &FreshKey, to: Address, input: Bytes) -> TransactionReceipt {
        self.harness
            .send_ok(key.signer(), to, input, U256::ZERO)
            .await
            .expect("the signed transaction succeeds")
    }

    async fn send_call<C: SolCall + Sync>(
        &self,
        key: &FreshKey,
        to: Address,
        call: &C,
    ) -> TransactionReceipt {
        self.send(key, to, Bytes::from(call.abi_encode())).await
    }

    async fn balance(&self, token: &PinnedContract, owner: Address) -> U256 {
        self.read(token.address, &balanceOfCall { account: owner })
            .await
    }

    async fn approve(
        &self,
        key: &FreshKey,
        token: &PinnedContract,
        spender: Address,
        amount: U256,
    ) -> TransactionReceipt {
        self.send_call(key, token.address, &approveCall { spender, amount })
            .await
    }

    async fn allowance(&self, token: &PinnedContract, owner: Address, spender: Address) -> U256 {
        let head = self.harness.latest_header().await.expect("head");
        self.harness
            .query_erc20_allowance(&head, token.address, owner, spender)
            .await
            .expect("allowance")
    }

    async fn head(&self) -> BlockStamp {
        let head = self.harness.latest_header().await.expect("head");
        BlockStamp::new(head.block_number, head.block_hash, head.timestamp)
    }

    async fn sqrt_price(&self, pool: &PinnedContract) -> U256 {
        let slot0 = self.read(pool.address, &slot0Call {}).await;
        U256::from::<U160>(slot0.sqrtPriceX96)
    }

    async fn earned(&self, account: Address) -> U256 {
        self.read(FIXTURE.gauge.address, &IClGauge::earnedCall { account })
            .await
    }

    async fn position(&self, id: U256) -> INfpm::positionsReturn {
        self.read(base::NFPM.address, &INfpm::positionsCall { tokenId: id })
            .await
    }

    /// Waits until base-anvil will stamp its next block later than `after`. The node stamps a
    /// new block from its own clock: the fork's time, moved by every advance, running at
    /// wall-clock speed, never behind the head.
    async fn wait_past(&self, after: u64) {
        let head = self.head().await.timestamp;
        if let Some(behind) = after.checked_sub(head) {
            tokio::time::sleep(Duration::from_millis((behind + 1) * 1_000 + 100)).await;
        }
    }

    /// Mines one block stamped after `after` by a signed no-op of `key` (an approval of
    /// nothing), with no clock RPC.
    async fn mine_after(&self, key: &FreshKey, after: u64) -> BlockStamp {
        self.wait_past(after).await;
        self.approve(key, &base::USDC, base::METAROUTER.address, U256::ZERO)
            .await;
        let head = self.head().await;
        assert!(head.timestamp > after, "the block is stamped after {after}");
        head
    }
}

/// A minted position.
#[derive(Clone, Copy, Debug)]
struct Position {
    id: U256,
    liquidity: u128,
    /// USDC and USDT the mint took.
    amount0: U256,
    amount1: U256,
}

/// The harvest threshold of the fixture, in USDC units (6 decimals) and in AERO-wei.
#[derive(Clone, Copy, Debug)]
struct Threshold {
    cost: U256,
    principal: U256,
    needed_aero: U256,
}

/// Observes `threshold_optimal` for the holder's staked position at the observed block: due once
/// the gauge's `earned`, valued in USDC at the AERO / USDC pool price, reaches the threshold.
/// Both reads name the block the clock observes by its hash, so the observation is that block's.
struct HarvestProbe<'h> {
    harness: &'h EphemeralAnvilHarness,
    holder: Address,
    threshold: Threshold,
}

impl GateProbe for HarvestProbe<'_> {
    async fn observe(&self, reads: &BlockReads<'_>) -> Result<GateReading, ForkProofError> {
        let at = reads.block();
        let earned = self
            .harness
            .read_at(
                FIXTURE.gauge.address,
                &IClGauge::earnedCall {
                    account: self.holder,
                },
                at,
            )
            .await?;
        let slot0 = self
            .harness
            .read_at(base::AERO_USDC_CL_POOL.address, &slot0Call {}, at)
            .await?;
        let sqrt = U256::from::<U160>(slot0.sqrtPriceX96);
        let accrued =
            quote_value(earned, U256::ZERO, sqrt, QuoteToken::Token1).ok_or_else(|| {
                ForkProofError::AssertionFailed {
                    detail: format!("{earned} AERO-wei does not fit a USDC value"),
                }
            })?;
        let due = harvest_due(accrued, self.threshold.cost, self.threshold.principal).ok_or_else(
            || ForkProofError::AssertionFailed {
                detail: String::from("the threshold overflows"),
            },
        )?;
        Ok(GateReading::new(
            at.hash,
            GateObservation::Plan(if due {
                PlanExpectation::Due
            } else {
                PlanExpectation::NothingDue
            }),
        ))
    }
}

// ------------------------------------------------------------------ the scenario's steps

/// Pinned contracts the CL proof calls, checked live before use.
const CL_CONTRACTS: [&PinnedContract; 13] = [
    &base::AERO,
    &base::USDC,
    &base::USDT,
    &base::WETH9,
    &base::NFPM,
    &base::CL_GAUGE_FACTORY,
    &base::FACTORY_REGISTRY,
    &base::LEAF_VOTER,
    &base::METAROUTER,
    &base::AERO_USDC_CL_POOL,
    &base::WETH_USDC_CL_POOL,
    &base::USDC_USDT_CL_POOL,
    &base::GAS_PRICE_ORACLE,
];

/// The pinned gauge is the pool's registered, activated and funded gauge, with the penalty the
/// fixture records.
async fn check_gauge(fork: &Fork, ledger: &mut Ledger) {
    assert_eq!(FIXTURE.pool, &base::USDC_USDT_CL_POOL, "the fixture's pool");
    let gauge = FIXTURE.gauge.address;
    let registry = base::FACTORY_REGISTRY.address;

    let pins_fut = async {
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_READS));
        let mut set = JoinSet::new();
        for (idx, pinned) in CL_CONTRACTS.into_iter().chain([FIXTURE.gauge]).enumerate() {
            let permit = Arc::clone(&sem)
                .acquire_owned()
                .await
                .expect("semaphore open");
            let harness = Arc::clone(&fork.harness);
            set.spawn(async move {
                let _permit = permit;
                (idx, pinned.check_live(&harness).await)
            });
        }
        let mut results = BTreeMap::new();
        while let Some(joined) = set.join_next().await {
            let (idx, res) = joined.expect("pin check task joins");
            results.insert(idx, res);
        }
        for (_, res) in results {
            res.expect("the pinned contract's code is the pin");
        }
    };

    let target_to_gauge = IFactoryRegistry::targetToGaugeCall {
        target: FIXTURE.pool.address,
    };
    let is_activated = ILeafVoter::isActivatedCall { gauge };
    let emission_cap = IFactoryRegistry::emissionCapCall { gauge };
    let gauge_to_rewards = IFactoryRegistry::gaugeToRewardsCall { gauge };
    let penalty_cfg = IClGaugeFactory::effectivePenaltyConfigCall { gauge };
    let (
        (),
        (registered, gauge_pool, activated, cap),
        (manager, attested, spacing, penalty, max_pips),
    ) = tokio::join!(
        pins_fut,
        async {
            tokio::join!(
                fork.read(registry, &target_to_gauge),
                fork.read(gauge, &IClGauge::poolCall {}),
                fork.read(base::LEAF_VOTER.address, &is_activated),
                fork.read(registry, &emission_cap),
            )
        },
        async {
            tokio::join!(
                fork.read(gauge, &IClGauge::votingRewardsManagerCall {}),
                fork.read(registry, &gauge_to_rewards),
                fork.read(FIXTURE.pool.address, &IClPool::tickSpacingCall {}),
                fork.read(base::CL_GAUGE_FACTORY.address, &penalty_cfg),
                fork.read(
                    base::CL_GAUGE_FACTORY.address,
                    &IClGaugeFactory::MAX_PIPSCall {},
                ),
            )
        },
    );

    assert_eq!(
        registered, gauge,
        "the registry maps the pool to the pinned gauge"
    );
    assert_eq!(gauge_pool, FIXTURE.pool.address, "the gauge's pool");
    assert!(activated, "the gauge is activated");
    assert!(cap > 0, "the gauge has an emission cap (funded emissions)");
    assert_eq!(
        manager, attested,
        "the registry attests the gauge's rewards manager"
    );
    assert_eq!(
        spacing,
        I24::try_from(1).expect("1 fits int24"),
        "tick spacing 1"
    );
    ledger.ok(
        "the pinned CL gauge is registered, activated and funded, its rewards manager attested",
    );

    assert_eq!(
        penalty.minStakeBlocks,
        U256::from(FIXTURE.min_stake_blocks),
        "minStakeBlocks"
    );
    assert_eq!(
        penalty.penaltyRate, max_pips,
        "an early claim forfeits 100 %"
    );
    println!(
        "   penalty: {} blocks, rate {}/{max_pips}",
        penalty.minStakeBlocks, penalty.penaltyRate
    );
    ledger.ok("a claim within minStakeBlocks of a deposit forfeits every emission (rate 100 %)");
}

/// The holder buys the fixture's USDC by `SwapRouter02` and half of it as USDT by a Metarouter
/// `CL_SWAP_EXACT_IN` through the fixture pool; the trader buys USDC.
async fn fund_parties(fork: &Fork, holder: &FreshKey, trader: &FreshKey) {
    fund(
        fork.harness_ref(),
        holder,
        &[
            FundingLeg::Native {
                wei: U256::from(HOLDER_WEI),
            },
            FundingLeg::UniswapV3ExactIn {
                router: &base::SWAP_ROUTER02,
                token_in: &base::WETH9,
                token_out: &base::USDC,
                fee: 500,
                amount: U256::from(FIXTURE.funding_wei),
                min_out: U256::from(2_500_000_000_u64),
            },
            FundingLeg::MetarouterExactIn {
                router: &base::METAROUTER,
                pool: FIXTURE.pool,
                token_in: &base::USDC,
                token_out: &base::USDT,
                amount: Spend::Share(Bps::new(5_000).expect("half")),
                min_out: U256::from(1_200_000_000_u64),
            },
        ],
    )
    .await
    .expect("the holder is funded");
    fund(
        fork.harness_ref(),
        trader,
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
                min_out: U256::from(1_200_000_000_u64),
            },
        ],
    )
    .await
    .expect("the trader is funded");
}

/// Approves exactly what the holder holds of both pool tokens to `spender`.
async fn approve_both(
    fork: &Fork,
    holder: &FreshKey,
    spender: Address,
    ledger: Option<&mut Ledger>,
) -> (U256, U256) {
    let me = holder.address();
    let usd_coin = fork.balance(&base::USDC, me).await;
    let tether = fork.balance(&base::USDT, me).await;
    let first = fork.approve(holder, &base::USDC, spender, usd_coin).await;
    let second = fork.approve(holder, &base::USDT, spender, tether).await;
    if let Some(ledger) = ledger {
        ledger.harvest(&first);
        ledger.harvest(&second);
    }
    (usd_coin, tether)
}

/// Revokes what the position manager left of the exact approvals: no allowance survives.
async fn revoke_both(fork: &Fork, holder: &FreshKey, mut ledger: Option<&mut Ledger>) {
    let me = holder.address();
    for token in [&base::USDC, &base::USDT] {
        if !fork
            .allowance(token, me, base::NFPM.address)
            .await
            .is_zero()
        {
            let receipt = fork
                .approve(holder, token, base::NFPM.address, U256::ZERO)
                .await;
            if let Some(ledger) = ledger.as_deref_mut() {
                ledger.harvest(&receipt);
            }
        }
        assert!(
            fork.allowance(token, me, base::NFPM.address)
                .await
                .is_zero(),
            "no allowance left"
        );
    }
}

/// Mints the fixture's in-range position with everything the holder holds of both tokens.
async fn mint(fork: &Fork, holder: &FreshKey, ledger: &mut Ledger) -> Position {
    let me = holder.address();
    let slot0 = fork.read(FIXTURE.pool.address, &slot0Call {}).await;
    let tick: i32 = slot0.tick.as_i32();
    let (lower, upper) = (
        tick - FIXTURE.half_width_ticks,
        tick + FIXTURE.half_width_ticks,
    );
    let (usd_coin, tether) = approve_both(fork, holder, base::NFPM.address, None).await;
    let now = fork.head().await.timestamp;
    let params = INfpm::MintParams {
        token0: base::USDC.address,
        token1: base::USDT.address,
        tickSpacing: I24::try_from(1).expect("fits"),
        tickLower: I24::try_from(lower).expect("fits"),
        tickUpper: I24::try_from(upper).expect("fits"),
        amount0Desired: usd_coin,
        amount1Desired: tether,
        amount0Min: U256::ZERO,
        amount1Min: U256::ZERO,
        recipient: me,
        deadline: U256::from(now + DEADLINE_SECS),
        sqrtPriceX96: U160::ZERO,
    };
    let receipt = fork
        .send_call(holder, base::NFPM.address, &INfpm::mintCall { params })
        .await;
    let minted = receipt
        .logs()
        .iter()
        .filter(|log| log.address() == base::NFPM.address)
        .find_map(|log| INfpm::IncreaseLiquidity::decode_log_data(log.data()).ok())
        .expect("the mint adds liquidity");
    revoke_both(fork, holder, None).await;
    assert_eq!(
        fork.read(
            base::NFPM.address,
            &INfpm::ownerOfCall {
                tokenId: minted.tokenId
            }
        )
        .await,
        me,
        "the holder owns the position"
    );
    assert!(
        lower <= tick && tick < upper,
        "the position is in range at {tick}"
    );
    println!(
        "   minted #{} [{lower}, {upper}) at tick {tick}: liquidity {}, {} USDC + {} USDT units",
        minted.tokenId, minted.liquidity, minted.amount0, minted.amount1
    );
    ledger.ok("a fresh key mints an in-range position; no allowance is left");
    Position {
        id: minted.tokenId,
        liquidity: minted.liquidity,
        amount0: minted.amount0,
        amount1: minted.amount1,
    }
}

/// Stakes the position in the gauge; returns the deposit's block.
async fn stake(
    fork: &Fork,
    holder: &FreshKey,
    position: &Position,
    ledger: Option<&mut Ledger>,
) -> BlockStamp {
    let me = holder.address();
    let gauge = FIXTURE.gauge.address;
    let approve = fork
        .send_call(
            holder,
            base::NFPM.address,
            &INfpm::approveCall {
                to: gauge,
                tokenId: position.id,
            },
        )
        .await;
    let deposit = fork
        .send_call(
            holder,
            gauge,
            &IClGauge::depositCall {
                tokenId: position.id,
            },
        )
        .await;
    if let Some(ledger) = ledger {
        ledger.harvest(&approve);
        ledger.harvest(&deposit);
    }
    assert!(
        fork.read(
            gauge,
            &IClGauge::stakedContainsCall {
                depositor: me,
                tokenId: position.id
            }
        )
        .await,
        "the gauge holds the stake"
    );
    assert_eq!(
        fork.read(
            base::NFPM.address,
            &INfpm::ownerOfCall {
                tokenId: position.id
            }
        )
        .await,
        gauge,
        "the gauge owns the staked position"
    );
    let block = fork
        .read(
            gauge,
            &IClGauge::depositBlockCall {
                tokenId: position.id,
            },
        )
        .await;
    let head = fork.head().await;
    assert_eq!(
        block,
        U256::from(head.number),
        "the deposit block is the deposit's block"
    );
    head
}

/// Inside the penalty window, in a block stamped after the deposit's, `earned` still reads zero
/// although the stake accrues per second: the gauge nets the forfeit (design §9.5, D2).
async fn earned_hides_the_window(
    fork: &Fork,
    holder: &FreshKey,
    other: &FreshKey,
    deposit: BlockStamp,
) -> BlockStamp {
    let later = fork
        .mine_after(other, deposit.timestamp + WINDOW_READ_SECS)
        .await;
    assert!(
        later.number < deposit.number + FIXTURE.min_stake_blocks,
        "still inside the penalty window"
    );
    assert!(
        fork.earned(holder.address()).await.is_zero(),
        "inside the penalty window earned reads zero, {} s after the deposit",
        later.timestamp - deposit.timestamp
    );
    later
}

/// Round trips that mine at least `blocks` blocks: four signed transactions each (an approval and
/// a swap per direction).
fn rounds_for(blocks: u64) -> u16 {
    u16::try_from(blocks.div_ceil(4)).expect("a handful of rounds")
}

/// A trader key's round trips through the fixture pool: the voters' fees grow, and they mine the
/// penalty window's blocks without any clock RPC. Afterwards the position has earned emissions
/// per second since its deposit.
async fn trade_through_window(
    fork: &Fork,
    holder: &FreshKey,
    trader: &FreshKey,
    deposit: BlockStamp,
    ledger: &mut Ledger,
) -> U256 {
    let route = TradeRoute::new(&base::METAROUTER, FIXTURE.pool, &base::USDC, &base::USDT);
    let report = trade(
        fork.harness_ref(),
        trader,
        &route,
        rounds_for(FIXTURE.min_stake_blocks),
    )
    .await
    .expect("the trader's round trips succeed");
    assert!(report.a_is_token0, "USDC is the fixture pool's token0");
    assert!(
        report.fees_grew_in_both_tokens(),
        "the voters' fees grew: {:?}",
        report.accrued()
    );
    ledger.ok("a trader key's swaps grow the gauge's fees in both tokens (fees go to voters)");

    // One more signed block, stamped after the rate window.
    let head = fork
        .mine_after(trader, deposit.timestamp + MIN_RATE_WINDOW_SECS)
        .await;
    assert!(
        head.number >= deposit.number + FIXTURE.min_stake_blocks,
        "past the penalty window"
    );
    let earned = fork.earned(holder.address()).await;
    assert!(
        !earned.is_zero(),
        "past the window, the stake shows its emissions"
    );
    let rate = earned / U256::from(head.timestamp - deposit.timestamp);
    println!(
        "   after {} blocks and {} s: earned {earned} AERO-wei, about {rate} per second",
        head.number - deposit.number,
        head.timestamp - deposit.timestamp
    );
    ledger.ok("past minStakeBlocks the staked position shows the emissions it earned per second");
    rate
}

/// The fixture's harvest threshold (DD-08) in USDC units and AERO-wei. The cost is design
/// §5.4.2's: the fixture's harvest gas at the pin's base fee plus the priority fee example 02
/// sets, plus the L1 data fee bound; the principal is what the mint took.
async fn threshold(fork: &Fork, position: &Position) -> Threshold {
    let wei = harvest_cost_wei(
        FIXTURE.harvest_gas,
        FIXTURE.gas_price_wei,
        FIXTURE.priority_fee_wei,
        FIXTURE.l1_fee_wei,
    )
    .expect("the cost fits");
    let eth_usdc = fork.sqrt_price(&base::WETH_USDC_CL_POOL).await;
    let cost = quote_value(wei, U256::ZERO, eth_usdc, QuoteToken::Token1).expect("cost fits");
    let pair = fork.sqrt_price(FIXTURE.pool).await;
    let principal = quote_value(position.amount0, position.amount1, pair, QuoteToken::Token0)
        .expect("principal fits");
    let needed_usdc = harvest_threshold(cost, principal).expect("threshold fits");
    let aero_usdc = fork.sqrt_price(&base::AERO_USDC_CL_POOL).await;
    let needed_aero = quote_value(U256::ZERO, needed_usdc, aero_usdc, QuoteToken::Token0)
        .and_then(|aero| aero.checked_add(U256::from(1_u8)))
        .expect("AERO fits");
    println!(
        "   threshold: cost {cost} and principal {principal} USDC units -> harvest at {needed_usdc} USDC units = {needed_aero} AERO-wei"
    );
    Threshold {
        cost,
        principal,
        needed_aero,
    }
}

/// The one clock advance: emissions cross the fixture's harvest threshold (`ThresholdCrossed`,
/// ADR-003 C5 policy threshold). Returns the seconds advanced.
async fn cross_threshold(
    fork: &Fork,
    holder: &FreshKey,
    position: &Position,
    rate: U256,
    ledger: &mut Ledger,
) -> u64 {
    let me = holder.address();
    let threshold = threshold(fork, position).await;
    let earned_before = fork.earned(me).await;
    let secs = advance_secs(threshold.needed_aero, earned_before, rate).expect("a positive rate");
    assert!(
        secs >= FIXTURE.threshold_max_secs / 10 * 9,
        "the threshold advance ({secs} s) is the recorded max_secs within 10 %, not far below it"
    );
    let clock = ChainClock::new(fork.harness_ref()).expect("a loopback clock");
    let probe = HarvestProbe {
        harness: fork.harness_ref(),
        holder: me,
        threshold,
    };
    let advance = clock
        .advance(
            secs,
            GateEvidence {
                name: "example 02 harvest threshold",
                direction: GateDirection::ThresholdCrossed {
                    plan_before: PlanExpectation::NothingDue,
                    plan_after: PlanExpectation::Due,
                    max_secs: FIXTURE.threshold_max_secs,
                },
            },
            &probe,
        )
        .await
        .expect("the advance is within max_secs, and the harvest not due before it and due after");
    println!("   clock  {advance}");
    let earned_after = fork.earned(me).await;
    let elapsed = advance.after.timestamp - advance.before.timestamp;
    let measured_rate = grew(
        earned_after,
        earned_before,
        "earned only grows while staked",
    ) / U256::from(elapsed);
    let staked = fork
        .read(FIXTURE.pool.address, &IClPool::stakedLiquidityCall {})
        .await;
    let share_ppm = u128::from(PPM) * position.liquidity / staked;
    println!(
        "   emissions: {measured_rate} AERO-wei per second over {elapsed} s, staked share {share_ppm} ppm; threshold advance {secs} s (recorded bound {} s)",
        FIXTURE.threshold_max_secs
    );
    assert!(
        earned_after >= threshold.needed_aero,
        "the threshold is crossed"
    );
    assert!(
        measured_rate >= U256::from(FIXTURE.emission_rate_floor),
        "the emission rate fell below its recorded floor"
    );
    assert!(
        share_ppm >= u128::from(FIXTURE.staked_share_ppm_floor),
        "the staked share fell below its recorded floor"
    );
    ledger.ok("one advance crosses the DS-4 harvest threshold (ThresholdCrossed), within max_secs");
    secs
}

/// `claimEmissions(holder, holder)` pays the emissions by minting AERO to the holder.
async fn claim(fork: &Fork, holder: &FreshKey, position: &Position, ledger: &mut Ledger) -> u64 {
    let me = holder.address();
    let before = fork.balance(&base::AERO, me).await;
    let earned = fork.earned(me).await;
    let receipt = fork
        .send_call(
            holder,
            FIXTURE.gauge.address,
            &IClGauge::claimEmissionsCall {
                account: me,
                recipient: me,
            },
        )
        .await;
    ledger.harvest(&receipt);
    let claimed = emissions_claimed(&receipt, position.id, me);
    let received = grew(
        fork.balance(&base::AERO, me).await,
        before,
        "the claim only adds AERO",
    );
    println!("   claimEmissions: {claimed} AERO-wei (earned {earned} before)");
    assert!(
        claimed >= earned && !claimed.is_zero(),
        "the claim pays what was earned"
    );
    assert_eq!(
        aero_minted_to(&receipt, me),
        claimed,
        "AERO is minted to the holder"
    );
    assert_eq!(received, claimed, "the balance grows by EmissionsClaimed");
    assert!(
        aero_sent_by(&receipt, FIXTURE.gauge.address).is_zero(),
        "nothing comes from the gauge"
    );
    ledger.ok("claimEmissions(holder, holder) pays AERO by a mint equal to EmissionsClaimed, not from the gauge");
    fork.head().await.timestamp
}

/// Compounding's swap leg: all claimed AERO into USDT through two pools in one
/// `CL_SWAP_EXACT_IN` (AERO → USDC → USDT), with a balance check.
async fn multi_hop(fork: &Fork, holder: &FreshKey, ledger: &mut Ledger) {
    let me = holder.address();
    let router = base::METAROUTER.address;
    let aero = fork.balance(&base::AERO, me).await;
    let tether = fork.balance(&base::USDT, me).await;
    let approval = fork.approve(holder, &base::AERO, router, aero).await;
    ledger.harvest(&approval);
    let now = fork.head().await.timestamp;
    let call = metarouter_execute_call(
        &[CL_SWAP_EXACT_IN, BALANCE_CHECK],
        vec![
            swap_exact_in_input(
                vec![base::AERO_USDC_CL_POOL.address, FIXTURE.pool.address],
                base::AERO.address,
                aero,
                U256::from(1_u8),
                me,
            ),
            balance_check_input(base::USDT.address, me, tether + U256::from(1_u8)),
        ],
        now + DEADLINE_SECS,
    );
    let receipt = fork.send(holder, router, call).await;
    ledger.harvest(&receipt);
    let bought = grew(
        fork.balance(&base::USDT, me).await,
        tether,
        "the swap only adds USDT",
    );
    assert!(!bought.is_zero(), "USDT arrives");
    assert!(
        fork.balance(&base::AERO, me).await.is_zero(),
        "all AERO is spent"
    );
    assert!(
        fork.allowance(&base::AERO, me, router).await.is_zero(),
        "no allowance left"
    );
    println!("   CL_SWAP_EXACT_IN AERO -> USDC -> USDT: {aero} AERO-wei -> {bought} USDT units");
    ledger.ok("CL_SWAP_EXACT_IN multi-hop (AERO -> USDC -> USDT) with a balance check");
}

/// `increaseLiquidity` parameters adding `amount0` USDC and `amount1` USDT to the position.
fn increase_params(
    id: U256,
    amount0: U256,
    amount1: U256,
    now: u64,
) -> INfpm::increaseLiquidityCall {
    INfpm::increaseLiquidityCall {
        params: INfpm::IncreaseLiquidityParams {
            tokenId: id,
            amount0Desired: amount0,
            amount1Desired: amount1,
            amount0Min: U256::ZERO,
            amount1Min: U256::ZERO,
            deadline: U256::from(now + DEADLINE_SECS),
        },
    }
}

/// DD-26's modify path: a staked position cannot be increased; `gauge.withdraw` unstakes it and
/// pays the accrued emissions (and no trading fees, which went to the voters); `increaseLiquidity`
/// adds the swapped proceeds; the restake starts the penalty window again.
async fn unstake_increase_restake(
    fork: &Fork,
    holder: &FreshKey,
    trader: &FreshKey,
    position: &mut Position,
    claimed_at: u64,
    ledger: &mut Ledger,
) {
    let me = holder.address();
    let increase = staked_increase_reverts(fork, holder, position).await;
    withdraw(fork, holder, position, claimed_at, ledger).await;
    let control = fork.call_from(me, base::NFPM.address, &increase).await;
    assert!(
        matches!(control, CallOutcome::Returned(_)),
        "the same increase returns once the position is unstaked: {control:?}"
    );
    ledger.ok("increaseLiquidity reverts with NG while staked and returns once unstaked (DD-26)");

    let (usd_coin, tether) = approve_both(fork, holder, base::NFPM.address, Some(ledger)).await;
    let now = fork.head().await.timestamp;
    let receipt = fork
        .send_call(
            holder,
            base::NFPM.address,
            &increase_params(position.id, usd_coin, tether, now),
        )
        .await;
    ledger.harvest(&receipt);
    revoke_both(fork, holder, Some(ledger)).await;
    let increased = fork.position(position.id).await;
    assert!(
        increased.liquidity > position.liquidity,
        "the position grew"
    );
    assert_eq!(
        (increased.tokensOwed0, increased.tokensOwed1),
        (0, 0),
        "the increase pokes the position, and still no fees are owed to it"
    );
    println!(
        "   increaseLiquidity: {} -> {}",
        position.liquidity, increased.liquidity
    );
    position.liquidity = increased.liquidity;
    ledger.ok("increaseLiquidity on the unstaked position adds the proceeds; no allowance is left");

    let old_block = fork.head().await.number;
    let restake = stake(fork, holder, position, Some(ledger)).await;
    assert!(
        restake.number > old_block,
        "a restake records a new deposit block"
    );
    ledger.ok("the restake succeeds and starts the minStakeBlocks penalty window again");
    early_claim_forfeits(fork, holder, trader, position, restake, ledger).await;
}

/// `increaseLiquidity` on the staked position, under exact allowances of everything the holder
/// holds (so a missing allowance, `STF`, cannot be why it reverts), reverts with `NG`. Returns
/// the call, which the caller repeats once the position is unstaked.
async fn staked_increase_reverts(
    fork: &Fork,
    holder: &FreshKey,
    position: &Position,
) -> INfpm::increaseLiquidityCall {
    let (usd_coin, tether) = approve_both(fork, holder, base::NFPM.address, None).await;
    let now = fork.head().await.timestamp;
    let increase = increase_params(position.id, usd_coin, tether, now);
    let staked = fork
        .call_from(holder.address(), base::NFPM.address, &increase)
        .await;
    assert!(
        reverted_with_reason(&staked, "NG"),
        "a staked position cannot be increased, whatever the allowance: {staked:?}"
    );
    increase
}

/// `gauge.withdraw(id)` unstakes the position and pays the emissions accrued since the claim by
/// a mint, and no trading fees: neither balances nor `tokensOwed` change.
async fn withdraw(
    fork: &Fork,
    holder: &FreshKey,
    position: &Position,
    claimed_at: u64,
    ledger: &mut Ledger,
) {
    let me = holder.address();
    let gauge = FIXTURE.gauge.address;
    let (usd_coin, tether) = (
        fork.balance(&base::USDC, me).await,
        fork.balance(&base::USDT, me).await,
    );
    fork.wait_past(claimed_at).await;
    let aero = fork.balance(&base::AERO, me).await;
    let receipt = fork
        .send_call(
            holder,
            gauge,
            &IClGauge::withdrawCall {
                tokenId: position.id,
            },
        )
        .await;
    ledger.harvest(&receipt);
    let paid = emissions_claimed(&receipt, position.id, me);
    assert!(
        !paid.is_zero(),
        "the withdrawal pays the emissions accrued since the claim"
    );
    assert_eq!(aero_minted_to(&receipt, me), paid, "minted to the holder");
    assert_eq!(
        grew(
            fork.balance(&base::AERO, me).await,
            aero,
            "the withdrawal only adds AERO"
        ),
        paid,
        "the balance grows by it"
    );
    assert_eq!(
        fork.balance(&base::USDC, me).await,
        usd_coin,
        "no USDC trading fees for a staked position"
    );
    assert_eq!(
        fork.balance(&base::USDT, me).await,
        tether,
        "no USDT trading fees for a staked position"
    );
    let unstaked = fork.position(position.id).await;
    assert_eq!(
        (unstaked.tokensOwed0, unstaked.tokensOwed1),
        (0, 0),
        "no trading fees are owed to the position either"
    );
    assert_eq!(
        fork.read(
            base::NFPM.address,
            &INfpm::ownerOfCall {
                tokenId: position.id
            }
        )
        .await,
        me,
        "the position is back with the holder"
    );
    println!("   gauge.withdraw paid {paid} AERO-wei of emissions and no trading fees");
    ledger.ok("gauge.withdraw pays the accrued emissions by a mint and no trading fees (they went to voters)");
}

/// A claim inside the penalty window, a few seconds after the restake: `earned` reads zero in a
/// later block, yet the position earned emissions, which the gauge forfeits
/// (`EarlyWithdrawPenalty`) while minting nothing.
async fn early_claim_forfeits(
    fork: &Fork,
    holder: &FreshKey,
    trader: &FreshKey,
    position: &Position,
    restake: BlockStamp,
    ledger: &mut Ledger,
) {
    let me = holder.address();
    earned_hides_the_window(fork, holder, trader, restake).await;
    let aero = fork.balance(&base::AERO, me).await;
    let receipt = fork
        .send_call(
            holder,
            FIXTURE.gauge.address,
            &IClGauge::claimEmissionsCall {
                account: me,
                recipient: me,
            },
        )
        .await;
    let forfeited: U256 = receipt
        .logs()
        .iter()
        .filter(|log| log.address() == FIXTURE.gauge.address)
        .filter_map(|log| IClGauge::EarlyWithdrawPenalty::decode_log_data(log.data()).ok())
        .filter(|event| event.account == me && event.tokenId == position.id)
        .map(|event| event.penalty)
        .sum();
    assert!(
        !forfeited.is_zero(),
        "the early claim forfeits what the position earned while earned read zero"
    );
    assert!(
        emissions_claimed(&receipt, position.id, me).is_zero(),
        "nothing is claimed"
    );
    assert!(
        aero_minted_to(&receipt, me).is_zero(),
        "nothing is minted to the holder"
    );
    assert_eq!(
        fork.balance(&base::AERO, me).await,
        aero,
        "the holder's AERO is unchanged"
    );
    println!("   a claim inside the penalty window forfeited {forfeited} AERO-wei");
    ledger.ok("a claim inside minStakeBlocks pays nothing and forfeits the emissions earned read as zero (EarlyWithdrawPenalty)");
}

/// The L1 data fee of the harvest path, an upper bound: `getL1FeeUpperBound` of each
/// transaction's unsigned size at the head's L1 parameters.
async fn harvest_l1_fee(fork: &Fork, ledger: &Ledger) -> U256 {
    let mut total = U256::ZERO;
    for tx in &ledger.harvest_txs {
        let input = fork
            .harness
            .transaction_input(*tx)
            .await
            .expect("the node knows the harvest transaction");
        let size = input.len() + UNSIGNED_TX_ENVELOPE_BYTES;
        let fee = fork
            .read(
                base::GAS_PRICE_ORACLE.address,
                &IGasPriceOracle::getL1FeeUpperBoundCall {
                    unsignedTxSize: U256::from(size),
                },
            )
            .await;
        total = total.checked_add(fee).expect("the L1 fee fits");
    }
    total
}

// ------------------------------------------------------------------ the proof

/// The facts of design §9.5 and §11.8's DS-0 exit row this proof executes.
const EXPECTED_CHECKS: usize = 14;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "live network RPC fork"]
async fn cl_gauge_facts_hold_from_fresh_keys_on_the_pinned_fork() {
    let scenario = ForkScenario::Ds3AeroClFacts;
    let harness =
        EphemeralAnvilHarness::spawn(scenario.launch_config().expect("a base-anvil build"))
            .await
            .expect("the pinned base-anvil fork starts and serves its pin");
    let pin = harness.latest_header().await.expect("the pin header");
    assert_eq!(
        pin.timestamp, BASE_DENIM_PIN_TIMESTAMP,
        "the pin block's time"
    );
    assert_eq!(
        pin.base_fee_per_gas, FIXTURE.gas_price_wei,
        "the threshold's base fee is the pin block's"
    );
    let node_priority = harness
        .max_priority_fee_per_gas()
        .await
        .expect("the node suggests a priority fee");
    println!(
        "   priority fee: base-anvil suggests {node_priority} wei per gas; the fixture costs the harvest at Base's {} wei (DD-28 override)",
        FIXTURE.priority_fee_wei
    );
    let fork = Fork {
        harness: Arc::new(harness),
    };
    let mut ledger = Ledger::default();
    let holder = FreshKey::generate(ProofRole::Holder).expect("a fresh holder");
    let trader = FreshKey::generate(ProofRole::Trader).expect("a fresh trader");

    check_gauge(&fork, &mut ledger).await;
    fund_parties(&fork, &holder, &trader).await;
    let mut position = mint(&fork, &holder, &mut ledger).await;
    let deposit = stake(&fork, &holder, &position, None).await;
    earned_hides_the_window(&fork, &holder, &trader, deposit).await;
    ledger
        .ok("the position is staked; in a later block inside the penalty window earned reads zero");
    let rate = trade_through_window(&fork, &holder, &trader, deposit, &mut ledger).await;
    cross_threshold(&fork, &holder, &position, rate, &mut ledger).await;
    let claimed_at = claim(&fork, &holder, &position, &mut ledger).await;
    multi_hop(&fork, &holder, &mut ledger).await;
    unstake_increase_restake(
        &fork,
        &holder,
        &trader,
        &mut position,
        claimed_at,
        &mut ledger,
    )
    .await;

    let l1_fee = harvest_l1_fee(&fork, &ledger).await;
    println!(
        "   harvest path: {} transactions, gas {} (fixture bound {}), L1 data fee at most {l1_fee} wei (fixture bound {})",
        ledger.harvest_txs.len(),
        ledger.harvest_gas,
        FIXTURE.harvest_gas,
        FIXTURE.l1_fee_wei
    );
    assert!(
        ledger.harvest_gas <= FIXTURE.harvest_gas,
        "the fixture's harvest gas bounds the path"
    );
    assert!(
        l1_fee <= U256::from(FIXTURE.l1_fee_wei),
        "the fixture's L1 fee bounds the path"
    );
    println!("CL FACTS PASS: {} checks", ledger.checks.len());
    assert_eq!(ledger.checks.len(), EXPECTED_CHECKS, "{:#?}", ledger.checks);
}

// ------------------------------------------------------------------ offline tests

#[test]
fn threshold_optimal_is_due_exactly_at_its_threshold() {
    let cost = U256::from(29_016_u32);
    let principal = U256::from(2_768_000_000_u64);
    let threshold = harvest_threshold(cost, principal).unwrap();
    assert_eq!(
        harvest_due(threshold, cost, principal),
        Some(true),
        "due at the threshold"
    );
    assert_eq!(
        harvest_due(threshold - U256::from(1_u8), cost, principal),
        Some(false),
        "not due one unit below"
    );
    // A perfect square needs no rounding: cost 1, principal 4 → √(1 · 9) = 3.
    assert_eq!(
        harvest_threshold(U256::from(1_u8), U256::from(4_u8)),
        Some(U256::from(3_u8))
    );
    assert_eq!(
        harvest_due(U256::MAX, U256::from(1_u8), U256::ZERO),
        None,
        "overflow is refused"
    );
}

#[test]
fn advance_is_the_missing_accrual_over_the_rate_with_margin() {
    // 1,000 missing at 10 per second: 100 s, 105 s with the margin, plus a minute.
    assert_eq!(
        advance_secs(
            U256::from(1_500_u32),
            U256::from(500_u32),
            U256::from(10_u8)
        ),
        Some(165)
    );
    assert_eq!(
        advance_secs(U256::from(1_u8), U256::from(5_u8), U256::from(10_u8)),
        Some(60),
        "already crossed"
    );
    assert_eq!(
        advance_secs(U256::from(1_u8), U256::ZERO, U256::ZERO),
        None,
        "no rate, no estimate"
    );
}

#[test]
fn rounds_mine_the_penalty_window() {
    assert_eq!(rounds_for(70), 18, "72 blocks for a 70-block window");
    assert!(
        u64::from(rounds_for(FIXTURE.min_stake_blocks)) * 4 >= FIXTURE.min_stake_blocks,
        "enough blocks"
    );
}

#[test]
fn harvest_cost_adds_the_priority_fee_and_the_l1_fee() {
    // 3.5 M gas at 5 Mwei base plus 1 Mwei priority, plus 7 wei of L1 fee.
    assert_eq!(
        harvest_cost_wei(3_500_000, 5_000_000, 1_000_000, 7),
        Some(U256::from(21_000_000_000_007_u64))
    );
    assert_eq!(
        harvest_cost_wei(3_500_000, 5_000_000, 0, 0),
        Some(U256::from(17_500_000_000_000_u64)),
        "the base fee alone"
    );
}

#[test]
fn a_reason_string_revert_is_matched_exactly() {
    let ng = CallOutcome::Reverted(Bytes::from(
        Revert {
            reason: String::from("NG"),
        }
        .abi_encode(),
    ));
    assert!(reverted_with_reason(&ng, "NG"));
    assert!(
        !reverted_with_reason(&ng, "STF"),
        "a missing allowance is another revert"
    );
    assert!(!reverted_with_reason(
        &CallOutcome::Reverted(Bytes::new()),
        "NG"
    ));
    assert!(!reverted_with_reason(
        &CallOutcome::Returned(Bytes::new()),
        "NG"
    ));
}

#[test]
fn growth_is_checked_not_wrapped() {
    assert_eq!(
        grew(U256::from(7_u8), U256::from(5_u8), "grows"),
        U256::from(2_u8)
    );
    assert!(
        std::panic::catch_unwind(|| grew(U256::from(5_u8), U256::from(7_u8), "shrinks")).is_err(),
        "a shrink fails instead of wrapping to nearly 2^256"
    );
}
