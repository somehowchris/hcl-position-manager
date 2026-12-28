//! The `sAERO` stake facts on a pinned Base fork, from fresh keys (design §9.3, §9.4, §11.8; task
//! 10.3).
//!
//! The DS-0 spike (`scripts/base-anvil/aero_stake_spike.sh`) answered how an aero.xyz stake
//! behaves, but it ran from anvil dev accounts that carry EIP-7702 delegations on Base. This proof
//! re-proves every check of the spike (26 in its first run, 27 since PR-02 shows the term gate
//! closed at the head) from fresh keys funded by signed transactions, and executes the facts
//! design §9.3 and §9.4 mark *read* or "not yet executed":
//!
//! - create, allocate, the cooldown revert `0xaa9a98df`, an idle increase, a re-weight after
//!   [`ChainClock::advance`] across the cooldown with `OpensAfter` evidence, fee accrual by a
//!   trader key, claim events equal to the balance change, a router batch with balance checks, and
//!   a term extension after advancing across the term week;
//! - MAXTIME: the largest week count `W*` that `createStake` accepts, equal to the kernel's
//!   `ve_extension_weeks` at the inclusion time, while `W* + 1` reverts;
//! - WETH fees arrive as native ETH: the `ClaimFees` event names WETH and the holder's native
//!   inflow, read from the call trace (base-anvil receipts carry no `l1Fee`), equals it;
//! - Metarouter `V2_SWAP_EXACT_IN` (`0x08`) with a minimum output and a balance check;
//! - `observe([1800, 0])` succeeds on every example-04 pool and every fixture pool;
//! - fee yield per unit of volume on low-vote stock-pool gauges (recorded in
//!   [`measured::STOCK_FEE_YIELDS`] for the PR-57 fixtures);
//! - a Makina deposit with a minimum-shares bound after the 47 h advance and after the one-week
//!   advance;
//! - a relay deposit: a fresh, unallocated stake deposited whole into a registered relay moves
//!   its amount into the relay's own permanent stake, and the holder keeps the emptied stake, so
//!   the import is refused as empty (design §9.4 `refuse "empty"`), not as not owned.
//!
//! The clock moves only through [`ChainClock`], twice, each time across a protocol time gate
//! shown closed before and open after (ADR-003 C5). Every contract is a [`pins::base`] row checked
//! live against its codehash; example 04's pools are read from the example file at run time.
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

use alloy_primitives::aliases::{U48, U160};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_rpc_types_eth::TransactionReceipt;
use alloy_sol_types::{SolCall, SolError, SolEvent};
use hpm_domain::Bps;
use hpm_fork_proofs::abi::{
    BALANCE_CHECK, CL_SWAP_EXACT_IN, InsufficientBalance, V2_SWAP_EXACT_IN, approveCall,
    balanceOfCall, deposit_0Call, earnedFeesCall, observeCall, slot0Call, token0Call,
};
use hpm_fork_proofs::accrual::{FeeYield, QuoteToken, TradeRoute, fee_yield, quote_value, trade};
use hpm_fork_proofs::funding::{
    FreshKey, FundingLeg, Spend, balance_check_input, fund, metarouter_execute_call,
    swap_exact_in_input,
};
use hpm_fork_proofs::pins::{BASE_DENIM_PIN_TIMESTAMP, PinnedContract, base, measured};
use hpm_fork_proofs::{
    BlockStamp, CallOutcome, CallProbe, ChainClock, EphemeralAnvilHarness, ForkScenario,
    GateDirection, GateEvidence, ProofRole, RevertExpectation, workspace_root_dir,
};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Bound on concurrent read-only pin/TWAP RPCs per parallel wave.
const MAX_CONCURRENT_READS: usize = 16;

/// Base's chain id, which every allocation and claim dispatch names (no paid messages on Base).
const BASE_CHAIN_ID: u64 = 8_453;
/// One week: the escrow's unlock granularity and the term-extension gate.
const WEEK_SECS: u64 = 604_800;
/// Seconds past the cooldown the advance adds, as the spike did.
const COOLDOWN_MARGIN_SECS: u64 = 60;
/// Checkpoints a fee claim or estimate walks.
const MAX_CHECKPOINTS: u64 = 50;
/// Seconds a router call stays valid after the head it was built at.
const DEADLINE_SECS: u64 = 3_600;
/// TWAP window of the reference prices (design §10.2, DD-20).
const TWAP_WINDOW_SECS: u32 = 1_800;
/// Example 04, whose pools the TWAP check reads at run time (and nothing else from it).
const EXAMPLE_04: &str = "examples/desired-state/04-saero-revenue-split.hcl";

/// Ether the holder starts with, and how much of it becomes USDC.
const HOLDER_WEI: u128 = 12_000_000_000_000_000_000;
const HOLDER_USDC_WEI: u128 = 4_000_000_000_000_000_000;
/// USDC (6 decimals) the holder turns into `NVDAc` for the Makina deposits.
const MAKINA_USDC: u64 = 1_000_000_000;
/// Ether the trader starts with, how much becomes USDC, and how much it wraps as WETH.
const TRADER_WEI: u128 = 40_000_000_000_000_000_000;
const TRADER_USDC_WEI: u128 = 6_000_000_000_000_000_000;
const TRADER_WETH_WEI: u128 = 10_000_000_000_000_000_000;
/// Round trips the trader runs through each fee pool.
const TRADER_ROUNDS: u16 = 2;
/// USDC the V2 command spends, and the share of its quote the swap must at least deliver.
const V2_SPEND_USDC: u64 = 500_000_000;
const V2_MIN_OUT_PERCENT: u64 = 99;
/// Basis points of a convert-to-shares quote a Makina deposit must at least mint.
const MAKINA_MIN_SHARES_BPS: u64 = 9_950;
/// The amount a relay deposit names to move the whole stake; any other amount reverts
/// (`NotFullStake`).
const RELAY_WHOLE_STAKE: U256 = U256::MAX;

/// The protocol calls this proof asserts on, declared next to their assertions (`src/abi.rs`).
mod iface {
    use alloy_sol_types::sol;

    sol! {
        /// The `sAERO` vote escrow (an ERC-721 of stakes).
        interface IEscrow {
            struct StakedBalance { uint128 amount; uint48 end; bool isPermanent; }
            function createStake(uint128 value, uint48 stakingWeeks, bool isPermanent) external returns (uint256 tokenId);
            function increaseStakeAmount(uint256 tokenId, uint128 value) external;
            function increaseStakingPeriod(uint256 tokenId, uint48 stakingWeeks) external;
            function staked(uint256 tokenId) external view returns (StakedBalance memory);
            function ownerOf(uint256 tokenId) external view returns (address);
            function approve(address to, uint256 tokenId) external;
            function setApprovalForAll(address operator, bool approved) external;
            event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
            error StakingPeriodTooLong();
            error StakingPeriodNotInFuture();
        }

        /// The root Voter: one call moves a stake to chains and splits it over gauges.
        interface IVoter {
            struct ChainDispatch { uint256 chainId; uint128 amount; uint256 gasLimit; uint256 fee; }
            struct GaugeAmount { address gauge; uint128 amount; bytes data; }
            struct GaugeDispatch { uint256 chainId; uint256 gasLimit; uint256 fee; GaugeAmount[] gauges; }
            struct FeeClaim { address manager; uint256 maxCheckpoints; }
            struct IncentiveClaim { address manager; uint256 programId; uint256 maxCheckpoints; }
            struct ClaimDispatch { uint256 chainId; uint256 gasLimit; uint256 fee; address recipient; FeeClaim[] fees; IncentiveClaim[] incentives; }
            function allocate(uint256 tokenId, ChainDispatch[] chains, GaugeDispatch[] gauges, address refundRecipient) external payable;
            function claimRewards(uint256 tokenId, ClaimDispatch[] claims, address refundRecipient) external payable;
            function allocationChainAmounts(uint256 tokenId, uint256 chainId) external view returns (uint128);
            error CooldownActive();
            error ChainAllocationMismatch(uint256 chainId);
            error GaugesNotStrictlyAscending();
            error NotAuthorized();
        }

        /// The `LeafVoter`'s books on Base.
        interface ILeafVoter {
            function allocations(uint256 tokenId, address gauge) external view returns (uint128);
            function tokenSnapshot(uint256 tokenId) external view returns (uint128 staked, uint48 stakeEnd, bool isPermanent);
            function tokenStates(uint256 tokenId) external view returns (address operator, uint48 lastAllocated, bool canVoteForZeroCapGauges, uint128 chainAllocation);
            function allocationCooldown() external view returns (uint48);
            function maxGauges() external view returns (uint256);
        }

        /// A gauge's link to its voting-rewards manager.
        interface IGauge {
            function votingRewardsManager() external view returns (address);
        }

        /// The registry that attests a gauge's rewards manager.
        interface IFactoryRegistry {
            function gaugeToRewards(address gauge) external view returns (address);
            function targetToGauge(address target) external view returns (address);
        }

        /// A voting-rewards manager's fee payouts, and the token it pays out as native ETH.
        interface IRewardsManager {
            function wrappedNative() external view returns (address);
            event ClaimFees(uint256 indexed tokenId, address indexed recipient, address indexed token, uint256 amount);
        }

        /// A V2 pool's quote.
        interface IV2Pool {
            function getAmountOut(uint256 amountIn, address tokenIn) external view returns (uint256);
        }

        /// An aero.xyz relay: it compounds the stakes deposited into its own permanent stake.
        interface IRelay {
            function requestDeposit(uint256 tokenId, uint256 amount) external;
            function factory() external view returns (address);
            function vpm() external view returns (address);
            event DepositRequested(uint256 indexed tokenId, address indexed account, uint256 amount, uint256 index);
            error NotFullStake();
        }

        /// The factory that created a relay.
        interface IRelayFactory {
            function isRelay(address relay) external view returns (bool);
        }

        /// The registry of approved relay factories.
        interface IRelayFactoryRegistry {
            function isRelayFactoryApproved(address factory) external view returns (bool);
        }

        /// The escrow's payments module, through which a relay deposit moves a stake's amount.
        interface IPaymentsModule {
            event DepositedIntoNFT(address indexed relay, (uint256, uint128)[] deposits, uint256 indexed toTokenId, uint256 amount, uint256 fee);
        }

        /// A Makina depositor and its machine.
        interface IMakina {
            function deposit(uint256 assets, address receiver, uint256 minShares, bytes32 referralKey) external returns (uint256);
            function machine() external view returns (address);
            function convertToShares(uint256 assets) external view returns (uint256);
        }
    }
}

use iface::{
    IEscrow, IFactoryRegistry, IGauge, ILeafVoter, IMakina, IPaymentsModule, IRelay, IRelayFactory,
    IRelayFactoryRegistry, IRewardsManager, IV2Pool, IVoter,
};

// ------------------------------------------------------------------ pure helpers (unit-tested)

/// `⌊t / W⌋ · W`: the start of `t`'s week. Mirrors `hpm_kernel::week_floor` (no `hpm-kernel`
/// dependency here, PR-10 defect D6).
const fn week_floor(t: u64) -> u64 {
    t - t % WEEK_SECS
}

/// The kernel's `ve_extension_weeks(now, now, max_term)` (design §5.6, DD-29): the largest `w`
/// with `week_floor(now + w·W) ≤ now + max_term`, i.e. `⌊(now mod W + max_term) / W⌋`.
///
/// `hpm-fork-proofs` has no `hpm-kernel` dependency (its manifest is not this task's, PR-10
/// defect D6), so this mirrors the kernel's closed form for `now == deadline`, and
/// `ve_extension_weeks_mirror_matches_the_closed_form` holds it to the definition; the proof
/// compares `W*` with this mirror, not with the kernel itself.
const fn ve_extension_weeks_at(now: u64, max_term: u64) -> u64 {
    (now % WEEK_SECS + max_term) / WEEK_SECS
}

/// `total` split by `bps` weights (summing to 10,000), each part floored and the remainder on
/// the last part, so the parts sum to `total` exactly. Mirrors `hpm_kernel::split_exact_u128`
/// (PR-10 defect D6).
fn split_by_bps<const N: usize>(total: u128, bps: [u16; N]) -> [u128; N] {
    let mut parts = bps.map(|share| total * u128::from(share) / 10_000);
    let assigned: u128 = parts.iter().sum();
    if let Some(last) = parts.last_mut() {
        *last += total - assigned;
    }
    parts
}

/// `(gauge, amount)` pairs sorted by gauge address, as the voter requires (strictly ascending).
fn ascending(mut gauges: Vec<(Address, u128)>) -> Vec<(Address, u128)> {
    gauges.sort_by_key(|(gauge, _)| *gauge);
    gauges
}

/// `after − before` for a balance that may only grow here: a shrink fails with `what` instead
/// of wrapping (U256 `-` wraps silently).
const fn grew(after: U256, before: U256, what: &str) -> U256 {
    after.checked_sub(before).expect(what)
}

/// The named `aero.pool.<slug>` references of each allocation line in `hcl` (revision 5, DD-49).
fn example_named_pools(hcl: &str) -> Vec<&str> {
    hcl.lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix("{ pool = aero.pool.")?;
            rest.split([',', ' ', '\t'])
                .next()
                .filter(|s| !s.is_empty())
        })
        .collect()
}

/// The ERC-721 id minted to anyone by `contract` in `receipt` (a `Transfer` from zero).
fn minted_id(receipt: &TransactionReceipt, contract: Address) -> Option<U256> {
    receipt.logs().iter().find_map(|log| {
        let event = IEscrow::Transfer::decode_log_data(log.data()).ok()?;
        (log.address() == contract && event.from.is_zero()).then_some(event.tokenId)
    })
}

/// `ClaimFees` amounts of `receipt` per token, for `token_id` paid to `recipient`.
fn claimed_fees(
    receipt: &TransactionReceipt,
    token_id: U256,
    recipient: Address,
) -> BTreeMap<Address, U256> {
    let mut claimed = BTreeMap::new();
    for log in receipt.logs() {
        if let Ok(event) = IRewardsManager::ClaimFees::decode_log_data(log.data()) {
            assert_eq!(event.tokenId, token_id, "a claim event names another stake");
            assert_eq!(
                event.recipient, recipient,
                "a claim event pays someone else"
            );
            let sum: &mut U256 = claimed.entry(event.token).or_default();
            *sum = sum.checked_add(event.amount).expect("the claimed fees fit");
        }
    }
    claimed
}

// ------------------------------------------------------------------ the fork and its parties

/// The proof's ledger: every named check that passed, in order.
#[derive(Debug, Default)]
struct Ledger {
    checks: Vec<&'static str>,
}

impl Ledger {
    fn ok(&mut self, check: &'static str) {
        self.checks.push(check);
        println!("   ok {:>2}  {check}", self.checks.len());
    }
}

/// The harness's typed reads and signed sends, failing loudly.
struct Fork {
    harness: Arc<EphemeralAnvilHarness>,
}

impl Fork {
    fn harness_ref(&self) -> &EphemeralAnvilHarness {
        self.harness.as_ref()
    }

    /// `call` from `from`; a revert is an outcome.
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

    /// A view read at the head; it must return and decode.
    async fn read<C: SolCall + Sync>(&self, to: Address, call: &C) -> C::Return {
        self.harness
            .read(to, call)
            .await
            .expect("the read returns and decodes")
    }

    /// `call` from `from` must revert with `E`.
    async fn assert_reverts<C: SolCall + Sync, E: SolError>(
        &self,
        from: Address,
        to: Address,
        call: &C,
    ) {
        let outcome = self.call_from(from, to, call).await;
        assert!(
            outcome.reverted_with(E::SELECTOR),
            "expected a revert with {}, got {outcome:?}",
            E::SIGNATURE
        );
    }

    /// `call` from `from` must return.
    async fn returns<C: SolCall + Sync>(&self, from: Address, to: Address, call: &C) -> bool {
        matches!(
            self.call_from(from, to, call).await,
            CallOutcome::Returned(_)
        )
    }

    /// A signed transaction from `key`; it must succeed.
    async fn send(
        &self,
        key: &FreshKey,
        to: Address,
        input: Bytes,
        value: U256,
    ) -> TransactionReceipt {
        self.harness
            .send_ok(key.signer(), to, input, value)
            .await
            .expect("the signed transaction succeeds")
    }

    async fn send_call<C: SolCall + Sync>(
        &self,
        key: &FreshKey,
        to: Address,
        call: &C,
    ) -> TransactionReceipt {
        self.send(key, to, Bytes::from(call.abi_encode()), U256::ZERO)
            .await
    }

    async fn balance(&self, token: &PinnedContract, owner: Address) -> U256 {
        self.read(token.address, &balanceOfCall { account: owner })
            .await
    }

    async fn allowance(&self, token: &PinnedContract, owner: Address, spender: Address) -> U256 {
        let head = self.harness.latest_header().await.expect("head");
        self.harness
            .query_erc20_allowance(&head, token.address, owner, spender)
            .await
            .expect("allowance")
    }

    async fn head_timestamp(&self) -> u64 {
        self.harness.latest_header().await.expect("head").timestamp
    }

    async fn head(&self) -> BlockStamp {
        let head = self.harness.latest_header().await.expect("head");
        BlockStamp::new(head.block_number, head.block_hash, head.timestamp)
    }

    async fn approve(
        &self,
        key: &FreshKey,
        token: &PinnedContract,
        spender: Address,
        amount: U256,
    ) {
        self.send_call(key, token.address, &approveCall { spender, amount })
            .await;
    }
}

/// The stake, the gauges it is allocated to, and the amounts it holds.
#[derive(Debug, Clone)]
struct Stake {
    id: U256,
    /// Amount the stake was created with.
    created: u128,
    /// Amount added while the cooldown ran.
    added: u128,
    /// Unlock time after creation.
    end: u64,
    /// The gauges and exact amounts of the last allocation.
    gauges: Vec<(Address, u128)>,
}

/// `allocate` calldata: `delta` moved to Base, then `gauges` as a full overwrite.
fn allocate_call(
    id: U256,
    delta: u128,
    gauges: &[(Address, u128)],
    refund: Address,
) -> IVoter::allocateCall {
    let chains = if delta == 0 {
        Vec::new()
    } else {
        vec![IVoter::ChainDispatch {
            chainId: U256::from(BASE_CHAIN_ID),
            amount: delta,
            gasLimit: U256::ZERO,
            fee: U256::ZERO,
        }]
    };
    IVoter::allocateCall {
        tokenId: id,
        chains,
        gauges: vec![IVoter::GaugeDispatch {
            chainId: U256::from(BASE_CHAIN_ID),
            gasLimit: U256::ZERO,
            fee: U256::ZERO,
            gauges: gauges
                .iter()
                .map(|&(gauge, amount)| IVoter::GaugeAmount {
                    gauge,
                    amount,
                    data: Bytes::new(),
                })
                .collect(),
        }],
        refundRecipient: refund,
    }
}

/// `claimRewards` calldata: the fees of `managers` on Base, paid to `recipient`.
fn claim_call(id: U256, managers: &[Address], recipient: Address) -> IVoter::claimRewardsCall {
    IVoter::claimRewardsCall {
        tokenId: id,
        claims: vec![IVoter::ClaimDispatch {
            chainId: U256::from(BASE_CHAIN_ID),
            gasLimit: U256::ZERO,
            fee: U256::ZERO,
            recipient,
            fees: managers
                .iter()
                .map(|&manager| IVoter::FeeClaim {
                    manager,
                    maxCheckpoints: U256::from(MAX_CHECKPOINTS),
                })
                .collect(),
            incentives: Vec::new(),
        }],
        refundRecipient: recipient,
    }
}

fn u48(value: u64) -> U48 {
    U48::try_from(value).expect("fits 48 bits")
}

// ------------------------------------------------------------------ the scenario's steps

/// Pinned contracts the stake proof calls, checked live before use.
const STAKE_CONTRACTS: [&PinnedContract; 24] = [
    &base::AERO,
    &base::USDC,
    &base::WETH9,
    &base::NVDAC,
    &base::METAC,
    &base::SPCXC,
    &base::ESCROW,
    &base::VOTER,
    &base::LEAF_VOTER,
    &base::FACTORY_REGISTRY,
    &base::METAROUTER,
    &base::AERO_USDC_CL_POOL,
    &base::AERO_USDC_V2_POOL,
    &base::USDC_USDT_CL_GAUGE,
    &base::USDC_NVDAC_CL_GAUGE,
    &base::WETH_USDC_CL_GAUGE,
    &base::USDC_METAC_CL_GAUGE,
    &base::USDC_SPCXC_CL_GAUGE,
    &base::YNVDAC_DEPOSITOR,
    &base::YNVDAC_SHARE,
    &base::RELAY_FACTORY_REGISTRY,
    &base::RELAY_FACTORY,
    &base::RELAY,
    &base::RELAY_PAYMENTS_MODULE,
];

/// The fixture pools beyond example 04's: the WETH fee pool and the DS-3/DS-4 CL pool.
const FIXTURE_POOLS: [&PinnedContract; 5] = [
    &base::WETH_USDC_CL_POOL,
    &base::USDC_USDT_CL_POOL,
    &base::USDC_NVDAC_CL_POOL,
    &base::USDC_METAC_CL_POOL,
    &base::USDC_SPCXC_CL_POOL,
];

/// Wave 1: reads each unique pinned contract's runtime bytecode once, verifies its codehash, and
/// reuses that same bytecode for Appendix A.7 EIP-1167 clone target verification.
async fn verify_unique_pins_and_clones(fork: &Fork, sem: &Arc<Semaphore>) {
    let header = fork
        .harness
        .latest_header()
        .await
        .expect("latest header for pin and Appendix A.7 clone check");

    let mut unique_pins: BTreeMap<Address, PinnedContract> = BTreeMap::new();
    let mut register = |pin: PinnedContract| {
        if let Some(prev) = unique_pins.insert(pin.address, pin) {
            assert_eq!(
                prev.codehash, pin.codehash,
                "consistent codehash pin for {} / {}",
                prev.name, pin.name
            );
        }
    };
    for pinned in STAKE_CONTRACTS.into_iter().chain(FIXTURE_POOLS) {
        register(*pinned);
    }
    for row in &base::APPENDIX_A7_POOLS {
        if let Some(expected_impl) = row.implementation {
            register(row.contract);
            register(expected_impl);
        }
    }

    let rpc = fork.harness.erpc();
    let mut code_set = JoinSet::new();
    for (&addr, &pin) in &unique_pins {
        let permit = Arc::clone(sem)
            .acquire_owned()
            .await
            .expect("semaphore open");
        let rpc = Arc::clone(&rpc);
        code_set.spawn(async move {
            let _permit = permit;
            let code = rpc
                .get_code_pinned_uncached(&header, addr)
                .await
                .expect("read pinned runtime bytecode");
            (addr, pin, code)
        });
    }
    let mut codes_by_addr = BTreeMap::new();
    while let Some(joined) = code_set.join_next().await {
        let (addr, pin, code) = joined.expect("pin code read joins");
        let found = keccak256(code.as_ref());
        assert_eq!(
            found, pin.codehash,
            "{} at {} has codehash {found} at block {}, not the pinned {}",
            pin.name, pin.address, header.block_number, pin.codehash
        );
        codes_by_addr.insert(addr, code);
    }

    for row in &base::APPENDIX_A7_POOLS {
        if let Some(expected_impl) = row.implementation {
            let code = codes_by_addr
                .get(&row.contract.address)
                .expect("Appendix A.7 named pool bytecode read in wave 1");
            assert_eq!(
                hpm_registry::extract_eip1167_clone_target(code.as_ref()),
                Some(expected_impl.address),
                "{} is an EIP-1167 clone of {}",
                row.contract.name,
                expected_impl.name
            );
        }
    }
}

/// Wave 2: verifies `observe([1800, 0])` across every unique Appendix A.7 and fixture pool in
/// parallel.
async fn verify_twap_pools(fork: &Fork, sem: &Arc<Semaphore>, ledger: &mut Ledger) {
    let mut pools: Vec<Address> = base::APPENDIX_A7_POOLS
        .iter()
        .map(|row| row.contract.address)
        .collect();
    assert_eq!(
        pools.len(),
        11,
        "Appendix A.7 lists eleven allocation pools"
    );
    pools.extend(FIXTURE_POOLS.iter().map(|pool| pool.address));
    pools.sort_unstable();
    pools.dedup();

    let mut twap_set = JoinSet::new();
    for (idx, &pool) in pools.iter().enumerate() {
        let permit = Arc::clone(sem)
            .acquire_owned()
            .await
            .expect("semaphore open");
        let harness = Arc::clone(&fork.harness);
        twap_set.spawn(async move {
            let _permit = permit;
            let observed = harness
                .read(
                    pool,
                    &observeCall {
                        secondsAgos: vec![TWAP_WINDOW_SECS, 0],
                    },
                )
                .await
                .expect("the read returns and decodes");
            (idx, pool, observed)
        });
    }
    let mut observed_by_idx = BTreeMap::new();
    while let Some(joined) = twap_set.join_next().await {
        let (idx, pool, observed) = joined.expect("TWAP observe read joins");
        observed_by_idx.insert(idx, (pool, observed));
    }
    for (_, (pool, observed)) in observed_by_idx {
        assert_eq!(
            observed.tickCumulatives.len(),
            2,
            "two cumulatives from {pool}"
        );
    }
    println!(
        "   TWAP observe([{TWAP_WINDOW_SECS}, 0]) succeeds on {} pools",
        pools.len()
    );
    ledger.ok("observe([1800, 0]) succeeds on every example-04 and fixture pool");
}

/// Checks every pinned contract (deduplicated across stake contracts, fixture pools, Appendix A.7
/// named pools and their EIP-1167 implementations) and `observe([1800, 0])` on every Appendix A.7
/// and fixture pool in two bounded parallel waves, avoiding duplicate `get_code` reads.
async fn check_pins_and_twap(fork: &Fork, ledger: &mut Ledger) {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_READS));
    verify_unique_pins_and_clones(fork, &sem).await;
    verify_twap_pools(fork, &sem, ledger).await;
}

/// Funds the holder and the trader by signed swaps only.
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
                amount: U256::from(HOLDER_USDC_WEI),
                min_out: U256::from(5_000_000_000_u64),
            },
            FundingLeg::MetarouterExactIn {
                router: &base::METAROUTER,
                pool: &base::USDC_NVDAC_CL_POOL,
                token_in: &base::USDC,
                token_out: &base::NVDAC,
                amount: Spend::Exact(U256::from(MAKINA_USDC)),
                min_out: U256::from(300_000_000_u64),
            },
            FundingLeg::MetarouterExactIn {
                router: &base::METAROUTER,
                pool: &base::AERO_USDC_CL_POOL,
                token_in: &base::USDC,
                token_out: &base::AERO,
                amount: Spend::Share(Bps::new(6_000).expect("60 %")),
                min_out: U256::from(5_000_000_000_000_000_000_000_u128),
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
                min_out: U256::from(8_000_000_000_u64),
            },
        ],
    )
    .await
    .expect("the trader is funded");
}

/// Spike steps 1 and 2: MAXTIME and a fresh stake at the longest accepted term.
async fn create_stake(fork: &Fork, holder: &FreshKey, ledger: &mut Ledger) -> Stake {
    let me = holder.address();
    let aero = fork.balance(&base::AERO, me).await;
    let created: u128 = (aero / U256::from(2_u8)).to();
    let added: u128 = (aero / U256::from(8_u8)).to();
    fork.approve(
        holder,
        &base::AERO,
        base::ESCROW.address,
        U256::from(created + added),
    )
    .await;
    let weeks = max_weeks(fork, me, created, ledger).await;

    let call = IEscrow::createStakeCall {
        value: created,
        stakingWeeks: u48(weeks),
        isPermanent: false,
    };
    let receipt = fork.send_call(holder, base::ESCROW.address, &call).await;
    let id = minted_id(&receipt, base::ESCROW.address).expect("createStake mints a stake");
    assert_eq!(
        fork.read(base::ESCROW.address, &IEscrow::ownerOfCall { tokenId: id })
            .await,
        me,
        "the holder owns the new stake"
    );
    let end = check_new_stake(fork, me, id, created, weeks, ledger).await;
    Stake {
        id,
        created,
        added,
        end,
        gauges: Vec::new(),
    }
}

/// MAXTIME: the largest week count `W*` the escrow accepts at the head, which must be the
/// kernel's `ve_extension_weeks` there, while `W* + 1` reverts.
async fn max_weeks(fork: &Fork, me: Address, created: u128, ledger: &mut Ledger) -> u64 {
    let now = fork.head_timestamp().await;
    let floor = measured::STAKE_MAX_TERM_SECS / WEEK_SECS;
    let mut accepted = None;
    for weeks in (floor.saturating_sub(1)..=floor + 2).rev() {
        let call = IEscrow::createStakeCall {
            value: created,
            stakingWeeks: u48(weeks),
            isPermanent: false,
        };
        if fork.returns(me, base::ESCROW.address, &call).await {
            accepted = Some(weeks);
            break;
        }
    }
    let weeks = accepted.expect("some term is accepted");
    assert_eq!(
        weeks,
        ve_extension_weeks_at(now, measured::STAKE_MAX_TERM_SECS),
        "ve_extension_weeks at the inclusion time returns W*"
    );
    assert_eq!(weeks, measured::STAKE_MAX_WEEKS_AT_PIN, "W* near the pin");
    let too_long = IEscrow::createStakeCall {
        value: created,
        stakingWeeks: u48(weeks + 1),
        isPermanent: false,
    };
    fork.assert_reverts::<_, IEscrow::StakingPeriodTooLong>(me, base::ESCROW.address, &too_long)
        .await;
    println!(
        "   MAXTIME: W* = {weeks} weeks accepted at {now}, {} rejected",
        weeks + 1
    );
    ledger.ok("W* + 1 weeks is rejected (StakingPeriodTooLong) and W* equals ve_extension_weeks");
    weeks
}

/// Spike step 2's checks on a new stake; returns its end.
async fn check_new_stake(
    fork: &Fork,
    me: Address,
    id: U256,
    created: u128,
    weeks: u64,
    ledger: &mut Ledger,
) -> u64 {
    let staked = fork
        .read(base::ESCROW.address, &IEscrow::stakedCall { tokenId: id })
        .await;
    let end: u64 = staked.end.to();
    assert_eq!(staked.amount, created, "the stake holds what was locked");
    assert!(!staked.isPermanent, "a fixed-term stake");
    assert_eq!(end % WEEK_SECS, 0, "the end is aligned to a week");
    ledger.ok("the end is aligned to a week");
    let included = fork.head_timestamp().await;
    assert_eq!(
        end,
        week_floor(included) + weeks * WEEK_SECS,
        "end = week_floor(t) + W*·W"
    );

    let holding = fork
        .read(
            base::VOTER.address,
            &IVoter::allocationChainAmountsCall {
                tokenId: id,
                chainId: U256::ZERO,
            },
        )
        .await;
    assert_eq!(holding, created, "the holding ledger books the stake");
    ledger.ok("new stake is parked on the voter's holding ledger (chain 0)");
    let state = fork
        .read(
            base::LEAF_VOTER.address,
            &ILeafVoter::tokenStatesCall { tokenId: id },
        )
        .await;
    assert_eq!(state.chainAllocation, 0, "Base books nothing");
    ledger.ok("nothing is booked on Base yet");
    let extend = IEscrow::increaseStakingPeriodCall {
        tokenId: id,
        stakingWeeks: u48(weeks),
    };
    fork.assert_reverts::<_, IEscrow::StakingPeriodNotInFuture>(me, base::ESCROW.address, &extend)
        .await;
    ledger.ok("extending a stake already at the longest term reverts (StakingPeriodNotInFuture)");
    end
}

/// Spike steps 3 and 4: one call moves the stake to Base and splits it 50 / 50; what the voter
/// rejects inside the cooldown.
async fn allocate_and_reject(
    fork: &Fork,
    holder: &FreshKey,
    stake: &mut Stake,
    ledger: &mut Ledger,
) {
    let me = holder.address();
    let [first, second] = split_by_bps(stake.created, [5_000, 5_000]);
    let gauges = ascending(vec![
        (base::USDC_USDT_CL_GAUGE.address, first),
        (base::USDC_NVDAC_CL_GAUGE.address, second),
    ]);
    let call = allocate_call(stake.id, stake.created, &gauges, me);
    fork.send_call(holder, base::VOTER.address, &call).await;
    for (gauge, amount) in &gauges {
        let booked = fork
            .read(
                base::LEAF_VOTER.address,
                &ILeafVoter::allocationsCall {
                    tokenId: stake.id,
                    gauge: *gauge,
                },
            )
            .await;
        assert_eq!(booked, *amount, "gauge {gauge}");
        ledger.ok("a gauge holds its exact amount");
    }
    assert_eq!(
        holding_ledger(fork, stake.id).await,
        0,
        "the holding ledger is empty"
    );
    ledger.ok("the holding ledger is empty");
    stake.gauges = gauges;

    let everything_elsewhere = allocate_call(
        stake.id,
        0,
        &[(base::USDC_METAC_CL_GAUGE.address, stake.created)],
        me,
    );
    fork.assert_reverts::<_, IVoter::CooldownActive>(
        me,
        base::VOTER.address,
        &everything_elsewhere,
    )
    .await;
    assert_eq!(
        IVoter::CooldownActive::SELECTOR,
        [0xaa, 0x9a, 0x98, 0xdf],
        "CooldownActive is 0xaa9a98df"
    );
    ledger.ok("a second allocation inside the cooldown reverts (CooldownActive 0xaa9a98df)");
    let one_short = allocate_call(
        stake.id,
        0,
        &[(base::USDC_METAC_CL_GAUGE.address, stake.created - 1)],
        me,
    );
    fork.assert_reverts::<_, IVoter::ChainAllocationMismatch>(me, base::VOTER.address, &one_short)
        .await;
    ledger.ok("a gauge list one unit short reverts (ChainAllocationMismatch)");
    let mut unsorted = stake.gauges.clone();
    unsorted.reverse();
    let unsorted = allocate_call(stake.id, 0, &unsorted, me);
    fork.assert_reverts::<_, IVoter::GaugesNotStrictlyAscending>(
        me,
        base::VOTER.address,
        &unsorted,
    )
    .await;
    ledger.ok("an unsorted gauge list reverts (GaugesNotStrictlyAscending)");
}

async fn holding_ledger(fork: &Fork, id: U256) -> u128 {
    fork.read(
        base::VOTER.address,
        &IVoter::allocationChainAmountsCall {
            tokenId: id,
            chainId: U256::ZERO,
        },
    )
    .await
}

/// The gauges and weights of the re-weight after the cooldown: the WETH fee pool and three
/// stock pools (two low-vote gauges and `NVDAc`), a quarter each.
fn fee_gauges(total: u128) -> Vec<(Address, u128)> {
    let parts = split_by_bps(total, [2_500, 2_500, 2_500, 2_500]);
    let gauges = ascending(
        [
            base::WETH_USDC_CL_GAUGE.address,
            base::USDC_SPCXC_CL_GAUGE.address,
            base::USDC_NVDAC_CL_GAUGE.address,
            base::USDC_METAC_CL_GAUGE.address,
        ]
        .into_iter()
        .map(|gauge| (gauge, 0))
        .collect(),
    );
    gauges
        .into_iter()
        .zip(parts)
        .map(|((gauge, _), amount)| (gauge, amount))
        .collect()
}

/// Spike steps 5 and 6: an idle increase while the cooldown runs, the advance across the
/// cooldown (`OpensAfter(CooldownActive)`), and the re-weight that books the addition.
async fn increase_and_reweight(
    fork: &Fork,
    holder: &FreshKey,
    stake: &mut Stake,
    ledger: &mut Ledger,
) {
    let me = holder.address();
    let increase = IEscrow::increaseStakeAmountCall {
        tokenId: stake.id,
        value: stake.added,
    };
    fork.send_call(holder, base::ESCROW.address, &increase)
        .await;
    assert_eq!(
        holding_ledger(fork, stake.id).await,
        stake.added,
        "the addition is idle"
    );
    ledger.ok("the addition sits idle on the holding ledger");
    let snapshot = fork
        .read(
            base::LEAF_VOTER.address,
            &ILeafVoter::tokenSnapshotCall { tokenId: stake.id },
        )
        .await;
    assert_eq!(snapshot.staked, stake.created, "Base books the old amount");
    ledger.ok("Base still books the old amount");
    let gauges = fee_gauges(stake.created + stake.added);
    let reweight = allocate_call(stake.id, stake.added, &gauges, me);
    fork.assert_reverts::<_, IVoter::CooldownActive>(me, base::VOTER.address, &reweight)
        .await;
    ledger.ok("putting it to work inside the cooldown reverts (CooldownActive)");

    let cooldown: u64 = fork
        .read(
            base::LEAF_VOTER.address,
            &ILeafVoter::allocationCooldownCall {},
        )
        .await
        .to();
    assert_eq!(cooldown, measured::ALLOCATION_COOLDOWN_SECS, "47 h");
    let max_gauges = fork
        .read(base::LEAF_VOTER.address, &ILeafVoter::maxGaugesCall {})
        .await;
    assert_eq!(
        max_gauges,
        U256::from(measured::MAX_GAUGES),
        "at most 20 gauges"
    );
    let clock = ChainClock::new(fork.harness_ref()).expect("a loopback clock");
    let advance = clock
        .advance(
            cooldown + COOLDOWN_MARGIN_SECS,
            GateEvidence {
                name: "allocation cooldown",
                direction: GateDirection::OpensAfter(
                    RevertExpectation::of::<IVoter::CooldownActive>(),
                ),
            },
            &CallProbe::new(me, base::VOTER.address, Bytes::from(reweight.abi_encode())),
        )
        .await
        .expect("the cooldown gate shows closed, then open");
    println!("   clock  {advance}");
    ledger.ok("the allocation cooldown opens after advance(cooldown) (OpensAfter evidence)");

    fork.send_call(holder, base::VOTER.address, &reweight).await;
    for (gauge, amount) in &gauges {
        let booked = fork
            .read(
                base::LEAF_VOTER.address,
                &ILeafVoter::allocationsCall {
                    tokenId: stake.id,
                    gauge: *gauge,
                },
            )
            .await;
        assert_eq!(booked, *amount, "gauge {gauge}");
    }
    ledger.ok("after the cooldown the addition is booked and every gauge holds its exact share");
    let dropped = fork
        .read(
            base::LEAF_VOTER.address,
            &ILeafVoter::allocationsCall {
                tokenId: stake.id,
                gauge: base::USDC_USDT_CL_GAUGE.address,
            },
        )
        .await;
    assert_eq!(dropped, 0, "the gauge list is a full overwrite");
    let idle = fork
        .read(
            base::LEAF_VOTER.address,
            &ILeafVoter::allocationsCall {
                tokenId: stake.id,
                gauge: Address::ZERO,
            },
        )
        .await;
    assert_eq!(
        idle + holding_ledger(fork, stake.id).await,
        0,
        "nothing idle"
    );
    ledger.ok("nothing is left idle and a dropped gauge holds nothing");
    stake.gauges = gauges;
}

/// A Makina deposit of half the holder's `NVDAc` into `yNVDAc` with a minimum-shares bound
/// (design §10.3: does accounting go stale after a clock advance?).
async fn makina_deposit(fork: &Fork, holder: &FreshKey, after: &'static str, ledger: &mut Ledger) {
    let me = holder.address();
    let depositor = base::YNVDAC_DEPOSITOR.address;
    let machine = fork.read(depositor, &IMakina::machineCall {}).await;
    assert_eq!(
        machine,
        base::YNVDAC_MACHINE.address,
        "the depositor's machine is the pin"
    );
    base::YNVDAC_MACHINE
        .check_live(fork.harness_ref())
        .await
        .expect("the machine's code is the pin");
    let assets = fork.balance(&base::NVDAC, me).await / U256::from(2_u8);
    assert!(!assets.is_zero(), "the holder has NVDAc to deposit");
    let quote = fork
        .read(machine, &IMakina::convertToSharesCall { assets })
        .await;
    let min_shares = quote * U256::from(MAKINA_MIN_SHARES_BPS) / U256::from(10_000_u16);
    let before = fork.balance(&base::YNVDAC_SHARE, me).await;
    fork.approve(holder, &base::NVDAC, depositor, assets).await;
    let deposit = IMakina::depositCall {
        assets,
        receiver: me,
        minShares: min_shares,
        referralKey: B256::ZERO,
    };
    fork.send_call(holder, depositor, &deposit).await;
    let minted = grew(
        fork.balance(&base::YNVDAC_SHARE, me).await,
        before,
        "the deposit only adds shares",
    );
    assert!(
        minted >= min_shares && !min_shares.is_zero(),
        "{minted} < {min_shares}"
    );
    assert!(
        fork.allowance(&base::NVDAC, me, depositor).await.is_zero(),
        "no allowance left"
    );
    println!(
        "   Makina yNVDAc deposit {after}: {assets} NVDAc units -> {minted} shares (min {min_shares})"
    );
    ledger.ok(after);
}

/// A pool the trader swaps through, its gauge, and the token the trader sells second.
#[derive(Clone, Copy, Debug)]
struct FeePool {
    pool: &'static PinnedContract,
    gauge: &'static PinnedContract,
    /// The pool's token other than USDC (WETH for the WETH pool, a stock token otherwise).
    other: &'static PinnedContract,
}

/// The three stock pools whose fee yield the proof measures, in [`measured::STOCK_FEE_YIELDS`]
/// order.
const STOCK_POOLS: [FeePool; 3] = [
    FeePool {
        pool: &base::USDC_SPCXC_CL_POOL,
        gauge: &base::USDC_SPCXC_CL_GAUGE,
        other: &base::SPCXC,
    },
    FeePool {
        pool: &base::USDC_NVDAC_CL_POOL,
        gauge: &base::USDC_NVDAC_CL_GAUGE,
        other: &base::NVDAC,
    },
    FeePool {
        pool: &base::USDC_METAC_CL_POOL,
        gauge: &base::USDC_METAC_CL_GAUGE,
        other: &base::METAC,
    },
];

/// The WETH fee pool (WETH is its `token0`).
const WETH_POOL: FeePool = FeePool {
    pool: &base::WETH_USDC_CL_POOL,
    gauge: &base::WETH_USDC_CL_GAUGE,
    other: &base::WETH9,
};

/// A gauge's voting-rewards manager, as the gauge names it and the registry attests it, and the
/// pool's gauge as the registry maps it (design §9.3, Appendix A.2).
async fn rewards_manager(fork: &Fork, fee_pool: FeePool) -> Address {
    let gauge = fee_pool.gauge.address;
    let registered = fork
        .read(
            base::FACTORY_REGISTRY.address,
            &IFactoryRegistry::targetToGaugeCall {
                target: fee_pool.pool.address,
            },
        )
        .await;
    assert_eq!(
        registered, gauge,
        "the registry maps {} to its gauge",
        fee_pool.pool.name
    );
    let manager = fork.read(gauge, &IGauge::votingRewardsManagerCall {}).await;
    let attested = fork
        .read(
            base::FACTORY_REGISTRY.address,
            &IFactoryRegistry::gaugeToRewardsCall { gauge },
        )
        .await;
    assert_eq!(
        manager, attested,
        "the registry attests {}'s rewards manager",
        fee_pool.gauge.name
    );
    manager
}

/// The pool's `sqrtPriceX96` at the head.
async fn sqrt_price(fork: &Fork, pool: &PinnedContract) -> U256 {
    let slot0 = fork.read(pool.address, &slot0Call {}).await;
    U256::from::<U160>(slot0.sqrtPriceX96)
}

/// The stake's unclaimed fees on `manager`, valued in USDC (the pool's `token0`) at the pool
/// price.
async fn earned_value(fork: &Fork, manager: Address, id: U256, fee_pool: FeePool) -> U256 {
    let earned = fork
        .read(
            manager,
            &earnedFeesCall {
                tokenId: id,
                maxCheckpoints: U256::from(MAX_CHECKPOINTS),
            },
        )
        .await;
    let sqrt = sqrt_price(fork, fee_pool.pool).await;
    quote_value(earned.amount0, earned.amount1, sqrt, QuoteToken::Token0).expect("fees fit")
}

/// The trader's round trips through one stock pool, and the fees the stake earned from them:
/// returns the stake's allocation to the pool's gauge and the yield per unit of volume.
async fn measure_fee_yield(
    fork: &Fork,
    trader: &FreshKey,
    stake: &Stake,
    fee_pool: FeePool,
) -> (u128, FeeYield) {
    let token0 = fork.read(fee_pool.pool.address, &token0Call {}).await;
    assert_eq!(
        token0,
        base::USDC.address,
        "USDC is {}'s token0",
        fee_pool.pool.name
    );
    let manager = rewards_manager(fork, fee_pool).await;
    let before = earned_value(fork, manager, stake.id, fee_pool).await;
    let route = TradeRoute::new(
        &base::METAROUTER,
        fee_pool.pool,
        &base::USDC,
        fee_pool.other,
    );
    let report = trade(fork.harness_ref(), trader, &route, TRADER_ROUNDS)
        .await
        .expect("the trader's round trips succeed");
    assert!(
        report.fees_grew_in_both_tokens(),
        "{}: voters' fees grew",
        fee_pool.pool.name
    );
    let after = earned_value(fork, manager, stake.id, fee_pool).await;
    let earned = after
        .checked_sub(before)
        .expect("fees never shrink before a claim");
    let sqrt = sqrt_price(fork, fee_pool.pool).await;
    let volume = quote_value(report.sold_a, report.sold_b, sqrt, QuoteToken::Token0)
        .expect("the volume fits");
    let allocated = stake
        .gauges
        .iter()
        .find_map(|&(gauge, amount)| (gauge == fee_pool.gauge.address).then_some(amount))
        .expect("the stake votes for the gauge");
    (allocated, fee_yield(volume, earned).expect("a volume"))
}

/// Spike step 7 and task 10.2's measurement: a trader key's round trips through each fee pool;
/// the stake's fees grow, and their yield per unit of volume on the stock-pool gauges is
/// measured. No clock RPC: only signed swaps and the blocks they mine (ADR-003 C7).
async fn trade_and_measure(fork: &Fork, trader: &FreshKey, stake: &Stake, ledger: &mut Ledger) {
    let mut measured_rows = Vec::new();
    for (fee_pool, row) in STOCK_POOLS.into_iter().zip(measured::STOCK_FEE_YIELDS) {
        assert_eq!(
            row.gauge, fee_pool.gauge,
            "the measured row names this gauge"
        );
        let (allocated, earned) = measure_fee_yield(fork, trader, stake, fee_pool).await;
        println!(
            "   fee yield {}: stake {allocated} AERO-wei, volume {} USDC units, earned {}, {} ppb (row: stake {}, floor {} ppb)",
            fee_pool.pool.name,
            earned.volume_quote,
            earned.earned_quote,
            earned.yield_ppb,
            row.stake_aero,
            row.yield_ppb_floor
        );
        measured_rows.push((row, allocated, earned));
    }
    for (row, allocated, earned) in measured_rows {
        let pool = row.pool.name;
        assert!(
            !earned.earned_quote.is_zero(),
            "{pool}: the stake earned fees"
        );
        assert!(
            earned.yield_ppb >= U256::from(row.yield_ppb_floor),
            "{pool}: the yield fell below its recorded floor"
        );
        assert!(
            allocated.abs_diff(row.stake_aero) <= row.stake_aero / 100,
            "{pool}: the measured stake is the recorded one (within 1 %)"
        );
    }
    ledger.ok("fees grow after a trader key's swaps (fee yield per volume on stock-pool gauges)");

    // The WETH pool: the trader wraps ether and round-trips WETH through it.
    fork.send(
        trader,
        base::WETH9.address,
        Bytes::from(deposit_0Call {}.abi_encode()),
        U256::from(TRADER_WETH_WEI),
    )
    .await;
    let manager = rewards_manager(fork, WETH_POOL).await;
    let route = TradeRoute::new(&base::METAROUTER, WETH_POOL.pool, &base::WETH9, &base::USDC);
    let report = trade(fork.harness_ref(), trader, &route, TRADER_ROUNDS)
        .await
        .expect("the trader's WETH round trips succeed");
    assert!(report.a_is_token0, "WETH is the WETH pool's token0");
    let earned = fork
        .read(
            manager,
            &earnedFeesCall {
                tokenId: stake.id,
                maxCheckpoints: U256::from(MAX_CHECKPOINTS),
            },
        )
        .await;
    assert!(!earned.amount0.is_zero(), "the stake earned WETH fees");
    ledger.ok("the stake earns WETH fees on the WETH pool's gauge");
}

/// Spike step 8 and the native-ETH fact: one claim covers every manager; the receipt says what
/// arrived, per token; WETH arrives as native ETH.
async fn claim(
    fork: &Fork,
    holder: &FreshKey,
    trader: &FreshKey,
    stake: &Stake,
    ledger: &mut Ledger,
) {
    let me = holder.address();
    let mut managers = Vec::new();
    for fee_pool in STOCK_POOLS.into_iter().chain([WETH_POOL]) {
        managers.push(rewards_manager(fork, fee_pool).await);
    }
    let pays_trader = claim_call(stake.id, &managers, trader.address());
    assert!(
        fork.returns(me, base::VOTER.address, &pays_trader).await,
        "a claim paying another address is accepted"
    );
    ledger.ok("a claim that pays another address is accepted by the contract (pin the recipient)");
    fork.assert_reverts::<_, IVoter::NotAuthorized>(
        trader.address(),
        base::VOTER.address,
        &pays_trader,
    )
    .await;
    ledger.ok("a key that does not own the stake cannot claim (NotAuthorized)");

    let tokens = [
        &base::USDC,
        &base::SPCXC,
        &base::NVDAC,
        &base::METAC,
        &base::WETH9,
    ];
    let mut before = BTreeMap::new();
    for token in tokens {
        before.insert(token.address, fork.balance(token, me).await);
    }
    let receipt = fork
        .send_call(
            holder,
            base::VOTER.address,
            &claim_call(stake.id, &managers, me),
        )
        .await;
    let claimed = claimed_fees(&receipt, stake.id, me);
    for token in tokens {
        let delta = grew(
            fork.balance(token, me).await,
            before
                .get(&token.address)
                .copied()
                .expect("read before the claim"),
            "a claim only adds tokens",
        );
        let event = claimed.get(&token.address).copied().unwrap_or_default();
        println!(
            "   ClaimFees {}: {event} (balance change {delta})",
            token.name
        );
        if token.address == base::WETH9.address {
            assert!(delta.is_zero(), "no WETH token arrives");
        } else {
            assert_eq!(
                delta, event,
                "{}: the events equal the balance change",
                token.name
            );
        }
    }
    ledger.ok("the ClaimFees events equal the balance change exactly");
    let weth_fees = claimed
        .get(&base::WETH9.address)
        .copied()
        .expect("a ClaimFees event names WETH as its token");
    let inflow = fork
        .harness
        .native_inflow(receipt.transaction_hash, me)
        .await
        .expect("the node traces the claim");
    assert!(!weth_fees.is_zero(), "some WETH fees");
    assert_eq!(
        inflow, weth_fees,
        "the WETH fees arrive as native ETH (call trace)"
    );
    native_discriminator(fork, &managers).await;
    ledger.ok("WETH fees arrive as native ETH: ClaimFees names the manager's wrappedNative (WETH), the trace pays it natively");
}

/// The provider's `native_if(log.token == read.wrapped[log.origin], …)` (design §9.4) reads
/// `wrappedNative()` of each rewards manager: on the WETH pool's manager it is WETH9, the token
/// its `ClaimFees` names, and on a stock pool's manager it is neither pool token, so a stock
/// pool's fees are never taken for native ETH.
async fn native_discriminator(fork: &Fork, managers: &[Address]) {
    let stock_manager = managers
        .first()
        .expect("the claim names a stock manager first");
    let weth_manager = managers.last().expect("and the WETH pool's manager last");
    let wrapped = fork
        .read(*weth_manager, &IRewardsManager::wrappedNativeCall {})
        .await;
    assert_eq!(
        wrapped,
        base::WETH9.address,
        "the WETH pool's manager unwraps WETH9"
    );
    let stock = STOCK_POOLS.first().expect("a stock pool");
    let stock_wrapped = fork
        .read(*stock_manager, &IRewardsManager::wrappedNativeCall {})
        .await;
    assert!(
        stock_wrapped != base::USDC.address && stock_wrapped != stock.other.address,
        "{}: wrappedNative {stock_wrapped} is neither pool token",
        stock.pool.name
    );
}

/// Spike step 9: two swaps and two balance checks in one router call from an EOA, and a failing
/// balance check that reverts the whole call.
async fn router_batch(fork: &Fork, holder: &FreshKey, ledger: &mut Ledger) {
    let me = holder.address();
    let router = base::METAROUTER.address;
    let aero0 = fork.balance(&base::AERO, me).await;
    let nvda0 = fork.balance(&base::NVDAC, me).await;
    fork.approve(holder, &base::USDC, router, U256::from(100_000_000_u64))
        .await;
    let deadline = fork.head_timestamp().await + DEADLINE_SECS;
    let batch = metarouter_execute_call(
        &[
            CL_SWAP_EXACT_IN,
            CL_SWAP_EXACT_IN,
            BALANCE_CHECK,
            BALANCE_CHECK,
        ],
        vec![
            swap_exact_in_input(
                vec![base::AERO_USDC_CL_POOL.address],
                base::USDC.address,
                U256::from(60_000_000_u64),
                U256::from(1_u8),
                me,
            ),
            swap_exact_in_input(
                vec![base::USDC_NVDAC_CL_POOL.address],
                base::USDC.address,
                U256::from(40_000_000_u64),
                U256::from(1_u8),
                me,
            ),
            balance_check_input(base::AERO.address, me, aero0 + U256::from(1_u8)),
            balance_check_input(base::NVDAC.address, me, nvda0 + U256::from(1_u8)),
        ],
        deadline,
    );
    fork.send(holder, router, batch, U256::ZERO).await;
    assert!(fork.balance(&base::AERO, me).await > aero0, "AERO arrived");
    assert!(
        fork.balance(&base::NVDAC, me).await > nvda0,
        "NVDAc arrived"
    );
    assert!(
        fork.allowance(&base::USDC, me, router).await.is_zero(),
        "the exact allowance is used up"
    );
    ledger.ok("two swaps and two balance checks in one call; the exact allowance is used up");

    fork.approve(holder, &base::USDC, router, U256::from(10_000_000_u64))
        .await;
    let unreachable_floor = fork.balance(&base::AERO, me).await + U256::from(10_u128.pow(24));
    let failing = metarouter_execute_call(
        &[CL_SWAP_EXACT_IN, BALANCE_CHECK],
        vec![
            swap_exact_in_input(
                vec![base::AERO_USDC_CL_POOL.address],
                base::USDC.address,
                U256::from(10_000_000_u64),
                U256::from(1_u8),
                me,
            ),
            balance_check_input(base::AERO.address, me, unreachable_floor),
        ],
        deadline,
    );
    let outcome = fork
        .harness
        .call(me, router, failing, U256::ZERO)
        .await
        .expect("eth_call");
    assert!(
        outcome.reverted_with(InsufficientBalance::SELECTOR),
        "{outcome:?}"
    );
    ledger.ok("a balance check that fails reverts the whole call (InsufficientBalance)");
    fork.approve(holder, &base::USDC, router, U256::ZERO).await;
}

/// Metarouter `V2_SWAP_EXACT_IN` (`0x08`, design §9.3 "not yet executed") with a minimum output
/// and a balance check, through the AERO / USDC volatile pool.
async fn v2_swap(fork: &Fork, holder: &FreshKey, ledger: &mut Ledger) {
    let me = holder.address();
    let router = base::METAROUTER.address;
    let pool = base::AERO_USDC_V2_POOL.address;
    let spend = U256::from(V2_SPEND_USDC);
    let quote = fork
        .read(
            pool,
            &IV2Pool::getAmountOutCall {
                amountIn: spend,
                tokenIn: base::USDC.address,
            },
        )
        .await;
    let min_out = quote * U256::from(V2_MIN_OUT_PERCENT) / U256::from(100_u8);
    let aero0 = fork.balance(&base::AERO, me).await;
    fork.approve(holder, &base::USDC, router, spend).await;
    let deadline = fork.head_timestamp().await + DEADLINE_SECS;
    let call = metarouter_execute_call(
        &[V2_SWAP_EXACT_IN, BALANCE_CHECK],
        vec![
            swap_exact_in_input(vec![pool], base::USDC.address, spend, min_out, me),
            balance_check_input(base::AERO.address, me, aero0 + min_out),
        ],
        deadline,
    );
    fork.send(holder, router, call, U256::ZERO).await;
    let received = grew(
        fork.balance(&base::AERO, me).await,
        aero0,
        "the swap only adds AERO",
    );
    assert!(
        received >= min_out && !min_out.is_zero(),
        "{received} < {min_out}"
    );
    assert!(
        fork.allowance(&base::USDC, me, router).await.is_zero(),
        "the exact allowance is used up"
    );
    println!(
        "   V2_SWAP_EXACT_IN: {spend} USDC units -> {received} AERO-wei (quote {quote}, min {min_out})"
    );
    ledger.ok("Metarouter V2_SWAP_EXACT_IN (0x08) with a minimum output and a balance check");
}

/// Spike step 10: the term gate is closed at the head, the advance across the term week
/// (`OpensAfter(StakingPeriodNotInFuture)`), the extension, and the next allocation that carries
/// the new end to the gauges.
async fn extend_term(fork: &Fork, holder: &FreshKey, stake: &Stake, ledger: &mut Ledger) {
    let me = holder.address();
    let now = fork.head_timestamp().await;
    let weeks = ve_extension_weeks_at(now, measured::STAKE_MAX_TERM_SECS);
    let extend = IEscrow::increaseStakingPeriodCall {
        tokenId: stake.id,
        stakingWeeks: u48(weeks),
    };
    let clock = ChainClock::new(fork.harness_ref()).expect("a loopback clock");
    let advance = clock
        .advance(
            WEEK_SECS,
            GateEvidence {
                name: "term-extension week",
                direction: GateDirection::OpensAfter(RevertExpectation::of::<
                    IEscrow::StakingPeriodNotInFuture,
                >()),
            },
            &CallProbe::new(me, base::ESCROW.address, Bytes::from(extend.abi_encode())),
        )
        .await
        .expect("the term gate shows closed, then open");
    println!("   clock  {advance}");
    ledger.ok("before the term week no term extends the stake; after advance(1 week) it does");

    let now = fork.head_timestamp().await;
    let weeks = ve_extension_weeks_at(now, measured::STAKE_MAX_TERM_SECS);
    let extend = IEscrow::increaseStakingPeriodCall {
        tokenId: stake.id,
        stakingWeeks: u48(weeks),
    };
    fork.send_call(holder, base::ESCROW.address, &extend).await;
    let new_end: u64 = fork
        .read(
            base::ESCROW.address,
            &IEscrow::stakedCall { tokenId: stake.id },
        )
        .await
        .end
        .to();
    assert!(
        new_end > stake.end,
        "the stake ends later ({} -> {new_end})",
        stake.end
    );
    assert_eq!(new_end % WEEK_SECS, 0, "the new end is aligned to a week");
    ledger.ok("the stake ends later");
    let snapshot_end =
        |snapshot: ILeafVoter::tokenSnapshotReturn| -> u64 { snapshot.stakeEnd.to() };
    let snapshot = fork
        .read(
            base::LEAF_VOTER.address,
            &ILeafVoter::tokenSnapshotCall { tokenId: stake.id },
        )
        .await;
    assert_eq!(snapshot_end(snapshot), stake.end, "Base keeps the old end");
    ledger.ok("Base still weighs the gauges with the old end");
    let same = allocate_call(stake.id, 0, &stake.gauges, me);
    fork.send_call(holder, base::VOTER.address, &same).await;
    let snapshot = fork
        .read(
            base::LEAF_VOTER.address,
            &ILeafVoter::tokenSnapshotCall { tokenId: stake.id },
        )
        .await;
    assert_eq!(snapshot_end(snapshot), new_end, "Base takes the new end");
    ledger.ok("the next allocation carries the new end to the gauges");
}

/// Design §9.4 "Relays compound a deposited stake (read)", executed: a fresh stake on the
/// holding ledger, deposited whole into a registered relay. The relay's payments module moves its
/// whole amount into the relay's own permanent stake and leaves the emptied stake with the
/// holder, so the provider's `owned` still holds and its `refuse "empty"` refuses the import
/// (design §9.4 says "not `owned`"; PR-10 defect D4 corrects it). A partial deposit reverts, and
/// a stake allocated to gauges cannot be deposited (`InsufficientChain0Allocation`, seen while
/// exploring; not asserted).
async fn relay_deposit(fork: &Fork, holder: &FreshKey, ledger: &mut Ledger) {
    let me = holder.address();
    let relay = base::RELAY.address;
    let payments = base::RELAY_PAYMENTS_MODULE.address;
    check_relay(fork).await;
    let (id, value) = unallocated_stake(fork, holder).await;
    fork.send_call(
        holder,
        base::ESCROW.address,
        &IEscrow::approveCall {
            to: relay,
            tokenId: id,
        },
    )
    .await;
    let operator = |approved| IEscrow::setApprovalForAllCall {
        operator: payments,
        approved,
    };
    fork.send_call(holder, base::ESCROW.address, &operator(true))
        .await;
    let partial = IRelay::requestDepositCall {
        tokenId: id,
        amount: U256::from(value),
    };
    fork.assert_reverts::<_, IRelay::NotFullStake>(me, relay, &partial)
        .await;

    let before = fork.head().await;
    let whole = IRelay::requestDepositCall {
        tokenId: id,
        amount: RELAY_WHOLE_STAKE,
    };
    let receipt = fork.send_call(holder, relay, &whole).await;
    fork.send_call(holder, base::ESCROW.address, &operator(false))
        .await;
    let requested = receipt
        .logs()
        .iter()
        .filter(|log| log.address() == relay)
        .find_map(|log| IRelay::DepositRequested::decode_log_data(log.data()).ok())
        .expect("the relay records the deposit request");
    assert_eq!(
        (requested.tokenId, requested.account, requested.amount),
        (id, me, U256::from(value)),
        "the relay takes the whole stake from the holder"
    );
    let moved = receipt
        .logs()
        .iter()
        .filter(|log| log.address() == payments)
        .find_map(|log| IPaymentsModule::DepositedIntoNFT::decode_log_data(log.data()).ok())
        .expect("the payments module moves the stake");
    assert_eq!(
        moved.deposits,
        vec![(id, value)],
        "the whole stake is moved"
    );
    let relay_stake = moved.toTokenId;
    relay_stake_grew(fork, relay_stake, value, before).await;
    let emptied = fork
        .read(base::ESCROW.address, &IEscrow::stakedCall { tokenId: id })
        .await;
    assert_eq!(emptied.amount, 0, "the deposited stake is empty");
    assert_eq!(
        fork.read(base::ESCROW.address, &IEscrow::ownerOfCall { tokenId: id })
            .await,
        me,
        "the holder keeps the emptied stake"
    );
    println!(
        "   relay deposit: stake #{id} ({value} AERO-wei) moved into the relay's permanent stake #{relay_stake}; #{id} stays with the holder, empty"
    );
    ledger.ok("a relay deposit moves the whole stake into the relay's own stake; the holder keeps it empty (import refused as empty)");
}

/// The relay is registered: an approved factory created it, and it deposits through the pinned
/// payments module.
async fn check_relay(fork: &Fork) {
    let relay = base::RELAY.address;
    let is_approved_call = IRelayFactoryRegistry::isRelayFactoryApprovedCall {
        factory: base::RELAY_FACTORY.address,
    };
    let is_relay_call = IRelayFactory::isRelayCall { relay };
    let (approved, is_relay, factory, vpm) = tokio::join!(
        fork.read(base::RELAY_FACTORY_REGISTRY.address, &is_approved_call),
        fork.read(base::RELAY_FACTORY.address, &is_relay_call),
        fork.read(relay, &IRelay::factoryCall {}),
        fork.read(relay, &IRelay::vpmCall {}),
    );
    assert!(approved, "the relay factory is approved");
    assert!(is_relay, "the factory created the relay");
    assert_eq!(
        factory,
        base::RELAY_FACTORY.address,
        "the relay names its factory"
    );
    assert_eq!(
        vpm,
        base::RELAY_PAYMENTS_MODULE.address,
        "the relay deposits through the pinned payments module"
    );
}

/// A fresh stake of a quarter of the holder's AERO at the longest term, on the holding ledger
/// (nothing allocated, as a relay deposit requires). Returns its id and amount.
async fn unallocated_stake(fork: &Fork, holder: &FreshKey) -> (U256, u128) {
    let me = holder.address();
    let value: u128 = (fork.balance(&base::AERO, me).await / U256::from(4_u8)).to();
    fork.approve(holder, &base::AERO, base::ESCROW.address, U256::from(value))
        .await;
    let weeks = ve_extension_weeks_at(fork.head_timestamp().await, measured::STAKE_MAX_TERM_SECS);
    let create = IEscrow::createStakeCall {
        value,
        stakingWeeks: u48(weeks),
        isPermanent: false,
    };
    let receipt = fork.send_call(holder, base::ESCROW.address, &create).await;
    let id = minted_id(&receipt, base::ESCROW.address).expect("createStake mints a stake");
    assert_eq!(
        holding_ledger(fork, id).await,
        value,
        "the new stake is on the holding ledger"
    );
    (id, value)
}

/// The relay owns `relay_stake`, a permanent stake that grew by `value` since block `before`.
async fn relay_stake_grew(fork: &Fork, relay_stake: U256, value: u128, before: BlockStamp) {
    let staked_call = IEscrow::stakedCall {
        tokenId: relay_stake,
    };
    let owner_call = IEscrow::ownerOfCall {
        tokenId: relay_stake,
    };
    let (staked_before, staked_after, owner) = tokio::join!(
        fork.harness
            .read_at(base::ESCROW.address, &staked_call, before),
        fork.read(base::ESCROW.address, &staked_call),
        fork.read(base::ESCROW.address, &owner_call),
    );
    let staked_before = staked_before.expect("the relay's stake before the deposit");
    assert_eq!(
        owner,
        base::RELAY.address,
        "the relay owns the stake it compounds"
    );
    assert!(staked_after.isPermanent, "the relay's stake is permanent");
    assert_eq!(
        staked_after.amount,
        staked_before
            .amount
            .checked_add(value)
            .expect("the relay's stake fits"),
        "the relay's stake grows by the deposit"
    );
}

// ------------------------------------------------------------------ the proof

/// The checks of the DS-0 spike (27) this proof re-proves from fresh keys, plus the facts design
/// §9.3 and §9.4 marked read or not yet executed.
const EXPECTED_CHECKS: usize = 34;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "live network RPC fork"]
async fn stake_facts_hold_from_fresh_keys_on_the_pinned_fork() {
    let scenario = ForkScenario::Ds4bAeroStakeFacts;
    let harness =
        EphemeralAnvilHarness::spawn(scenario.launch_config().expect("a base-anvil build"))
            .await
            .expect("the pinned base-anvil fork starts and serves its pin");
    let fork = Fork {
        harness: Arc::new(harness),
    };
    assert_eq!(
        fork.head_timestamp().await,
        BASE_DENIM_PIN_TIMESTAMP,
        "the pin block's time"
    );
    let mut ledger = Ledger::default();
    let holder = FreshKey::generate(ProofRole::Holder).expect("a fresh holder");
    let trader = FreshKey::generate(ProofRole::Trader).expect("a fresh trader");
    assert_ne!(holder.address(), trader.address(), "two fresh keys");

    check_pins_and_twap(&fork, &mut ledger).await;
    fund_parties(&fork, &holder, &trader).await;
    let mut stake = create_stake(&fork, &holder, &mut ledger).await;
    allocate_and_reject(&fork, &holder, &mut stake, &mut ledger).await;
    increase_and_reweight(&fork, &holder, &mut stake, &mut ledger).await;
    makina_deposit(
        &fork,
        &holder,
        "a Makina deposit with minShares succeeds after advance(47 h)",
        &mut ledger,
    )
    .await;
    trade_and_measure(&fork, &trader, &stake, &mut ledger).await;
    claim(&fork, &holder, &trader, &stake, &mut ledger).await;
    router_batch(&fork, &holder, &mut ledger).await;
    v2_swap(&fork, &holder, &mut ledger).await;
    extend_term(&fork, &holder, &stake, &mut ledger).await;
    makina_deposit(
        &fork,
        &holder,
        "a Makina deposit with minShares succeeds after advance(1 week)",
        &mut ledger,
    )
    .await;
    relay_deposit(&fork, &holder, &mut ledger).await;

    println!("STAKE FACTS PASS: {} checks", ledger.checks.len());
    assert_eq!(ledger.checks.len(), EXPECTED_CHECKS, "{:#?}", ledger.checks);
}

// ------------------------------------------------------------------ offline tests

#[test]
fn ve_extension_weeks_mirror_matches_the_closed_form() {
    let max_term = measured::STAKE_MAX_TERM_SECS;
    // The week of the pin block starts at 1,795,651,200.
    let week = 1_795_651_200;
    assert_eq!(week_floor(week), week, "a week boundary");
    assert_eq!(
        week_floor(BASE_DENIM_PIN_TIMESTAMP),
        week,
        "the pin block's week"
    );
    // At a boundary only ⌊MAXTIME / W⌋ = 208 weeks fit; from 3 days in (259,200 s), 209 do.
    assert_eq!(
        ve_extension_weeks_at(week, max_term),
        208,
        "at the boundary"
    );
    assert_eq!(
        ve_extension_weeks_at(week + 259_199, max_term),
        208,
        "just before"
    );
    assert_eq!(
        ve_extension_weeks_at(week + 259_200, max_term),
        209,
        "from 3 days in"
    );
    // The definition: week_floor(t + w·W) ≤ t + MAXTIME for w = W*, not for W* + 1.
    for t in [
        week,
        week + 1,
        week + 259_199,
        week + 259_200,
        week + WEEK_SECS - 1,
    ] {
        let w = ve_extension_weeks_at(t, max_term);
        assert!(
            week_floor(t + w * WEEK_SECS) <= t + max_term,
            "{t}: W* fits"
        );
        assert!(
            week_floor(t + (w + 1) * WEEK_SECS) > t + max_term,
            "{t}: W* + 1 does not"
        );
    }
    assert_eq!(
        ve_extension_weeks_at(BASE_DENIM_PIN_TIMESTAMP, max_term),
        measured::STAKE_MAX_WEEKS_AT_PIN,
        "the pin block's timestamp admits W* weeks"
    );
}

#[test]
fn splits_are_exact_and_gauges_ascend() {
    assert_eq!(
        split_by_bps(1_001, [5_000, 5_000]),
        [500, 501],
        "remainder on the last"
    );
    assert_eq!(
        split_by_bps(10_003, [4_000, 3_000, 3_000]),
        [4_001, 3_000, 3_002],
        "40 / 30 / 30 with the remainder on the last"
    );
    let parts = split_by_bps(7, [2_500, 2_500, 2_500, 2_500]);
    assert_eq!(parts.iter().sum::<u128>(), 7, "exact sum");
    let gauges = fee_gauges(1_000);
    assert!(
        gauges
            .windows(2)
            .all(|pair| matches!(pair, [low, high] if low.0 < high.0)),
        "strictly ascending"
    );
    assert_eq!(gauges.iter().map(|(_, amount)| amount).sum::<u128>(), 1_000);
    assert_eq!(gauges.len(), 4);
    assert!(u64::try_from(gauges.len()).unwrap() <= measured::MAX_GAUGES);
}

#[test]
fn allocate_and_claim_encode_the_spike_layout() {
    let id = U256::from(28_966_u32);
    let me = Address::repeat_byte(0x11);
    let call = allocate_call(id, 7, &[(base::USDC_USDT_CL_GAUGE.address, 7)], me);
    // The spike's signature: allocate(uint256,(uint256,uint128,uint256,uint256)[],(uint256,uint256,uint256,(address,uint128,bytes)[])[],address).
    assert_eq!(
        IVoter::allocateCall::SIGNATURE,
        "allocate(uint256,(uint256,uint128,uint256,uint256)[],(uint256,uint256,uint256,(address,uint128,bytes)[])[],address)"
    );
    assert_eq!(call.chains.len(), 1);
    assert!(
        allocate_call(id, 0, &[], me).chains.is_empty(),
        "no delta, no chain dispatch"
    );
    assert_eq!(
        IVoter::claimRewardsCall::SIGNATURE,
        "claimRewards(uint256,(uint256,uint256,uint256,address,(address,uint256)[],(address,uint256,uint256)[])[],address)"
    );
    let claim = claim_call(id, &[Address::repeat_byte(0x22)], me);
    let fee = claim
        .claims
        .first()
        .and_then(|dispatch| dispatch.fees.first())
        .expect("one fee claim");
    assert_eq!(
        fee.maxCheckpoints,
        U256::from(MAX_CHECKPOINTS),
        "checkpoints walked"
    );
    assert_eq!(
        IVoter::CooldownActive::SELECTOR,
        [0xaa, 0x9a, 0x98, 0xdf],
        "CooldownActive is 0xaa9a98df"
    );
}

#[test]
fn example_04_pools_parse_without_touching_anything_else() {
    let hcl = "account \"h\" {\n  address = \"0x1111111111111111111111111111111111111111\"\n}\n  allocation = [\n    { pool = aero.pool.usdc_nvdac, share = bps(10000) },\n  ]\n";
    assert_eq!(example_named_pools(hcl), vec!["usdc_nvdac"]);
    let file = std::fs::read_to_string(workspace_root_dir().join(EXAMPLE_04)).unwrap();
    let named = example_named_pools(&file);
    assert_eq!(named.len(), 11, "example 04's eleven allocation pools");
    let expected_names: Vec<&str> = base::APPENDIX_A7_POOLS
        .iter()
        .filter_map(|row| row.object)
        .collect();
    assert_eq!(
        named, expected_names,
        "example 04's named pools match Appendix A.7 rows 1-to-1"
    );
    let addresses: Vec<Address> = base::APPENDIX_A7_POOLS
        .iter()
        .map(|row| row.contract.address)
        .collect();
    for pinned in [
        &base::USDC_NVDAC_CL_POOL,
        &base::USDC_USDT_CL_POOL,
        &base::USDC_METAC_CL_POOL,
        &base::USDC_SPCXC_CL_POOL,
        &base::AERO_USDC_CL_POOL,
    ] {
        assert!(
            addresses.contains(&pinned.address),
            "{} is an Appendix A.7 pool",
            pinned.name
        );
    }
}
