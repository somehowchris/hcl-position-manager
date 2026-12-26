//! Fail-closed hydration of the fact-proof pools on the pinned Base fork, with fee caps read the
//! way the `aero` venue's `fee_cap_ppm` template will read them (design §5.5, §9.3; task 36.3).
//!
//! Design §9.3 declares `fee_cap_ppm = cl_pool::feeCap()` as a placeholder until this proof
//! confirms the post-merger fee-cap read. On the pinned fork the proof shows that:
//!
//! - `feeCap()` reverts on every pinned CL pool: the pools have no fee-cap getter;
//! - a CL pool's cap lives in its swap hook. The CL factory names the pinned dynamic-fee hook as
//!   each pool's swap hook (`getPoolSwapHook(pool)`), and the hook's
//!   `dynamicFeeConfig(pool)` returns `(baseFee, feeCap, scalingFactor, initialFeeEnabled,
//!   initialFee)`. A swap pays `min(baseFee + dynamicFee, feeCap)` plus the MEV tax. `feeCap`
//!   (field 1, ppm) is the cap in force when `scalingFactor` is set (else the hook's
//!   `defaultFeeCap()` applies) and no initial-fee override is enabled (it bypasses the cap);
//!   both hold for every pinned pool, and the hook's MEV tax module charges nothing at the pin;
//! - a V2 pool has no fee getter either; its factory prices each swap. The volatile factory's
//!   `getBaseFee(pool, caller, amount0In, amount1In, reserve0, reserve1)` (bps) forwards to its
//!   fee module, which its fee manager can replace; at the pin that module is the pinned
//!   volatile `CustomFeeModule`, whose `getFee` ignores the caller and the amounts and returns
//!   the pool's `customFee` (`V3/src/fees/CustomFeeModule.sol:34` at `metadex-public@2ce1816`).
//!   The proof checks the module's code, that the fee is the same for any caller and for the
//!   pool's live reserves with large inputs either way, and that it is at most the factory's
//!   `MAX_BASE_FEE()`; the factory has no MEV tax module. So that fee, in ppm, is the pool's fee
//!   cap at the pin (its fee manager may later set another custom fee, up to `MAX_BASE_FEE()`);
//! - with those caps, all seven fact-proof pools of PR-10 (six CL pools and the V2 pool) hydrate
//!   under `HydrationStrictness::FailClosed` with `TickHydrationMode::HydrateActiveWindow` and
//!   every bytecode pinned. Their fees, tick spacings and the V2 curve come from the pinned reads
//!   (the seeds carry deliberately wrong fallbacks), each row records its cap, and a CL row's fee
//!   is at most its cap. Each CL pool's hydrated tick count equals the set bits of the
//!   `tickBitmap` words of its hydrated window, read directly;
//! - without a cap, or with a cap below the pool's fee, `FailClosed` hydrates nothing (`E6001`).
//!
//! The confirmed reads (recorded for task 38.1) are [`iface::IDynamicSwapFeeHook`]'s
//! `dynamicFeeConfig(address)` (`0x5bb525ff`, field `feeCap`) on the hook for `aero_cl` pools,
//! and [`iface::IV2PoolFactory`]'s `getBaseFee(address,address,uint256,uint256,uint256,uint256)`
//! (`0xdf29d5bb`, bps, times 100 for ppm) on the pool's factory for `aero_v2` pools; the selector
//! test below fixes both.
//!
//! Reads only: no transaction is sent and the clock does not move. Every contract the proof calls
//! is checked live against its pinned codehash first.
//!
//! Environment: `HPM_BASE_FORK_URL` (default `https://mainnet.base.org`) and the pinned base-anvil
//! build from `scripts/base-anvil/install.sh`.

#![expect(
    clippy::expect_used,
    reason = "a live fork proof asserts its setup invariants loudly"
)]
#![expect(
    clippy::print_stdout,
    reason = "the proof prints its ledger of checks and the confirmed reads"
)]

use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_primitives::{Address, U256, address, b256};
use alloy_sol_types::SolCall;
use hpm_domain::{Chain, DiagCode};
use hpm_fork_proofs::pins::{BASE_DENIM_PIN, PinnedContract, base};
use hpm_fork_proofs::{CallOutcome, EphemeralAnvilHarness, ForkScenario};
use hpm_indexer::hydration::{HydrationRequest, HydrationStrictness, hydrate_pool_snapshot_with};
use hpm_indexer::{
    BytecodeCheckPolicy, HubTokenClass, HydrationConfig, HydrationReport, PoolSeed,
    TickHydrationMode, TokenSeed,
};
use serde::de::DeserializeOwned;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// The calls this proof makes, declared next to their assertions.
mod iface {
    use alloy_sol_types::sol;

    sol! {
        /// A post-merger CL pool.
        interface IClPool {
            function factory() external view returns (address);
            function token0() external view returns (address);
            function token1() external view returns (address);
            /// The design §9.3 placeholder; the pools have no such getter.
            function feeCap() external view returns (uint24);
            function tickBitmap(int16 wordPosition) external view returns (uint256);
        }

        /// The post-merger CL factory.
        interface IClFactory {
            function getPoolSwapHook(address pool) external view returns (address);
        }

        /// The CL dynamic swap fee hook.
        interface IDynamicSwapFeeHook {
            function dynamicFeeConfig(address pool) external view returns (uint24 baseFee, uint24 feeCap, uint64 scalingFactor, bool initialFeeEnabled, uint24 initialFee);
            function MAX_FEE_CAP() external view returns (uint256);
            function mevTaxModule() external view returns (address);
        }

        /// The CL hook's MEV tax module: the tax is zero while the multiplier is.
        interface IPriorityFeeMevTaxModule {
            function priorityFeeMultiplier() external view returns (uint64);
        }

        /// A post-merger V2 pool.
        interface IV2Pool {
            function factory() external view returns (address);
            function token0() external view returns (address);
            function token1() external view returns (address);
            function getReserves() external view returns (uint256 reserve0, uint256 reserve1, uint256 blockTimestampLast);
        }

        /// The V2 volatile pool factory.
        interface IV2PoolFactory {
            function getBaseFee(address pool, address caller, uint256 amount0In, uint256 amount1In, uint256 reserve0, uint256 reserve1) external view returns (uint256);
            function mevTaxModule() external view returns (address);
            function feeModule() external view returns (address);
            function MAX_BASE_FEE() external view returns (uint256);
        }

        /// ERC-20 metadata.
        interface IErc20Metadata {
            function decimals() external view returns (uint8);
        }
    }
}

use iface::{
    IClFactory, IClPool, IDynamicSwapFeeHook, IErc20Metadata, IPriorityFeeMevTaxModule, IV2Pool,
    IV2PoolFactory,
};

// ------------------------------------------------------------------ pins

/// The contracts the fee-cap reads call, at their design Appendix A rows (the fee module at the
/// codehash read at the pin). `src/pins.rs` has no rows for them (PR-36 does not own it), so they
/// are pinned here.
const CL_FACTORY: PinnedContract = PinnedContract::new(
    "aero CL factory",
    address!("0x9CB220581b91b0C83223012FE69688b92aD07a76"),
    b256!("0x6c09090837ace0aefe6bfa24a3bc772d13a9775b7e3109c9fece534a0ce053a6"),
);
const CL_SWAP_FEE_HOOK: PinnedContract = PinnedContract::new(
    "aero CL dynamic swap fee hook",
    address!("0xC0ed888AfE87ed1AcF01D9f19bB850159e3ce434"),
    b256!("0x198b45ce022f423a9852526890d236531333e97861078501357e1c72f0eeecbd"),
);
const CL_MEV_TAX_MODULE: PinnedContract = PinnedContract::new(
    "aero CL MEV tax module",
    address!("0x29F12cE5Be3D88b56D245B7f4E969C518F799a4a"),
    b256!("0xfb10c802d480cf1d35d1878c7dc9b9e12a54b600f66da776991554ff0c2f9657"),
);
const V2_VOLATILE_POOL_FACTORY: PinnedContract = PinnedContract::new(
    "aero V2 volatile pool factory",
    address!("0x8E6a9FCd1d638CC760Ffba397605Fe3355dE76D2"),
    b256!("0x975417bdbc8e5df051479a271f5a03582df5f09f179771c68e2708dddeb56ef0"),
);
/// The volatile factory's fee module at the pin, a `CustomFeeModule` (the `volatileCustomFeeModule`
/// row of `metadex-public@2ce1816`'s `pools-base.json`; its codehash was read at the pin, and
/// design Appendix A has no row for it).
const V2_VOLATILE_CUSTOM_FEE_MODULE: PinnedContract = PinnedContract::new(
    "aero V2 volatile custom fee module",
    address!("0x7949DE8d67E4F6b8509Bdbb43FF0503aF1247a7A"),
    b256!("0xa56614fe447178e62c473ff1333d660c1dbb70965b4a059fae228bf52457c0f2"),
);

/// The fee-read contracts, checked live before any read.
const FEE_READ_CONTRACTS: [PinnedContract; 5] = [
    CL_FACTORY,
    CL_SWAP_FEE_HOOK,
    CL_MEV_TAX_MODULE,
    V2_VOLATILE_POOL_FACTORY,
    V2_VOLATILE_CUSTOM_FEE_MODULE,
];

/// The tokens of the fact-proof pools.
const TOKENS: [PinnedContract; 7] = [
    base::USDC,
    base::AERO,
    base::WETH9,
    base::USDT,
    base::NVDAC,
    base::METAC,
    base::SPCXC,
];

/// The tokens [`HubTokenClass::Hub`] names (USDC, WETH, USDT).
const HUB_TOKENS: [Address; 3] = [base::USDC.address, base::WETH9.address, base::USDT.address];

/// A pool's kind as this proof seeds it.
#[derive(Clone, Copy, Debug)]
enum ProofKind {
    /// A post-merger CL pool with the tick spacing its `pins.rs` row documents.
    Cl { tick_spacing: i32 },
    /// A post-merger volatile V2 pool.
    V2Volatile,
}

/// A fact-proof pool of PR-10.
#[derive(Clone, Copy, Debug)]
struct ProofPool {
    pin: PinnedContract,
    kind: ProofKind,
}

const fn cl(pin: PinnedContract, tick_spacing: i32) -> ProofPool {
    ProofPool {
        pin,
        kind: ProofKind::Cl { tick_spacing },
    }
}

/// Every pool PR-10's fact proofs pin (`pins::base`).
const POOLS: [ProofPool; 7] = [
    cl(base::AERO_USDC_CL_POOL, 100),
    cl(base::USDC_NVDAC_CL_POOL, 10),
    cl(base::WETH_USDC_CL_POOL, 50),
    cl(base::USDC_USDT_CL_POOL, 1),
    cl(base::USDC_METAC_CL_POOL, 10),
    cl(base::USDC_SPCXC_CL_POOL, 10),
    ProofPool {
        pin: base::AERO_USDC_V2_POOL,
        kind: ProofKind::V2Volatile,
    },
];

/// Words of `tickBitmap` hydrated on each side of a CL pool's active word.
const TICK_WINDOW_WORDS: u16 = 2;

/// `1_000_000` ppm, a fee of 100 %.
const PPM_DENOMINATOR: u32 = 1_000_000;

/// Parts per million in one basis point.
const PPM_PER_BPS: u32 = 100;

// ------------------------------------------------------------------ the cap rules

/// Why a CL pool's hook configuration does not give the cap its `feeCap` field names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClCapRefusal {
    /// `scalingFactor` is zero, so the hook applies its `defaultFeeCap()` instead.
    DefaultCapInForce,
    /// `baseFee` is the zero-fee indicator, so every swap pays the tick-spacing fee.
    TickSpacingFeeInForce,
    /// An initial fee is enabled; the first swap in a block pays it past the cap.
    InitialFeeBypassesCap,
    /// `feeCap` is zero or above the hook's `MAX_FEE_CAP()`.
    OutOfRange {
        fee_cap_ppm: u32,
        max_fee_cap_ppm: u32,
    },
}

/// The hook's `ZERO_FEE_INDICATOR` (`type(uint24).max`).
const ZERO_FEE_INDICATOR: u32 = 0x00ff_ffff;

/// The cap a CL pool's swaps pay at most (before the MEV tax), from its hook configuration.
///
/// # Errors
///
/// A [`ClCapRefusal`] when the `feeCap` field is not the cap in force.
fn cl_fee_cap_ppm(
    config: &IDynamicSwapFeeHook::dynamicFeeConfigReturn,
    max_fee_cap_ppm: u32,
) -> Result<u32, ClCapRefusal> {
    let fee_cap_ppm: u32 = config.feeCap.to();
    if config.scalingFactor == 0 {
        Err(ClCapRefusal::DefaultCapInForce)
    } else if config.baseFee.to::<u32>() == ZERO_FEE_INDICATOR {
        Err(ClCapRefusal::TickSpacingFeeInForce)
    } else if config.initialFeeEnabled {
        Err(ClCapRefusal::InitialFeeBypassesCap)
    } else if fee_cap_ppm == 0 || fee_cap_ppm > max_fee_cap_ppm {
        Err(ClCapRefusal::OutOfRange {
            fee_cap_ppm,
            max_fee_cap_ppm,
        })
    } else {
        Ok(fee_cap_ppm)
    }
}

/// A V2 base fee in basis points as ppm, or `None` when it is not below 100 %.
fn v2_fee_cap_ppm(base_fee_bps: U256) -> Option<u32> {
    u32::try_from(base_fee_bps)
        .ok()?
        .checked_mul(PPM_PER_BPS)
        .filter(|ppm| *ppm < PPM_DENOMINATOR)
}

// ------------------------------------------------------------------ the fork

/// The fact proofs' checks, in order.
#[derive(Default)]
struct Ledger {
    checks: Vec<&'static str>,
}

impl Ledger {
    fn ok(&mut self, check: &'static str) {
        self.checks.push(check);
        println!("   ok {:>2}  {check}", self.checks.len());
    }
}

/// Bound on concurrent read-only RPCs per parallel wave.
const MAX_CONCURRENT_READS: usize = 16;

/// The harness's typed reads, failing loudly.
struct Fork {
    harness: Arc<EphemeralAnvilHarness>,
}

impl Fork {
    async fn read<C: SolCall + Sync>(&self, to: Address, call: &C) -> C::Return {
        self.harness
            .read(to, call)
            .await
            .expect("a pinned view read returns")
    }
}

async fn check_pins(fork: &Fork, ledger: &mut Ledger) {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_READS));
    let mut set = JoinSet::new();
    let pools = POOLS.iter().map(|pool| pool.pin);
    for (idx, pinned) in pools.chain(TOKENS).chain(FEE_READ_CONTRACTS).enumerate() {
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
    ledger.ok("every pool, token and fee-read contract has its pinned code");
}

/// The CL pools of [`POOLS`].
fn cl_pools() -> impl Iterator<Item = (PinnedContract, i32)> {
    POOLS.iter().filter_map(|pool| match pool.kind {
        ProofKind::Cl { tick_spacing } => Some((pool.pin, tick_spacing)),
        ProofKind::V2Volatile => None,
    })
}

/// The V2 pools of [`POOLS`].
fn v2_pools() -> impl Iterator<Item = PinnedContract> {
    POOLS.iter().filter_map(|pool| match pool.kind {
        ProofKind::V2Volatile => Some(pool.pin),
        ProofKind::Cl { .. } => None,
    })
}

struct ClWave1 {
    reverted: BTreeMap<usize, bool>,
    factories: BTreeMap<usize, Address>,
    configs: BTreeMap<usize, IDynamicSwapFeeHook::dynamicFeeConfigReturn>,
    max_fee_cap: U256,
    module: Address,
}

async fn fetch_cl_wave1(
    fork: &Fork,
    cl_list: &[PinnedContract],
    hook: Address,
    sem: &Arc<Semaphore>,
) -> ClWave1 {
    let mut set = JoinSet::new();
    for (idx, &pool) in cl_list.iter().enumerate() {
        let harness = Arc::clone(&fork.harness);
        let permit = Arc::clone(sem)
            .acquire_owned()
            .await
            .expect("semaphore open");
        set.spawn(async move {
            let _permit = permit;
            let config_call = IDynamicSwapFeeHook::dynamicFeeConfigCall { pool: pool.address };
            let (outcome, factory, config) = tokio::join!(
                harness.call(
                    Address::ZERO,
                    pool.address,
                    IClPool::feeCapCall {}.abi_encode().into(),
                    U256::ZERO,
                ),
                harness.read(pool.address, &IClPool::factoryCall {}),
                harness.read(hook, &config_call),
            );
            let did_revert = matches!(
                outcome.expect("the node answers the call"),
                CallOutcome::Reverted(_)
            );
            let factory = factory.expect("a pinned view read returns");
            let config = config.expect("a pinned view read returns");
            (idx, did_revert, factory, config)
        });
    }

    let (max_fee_cap, module) = tokio::join!(
        fork.read(hook, &IDynamicSwapFeeHook::MAX_FEE_CAPCall {}),
        fork.read(hook, &IDynamicSwapFeeHook::mevTaxModuleCall {}),
    );

    let mut reverted = BTreeMap::new();
    let mut factories = BTreeMap::new();
    let mut configs = BTreeMap::new();
    while let Some(joined) = set.join_next().await {
        let (idx, did_revert, factory, config) = joined.expect("CL wave 1 task joins");
        reverted.insert(idx, did_revert);
        factories.insert(idx, factory);
        configs.insert(idx, config);
    }
    ClWave1 {
        reverted,
        factories,
        configs,
        max_fee_cap,
        module,
    }
}

async fn fetch_cl_wave2(
    fork: &Fork,
    cl_list: &[PinnedContract],
    module: Address,
    sem: &Arc<Semaphore>,
) -> (BTreeMap<usize, Address>, u64) {
    let mut hook_set = JoinSet::new();
    for (idx, &pool) in cl_list.iter().enumerate() {
        let harness = Arc::clone(&fork.harness);
        let permit = Arc::clone(sem)
            .acquire_owned()
            .await
            .expect("semaphore open");
        hook_set.spawn(async move {
            let _permit = permit;
            let pool_hook = harness
                .read(
                    CL_FACTORY.address,
                    &IClFactory::getPoolSwapHookCall { pool: pool.address },
                )
                .await
                .expect("a pinned view read returns");
            (idx, pool_hook)
        });
    }
    let multiplier = fork
        .read(
            module,
            &IPriorityFeeMevTaxModule::priorityFeeMultiplierCall {},
        )
        .await;
    let mut pool_hooks = BTreeMap::new();
    while let Some(joined) = hook_set.join_next().await {
        let (idx, pool_hook) = joined.expect("swap hook read joins");
        pool_hooks.insert(idx, pool_hook);
    }
    (pool_hooks, multiplier)
}

/// Each CL pool's cap through its hook's `dynamicFeeConfig(pool)`, the `aero_cl` read.
async fn read_cl_caps(fork: &Fork, ledger: &mut Ledger) -> BTreeMap<Address, u32> {
    let cl_list: Vec<PinnedContract> = cl_pools().map(|(pool, _)| pool).collect();
    let hook = CL_SWAP_FEE_HOOK.address;
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_READS));

    let wave1 = fetch_cl_wave1(fork, &cl_list, hook, &sem).await;
    for (idx, pool) in cl_list.iter().enumerate() {
        assert!(
            wave1.reverted.get(&idx).copied().unwrap_or(false),
            "{} has no feeCap() getter",
            pool.name
        );
    }
    ledger.ok("the design's placeholder feeCap() reverts on all six CL pools");

    for (idx, pool) in cl_list.iter().enumerate() {
        let factory = wave1
            .factories
            .get(&idx)
            .copied()
            .expect("factory read present");
        assert_eq!(
            factory, CL_FACTORY.address,
            "{} is a CL factory pool",
            pool.name
        );
    }
    assert_eq!(
        wave1.module, CL_MEV_TAX_MODULE.address,
        "the hook's MEV tax module"
    );

    let (pool_hooks, multiplier) = fetch_cl_wave2(fork, &cl_list, wave1.module, &sem).await;
    for (idx, pool) in cl_list.iter().enumerate() {
        let pool_hook = pool_hooks
            .get(&idx)
            .copied()
            .expect("swap hook read present");
        assert_eq!(
            pool_hook, CL_SWAP_FEE_HOOK.address,
            "{}'s swap hook is the pinned hook",
            pool.name
        );
    }
    ledger.ok("the CL factory names the pinned dynamic-fee hook as every CL pool's swap hook");

    let max_fee_cap_ppm = u32::try_from(wave1.max_fee_cap).expect("MAX_FEE_CAP fits in ppm");
    let mut caps = BTreeMap::new();
    for (idx, pool) in cl_list.iter().enumerate() {
        let config = wave1.configs.get(&idx).expect("dynamicFeeConfig present");
        let cap = cl_fee_cap_ppm(config, max_fee_cap_ppm);
        assert!(
            cap.is_ok(),
            "{}'s feeCap is not in force: {cap:?}",
            pool.name
        );
        let cap = cap.expect("checked above");
        println!(
            "   {}: dynamicFeeConfig base {} ppm, cap {cap} ppm, scaling {}",
            pool.name, config.baseFee, config.scalingFactor
        );
        caps.insert(pool.address, cap);
    }
    ledger
        .ok("every CL pool's own feeCap is in force: scaling factor set, no initial-fee override");

    assert_eq!(multiplier, 0, "the CL MEV tax is zero for any priority fee");
    ledger.ok("the CL MEV tax is zero at the pin, so feeCap is the most a CL swap pays");
    caps
}

async fn read_v2_pool_cap(
    fork: &Fork,
    factory: Address,
    pool: PinnedContract,
    max_base_fee: U256,
) -> u32 {
    let base_fee =
        |caller: Address, amounts: [U256; 2], reserves: [U256; 2]| IV2PoolFactory::getBaseFeeCall {
            pool: pool.address,
            caller,
            amount0In: amounts[0],
            amount1In: amounts[1],
            reserve0: reserves[0],
            reserve1: reserves[1],
        };
    let none = [U256::ZERO; 2];
    let fee_router_call = base_fee(base::METAROUTER.address, none, none);
    let fee_nobody_call = base_fee(Address::ZERO, none, none);
    let (reserves, by_router, by_nobody) = tokio::join!(
        fork.read(pool.address, &IV2Pool::getReservesCall {}),
        fork.read(factory, &fee_router_call),
        fork.read(factory, &fee_nobody_call),
    );
    assert_eq!(
        by_router, by_nobody,
        "{}'s base fee is caller-independent",
        pool.name
    );
    let live = [reserves.reserve0, reserves.reserve1];
    let fee_zero_call = base_fee(base::METAROUTER.address, none, live);
    let fee_in0_call = base_fee(
        base::METAROUTER.address,
        [reserves.reserve0 / U256::from(2_u8), U256::ZERO],
        live,
    );
    let fee_in1_call = base_fee(
        base::METAROUTER.address,
        [U256::ZERO, reserves.reserve1 / U256::from(2_u8)],
        live,
    );
    let fees: [U256; 3] = tokio::join!(
        fork.read(factory, &fee_zero_call),
        fork.read(factory, &fee_in0_call),
        fork.read(factory, &fee_in1_call),
    )
    .into();
    for fee in fees {
        assert_eq!(
            fee, by_router,
            "{}'s base fee does not depend on the swap's amounts or the reserves",
            pool.name
        );
    }
    assert!(
        by_router <= max_base_fee,
        "{}'s base fee is within the factory's MAX_BASE_FEE",
        pool.name
    );
    let cap = v2_fee_cap_ppm(by_router).expect("a V2 base fee below 100 %");
    println!(
        "   {}: getBaseFee {by_router} bps (MAX_BASE_FEE {max_base_fee} bps), cap {cap} ppm",
        pool.name
    );
    cap
}

/// Each V2 pool's cap through its factory's `getBaseFee`, the `aero_v2` read.
async fn read_v2_caps(fork: &Fork, ledger: &mut Ledger) -> BTreeMap<Address, u32> {
    let factory = V2_VOLATILE_POOL_FACTORY.address;
    let v2_list: Vec<PinnedContract> = v2_pools().collect();

    // Wave 1: pool factory checks + factory module/max reads in parallel.
    let (pool_factories, module, fee_module, max_base_fee) = tokio::join!(
        async {
            let mut set = JoinSet::new();
            for (idx, pool) in v2_list.iter().copied().enumerate() {
                let harness = Arc::clone(&fork.harness);
                set.spawn(async move {
                    let found = harness
                        .read(pool.address, &IV2Pool::factoryCall {})
                        .await
                        .expect("a pinned view read returns");
                    (idx, found)
                });
            }
            let mut out = BTreeMap::new();
            while let Some(joined) = set.join_next().await {
                let (idx, found) = joined.expect("V2 factory read joins");
                out.insert(idx, found);
            }
            out
        },
        fork.read(factory, &IV2PoolFactory::mevTaxModuleCall {}),
        fork.read(factory, &IV2PoolFactory::feeModuleCall {}),
        fork.read(factory, &IV2PoolFactory::MAX_BASE_FEECall {}),
    );
    for (idx, pool) in v2_list.iter().enumerate() {
        let found = pool_factories
            .get(&idx)
            .copied()
            .expect("V2 factory read present");
        assert_eq!(found, factory, "{}'s factory", pool.name);
        assert_eq!(
            module,
            Address::ZERO,
            "no MEV tax on {}'s factory",
            pool.name
        );
        assert_eq!(
            fee_module, V2_VOLATILE_CUSTOM_FEE_MODULE.address,
            "{}'s factory prices swaps through the pinned custom fee module",
            pool.name
        );
    }
    ledger.ok(
        "the V2 pool's factory prices swaps through the pinned custom fee module, with no MEV tax",
    );

    let mut caps = BTreeMap::new();
    for pool in v2_list {
        let cap = read_v2_pool_cap(fork, factory, pool, max_base_fee).await;
        caps.insert(pool.address, cap);
    }
    ledger.ok(
        "the V2 base fee ignores the caller, the amounts and the reserves, within MAX_BASE_FEE",
    );
    caps
}

/// A `hpm-pool-state` enum value by its serde name: `hpm-fork-proofs` has no `hpm-pool-state`
/// dev-dependency (its `Cargo.toml` is not PR-36's), and the seeds' custody and curve fields are
/// such enums.
fn by_serde_name<T: DeserializeOwned>(name: &str) -> T {
    serde_json::from_value(serde_json::Value::from(name)).expect("a variant name")
}

/// Token seeds for [`TOKENS`], their decimals read at the pin.
#[expect(
    clippy::default_trait_access,
    reason = "`TokenFlags` cannot be named without an `hpm-pool-state` dev-dependency"
)]
async fn token_seeds(fork: &Fork) -> Vec<TokenSeed> {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_READS));
    let mut set = JoinSet::new();
    for (idx, token) in TOKENS.into_iter().enumerate() {
        let permit = Arc::clone(&sem)
            .acquire_owned()
            .await
            .expect("semaphore open");
        let harness = Arc::clone(&fork.harness);
        set.spawn(async move {
            let _permit = permit;
            let decimals = harness
                .read(token.address, &IErc20Metadata::decimalsCall {})
                .await
                .expect("a pinned view read returns");
            (idx, decimals)
        });
    }
    let mut decimals_by_idx = BTreeMap::new();
    while let Some(joined) = set.join_next().await {
        let (idx, decimals) = joined.expect("decimals read joins");
        decimals_by_idx.insert(idx, decimals);
    }
    let mut seeds = Vec::with_capacity(TOKENS.len());
    for (idx, token) in TOKENS.into_iter().enumerate() {
        let decimals = decimals_by_idx
            .get(&idx)
            .copied()
            .expect("decimals read present");
        let hub_class = if HUB_TOKENS.contains(&token.address) {
            HubTokenClass::Hub
        } else {
            HubTokenClass::Standard
        };
        seeds.push(TokenSeed {
            address: token.address,
            decimals,
            flags: Default::default(),
            custody_kind: by_serde_name("fungible_erc20"),
            base_price_hint_e18: 0,
            hub_class,
        });
    }
    seeds
}

/// Pool seeds for [`POOLS`], their tokens read at the pin. The fallbacks are deliberately wrong (a
/// zero fee and tick spacing, the stable curve for a volatile pool): `FailClosed` never uses them.
async fn pool_seeds(fork: &Fork) -> Vec<PoolSeed> {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_READS));
    let mut set = JoinSet::new();
    for (idx, pool) in POOLS.into_iter().enumerate() {
        let address = pool.pin.address;
        let permit = Arc::clone(&sem)
            .acquire_owned()
            .await
            .expect("semaphore open");
        let harness = Arc::clone(&fork.harness);
        set.spawn(async move {
            let _permit = permit;
            let (token0, token1) = match pool.kind {
                ProofKind::Cl { .. } => tokio::join!(
                    async {
                        harness
                            .read(address, &IClPool::token0Call {})
                            .await
                            .expect("a pinned view read returns")
                    },
                    async {
                        harness
                            .read(address, &IClPool::token1Call {})
                            .await
                            .expect("a pinned view read returns")
                    },
                ),
                ProofKind::V2Volatile => tokio::join!(
                    async {
                        harness
                            .read(address, &IV2Pool::token0Call {})
                            .await
                            .expect("a pinned view read returns")
                    },
                    async {
                        harness
                            .read(address, &IV2Pool::token1Call {})
                            .await
                            .expect("a pinned view read returns")
                    },
                ),
            };
            (idx, token0, token1)
        });
    }
    let mut tokens_by_idx = BTreeMap::new();
    while let Some(joined) = set.join_next().await {
        let (idx, token0, token1) = joined.expect("pool tokens read joins");
        tokens_by_idx.insert(idx, (token0, token1));
    }
    let mut seeds = Vec::with_capacity(POOLS.len());
    for (idx, pool) in POOLS.into_iter().enumerate() {
        let address = pool.pin.address;
        let (token0, token1) = tokens_by_idx
            .get(&idx)
            .copied()
            .expect("pool tokens present");
        let seed = match pool.kind {
            ProofKind::Cl { .. } => PoolSeed::AeroCl {
                address,
                token0,
                token1,
                fee_ppm: 0,
                tick_spacing: 0,
                tick_window_words: TICK_WINDOW_WORDS,
                expected_codehash: Some(pool.pin.codehash),
            },
            ProofKind::V2Volatile => PoolSeed::AeroV2 {
                address,
                token0,
                token1,
                curve_kind: by_serde_name("stable"),
                fee_ppm: 0,
                expected_codehash: Some(pool.pin.codehash),
            },
        };
        seeds.push(seed);
    }
    seeds
}

/// Hydration as desired-state runs it: `FailClosed`, the active tick window, every pool pinned.
async fn hydrate(
    fork: &Fork,
    tokens: &[TokenSeed],
    pools: &[PoolSeed],
    fee_caps: &BTreeMap<Address, u32>,
) -> HydrationReport {
    let config = HydrationConfig {
        bytecode_policy: BytecodeCheckPolicy::RequireExplicitPinForAll,
        ..HydrationConfig::new(Chain::Base)
    };
    assert_eq!(
        config.tick_mode,
        TickHydrationMode::HydrateActiveWindow,
        "desired-state hydrates the active tick window"
    );
    let request = HydrationRequest {
        config,
        strictness: HydrationStrictness::FailClosed,
        tokens,
        pools,
        fee_caps,
        registry: None,
    };
    let header = fork.harness.latest_header().await.expect("the pin header");
    hydrate_pool_snapshot_with(&fork.harness.erpc(), &header, &request)
        .await
        .expect("hydration completes")
}

async fn count_cl_bitmap_ticks(
    fork: &Fork,
    windows: &[(PinnedContract, u32, (i32, i32))],
) -> Vec<u32> {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_READS));
    let mut set = JoinSet::new();
    for (pool_idx, &(pool, _, (first, last))) in windows.iter().enumerate() {
        for word in first..=last {
            let word_position = i16::try_from(word).expect("a tickBitmap word position");
            let permit = Arc::clone(&sem)
                .acquire_owned()
                .await
                .expect("semaphore open");
            let harness = Arc::clone(&fork.harness);
            set.spawn(async move {
                let _permit = permit;
                let bits = harness
                    .read(
                        pool.address,
                        &IClPool::tickBitmapCall {
                            wordPosition: word_position,
                        },
                    )
                    .await
                    .expect("a pinned view read returns");
                let ones: u32 = bits.count_ones().try_into().expect("at most 256 bits");
                (pool_idx, ones)
            });
        }
    }
    let mut expected_by_pool = vec![0_u32; windows.len()];
    while let Some(joined) = set.join_next().await {
        let (pool_idx, ones) = joined.expect("tickBitmap read joins");
        let slot = expected_by_pool
            .get_mut(pool_idx)
            .expect("pool index within bounds");
        *slot = slot.checked_add(ones).expect("a tick count");
    }
    expected_by_pool
}

/// The CL rows: each pool hydrated with its read fee at most its cap, its read tick spacing and
/// its cap recorded; and each pool's tick pages hold exactly the initialized ticks of its hydrated
/// window, counted from direct `tickBitmap` reads.
async fn check_cl_rows(
    fork: &Fork,
    report: &HydrationReport,
    caps: &BTreeMap<Address, u32>,
    ledger: &mut Ledger,
) {
    let table = &report.snapshot.aero_cl;
    assert_eq!(table.addresses.len(), 6, "six CL rows");
    let mut windows = Vec::with_capacity(table.addresses.len());
    for (pool, tick_spacing) in cl_pools() {
        let row = table
            .addresses
            .iter()
            .position(|row| row.to_address() == pool.address)
            .expect("the CL pool has a row");
        let cap = caps.get(&pool.address).copied();
        let fee = table.fee_ppm.get(row).copied().expect("a fee");
        assert_eq!(
            table.fee_cap_ppm.get(row).copied(),
            cap,
            "{}'s cap",
            pool.name
        );
        assert_eq!(
            table.replay_fee_ppm(row),
            cap,
            "{} replays at its cap",
            pool.name
        );
        assert!(
            0 < fee && cap.is_some_and(|cap| fee <= cap),
            "{}'s read fee {fee} ppm is within its cap",
            pool.name
        );
        assert_eq!(
            table.tick_spacing.get(row).copied(),
            Some(tick_spacing),
            "{}'s read tick spacing",
            pool.name
        );
        assert!(
            table
                .liquidity
                .get(row)
                .is_some_and(|liquidity| *liquidity > 0),
            "{} has active liquidity",
            pool.name
        );
        let ticks = table.tick_page_range.get(row).map_or(0, |range| range.len);
        let words = table
            .hydrated_word_bounds
            .get(row)
            .and_then(|coverage| coverage.bounds())
            .expect("the active window was hydrated");
        println!(
            "   {}: fee {fee} ppm, cap {cap:?} ppm, {ticks} initialized ticks in words {words:?}",
            pool.name
        );
        windows.push((pool, ticks, words));
    }
    ledger.ok("each CL row holds its read fee, at most its cap, its read tick spacing and its cap");

    let expected_by_pool = count_cl_bitmap_ticks(fork, &windows).await;
    for (pool_idx, (pool, ticks, _)) in windows.into_iter().enumerate() {
        let expected = expected_by_pool
            .get(pool_idx)
            .copied()
            .expect("pool count present");
        assert!(ticks > 0, "{}'s window holds initialized ticks", pool.name);
        assert_eq!(
            ticks, expected,
            "{}'s tick pages hold every initialized tick of its window",
            pool.name
        );
    }
    ledger.ok("each CL pool's tick pages hold exactly its window's initialized ticks, by bitmap");
}

/// The V2 row: the curve read from `POOL_TYPE()` (the seed said stable), the cap as its fee.
fn check_v2_rows(report: &HydrationReport, caps: &BTreeMap<Address, u32>, ledger: &mut Ledger) {
    let table = &report.snapshot.aero_v2;
    assert_eq!(table.addresses.len(), 1, "one V2 row");
    for pool in v2_pools() {
        let row = table
            .addresses
            .iter()
            .position(|row| row.to_address() == pool.address)
            .expect("the V2 pool has a row");
        let cap = caps.get(&pool.address).copied();
        assert_eq!(
            table.fee_cap_ppm.get(row).copied(),
            cap,
            "{}'s cap",
            pool.name
        );
        assert_eq!(
            table.fee_ppm.get(row).copied(),
            cap,
            "{} charges its cap",
            pool.name
        );
        let curve = serde_json::to_value(table.curve_kind.get(row)).expect("a curve kind");
        assert_eq!(
            curve, "volatile",
            "{}'s curve comes from POOL_TYPE()",
            pool.name
        );
        assert!(
            table
                .reserve0
                .get(row)
                .is_some_and(|reserve| reserve.to_u256() > U256::ZERO)
                && table
                    .reserve1
                    .get(row)
                    .is_some_and(|reserve| reserve.to_u256() > U256::ZERO),
            "{} has reserves",
            pool.name
        );
    }
    ledger.ok("the V2 row is volatile by POOL_TYPE() (the seed said stable) and charges its cap");
}

/// Without caps nothing hydrates under `FailClosed`, and a cap below a pool's fee is refused.
async fn check_refusals(
    fork: &Fork,
    tokens: &[TokenSeed],
    pools: &[PoolSeed],
    ledger: &mut Ledger,
) {
    let below_fee = base::WETH_USDC_CL_POOL.address;
    let caps = BTreeMap::from([(below_fee, 1)]);
    let report = hydrate(fork, tokens, pools, &caps).await;
    assert_eq!(report.hydrated_pools, 0, "nothing hydrates without its cap");
    assert_eq!(
        report.rejected_pools.len(),
        POOLS.len(),
        "every pool is refused"
    );
    for rejected in &report.rejected_pools {
        let expected = if rejected.address == below_fee {
            "below the fee"
        } else {
            "no fee cap supplied"
        };
        assert!(
            rejected.code == Some(DiagCode::E6001) && rejected.reason.contains(expected),
            "{}: {:?} {}",
            rejected.address,
            rejected.code,
            rejected.reason
        );
    }
    ledger.ok("FailClosed refuses a pool without a cap, or with a cap below its fee (E6001)");
}

// ------------------------------------------------------------------ the proof

/// The checks this proof makes.
const EXPECTED_CHECKS: usize = 13;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "live network RPC fork"]
async fn fact_pools_hydrate_fail_closed_with_caps_read_through_the_venue_reads() {
    // `src/pins.rs` has no `HydrationLive` row (PR-36 does not own it); the CL fact proof's row
    // forks the same pin, where the pools below were proven.
    let scenario = ForkScenario::Ds3AeroClFacts;
    assert_eq!(scenario.block(), BASE_DENIM_PIN);
    let harness = Arc::new(
        EphemeralAnvilHarness::spawn(scenario.launch_config().expect("a base-anvil build"))
            .await
            .expect("the pinned base-anvil fork starts and serves its pin"),
    );
    let fork = Fork {
        harness: Arc::clone(&harness),
    };
    let mut ledger = Ledger::default();

    let pin = harness.latest_header().await.expect("the pin header");
    assert_eq!(
        (pin.block_number, pin.block_hash),
        (BASE_DENIM_PIN.number, BASE_DENIM_PIN.hash),
        "the fork's head is the pin"
    );
    ledger.ok("the fork's head is the pin");
    check_pins(&fork, &mut ledger).await;

    let mut caps = read_cl_caps(&fork, &mut ledger).await;
    caps.extend(read_v2_caps(&fork, &mut ledger).await);

    let (tokens, pools) = tokio::join!(token_seeds(&fork), pool_seeds(&fork));
    let report = hydrate(&fork, &tokens, &pools, &caps).await;
    assert_eq!(
        (report.header.block_number, report.header.block_hash),
        (pin.block_number, pin.block_hash),
        "hydration reads the pin"
    );
    assert!(
        report.rejected_pools.is_empty(),
        "{:#?}",
        report.rejected_pools
    );
    assert_eq!(report.hydrated_pools, POOLS.len(), "every pool hydrates");
    ledger.ok("all seven fact-proof pools hydrate under FailClosed with the read caps");
    check_cl_rows(&fork, &report, &caps, &mut ledger).await;
    check_v2_rows(&report, &caps, &mut ledger);
    check_refusals(&fork, &tokens, &pools, &mut ledger).await;

    println!(
        "   confirmed for task 38.1: aero_cl fee_cap_ppm = dynamicFeeConfig(pool).feeCap ({}) on the pool's swap hook; aero_v2 fee_cap_ppm = getBaseFee(pool, caller, 0, 0, 0, 0) ({}) on the pool's factory, times {PPM_PER_BPS}, while the factory's feeModule() is the pinned custom fee module",
        hex::encode(IDynamicSwapFeeHook::dynamicFeeConfigCall::SELECTOR),
        hex::encode(IV2PoolFactory::getBaseFeeCall::SELECTOR),
    );
    println!("HYDRATION LIVE PASS: {} checks", ledger.checks.len());
    assert_eq!(ledger.checks.len(), EXPECTED_CHECKS, "{:#?}", ledger.checks);
}

// ------------------------------------------------------------------ offline tests

#[test]
fn the_confirmed_reads_have_the_recorded_selectors() {
    assert_eq!(
        IDynamicSwapFeeHook::dynamicFeeConfigCall::SIGNATURE,
        "dynamicFeeConfig(address)"
    );
    assert_eq!(
        IDynamicSwapFeeHook::dynamicFeeConfigCall::SELECTOR,
        [0x5b, 0xb5, 0x25, 0xff]
    );
    assert_eq!(
        IV2PoolFactory::getBaseFeeCall::SIGNATURE,
        "getBaseFee(address,address,uint256,uint256,uint256,uint256)"
    );
    assert_eq!(
        IV2PoolFactory::getBaseFeeCall::SELECTOR,
        [0xdf, 0x29, 0xd5, 0xbb]
    );
    assert_eq!(
        IClPool::feeCapCall::SELECTOR,
        [0x07, 0x5b, 0x6e, 0x33],
        "the placeholder the proof shows reverting"
    );
}

/// A hook configuration; `initial_fee` is the enabled initial-fee override, if any.
fn hook_config(
    base_fee: u32,
    fee_cap: u32,
    scaling_factor: u64,
    initial_fee: Option<u32>,
) -> IDynamicSwapFeeHook::dynamicFeeConfigReturn {
    IDynamicSwapFeeHook::dynamicFeeConfigReturn {
        baseFee: base_fee.try_into().expect("a uint24"),
        feeCap: fee_cap.try_into().expect("a uint24"),
        scalingFactor: scaling_factor,
        initialFeeEnabled: initial_fee.is_some(),
        initialFee: initial_fee.unwrap_or(0).try_into().expect("a uint24"),
    }
}

#[test]
fn a_cl_cap_is_its_fee_cap_field_only_while_that_cap_is_in_force() {
    const MAX: u32 = 50_000;
    assert_eq!(
        cl_fee_cap_ppm(&hook_config(260, 3_000, 41_600_000, None), MAX),
        Ok(3_000)
    );
    assert_eq!(cl_fee_cap_ppm(&hook_config(8, MAX, 1, None), MAX), Ok(MAX));
    assert_eq!(
        cl_fee_cap_ppm(&hook_config(260, 3_000, 0, None), MAX),
        Err(ClCapRefusal::DefaultCapInForce)
    );
    assert_eq!(
        cl_fee_cap_ppm(&hook_config(ZERO_FEE_INDICATOR, 3_000, 1, None), MAX),
        Err(ClCapRefusal::TickSpacingFeeInForce)
    );
    assert_eq!(
        cl_fee_cap_ppm(&hook_config(260, 3_000, 1, Some(0)), MAX),
        Err(ClCapRefusal::InitialFeeBypassesCap)
    );
    for fee_cap_ppm in [0, MAX + 1] {
        assert_eq!(
            cl_fee_cap_ppm(&hook_config(260, fee_cap_ppm, 1, None), MAX),
            Err(ClCapRefusal::OutOfRange {
                fee_cap_ppm,
                max_fee_cap_ppm: MAX
            })
        );
    }
}

#[test]
fn a_v2_base_fee_scales_from_bps_to_ppm_below_100_percent() {
    assert_eq!(v2_fee_cap_ppm(U256::from(31_u8)), Some(3_100));
    assert_eq!(v2_fee_cap_ppm(U256::ZERO), Some(0));
    assert_eq!(v2_fee_cap_ppm(U256::from(9_999_u16)), Some(999_900));
    assert_eq!(v2_fee_cap_ppm(U256::from(10_000_u16)), None, "100 %");
    assert_eq!(v2_fee_cap_ppm(U256::from(u64::MAX)), None, "beyond u32");
}

#[test]
fn the_proof_hydrates_every_pinned_fact_pool() {
    assert_eq!(cl_pools().count(), 6);
    assert_eq!(v2_pools().count(), 1);
    let mut addresses: Vec<Address> = POOLS.iter().map(|pool| pool.pin.address).collect();
    addresses.sort_unstable();
    addresses.dedup();
    assert_eq!(addresses.len(), POOLS.len(), "no pool twice");
}
