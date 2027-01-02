//! A mock chain whose pinned state is a random walk.
//!
//! Every fee, vault and extended-pool value is derived from its own value one block earlier, and only
//! at randomly chosen blocks. A sync that mixed up blocks, skipped one or reused an older read
//! therefore ends on a value no other block holds. Faults are injected by request number, so a test
//! can place an error, a hang or a reorg at every single request a sync makes.

#![allow(
    clippy::redundant_pub_crate,
    clippy::unwrap_in_result,
    clippy::fn_params_excessive_bools,
    reason = "the mock chain is local to one integration test binary"
)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write as _;
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

use alloy_primitives::aliases::{I24, U24, U160};
use alloy_primitives::{Address, B256, Bytes, I256, U256, address, keccak256};
use alloy_sol_types::{SolCall, SolEvent, SolValue};
use hpm_domain::Chain;
use hpm_indexer::abi_ext::{
    balancer_ext, curve_ng_ext, pendle_ext, slipstream_ext, solidly_v2_ext, univ2_ext, univ3_ext,
};
use hpm_indexer::compute_univ4_pool_id;
use hpm_pool_state::{AddressBytes, UniV4PoolKey};
use hpm_protocols::abi::{
    erc20, erc4626, pendle, smardex, solidly_v2, tier2, uniswap_v2, uniswap_v3, uniswap_v4,
};
use hpm_protocols::amm_registry::AERO_DYNAMIC_SWAP_FEE_HOOK_BASE;
use hpm_rpc::multicall::{Result3, aggregate3Call};
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, SnapshotHeader};
use parking_lot::{Mutex, RwLock};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use crate::support::vault_previews;

pub(crate) const T0: Address = address!("1111111111111111111111111111111111111111");
pub(crate) const T1: Address = address!("2222222222222222222222222222222222222222");
pub(crate) const SHARE: Address = address!("3333333333333333333333333333333333333333");
pub(crate) const FACTORY_V2: Address = address!("02a84c1b3BBD7401a5f7fa98a384EBC70bB5749E");
pub(crate) const FACTORY_V3: Address = address!("33128a8fC17869897dcE68Ed026d694621f6FDfD");
pub(crate) const FACTORY_AERO: Address = address!("420DD381b31aEf6683db6B902084cB0FFECe40Da");
/// `poolFactories()` of this registry names the factories to watch.
const AERO_REGISTRY: Address = address!("5C3F18F06CC09CA1910767A34a20F771039E37C0");
pub(crate) const REGISTERED_FACTORY: Address = address!("F400000000000000000000000000000000000004");
pub(crate) const FACTORY_CURVE: Address = address!("d2002373543Ce3527023C75e7518C274A51ce712");
pub(crate) const FACTORY_PENDLE: Address = address!("81E80A50E56d10C501fF17B5Fe2F662bd9EA4590");
pub(crate) const V4_MANAGER: Address = address!("498581fF718922c3f8e6A244956aF099B2652b2b");
pub(crate) const V4_VIEW: Address = address!("A3c0c9b65baD0b08107Aa264b0f3dB444b867A71");
/// Dynamic fees need an allowlisted hook; no permission bit is set in its low bits.
const V4_HOOK: Address = address!("AA00000000000000000000000000000000008000");
pub(crate) const BALANCER_VAULT: Address = address!("9900000000000000000000000000000000000009");
/// The router of the manifest.
pub(crate) const PENDLE_ROUTER: Address = hpm_protocols::amm_registry::PENDLE_ROUTER_V4;
pub(crate) const OTHER_PENDLE_ROUTER: Address =
    address!("9B0000000000000000000000000000000000000B");
/// What a market charges through each router. Like a real one, it answers for any address, and with
/// its default fee for one it has no terms with.
pub(crate) const PENDLE_FEES: [(Address, u64); 3] = [
    (PENDLE_ROUTER, 1_000_000_000_000_000),
    (OTHER_PENDLE_ROUTER, 2_000_000_000_000_000),
    (Address::ZERO, 3_000_000_000_000_000),
];
pub(crate) const BASE_BLOCK: u64 = 1_000;
const WAD: u128 = 1_000_000_000_000_000_000;
const Q96: u128 = 1 << 96;
const GENESIS_TS: u64 = 1_795_000_000;

pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) const fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) const fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform enough value in `low..=high`.
    pub(crate) const fn range(&mut self, low: u64, high: u64) -> u64 {
        low + self.next() % (high - low + 1)
    }

    pub(crate) const fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    /// Next value of a random walk: it depends on `value`, so skipping a step changes the end.
    fn walk(&mut self, value: u128) -> u128 {
        value * u128::from(self.range(9_300, 10_700)) / 10_000 + u128::from(self.range(1, 97))
    }

    fn walk_fee(&mut self, value: u32, high: u32) -> u32 {
        let stepped = self.walk(u128::from(value));
        u32::try_from(stepped % u128::from(high)).unwrap() + 1
    }
}

#[derive(Clone)]
pub(crate) struct PairPool {
    pub(crate) address: Address,
    pub(crate) reserves: [u128; 2],
    pub(crate) fee_bps: u32,
}

#[derive(Clone)]
pub(crate) struct Clmm {
    pub(crate) address: Address,
    pub(crate) sqrt_price: u128,
    pub(crate) tick: i32,
    pub(crate) liquidity: u128,
    pub(crate) fee_ppm: u32,
    pub(crate) cap_ppm: u32,
    pub(crate) dynamic: bool,
}

#[derive(Clone)]
pub(crate) struct V4 {
    pub(crate) key: UniV4PoolKey,
    pub(crate) id: B256,
    pub(crate) sqrt_price: u128,
    pub(crate) tick: i32,
    pub(crate) liquidity: u128,
    pub(crate) lp_fee: u32,
    pub(crate) protocol_fee: u32,
}

#[derive(Clone)]
pub(crate) struct Curve {
    pub(crate) address: Address,
    pub(crate) balances: [u128; 2],
    pub(crate) rates: [u128; 2],
    pub(crate) amp: u64,
    pub(crate) fee: u64,
    pub(crate) supply: u128,
}

#[derive(Clone)]
pub(crate) struct Balancer {
    pub(crate) address: Address,
    pub(crate) balances: [u128; 2],
    pub(crate) swap_fee: u64,
}

#[derive(Clone)]
pub(crate) struct Pendle {
    pub(crate) address: Address,
    pub(crate) total_pt: u128,
    pub(crate) total_sy: u128,
    pub(crate) ln_rate: u128,
}

#[derive(Clone)]
pub(crate) struct Vault {
    pub(crate) address: Address,
    pub(crate) assets: u128,
    pub(crate) supply: u128,
    pub(crate) spreads: [u16; 2],
}

#[derive(Clone)]
pub(crate) struct Smardex {
    pub(crate) address: Address,
    pub(crate) real: [u128; 2],
    pub(crate) fictive: [u128; 2],
    pub(crate) fee: u128,
}

/// Contract state at the end of one block.
#[derive(Clone, Default)]
pub(crate) struct State {
    pub(crate) uni_v2: Vec<PairPool>,
    pub(crate) uni_v3: Vec<Clmm>,
    pub(crate) aero_v2: Vec<PairPool>,
    pub(crate) aero_cl: Vec<Clmm>,
    pub(crate) uni_v4: Vec<V4>,
    pub(crate) curve: Vec<Curve>,
    pub(crate) balancer: Vec<Balancer>,
    pub(crate) pendle: Vec<Pendle>,
    pub(crate) vaults: Vec<Vault>,
    pub(crate) smardex: Vec<Smardex>,
    /// SY exchange rate, shared by every Pendle market.
    pub(crate) sy_rate: u128,
    curve_factory_list: Vec<Address>,
    /// Whether [`AERO_REGISTRY`] names [`REGISTERED_FACTORY`].
    pub(crate) factory_registered: bool,
    /// How many Pendle markets there were at first.
    first_markets: usize,
    /// Pools a factory announced but that never answer a read.
    dead: BTreeSet<Address>,
    /// Chance, per pool and block, that all liquidity leaves the pool or comes back.
    pub(crate) drain_percent: u64,
    drained: BTreeSet<Address>,
}

#[derive(Clone)]
struct MockLog {
    address: Address,
    topics: Vec<B256>,
    data: Vec<u8>,
}

pub(crate) struct Block {
    pub(crate) header: SnapshotHeader,
    pub(crate) state: State,
    logs: Vec<MockLog>,
    answers: HashMap<(Address, Bytes), Bytes>,
}

fn pool_address(family: u8, index: u64) -> Address {
    Address::from_word(keccak256(
        (U256::from(family), U256::from(index)).abi_encode(),
    ))
}

fn word(address: Address) -> B256 {
    B256::left_padding_from(address.as_slice())
}

impl State {
    /// `counts` pools of each family; families that need no logs come second.
    pub(crate) fn genesis(rng: &mut Rng, logged: u64, pinned: u64) -> Self {
        let mut state = Self {
            sy_rate: WAD,
            ..Self::default()
        };
        for i in 0..logged {
            state.uni_v2.push(PairPool {
                address: pool_address(1, i),
                reserves: [u128::from(rng.range(1, 9)) * WAD, WAD],
                fee_bps: 30,
            });
            state.uni_v3.push(clmm(pool_address(2, i), rng, false));
        }
        state.first_markets = usize::try_from(pinned).unwrap();
        for i in 0..pinned {
            state.aero_v2.push(PairPool {
                address: pool_address(3, i),
                reserves: [WAD, u128::from(rng.range(1, 9)) * WAD],
                fee_bps: 30,
            });
            state
                .aero_cl
                .push(clmm(pool_address(4, i), rng, i % 2 == 1));
            let key = UniV4PoolKey {
                currency0: AddressBytes::from(T0),
                currency1: AddressBytes::from(T1),
                fee: 0x80_0000,
                tick_spacing: i32::try_from(60 + i).unwrap(),
                hooks: AddressBytes::from(V4_HOOK),
            };
            state.uni_v4.push(V4 {
                key,
                id: compute_univ4_pool_id(&key).unwrap(),
                sqrt_price: Q96,
                tick: 0,
                liquidity: WAD,
                lp_fee: 3_000,
                protocol_fee: 0,
            });
            state.curve.push(curve(pool_address(5, i), rng));
            state.balancer.push(Balancer {
                address: pool_address(6, i),
                balances: [WAD, u128::from(rng.range(1, 9)) * WAD],
                swap_fee: 3_000_000_000_000_000,
            });
            state.pendle.push(Pendle {
                address: pool_address(7, i),
                total_pt: WAD,
                total_sy: WAD,
                ln_rate: 50_000_000_000_000_000,
            });
            state.vaults.push(Vault {
                address: pool_address(8, i),
                assets: WAD * 7,
                supply: WAD * 6,
                spreads: [0, 0],
            });
            state.smardex.push(Smardex {
                address: pool_address(9, i),
                real: [WAD, WAD],
                fictive: [WAD / 2, WAD / 2],
                fee: 500,
            });
        }
        state
    }

    /// Whether each pool holds liquidity.
    pub(crate) fn liquid_pools(&self) -> BTreeMap<Address, bool> {
        let both = |values: [u128; 2]| values.iter().all(|&value| value > 0);
        let mut pools = BTreeMap::new();
        pools.extend((self.uni_v2.iter()).map(|pool| (pool.address, both(pool.reserves))));
        pools.extend((self.uni_v3.iter()).map(|pool| (pool.address, pool.liquidity > 0)));
        pools.extend(
            (self.pendle.iter())
                .map(|market| (market.address, both([market.total_pt, market.total_sy]))),
        );
        pools.extend((self.aero_v2.iter()).map(|pool| (pool.address, both(pool.reserves))));
        pools.extend((self.aero_cl.iter()).map(|pool| (pool.address, pool.liquidity > 0)));
        pools.extend((self.uni_v4.iter()).map(|pool| (v4_key(pool.id), pool.liquidity > 0)));
        pools.extend((self.curve.iter()).map(|pool| (pool.address, both(pool.balances))));
        pools.extend((self.balancer.iter()).map(|pool| (pool.address, both(pool.balances))));
        pools.extend((self.vaults.iter()).map(|vault| (vault.address, vault.assets > 0)));
        pools.extend((self.smardex.iter()).map(|pool| (pool.address, both(pool.real))));
        pools
    }

    /// Leaves every pool as its factory creates it, without liquidity. Pendle markets are left out:
    /// an empty one is not read at all.
    pub(crate) fn empty_pools(&mut self) {
        self.pendle.clear();
        self.drained.extend(self.liquid_pools().into_keys());
        for pool in self.uni_v2.iter_mut().chain(&mut self.aero_v2) {
            pool.reserves = [0; 2];
        }
        for pool in self.uni_v3.iter_mut().chain(&mut self.aero_cl) {
            pool.liquidity = 0;
        }
        for pool in &mut self.uni_v4 {
            pool.liquidity = 0;
        }
        for pool in &mut self.curve {
            pool.balances = [0; 2];
        }
        for pool in &mut self.balancer {
            pool.balances = [0; 2];
        }
        for vault in &mut self.vaults {
            [vault.assets, vault.supply] = [0; 2];
        }
        for pool in &mut self.smardex {
            pool.real = [0; 2];
        }
    }

    /// Forgets the pools with an optional read that `keep` rejects.
    pub(crate) fn retain_pools(&mut self, keep: impl Fn(Address) -> bool) {
        self.aero_v2.retain(|pool| keep(pool.address));
        self.aero_cl.retain(|pool| keep(pool.address));
        self.uni_v4.retain(|pool| keep(v4_key(pool.id)));
        self.curve.retain(|pool| keep(pool.address));
        self.balancer.retain(|pool| keep(pool.address));
        self.vaults.retain(|vault| keep(vault.address));
        self.smardex.retain(|pool| keep(pool.address));
    }

    /// Every pinned read whose failure switches one pool off instead of failing the block.
    pub(crate) fn optional_reads(&self) -> Vec<OptionalRead> {
        let mut reads = Vec::new();
        let mut push = |pool, target, call| reads.push(OptionalRead { pool, target, call });
        for pool in &self.aero_v2 {
            let call = solidly_v2_ext::getFeeCall {
                pool: pool.address,
                stable: false,
            };
            push(pool.address, FACTORY_AERO, call.abi_encode());
        }
        for pool in &self.aero_cl {
            let call = univ3_ext::feeCall {}.abi_encode();
            push(pool.address, pool.address, call);
            if pool.dynamic {
                let call = solidly_v2_ext::dynamicFeeConfigCall {
                    _pool: pool.address,
                };
                let hook = AERO_DYNAMIC_SWAP_FEE_HOOK_BASE;
                push(pool.address, hook, call.abi_encode());
            }
        }
        for pool in &self.uni_v4 {
            let call = uniswap_v4::getSlot0Call { poolId: pool.id };
            push(v4_key(pool.id), V4_VIEW, call.abi_encode());
        }
        for pool in &self.curve {
            for call in [
                curve_ng_ext::stored_ratesCall {}.abi_encode(),
                erc20::totalSupplyCall {}.abi_encode(),
            ] {
                push(pool.address, pool.address, call);
            }
        }
        for pool in &self.balancer {
            let call = balancer_ext::getHooksConfigCall { pool: pool.address };
            push(pool.address, BALANCER_VAULT, call.abi_encode());
        }
        for vault in &self.vaults {
            for (call, _) in vault_previews(18, 18, vault.spreads) {
                push(vault.address, vault.address, call);
            }
        }
        for pool in &self.smardex {
            for call in [
                smardex::getReservesCall {}.abi_encode(),
                smardex::getFictiveReservesCall {}.abi_encode(),
                smardex::getPairFeesCall {}.abi_encode(),
            ] {
                push(pool.address, pool.address, call);
            }
        }
        reads
    }

    /// Advances every pool that `rng` picks and returns the logs those changes emit.
    fn step(&mut self, rng: &mut Rng) -> Vec<MockLog> {
        let mut logs = Vec::new();
        for pool in &mut self.uni_v2 {
            if rng.chance(50) {
                pool.reserves = pool.reserves.map(|reserve| rng.walk(reserve));
                logs.push(MockLog {
                    address: pool.address,
                    topics: vec![uniswap_v2::Sync::SIGNATURE_HASH],
                    data: pool.reserves.abi_encode(),
                });
            }
        }
        for pool in &mut self.aero_v2 {
            if rng.chance(50) {
                pool.reserves = pool.reserves.map(|reserve| rng.walk(reserve));
                logs.push(MockLog {
                    address: pool.address,
                    topics: vec![solidly_v2::Sync::SIGNATURE_HASH],
                    data: pool.reserves.abi_encode(),
                });
            }
            if rng.chance(40) {
                pool.fee_bps = rng.walk_fee(pool.fee_bps, 90);
            }
        }
        for pool in self.uni_v3.iter_mut().chain(&mut self.aero_cl) {
            if rng.chance(50) {
                pool.sqrt_price = rng.walk(pool.sqrt_price);
                pool.liquidity = rng.walk(pool.liquidity);
                // One bitmap word, so that the ticks a pool holds do not depend on its first block.
                pool.tick = i32::try_from(rng.range(0, 90)).unwrap();
                logs.push(MockLog {
                    address: pool.address,
                    topics: vec![uniswap_v3::Swap::SIGNATURE_HASH, word(T0), word(T1)],
                    data: (
                        I256::ONE,
                        I256::MINUS_ONE,
                        U256::from(pool.sqrt_price),
                        U256::from(pool.liquidity),
                        I24::try_from(pool.tick).unwrap(),
                    )
                        .abi_encode(),
                });
            }
        }
        for pool in &mut self.aero_cl {
            if pool.dynamic && rng.chance(30) {
                pool.cap_ppm = rng.walk_fee(pool.cap_ppm, 9_000) + 10_000;
            }
            if rng.chance(40) {
                pool.fee_ppm = rng.walk_fee(pool.fee_ppm, 9_000);
            }
        }
        for pool in &mut self.uni_v4 {
            if rng.chance(50) {
                pool.sqrt_price = rng.walk(pool.sqrt_price);
                pool.liquidity = rng.walk(pool.liquidity);
                pool.tick = i32::try_from(rng.range(0, 90)).unwrap() - 45;
                logs.push(MockLog {
                    address: V4_MANAGER,
                    topics: vec![uniswap_v4::Swap::SIGNATURE_HASH, pool.id, word(T0)],
                    data: (
                        I256::ONE,
                        I256::MINUS_ONE,
                        U256::from(pool.sqrt_price),
                        U256::from(pool.liquidity),
                        I24::try_from(pool.tick).unwrap(),
                        U256::from(pool.lp_fee),
                    )
                        .abi_encode(),
                });
            }
            if rng.chance(40) {
                pool.lp_fee = rng.walk_fee(pool.lp_fee, 9_000);
            }
            if rng.chance(20) {
                // On and off again: a refresh that skips the block in between never sees it.
                pool.protocol_fee = if pool.protocol_fee == 0 { 250 } else { 0 };
            }
        }
        self.step_pinned(rng);
        if self.drain_percent > 0 {
            self.drain_or_refill(rng, &mut logs);
        }
        logs
    }

    /// Empties and refills pools. The walk above also moves empty pools, so they are emptied again.
    fn drain_or_refill(&mut self, rng: &mut Rng, logs: &mut Vec<MockLog>) {
        let percent = self.drain_percent;
        let drained = &mut self.drained;
        // The liquidity a pool must be set to now, if any.
        let mut change = |pool: Address| {
            let toggled = rng.chance(percent);
            let was_empty = drained.contains(&pool);
            if toggled && was_empty {
                drained.remove(&pool);
                Some(u128::from(rng.range(1, 9)) * WAD)
            } else {
                (toggled || was_empty).then(|| {
                    drained.insert(pool);
                    0
                })
            }
        };
        let pairs = (self
            .uni_v2
            .iter_mut()
            .map(|pool| (pool, uniswap_v2::Sync::SIGNATURE_HASH)))
        .chain((self.aero_v2.iter_mut()).map(|pool| (pool, solidly_v2::Sync::SIGNATURE_HASH)));
        for (pool, topic) in pairs {
            if let Some(amount) = change(pool.address) {
                pool.reserves = [amount; 2];
                logs.push(MockLog {
                    address: pool.address,
                    topics: vec![topic],
                    data: pool.reserves.abi_encode(),
                });
            }
        }
        for pool in self.uni_v3.iter_mut().chain(&mut self.aero_cl) {
            if let Some(amount) = change(pool.address) {
                pool.liquidity = amount;
                logs.push(MockLog {
                    address: pool.address,
                    topics: vec![uniswap_v3::Swap::SIGNATURE_HASH, word(T0), word(T1)],
                    data: (
                        I256::ONE,
                        I256::MINUS_ONE,
                        U256::from(pool.sqrt_price),
                        U256::from(pool.liquidity),
                        I24::try_from(pool.tick).unwrap(),
                    )
                        .abi_encode(),
                });
            }
        }
        for pool in &mut self.uni_v4 {
            if let Some(amount) = change(v4_key(pool.id)) {
                pool.liquidity = amount;
                logs.push(MockLog {
                    address: V4_MANAGER,
                    topics: vec![uniswap_v4::Swap::SIGNATURE_HASH, pool.id, word(T0)],
                    data: (
                        I256::ONE,
                        I256::MINUS_ONE,
                        U256::from(pool.sqrt_price),
                        U256::from(pool.liquidity),
                        I24::try_from(pool.tick).unwrap(),
                        U256::from(pool.lp_fee),
                    )
                        .abi_encode(),
                });
            }
        }
        for pool in &mut self.curve {
            if let Some(amount) = change(pool.address) {
                pool.balances = [amount; 2];
            }
        }
        for pool in &mut self.balancer {
            if let Some(amount) = change(pool.address) {
                pool.balances = [amount; 2];
            }
        }
        // A market created later keeps its deposit: its first read may come late, and rejects an
        // empty market for good.
        for market in self.pendle.iter_mut().take(self.first_markets) {
            if let Some(amount) = change(market.address) {
                [market.total_pt, market.total_sy] = [amount; 2];
            }
        }
        for vault in &mut self.vaults {
            if let Some(amount) = change(vault.address) {
                [vault.assets, vault.supply] = [amount; 2];
            }
        }
        for pool in &mut self.smardex {
            if let Some(amount) = change(pool.address) {
                pool.real = [amount; 2];
            }
        }
    }

    fn step_pinned(&mut self, rng: &mut Rng) {
        for pool in &mut self.curve {
            if rng.chance(50) {
                pool.balances = pool.balances.map(|balance| rng.walk(balance));
            }
            if rng.chance(30) {
                pool.rates[1] = rng.walk(pool.rates[1]);
                pool.amp = rng.range(100, 400);
                pool.fee = u64::from(rng.walk_fee(4_000_000, 9_000_000));
                pool.supply = rng.walk(pool.supply);
            }
        }
        for pool in &mut self.balancer {
            if rng.chance(50) {
                pool.balances = pool.balances.map(|balance| rng.walk(balance));
            }
            if rng.chance(30) {
                pool.swap_fee = rng.range(1, 90) * 100_000_000_000_000;
            }
        }
        if rng.chance(50) {
            self.sy_rate = rng.walk(self.sy_rate);
        }
        for market in &mut self.pendle {
            if rng.chance(50) {
                market.total_pt = rng.walk(market.total_pt);
                market.total_sy = rng.walk(market.total_sy);
                market.ln_rate = rng.walk(market.ln_rate);
            }
        }
        for vault in &mut self.vaults {
            if rng.chance(50) {
                vault.assets = rng.walk(vault.assets);
                vault.supply = rng.walk(vault.supply);
            }
            if rng.chance(30) {
                vault.spreads = [rng.range(0, 3), rng.range(0, 3)]
                    .map(|spread| u16::try_from(spread * 10).unwrap());
            }
        }
        for pool in &mut self.smardex {
            if rng.chance(50) {
                pool.real = pool.real.map(|reserve| rng.walk(reserve));
                pool.fictive = pool.fictive.map(|reserve| rng.walk(reserve));
            }
            if rng.chance(30) {
                pool.fee = u128::from(rng.range(1, 900));
            }
        }
    }

    /// Creates one pool, whose kind and address depend only on `salt`: sibling branches deploy the
    /// same contract again (`CREATE2`). Its first deposit is in the same block, or in a later one if
    /// pools are drained.
    fn create(&mut self, salt: u64) -> Vec<MockLog> {
        let rng = &mut Rng::new(salt);
        let dead = self.dead.len();
        let created = self.announce(rng, salt);
        if self.drain_percent > 0 && self.dead.len() == dead && rng.chance(50) {
            self.withhold_first_deposit(created.address);
        }
        let mut logs = vec![created];
        for (pool, topic, factory) in [
            (
                self.uni_v2.last(),
                uniswap_v2::Sync::SIGNATURE_HASH,
                FACTORY_V2,
            ),
            (
                self.aero_v2.last(),
                solidly_v2::Sync::SIGNATURE_HASH,
                FACTORY_AERO,
            ),
        ] {
            let deposited = pool.filter(|pool| pool.reserves != [0; 2]);
            if let Some(pool) = deposited.filter(|_| logs[0].address == factory) {
                let data = pool.reserves.abi_encode();
                let address = pool.address;
                logs.push(MockLog {
                    address,
                    topics: vec![topic],
                    data,
                });
            }
        }
        logs
    }

    /// Leaves the pool that `factory` has just created empty. A Pendle market keeps its deposit,
    /// because an empty one is not read.
    fn withhold_first_deposit(&mut self, factory: Address) {
        let pair = match factory {
            FACTORY_V2 => self.uni_v2.last_mut(),
            FACTORY_AERO => self.aero_v2.last_mut(),
            _ => None,
        };
        if let Some(pool) = pair {
            pool.reserves = [0; 2];
            self.drained.insert(pool.address);
        }
        if let Some(pool) = self.uni_v3.last_mut().filter(|_| factory == FACTORY_V3) {
            pool.liquidity = 0;
            self.drained.insert(pool.address);
        }
        if let Some(pool) = self.curve.last_mut().filter(|_| factory == FACTORY_CURVE) {
            pool.balances = [0; 2];
            self.drained.insert(pool.address);
        }
    }

    fn announce(&mut self, rng: &mut Rng, salt: u64) -> MockLog {
        let topics = |signature| vec![signature, word(T0), word(T1)];
        match rng.range(0, 11) {
            0..=2 => {
                let address = pool_address(20, salt);
                self.uni_v2.push(PairPool {
                    address,
                    reserves: [WAD * 3, WAD * 4],
                    fee_bps: 25,
                });
                MockLog {
                    address: FACTORY_V2,
                    topics: topics(uniswap_v2::PairCreated::SIGNATURE_HASH),
                    data: (address, U256::ONE).abi_encode(),
                }
            }
            3..=5 => self.deploy_solidly(FACTORY_AERO, pool_address(21, salt)),
            6..=7 => {
                let address = pool_address(22, salt);
                self.curve.push(curve(address, rng));
                self.curve_factory_list.push(address);
                MockLog {
                    address: FACTORY_CURVE,
                    topics: vec![tier2::PlainPoolDeployed::SIGNATURE_HASH],
                    data: tier2::PlainPoolDeployed {
                        coins: vec![T0, T1],
                        A: U256::from(200u64),
                        fee: U256::from(4_000_000u64),
                        deployer: T0,
                    }
                    .encode_data(),
                }
            }
            8..=9 => {
                let address = pool_address(25, salt);
                self.pendle.push(Pendle {
                    address,
                    total_pt: WAD * 2,
                    total_sy: WAD * 3,
                    ln_rate: 50_000_000_000_000_000,
                });
                MockLog {
                    address: FACTORY_PENDLE,
                    topics: vec![
                        pendle::CreateNewMarket::SIGNATURE_HASH,
                        word(address),
                        word(T1),
                    ],
                    data: [50 * WAD, WAD, 1_000_000_000_000_000].abi_encode(),
                }
            }
            10 => {
                let address = pool_address(23, salt);
                self.dead.insert(address);
                MockLog {
                    address: FACTORY_V2,
                    topics: topics(uniswap_v2::PairCreated::SIGNATURE_HASH),
                    data: (address, U256::ONE).abi_encode(),
                }
            }
            _ => {
                let address = pool_address(24, salt);
                if rng.chance(30) {
                    self.dead.insert(address);
                } else {
                    self.uni_v3.push(clmm(address, rng, false));
                }
                let mut topics = topics(uniswap_v3::PoolCreated::SIGNATURE_HASH);
                topics.push(B256::from(U256::from(500u32)));
                MockLog {
                    address: FACTORY_V3,
                    topics,
                    data: (I256::try_from(10).unwrap(), address).abi_encode(),
                }
            }
        }
    }

    fn deploy_solidly(&mut self, factory: Address, address: Address) -> MockLog {
        self.aero_v2.push(PairPool {
            address,
            reserves: [WAD * 3, WAD * 4],
            fee_bps: 30,
        });
        MockLog {
            address: factory,
            topics: vec![
                solidly_v2::PoolCreated::SIGNATURE_HASH,
                word(T0),
                word(T1),
                B256::ZERO,
            ],
            data: (address, U256::ONE).abi_encode(),
        }
    }

    fn answers(&self) -> HashMap<(Address, Bytes), Bytes> {
        let mut out = HashMap::new();
        let mut put = |target: Address, call: Vec<u8>, output: Vec<u8>| {
            out.insert((target, Bytes::from(call)), Bytes::from(output));
        };
        for (pool, solidly) in self
            .uni_v2
            .iter()
            .map(|pool| (pool, false))
            .chain(self.aero_v2.iter().map(|pool| (pool, true)))
        {
            put(
                pool.address,
                uniswap_v2::getReservesCall {}.abi_encode(),
                (pool.reserves[0], pool.reserves[1], 1u64).abi_encode(),
            );
            put(
                pool.address,
                univ2_ext::token0Call {}.abi_encode(),
                T0.abi_encode(),
            );
            put(
                pool.address,
                univ2_ext::token1Call {}.abi_encode(),
                T1.abi_encode(),
            );
            if solidly {
                put(
                    pool.address,
                    solidly_v2_ext::stableCall {}.abi_encode(),
                    false.abi_encode(),
                );
                put(
                    FACTORY_AERO,
                    solidly_v2_ext::getFeeCall {
                        pool: pool.address,
                        stable: false,
                    }
                    .abi_encode(),
                    U256::from(pool.fee_bps).abi_encode(),
                );
                put(
                    REGISTERED_FACTORY,
                    solidly_v2_ext::getFeeCall {
                        pool: pool.address,
                        stable: false,
                    }
                    .abi_encode(),
                    U256::from(pool.fee_bps).abi_encode(),
                );
            }
        }
        let mut registered = vec![FACTORY_AERO];
        registered.extend(self.factory_registered.then_some(REGISTERED_FACTORY));
        put(
            AERO_REGISTRY,
            solidly_v2_ext::poolFactoriesCall {}.abi_encode(),
            registered.abi_encode(),
        );
        // An unknown factory is classified by its first pool.
        if let Some(first) = self.aero_v2.first() {
            put(
                REGISTERED_FACTORY,
                solidly_v2_ext::allPoolsCall { index: U256::ZERO }.abi_encode(),
                first.address.abi_encode(),
            );
        }
        for (pool, slipstream) in self
            .uni_v3
            .iter()
            .map(|pool| (pool, false))
            .chain(self.aero_cl.iter().map(|pool| (pool, true)))
        {
            let price = U256::from(pool.sqrt_price);
            let tick = I24::try_from(pool.tick).unwrap();
            let slot0 = if slipstream {
                (price, tick, 0u64, 1u64, 1u64, true).abi_encode()
            } else {
                (price, tick, 0u64, 1u64, 1u64, 0u64, true).abi_encode()
            };
            put(
                pool.address,
                if slipstream {
                    slipstream_ext::slot0Call {}.abi_encode()
                } else {
                    uniswap_v3::slot0Call {}.abi_encode()
                },
                slot0,
            );
            put(
                pool.address,
                univ3_ext::liquidityCall {}.abi_encode(),
                pool.liquidity.abi_encode(),
            );
            put(
                pool.address,
                univ3_ext::feeCall {}.abi_encode(),
                pool.fee_ppm.abi_encode(),
            );
            put(
                pool.address,
                univ3_ext::tickSpacingCall {}.abi_encode(),
                I24::try_from(10).unwrap().abi_encode(),
            );
            // What the first read of a created pool needs in addition.
            for (call, token) in [
                (univ2_ext::token0Call {}.abi_encode(), T0),
                (univ2_ext::token1Call {}.abi_encode(), T1),
            ] {
                put(pool.address, call, token.abi_encode());
            }
            for word in -8..8 {
                let word = i16::try_from(word).unwrap();
                put(
                    pool.address,
                    univ3_ext::tickBitmapCall { wordPosition: word }.abi_encode(),
                    U256::ZERO.abi_encode(),
                );
            }
            if pool.dynamic {
                put(
                    AERO_DYNAMIC_SWAP_FEE_HOOK_BASE,
                    solidly_v2_ext::dynamicFeeConfigCall {
                        _pool: pool.address,
                    }
                    .abi_encode(),
                    (100u32, pool.cap_ppm, 0u64, false, 0u32).abi_encode(),
                );
            }
        }
        for pool in &self.uni_v4 {
            put(
                V4_VIEW,
                uniswap_v4::getSlot0Call { poolId: pool.id }.abi_encode(),
                uniswap_v4::getSlot0Call::abi_encode_returns(&uniswap_v4::getSlot0Return {
                    sqrtPriceX96: U160::from(pool.sqrt_price),
                    tick: I24::try_from(pool.tick).unwrap(),
                    protocolFee: U24::from(pool.protocol_fee | (pool.protocol_fee << 12)),
                    lpFee: U24::from(pool.lp_fee),
                }),
            );
            put(
                V4_VIEW,
                uniswap_v4::getLiquidityCall { poolId: pool.id }.abi_encode(),
                pool.liquidity.abi_encode(),
            );
        }
        self.pinned_answers(&mut put);
        out
    }

    fn pinned_answers(&self, put: &mut impl FnMut(Address, Vec<u8>, Vec<u8>)) {
        put(
            FACTORY_CURVE,
            curve_ng_ext::pool_countCall {}.abi_encode(),
            U256::from(self.curve_factory_list.len()).abi_encode(),
        );
        for (index, &pool) in self.curve_factory_list.iter().enumerate() {
            put(
                FACTORY_CURVE,
                curve_ng_ext::pool_listCall {
                    index: U256::from(index),
                }
                .abi_encode(),
                pool.abi_encode(),
            );
            put(
                FACTORY_CURVE,
                curve_ng_ext::get_coinsCall { pool }.abi_encode(),
                vec![T0, T1].abi_encode(),
            );
        }
        for pool in &self.curve {
            let mut answer = |call: Vec<u8>, output: Vec<u8>| put(pool.address, call, output);
            for (index, balance) in pool.balances.into_iter().enumerate() {
                let i = U256::from(index);
                answer(
                    curve_ng_ext::balancesCall { i }.abi_encode(),
                    balance.abi_encode(),
                );
            }
            answer(
                curve_ng_ext::stored_ratesCall {}.abi_encode(),
                pool.rates.map(U256::from).to_vec().abi_encode(),
            );
            answer(
                erc20::totalSupplyCall {}.abi_encode(),
                pool.supply.abi_encode(),
            );
            // What a pool without `stored_rates()` is refreshed from. NG pools have these getters too.
            answer(
                curve_ng_ext::ACall {}.abi_encode(),
                (pool.amp / 100).abi_encode(),
            );
            answer(
                curve_ng_ext::A_preciseCall {}.abi_encode(),
                pool.amp.abi_encode(),
            );
            answer(
                curve_ng_ext::get_virtual_priceCall {}.abi_encode(),
                WAD.abi_encode(),
            );
            let amp = pool.amp.abi_encode();
            answer(curve_ng_ext::initial_ACall {}.abi_encode(), amp.clone());
            answer(curve_ng_ext::future_ACall {}.abi_encode(), amp);
            let ramp = 1_700_000_000u64.abi_encode();
            answer(
                curve_ng_ext::initial_A_timeCall {}.abi_encode(),
                ramp.clone(),
            );
            answer(curve_ng_ext::future_A_timeCall {}.abi_encode(), ramp);
            answer(curve_ng_ext::feeCall {}.abi_encode(), pool.fee.abi_encode());
            answer(
                curve_ng_ext::offpeg_fee_multiplierCall {}.abi_encode(),
                20_000_000_000u64.abi_encode(),
            );
            answer(
                curve_ng_ext::admin_feeCall {}.abi_encode(),
                5_000_000_000u64.abi_encode(),
            );
        }
        for pool in &self.balancer {
            let info = || balancer_ext::TokenInfo {
                tokenType: 0,
                rateProvider: Address::ZERO,
                paysYieldFees: false,
            };
            let address = pool.address;
            let wad = U256::from(WAD);
            put(
                BALANCER_VAULT,
                balancer_ext::getHooksConfigCall { pool: address }.abi_encode(),
                ([false; 10], Address::ZERO).abi_encode(),
            );
            put(
                BALANCER_VAULT,
                balancer_ext::getPoolTokenInfoCall { pool: address }.abi_encode(),
                balancer_ext::getPoolTokenInfoCall::abi_encode_returns(
                    &balancer_ext::getPoolTokenInfoReturn {
                        tokens: vec![T0, T1],
                        tokenInfo: vec![info(), info()],
                        balancesRaw: pool.balances.map(U256::from).to_vec(),
                        lastBalancesLiveScaled18: vec![wad, wad],
                    },
                ),
            );
            put(
                address,
                balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
                vec![U256::from(WAD / 2); 2].abi_encode(),
            );
            put(
                BALANCER_VAULT,
                balancer_ext::getPoolTokenRatesCall { pool: address }.abi_encode(),
                balancer_ext::getPoolTokenRatesCall::abi_encode_returns(
                    &balancer_ext::getPoolTokenRatesReturn {
                        decimalScalingFactors: vec![U256::ONE; 2],
                        tokenRates: vec![wad; 2],
                    },
                ),
            );
            put(
                BALANCER_VAULT,
                balancer_ext::getStaticSwapFeePercentageCall { pool: address }.abi_encode(),
                pool.swap_fee.abi_encode(),
            );
        }
        put(
            T0,
            pendle::exchangeRateCall {}.abi_encode(),
            self.sy_rate.abi_encode(),
        );
        for market in &self.pendle {
            put(
                market.address,
                pendle::readTokensCall {}.abi_encode(),
                (T0, T1, SHARE).abi_encode(),
            );
            for (router, fee) in PENDLE_FEES {
                put(
                    market.address,
                    pendle_ext::readStateCall { router }.abi_encode(),
                    pendle_ext::readStateCall::abi_encode_returns(&pendle_ext::MarketState {
                        totalPt: I256::try_from(market.total_pt).unwrap(),
                        totalSy: I256::try_from(market.total_sy).unwrap(),
                        totalLp: I256::try_from(WAD).unwrap(),
                        treasury: Address::repeat_byte(0xFE),
                        scalarRoot: I256::try_from(50 * WAD).unwrap(),
                        expiry: U256::from(GENESIS_TS + 86_400),
                        lnFeeRateRoot: U256::from(fee),
                        reserveFeePercent: U256::from(80u64),
                        lastLnImpliedRate: U256::from(market.ln_rate),
                    }),
                );
            }
        }
        for vault in &self.vaults {
            let assets = vault.assets.abi_encode();
            put(
                vault.address,
                erc4626::totalAssetsCall {}.abi_encode(),
                assets.clone(),
            );
            put(
                vault.address,
                erc20::totalSupplyCall {}.abi_encode(),
                vault.supply.abi_encode(),
            );
            put(
                vault.address,
                erc4626::maxDepositCall {
                    receiver: Address::ZERO,
                }
                .abi_encode(),
                assets.clone(),
            );
            put(
                T0,
                erc20::balanceOfCall {
                    account: vault.address,
                }
                .abi_encode(),
                assets,
            );
            for (call, output) in vault_previews(18, 18, vault.spreads) {
                put(vault.address, call, output);
            }
        }
        for pool in &self.smardex {
            put(
                pool.address,
                smardex::getReservesCall {}.abi_encode(),
                pool.real.abi_encode(),
            );
            put(
                pool.address,
                smardex::getFictiveReservesCall {}.abi_encode(),
                pool.fictive.abi_encode(),
            );
            put(
                pool.address,
                smardex::getPairFeesCall {}.abi_encode(),
                (pool.fee, 200u128).abi_encode(),
            );
        }
    }
}

/// A pinned read that belongs to one pool.
pub(crate) struct OptionalRead {
    pub(crate) pool: Address,
    pub(crate) target: Address,
    pub(crate) call: Vec<u8>,
}

/// Stands for a V4 pool where other families use the pool's address.
pub(crate) fn v4_key(id: B256) -> Address {
    Address::from_word(id)
}

fn clmm(address: Address, rng: &mut Rng, dynamic: bool) -> Clmm {
    Clmm {
        address,
        sqrt_price: Q96,
        tick: 0,
        liquidity: u128::from(rng.range(1, 9)) * WAD,
        fee_ppm: 500,
        cap_ppm: 20_000,
        dynamic,
    }
}

fn curve(address: Address, rng: &mut Rng) -> Curve {
    Curve {
        address,
        balances: [WAD * 5, u128::from(rng.range(1, 9)) * WAD],
        rates: [WAD, WAD],
        amp: 200,
        fee: 4_000_000,
        supply: WAD * 10,
    }
}

/// What goes wrong, keyed by request number since the last [`Net::arm`].
#[derive(Default)]
pub(crate) struct Faults {
    pub(crate) fail_request: Option<u64>,
    pub(crate) hang_request: Option<u64>,
    /// From this request on, the given chain is canonical.
    pub(crate) reorg_at: Option<(u64, Vec<B256>)>,
    /// Blocks whose pinned reads always fail.
    pub(crate) unreadable_blocks: BTreeSet<B256>,
    /// Contracts whose calls revert inside an otherwise good Multicall3 response.
    pub(crate) reverting: BTreeSet<(B256, Address)>,
    /// Single calls that revert so many more times: block, contract, calldata.
    pub(crate) failing_reads: BTreeMap<(B256, Address, Vec<u8>), u32>,
    /// Whether the node still answers calls pinned to blocks that left the canonical chain.
    pub(crate) serves_orphans: bool,
}

#[derive(Default)]
struct BlockStore {
    blocks: HashMap<B256, Block>,
    dead: HashSet<Address>,
}

/// An [`ErpcClient`] paired with its mock TCP accept loop, aborted cleanly on drop.
pub(crate) struct ClientHandle {
    client: ErpcClient,
    server: tokio::task::JoinHandle<()>,
}

impl Deref for ClientHandle {
    type Target = ErpcClient;

    fn deref(&self) -> &Self::Target {
        &self.client
    }
}

impl Drop for ClientHandle {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// The mock node.
#[derive(Default)]
pub(crate) struct Net {
    store: Arc<RwLock<BlockStore>>,
    canonical: RwLock<BTreeMap<u64, B256>>,
    faults: Mutex<Faults>,
    requests: AtomicU64,
    /// Blocks that pinned calls named since the last [`Self::arm`].
    pinned: Mutex<BTreeSet<u64>>,
    /// Block that the request hit by [`Faults::fail_request`] named.
    failed_block: Mutex<Option<u64>>,
    pub(crate) hung: Notify,
}

impl Net {
    pub(crate) fn new(genesis: State) -> (Arc<Self>, B256) {
        let net = Arc::new(Self::default());
        let hash = keccak256(b"genesis");
        let answers = genesis.answers();
        let mut store = net.store.write();
        store.dead.extend(genesis.dead.iter().copied());
        store.blocks.insert(
            hash,
            Block {
                header: header(BASE_BLOCK, hash, B256::repeat_byte(9)),
                state: genesis,
                logs: Vec::new(),
                answers,
            },
        );
        drop(store);
        (net, hash)
    }

    /// Creates a lightweight mock node sharing the block store with independent canonical head,
    /// fault schedule, request counter, and hang notifier.
    pub(crate) fn fork_view(&self) -> Arc<Self> {
        let canonical = self.canonical.read().clone();
        Arc::new(Self {
            store: Arc::clone(&self.store),
            canonical: RwLock::new(canonical),
            faults: Mutex::new(Faults::default()),
            requests: AtomicU64::new(0),
            pinned: Mutex::new(BTreeSet::new()),
            failed_block: Mutex::new(None),
            hung: Notify::new(),
        })
    }

    /// Mines `count` blocks on top of `parent` and returns their hashes. `fork` separates siblings.
    pub(crate) fn mine(
        &self,
        parent: B256,
        count: u64,
        fork: u64,
        creation_percent: u64,
    ) -> Vec<B256> {
        let mut parent = parent;
        let mut hashes = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for _ in 0..count {
            parent = self.mine_block(parent, fork, |state, rng, number| {
                let mut logs = Vec::new();
                let mut created = 0;
                while created < 3 && rng.chance(creation_percent) {
                    logs.extend(state.create(number * 8 + created));
                    created += 1;
                }
                logs
            });
            hashes.push(parent);
        }
        hashes
    }

    /// Mines a block that registers or removes [`REGISTERED_FACTORY`] and may deploy its first pool.
    pub(crate) fn mine_registry_change(
        &self,
        parent: B256,
        fork: u64,
        registered: bool,
        deployed: Option<Address>,
    ) -> B256 {
        self.mine_block(parent, fork, |state, _, _| {
            state.factory_registered = registered;
            deployed
                .map(|address| state.deploy_solidly(REGISTERED_FACTORY, address))
                .into_iter()
                .collect()
        })
    }

    fn mine_block(
        &self,
        parent: B256,
        fork: u64,
        change: impl FnOnce(&mut State, &mut Rng, u64) -> Vec<MockLog>,
    ) -> B256 {
        let mut store = self.store.write();
        let previous = &store.blocks[&parent];
        let number = previous.header.block_number + 1;
        let mut state = previous.state.clone();
        let hash = keccak256((parent, U256::from(fork)).abi_encode());
        let mut rng = Rng::new(u64::from_be_bytes(hash[..8].try_into().unwrap()));
        let mut logs = state.step(&mut rng);
        logs.extend(change(&mut state, &mut rng, number));
        let answers = state.answers();
        store.dead.extend(state.dead.iter().copied());
        store.blocks.insert(
            hash,
            Block {
                header: header(number, hash, parent),
                state,
                logs,
                answers,
            },
        );
        drop(store);
        hash
    }

    fn adopt_path(&self, path: &[B256]) {
        let store = self.store.read();
        let next: BTreeMap<u64, B256> = path
            .iter()
            .map(|hash| (store.blocks[hash].header.block_number, *hash))
            .collect();
        drop(store);
        *self.canonical.write() = next;
    }

    /// Makes the ancestors of `tip` and `tip` itself the canonical chain.
    pub(crate) fn set_head(&self, tip: B256) {
        let path = self.path_to(tip);
        self.adopt_path(&path);
    }

    pub(crate) fn path_to(&self, tip: B256) -> Vec<B256> {
        let store = self.store.read();
        let mut path = vec![tip];
        while let Some(block) = store.blocks.get(&path[path.len() - 1]) {
            if !store.blocks.contains_key(&block.header.parent_hash) {
                break;
            }
            path.push(block.header.parent_hash);
        }
        path.reverse();
        path
    }

    pub(crate) fn header(&self, hash: B256) -> SnapshotHeader {
        self.store.read().blocks[&hash].header
    }

    pub(crate) fn state(&self, hash: B256) -> State {
        self.store.read().blocks[&hash].state.clone()
    }

    /// Replaces the faults and restarts the request count.
    pub(crate) fn arm(&self, faults: Faults) {
        *self.faults.lock() = faults;
        self.requests.store(0, Ordering::SeqCst);
        self.pinned.lock().clear();
        *self.failed_block.lock() = None;
    }

    /// The one block that the failed request was about, if it named one.
    pub(crate) fn failed_block(&self) -> Option<u64> {
        *self.failed_block.lock()
    }

    pub(crate) fn pinned_blocks(&self) -> BTreeSet<u64> {
        self.pinned.lock().clone()
    }

    pub(crate) fn requests(&self) -> u64 {
        self.requests.load(Ordering::SeqCst)
    }

    pub(crate) async fn client(self: &Arc<Self>) -> ClientHandle {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let net = Arc::clone(self);
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(Box::pin(Arc::clone(&net).answer(stream)));
            }
        });
        let url = format!(
            "http://127.0.0.1:{port}/main/evm/{}",
            Chain::Base.chain_id().0
        );
        let config = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url::Url::parse(&url).unwrap())]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap();
        let client = ErpcClient::new(config).unwrap();
        ClientHandle { client, server }
    }

    async fn answer(self: Arc<Self>, mut stream: TcpStream) {
        let _ = stream.set_nodelay(true);
        let mut read_buf = Vec::with_capacity(4_096);
        let mut body_buf = Vec::with_capacity(1_024);
        let mut resp_buf = Vec::with_capacity(4_096);
        let mut chunk = [0u8; 16_384];
        loop {
            let Some(close_after) =
                read_next_body(&mut stream, &mut read_buf, &mut chunk, &mut body_buf).await
            else {
                return;
            };
            let request: Value = serde_json::from_slice(&body_buf).unwrap();
            let number = self.requests.fetch_add(1, Ordering::SeqCst);
            let (reorg, fail, hang) = {
                let mut faults = self.faults.lock();
                (
                    faults.reorg_at.take_if(|(at, _)| number >= *at),
                    faults.fail_request == Some(number),
                    faults.hang_request == Some(number),
                )
            };
            // `respond` locks `store` -> `canonical` -> `faults`: never lock chain state while
            // holding `faults`.
            if let Some((_, path)) = reorg {
                self.adopt_path(&path);
            }
            if hang {
                self.hung.notify_one();
                let mut discard = [0u8; 64];
                while matches!(stream.read(&mut discard).await, Ok(n) if n > 0) {}
                return;
            }
            let method = request["method"].as_str().unwrap();
            let result = if fail {
                let params = &request["params"];
                let named = if method == "eth_getBlockByNumber" {
                    let number = params[0].as_str().unwrap().trim_start_matches("0x");
                    u64::from_str_radix(number, 16).ok()
                } else {
                    let hash = params[1]["blockHash"].as_str();
                    hash.map(|hash| self.header(hash.parse().unwrap()).block_number)
                };
                *self.failed_block.lock() = named;
                Err("injected failure".to_owned())
            } else {
                self.respond(method, request["params"].as_array().unwrap())
            };
            let id = &request["id"];
            let reply = match result {
                Ok(result) => {
                    serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": id, "result": result }))
                        .unwrap()
                }
                Err(message) => serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": message }
                }))
                .unwrap(),
            };
            resp_buf.clear();
            let conn = if close_after { "close" } else { "keep-alive" };
            let _ = write!(
                resp_buf,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
                reply.len()
            );
            resp_buf.extend_from_slice(&reply);
            if stream.write_all(&resp_buf).await.is_err() || close_after {
                return;
            }
        }
    }

    fn respond(&self, method: &str, params: &[Value]) -> Result<Value, String> {
        let store = self.store.read();
        let canonical = self.canonical.read();
        match method {
            "eth_getBlockByNumber" => {
                let tag = params[0].as_str().unwrap();
                let hash = if tag == "latest" {
                    canonical.values().next_back()
                } else {
                    canonical.get(&parse_number(tag))
                };
                Ok(hash.map_or(Value::Null, |hash| block_json(&store.blocks[hash].header)))
            }
            "eth_getBlockByHash" => {
                let hash: B256 = params[0].as_str().unwrap().parse().unwrap();
                Ok(store
                    .blocks
                    .get(&hash)
                    .map_or(Value::Null, |block| block_json(&block.header)))
            }
            "eth_getCode" => {
                let address: Address = params[0].as_str().unwrap().parse().unwrap();
                let dead = store.dead.contains(&address);
                Ok(json!(if dead { "0x" } else { "0x608060405200" }))
            }
            "eth_call" => {
                let hash: B256 = params[1]["blockHash"]
                    .as_str()
                    .ok_or("unpinned call")?
                    .parse()
                    .unwrap();
                let block = store.blocks.get(&hash).ok_or("missing block")?;
                self.pinned.lock().insert(block.header.block_number);
                let mut faults = self.faults.lock();
                if faults.unreadable_blocks.contains(&hash) {
                    return Err("injected unreadable block".to_owned());
                }
                let is_canonical = canonical.get(&block.header.block_number) == Some(&hash);
                if !is_canonical && !faults.serves_orphans {
                    return Err("block is not canonical".to_owned());
                }
                let input = params[0]
                    .get("input")
                    .or_else(|| params[0].get("data"))
                    .and_then(Value::as_str)
                    .unwrap()
                    .parse::<Bytes>()
                    .unwrap();
                let calls = aggregate3Call::abi_decode(&input)
                    .map_err(|_| "expected Multicall3")?
                    .calls;
                let results: Vec<_> = calls
                    .into_iter()
                    .map(|call| {
                        let read = (hash, call.target, call.callData.to_vec());
                        let failures = faults.failing_reads.get_mut(&read);
                        let fails = failures
                            .filter(|left| **left > 0)
                            .map(|left| *left = left.saturating_sub(1))
                            .is_some()
                            || faults.reverting.contains(&(hash, call.target));
                        let output = (!fails)
                            .then(|| block.answers.get(&(call.target, call.callData)))
                            .flatten();
                        Result3 {
                            success: output.is_some(),
                            returnData: output.cloned().unwrap_or_default(),
                        }
                    })
                    .collect();
                drop(faults);
                Ok(json!(Bytes::from(aggregate3Call::abi_encode_returns(
                    &results
                ))))
            }
            "eth_getLogs" => Ok(logs_for(&store.blocks, &canonical, &params[0])),
            _ => Err(format!("unsupported method {method}")),
        }
    }
}

fn logs_for(
    blocks: &HashMap<B256, Block>,
    canonical: &BTreeMap<u64, B256>,
    filter: &Value,
) -> Value {
    let bound = |key: &str| parse_number(filter[key].as_str().unwrap());
    let addresses: Vec<Address> = filter["address"].as_array().map_or_default(|items| {
        items
            .iter()
            .map(|item| item.as_str().unwrap().parse().unwrap())
            .collect()
    });
    let topics: Vec<B256> = filter["topics"][0].as_array().map_or_default(|items| {
        items
            .iter()
            .map(|item| item.as_str().unwrap().parse().unwrap())
            .collect()
    });
    let mut out = Vec::new();
    for hash in canonical
        .range(bound("fromBlock")..=bound("toBlock"))
        .map(|(_, hash)| hash)
    {
        let block = &blocks[hash];
        for (index, log) in block.logs.iter().enumerate() {
            if (!addresses.is_empty() && !addresses.contains(&log.address))
                || (!topics.is_empty() && !topics.contains(&log.topics[0]))
            {
                continue;
            }
            out.push(json!({
                "address": log.address,
                "topics": log.topics,
                "data": Bytes::from(log.data.clone()),
                "blockNumber": format!("{:#x}", block.header.block_number),
                "blockHash": hash,
                "transactionHash": keccak256((*hash, U256::from(index)).abi_encode()),
                "transactionIndex": "0x0",
                "logIndex": format!("{index:#x}"),
                "removed": false
            }));
        }
    }
    Value::Array(out)
}

const fn header(number: u64, hash: B256, parent: B256) -> SnapshotHeader {
    SnapshotHeader {
        chain: Chain::Base,
        block_number: number,
        block_hash: hash,
        parent_hash: parent,
        state_root: hash,
        timestamp: GENESIS_TS + (number - BASE_BLOCK) * 2,
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: None,
        prevrandao: None,
    }
}

fn parse_number(hex: &str) -> u64 {
    u64::from_str_radix(hex.trim_start_matches("0x"), 16).unwrap()
}

static ZERO_LOGS_BLOOM: LazyLock<String> = LazyLock::new(|| format!("0x{}", "00".repeat(256)));

fn block_json(header: &SnapshotHeader) -> Value {
    let zero = B256::ZERO;
    json!({
        "number": format!("{:#x}", header.block_number),
        "hash": header.block_hash,
        "parentHash": header.parent_hash,
        "stateRoot": header.state_root,
        "timestamp": format!("{:#x}", header.timestamp),
        "baseFeePerGas": "0x3b9aca00",
        "nonce": "0x0000000000000000",
        "sha3Uncles": zero,
        "logsBloom": ZERO_LOGS_BLOOM.as_str(),
        "transactionsRoot": zero,
        "receiptsRoot": zero,
        "miner": Address::ZERO,
        "mixHash": zero,
        "difficulty": "0x0",
        "extraData": "0x",
        "gasLimit": "0x1c9c380",
        "gasUsed": "0x0",
        "transactions": []
    })
}

async fn read_next_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    chunk: &mut [u8; 16_384],
    body_out: &mut Vec<u8>,
) -> Option<bool> {
    loop {
        if let Some(split) = buf.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            let (length, close_after) = parse_http_headers(&buf[..split])?;
            let msg_end = split + 4 + length;
            if buf.len() >= msg_end {
                body_out.clear();
                body_out.extend_from_slice(&buf[split + 4..msg_end]);
                buf.drain(..msg_end);
                return Some(close_after);
            }
        }
        let read = stream.read(chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

fn parse_http_headers(headers: &[u8]) -> Option<(usize, bool)> {
    let mut content_length = None;
    let mut close_after = false;
    for line in headers.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = &line[..colon];
        let value = line[colon + 1..].trim_ascii();
        if name.eq_ignore_ascii_case(b"content-length") {
            let text = std::str::from_utf8(value).ok()?;
            content_length = Some(text.parse::<usize>().ok()?);
        } else if name.eq_ignore_ascii_case(b"connection") && value.eq_ignore_ascii_case(b"close") {
            close_after = true;
        }
    }
    Some((content_length?, close_after))
}
