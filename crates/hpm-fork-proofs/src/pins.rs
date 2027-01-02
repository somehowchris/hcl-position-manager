//! What every live fork proof is pinned to (design §11.1, §11.2), and how the harness checks it.
//!
//! - **The base-anvil build** ([`BASE_ANVIL_BUILD`]). The harness resolves the build directory as
//!   `scripts/base-anvil/verify.sh` does and qualifies the build before it launches a node
//!   ([`crate::AnvilNode::qualify`]). It copies the installed `anvil` into a fresh directory only
//!   this process writes and makes both read-only, then checks the copy: its SHA-256, computed in
//!   this process, must equal the digest compiled into this crate for the platform
//!   ([`PlatformDigest`], derived from the release archive whose SHA-256 `install.sh` pins), and
//!   only then is the copy run, as `anvil --version`, which must report the pinned version and
//!   commit. The node runs from that same copy ([`NodeExecutable`]), in a cleared environment,
//!   so the bytes checked are the bytes that run, and nothing in the writable install directory
//!   or on `PATH` vouches for them.
//! - **The Base fork RPC** ([`base_fork_url`]), never publicnode by default.
//! - **One fork block per scenario** ([`ForkScenario`], the pin table).
//! - **The contracts the fact proofs call** ([`base`]): address and runtime codehash at
//!   [`BASE_DENIM_PIN`], each checked live before use ([`PinnedContract::check_live`]). Until
//!   PR-31 switches the funding legs to registry ids, these rows are the fact proofs' only source
//!   of addresses (design §11.3).
//! - **What the fact proofs measured** ([`measured`]): protocol limits, fee yield per unit of
//!   volume and the DS-4 fixture's threshold advance, each re-checked by the proof that measured
//!   it.
//!
//! Unit tests read `install.sh`, `verify.sh` and the fork-proof workflow, so the pins cannot drift
//! from them. The workflow keys its RPC cache by this file's hash, so a new or changed pin starts
//! from a cold cache.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fmt;
use std::fs::{File, OpenOptions, Permissions};
use std::future::{Future, poll_fn};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Output, Stdio};
use std::task::Poll;
use std::time::Duration;

use alloy_primitives::{Address, B256, b256, keccak256};
use hpm_rpc::SnapshotHeader;
use sha2::{Digest, Sha256};

use crate::error::ForkProofError;
use crate::harness::EphemeralAnvilHarness;
use crate::node::{ANVIL_EXECUTABLE, AnvilLaunchConfig, LaunchRefusal, PinnedForkBlock};

/// A node build, pinned by release tag, reported version, source commit and the SHA-256 of its
/// `anvil` on every platform `install.sh` installs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeBuildPin {
    /// Release tag `install.sh` downloads (its `VERSION`), also the install subdirectory.
    pub release: &'static str,
    /// Version `anvil --version` reports.
    pub version: &'static str,
    /// Source commit `anvil --version` reports (`install.sh`'s `SOURCE_COMMIT`).
    pub commit: &'static str,
    /// The `anvil` digest per platform; the harness runs no other bytes.
    pub anvil_digests: &'static [PlatformDigest],
}

impl NodeBuildPin {
    /// The pinned `anvil` SHA-256 for the platform `os`/`arch` (`std::env::consts` names).
    #[must_use]
    pub fn digest_for_platform(&self, os: &str, arch: &str) -> Option<B256> {
        self.anvil_digests
            .iter()
            .find(|row| row.os == os && row.arch == arch)
            .map(|row| row.anvil_sha256)
    }
}

/// The SHA-256 of a pinned build's `anvil` on one platform, compiled into the harness.
///
/// Derived once from the release archive whose SHA-256 `install.sh` pins for the platform: the
/// archive was downloaded, checked against that pin, and its `anvil` hashed. A unit test holds
/// `archive_sha256` equal to `install.sh`'s row, so a re-pin of the script fails until the
/// digests are derived again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PlatformDigest {
    /// `std::env::consts::OS` (`linux`, `macos`).
    pub os: &'static str,
    /// `std::env::consts::ARCH` (`x86_64`, `aarch64`).
    pub arch: &'static str,
    /// SHA-256 of the release archive (`install.sh`'s `SHA` for the platform).
    pub archive_sha256: B256,
    /// SHA-256 of the `anvil` binary in that archive.
    pub anvil_sha256: B256,
}

/// The pinned base-anvil build: Base's Foundry fork at the Denim release (design §11.1, D4).
pub const BASE_ANVIL_BUILD: NodeBuildPin = NodeBuildPin {
    release: "v1.5.1",
    version: "1.6.0-v1.5.1",
    commit: "571865d16650580623d69a1eba4840badbaa1843",
    anvil_digests: &BASE_ANVIL_DIGESTS,
};

/// base-anvil v1.5.1's `anvil` per platform, from the four release archives `install.sh` pins
/// (derived 2026-11-30; the linux-x86_64 digest also matches an attested install).
const BASE_ANVIL_DIGESTS: [PlatformDigest; 4] = [
    PlatformDigest {
        os: "linux",
        arch: "x86_64",
        archive_sha256: b256!("0x9fc087a687e48ec626bcac9d86e67737f7cf095d11bd2033227fe4ccbdcb14ff"),
        anvil_sha256: b256!("0xd62576b709edf9a605b8d0d68707f1454c20f1e1c451db312951138ae46f05b8"),
    },
    PlatformDigest {
        os: "linux",
        arch: "aarch64",
        archive_sha256: b256!("0xb8d4e274b7a1a96ac6c6aa1eaff61258da54edc37283e29134d5db3a231d42ab"),
        anvil_sha256: b256!("0x1a1aab32ec410f0b79c8c639ce69c1587de3b6865aa7db3c93624f0c93ddb819"),
    },
    PlatformDigest {
        os: "macos",
        arch: "aarch64",
        archive_sha256: b256!("0x9078ca5bb8fb877a47cb3164714c87ffd50fe7f852d33319c3c0968215d71853"),
        anvil_sha256: b256!("0x25456925c3d9d2f960e6f4bbccf46606ae0e3f5b1fc822f5c55c29b2ddd1d352"),
    },
    PlatformDigest {
        os: "macos",
        arch: "x86_64",
        archive_sha256: b256!("0x5a583064bfbc3a5e72430091b83550d9e4b1fb8b6a1aecdc8230824d99ec726d"),
        anvil_sha256: b256!("0x56bec5f209a017a92da758bec496c56afd8526d7896726c60b5cdff4ef7cbe78"),
    },
];

/// Names the directory that holds the pinned base-anvil build (as `verify.sh`).
const BASE_ANVIL_BIN_DIR_ENV: &str = "BASE_ANVIL_BIN_DIR";

/// Names the root `install.sh` installs into; the build sits in its release subdirectory.
const BASE_ANVIL_HOME_ENV: &str = "BASE_ANVIL_HOME";

/// `install.sh`'s root under `$HOME` when `BASE_ANVIL_HOME` is unset.
const BASE_ANVIL_HOME_DEFAULT: &str = ".local/share/hpm/base-anvil";

/// Names the directory passed as `--cache-path`; the fork-proof workflow sets it.
const FORK_CACHE_DIR_ENV: &str = "HPM_FORK_CACHE_DIR";

/// The `--cache-path` directory under `$HOME` when `HPM_FORK_CACHE_DIR` is unset.
const FORK_CACHE_DIR_DEFAULT: &str = ".cache/hpm/anvil-states";

/// Names the Base fork RPC; CI sets it to an archive-capable endpoint.
const BASE_FORK_URL_ENV: &str = "HPM_BASE_FORK_URL";

/// The Base fork RPC when `HPM_BASE_FORK_URL` is unset.
///
/// It is the only public endpoint that ran the whole DS-0 spike: publicnode answers anvil's
/// forwarded receipt polls with HTTP 403, and dRPC and Nodies rate-limit to failure (design
/// §11.2).
pub const DEFAULT_BASE_FORK_URL: &str = "https://mainnet.base.org";

/// The default Base pin: block 64,184,800, after Denim, where every pin of design Appendix A was
/// read.
pub const BASE_DENIM_PIN: PinnedForkBlock = PinnedForkBlock::new(
    64_184_800,
    b256!("0xfbf9b043a790852a2e559b541280efb730538798737d7f8956bd0faa17675d0e"),
);

/// The timestamp of [`BASE_DENIM_PIN`] (`eth_getBlockByNumber` on Base): the fact proofs check it
/// at the fork's head, and the offline week math starts from it.
pub const BASE_DENIM_PIN_TIMESTAMP: u64 = 1_796_027_335;

/// A live fork-proof scenario. The match in [`Self::block`] is the pin table: one row per
/// scenario, each named after the test binary `G-FORK(<binary>)` runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed pin table: a new live scenario adds its row here (design §11.2)"
)]
pub enum ForkScenario {
    /// `tests/harness_node.rs`: the base-anvil smoke (pin check, header and receipt parsing).
    HarnessNode,
    /// `tests/b20_read_parity.rs`: B20 reads in `hpm-sim` against `eth_call` (design §5.9,
    /// Appendix A.5).
    B20ReadParity,
    /// The live smoke of the funding legs in `src/funding.rs` (design §11.3, task 10.1).
    FundingSmoke,
    /// The live fee accrual by a trader key in `src/accrual.rs` (design §11.3, task 10.2).
    FeeAccrual,
    /// `tests/ds4b_aero_stake_facts.rs`: the `sAERO` stake facts from fresh keys (design §9.4,
    /// §11.8, task 10.3).
    Ds4bAeroStakeFacts,
    /// `tests/ds3_aero_cl_facts.rs`: the post-merger CL gauge facts and the DS-4 fixture's
    /// threshold advance (design §9.5, §11.8, task 10.4).
    Ds3AeroClFacts,
}

impl ForkScenario {
    /// The Base block the scenario forks.
    #[must_use]
    pub const fn block(self) -> PinnedForkBlock {
        match self {
            Self::HarnessNode
            | Self::B20ReadParity
            | Self::FundingSmoke
            | Self::FeeAccrual
            | Self::Ds4bAeroStakeFacts
            | Self::Ds3AeroClFacts => BASE_DENIM_PIN,
        }
    }

    /// The scenario's node from the environment: the pinned base-anvil build running Denim,
    /// forking [`base_fork_url`] at [`Self::block`].
    ///
    /// The build directory is `$BASE_ANVIL_BIN_DIR`, else
    /// `${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/v1.5.1` (as `verify.sh`); the
    /// `--cache-path` directory is `$HPM_FORK_CACHE_DIR`, else `$HOME/.cache/hpm/anvil-states`
    /// (as the fork-proof workflow). An empty variable counts as unset.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::LaunchConfig`] when the environment names no build directory or
    /// cache directory, or a fork URL that is not UTF-8.
    pub fn launch_config(self) -> Result<AnvilLaunchConfig, ForkProofError> {
        self.launch_config_from(&process_env)
    }

    fn launch_config_from(
        self,
        env: &impl Fn(&str) -> Option<OsString>,
    ) -> Result<AnvilLaunchConfig, ForkProofError> {
        Ok(AnvilLaunchConfig::base_denim_fork(
            resolve_base_anvil_bin_dir(env)?,
            resolve_base_fork_url(env)?,
            self.block(),
            resolve_fork_cache_dir(env)?,
        ))
    }
}

/// A contract a live fork proof calls, pinned by its runtime codehash at [`BASE_DENIM_PIN`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PinnedContract {
    /// Name for proof logs and errors.
    pub name: &'static str,
    /// Address on Base.
    pub address: Address,
    /// `keccak256` of the runtime code at the pin block.
    pub codehash: B256,
}

impl PinnedContract {
    /// The contract `name` at `address` whose runtime code hashes to `codehash`.
    #[must_use]
    pub const fn new(name: &'static str, address: Address, codehash: B256) -> Self {
        Self {
            name,
            address,
            codehash,
        }
    }

    /// Reads the contract's code at `harness`'s head and checks that it hashes to
    /// [`Self::codehash`]; a proof calls this before it uses the address (design §11.3).
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::AssertionFailed`] when the code differs from the pin, and
    /// [`ForkProofError::Rpc`] when the head or the code cannot be read.
    pub async fn check_live(&self, harness: &EphemeralAnvilHarness) -> Result<(), ForkProofError> {
        let head = harness.latest_header().await?;
        self.check_live_at(harness, &head).await
    }

    /// Reads the contract's code pinned to `head` (strictly live via `get_code_pinned_uncached`)
    /// and checks that it hashes to [`Self::codehash`].
    ///
    /// Callers checking several pins before a write should fetch one [`SnapshotHeader`] and reuse
    /// it across the wave with [`Self::check_live_at`] or [`Self::check_all_live_at`].
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::AssertionFailed`] when the code differs from the pin, and
    /// [`ForkProofError::Rpc`] when the code cannot be read.
    pub async fn check_live_at(
        &self,
        harness: &EphemeralAnvilHarness,
        head: &SnapshotHeader,
    ) -> Result<(), ForkProofError> {
        let code = harness
            .erpc()
            .get_code_pinned_uncached(head, self.address)
            .await?;
        let found = keccak256(code.as_ref());
        if found == self.codehash {
            Ok(())
        } else {
            Err(ForkProofError::AssertionFailed {
                detail: format!(
                    "{} at {} has codehash {found} at block {}, not the pinned {}",
                    self.name, self.address, head.block_number, self.codehash
                ),
            })
        }
    }

    /// Verifies every pin in `pins` live against a single [`SnapshotHeader`] read from `harness`.
    ///
    /// Identical `(address, codehash)` pairs are verified once per immutable `head.block_hash`;
    /// conflicting codehashes for the same address are never deduplicated and are checked live in
    /// input order.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::AssertionFailed`] on the first pin whose live code differs from
    /// its pinned codehash, and [`ForkProofError::Rpc`] when the head or any code cannot be read.
    pub async fn check_all_live(
        pins: &[&Self],
        harness: &EphemeralAnvilHarness,
    ) -> Result<(), ForkProofError> {
        if pins.is_empty() {
            return Ok(());
        }
        let head = harness.latest_header().await?;
        Self::check_all_live_at(pins, harness, &head).await
    }

    /// Verifies every pin in `pins` live at the already-fetched `head` over the warm keep-alive
    /// RPC connection, deduplicating identical `(address, codehash)` checks at `head.block_hash`
    /// and dispatching unique checks concurrently in bounded waves.
    ///
    /// Every unique `(address, codehash)` entry executes a live uncached `eth_getCode` pinned to
    /// `head`; conflicting codehashes for the same address are always checked independently, and
    /// errors are always reported for the earliest failing pin in input order.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::AssertionFailed`] on the first pin whose live code differs from
    /// its pinned codehash, and [`ForkProofError::Rpc`] when any code cannot be read.
    pub async fn check_all_live_at(
        pins: &[&Self],
        harness: &EphemeralAnvilHarness,
        head: &SnapshotHeader,
    ) -> Result<(), ForkProofError> {
        if pins.is_empty() {
            return Ok(());
        }
        if let &[single] = pins {
            return single.check_live_at(harness, head).await;
        }
        let unique = deduplicate_pins_in_order(pins);
        if let &[single] = unique.as_slice() {
            return single.check_live_at(harness, head).await;
        }
        try_join_ordered_bounded(
            MAX_CONCURRENT_LIVE_PIN_CHECKS,
            unique
                .into_iter()
                .map(|pin| pin.check_live_at(harness, head)),
        )
        .await
    }
}

/// Bounded concurrency cap for [`PinnedContract::check_all_live_at`] live `eth_getCode` waves.
const MAX_CONCURRENT_LIVE_PIN_CHECKS: usize = 16;

/// Fast 3-lane parallel word mixer over all 52 bytes of `(address, codehash)`.
#[inline]
fn pin_hash64(pin: &PinnedContract) -> u64 {
    const K1: u64 = 0x9e37_79b9_7f4a_7c15;
    const K2: u64 = 0xbf58_476d_1ce4_e5b9;
    let (a_words, a_rem) = pin.address.as_slice().as_chunks::<8>();
    let [a0, a1] = match a_words {
        [x, y] => [u64::from_ne_bytes(*x), u64::from_ne_bytes(*y)],
        _ => [0, 0],
    };
    let a2 = u64::from(u32::from_ne_bytes(
        a_rem.first_chunk::<4>().copied().unwrap_or([0; 4]),
    ));
    let (c_words, _) = pin.codehash.as_slice().as_chunks::<8>();
    let [c0, c1, c2, c3] = match c_words {
        [w0, w1, w2, w3] => [
            u64::from_ne_bytes(*w0),
            u64::from_ne_bytes(*w1),
            u64::from_ne_bytes(*w2),
            u64::from_ne_bytes(*w3),
        ],
        _ => [0; 4],
    };
    let h0 = (a0 ^ c0).wrapping_mul(K1);
    let h1 = (a1 ^ c1).wrapping_mul(K2);
    let h2 = (a2 ^ c2 ^ c3.rotate_left(23)).wrapping_mul(K1);
    let h = h0 ^ h1.rotate_left(19) ^ h2.rotate_left(37);
    h ^ (h >> 31)
}

#[inline]
fn pin_eq(a: &PinnedContract, b: &PinnedContract) -> bool {
    std::ptr::eq(a, b) || (a.address == b.address && a.codehash == b.codehash)
}

/// Packed `(tag8 | idx24)` heap fallback for waves with `> 64` unique `(address, codehash)` pairs.
///
/// Each bucket is 4 bytes (`0` = empty; upper 8 bits store a non-zero fingerprint `((hash >> 56) | 1)`
/// to reject probe collisions without touching `unique`; lower 24 bits index `unique`).
#[inline(never)]
fn deduplicate_pins_packed_heap<'a>(
    unique: &mut Vec<&'a PinnedContract>,
    rest: &[&'a PinnedContract],
) {
    const TAG_MASK: u32 = 0xFF00_0000;
    const IDX_MASK: u32 = 0x00FF_FFFF;
    const MAX_PACKED_IDX: usize = 0x00FF_FFFF;

    #[inline]
    fn hash_tag(hash: u64) -> u32 {
        let [.., top] = hash.to_le_bytes();
        u32::from(top | 1).wrapping_shl(24)
    }

    fn insert_existing(table: &mut [u32], mask: usize, unique: &[&PinnedContract]) {
        for (idx, &pin) in unique.iter().enumerate() {
            let hash = pin_hash64(pin);
            let packed = hash_tag(hash) | u32::try_from(idx).unwrap_or(0);
            let mut slot = usize::try_from(hash & u64::try_from(mask).unwrap_or(0)).unwrap_or(0);
            loop {
                if table.get(slot).copied() == Some(0) {
                    if let Some(cell) = table.get_mut(slot) {
                        *cell = packed;
                    }
                    break;
                }
                slot = slot.wrapping_add(1) & mask;
            }
        }
    }

    let mut cap = 256_usize;
    let mut mask = cap.saturating_sub(1);
    let mut table = vec![0_u32; cap];
    insert_existing(&mut table, mask, unique);

    for (offset, &pin) in rest.iter().enumerate() {
        let hash = pin_hash64(pin);
        let tag = hash_tag(hash);
        let mut slot = usize::try_from(hash & u64::try_from(mask).unwrap_or(0)).unwrap_or(0);
        let mut duplicate = false;
        loop {
            let entry = table.get(slot).copied().unwrap_or(0);
            if entry == 0 {
                break;
            }
            if (entry & TAG_MASK) == tag {
                let idx = usize::try_from(entry & IDX_MASK).unwrap_or(usize::MAX);
                if unique.get(idx).is_some_and(|seen| pin_eq(seen, pin)) {
                    duplicate = true;
                    break;
                }
            }
            slot = slot.wrapping_add(1) & mask;
        }
        if duplicate {
            continue;
        }
        let next_idx = unique.len();
        if next_idx > MAX_PACKED_IDX {
            // Unreachable in practice (>16.7M unique pins), preserved for unbounded completeness.
            let mut seen: HashSet<(Address, B256)> =
                unique.iter().map(|p| (p.address, p.codehash)).collect();
            for &tail_pin in rest.get(offset..).unwrap_or(&[]) {
                if seen.insert((tail_pin.address, tail_pin.codehash)) {
                    unique.push(tail_pin);
                }
            }
            return;
        }
        if next_idx.saturating_mul(2) >= cap {
            cap = cap.saturating_mul(2);
            mask = cap.saturating_sub(1);
            table = vec![0_u32; cap];
            unique.push(pin);
            insert_existing(&mut table, mask, unique);
            continue;
        }
        if let Some(cell) = table.get_mut(slot) {
            *cell = tag | u32::try_from(next_idx).unwrap_or(0);
        }
        unique.push(pin);
    }
}

/// Deduplicates `(address, codehash)` pairs in strict first-occurrence input order.
///
/// Uses a linear scan for tiny waves (`<= 16`), an L1-resident `[u16; 256]` `(tag8 | idx8)` stack
/// table with zero auxiliary heap allocations while unique entries stay `<= 64` (regardless of
/// total input length), and promotes lazily to a compact 4-byte `(tag8 | idx24)` packed table for
/// larger unique sets.
fn deduplicate_pins_in_order<'a>(pins: &[&'a PinnedContract]) -> Vec<&'a PinnedContract> {
    const LINEAR_THRESHOLD: usize = 16;
    const STACK_BUCKETS: usize = 256;
    const STACK_MASK: u64 = 255;
    const STACK_MAX_UNIQUE: usize = 64;
    const STACK_TAG_MASK: u16 = 0xFF00;
    const STACK_IDX_MASK: u16 = 0x00FF;

    if pins.len() <= LINEAR_THRESHOLD {
        let mut unique: Vec<&'a PinnedContract> = Vec::with_capacity(pins.len());
        for &pin in pins {
            if !unique.iter().any(|seen| pin_eq(seen, pin)) {
                unique.push(pin);
            }
        }
        return unique;
    }

    let mut stack_table = [0_u16; STACK_BUCKETS];
    let mut unique: Vec<&'a PinnedContract> = Vec::with_capacity(pins.len().min(STACK_MAX_UNIQUE));
    for (pos, &pin) in pins.iter().enumerate() {
        let hash = pin_hash64(pin);
        let [.., top] = hash.to_le_bytes();
        let tag = u16::from(top | 1).wrapping_shl(8);
        let mut slot = usize::try_from(hash & STACK_MASK).unwrap_or(0);
        loop {
            let entry = stack_table.get(slot).copied().unwrap_or(0);
            if entry == 0 {
                if unique.len() == STACK_MAX_UNIQUE {
                    deduplicate_pins_packed_heap(&mut unique, pins.get(pos..).unwrap_or(&[]));
                    return unique;
                }
                let next_idx = u16::try_from(unique.len().saturating_add(1)).unwrap_or(0);
                if let Some(cell) = stack_table.get_mut(slot) {
                    *cell = tag | next_idx;
                }
                unique.push(pin);
                break;
            }
            if (entry & STACK_TAG_MASK) == tag {
                let idx = usize::from((entry & STACK_IDX_MASK).saturating_sub(1));
                if unique.get(idx).is_some_and(|seen| pin_eq(seen, pin)) {
                    break;
                }
            }
            slot = slot.wrapping_add(1) & 255;
        }
    }
    unique
}

/// Polls up to `max_concurrency` fallible futures concurrently while preserving strict sequential
/// first-index error semantics: if index `k` fails, no future `> k` is launched, any active future
/// `> k` is dropped immediately, and the error from the smallest failing index `<= k` is returned
/// as soon as all indices `< k` have completed.
async fn try_join_ordered_bounded<F, E>(
    max_concurrency: usize,
    futures: impl IntoIterator<Item = F>,
) -> Result<(), E>
where
    F: Future<Output = Result<(), E>>,
{
    let limit = max_concurrency.max(1);
    let mut queued = futures.into_iter().enumerate();
    let (lower_hint, _) = queued.size_hint();
    let mut active: Vec<(usize, Pin<Box<F>>)> = Vec::with_capacity(limit.min(lower_hint.max(1)));
    let mut first_err: Option<(usize, E)> = None;

    while active.len() < limit {
        let Some((idx, fut)) = queued.next() else {
            break;
        };
        active.push((idx, Box::pin(fut)));
    }

    poll_fn(|cx| {
        let mut cursor = 0usize;
        while cursor < active.len() {
            let poll_res = match active.get_mut(cursor) {
                Some((_, fut)) => fut.as_mut().poll(cx),
                None => break,
            };
            match poll_res {
                Poll::Pending => {
                    cursor = cursor.saturating_add(1);
                }
                Poll::Ready(Ok(())) => {
                    let _ = active.swap_remove(cursor);
                    if first_err.is_none()
                        && let Some((next_idx, next_fut)) = queued.next()
                    {
                        active.push((next_idx, Box::pin(next_fut)));
                    }
                }
                Poll::Ready(Err(err)) => {
                    let (idx, _) = active.swap_remove(cursor);
                    let replace = first_err
                        .as_ref()
                        .is_none_or(|(best_idx, _)| idx < *best_idx);
                    if replace {
                        first_err = Some((idx, err));
                    }
                    if let Some((best_idx, _)) = first_err.as_ref() {
                        let cutoff = *best_idx;
                        // Drop any in-flight futures strictly after `cutoff` immediately; only
                        // earlier indices can supersede `first_err`. Retain preserves relative
                        // order so unpolled entries at `>= cursor` are never swapped behind
                        // `cursor`.
                        let mut removed_before_cursor = 0usize;
                        let mut pos = 0usize;
                        active.retain(|(aid, _)| {
                            let keep = *aid <= cutoff;
                            if !keep && pos < cursor {
                                removed_before_cursor = removed_before_cursor.saturating_add(1);
                            }
                            pos = pos.saturating_add(1);
                            keep
                        });
                        cursor = cursor.saturating_sub(removed_before_cursor);
                    }
                }
            }
        }

        if active.is_empty() {
            match first_err.take() {
                Some((_, err)) => Poll::Ready(Err(err)),
                None => Poll::Ready(Ok(())),
            }
        } else {
            Poll::Pending
        }
    })
    .await
}

/// The Base contracts the fact proofs and their funding legs call, with their codehashes at
/// [`BASE_DENIM_PIN`] (design Appendix A; the clones' codehashes are Appendix A.2's).
pub mod base {
    use alloy_primitives::{B256, address, b256};

    use super::PinnedContract;

    /// Runtime codehash of every EIP-1167 clone of the post-merger CL pool implementation.
    pub const CL_POOL_CLONE_CODEHASH: B256 =
        b256!("0x55e3735acd886d76160bfd959db31dd476e73e46e8a0d70ac36e4c53ef5a2a45");

    /// Runtime codehash of every B20 precompile token: the single byte `0xef`.
    pub const B20_CODEHASH: B256 =
        b256!("0x309b8896ee4c1ff7ec1966155373dee42663b6b40c3fedc70ba501684848d2a3");

    /// The post-merger CL pool implementation every CL pool clones (Appendix A.1).
    pub const CL_POOL_IMPLEMENTATION: PinnedContract = PinnedContract::new(
        "CL pool implementation",
        address!("0x1642634C8CB1C9f1B84c9a1a08534F8c3F4E89f8"),
        b256!("0x041172c7cbffc45627f9dd52727a0124cd6eeb2b5830ab392df54f71a6948693"),
    );

    /// WETH9, the OP-stack predeploy.
    pub const WETH9: PinnedContract = PinnedContract::new(
        "WETH9",
        address!("0x4200000000000000000000000000000000000006"),
        b256!("0x8a3a1f6a9f9dce633117adee5b458245835a8645a8c8726a26382a4622508b1c"),
    );

    /// USDC (the proxy's code).
    pub const USDC: PinnedContract = PinnedContract::new(
        "USDC",
        address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        b256!("0xa6705a10bb756b5dea144591118be77d7af0c3eee3bf2dfe2583dcb0364fefab"),
    );

    /// AERO, the aero.xyz token (Appendix A.1).
    pub const AERO: PinnedContract = PinnedContract::new(
        "AERO",
        address!("0x3f5bF3EdAc59d650D8fDf9657a71F2f904A3a4Ee"),
        b256!("0x4a7a844a493b672816a8adadf8500083dd100dd25976803f3964c079a819d0b9"),
    );

    /// `NVDAc`, a B20 tokenized stock and `yNVDAc`'s accounting token (Appendix A.5).
    pub const NVDAC: PinnedContract = PinnedContract::new(
        "NVDAc",
        address!("0xb20000000000000000000078ee7ce2fE4908108C"),
        B20_CODEHASH,
    );

    /// Uniswap v3 `SwapRouter02`, the funding leg's WETH to USDC router (design §11.3).
    pub const SWAP_ROUTER02: PinnedContract = PinnedContract::new(
        "Uniswap v3 SwapRouter02",
        address!("0x2626664c2603336E57B271c5C0b26F421741e481"),
        b256!("0x38bd640f47df62b2fd5a6755a63f4976ad847dc9b946ae0d145d21d16bb124e4"),
    );

    /// The aero.xyz Metarouter (Appendix A.1).
    pub const METAROUTER: PinnedContract = PinnedContract::new(
        "aero Metarouter",
        address!("0x0fEf9e88A7b76BCDBF451780C6774FE32965Ee98"),
        b256!("0x73b6a400a151c2609fdfdb73dc282e8273c84943feb37662176e2b7ade2a70d9"),
    );

    /// The AERO / USDC CL pool (tick spacing 100), the funding leg's USDC to AERO pool.
    pub const AERO_USDC_CL_POOL: PinnedContract = PinnedContract::new(
        "AERO/USDC CL pool",
        address!("0x422dF9aa896e883c9CDcBad309C0785b7364A1cF"),
        CL_POOL_CLONE_CODEHASH,
    );

    /// The USDC / `NVDAc` CL pool (tick spacing 10), the funding leg's USDC to `NVDAc` pool.
    pub const USDC_NVDAC_CL_POOL: PinnedContract = PinnedContract::new(
        "USDC/NVDAc CL pool",
        address!("0xF668e21993f0ACd7ab00BB1cFbAeD0df28A3C8EC"),
        CL_POOL_CLONE_CODEHASH,
    );

    /// Makina `yNVDAc` machine (an EIP-1967 beacon proxy; Appendix A.5).
    pub const YNVDAC_MACHINE: PinnedContract = PinnedContract::new(
        "Makina yNVDAc machine",
        address!("0x473aD980F67487C03A8cf2A50C2a501C488bF9a3"),
        b256!("0x688d084a1103f15f79a9890d794b0a89d61129d748d4b521a08dca89c5eea64e"),
    );

    /// Makina `yNVDAc` depositor (an EIP-1967 beacon proxy; Appendix A.5).
    pub const YNVDAC_DEPOSITOR: PinnedContract = PinnedContract::new(
        "Makina yNVDAc depositor",
        address!("0xC35dc5e4a2BeF3295E8C7d7b62Be12306000a3f8"),
        b256!("0xd3df712f74f7fee1d33e2164f8583a4aa63cef464fe36f85914b1cf9eb614f98"),
    );

    /// Makina `yNVDAc` redeemer (an EIP-1967 beacon proxy; Appendix A.5).
    pub const YNVDAC_REDEEMER: PinnedContract = PinnedContract::new(
        "Makina yNVDAc redeemer",
        address!("0x4026E6fBaB698F338046ef86007aE5936aDDa1a7"),
        b256!("0x868e3b92571002be2020dc8dcfcb28e4d349a9d8d8d3ccf394eb41b933012017"),
    );

    /// Makina `yNVDAc` share token (Appendix A.5).
    pub const YNVDAC_SHARE: PinnedContract = PinnedContract::new(
        "Makina yNVDAc share token",
        address!("0xB862067aa005bE1530cB0CEDFdF33658f9Bb1E01"),
        b256!("0x51dd6eef9060913ff6fa9987cdab7bdf1c2ffb4ffd0b1262524bc0bec8905c86"),
    );

    /// Runtime codehash of every EIP-1167 clone of the post-merger CL gauge implementation
    /// (Appendix A.2).
    pub const CL_GAUGE_CLONE_CODEHASH: B256 =
        b256!("0xb03fb822ffeb7154c5d94f0206d76b417f4f97b2b0a744e07e289cfb5fd0c639");

    /// Runtime codehash of every EIP-1167 clone of the V2 volatile pool implementation.
    pub const V2_VOLATILE_POOL_CLONE_CODEHASH: B256 =
        b256!("0x7604f8b17690bd85de7be0b616a0c999322a6d44ae6f6786c314e5644c78a06a");

    /// The post-merger CL gauge implementation every CL gauge clones (Appendix A.1).
    pub const CL_GAUGE_IMPLEMENTATION: PinnedContract = PinnedContract::new(
        "CL gauge implementation",
        address!("0x89E91A960154b1ed6c093039a8F0725ab67D14E0"),
        b256!("0xfdb516e0cf5b1c3f42789c4d7607a16e16b0ae5e73894e21e52a29c93b1ecee3"),
    );

    /// The V2 volatile pool implementation every volatile V2 pool clones (Appendix A.1).
    pub const V2_VOLATILE_POOL_IMPLEMENTATION: PinnedContract = PinnedContract::new(
        "V2 volatile pool implementation",
        address!("0x0526cF035C1156b5C598b0d3c2445e38af2e8bDE"),
        b256!("0x15269fbb3aca4305485be2669a8394ec6a14c75181e1eb4c2d46c5b1ee2a7782"),
    );

    /// The `sAERO` vote escrow, an ERC-721 of stakes (Appendix A.1, `escrow`).
    pub const ESCROW: PinnedContract = PinnedContract::new(
        "sAERO escrow",
        address!("0xBF7977E1521e9a3032bf7243Ee4712f311f13915"),
        b256!("0x1474067e90b379bf030a4b67292648a6873bb2c5ce0ae1eb64b4e3b21b5be87e"),
    );

    /// The root Voter: allocations and claims (Appendix A.1, `voter`).
    pub const VOTER: PinnedContract = PinnedContract::new(
        "aero root Voter",
        address!("0x49d7d4f17Ec56Ef8fA04E464AF5D1A4942CC31e6"),
        b256!("0x8a5513b4047058fcc5d8b6ae28f46a1ba03d95e31855ab202fa5e4a9f2e01b1b"),
    );

    /// The `LeafVoter` on Base: per-gauge books, cooldown and emissions (Appendix A.1).
    pub const LEAF_VOTER: PinnedContract = PinnedContract::new(
        "aero LeafVoter",
        address!("0x382409fad8503FbCdbB27A4211551fa03e884078"),
        b256!("0x363145d181429cc6f7b7c55a7b332fedb5a06b44da5371acee8a94d34d140f35"),
    );

    /// The `FactoryRegistry`: pool to gauge to rewards manager (Appendix A.1).
    pub const FACTORY_REGISTRY: PinnedContract = PinnedContract::new(
        "aero FactoryRegistry",
        address!("0x7b2A2c12dC5Ea2a31455952a05031C3E4BB28F3E"),
        b256!("0xcd0b88f96b36edf4d58c6b41119653e25d12bf52d1ea1cd7f636eab29cdb0bd1"),
    );

    /// The CL position manager, an ERC-721 of positions (Appendix A.1, `nfpm`).
    pub const NFPM: PinnedContract = PinnedContract::new(
        "aero CL position manager",
        address!("0x4857DB576eE0e45F10525eC59527BfD10beeC60b"),
        b256!("0xb2d0d8278354542651e2db288b71292635d9fd7bd28784f736373da801974599"),
    );

    /// The CL gauge factory: each gauge's early-claim penalty (`minStakeBlocks`) (Appendix A.1).
    pub const CL_GAUGE_FACTORY: PinnedContract = PinnedContract::new(
        "aero CL gauge factory",
        address!("0xf437f62053ACB121665b8fDBfeA8F214FB8E589d"),
        b256!("0x321cba18f09e874bd9558a2d7fccf8ae041bdb48dd152f200abe0e71a781fe07"),
    );

    /// USDT (the bridged token's proxy code).
    pub const USDT: PinnedContract = PinnedContract::new(
        "USDT",
        address!("0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2"),
        b256!("0x478746a8e4b17181c4efbeb2069d86f22ec395788099ed65c9442ca44df265bc"),
    );

    /// `METAc`, a B20 tokenized stock and `yMETAc`'s accounting token (Appendix A.5).
    pub const METAC: PinnedContract = PinnedContract::new(
        "METAc",
        address!("0xb2000000000000000000008bC8786B856E61707C"),
        B20_CODEHASH,
    );

    /// `SPCXc`, a B20 tokenized stock with a low-vote USDC pool gauge.
    pub const SPCXC: PinnedContract = PinnedContract::new(
        "SPCXc",
        address!("0xb2000000000000000000007b9fcbd005511aCBd5"),
        B20_CODEHASH,
    );

    /// The WETH / USDC CL pool (tick spacing 50): WETH fees reach voters as native ETH.
    pub const WETH_USDC_CL_POOL: PinnedContract = PinnedContract::new(
        "WETH/USDC CL pool",
        address!("0x4A7af46bC8aBc00048c6c7920a1488DAF568366c"),
        CL_POOL_CLONE_CODEHASH,
    );

    /// The USDC / USDT CL pool (tick spacing 1): the DS-3 pool and example 02's fixture pool.
    pub const USDC_USDT_CL_POOL: PinnedContract = PinnedContract::new(
        "USDC/USDT CL pool",
        address!("0xD448990883e3Bf9cDD8ebCA368A3ECF9D629aAf7"),
        CL_POOL_CLONE_CODEHASH,
    );

    /// The USDC / `METAc` CL pool (tick spacing 10), the lowest-vote stock-pool gauge at the pin.
    pub const USDC_METAC_CL_POOL: PinnedContract = PinnedContract::new(
        "USDC/METAc CL pool",
        address!("0xd072410fa13D242e1d53721Bcf7AF02e3455DC96"),
        CL_POOL_CLONE_CODEHASH,
    );

    /// The USDC / `SPCXc` CL pool (tick spacing 10), a low-vote stock-pool gauge at the pin.
    pub const USDC_SPCXC_CL_POOL: PinnedContract = PinnedContract::new(
        "USDC/SPCXc CL pool",
        address!("0x880dB7Dda4407D99508574E680d067D1164B3cFE"),
        CL_POOL_CLONE_CODEHASH,
    );

    /// The AERO / USDC volatile V2 pool, the Metarouter `V2_SWAP_EXACT_IN` (`0x08`) proof pool.
    pub const AERO_USDC_V2_POOL: PinnedContract = PinnedContract::new(
        "AERO/USDC V2 volatile pool",
        address!("0xF634058dC94e6BF8e828E27621320C423bC8B18E"),
        V2_VOLATILE_POOL_CLONE_CODEHASH,
    );

    /// A row of design Appendix A.7 (revision 5 / 5.1 / 5.2): one example-04 allocation pool.
    ///
    /// When `implementation` is `Some(pin)`, the pool is published by name (`aero.pool.<object>`)
    /// and task 10.3 checks live that it is an EIP-1167 clone of `pin`; a `None` row is marked
    /// *raw address* under the A.7 fallback and is TWAP-checked only.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AppendixA7Pool {
        /// Object slug in `aero.pool.<object>` when published by name, or `None` for raw address.
        pub object: Option<&'static str>,
        /// Pinned pool contract (address + expected clone codehash).
        pub contract: PinnedContract,
        /// Implementation contract this named pool clones (`CL_POOL_IMPLEMENTATION` unless fallback).
        pub implementation: Option<PinnedContract>,
    }

    /// All eleven allocation pools of design Appendix A.7 (example 04, revision 5 / 5.1 / 5.2).
    pub const APPENDIX_A7_POOLS: [AppendixA7Pool; 11] = [
        AppendixA7Pool {
            object: Some("usdc_nvdac"),
            contract: USDC_NVDAC_CL_POOL,
            implementation: Some(CL_POOL_IMPLEMENTATION),
        },
        AppendixA7Pool {
            object: Some("usdc_spcxc"),
            contract: USDC_SPCXC_CL_POOL,
            implementation: Some(CL_POOL_IMPLEMENTATION),
        },
        AppendixA7Pool {
            object: Some("usdc_metac"),
            contract: USDC_METAC_CL_POOL,
            implementation: Some(CL_POOL_IMPLEMENTATION),
        },
        AppendixA7Pool {
            object: Some("usdc_googlc"),
            contract: PinnedContract::new(
                "USDC/GOOGLc CL pool",
                address!("0x16c70F04C3080a127486Cdf5a4C33c066bBF47C3"),
                CL_POOL_CLONE_CODEHASH,
            ),
            implementation: Some(CL_POOL_IMPLEMENTATION),
        },
        AppendixA7Pool {
            object: Some("usdc_sndkc"),
            contract: PinnedContract::new(
                "USDC/SNDKc CL pool",
                address!("0x2836e062a3fe75943a7F4A552E2365b98E414E75"),
                CL_POOL_CLONE_CODEHASH,
            ),
            implementation: Some(CL_POOL_IMPLEMENTATION),
        },
        AppendixA7Pool {
            object: Some("usdc_antc"),
            contract: PinnedContract::new(
                "USDC/ANTc CL pool",
                address!("0x599C4225FE90214795a0be228D20d7680f8CED15"),
                CL_POOL_CLONE_CODEHASH,
            ),
            implementation: Some(CL_POOL_IMPLEMENTATION),
        },
        AppendixA7Pool {
            object: Some("usdc_usdt"),
            contract: USDC_USDT_CL_POOL,
            implementation: Some(CL_POOL_IMPLEMENTATION),
        },
        AppendixA7Pool {
            object: Some("aero_usdc"),
            contract: AERO_USDC_CL_POOL,
            implementation: Some(CL_POOL_IMPLEMENTATION),
        },
        AppendixA7Pool {
            object: Some("aero_cbbtc"),
            contract: PinnedContract::new(
                "AERO/cbBTC CL pool",
                address!("0xe6A7317DF4A9a7540663B99A07d1e019CAa8Afa4"),
                CL_POOL_CLONE_CODEHASH,
            ),
            implementation: Some(CL_POOL_IMPLEMENTATION),
        },
        AppendixA7Pool {
            object: Some("usdc_muc"),
            contract: PinnedContract::new(
                "USDC/MUc CL pool",
                address!("0x41e21950362B1014bC629252ecFFF8fcA5F1646C"),
                CL_POOL_CLONE_CODEHASH,
            ),
            implementation: Some(CL_POOL_IMPLEMENTATION),
        },
        AppendixA7Pool {
            object: Some("cbeth_cbbtc"),
            contract: PinnedContract::new(
                "cbETH/cbBTC CL pool",
                address!("0x5e3C5083F27654FaC92126CB3fBD8773306cD90D"),
                CL_POOL_CLONE_CODEHASH,
            ),
            implementation: Some(CL_POOL_IMPLEMENTATION),
        },
    ];

    /// The USDC / USDT pool's CL gauge (the DS-3 and example 02 gauge).
    pub const USDC_USDT_CL_GAUGE: PinnedContract = PinnedContract::new(
        "USDC/USDT CL gauge",
        address!("0x12a984598a52F7c7890e1FAB8E360eE2b432e918"),
        CL_GAUGE_CLONE_CODEHASH,
    );

    /// The USDC / `NVDAc` pool's CL gauge.
    pub const USDC_NVDAC_CL_GAUGE: PinnedContract = PinnedContract::new(
        "USDC/NVDAc CL gauge",
        address!("0x230ec639aE09B4CDEA38b5665910E3B10f1B8eb8"),
        CL_GAUGE_CLONE_CODEHASH,
    );

    /// The WETH / USDC pool's CL gauge.
    pub const WETH_USDC_CL_GAUGE: PinnedContract = PinnedContract::new(
        "WETH/USDC CL gauge",
        address!("0x46a9dCa72D78366571bE583aa69C1DC16E6889fB"),
        CL_GAUGE_CLONE_CODEHASH,
    );

    /// The USDC / `METAc` pool's CL gauge.
    pub const USDC_METAC_CL_GAUGE: PinnedContract = PinnedContract::new(
        "USDC/METAc CL gauge",
        address!("0x45eca41693d06c50784b9564457b7741f2914BD3"),
        CL_GAUGE_CLONE_CODEHASH,
    );

    /// The USDC / `SPCXc` pool's CL gauge.
    pub const USDC_SPCXC_CL_GAUGE: PinnedContract = PinnedContract::new(
        "USDC/SPCXc CL gauge",
        address!("0x0CcF7cb21169934F4686cb895518Aa179bfCEa53"),
        CL_GAUGE_CLONE_CODEHASH,
    );

    /// The OP-stack `GasPriceOracle` predeploy (its proxy's code), whose `getL1FeeUpperBound`
    /// sizes the L1 data fee of the DS-4 harvest path (design §5.4.2 `l1_fee`).
    pub const GAS_PRICE_ORACLE: PinnedContract = PinnedContract::new(
        "GasPriceOracle predeploy",
        address!("0x420000000000000000000000000000000000000F"),
        b256!("0x1f958654ab06a152993e7a0ae7b6dbb0d4b19265cc9337b8789fe1353bd9dc35"),
    );

    /// The registry of approved relay factories (design §9.4, "Relays compound a deposited
    /// stake").
    pub const RELAY_FACTORY_REGISTRY: PinnedContract = PinnedContract::new(
        "relay factory registry",
        address!("0x0dfBE7b949EAE4b826E33146F1df4C0c60c78f99"),
        b256!("0x1673e8cfe394279c903a910e2f49639a6b86a24ee0388395d71b1717666321bb"),
    );

    /// The approved relay factory that created [`RELAY`].
    pub const RELAY_FACTORY: PinnedContract = PinnedContract::new(
        "relay factory",
        address!("0xA5283582951ae0cF72bE4BEA54dA63D199264B78"),
        b256!("0xa68a6c1ea7519109880de2480bd614d144f8e1a86fdceb2bf2f2dc6f3be7b8b0"),
    );

    /// The Autopilot `sAERO` Maxi relay (an EIP-1167 clone), the relay proof's relay: it takes a
    /// whole unallocated stake into its own permanent stake.
    pub const RELAY: PinnedContract = PinnedContract::new(
        "Autopilot sAERO Maxi relay",
        address!("0xf588F86577C472D83E5F84403951AA0B92fc1Dd6"),
        b256!("0xec000e641cb6965687ba27e68c9a86ad2b87816cd81b19eed35d6e0ffd625038"),
    );

    /// The escrow's payments module (the relay's `vpm()`), which moves a deposited stake's
    /// amount into the relay's stake (`depositIntoNFT`).
    pub const RELAY_PAYMENTS_MODULE: PinnedContract = PinnedContract::new(
        "sAERO payments module",
        address!("0xBe8e5149Dc0fE28d124dE4222b7Fb332De99AA79"),
        b256!("0xc966dfb7d50bafa2781f0c55e9aab4a15b003b0d5a8913acdf674b436e1eaf6e"),
    );

    /// Every contract row of this module, in declaration order; a unit test holds it to the
    /// rows declared above, so no row escapes the table's checks.
    pub const ALL: [&PinnedContract; 39] = [
        &CL_POOL_IMPLEMENTATION,
        &WETH9,
        &USDC,
        &AERO,
        &NVDAC,
        &SWAP_ROUTER02,
        &METAROUTER,
        &AERO_USDC_CL_POOL,
        &USDC_NVDAC_CL_POOL,
        &YNVDAC_MACHINE,
        &YNVDAC_DEPOSITOR,
        &YNVDAC_REDEEMER,
        &YNVDAC_SHARE,
        &CL_GAUGE_IMPLEMENTATION,
        &V2_VOLATILE_POOL_IMPLEMENTATION,
        &ESCROW,
        &VOTER,
        &LEAF_VOTER,
        &FACTORY_REGISTRY,
        &NFPM,
        &CL_GAUGE_FACTORY,
        &USDT,
        &METAC,
        &SPCXC,
        &WETH_USDC_CL_POOL,
        &USDC_USDT_CL_POOL,
        &USDC_METAC_CL_POOL,
        &USDC_SPCXC_CL_POOL,
        &AERO_USDC_V2_POOL,
        &USDC_USDT_CL_GAUGE,
        &USDC_NVDAC_CL_GAUGE,
        &WETH_USDC_CL_GAUGE,
        &USDC_METAC_CL_GAUGE,
        &USDC_SPCXC_CL_GAUGE,
        &GAS_PRICE_ORACLE,
        &RELAY_FACTORY_REGISTRY,
        &RELAY_FACTORY,
        &RELAY,
        &RELAY_PAYMENTS_MODULE,
    ];
}

/// What the fact proofs measured on the pinned fork (tasks 10.2 to 10.4).
///
/// The engine PRs and the fixtures depend on these values. Each is re-measured by its proof,
/// which fails when the measurement leaves the recorded bound.
pub mod measured {
    use super::{PinnedContract, base};

    /// `sAERO`'s maximum term `MAXTIME`: four 365-day years (design §9.4), fixed by
    /// [`base::ESCROW`]'s codehash.
    pub const STAKE_MAX_TERM_SECS: u64 = 126_144_000;

    /// The largest week count `W*` that `createStake` accepts near the pin's time (task 10.3).
    ///
    /// It is `⌊(t mod 1 week + MAXTIME) / 1 week⌋` at the proof's inclusion time; `W* + 1`
    /// reverts with `StakingPeriodTooLong`. The DS-0 spike accepted the same count at block
    /// 64,250,565.
    pub const STAKE_MAX_WEEKS_AT_PIN: u64 = 209;

    /// The `LeafVoter`'s allocation cooldown: one gauge change per 47 h per stake (Appendix A.2).
    pub const ALLOCATION_COOLDOWN_SECS: u64 = 169_200;

    /// The `LeafVoter`'s gauge limit per allocation (Appendix A.2).
    pub const MAX_GAUGES: u64 = 20;

    /// Fee revenue per unit of trading volume that a fresh stake earned on one gauge.
    ///
    /// Task 10.2 defines the measure and task 10.3 takes it: the stake holding `stake_aero`
    /// AERO-wei of voting power on the gauge earned at least `yield_ppb_floor` parts per billion
    /// of the volume a trader key sent through the pool, both valued in USDC at the pool price.
    /// The PR-57 fixtures size their stakes and trader volume from these rows; the yield scales
    /// with the stake's share of the gauge's votes while that share is small.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct FeeYieldRow {
        /// The pool the trader swaps through.
        pub pool: &'static PinnedContract,
        /// The pool's gauge the stake votes for.
        pub gauge: &'static PinnedContract,
        /// The stake's allocation to the gauge, in AERO-wei.
        pub stake_aero: u128,
        /// The measured yield, rounded down, in parts per billion of volume.
        pub yield_ppb_floor: u64,
    }

    /// The allocation to each stock-pool gauge the fee yields were measured with: a quarter of
    /// the proof's stake, about 1,369 AERO, in AERO-wei.
    pub const FEE_YIELD_STAKE_AERO: u128 = 1_368_776_866_347_864_626_622;

    /// Fee yield on low-vote stock-pool gauges, and on the busier `NVDAc` gauge for contrast.
    ///
    /// At the pin a stake of about 1,369 AERO per gauge earns about 30 ppb on a low-vote gauge:
    /// one USDC of fees per about 33 million USDC of volume through its pool.
    pub const STOCK_FEE_YIELDS: [FeeYieldRow; 3] = [
        // Measured 32 ppb: 1,297 USDC units earned on 39,714 USDC of volume.
        FeeYieldRow {
            pool: &base::USDC_SPCXC_CL_POOL,
            gauge: &base::USDC_SPCXC_CL_GAUGE,
            stake_aero: FEE_YIELD_STAKE_AERO,
            yield_ppb_floor: 30,
        },
        // Measured 5 ppb: 202 USDC units on 39,679 USDC (a busier gauge).
        FeeYieldRow {
            pool: &base::USDC_NVDAC_CL_POOL,
            gauge: &base::USDC_NVDAC_CL_GAUGE,
            stake_aero: FEE_YIELD_STAKE_AERO,
            yield_ppb_floor: 4,
        },
        // Measured 32 ppb: 1,275 USDC units on 39,646 USDC.
        FeeYieldRow {
            pool: &base::USDC_METAC_CL_POOL,
            gauge: &base::USDC_METAC_CL_GAUGE,
            stake_aero: FEE_YIELD_STAKE_AERO,
            yield_ppb_floor: 30,
        },
    ];

    /// The DS-4 compounding fixture (example 02, PR-49) and what task 10.4 measured for it.
    ///
    /// It is a USDC / USDT position of `±half_width_ticks` around the pin's tick, staked in the
    /// pool's gauge, funded with `funding_wei` of ETH turned into USDC and half of that into
    /// USDT.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct ClCompoundFixture {
        /// The CL pool.
        pub pool: &'static PinnedContract,
        /// The pool's gauge.
        pub gauge: &'static PinnedContract,
        /// Half the position's width in ticks (tick spacing 1).
        pub half_width_ticks: i32,
        /// Ether swapped into the position's USDC.
        pub funding_wei: u128,
        /// Blocks a deposit must stay staked before its emissions can be claimed: a claim or a
        /// withdrawal earlier forfeits all of them (`penaltyRate` 100 %), and every restake
        /// starts the count again.
        pub min_stake_blocks: u64,
        /// Gas units of one EOA harvest (claim, swap, unstake, increase, restake and their
        /// approvals), an upper bound on what the proof's own harvest used.
        pub harvest_gas: u64,
        /// The pin block's base fee per gas.
        pub gas_price_wei: u128,
        /// The priority fee per gas the threshold's cost adds to the base fee (design §5.4.2,
        /// DD-28): Base's own suggestion at the pin, 0.001 gwei (`eth_feeHistory` at block
        /// 64,184,800 on `mainnet.base.org`: median reward `0xf4240`; `eth_maxPriorityFeePerGas`
        /// answers the same). base-anvil answers `eth_maxPriorityFeePerGas` with its own 1 gwei
        /// default instead, which would make the advance about 14 times longer than
        /// [`crate::MAX_ADVANCE_SECS`] allows, so example 02 sets this value as DD-28's priority
        /// override, and PR-46 and PR-49 cost the harvest with it.
        pub priority_fee_wei: u128,
        /// The L1 data fee of the harvest path's transactions, an upper bound: the sum of
        /// `GasPriceOracle.getL1FeeUpperBound` over them at the pin's L1 parameters.
        pub l1_fee_wei: u128,
        /// The position's emissions, at least this many AERO-wei per second.
        pub emission_rate_floor: u128,
        /// The position's share of the pool's staked liquidity, at least this many parts per
        /// million.
        pub staked_share_ppm_floor: u64,
        /// Seconds of one clock advance that take the position from "nothing due" to a due
        /// harvest under `threshold_optimal` (DD-08): the `ThresholdCrossed { max_secs }` bound
        /// of ADR-003 C5 (c). PR-49 may not advance further for this fixture.
        pub threshold_max_secs: u64,
    }

    /// Example 02's DS-4 fixture.
    pub const DS4_COMPOUND_FIXTURE: ClCompoundFixture = ClCompoundFixture {
        pool: &base::USDC_USDT_CL_POOL,
        gauge: &base::USDC_USDT_CL_GAUGE,
        half_width_ticks: 5,
        funding_wei: 2_000_000_000_000_000_000,
        min_stake_blocks: 70,
        // Measured 3,272,591 and 3,395,083 (3.31 M to 3.43 M before the review round); the bound
        // keeps 15 % of margin.
        harvest_gas: 4_000_000,
        gas_price_wei: 5_000_000,
        priority_fee_wei: 1_000_000,
        // Measured at most 56,572,946,782 wei over the path's 10 transactions.
        l1_fee_wei: 80_000_000_000,
        // Measured 10,591,429,613,637 AERO-wei per second (about 0.92 AERO a day).
        emission_rate_floor: 10_000_000_000_000,
        // Measured 50,967 ppm of the pool's staked liquidity.
        staked_share_ppm_floor: 50_000,
        // Measured 3,826,691 s (44.3 days) in each run: a harvest of 14.86 USDC (38.6 AERO) is
        // due on a 2,765 USDC position at a 0.0399 USDC cost (4.0 M gas at 6 Mwei plus 80 gwei
        // of L1 fee, design §5.4.2); the advance overshoots the estimated crossing by 5 % and a
        // minute, and a shorter rate window adds a few seconds.
        threshold_max_secs: 3_826_800,
    };
}

/// The Base fork RPC: `$HPM_BASE_FORK_URL`, else [`DEFAULT_BASE_FORK_URL`]. An empty variable
/// counts as unset.
///
/// # Errors
///
/// Returns [`ForkProofError::LaunchConfig`] when the variable is not valid UTF-8.
pub fn base_fork_url() -> Result<String, ForkProofError> {
    resolve_base_fork_url(&process_env)
}

/// The pinned base-anvil build directory, resolved as `verify.sh` does.
///
/// It is `$BASE_ANVIL_BIN_DIR`, else `${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/v1.5.1`;
/// an empty variable counts as unset. Qualify the build there with [`crate::AnvilNode::qualify`]
/// and run only the [`NodeExecutable`] it returns.
///
/// # Errors
///
/// Returns [`ForkProofError::LaunchConfig`] when none of the variables is set.
pub fn base_anvil_bin_dir() -> Result<PathBuf, ForkProofError> {
    resolve_base_anvil_bin_dir(&process_env)
}

fn resolve_base_fork_url(
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<String, ForkProofError> {
    non_empty_var(env, BASE_FORK_URL_ENV).map_or_else(
        || Ok(String::from(DEFAULT_BASE_FORK_URL)),
        |url| {
            url.into_string().map_err(|_| ForkProofError::LaunchConfig {
                reason: LaunchRefusal::ForkUrlNotUtf8,
            })
        },
    )
}

fn resolve_base_anvil_bin_dir(
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, ForkProofError> {
    match non_empty_var(env, BASE_ANVIL_BIN_DIR_ENV) {
        Some(dir) => Ok(PathBuf::from(dir)),
        None => Ok(var_or_under_home(
            env,
            BASE_ANVIL_HOME_ENV,
            BASE_ANVIL_HOME_DEFAULT,
            LaunchRefusal::NoBuildDir,
        )?
        .join(BASE_ANVIL_BUILD.release)),
    }
}

fn resolve_fork_cache_dir(
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, ForkProofError> {
    var_or_under_home(
        env,
        FORK_CACHE_DIR_ENV,
        FORK_CACHE_DIR_DEFAULT,
        LaunchRefusal::NoCacheDir,
    )
}

/// `$key`, else `$HOME/<under_home>`.
fn var_or_under_home(
    env: &impl Fn(&str) -> Option<OsString>,
    key: &str,
    under_home: &str,
    unset: LaunchRefusal,
) -> Result<PathBuf, ForkProofError> {
    non_empty_var(env, key)
        .map(PathBuf::from)
        .or_else(|| non_empty_var(env, "HOME").map(|home| PathBuf::from(home).join(under_home)))
        .ok_or(ForkProofError::LaunchConfig { reason: unset })
}

/// The harness's environment lookup.
fn process_env(key: &str) -> Option<OsString> {
    std::env::var_os(key)
}

/// `key`'s value from `env`, with an empty value counted as unset (shell `${key:-…}`).
fn non_empty_var(env: &impl Fn(&str) -> Option<OsString>, key: &str) -> Option<OsString> {
    env(key).filter(|value| !value.is_empty())
}

/// Why the harness refused to run a node binary (design §11.1).
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of the checks a pinned build must pass before it runs"
)]
pub enum BinaryRefusal {
    /// The binary cannot be opened or executed.
    Unusable {
        /// Why the operating system refused it.
        kind: io::ErrorKind,
    },
    /// The pin has no `anvil` digest for this platform.
    UnpinnedPlatform {
        /// `std::env::consts::OS`.
        os: &'static str,
        /// `std::env::consts::ARCH`.
        arch: &'static str,
    },
    /// The binary could not be copied into, or run from, a private read-only run directory
    /// under `TMPDIR` (which must allow exec), or the copy's path no longer names the checked
    /// file.
    Staging {
        /// Why the operating system refused it.
        kind: io::ErrorKind,
    },
    /// The user's private staging root under `TMPDIR` is not a directory of this user with mode
    /// 0700, so others could reach the checked copy; it is refused, never repaired.
    UnsafeStagingRoot {
        /// The staging root, `$TMPDIR/hpm-fork-proofs-<uid>`.
        root: PathBuf,
        /// What is wrong with it.
        problem: RootProblem,
    },
    /// The binary's SHA-256 differs from the pinned digest for this platform.
    Checksum {
        /// The pinned digest.
        expected: B256,
        /// The binary's digest.
        found: B256,
    },
    /// `anvil --version` failed or printed no version and commit.
    NoVersionReport,
    /// The binary reports another build than the pin.
    Build {
        /// The pinned build.
        expected: &'static NodeBuildPin,
        /// The version the binary reports.
        version: String,
        /// The commit the binary reports.
        commit: String,
    },
}

impl fmt::Display for BinaryRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unusable { kind } => write!(f, "cannot be opened or executed ({kind})"),
            Self::UnpinnedPlatform { os, arch } => write!(
                f,
                "has no pinned digest for {os}-{arch}; scripts/base-anvil/install.sh supports linux and macos on x86_64 and aarch64"
            ),
            Self::Staging { kind } => write!(
                f,
                "cannot be copied into or run from a private read-only run directory under TMPDIR ({kind}); TMPDIR must be writable and allow exec"
            ),
            Self::UnsafeStagingRoot { root, problem } => write!(
                f,
                "cannot be staged: the private staging root {} {problem}; remove it while no fork proof runs",
                root.display()
            ),
            Self::Checksum { expected, found } => write!(
                f,
                "SHA-256 {found} differs from the pinned {expected}; reinstall with scripts/base-anvil/install.sh"
            ),
            Self::NoVersionReport => {
                f.write_str("`anvil --version` failed or printed no version and commit")
            }
            Self::Build {
                expected,
                version,
                commit,
            } => write!(
                f,
                "reports build {version} ({commit}), not the pinned {} ({})",
                expected.version, expected.commit
            ),
        }
    }
}

/// What is wrong with a private staging root ([`BinaryRefusal::UnsafeStagingRoot`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of the checks a private staging root must pass"
)]
pub enum RootProblem {
    /// It is a symlink or another non-directory.
    NotADirectory,
    /// Another user owns it.
    Owner {
        /// Its owner.
        uid: u32,
    },
    /// Its mode is not exactly 0700.
    Mode {
        /// Its permission bits.
        mode: u32,
    },
}

impl fmt::Display for RootProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotADirectory => f.write_str("is not a directory (a symlink?)"),
            Self::Owner { uid } => write!(f, "is owned by uid {uid}, not this user"),
            Self::Mode { mode } => write!(f, "has mode {mode:#o}, not 0700"),
        }
    }
}

/// A node executable the harness runs, and keeps alive while the node runs.
///
/// For the pinned build it is a private copy ([`crate::AnvilNode::qualify`]). The installed binary
/// is copied into a fresh run directory (`hpm-anvil-<pid>-<random>`) inside the user's private
/// staging root (`$TMPDIR/hpm-fork-proofs-<uid>`, mode 0700, checked on every qualification).
/// The copy and its directory are made read-only, the copy is opened once, and that open file is
/// hashed and version-checked; the node runs from the same open file (on Linux through
/// `/proc/<pid>/fd/<n>`, elsewhere from the copy's path after its identity and digest are checked
/// again right before the spawn). Dropping the executable removes the copy; a copy left by a
/// process that was killed first is removed by the next qualification of the same user. For stock
/// `anvil` it is the configured program, unchecked.
#[derive(Debug)]
pub struct NodeExecutable {
    path: PathBuf,
    staged: Option<StagedCopy>,
}

impl NodeExecutable {
    /// The configured stock program (a bare `anvil` resolves through `PATH`).
    pub(crate) const fn unchecked(path: PathBuf) -> Self {
        Self { path, staged: None }
    }

    /// The program's path: the checked copy for a pinned build (diagnostics; a checked copy runs
    /// from the open file that was hashed, see [`Self::command`]).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether this is a checked private copy of a pinned build.
    #[must_use]
    pub const fn is_checked_copy(&self) -> bool {
        self.staged.is_some()
    }

    /// A command that runs this executable, for `--version` and for the node alike.
    ///
    /// A checked copy runs from the open file that was hashed: on Linux the command executes
    /// `/proc/<pid>/fd/<n>` (with `argv[0]` set to `anvil`), so renaming another file onto the
    /// copy's path changes nothing; where that path is unavailable, the copy's path must still
    /// name the hashed file and hash to the pinned digest, checked right before the spawn. It
    /// starts from an empty environment that keeps only [`CHECKED_COPY_ENV`], so nothing else
    /// this process inherited (the dynamic loader's `LD_PRELOAD` or `LD_LIBRARY_PATH`, a
    /// `FOUNDRY_*` setting) reaches the checked bytes. Stock `anvil` runs from its configured
    /// path and inherits the whole environment, as it always did.
    ///
    /// # Errors
    ///
    /// Returns [`BinaryRefusal::Checksum`] or [`BinaryRefusal::Staging`] when the copy's path no
    /// longer names the hashed file with the pinned digest (only where the open file cannot be
    /// executed directly).
    pub fn command(&self) -> Result<Command, BinaryRefusal> {
        let Some(staged) = &self.staged else {
            return Ok(Command::new(&self.path));
        };
        let mut command = if let Some(descriptor) = staged.descriptor_path() {
            let mut command = Command::new(descriptor);
            command.arg0(ANVIL_EXECUTABLE);
            command
        } else {
            staged.reverify(&self.path)?;
            Command::new(&self.path)
        };
        command.env_clear();
        for key in CHECKED_COPY_ENV {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        Ok(command)
    }

    /// The SHA-256 of the checked copy, read through the open file the node runs from.
    fn staged_digest(&self) -> Result<B256, BinaryRefusal> {
        let staged = self.staged.as_ref().ok_or(BinaryRefusal::Staging {
            kind: io::ErrorKind::NotFound,
        })?;
        let exe = staged.exe.as_ref().ok_or(BinaryRefusal::Staging {
            kind: io::ErrorKind::NotFound,
        })?;
        sha256_reader(exe).map_err(|e| BinaryRefusal::Unusable { kind: e.kind() })
    }
}

/// The environment a checked copy keeps: `HOME` (Foundry's default cache directory), `TMPDIR`,
/// `RUST_LOG`, and what reaching the fork upstream may need (proxies and extra CA roots).
pub const CHECKED_COPY_ENV: [&str; 13] = [
    "HOME",
    "TMPDIR",
    "RUST_LOG",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// The private run directory of a checked copy, inside the user's private staging root.
///
/// It holds the copy (`anvil`) and a lock file (`lock`) that this process holds locked (`flock`)
/// for as long as the copy exists; the kernel releases the lock when the process dies, however it
/// dies, so a later qualification can tell a copy that was left behind from one still in use.
/// The directory is read-only while the copy exists. Dropping it removes the copy, the lock file
/// and the then empty directory, one entry at a time.
#[derive(Debug)]
struct StagedCopy {
    dir: PathBuf,
    /// The locked lock file, held until the copy is removed.
    lock: Option<File>,
    /// The copy, opened read-only once it was written: hashed through this file, and run from it.
    exe: Option<File>,
    /// The digest the copy was checked against, once it matched.
    digest: Option<B256>,
}

impl StagedCopy {
    /// The path through which the open copy itself is executed, where the platform has one: on
    /// Linux `/proc/<pid>/fd/<n>`, if it resolves to the very file that was hashed.
    fn descriptor_path(&self) -> Option<PathBuf> {
        self.exe.as_ref().and_then(descriptor_path)
    }

    /// Where the open copy cannot be executed directly: checks right before the spawn that the
    /// copy's path still names the file that was hashed, owned by this user and read-only, and
    /// that it still hashes to the pinned digest.
    fn reverify(&self, path: &Path) -> Result<(), BinaryRefusal> {
        let staging = |e: io::Error| BinaryRefusal::Staging { kind: e.kind() };
        let (Some(exe), Some(expected)) = (self.exe.as_ref(), self.digest) else {
            return Err(BinaryRefusal::Staging {
                kind: io::ErrorKind::NotFound,
            });
        };
        let held = exe.metadata().map_err(staging)?;
        let named = std::fs::symlink_metadata(path).map_err(staging)?;
        let same_file = named.file_type().is_file()
            && named.dev() == held.dev()
            && named.ino() == held.ino()
            && named.uid() == held.uid()
            && named.mode() & 0o7777 == READ_ONLY_EXECUTABLE;
        if !same_file {
            return Err(BinaryRefusal::Staging {
                kind: io::ErrorKind::PermissionDenied,
            });
        }
        let found = sha256_file(path)?;
        if found == expected {
            Ok(())
        } else {
            Err(BinaryRefusal::Checksum { expected, found })
        }
    }
}

/// `/proc/<pid>/fd/<n>` for `exe` on Linux, if it resolves to the same file as `exe`.
#[cfg(target_os = "linux")]
fn descriptor_path(exe: &File) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    let path = PathBuf::from(format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        exe.as_raw_fd()
    ));
    let (via, held) = (std::fs::metadata(&path).ok()?, exe.metadata().ok()?);
    (via.dev() == held.dev() && via.ino() == held.ino()).then_some(path)
}

/// No descriptor path outside Linux: the copy runs from its path, checked right before the spawn.
#[cfg(not(target_os = "linux"))]
fn descriptor_path(_exe: &File) -> Option<PathBuf> {
    None
}

impl Drop for StagedCopy {
    fn drop(&mut self) {
        // Close the copy first, then remove it and the lock file while the lock is still held.
        self.exe = None;
        if let Err(e) = remove_run_dir_entries(&self.dir) {
            tracing::warn!(dir = %self.dir.display(), error = %e, "cannot remove the node's checked copy");
        }
        self.lock = None;
        if let Err(e) = std::fs::remove_dir(&self.dir) {
            tracing::warn!(dir = %self.dir.display(), error = %e, "cannot remove the node's run directory");
        }
    }
}

/// Reopens a run directory for writing and removes the two entries a qualification puts in it
/// (the copy, then the lock file), each on its own: anything else in it stays, and so does the
/// directory then.
fn remove_run_dir_entries(dir: &Path) -> io::Result<()> {
    std::fs::set_permissions(dir, Permissions::from_mode(0o700))?;
    for entry in [ANVIL_EXECUTABLE, LOCK_FILE] {
        match std::fs::remove_file(dir.join(entry)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            Ok(()) | Err(_) => {}
        }
    }
    Ok(())
}

/// Owner read and execute, nothing else: the copy and its directory while the node runs.
const READ_ONLY_EXECUTABLE: u32 = 0o500;

/// Times a run is retried while the freshly written copy is still open for writing in a
/// concurrently forked child (`ETXTBSY`).
const BUSY_RETRIES: u32 = 50;

/// Qualifies the build in `bin_dir` against `pin` on this platform; see [`stage_and_qualify`].
pub(crate) fn qualify_build(
    bin_dir: &Path,
    pin: &'static NodeBuildPin,
) -> Result<NodeExecutable, BinaryRefusal> {
    let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
    let expected = pin
        .digest_for_platform(os, arch)
        .ok_or(BinaryRefusal::UnpinnedPlatform { os, arch })?;
    stage_and_qualify(bin_dir, pin, expected)
}

/// Copies `<bin_dir>/anvil` into a private read-only run directory, checks the copy's SHA-256
/// against `expected` and only then runs the copy as `--version` against `pin`. The returned
/// executable is that copy, and it runs from the very file that was hashed, so the bytes checked
/// are the bytes that run; a binary swapped into `bin_dir` afterwards is never run, and one
/// swapped in while the copy is taken fails the checksum.
pub(crate) fn stage_and_qualify(
    bin_dir: &Path,
    pin: &'static NodeBuildPin,
    expected: B256,
) -> Result<NodeExecutable, BinaryRefusal> {
    let mut executable = stage(&bin_dir.join(ANVIL_EXECUTABLE))?;
    let found = executable.staged_digest()?;
    if found != expected {
        return Err(BinaryRefusal::Checksum { expected, found });
    }
    if let Some(staged) = executable.staged.as_mut() {
        staged.digest = Some(found);
    }
    check_build(&version_report(&executable)?, pin)?;
    Ok(executable)
}

/// The name of the user's private staging root under `TMPDIR`: `hpm-fork-proofs-<uid>`.
const STAGING_ROOT_PREFIX: &str = "hpm-fork-proofs-";

/// The name of a checked copy's run directory is `hpm-anvil-<pid>-<random>` (the pid is for
/// people; the sweep goes by the lock file).
const RUN_DIR_PREFIX: &str = "hpm-anvil-";

/// The lock file of a run directory, locked for as long as its copy exists.
const LOCK_FILE: &str = "lock";

/// The lock file's name until it is locked: a sweep only ever opens [`LOCK_FILE`], so it never
/// sees a lock file that is not locked yet.
const LOCK_FILE_UNLOCKED: &str = "lock.new";

/// Copies `source` into a fresh run directory inside the private staging root under the system
/// temporary directory (`TMPDIR`); see [`stage_in`].
fn stage(source: &Path) -> Result<NodeExecutable, BinaryRefusal> {
    stage_in(&std::env::temp_dir(), source)
}

/// Copies `source` into a fresh run directory inside the private staging root under `tmpdir`
/// ([`private_root`]), and makes the copy and the directory read-only. It first removes the copies
/// that killed processes of this user left in that root ([`sweep_left_run_dirs`]).
fn stage_in(tmpdir: &Path, source: &Path) -> Result<NodeExecutable, BinaryRefusal> {
    let staging = |e: io::Error| BinaryRefusal::Staging { kind: e.kind() };
    let mut from = File::open(source).map_err(|e| BinaryRefusal::Unusable { kind: e.kind() })?;
    let root = private_root(tmpdir)?;
    sweep_left_run_dirs(&root);
    let dir = tempfile::Builder::new()
        .prefix(&format!("{RUN_DIR_PREFIX}{}-", std::process::id()))
        .tempdir_in(&root)
        .map_err(staging)?
        .keep();
    // From here on, dropping the staged copy removes the run directory.
    let mut staged = StagedCopy {
        dir,
        lock: None,
        exe: None,
        digest: None,
    };
    std::fs::set_permissions(&staged.dir, Permissions::from_mode(0o700)).map_err(staging)?;
    staged.lock = Some(lock_run_dir(&staged.dir).map_err(staging)?);
    let path = staged.dir.join(ANVIL_EXECUTABLE);
    {
        let mut to = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&path)
            .map_err(staging)?;
        io::copy(&mut from, &mut to).map_err(staging)?;
        to.sync_all().map_err(staging)?;
    }
    std::fs::set_permissions(&path, Permissions::from_mode(READ_ONLY_EXECUTABLE))
        .map_err(staging)?;
    staged.exe = Some(File::open(&path).map_err(staging)?);
    std::fs::set_permissions(&staged.dir, Permissions::from_mode(READ_ONLY_EXECUTABLE))
        .map_err(staging)?;
    Ok(NodeExecutable {
        path,
        staged: Some(staged),
    })
}

/// Creates the run directory's lock file under a name no sweep opens, locks it, and only then
/// gives it the name a sweep opens ([`LOCK_FILE`]). The lock is held until the file is dropped.
fn lock_run_dir(dir: &Path) -> io::Result<File> {
    let unlocked = dir.join(LOCK_FILE_UNLOCKED);
    let lock = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&unlocked)?;
    lock.try_lock().map_err(io::Error::from)?;
    std::fs::rename(&unlocked, dir.join(LOCK_FILE))?;
    Ok(lock)
}

/// This user's id: the owner of a file this process creates.
fn current_uid(tmpdir: &Path) -> io::Result<u32> {
    Ok(tempfile::tempfile_in(tmpdir)?.metadata()?.uid())
}

/// The user's private staging root, `<tmpdir>/hpm-fork-proofs-<uid>`, created with mode 0700 if
/// it does not exist. It must be a real directory (not a symlink), owned by this user, with mode
/// exactly 0700, so no other user can list, replace or add anything inside it; otherwise it is
/// refused, never repaired.
fn private_root(tmpdir: &Path) -> Result<PathBuf, BinaryRefusal> {
    let staging = |e: io::Error| BinaryRefusal::Staging { kind: e.kind() };
    let uid = current_uid(tmpdir).map_err(staging)?;
    let root = tmpdir.join(format!("{STAGING_ROOT_PREFIX}{uid}"));
    match std::fs::DirBuilder::new().mode(0o700).create(&root) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(staging(e)),
    }
    let meta = std::fs::symlink_metadata(&root).map_err(staging)?;
    let problem = if !meta.file_type().is_dir() {
        Some(RootProblem::NotADirectory)
    } else if meta.uid() != uid {
        Some(RootProblem::Owner { uid: meta.uid() })
    } else if meta.mode() & 0o7777 != 0o700 {
        Some(RootProblem::Mode {
            mode: meta.mode() & 0o7777,
        })
    } else {
        None
    };
    match problem {
        None => Ok(root),
        Some(problem) => Err(BinaryRefusal::UnsafeStagingRoot { root, problem }),
    }
}

/// Removes the checked copies that processes of this user left in the private staging `root`
/// when they were killed before they could drop their copy (a nextest timeout, Ctrl-C, the OOM
/// killer).
///
/// Only a real `hpm-anvil-*` directory whose lock file ([`LOCK_FILE`]) can be locked is a left
/// copy: its process held that lock for as long as the copy existed, and the kernel released it
/// when the process died. From such a directory the sweep removes the copy and the lock file, each
/// on its own, and then the directory if that left it empty; anything else in it, and the
/// directory with it, stays. Nothing outside `root` is ever touched. Errors are ignored: another
/// qualification may sweep the same directory at the same time.
fn sweep_left_run_dirs(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(RUN_DIR_PREFIX))
        {
            continue;
        }
        let dir = entry.path();
        let lock_path = dir.join(LOCK_FILE);
        let regular = |path: &Path, dir: bool| {
            std::fs::symlink_metadata(path).is_ok_and(|meta| {
                if dir {
                    meta.file_type().is_dir()
                } else {
                    meta.file_type().is_file()
                }
            })
        };
        if !regular(&dir, true) || !regular(&lock_path, false) {
            continue;
        }
        let Ok(lock) = File::open(&lock_path) else {
            continue;
        };
        // Locked: its process still holds the copy (or another sweep is removing it).
        if lock.try_lock().is_err() {
            continue;
        }
        let removed = remove_run_dir_entries(&dir);
        drop(lock);
        match removed.and_then(|()| std::fs::remove_dir(&dir)) {
            Ok(()) => tracing::info!(
                dir = %dir.display(),
                "removed a checked anvil copy left by a process that no longer runs"
            ),
            Err(e) => {
                tracing::debug!(dir = %dir.display(), error = %e, "left run directory not removed");
            }
        }
    }
}

/// The SHA-256 of the file at `path`, computed in this process. No program on `PATH` is asked
/// for it, so nothing outside this crate can vouch for the bytes.
fn sha256_file(path: &Path) -> Result<B256, BinaryRefusal> {
    let unusable = |e: io::Error| BinaryRefusal::Unusable { kind: e.kind() };
    sha256_reader(&File::open(path).map_err(unusable)?).map_err(unusable)
}

/// The SHA-256 of everything `file` holds, read at absolute offsets (its own offset never moves).
fn sha256_reader(file: &File) -> io::Result<B256> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 1 << 16];
    let mut offset = 0_u64;
    loop {
        let read = file.read_at(&mut buf, offset)?;
        let Some(chunk) = buf.get(..read).filter(|chunk| !chunk.is_empty()) else {
            break;
        };
        hasher.update(chunk);
        offset = offset.saturating_add(u64::try_from(read).map_err(io::Error::other)?);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(B256::from(digest))
}

/// Runs `run`, retrying while the program is busy (`ETXTBSY`: a child forked elsewhere in the
/// process inherited the copy's write descriptor and has not exec'd yet).
pub(crate) fn run_retrying_busy<T>(mut run: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut tries = 0_u32;
    loop {
        match run() {
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && tries < BUSY_RETRIES => {
                tries = tries.saturating_add(1);
                std::thread::sleep(Duration::from_millis(10));
            }
            other => return other,
        }
    }
}

/// What the staged copy `binary` prints for `--version`. It is the copy that fails to run, not
/// the install, so a failure to execute it is a staging refusal (a `noexec` `TMPDIR`).
fn version_report(binary: &NodeExecutable) -> Result<String, BinaryRefusal> {
    let mut command = binary.command()?;
    command
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    let out: Output = run_retrying_busy(|| command.output())
        .map_err(|e| BinaryRefusal::Staging { kind: e.kind() })?;
    if out.status.success() {
        String::from_utf8(out.stdout).map_err(|_| BinaryRefusal::NoVersionReport)
    } else {
        Err(BinaryRefusal::NoVersionReport)
    }
}

/// Checks an `anvil --version` report (`anvil Version: <v>` and `Commit SHA: <c>` lines) against
/// `pin`.
fn check_build(report: &str, pin: &'static NodeBuildPin) -> Result<(), BinaryRefusal> {
    let field = |label: &str| {
        report
            .lines()
            .find_map(|line| line.trim().strip_prefix(label))
            .map(str::trim)
    };
    let (Some(version), Some(commit)) = (field("anvil Version:"), field("Commit SHA:")) else {
        return Err(BinaryRefusal::NoVersionReport);
    };
    if version == pin.version && commit == pin.commit {
        Ok(())
    } else {
        Err(BinaryRefusal::Build {
            expected: pin,
            version: String::from(version),
            commit: String::from(commit),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStringExt;
    use std::sync::Arc;

    use alloy_primitives::Address;
    use tempfile::TempDir;

    use super::*;
    use crate::harness::EphemeralAnvilHarness;
    use crate::node::{AnvilNode, BaseUpgradeName, ForkSource, NodeProcess};

    /// Every scenario of the pin table.
    const SCENARIOS: [ForkScenario; 6] = [
        ForkScenario::HarnessNode,
        ForkScenario::B20ReadParity,
        ForkScenario::FundingSmoke,
        ForkScenario::FeeAccrual,
        ForkScenario::Ds4bAeroStakeFacts,
        ForkScenario::Ds3AeroClFacts,
    ];

    /// The report the pinned build prints for `anvil --version`.
    const PINNED_REPORT: &str = "anvil Version: 1.6.0-v1.5.1\nCommit SHA: 571865d16650580623d69a1eba4840badbaa1843\nBuild Timestamp: 2026-10-23T21:05:48.264826845Z (1792789548)\nBuild Profile: dist\n";

    /// What stock Foundry 1.10 prints.
    const STOCK_REPORT: &str = "anvil Version: 1.10.0-stable\nCommit SHA: 0123456789abcdef0123456789abcdef01234567\nBuild Profile: maxperf\n";

    /// SHA-256 of `abc` (FIPS 180-2 test vector).
    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    /// Where a scenario's live test lives.
    enum TestHome {
        /// `tests/<binary>.rs`, run by `G-FORK(<binary>)`.
        Binary(&'static str),
        /// A `#[cfg(test)]` module of `src/<module>.rs`, run with `-E 'test(<module>)'`.
        Module(&'static str),
    }

    /// The test that runs `scenario`.
    const fn home(scenario: ForkScenario) -> TestHome {
        match scenario {
            ForkScenario::HarnessNode => TestHome::Binary("harness_node"),
            ForkScenario::B20ReadParity => TestHome::Binary("b20_read_parity"),
            ForkScenario::FundingSmoke => TestHome::Module("funding"),
            ForkScenario::FeeAccrual => TestHome::Module("accrual"),
            ForkScenario::Ds4bAeroStakeFacts => TestHome::Binary("ds4b_aero_stake_facts"),
            ForkScenario::Ds3AeroClFacts => TestHome::Binary("ds3_aero_cl_facts"),
        }
    }

    /// A fixed environment for the resolvers.
    fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let vars: BTreeMap<String, OsString> = vars
            .iter()
            .map(|(key, value)| (String::from(*key), OsString::from(value)))
            .collect();
        move |key| vars.get(key).cloned()
    }

    fn repo_file(path: &str) -> String {
        let full = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path);
        std::fs::read_to_string(&full).unwrap()
    }

    /// The value of a top-level `NAME=value` shell assignment, without its trailing comment.
    fn shell_assignment<'a>(script: &'a str, name: &str) -> Option<&'a str> {
        script.lines().find_map(|line| {
            line.strip_prefix(name)?
                .strip_prefix('=')?
                .split_whitespace()
                .next()
        })
    }

    /// A build directory whose `anvil` prints `report`, exits with `exit` and leaves a `ran`
    /// marker in the build directory (by absolute path, since it runs from a read-only copy),
    /// so a test can tell whether the harness executed it.
    fn fake_build(report: &str, exit: u8) -> TempDir {
        let dir = tempfile::tempdir().unwrap();
        let script = format!(
            "#!/bin/sh\ntouch '{}'\nprintf '%s' '{report}'\nexit {exit}\n",
            dir.path().join("ran").display()
        );
        let anvil = dir.path().join("anvil");
        std::fs::write(&anvil, script).unwrap();
        std::fs::set_permissions(&anvil, Permissions::from_mode(0o755)).unwrap();
        dir
    }

    /// The SHA-256 of the build's current `anvil`, as a pin would record it.
    fn digest(dir: &Path) -> B256 {
        sha256_file(&dir.join("anvil")).unwrap()
    }

    /// Appends a line to the build's `anvil`, so it no longer matches its recorded digest.
    fn tamper(dir: &Path) {
        let anvil = dir.join("anvil");
        let mut script = std::fs::read_to_string(&anvil).unwrap();
        script.push_str("# tampered\n");
        std::fs::write(&anvil, script).unwrap();
    }

    fn base_aware(dir: &Path) -> AnvilNode {
        AnvilNode::BaseAware {
            bin_dir: dir.to_path_buf(),
            upgrade: BaseUpgradeName::Denim,
        }
    }

    /// Why `node` failed to qualify against the compiled-in pin, if it failed with a
    /// `NodeBinary` naming its binary.
    fn refusal(node: &AnvilNode) -> Option<BinaryRefusal> {
        match node.qualify() {
            Err(ForkProofError::NodeBinary { path, reason })
                if path.as_path() == node.program().as_ref() =>
            {
                Some(reason)
            }
            _ => None,
        }
    }

    /// Qualifies the build in `dir` as if `expected` were the pinned digest.
    fn qualify_as_pinned(dir: &Path, expected: B256) -> Result<NodeExecutable, BinaryRefusal> {
        stage_and_qualify(dir, &BASE_ANVIL_BUILD, expected)
    }

    fn ran(dir: &Path) -> bool {
        dir.join("ran").exists()
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn pins_build_matches_install_sh() {
        let install = repo_file("scripts/base-anvil/install.sh");
        assert_eq!(
            shell_assignment(&install, "VERSION"),
            Some(BASE_ANVIL_BUILD.release),
            "install.sh VERSION"
        );
        assert_eq!(
            shell_assignment(&install, "SOURCE_COMMIT"),
            Some(BASE_ANVIL_BUILD.commit),
            "install.sh SOURCE_COMMIT"
        );
        assert!(
            BASE_ANVIL_BUILD
                .version
                .ends_with(&format!("-{}", BASE_ANVIL_BUILD.release)),
            "base-anvil reports its release as the version suffix"
        );
    }

    #[test]
    fn pins_build_directory_matches_install_and_verify_scripts() {
        let home = format!("${{{BASE_ANVIL_HOME_ENV}:-$HOME/{BASE_ANVIL_HOME_DEFAULT}}}");
        assert_eq!(
            shell_assignment(&repo_file("scripts/base-anvil/install.sh"), "HOME_DIR"),
            Some(home.as_str()),
            "install.sh install root"
        );
        let bin = format!(
            "${{{BASE_ANVIL_BIN_DIR_ENV}:-{home}/{}}}",
            BASE_ANVIL_BUILD.release
        );
        assert_eq!(
            shell_assignment(&repo_file("scripts/base-anvil/verify.sh"), "BIN"),
            Some(bin.as_str()),
            "verify.sh build directory"
        );
    }

    #[test]
    fn pins_cache_directory_matches_the_fork_proof_workflow() {
        let workflow = repo_file(".github/workflows/fork-proofs.yml");
        assert!(
            workflow.contains(&format!(
                "{FORK_CACHE_DIR_ENV}=${{HOME}}/{FORK_CACHE_DIR_DEFAULT}"
            )),
            "the workflow exports the cache directory the harness defaults to"
        );
        assert!(
            workflow.contains("hashFiles('crates/hpm-fork-proofs/src/pins.rs')"),
            "the workflow keys the RPC cache by this pin table"
        );
    }

    #[test]
    fn pins_workflow_masks_the_checksummed_form_of_every_address() {
        let workflow = repo_file(".github/workflows/fork-proofs.yml");
        assert!(
            workflow.contains("cs=$(cast to-check-sum-address \"$value\")"),
            "alloy prints addresses in EIP-55 form, so that form is masked too"
        );
        let steps = [
            "uses: foundry-rs/foundry-toolchain",
            "name: Mask example 04's held-out values",
            "name: Run live fork proofs",
        ]
        .map(|step| workflow.find(step));
        assert!(
            steps
                .windows(2)
                .all(|pair| matches!(pair, [Some(first), Some(next)] if first < next)),
            "the mask step runs after cast is installed and before any proof: {steps:?}"
        );
    }

    /// The indentation of `line`, in bytes.
    fn indent(line: &str) -> usize {
        line.len().saturating_sub(line.trim_start().len())
    }

    /// The `run: |` script of the workflow step named `step`, dedented.
    fn workflow_step_script(workflow: &str, step: &str) -> String {
        let mut lines = workflow
            .lines()
            .skip_while(|line| line.trim() != format!("- name: {step}"))
            .skip(1)
            .skip_while(|line| line.trim() != "run: |");
        let run = lines.next().unwrap();
        let run_indent = indent(run);
        let body: Vec<&str> = lines
            .take_while(|line| line.trim().is_empty() || indent(line) > run_indent)
            .collect();
        let indent = body
            .iter()
            .filter(|line| !line.trim().is_empty())
            .map(|line| indent(line))
            .min()
            .unwrap();
        body.iter()
            .map(|line| line.get(indent..).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Runs the workflow's mask step on a synthetic example 04 (EIP-55 test vectors, never the
    /// real file's values) with a `cast` stub, and returns the values it masked.
    fn masked_values(example: &str, checksummed: &[Address]) -> BTreeSet<String> {
        let workflow = repo_file(".github/workflows/fork-proofs.yml");
        let script = workflow_step_script(
            &workflow,
            "Mask example 04's held-out values before any test runs",
        );
        let work = tempfile::tempdir().unwrap();
        let examples = work.path().join("examples/desired-state");
        std::fs::create_dir_all(&examples).unwrap();
        std::fs::write(examples.join("04-saero-revenue-split.hcl"), example).unwrap();
        // `cast to-check-sum-address <value>` prints the EIP-55 form, as Foundry's does.
        let mut stub = String::from("#!/bin/sh\ncase \"$2\" in\n");
        for address in checksummed {
            let lower = format!("{address:#x}");
            let cs = address.to_checksum(None);
            writeln!(
                stub,
                "  {lower}|0x{upper}|{cs}) echo {cs} ;;",
                upper = hex::encode_upper(address)
            )
            .unwrap();
        }
        stub.push_str("  *) echo \"unexpected cast input $2\" >&2; exit 1 ;;\nesac\n");
        let bin = work.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        std::fs::write(bin.join("cast"), stub).unwrap();
        std::fs::set_permissions(bin.join("cast"), Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let out = Command::new("bash")
            .args(["-c", &script])
            .current_dir(work.path())
            .env("PATH", path)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "the mask step runs: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_prefix("::add-mask::"))
            .map(String::from)
            .collect()
    }

    /// Every spelling of an address a log may print is masked: as written, lowercase, uppercase
    /// digits (`{:X}`, `{:#X}`) and EIP-55, each with and without `0x` (the runner masks
    /// case-sensitively).
    #[test]
    fn pins_workflow_masks_every_spelling_class_of_every_value() {
        // EIP-55 test vectors, written in three cases; none is an example 04 value.
        let written = [
            "0x52908400098527886E0F7030069857D2E4169EE7",
            "0xde709f2102306220921060314715629080e2fb77",
            "0x27B1FDB04752BBC536007A920D24ACB045561C26",
        ];
        let addresses: Vec<Address> = written.iter().map(|a| a.parse().unwrap()).collect();
        let example = format!(
            "# hpm:import {} 4242\n# hpm import aero.stake.main 31337\nstrategy {{\n  holder = \"{}\"\n  pool   = \"{}\"\n}}\n",
            written[0], written[1], written[2]
        );
        let masked = masked_values(&example, &addresses);
        for (address, as_written) in addresses.iter().zip(written) {
            let lower = hex::encode(address);
            let upper = hex::encode_upper(address);
            let checksummed = address.to_checksum(None);
            let classes = [
                ("as written", String::from(as_written)),
                ("as written, bare", String::from(&as_written[2..])),
                ("lowercase", format!("0x{lower}")),
                ("lowercase, bare", lower),
                ("uppercase digits", format!("0x{upper}")),
                ("uppercase digits, bare", upper),
                ("EIP-55", checksummed.clone()),
                ("EIP-55, bare", String::from(&checksummed[2..])),
            ];
            let missing: Vec<&str> = classes
                .iter()
                .filter(|(_, spelling)| !masked.contains(spelling))
                .map(|(class, _)| *class)
                .collect();
            assert!(missing.is_empty(), "{as_written}: unmasked {missing:?}");
        }
        for id in ["4242", "31337"] {
            assert!(masked.contains(id), "stake id {id} is masked");
        }
    }

    #[test]
    fn pins_default_base_block_is_the_design_pin() {
        assert_eq!(BASE_DENIM_PIN.number, 64_184_800);
        assert_eq!(
            BASE_DENIM_PIN.hash.to_string(),
            "0xfbf9b043a790852a2e559b541280efb730538798737d7f8956bd0faa17675d0e"
        );
    }

    #[test]
    fn pins_every_scenario_names_one_existing_test_binary() {
        let files: BTreeSet<PathBuf> = SCENARIOS
            .into_iter()
            .map(|scenario| match home(scenario) {
                TestHome::Binary(binary) => Path::new("tests").join(format!("{binary}.rs")),
                TestHome::Module(module) => Path::new("src").join(format!("{module}.rs")),
            })
            .collect();
        assert_eq!(files.len(), SCENARIOS.len(), "one test home per scenario");
        for file in files {
            let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(&file);
            assert!(path.is_file(), "{}", path.display());
        }
    }

    #[test]
    fn pins_contract_rows_are_distinct_and_hashed() {
        let addresses: BTreeSet<Address> = base::ALL.iter().map(|row| row.address).collect();
        let names: BTreeSet<&str> = base::ALL.iter().map(|row| row.name).collect();
        assert_eq!(addresses.len(), base::ALL.len(), "one row per address");
        assert_eq!(names.len(), base::ALL.len(), "one row per name");
        assert!(
            base::ALL
                .iter()
                .all(|row| row.codehash != B256::ZERO && row.codehash != keccak256([])),
            "every row pins non-empty code"
        );
    }

    /// [`base::ALL`] lists every row the module declares: a row added without it would escape
    /// the distinctness and family checks.
    #[test]
    fn pins_all_lists_every_contract_row() {
        let source = include_str!("pins.rs");
        let module = source
            .split("pub mod base {")
            .nth(1)
            .and_then(|rest| rest.split("pub const ALL").next())
            .unwrap();
        let declared = module
            .matches(": PinnedContract = PinnedContract::new(")
            .count();
        assert_eq!(declared, base::ALL.len(), "every declared row is listed");
    }

    /// The EIP-1167 minimal proxy of `implementation`: the 45 runtime bytes every clone carries.
    fn eip1167_clone_code(implementation: Address) -> Vec<u8> {
        let mut clone = hex::decode("363d3d373d3d3d363d73").unwrap();
        clone.extend_from_slice(implementation.as_slice());
        clone.extend_from_slice(&hex::decode("5af43d82803e903d91602b57fd5bf3").unwrap());
        assert_eq!(clone.len(), 45, "an EIP-1167 proxy is 45 bytes");
        clone
    }

    /// Each pinned clone codehash is the EIP-1167 minimal proxy of the pinned implementation,
    /// recomputed here (design Appendix A.2), and every pool and gauge row pins its family's
    /// clone code.
    #[test]
    fn pins_clone_codehashes_are_the_eip1167_proxies_of_the_implementations() {
        for (implementation, clone) in [
            (base::CL_POOL_IMPLEMENTATION, base::CL_POOL_CLONE_CODEHASH),
            (base::CL_GAUGE_IMPLEMENTATION, base::CL_GAUGE_CLONE_CODEHASH),
            (
                base::V2_VOLATILE_POOL_IMPLEMENTATION,
                base::V2_VOLATILE_POOL_CLONE_CODEHASH,
            ),
        ] {
            assert_eq!(
                keccak256(eip1167_clone_code(implementation.address)),
                clone,
                "{}",
                implementation.name
            );
        }
        let families = [
            (
                base::CL_POOL_CLONE_CODEHASH,
                [
                    base::AERO_USDC_CL_POOL,
                    base::USDC_NVDAC_CL_POOL,
                    base::WETH_USDC_CL_POOL,
                    base::USDC_USDT_CL_POOL,
                    base::USDC_METAC_CL_POOL,
                    base::USDC_SPCXC_CL_POOL,
                ]
                .as_slice(),
            ),
            (
                base::CL_GAUGE_CLONE_CODEHASH,
                [
                    base::USDC_USDT_CL_GAUGE,
                    base::USDC_NVDAC_CL_GAUGE,
                    base::WETH_USDC_CL_GAUGE,
                    base::USDC_METAC_CL_GAUGE,
                    base::USDC_SPCXC_CL_GAUGE,
                ]
                .as_slice(),
            ),
            (
                base::V2_VOLATILE_POOL_CLONE_CODEHASH,
                [base::AERO_USDC_V2_POOL].as_slice(),
            ),
        ];
        for (codehash, rows) in families {
            for row in rows {
                assert_eq!(row.codehash, codehash, "{}", row.name);
            }
        }
    }

    #[test]
    fn pins_measured_stake_term_is_the_escrow_maximum_in_weeks() {
        let week = 604_800_u64;
        assert_eq!(measured::STAKE_MAX_TERM_SECS, 4 * 365 * 86_400);
        // `W*` is ⌊(t mod W + MAXTIME) / W⌋: 208 or 209 depending on the time in the week.
        let floor = measured::STAKE_MAX_TERM_SECS / week;
        assert!(
            (floor..=floor + 1).contains(&measured::STAKE_MAX_WEEKS_AT_PIN),
            "{floor}"
        );
        assert_eq!(measured::ALLOCATION_COOLDOWN_SECS, 47 * 3_600);
    }

    #[test]
    fn pins_measured_rows_name_pinned_stock_pools_and_their_gauges() {
        for row in measured::STOCK_FEE_YIELDS {
            assert!(base::ALL.contains(&row.pool), "{}", row.pool.name);
            assert!(base::ALL.contains(&row.gauge), "{}", row.gauge.name);
            assert_eq!(row.pool.codehash, base::CL_POOL_CLONE_CODEHASH);
            assert_eq!(row.gauge.codehash, base::CL_GAUGE_CLONE_CODEHASH);
            assert!(
                row.yield_ppb_floor > 0,
                "{}: a measured yield",
                row.pool.name
            );
            assert!(row.stake_aero > 0, "{}: a measured stake", row.pool.name);
        }
        let fixture = measured::DS4_COMPOUND_FIXTURE;
        assert_eq!(fixture.pool, &base::USDC_USDT_CL_POOL);
        assert_eq!(fixture.gauge, &base::USDC_USDT_CL_GAUGE);
        assert!(fixture.half_width_ticks > 0);
        assert!(
            fixture.emission_rate_floor > 0 && fixture.staked_share_ppm_floor > 0,
            "measured"
        );
        assert!(
            (1..=crate::clock::MAX_ADVANCE_SECS).contains(&fixture.threshold_max_secs),
            "the threshold advance fits the clock's cap"
        );
        assert!(
            fixture.priority_fee_wei > 0 && fixture.l1_fee_wei > 0,
            "the threshold's cost has its priority and L1 terms (design §5.4.2)"
        );
    }

    #[test]
    fn pins_b20_codehash_is_the_single_byte_0xef() {
        assert_eq!(keccak256([0xef]), base::B20_CODEHASH);
        assert_eq!(base::NVDAC.codehash, base::B20_CODEHASH);
        assert!(
            base::NVDAC.address.as_slice().starts_with(&[0xb2]),
            "B20 tokens live under the 0xb2 prefix"
        );
    }

    #[test]
    fn pins_rows_match_the_harness_constants() {
        assert_eq!(base::WETH9.address, crate::harness::CANONICAL_BASE_WETH9);
    }

    #[test]
    fn pins_rpc_defaults_to_mainnet_base_org() {
        assert_eq!(DEFAULT_BASE_FORK_URL, "https://mainnet.base.org");
        assert!(
            !DEFAULT_BASE_FORK_URL.contains("publicnode"),
            "never publicnode"
        );
        for unset in [env(&[]), env(&[(BASE_FORK_URL_ENV, "")])] {
            assert_eq!(
                resolve_base_fork_url(&unset).unwrap(),
                DEFAULT_BASE_FORK_URL
            );
        }
        let archive = env(&[(BASE_FORK_URL_ENV, "http://archive.invalid:8545")]);
        assert_eq!(
            resolve_base_fork_url(&archive).unwrap(),
            "http://archive.invalid:8545"
        );
    }

    #[test]
    fn pins_rpc_refuses_a_non_utf8_url() {
        let not_utf8 =
            |key: &str| (key == BASE_FORK_URL_ENV).then(|| OsString::from_vec(vec![0xff]));
        let err = resolve_base_fork_url(&not_utf8).unwrap_err();
        assert!(
            matches!(
                err,
                ForkProofError::LaunchConfig {
                    reason: LaunchRefusal::ForkUrlNotUtf8
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn pins_scenario_launches_the_pinned_base_anvil_on_denim() {
        let vars = env(&[
            ("HOME", "/home/proofs"),
            (BASE_FORK_URL_ENV, "http://archive.invalid:8545"),
        ]);
        for scenario in SCENARIOS {
            let cfg = scenario.launch_config_from(&vars).unwrap();
            assert_eq!(
                cfg.node,
                AnvilNode::BaseAware {
                    bin_dir: PathBuf::from("/home/proofs/.local/share/hpm/base-anvil/v1.5.1"),
                    upgrade: BaseUpgradeName::Denim,
                },
                "{scenario:?}"
            );
            assert_eq!(
                cfg.source,
                ForkSource::Remote {
                    url: String::from("http://archive.invalid:8545"),
                    block: scenario.block(),
                    cache_dir: PathBuf::from("/home/proofs/.cache/hpm/anvil-states"),
                },
                "{scenario:?}"
            );
            assert!(cfg.validate().is_ok(), "{scenario:?}");
        }
    }

    #[test]
    fn pins_scenario_launch_needs_a_home_or_explicit_directories() {
        let err = ForkScenario::HarnessNode
            .launch_config_from(&env(&[]))
            .unwrap_err();
        assert!(
            matches!(
                err,
                ForkProofError::LaunchConfig {
                    reason: LaunchRefusal::NoBuildDir
                }
            ),
            "{err}"
        );
        let explicit = env(&[
            (BASE_ANVIL_BIN_DIR_ENV, "/opt/base-anvil"),
            (FORK_CACHE_DIR_ENV, "/var/cache/hpm"),
        ]);
        let cfg = ForkScenario::HarnessNode
            .launch_config_from(&explicit)
            .unwrap();
        assert_eq!(cfg.node.program(), Path::new("/opt/base-anvil/anvil"));
        assert_eq!(
            cfg.source,
            ForkSource::Remote {
                url: String::from(DEFAULT_BASE_FORK_URL),
                block: BASE_DENIM_PIN,
                cache_dir: PathBuf::from("/var/cache/hpm"),
            }
        );
    }

    #[test]
    fn bin_dir_prefers_base_anvil_bin_dir() {
        let vars = env(&[
            (BASE_ANVIL_BIN_DIR_ENV, "/opt/base-anvil"),
            (BASE_ANVIL_HOME_ENV, "/srv/base-anvil"),
            ("HOME", "/home/proofs"),
        ]);
        assert_eq!(
            resolve_base_anvil_bin_dir(&vars).unwrap(),
            Path::new("/opt/base-anvil")
        );
    }

    #[test]
    fn bin_dir_then_base_anvil_home_then_home() {
        let home_root = env(&[
            (BASE_ANVIL_HOME_ENV, "/srv/base-anvil"),
            ("HOME", "/home/proofs"),
        ]);
        assert_eq!(
            resolve_base_anvil_bin_dir(&home_root).unwrap(),
            Path::new("/srv/base-anvil/v1.5.1")
        );
        assert_eq!(
            resolve_base_anvil_bin_dir(&env(&[("HOME", "/home/proofs")])).unwrap(),
            Path::new("/home/proofs/.local/share/hpm/base-anvil/v1.5.1")
        );
    }

    #[test]
    fn bin_dir_counts_empty_variables_as_unset() {
        let vars = env(&[
            (BASE_ANVIL_BIN_DIR_ENV, ""),
            (BASE_ANVIL_HOME_ENV, ""),
            ("HOME", "/home/proofs"),
        ]);
        assert_eq!(
            resolve_base_anvil_bin_dir(&vars).unwrap(),
            Path::new("/home/proofs/.local/share/hpm/base-anvil/v1.5.1")
        );
        let err = resolve_base_anvil_bin_dir(&env(&[("HOME", "")])).unwrap_err();
        assert!(
            matches!(
                err,
                ForkProofError::LaunchConfig {
                    reason: LaunchRefusal::NoBuildDir
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn cache_dir_prefers_hpm_fork_cache_dir_then_home() {
        let vars = env(&[
            (FORK_CACHE_DIR_ENV, "/var/cache/hpm"),
            ("HOME", "/home/proofs"),
        ]);
        assert_eq!(
            resolve_fork_cache_dir(&vars).unwrap(),
            Path::new("/var/cache/hpm")
        );
        assert_eq!(
            resolve_fork_cache_dir(&env(&[("HOME", "/home/proofs")])).unwrap(),
            Path::new("/home/proofs/.cache/hpm/anvil-states")
        );
        let err = resolve_fork_cache_dir(&env(&[])).unwrap_err();
        assert!(
            matches!(
                err,
                ForkProofError::LaunchConfig {
                    reason: LaunchRefusal::NoCacheDir
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn digest_is_computed_in_process() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("abc");
        std::fs::write(&file, "abc").unwrap();
        assert_eq!(
            sha256_file(&file).unwrap().to_string(),
            format!("0x{ABC_SHA256}")
        );
        assert_eq!(
            sha256_file(&dir.path().join("missing")),
            Err(BinaryRefusal::Unusable {
                kind: io::ErrorKind::NotFound
            })
        );
    }

    #[test]
    fn version_report_must_name_the_pinned_build() {
        assert_eq!(check_build(PINNED_REPORT, &BASE_ANVIL_BUILD), Ok(()));
        assert_eq!(
            check_build(STOCK_REPORT, &BASE_ANVIL_BUILD),
            Err(BinaryRefusal::Build {
                expected: &BASE_ANVIL_BUILD,
                version: String::from("1.10.0-stable"),
                commit: String::from("0123456789abcdef0123456789abcdef01234567"),
            })
        );
        let other_commit = PINNED_REPORT.replace("571865d", "571865e");
        assert!(matches!(
            check_build(&other_commit, &BASE_ANVIL_BUILD),
            Err(BinaryRefusal::Build { .. })
        ));
        for unreadable in ["", "anvil Version: 1.6.0-v1.5.1\n", "Commit SHA: 571865d\n"] {
            assert_eq!(
                check_build(unreadable, &BASE_ANVIL_BUILD),
                Err(BinaryRefusal::NoVersionReport),
                "{unreadable:?}"
            );
        }
    }

    /// The pin table covers every platform `install.sh` installs, row for row: the archive digest
    /// equals the script's pinned `SHA`, so a re-pin fails here until the `anvil` digests are
    /// derived again.
    #[test]
    fn pins_digests_match_every_install_sh_platform() {
        let install = repo_file("scripts/base-anvil/install.sh");
        let rows: BTreeSet<(&str, &str, String)> = install
            .lines()
            .filter_map(|line| {
                let (platform, rest) = line.trim().split_once(')')?;
                let (uname_os, uname_arch) = platform.split_once('-')?;
                let sha = rest.split("SHA=").nth(1)?.split_whitespace().next()?;
                let os = match uname_os {
                    "Linux" => "linux",
                    "Darwin" => "macos",
                    _ => return None,
                };
                let arch = match uname_arch {
                    "x86_64" => "x86_64",
                    "aarch64" | "arm64" => "aarch64",
                    _ => return None,
                };
                Some((os, arch, format!("0x{sha}")))
            })
            .collect();
        let pinned: BTreeSet<(&str, &str, String)> = BASE_ANVIL_BUILD
            .anvil_digests
            .iter()
            .map(|row| (row.os, row.arch, row.archive_sha256.to_string()))
            .collect();
        assert_eq!(rows.len(), 4, "install.sh pins four platforms");
        assert_eq!(pinned, rows, "one digest row per install.sh platform");
        assert_eq!(
            pinned.len(),
            BASE_ANVIL_BUILD.anvil_digests.len(),
            "no platform twice"
        );
        assert_eq!(
            BASE_ANVIL_BUILD
                .digest_for_platform("linux", "x86_64")
                .map(|d| d.to_string()),
            Some(String::from(
                "0xd62576b709edf9a605b8d0d68707f1454c20f1e1c451db312951138ae46f05b8"
            )),
            "the attested linux-x86_64 anvil"
        );
        assert_eq!(
            BASE_ANVIL_BUILD.digest_for_platform("windows", "x86_64"),
            None
        );
    }

    #[test]
    fn qualify_runs_the_pinned_build_from_a_private_read_only_copy() {
        let build = fake_build(PINNED_REPORT, 0);
        let executable = qualify_as_pinned(build.path(), digest(build.path())).unwrap();
        assert!(ran(build.path()), "the copy was asked for its version");

        let copy = executable.path().to_path_buf();
        let run_dir = copy.parent().unwrap().to_path_buf();
        assert!(executable.is_checked_copy());
        assert_ne!(
            run_dir,
            build.path(),
            "it runs outside the install directory"
        );
        assert_eq!(
            std::fs::read(&copy).unwrap(),
            std::fs::read(build.path().join("anvil")).unwrap(),
            "the copy is byte for byte the checked binary"
        );
        assert_eq!(mode(&copy), 0o500, "the copy is read-only");
        assert_eq!(mode(&run_dir), 0o500, "its directory is read-only");
        drop(executable);
        assert!(
            !run_dir.exists(),
            "dropping the executable removes the copy"
        );
    }

    /// The checked copy runs with only [`CHECKED_COPY_ENV`] of this process's environment.
    #[test]
    fn qualify_runs_the_copy_with_a_cleared_environment() {
        let build = tempfile::tempdir().unwrap();
        let seen = build.path().join("env");
        let script = format!(
            "#!/bin/sh\n/usr/bin/env > '{}'\nprintf '%s' '{PINNED_REPORT}'\n",
            seen.display()
        );
        let anvil = build.path().join("anvil");
        std::fs::write(&anvil, script).unwrap();
        std::fs::set_permissions(&anvil, Permissions::from_mode(0o755)).unwrap();
        let executable = qualify_as_pinned(build.path(), digest(build.path())).unwrap();

        let seen = std::fs::read_to_string(&seen).unwrap();
        let names: BTreeSet<&str> = seen
            .lines()
            .filter_map(|line| line.split_once('=').map(|(name, _)| name))
            .collect();
        for (name, _) in std::env::vars_os() {
            let name = name.to_string_lossy();
            // Variables the shell running the script sets itself (dash: `PWD`; bash, such as
            // macOS's `/bin/sh`: also `OLDPWD`, `SHLVL` and `_`).
            if ["PWD", "OLDPWD", "SHLVL", "_"].contains(&name.as_ref()) {
                continue;
            }
            assert_eq!(
                names.contains(name.as_ref()),
                CHECKED_COPY_ENV.contains(&name.as_ref()),
                "`{name}` in the checked copy's environment: {names:?}"
            );
        }
        assert!(
            std::env::var_os("PATH").is_some() && !names.contains("PATH"),
            "PATH, set here, never reaches the copy"
        );
        let stock = AnvilNode::Stock {
            bin: PathBuf::from("anvil"),
        }
        .qualify()
        .unwrap();
        assert!(
            stock.command().unwrap().get_envs().next().is_none(),
            "stock anvil inherits the environment unchanged"
        );
        drop(executable);
    }

    #[test]
    fn qualify_never_runs_a_binary_whose_digest_is_not_pinned() {
        let build = fake_build(PINNED_REPORT, 0);
        let pinned = digest(build.path());
        tamper(build.path());
        assert!(matches!(
            qualify_as_pinned(build.path(), pinned),
            Err(BinaryRefusal::Checksum { expected, found }) if expected == pinned && found != pinned
        ));
        assert!(!ran(build.path()), "a tampered binary never runs");
    }

    /// The install directory cannot vouch for itself: a `SHA256SUMS` written next to a binary is
    /// not read, only the digest compiled in for the platform counts.
    #[test]
    fn qualify_ignores_checksums_in_the_install_directory() {
        let build = fake_build(PINNED_REPORT, 0);
        std::fs::write(
            build.path().join("SHA256SUMS"),
            format!("{}  anvil\n", hex::encode(digest(build.path()))),
        )
        .unwrap();
        let pinned =
            BASE_ANVIL_BUILD.digest_for_platform(std::env::consts::OS, std::env::consts::ARCH);
        let refused = refusal(&base_aware(build.path()));
        match pinned {
            Some(pinned) => assert!(
                matches!(refused, Some(BinaryRefusal::Checksum { expected, .. }) if expected == pinned),
                "{refused:?}"
            ),
            None => assert!(
                matches!(refused, Some(BinaryRefusal::UnpinnedPlatform { .. })),
                "{refused:?}"
            ),
        }
        assert!(!ran(build.path()), "a self-vouched binary never runs");
    }

    /// Set when this test binary runs again as the child of a test (see [`rerun_as_child`]).
    const CHILD_ROLE: &str = "HPM_FORK_PROOFS_TEST_CHILD";

    /// This test binary again, running only the test `name` with [`CHILD_ROLE`] set to `role`.
    fn rerun_as_child(name: &str, role: &Path) -> Command {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", name, "--nocapture", "--test-threads", "1"])
            .env(CHILD_ROLE, role)
            .stdin(Stdio::null());
        child
    }

    /// Integrity review ISSUE 1: a `sha256sum` or `shasum` earlier on `PATH` that prints the
    /// pinned digest cannot vouch for a build that is not the pin. The digest is computed in
    /// process, so the shim is never asked. The shim has to be on the qualifying process's own
    /// `PATH`, so the test runs itself again as a child with the shim first on `PATH`.
    #[test]
    fn qualify_trusts_no_digest_tool_on_path() {
        const NAME: &str = "pins::tests::qualify_trusts_no_digest_tool_on_path";
        /// What the shim prints: a digest the build does not have, recorded as the pin.
        const PINNED: B256 = B256::repeat_byte(0x5a);
        if let Some(build) = std::env::var_os(CHILD_ROLE) {
            let build = PathBuf::from(build);
            let outcome = qualify_as_pinned(&build, PINNED);
            assert!(
                matches!(outcome, Err(BinaryRefusal::Checksum { expected, found }) if expected == PINNED && found != PINNED),
                "a PATH shim vouched for the build: {outcome:?}"
            );
            assert!(!ran(&build), "the unpinned build ran");
            return;
        }
        let build = fake_build(PINNED_REPORT, 0);
        let shim = tempfile::tempdir().unwrap();
        for tool in ["sha256sum", "shasum"] {
            let path = shim.path().join(tool);
            std::fs::write(
                &path,
                format!(
                    "#!/bin/sh\ncat >/dev/null\necho '{}  -'\n",
                    hex::encode(PINNED)
                ),
            )
            .unwrap();
            std::fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
        }
        let path = std::env::join_paths(std::iter::once(shim.path().to_path_buf()).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ))
        .unwrap();
        let shimmed = Command::new("sha256sum")
            .env("PATH", &path)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&shimmed.stdout).trim(),
            format!("{}  -", hex::encode(PINNED)),
            "the shim answers first on PATH"
        );

        let out = rerun_as_child(NAME, build.path())
            .env("PATH", &path)
            .output()
            .unwrap();
        let report = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "child: {report}");
        assert!(
            report.contains("1 passed"),
            "the child ran the test: {report}"
        );
        assert!(!ran(build.path()), "the unpinned build ran");
    }

    /// What the child of [`stage_removes_copies_left_by_killed_processes`] prints before the
    /// path of its copy.
    const STAGED: &str = "staged copy: ";

    /// Kills and reaps a child of a test, however the test ends.
    struct Holder(std::process::Child);

    /// A temporary directory that is removed even when a test fails with read-only run
    /// directories still inside it.
    struct Scratch(TempDir);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let entries = |dir: &Path| -> Vec<PathBuf> {
                std::fs::read_dir(dir)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|entry| entry.path())
                    .collect()
            };
            for entry in entries(self.0.path()) {
                for nested in entries(&entry) {
                    let _reopened = std::fs::set_permissions(nested, Permissions::from_mode(0o700));
                }
                let _reopened = std::fs::set_permissions(entry, Permissions::from_mode(0o700));
            }
        }
    }

    impl Drop for Holder {
        fn drop(&mut self) {
            let _killed = self.0.kill();
            let _reaped = self.0.wait();
        }
    }

    /// Races review R1 and P2-3: a process killed while it holds a checked copy (a nextest
    /// timeout, Ctrl-C) runs no destructor, so its read-only copy stays behind and a plain
    /// recursive removal cannot delete it. The kernel releases the copy's lock when the process
    /// dies, so the next qualification removes the copy, and keeps the copy of a process that
    /// still runs (its lock is held). The holders are this test binary run again as children.
    #[test]
    fn stage_removes_copies_left_by_killed_processes() {
        const NAME: &str = "pins::tests::stage_removes_copies_left_by_killed_processes";
        if let Some(root) = std::env::var_os(CHILD_ROLE) {
            let root = PathBuf::from(root);
            let copy = stage_in(&root, &root.join("source")).unwrap();
            println!("{STAGED}{}", copy.path().display());
            std::thread::sleep(Duration::from_secs(60));
            return;
        }
        let scratch = Scratch(tempfile::tempdir().unwrap());
        let root = &scratch.0;
        let source = root.path().join("source");
        std::fs::write(&source, "#!/bin/sh\n").unwrap();
        let hold = || {
            let mut child = rerun_as_child(NAME, root.path())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut lines = io::BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new();
            let copy = loop {
                line.clear();
                let read = io::BufRead::read_line(&mut lines, &mut line).unwrap();
                assert!(read > 0, "the child staged no copy");
                // libtest prints the test's name on the same line first.
                if let Some((_, path)) = line.trim_end().split_once(STAGED) {
                    break PathBuf::from(path);
                }
            };
            (Holder(child), copy)
        };
        let (mut killed, left) = hold();
        let (running, kept) = hold();
        let left_dir = left.parent().unwrap().to_path_buf();
        let private = left_dir.parent().unwrap().to_path_buf();
        killed.0.kill().unwrap();
        killed.0.wait().unwrap();

        assert_eq!(
            kept.parent().unwrap().parent(),
            Some(private.as_path()),
            "both copies sit in the one private root"
        );
        assert_eq!(private.parent(), Some(root.path()), "inside TMPDIR");
        assert_eq!(
            mode(&private),
            0o700,
            "the private root is the user's alone"
        );
        assert!(left.exists(), "the killed process left its copy");
        assert_eq!(mode(&left_dir), 0o500, "read-only");
        let root_user = std::fs::metadata(root.path()).unwrap().uid() == 0;
        if !root_user {
            assert!(
                std::fs::remove_dir_all(&left_dir).is_err() && left.exists(),
                "a plain recursive removal cannot delete it"
            );
        }

        let fresh = stage_in(root.path(), &source).unwrap();
        assert!(!left_dir.exists(), "the next qualification removed it");
        assert!(kept.exists(), "a process that still runs keeps its copy");
        drop(running);
        drop(fresh);
        let again = stage_in(root.path(), &source).unwrap();
        assert!(
            !kept.parent().unwrap().exists(),
            "once its process is gone, that copy is removed too"
        );
        drop(again);
        let names = |dir: &Path| -> Vec<OsString> {
            let mut names: Vec<OsString> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        assert_eq!(
            names(root.path()),
            [OsString::from("hpm-fork-proofs-"), OsString::from("source")].map(|name| {
                if name == "hpm-fork-proofs-" {
                    private.file_name().unwrap().to_os_string()
                } else {
                    name
                }
            }),
            "nothing else is left in TMPDIR"
        );
        assert!(names(&private).is_empty(), "nor in the private root");
    }

    /// A pid that no longer runs: a child that exited and was reaped.
    fn gone_pid() -> u32 {
        let mut gone = Command::new("true").spawn().unwrap();
        let pid = gone.id();
        gone.wait().unwrap();
        pid
    }

    /// P2-3: the sweep removes only copies it staged itself. A directory of this user whose name
    /// merely looks like a run directory of a process that no longer runs is never touched.
    #[test]
    fn stage_never_removes_a_directory_it_did_not_stage() {
        let scratch = Scratch(tempfile::tempdir().unwrap());
        let tmp = scratch.0.path();
        let source = tmp.join("source");
        std::fs::write(&source, "#!/bin/sh\n").unwrap();
        let unrelated = tmp.join(format!("hpm-anvil-{}-notes", gone_pid()));
        std::fs::create_dir(&unrelated).unwrap();
        std::fs::write(unrelated.join("notes.txt"), "keep me").unwrap();

        let copy = stage_in(tmp, &source).unwrap();

        assert!(
            unrelated.join("notes.txt").exists(),
            "the sweep deleted a directory it did not stage"
        );
        // Inside the private root, a left run directory (its lock file is not held) loses only
        // the copy and the lock file; anything else in it stays, and so does the directory.
        let private = copy
            .path()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let left = private.join("hpm-anvil-1-left");
        std::fs::create_dir(&left).unwrap();
        for entry in ["anvil", "lock", "notes.txt"] {
            std::fs::write(left.join(entry), entry).unwrap();
        }
        drop(copy);
        let again = stage_in(tmp, &source).unwrap();
        assert!(
            !left.join("anvil").exists() && !left.join("lock").exists(),
            "the left copy and its lock file are removed"
        );
        assert!(
            left.join("notes.txt").exists(),
            "nothing but the copy and its lock file is removed"
        );
        drop(again);
    }

    /// P1-3: copies are staged only under a private root this user owns with mode 0700; a root
    /// that others can write, or a symlink in its place, is refused.
    #[test]
    fn stage_refuses_a_staging_root_others_can_write_or_a_symlink() {
        let scratch = Scratch(tempfile::tempdir().unwrap());
        let tmp = scratch.0.path();
        let source = tmp.join("source");
        std::fs::write(&source, "#!/bin/sh\n").unwrap();
        let uid = std::fs::metadata(tmp).unwrap().uid();
        let root = tmp.join(format!("hpm-fork-proofs-{uid}"));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, Permissions::from_mode(0o777)).unwrap();
        let staged = stage_in(tmp, &source);
        assert!(
            matches!(
                &staged,
                Err(BinaryRefusal::UnsafeStagingRoot { root: refused, problem: RootProblem::Mode { mode: 0o777 } })
                    if *refused == root
            ),
            "staged under a world-writable root: {staged:?}"
        );
        assert_eq!(mode(&root), 0o777, "refused, never repaired");

        std::fs::remove_dir(&root).unwrap();
        let elsewhere = tmp.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::set_permissions(&elsewhere, Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &root).unwrap();
        let staged = stage_in(tmp, &source);
        assert!(
            matches!(
                &staged,
                Err(BinaryRefusal::UnsafeStagingRoot {
                    problem: RootProblem::NotADirectory,
                    ..
                })
            ),
            "staged through a symlinked root: {staged:?}"
        );
        assert!(
            std::fs::read_dir(&elsewhere).unwrap().next().is_none(),
            "nothing was staged where the symlink points"
        );
    }

    /// P1-3: the node runs the bytes that were hashed, even when the copy's own path is swapped
    /// after qualification (only this user can reach it; the test plays that user).
    #[test]
    fn qualify_a_copy_swapped_at_its_own_path_never_runs() {
        let build = tempfile::tempdir().unwrap();
        let good_ran = build.path().join("good-ran");
        let bad_ran = build.path().join("bad-ran");
        swap_in(build.path(), &marking_script(PINNED_REPORT, &good_ran));
        let executable = qualify_as_pinned(build.path(), digest(build.path())).unwrap();
        std::fs::remove_file(&good_ran).unwrap();

        let copy = executable.path().to_path_buf();
        let dir = copy.parent().unwrap();
        std::fs::set_permissions(dir, Permissions::from_mode(0o700)).unwrap();
        let swapped = dir.join("anvil.swap");
        std::fs::write(&swapped, marking_script(PINNED_REPORT, &bad_ran)).unwrap();
        std::fs::set_permissions(&swapped, Permissions::from_mode(0o500)).unwrap();
        std::fs::rename(&swapped, &copy).unwrap();
        std::fs::set_permissions(dir, Permissions::from_mode(0o500)).unwrap();

        match executable.command() {
            // Linux: the open file that was hashed runs, whatever the path now names.
            Ok(mut command) => {
                let out = command.stdin(Stdio::null()).output().unwrap();
                assert!(out.status.success(), "{out:?}");
                assert!(good_ran.exists(), "the hashed bytes ran");
            }
            // Elsewhere: the path no longer names the hashed file, so nothing runs.
            Err(refusal) => assert!(
                !cfg!(target_os = "linux")
                    && matches!(
                        refusal,
                        BinaryRefusal::Staging { .. } | BinaryRefusal::Checksum { .. }
                    ),
                "{refusal:?}"
            ),
        }
        assert!(
            !bad_ran.exists(),
            "the bytes swapped in at the copy's path ran"
        );
    }

    /// P1-3, the path without `/proc`: right before a spawn, the copy's path must still name the
    /// hashed file, owned by this user and read-only, with the pinned digest.
    #[test]
    fn qualify_reverifies_the_copy_path_where_it_cannot_run_the_open_file() {
        let build = fake_build(PINNED_REPORT, 0);
        let pinned = digest(build.path());
        let executable = qualify_as_pinned(build.path(), pinned).unwrap();
        let staged = executable.staged.as_ref().unwrap();
        let copy = executable.path().to_path_buf();
        let dir = copy.parent().unwrap().to_path_buf();
        assert_eq!(staged.reverify(&copy), Ok(()), "the untouched copy passes");

        // Rewritten in place (same file, read-only again): the digest no longer matches.
        std::fs::set_permissions(&copy, Permissions::from_mode(0o700)).unwrap();
        let mut bytes = std::fs::read(&copy).unwrap();
        bytes.extend_from_slice(b"# rewritten\n");
        std::fs::write(&copy, &bytes).unwrap();
        std::fs::set_permissions(&copy, Permissions::from_mode(0o500)).unwrap();
        assert!(
            matches!(staged.reverify(&copy), Err(BinaryRefusal::Checksum { expected, .. }) if expected == pinned),
            "a copy rewritten in place is refused"
        );

        // Another file renamed onto the path: not the file that was hashed.
        std::fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        let swapped = dir.join("anvil.swap");
        std::fs::write(&swapped, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&swapped, Permissions::from_mode(0o500)).unwrap();
        std::fs::rename(&swapped, &copy).unwrap();
        std::fs::set_permissions(&dir, Permissions::from_mode(0o500)).unwrap();
        assert_eq!(
            staged.reverify(&copy),
            Err(BinaryRefusal::Staging {
                kind: io::ErrorKind::PermissionDenied
            }),
            "a file swapped in at the path is refused"
        );
    }

    #[test]
    fn qualify_refuses_another_build_or_no_report() {
        let stock = fake_build(STOCK_REPORT, 0);
        assert!(matches!(
            qualify_as_pinned(stock.path(), digest(stock.path())),
            Err(BinaryRefusal::Build { version, .. }) if version == "1.10.0-stable"
        ));
        let failing = fake_build(PINNED_REPORT, 3);
        assert!(matches!(
            qualify_as_pinned(failing.path(), digest(failing.path())),
            Err(BinaryRefusal::NoVersionReport)
        ));
    }

    #[test]
    fn qualify_reports_a_missing_binary_and_skips_stock_nodes() {
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(
            refusal(&base_aware(empty.path()))
                .filter(|_| cfg!(any(target_os = "linux", target_os = "macos"))),
            Some(BinaryRefusal::Unusable {
                kind: io::ErrorKind::NotFound
            })
        );
        let stock = AnvilNode::Stock {
            bin: empty.path().join("anvil"),
        };
        let executable = stock.qualify().unwrap();
        assert!(
            !executable.is_checked_copy(),
            "stock anvil has no pinned build"
        );
        assert_eq!(executable.path(), empty.path().join("anvil"));
    }

    /// A script that prints `report`, exits 0, and leaves `marker` behind when it runs.
    fn marking_script(report: &str, marker: &Path) -> String {
        format!(
            "#!/bin/sh\ntouch '{}'\nprintf '%s' '{report}'\nexit 0\n",
            marker.display()
        )
    }

    /// Replaces the build's `anvil` by rename, as an attacker with write access to the install
    /// directory would.
    fn swap_in(dir: &Path, script: &str) {
        let staged = dir.join("anvil.swap");
        std::fs::write(&staged, script).unwrap();
        std::fs::set_permissions(&staged, Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&staged, dir.join("anvil")).unwrap();
    }

    /// The node runs the bytes that were checked: a binary swapped into the install directory
    /// after qualification never runs, at launch or ever.
    #[test]
    fn qualify_a_binary_swapped_in_after_qualification_never_runs() {
        let build = tempfile::tempdir().unwrap();
        let good_ran = build.path().join("good-ran");
        let bad_ran = build.path().join("bad-ran");
        swap_in(build.path(), &marking_script(PINNED_REPORT, &good_ran));
        let executable = Arc::new(qualify_as_pinned(build.path(), digest(build.path())).unwrap());
        std::fs::remove_file(&good_ran).unwrap();

        swap_in(build.path(), &marking_script(PINNED_REPORT, &bad_ran));
        let cfg = AnvilLaunchConfig::base_denim_fork(
            build.path().to_path_buf(),
            String::from("http://127.0.0.1:1"),
            BASE_DENIM_PIN,
            build.path().join("cache"),
        );
        let process = NodeProcess::start(&cfg, &executable, 1).unwrap();
        while process.exit_status().unwrap().is_none() {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!bad_ran.exists(), "the swapped-in binary ran");
        assert!(good_ran.exists(), "the qualified bytes ran");
    }

    /// A binary swapped in and out while qualification runs is either refused or never seen: no
    /// qualification ever runs it, and every accepted copy is the pinned bytes.
    #[test]
    fn qualify_a_binary_swapped_during_qualification_never_runs() {
        let build = tempfile::tempdir().unwrap();
        let good_ran = build.path().join("good-ran");
        let bad_ran = build.path().join("bad-ran");
        let good = marking_script(PINNED_REPORT, &good_ran);
        let bad = marking_script(PINNED_REPORT, &bad_ran);
        swap_in(build.path(), &good);
        let pinned = digest(build.path());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let swapper = {
            let (dir, stop) = (build.path().to_path_buf(), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut swaps = 0_u32;
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    let script = if swaps.is_multiple_of(2) { &bad } else { &good };
                    let staged = dir.join(format!("anvil.swap{swaps}"));
                    std::fs::write(&staged, script).unwrap();
                    std::fs::set_permissions(&staged, Permissions::from_mode(0o755)).unwrap();
                    std::fs::rename(&staged, dir.join("anvil")).unwrap();
                    swaps = swaps.wrapping_add(1);
                }
                swaps
            })
        };
        let (mut accepted, mut refused) = (0_u32, 0_u32);
        for _ in 0..60 {
            match qualify_as_pinned(build.path(), pinned) {
                Ok(executable) => {
                    accepted = accepted.saturating_add(1);
                    assert_eq!(sha256_file(executable.path()).unwrap(), pinned);
                }
                Err(BinaryRefusal::Checksum { found, .. }) => {
                    refused = refused.saturating_add(1);
                    assert_ne!(found, pinned);
                }
                Err(other) => assert!(
                    matches!(other, BinaryRefusal::Unusable { .. }),
                    "a swap between rename and open: {other:?}"
                ),
            }
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let swaps = swapper.join().unwrap();
        assert!(swaps > 0, "the binary was swapped");
        assert!(
            !bad_ran.exists(),
            "a swapped-in binary ran ({accepted} accepted, {refused} refused)"
        );
        assert!(
            accepted > 0 && refused > 0,
            "both the pinned and the swapped-in bytes were copied ({accepted} accepted, {refused} refused)"
        );
    }

    /// The harness qualifies a Base-aware node before it launches one, against the digest
    /// compiled in for the platform: a build that is not those bytes never runs at all.
    #[tokio::test]
    async fn qualify_runs_before_spawn() {
        let spawn_refusal = |dir: &Path| {
            let cfg = AnvilLaunchConfig::base_denim_fork(
                dir.to_path_buf(),
                String::from("http://127.0.0.1:1"),
                BASE_DENIM_PIN,
                dir.join("cache"),
            );
            async move {
                match EphemeralAnvilHarness::spawn(cfg).await {
                    Err(ForkProofError::NodeBinary { reason, .. }) => Some(reason),
                    _ => None,
                }
            }
        };
        let unpinned_platform = BASE_ANVIL_BUILD
            .digest_for_platform(std::env::consts::OS, std::env::consts::ARCH)
            .is_none();
        for report in [PINNED_REPORT, STOCK_REPORT] {
            let build = fake_build(report, 0);
            let refused = spawn_refusal(build.path()).await;
            assert!(
                matches!(refused, Some(BinaryRefusal::Checksum { .. }))
                    || (unpinned_platform
                        && matches!(refused, Some(BinaryRefusal::UnpinnedPlatform { .. }))),
                "{refused:?}"
            );
            assert!(
                !ran(build.path()),
                "spawn never ran a build that is not the pin"
            );
        }
    }

    #[tokio::test]
    async fn check_all_live_dedups_identical_pins_and_rejects_conflicting_codehashes() {
        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_base())
            .await
            .unwrap();
        let suite = harness
            .deploy_proof_suite(&crate::harness::workspace_root_dir())
            .await
            .unwrap();

        let p_guard = PinnedContract::new("guard", suite.guard, suite.guard_codehash);
        let p_guard_alias = PinnedContract::new("guard-alias", suite.guard, suite.guard_codehash);
        let p_mc3 = PinnedContract::new("multicall3", suite.multicall3, suite.multicall3_codehash);
        let p_weth = PinnedContract::new("weth", suite.weth, suite.weth_codehash);
        let p_vault = PinnedContract::new("vault", suite.vault, suite.vault_codehash);
        let p_conflict = PinnedContract::new("guard-wrong", suite.guard, B256::repeat_byte(0xAA));

        let head = harness.latest_header().await.unwrap();

        // Empty slice succeeds with zero RPCs.
        PinnedContract::check_all_live(&[], &harness).await.unwrap();
        PinnedContract::check_all_live_at(&[], &harness, &head)
            .await
            .unwrap();

        // Unique pins and duplicate (address, codehash) entries succeed in both small-slice
        // (<= 32) and HashSet (> 32) paths.
        let wave4 = [&p_guard, &p_mc3, &p_weth, &p_vault];
        PinnedContract::check_all_live(&wave4, &harness)
            .await
            .unwrap();
        PinnedContract::check_all_live_at(&[&p_guard, &p_guard_alias, &p_mc3], &harness, &head)
            .await
            .unwrap();

        let mut large_ok: Vec<&PinnedContract> = Vec::with_capacity(40);
        for _ in 0..10 {
            large_ok.extend_from_slice(&wave4);
        }
        PinnedContract::check_all_live_at(&large_ok, &harness, &head)
            .await
            .unwrap();

        // Conflicting codehash for the same address MUST NOT be deduplicated away, in either
        // order and on both small-slice (<= 32) and HashSet (> 32) paths.
        let expected_err = p_conflict.check_live_at(&harness, &head).await.unwrap_err();
        let small_conflict_after =
            PinnedContract::check_all_live_at(&[&p_guard, &p_conflict], &harness, &head)
                .await
                .unwrap_err();
        assert_eq!(
            small_conflict_after.to_string(),
            expected_err.to_string(),
            "conflicting codehash after a valid pin must fail with exact live mismatch"
        );

        let small_conflict_before =
            PinnedContract::check_all_live_at(&[&p_conflict, &p_guard], &harness, &head)
                .await
                .unwrap_err();
        assert_eq!(
            small_conflict_before.to_string(),
            expected_err.to_string(),
            "conflicting codehash before a valid pin must fail immediately"
        );

        let mut large_conflict = large_ok;
        large_conflict.push(&p_conflict);
        let large_conflict_err =
            PinnedContract::check_all_live_at(&large_conflict, &harness, &head)
                .await
                .unwrap_err();
        assert_eq!(
            large_conflict_err.to_string(),
            expected_err.to_string(),
            "conflicting codehash in >32 wave must fail with exact live mismatch"
        );

        harness.finish().await.unwrap();
    }

    #[test]
    fn deduplicate_pins_in_order_preserves_order_and_conflicting_codehashes() {
        let a1 = PinnedContract::new("A1", Address::repeat_byte(0x11), B256::repeat_byte(0xaa));
        let a1_dup = PinnedContract::new(
            "A1-dup",
            Address::repeat_byte(0x11),
            B256::repeat_byte(0xaa),
        );
        let a1_conflict = PinnedContract::new(
            "A1-conflict",
            Address::repeat_byte(0x11),
            B256::repeat_byte(0xbb),
        );
        let b = PinnedContract::new("B", Address::repeat_byte(0x22), B256::repeat_byte(0xcc));

        let small: Vec<&str> = deduplicate_pins_in_order(&[&a1, &a1_dup, &b, &a1_conflict, &b])
            .into_iter()
            .map(|p| p.name)
            .collect();
        assert_eq!(small, ["A1", "B", "A1-conflict"]);

        let mut large_in: Vec<&PinnedContract> = Vec::with_capacity(40);
        for _ in 0..12 {
            large_in.push(&a1);
            large_in.push(&b);
            large_in.push(&a1_dup);
        }
        large_in.push(&a1_conflict);
        let large: Vec<&str> = deduplicate_pins_in_order(&large_in)
            .into_iter()
            .map(|p| p.name)
            .collect();
        assert_eq!(large, ["A1", "B", "A1-conflict"]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn try_join_ordered_bounded_enforces_concurrency_cap_and_first_index_error_order() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Concurrency cap respected while achieving high parallelism on a 32-item wave.
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let futs = (0..32usize).map(|_| {
            let in_flight = Arc::clone(&in_flight);
            let peak = Arc::clone(&peak);
            let completed = Arc::clone(&completed);
            async move {
                let now = in_flight.fetch_add(1, Ordering::AcqRel) + 1;
                peak.fetch_max(now, Ordering::AcqRel);
                tokio::time::sleep(Duration::from_millis(8)).await;
                in_flight.fetch_sub(1, Ordering::AcqRel);
                completed.fetch_add(1, Ordering::AcqRel);
                Ok::<(), usize>(())
            }
        });
        try_join_ordered_bounded(MAX_CONCURRENT_LIVE_PIN_CHECKS, futs)
            .await
            .unwrap();
        assert_eq!(completed.load(Ordering::Acquire), 32);
        let observed_peak = peak.load(Ordering::Acquire);
        assert!(
            (8..=MAX_CONCURRENT_LIVE_PIN_CHECKS).contains(&observed_peak),
            "expected bounded concurrent wave in 8..={MAX_CONCURRENT_LIVE_PIN_CHECKS}, got {observed_peak}"
        );

        // 2. Later index failing earlier in wall-clock time MUST NOT shadow an earlier failing index.
        let err_futs = (0..12usize).map(|idx| async move {
            match idx {
                2 => {
                    tokio::time::sleep(Duration::from_millis(18)).await;
                    Err(2usize)
                }
                5 => {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    Err(5usize)
                }
                _ => {
                    tokio::time::sleep(Duration::from_millis(4)).await;
                    Ok(())
                }
            }
        });
        let err = try_join_ordered_bounded(MAX_CONCURRENT_LIVE_PIN_CHECKS, err_futs)
            .await
            .unwrap_err();
        assert_eq!(err, 2, "must report earliest failing pin in input order");

        // 3. Index 0 failing fast cancels remaining active items without polling queued tail.
        let launched = Arc::new(AtomicUsize::new(0));
        let fast_fail_futs = (0..32usize).map(|idx| {
            let launched = Arc::clone(&launched);
            async move {
                launched.fetch_add(1, Ordering::AcqRel);
                if idx == 0 {
                    Err(0usize)
                } else {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Ok(())
                }
            }
        });
        let started = std::time::Instant::now();
        let err0 = try_join_ordered_bounded(MAX_CONCURRENT_LIVE_PIN_CHECKS, fast_fail_futs)
            .await
            .unwrap_err();
        assert_eq!(err0, 0);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "index-0 failure must short-circuit without waiting for later tasks"
        );
        assert!(
            launched.load(Ordering::Acquire) <= MAX_CONCURRENT_LIVE_PIN_CHECKS,
            "queued tail must not launch after index-0 failure"
        );
    }

    #[tokio::test]
    async fn try_join_ordered_bounded_seven_pin_pruning_repro_resolves_immediately() {
        use std::task::{Context, Waker};

        #[derive(Clone, Copy)]
        enum Outcome {
            ReadyOk,
            ReadyErr(usize),
            ForeverPending,
        }

        struct ScriptedFuture {
            outcome: Outcome,
        }

        impl Future for ScriptedFuture {
            type Output = Result<(), usize>;

            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
                match self.outcome {
                    Outcome::ReadyOk => Poll::Ready(Ok(())),
                    Outcome::ReadyErr(idx) => Poll::Ready(Err(idx)),
                    Outcome::ForeverPending => Poll::Pending,
                }
            }
        }

        // Exact 7-pin repro: indices 0..=3 ready Ok, index 4 ready Err(4), indices 5..=6 always
        // Pending (no wake source). Must resolve to Err(4) on the very first poll with zero hang.
        let make_wave = || {
            [
                Outcome::ReadyOk,
                Outcome::ReadyOk,
                Outcome::ReadyOk,
                Outcome::ReadyOk,
                Outcome::ReadyErr(4),
                Outcome::ForeverPending,
                Outcome::ForeverPending,
            ]
            .into_iter()
            .map(|outcome| ScriptedFuture { outcome })
        };

        let mut single_poll_fut = Box::pin(try_join_ordered_bounded(
            MAX_CONCURRENT_LIVE_PIN_CHECKS,
            make_wave(),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(
            single_poll_fut.as_mut().poll(&mut cx),
            Poll::Ready(Err(4)),
            "7-pin cancellation wave must poll moved survivors and resolve Err(4) in one poll"
        );

        let timed = tokio::time::timeout(
            Duration::from_secs(1),
            try_join_ordered_bounded(MAX_CONCURRENT_LIVE_PIN_CHECKS, make_wave()),
        )
        .await
        .expect("7-pin cancellation wave must not hang");
        assert_eq!(timed, Err(4));
    }

    #[derive(Clone, Copy)]
    enum JoinTestScript {
        OkAt(u8),
        ErrAt(u8),
        ForeverPending,
    }

    struct SteppedJoinFuture {
        idx: usize,
        script: JoinTestScript,
        step: std::rc::Rc<std::cell::Cell<u8>>,
        active_now: std::rc::Rc<std::cell::Cell<usize>>,
        peak_active: std::rc::Rc<std::cell::Cell<usize>>,
        started: bool,
    }

    impl Drop for SteppedJoinFuture {
        fn drop(&mut self) {
            if self.started {
                self.active_now.set(self.active_now.get().saturating_sub(1));
            }
        }
    }

    impl Future for SteppedJoinFuture {
        type Output = Result<(), usize>;

        fn poll(mut self: Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> Poll<Self::Output> {
            if !self.started {
                self.started = true;
                let now = self.active_now.get().saturating_add(1);
                self.active_now.set(now);
                if now > self.peak_active.get() {
                    self.peak_active.set(now);
                }
            }
            let cur = self.step.get();
            match self.script {
                JoinTestScript::OkAt(ready) if cur >= ready => Poll::Ready(Ok(())),
                JoinTestScript::ErrAt(ready) if cur >= ready => Poll::Ready(Err(self.idx)),
                JoinTestScript::OkAt(_)
                | JoinTestScript::ErrAt(_)
                | JoinTestScript::ForeverPending => Poll::Pending,
            }
        }
    }

    #[test]
    fn try_join_ordered_bounded_randomized_permutations_preserve_order_and_never_stall() {
        use std::cell::Cell;
        use std::rc::Rc;
        use std::task::{Context, Waker};

        let mut rng = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next_u64 = || {
            rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        let mut cx = Context::from_waker(Waker::noop());
        for case in 0..400usize {
            let len = usize::try_from(next_u64() % 20).unwrap().saturating_add(1);
            let concurrency = usize::try_from(next_u64() % 16).unwrap().saturating_add(1);
            let mut scripts = Vec::with_capacity(len);
            let mut earliest_err: Option<usize> = None;

            for idx in 0..len {
                let roll = next_u64() % 100;
                let ready_step = u8::try_from(next_u64() % 4).unwrap();
                let script = if earliest_err.is_some() && roll < 35 {
                    JoinTestScript::ForeverPending
                } else if roll < 65 {
                    JoinTestScript::OkAt(ready_step)
                } else {
                    if earliest_err.is_none() {
                        earliest_err = Some(idx);
                    }
                    JoinTestScript::ErrAt(ready_step)
                };
                scripts.push(script);
            }

            let expected: Result<(), usize> = earliest_err.map_or(Ok(()), Err);
            let prefix_len = earliest_err.map_or(scripts.len(), |idx| idx.saturating_add(1));
            let required_step = scripts
                .iter()
                .take(prefix_len)
                .filter_map(|s| match *s {
                    JoinTestScript::OkAt(r) | JoinTestScript::ErrAt(r) => Some(r),
                    JoinTestScript::ForeverPending => None,
                })
                .max()
                .unwrap_or(0);

            let step = Rc::new(Cell::new(0u8));
            let active_now = Rc::new(Cell::new(0usize));
            let peak_active = Rc::new(Cell::new(0usize));
            let futs = scripts
                .iter()
                .copied()
                .enumerate()
                .map(|(idx, script)| SteppedJoinFuture {
                    idx,
                    script,
                    step: Rc::clone(&step),
                    active_now: Rc::clone(&active_now),
                    peak_active: Rc::clone(&peak_active),
                    started: false,
                });

            let mut join_fut = Box::pin(try_join_ordered_bounded(concurrency, futs));
            let mut result = None;
            for cur_step in 0..=4u8 {
                step.set(cur_step);
                if let Poll::Ready(res) = join_fut.as_mut().poll(&mut cx) {
                    result = Some((cur_step, res));
                    break;
                }
                assert!(
                    cur_step < required_step,
                    "case {case} (len={len}, concurrency={concurrency}): stalled at step {cur_step} >= required_step {required_step}"
                );
            }

            assert_eq!(
                result,
                Some((required_step, expected)),
                "case {case} (len={len}, concurrency={concurrency}) resolved unexpectedly"
            );
            assert!(
                peak_active.get() <= concurrency,
                "case {case}: peak concurrency {} exceeded limit {concurrency}",
                peak_active.get()
            );
            drop(join_fut);
            assert_eq!(active_now.get(), 0, "case {case}: leaked active futures");
        }
    }

    #[test]
    fn deduplicate_pins_tiered_boundaries_rehash_and_middle_byte_mutations() {
        let make_pin = |addr_id: usize, code_mid: u8| -> PinnedContract {
            let mut addr = [0_u8; 20];
            let hi = u8::try_from((addr_id >> 8) & 0xFF).unwrap();
            let lo = u8::try_from(addr_id & 0xFF).unwrap();
            if let Some(slot) = addr.get_mut(18) {
                *slot = hi;
            }
            if let Some(slot) = addr.get_mut(19) {
                *slot = lo;
            }
            let mut hash = [0xAA_u8; 32];
            if let Some(slot) = hash.get_mut(15) {
                *slot = code_mid;
            }
            PinnedContract::new("tier_pin", Address::from(addr), B256::from(hash))
        };

        // Test every tier boundary: empty, linear (<=16), stack (<=64), promotion (65), rehash (>128, >256, 600).
        for unique_count in [0_usize, 1, 16, 17, 63, 64, 65, 128, 129, 256, 600] {
            let mut storage = Vec::with_capacity(unique_count.saturating_mul(3));
            for i in 0..unique_count {
                storage.push(make_pin(i, u8::try_from(i & 0xFF).unwrap()));
            }
            // Append distinct-allocation value duplicates in reversed order to verify first-occurrence
            // order AND value-based equality (not just pointer equality).
            for i in (0..unique_count).rev() {
                storage.push(make_pin(i, u8::try_from(i & 0xFF).unwrap()));
            }
            let refs: Vec<&PinnedContract> = storage.iter().collect();
            let deduped = deduplicate_pins_in_order(&refs);
            assert_eq!(deduped.len(), unique_count, "unique_count={unique_count}");
            for (pos, pin) in deduped.iter().enumerate() {
                let expected = make_pin(pos, u8::try_from(pos & 0xFF).unwrap());
                assert_eq!(pin.address, expected.address);
                assert_eq!(pin.codehash, expected.codehash);
            }
        }

        // Same address with codehash differing ONLY in middle byte 15 must remain distinct across
        // both stack (<= 64) and packed heap (> 64) tiers.
        let mut middle_storage = Vec::with_capacity(200);
        for b in 0_u8..100 {
            middle_storage.push(make_pin(7, b));
            middle_storage.push(make_pin(7, b));
        }
        let middle_refs: Vec<&PinnedContract> = middle_storage.iter().collect();
        let middle_deduped = deduplicate_pins_in_order(&middle_refs);
        assert_eq!(middle_deduped.len(), 100);
        for (idx, pin) in middle_deduped.iter().enumerate() {
            let expected_mid = u8::try_from(idx).unwrap();
            assert_eq!(pin.codehash.as_slice().get(15).copied(), Some(expected_mid));
        }
    }
}
