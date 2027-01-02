//! Every Base pin of `contracts/manifest.toml`, verified live at the pin (design §11.8, PR-07
//! row; proofs map G7).
//!
//! The pinned base-anvil node forks Base at block 64,184,800, where every pin of design Appendix
//! A was read and where the manifest's `verified_blocks."8453"` points. For each Base entry the
//! proof reads the code at that block and, by the entry's proxy kind, what the proxy runs (the
//! EIP-1967 implementation slot, the beacon's `implementation()`, the EIP-1167 target, the
//! Compound delegate and unitroller slot), then checks it with the registry's own
//! `verify_live_contract` under the default policies (`RejectSelfDestruct`,
//! `PinImplementationStrict`). A proxy must also run its implementation at the manifest's
//! `implementation` address, the rule hpm-sim applies to a sealed pin (`E3032`): the pinned code at
//! another address does not hold. Data-driven over the manifest: a later pin that verifies is
//! covered without an edit here; a new proxy kind fails to compile until it says what to observe.
//!
//! - A **predicted** entry passes only without code (`E6101`, not deployed) or with exactly its
//!   pinned code; the proof then deploys the guard through `ensure_guard` from a fresh funded key
//!   and verifies the same entry again, so both outcomes are shown live.
//! - An entry with a **`first_block`** (an ERC-721 collection whose operator scan starts there,
//!   DD-45) has no code one block before it and its pinned code at it.
//! - Three limits are printed by name, and each is pinned exactly by a list below, so a new
//!   exception fails the proof until it is named and one that goes away fails it until its name is
//!   dropped:
//!   - an **EIP-2535 diamond** is checked by its own code only, because the manifest pins no
//!     facets ([`FACETLESS_DIAMONDS`]);
//!   - a **beacon proxy whose beacon the manifest does not pin** is checked by its code and its
//!     implementation only ([`UNPINNED_BEACONS`]); the runtime refuses such an entry until the
//!     beacon is pinned;
//!   - the registry's `SELFDESTRUCT` scan reads every byte that is not a push immediate as an
//!     instruction, including the data section and the CBOR metadata solc appends after the
//!     code's final `INVALID`, so a constant or an IPFS hash holding `0xff` reads as `E3033`. Such
//!     an entry passes only when no `0xff` it flags can run (each follows a byte that ends
//!     straight-line flow, with no `JUMPDEST` between) and the codehash and proxy pins then hold
//!     ([`DEAD_BYTE_E3033`]; empty once the scan flags only a `SELFDESTRUCT` that can run).
//!
//! No impersonation or state cheat; the clock is not moved (ADR-003). The only transactions are
//! dev account #0 funding a fresh key and that key deploying the guard.
//!
//! Needs base-anvil installed by `scripts/base-anvil/install.sh` (`BASE_ANVIL_BIN_DIR`, else
//! `${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/v1.5.1`) and `HPM_BASE_FORK_URL`
//! (archive-capable; default `https://mainnet.base.org`, never publicnode).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256, keccak256};
use bytes::Bytes;
use hpm_domain::{Chain, DiagCode, MetamorphicPolicy, ProtocolArchetype};
use hpm_fork_proofs::{
    AnvilLaunchConfig, BASE_DENIM_PIN, EphemeralAnvilHarness, ForkProofError, GuardProvenance,
    base_anvil_bin_dir, base_fork_url, ensure_guard, workspace_root_dir,
};
use hpm_registry::manifest::DeploymentStatus;
use hpm_registry::{
    COMPOUND_UNITROLLER_IMPL_SLOT, COMPTROLLER_IMPL_SELECTOR, ContractRegistry,
    EIP1967_BEACON_SLOT, EIP1967_IMPLEMENTATION_SLOT, IMPLEMENTATION_SELECTOR,
    LiveContractObservation, MutableProxyPolicy, ProxyKind, ProxyVerificationMode, RegistryError,
    VerifiedContract, extract_eip1167_clone_target, scan_evm_bytecode_for_selfdestruct,
    verify_beacon_runtime_bytecode, verify_live_contract,
};
use hpm_rpc::{ErpcClient, SnapshotHeader};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Bounded concurrency for live manifest pin checks so public archive upstreams are not flooded.
const MAX_CONCURRENT_PINS: usize = 6;

/// Base entries the registry's `SELFDESTRUCT` scan flags only on bytes that cannot run: solc's
/// data section or metadata after the code's final `INVALID`. Sorted, as the manifest iterates.
const DEAD_BYTE_E3033: [&str; 6] = [
    "aero_metarouter_base",
    "beefy_clm_vault_base",
    "cctp_v2_message_transmitter_base",
    "moonwell_musdc_base",
    "moonwell_mweth_base",
    "spectra_router_base",
];

/// Base EIP-2535 diamonds whose facets the manifest does not pin.
const FACETLESS_DIAMONDS: [&str; 1] = ["pendle_router_v4_base"];

/// Base beacon proxies whose beacon the manifest does not pin.
const UNPINNED_BEACONS: [&str; 1] = ["beefy_clm_strategy_base"];

/// How much of one manifest entry held at the pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PinOutcome {
    /// The code, and what a proxy runs at its pinned address, is the pinned code.
    Verified,
    /// A beacon proxy whose entry pins no beacon: its code and implementation hold, its beacon is
    /// not checked.
    BeaconUnpinned,
    /// An EIP-2535 diamond: the manifest pins no facets, so its own code is all there is to check.
    DiamondCodeOnly,
    /// A predicted entry whose address holds no code yet (`E6101`).
    PredictedUndeployed,
    /// A predicted entry deployed with exactly its pinned code.
    PredictedDeployed,
}

impl fmt::Display for PinOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Verified => "verified",
            Self::BeaconUnpinned => {
                "beacon proxy, beacon not pinned (code and implementation only)"
            }
            Self::DiamondCodeOnly => "diamond, own code only (no facet pins)",
            Self::PredictedUndeployed => "predicted, no code yet (E6101)",
            Self::PredictedDeployed => "predicted, deployed with the pinned code",
        })
    }
}

/// What the registry's strict `SELFDESTRUCT` scan made of the codes an entry runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SelfDestructScan {
    /// The checks held under `RejectSelfDestruct`.
    Clean,
    /// The scan flagged `0xff` bytes, none of which can run, and the checks then held under the
    /// waived policy.
    DeadBytesOnly,
}

/// How one entry held: what could be checked, and whether that needed the dead-byte waiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Held {
    outcome: PinOutcome,
    scan: SelfDestructScan,
}

impl Held {
    const fn clean(outcome: PinOutcome) -> Self {
        Self {
            outcome,
            scan: SelfDestructScan::Clean,
        }
    }
}

/// What the chain holds for one entry at a block: its code and, by proxy kind, what it runs.
#[derive(Clone, Debug, Default)]
struct Observed {
    code: Bytes,
    implementation: Option<Address>,
    implementation_code: Option<Bytes>,
    unitroller_slot2: Option<Address>,
    beacon: Option<(Address, Bytes)>,
}

impl Observed {
    /// Every code the registry's `SELFDESTRUCT` scan reads for this entry.
    fn scanned_codes(&self) -> impl Iterator<Item = &[u8]> {
        std::iter::once(self.code.as_ref())
            .chain(self.implementation_code.as_deref())
            .chain(self.beacon.as_ref().map(|(_, code)| code.as_ref()))
    }

    fn observation<'a>(&'a self, entry: &VerifiedContract) -> LiveContractObservation<'a> {
        LiveContractObservation {
            address: entry.address,
            expected_codehash: entry.codehash,
            runtime_bytecode: &self.code,
            observed_implementation: self.implementation,
            implementation_runtime_bytecode: self.implementation_code.as_deref(),
            unitroller_slot2_address: self.unitroller_slot2,
            diamond_facets: &[],
        }
    }
}

const JUMPDEST: u8 = 0x5b;
const SELFDESTRUCT: u8 = 0xff;
const PUSH1: u8 = 0x60;
const PUSH32: u8 = 0x7f;

/// Whether no instruction runs straight after `op`: `STOP`, `JUMP`, `RETURN`, `REVERT`,
/// `INVALID`, `SELFDESTRUCT`, or a byte that is no instruction of legacy code up to Osaka, on
/// which the EVM halts as on `INVALID`. What follows runs only where a jump lands.
const fn ends_fallthrough(op: u8) -> bool {
    !matches!(
        op,
        0x01..=0x0b
            | 0x10..=0x1e
            | 0x20
            | 0x30..=0x4a
            | 0x50..=0x55
            | 0x57..=0xa4
            | 0xf0..=0xf2
            | 0xf4..=0xf5
            | 0xfa
    )
}

/// Whether execution can reach a `SELFDESTRUCT` in `code`. The walk is the EVM's own (push
/// immediates skipped, as in jump-destination analysis, and as the registry's scan walks). After a
/// byte that [`ends_fallthrough`], nothing runs until the next `JUMPDEST`, the only place a jump
/// may land; solc puts its data section and metadata there, after the code's final `INVALID`.
fn reachable_selfdestruct(code: &[u8]) -> bool {
    let mut pc = 0_usize;
    let mut live = true;
    while let Some(&op) = code.get(pc) {
        match op {
            SELFDESTRUCT if live => return true,
            JUMPDEST => live = true,
            _ if ends_fallthrough(op) => live = false,
            _ => {}
        }
        let step = match op {
            PUSH1..=PUSH32 => usize::from(op - PUSH1).saturating_add(2),
            _ => 1,
        };
        pc = pc.saturating_add(step);
    }
    false
}

/// Runs `check` under the strict metamorphic policy. A strict `E3033` is accepted only when no
/// code the scan reads holds a `SELFDESTRUCT` that can run, and then `check` must hold under the
/// waived policy (the codehash and proxy pins).
fn with_dead_byte_waiver(
    observed: &Observed,
    check: impl Fn(MetamorphicPolicy) -> Result<(), RegistryError>,
) -> Result<SelfDestructScan, RegistryError> {
    match check(MetamorphicPolicy::RejectSelfDestruct) {
        Ok(()) => Ok(SelfDestructScan::Clean),
        Err(RegistryError::VerificationFailed {
            code: DiagCode::E3033,
            ..
        }) if !observed.scanned_codes().any(reachable_selfdestruct) => {
            check(MetamorphicPolicy::AllowExplicitlyWaived)
                .map(|()| SelfDestructScan::DeadBytesOnly)
        }
        Err(other) => Err(other),
    }
}

/// Checks the beacon an entry pins: observed at the pinned address, with the pinned code. `None`
/// when the entry pins no beacon; half a pin (an address without a codehash, or the reverse) fails
/// as the runtime's beacon rule does (`E3032`).
fn check_pinned_beacon(
    entry: &VerifiedContract,
    observed: &Observed,
) -> Result<Option<SelfDestructScan>, RegistryError> {
    let refused = |detail: &str| RegistryError::VerificationFailed {
        code: DiagCode::E3032,
        address: entry.address,
        detail: format!("{}: {detail}", entry.id),
    };
    match (entry.beacon_address, entry.beacon_codehash) {
        (None, None) => Ok(None),
        (Some(expected), Some(expected_codehash)) => {
            let (beacon, code) = observed
                .beacon
                .as_ref()
                .ok_or_else(|| refused("the entry pins a beacon, but no beacon was observed"))?;
            with_dead_byte_waiver(observed, |policy| {
                verify_beacon_runtime_bytecode(
                    entry.address,
                    *beacon,
                    expected,
                    expected_codehash,
                    code,
                    policy,
                )
                .map(|_| ())
            })
            .map(Some)
        }
        (Some(_), None) | (None, Some(_)) => Err(refused(
            "the entry pins a beacon address or codehash without the other",
        )),
    }
}

/// A proxy runs its implementation at the manifest's `implementation` address, the rule hpm-sim
/// applies to a sealed pin (`E3032`): the pinned implementation code at another address does not
/// hold.
fn check_implementation_address(
    entry: &VerifiedContract,
    verified: Option<Address>,
) -> Result<(), RegistryError> {
    match entry.implementation {
        Some(pinned) if verified != Some(pinned) => Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: entry.address,
            detail: format!(
                "{} runs implementation {verified:?}, not the pinned {pinned}",
                entry.id
            ),
        }),
        _ => Ok(()),
    }
}

/// Verifies one entry against what the chain holds (pure: the reads are in `observed`).
fn verify_entry(entry: &VerifiedContract, observed: &Observed) -> Result<Held, RegistryError> {
    if entry.status == DeploymentStatus::Predicted {
        return match entry.verify_live_code(&observed.code, MetamorphicPolicy::RejectSelfDestruct) {
            Ok(_) => Ok(Held::clean(PinOutcome::PredictedDeployed)),
            Err(RegistryError::VerificationFailed {
                code: DiagCode::E6101,
                ..
            }) => Ok(Held::clean(PinOutcome::PredictedUndeployed)),
            Err(other) => Err(other),
        };
    }
    let mode = match entry.proxy_kind {
        ProxyKind::Eip2535Diamond => ProxyVerificationMode::None,
        _ => entry.default_proxy_verification_mode(Vec::new())?,
    };
    let beacon_scan = check_pinned_beacon(entry, observed)?;
    let proxy_scan = with_dead_byte_waiver(observed, |policy| {
        let receipt = verify_live_contract(
            &mode,
            &observed.observation(entry),
            policy,
            MutableProxyPolicy::PinImplementationStrict,
        )?;
        check_implementation_address(entry, receipt.verified_implementation)
    })?;
    let outcome = match (entry.proxy_kind, beacon_scan) {
        (ProxyKind::Eip2535Diamond, _) => PinOutcome::DiamondCodeOnly,
        (ProxyKind::Eip1967Beacon, None) => PinOutcome::BeaconUnpinned,
        _ => PinOutcome::Verified,
    };
    Ok(Held {
        outcome,
        scan: beacon_scan.map_or(proxy_scan, |scan| scan.max(proxy_scan)),
    })
}

/// The address an address storage slot or ABI `address` word holds; its 12 high bytes must be
/// zero, so a slot or call that returns some other word is refused, not truncated.
fn word_address(word: B256) -> Result<Address, ForkProofError> {
    if word.0.iter().take(12).any(|&byte| byte != 0) {
        return Err(ForkProofError::AssertionFailed {
            detail: format!("{word} holds no address: its 12 high bytes are not zero"),
        });
    }
    Ok(Address::from_word(word))
}

/// The address one ABI-encoded `address` return value holds.
fn returned_address(ret: &[u8]) -> Result<Address, ForkProofError> {
    let word = B256::try_from(ret).map_err(|_| ForkProofError::AssertionFailed {
        detail: format!("expected one 32-byte word, read {} bytes", ret.len()),
    })?;
    word_address(word)
}

/// One manifest entry's reads at `header`, overlapping independent reads via `tokio::try_join!`.
async fn observe(
    rpc: &ErpcClient,
    header: &SnapshotHeader,
    entry: &VerifiedContract,
) -> Result<Observed, ForkProofError> {
    let address = entry.address;
    let code_fut = rpc.get_code_pinned_uncached(header, address);
    let slot = |key: B256| rpc.get_storage_at_pinned(header, address, U256::from_be_bytes(key.0));
    let call = |target: Address, selector: [u8; 4]| {
        rpc.eth_call_pinned(header, target, Bytes::copy_from_slice(&selector))
    };
    let (code, implementation, unitroller_slot2, beacon) = match entry.proxy_kind {
        ProxyKind::None | ProxyKind::Eip2535Diamond | ProxyKind::NativePrecompile => {
            (code_fut.await?, None, None, None)
        }
        ProxyKind::Eip1967 => {
            let (code, impl_slot) = tokio::try_join!(code_fut, slot(EIP1967_IMPLEMENTATION_SLOT))?;
            (code, Some(word_address(impl_slot)?), None, None)
        }
        ProxyKind::Eip1967Beacon => {
            let (code, beacon_slot) = tokio::try_join!(code_fut, slot(EIP1967_BEACON_SLOT))?;
            let beacon = word_address(beacon_slot)?;
            let (beacon_code, impl_ret) = tokio::try_join!(
                rpc.get_code_pinned_uncached(header, beacon),
                call(beacon, IMPLEMENTATION_SELECTOR),
            )?;
            let implementation = returned_address(&impl_ret)?;
            (
                code,
                Some(implementation),
                None,
                Some((beacon, beacon_code)),
            )
        }
        ProxyKind::Eip1167Clone => {
            let code = code_fut.await?;
            let target = extract_eip1167_clone_target(&code);
            (code, target, None, None)
        }
        ProxyKind::CompoundMTokenDelegator => {
            let (code, impl_ret) =
                tokio::try_join!(code_fut, call(address, IMPLEMENTATION_SELECTOR))?;
            (code, Some(returned_address(&impl_ret)?), None, None)
        }
        ProxyKind::CompoundUnitroller => {
            let (code, impl_ret, slot2) = tokio::try_join!(
                code_fut,
                call(address, COMPTROLLER_IMPL_SELECTOR),
                slot(COMPOUND_UNITROLLER_IMPL_SLOT),
            )?;
            (
                code,
                Some(returned_address(&impl_ret)?),
                Some(word_address(slot2)?),
                None,
            )
        }
    };
    let implementation_code = match implementation {
        Some(target) => Some(rpc.get_code_pinned_uncached(header, target).await?),
        None => None,
    };
    Ok(Observed {
        code,
        implementation,
        implementation_code,
        unitroller_slot2,
        beacon,
    })
}

/// Fetches a deduplicated set of block headers under bounded concurrency.
async fn fetch_first_block_headers(
    rpc: &Arc<ErpcClient>,
    sem: &Arc<Semaphore>,
    needed_headers: BTreeSet<(Chain, u64)>,
) -> Result<BTreeMap<(Chain, u64), SnapshotHeader>, ForkProofError> {
    let mut hdr_set = JoinSet::new();
    for (chain, number) in needed_headers {
        let permit =
            Arc::clone(sem)
                .acquire_owned()
                .await
                .map_err(|_| ForkProofError::AssertionFailed {
                    detail: String::from("header concurrency semaphore closed"),
                })?;
        let rpc = Arc::clone(rpc);
        hdr_set.spawn(async move {
            let _permit = permit;
            let header = rpc
                .fetch_snapshot_header(chain, BlockNumberOrTag::Number(number))
                .await?;
            Ok::<_, ForkProofError>(((chain, number), header))
        });
    }
    let mut headers: BTreeMap<(Chain, u64), SnapshotHeader> = BTreeMap::new();
    while let Some(joined) = hdr_set.join_next().await {
        let (key, header) = joined.map_err(|e| ForkProofError::AssertionFailed {
            detail: format!("first_block header task failed: {e}"),
        })??;
        headers.insert(key, header);
    }
    Ok(headers)
}

/// Checks every entry that declares a `first_block`: deduplicates block header fetches and runs
/// the `before` and `at` code reads in bounded parallel waves while preserving deterministic order.
async fn check_first_blocks<'r>(
    rpc: &Arc<ErpcClient>,
    entries: &[&'r VerifiedContract],
) -> Result<Vec<(&'r str, u64)>, ForkProofError> {
    let mut targets: Vec<(usize, &'r VerifiedContract, Chain, u64, u64)> = Vec::new();
    let mut needed_headers: BTreeSet<(Chain, u64)> = BTreeSet::new();
    for (idx, &entry) in entries.iter().enumerate() {
        let Some(first_block) = entry.first_block else {
            continue;
        };
        let before = first_block
            .checked_sub(1)
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: format!("{}: first_block 0 has no block before it", entry.id),
            })?;
        let chain = Chain::from_chain_id(entry.chain_id.0)?;
        needed_headers.insert((chain, before));
        needed_headers.insert((chain, first_block));
        targets.push((idx, entry, chain, before, first_block));
    }
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PINS));
    let headers = fetch_first_block_headers(rpc, &sem, needed_headers).await?;

    let mut code_set = JoinSet::new();
    for &(idx, entry, chain, before, first_block) in &targets {
        let before_hdr =
            *headers
                .get(&(chain, before))
                .ok_or_else(|| ForkProofError::AssertionFailed {
                    detail: format!("missing deduplicated header for block {before}"),
                })?;
        let at_hdr =
            *headers
                .get(&(chain, first_block))
                .ok_or_else(|| ForkProofError::AssertionFailed {
                    detail: format!("missing deduplicated header for block {first_block}"),
                })?;
        let permit = Arc::clone(&sem).acquire_owned().await.map_err(|_| {
            ForkProofError::AssertionFailed {
                detail: String::from("code concurrency semaphore closed"),
            }
        })?;
        let rpc = Arc::clone(rpc);
        let address = entry.address;
        code_set.spawn(async move {
            let _permit = permit;
            let (code_before, code_at) = tokio::try_join!(
                rpc.get_code_pinned_uncached(&before_hdr, address),
                rpc.get_code_pinned_uncached(&at_hdr, address),
            )?;
            Ok::<_, ForkProofError>((idx, code_before, code_at))
        });
    }
    let mut codes: BTreeMap<usize, (Bytes, Bytes)> = BTreeMap::new();
    while let Some(joined) = code_set.join_next().await {
        let (idx, code_before, code_at) =
            joined.map_err(|e| ForkProofError::AssertionFailed {
                detail: format!("first_block code task failed: {e}"),
            })??;
        codes.insert(idx, (code_before, code_at));
    }

    let mut verified = Vec::with_capacity(targets.len());
    for (idx, entry, _, _, first_block) in &targets {
        let (code_before, code_at) =
            codes
                .get(idx)
                .ok_or_else(|| ForkProofError::AssertionFailed {
                    detail: format!("{}: missing first_block code read", entry.id),
                })?;
        let codehash_at = keccak256(code_at);
        if !(code_before.is_empty() && codehash_at == entry.codehash) {
            return Err(ForkProofError::AssertionFailed {
                detail: format!(
                    "{}: first_block {first_block} is not its creation block ({} bytes before, codehash {codehash_at} at it)",
                    entry.id,
                    code_before.len(),
                ),
            });
        }
        verified.push((entry.id.as_str(), *first_block));
    }
    Ok(verified)
}

/// A node forking Base at the pin, from the pinned base-anvil build. Its `--cache-path` (anvil's
/// states directory, which warms nothing, design §11.1) is a fresh temporary directory.
async fn pinned_base_node(
    states: &tempfile::TempDir,
) -> Result<EphemeralAnvilHarness, ForkProofError> {
    EphemeralAnvilHarness::spawn(AnvilLaunchConfig::base_denim_fork(
        base_anvil_bin_dir()?,
        base_fork_url()?,
        BASE_DENIM_PIN,
        states.path().to_path_buf(),
    ))
    .await
}

/// Every Base entry's outcome at the fork block, or why it does not hold.
#[derive(Debug, Default)]
struct Tally<'r> {
    outcomes: BTreeMap<PinOutcome, Vec<&'r str>>,
    /// Every entry that held only past an `E3033` on bytes that cannot run, whatever its outcome.
    dead_byte_waivers: Vec<&'r str>,
    by_kind: BTreeMap<ProxyKind, usize>,
    failures: Vec<String>,
}

impl<'r> Tally<'r> {
    /// Reads and verifies `entries` at `head` under bounded 6-way concurrency (respecting public
    /// upstream rate limits) and records outcomes in exact manifest order. A deployed entry pinned
    /// after the fork block cannot hold there: the fork pin must move first.
    async fn of(
        rpc: &Arc<ErpcClient>,
        head: &SnapshotHeader,
        entries: &[&'r VerifiedContract],
    ) -> Result<Self, ForkProofError> {
        let mut tally = Self::default();
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PINS));
        let mut set = JoinSet::new();
        let mut pre_failed: BTreeMap<usize, String> = BTreeMap::new();
        for (idx, &entry) in entries.iter().enumerate() {
            let count = tally.by_kind.entry(entry.proxy_kind).or_default();
            *count = count.saturating_add(1);
            if entry.status == DeploymentStatus::Deployed
                && entry.verified_at_block > head.block_number
            {
                pre_failed.insert(
                    idx,
                    format!(
                        "{}: pinned at block {}, after the fork block; move the fork pin",
                        entry.id, entry.verified_at_block
                    ),
                );
                continue;
            }
            let permit = Arc::clone(&sem).acquire_owned().await.map_err(|_| {
                ForkProofError::AssertionFailed {
                    detail: String::from("pin concurrency semaphore closed"),
                }
            })?;
            let rpc = Arc::clone(rpc);
            let head = *head;
            let owned = entry.clone();
            set.spawn(async move {
                let _permit = permit;
                let observed = observe(&rpc, &head, &owned).await?;
                Ok::<_, ForkProofError>((idx, verify_entry(&owned, &observed)))
            });
        }
        let mut verdicts: BTreeMap<usize, Result<Held, RegistryError>> = BTreeMap::new();
        while let Some(joined) = set.join_next().await {
            let (idx, verdict) = joined.map_err(|e| ForkProofError::AssertionFailed {
                detail: format!("manifest pin check task failed: {e}"),
            })??;
            verdicts.insert(idx, verdict);
        }
        for (idx, &entry) in entries.iter().enumerate() {
            if let Some(failure) = pre_failed.remove(&idx) {
                tally.failures.push(failure);
                continue;
            }
            match verdicts
                .remove(&idx)
                .ok_or_else(|| ForkProofError::AssertionFailed {
                    detail: format!("{}: missing pin verdict", entry.id),
                })? {
                Ok(verdict) => tally.record(entry.id.as_str(), verdict),
                Err(err) => tally.failures.push(format!("{}: {err}", entry.id)),
            }
        }
        Ok(tally)
    }

    fn record(&mut self, id: &'r str, held: Held) {
        self.outcomes.entry(held.outcome).or_default().push(id);
        if held.scan == SelfDestructScan::DeadBytesOnly {
            self.dead_byte_waivers.push(id);
        }
    }

    fn ids(&self, outcome: PinOutcome) -> &[&'r str] {
        self.outcomes.get(&outcome).map_or(&[], Vec::as_slice)
    }

    fn count(&self, outcome: PinOutcome) -> usize {
        self.ids(outcome).len()
    }

    /// Every entry held, every limit is the named one, and every other entry verified in full.
    fn assert_every_pin_holds(&self, entries: &[&VerifiedContract]) {
        assert!(
            self.failures.is_empty(),
            "pins that do not hold: {:#?}",
            self.failures
        );
        assert_eq!(
            self.dead_byte_waivers, DEAD_BYTE_E3033,
            "exactly these pins hold only past an E3033 on bytes that cannot run"
        );
        assert_eq!(
            self.ids(PinOutcome::DiamondCodeOnly),
            FACETLESS_DIAMONDS,
            "exactly these diamonds are checked by their own code only"
        );
        assert_eq!(
            self.ids(PinOutcome::BeaconUnpinned),
            UNPINNED_BEACONS,
            "exactly these beacon proxies have no beacon pin"
        );
        let predicted = entries
            .iter()
            .filter(|c| c.status == DeploymentStatus::Predicted)
            .count();
        assert_eq!(
            self.count(PinOutcome::PredictedUndeployed),
            predicted,
            "no predicted entry is deployed at the pin"
        );
        assert_eq!(
            self.count(PinOutcome::Verified)
                + FACETLESS_DIAMONDS.len()
                + UNPINNED_BEACONS.len()
                + predicted,
            entries.len(),
            "every other Base pin verifies in full"
        );
    }
}

impl fmt::Display for Tally<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (kind, count) in &self.by_kind {
            writeln!(f, "  proxy kind {kind:?}: {count}")?;
        }
        for (outcome, ids) in &self.outcomes {
            writeln!(f, "  {outcome}: {}", ids.len())?;
            if *outcome != PinOutcome::Verified {
                writeln!(f, "    {}", ids.join(", "))?;
            }
        }
        write!(
            f,
            "  of these, held only past an E3033 on bytes that cannot run: {}\n    {}",
            self.dead_byte_waivers.len(),
            self.dead_byte_waivers.join(", ")
        )
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "live network RPC fork"]
async fn manifest_live_pins_every_base_entry_holds_at_the_pin() {
    let registry =
        ContractRegistry::load_from_dir(&workspace_root_dir().join("contracts")).unwrap();
    let base = Chain::Base.chain_id();
    assert_eq!(
        registry.verified_blocks().get(&base),
        Some(&BASE_DENIM_PIN.number),
        "the manifest's Base pins were read at the fork block"
    );

    let states = tempfile::TempDir::new().unwrap();
    let harness = pinned_base_node(&states).await.unwrap();
    let head = harness.latest_header().await.unwrap();
    assert_eq!(
        (head.block_number, head.block_hash),
        (BASE_DENIM_PIN.number, BASE_DENIM_PIN.hash),
        "the node serves the pin as head"
    );
    let rpc = harness.erpc();

    let entries: Vec<&VerifiedContract> = registry
        .iter_contracts()
        .filter(|c| c.chain_id == base)
        .collect();
    let tally = Tally::of(&rpc, &head, &entries).await.unwrap();
    println!(
        "{} Base entries at block {} ({})",
        entries.len(),
        head.block_number,
        head.block_hash
    );
    println!("{tally}");
    tally.assert_every_pin_holds(&entries);

    let first_blocks = check_first_blocks(&rpc, &entries).await.unwrap();
    for (id, first_block) in &first_blocks {
        println!("  {id} created at its first_block {first_block}");
    }
    assert!(
        !first_blocks.is_empty(),
        "the bound collections name a first block"
    );

    // A predicted guard, deployed by its CREATE2 recipe, then holds exactly its pinned code.
    let guards: Vec<&VerifiedContract> = entries
        .iter()
        .copied()
        .filter(|c| {
            c.status == DeploymentStatus::Predicted
                && c.archetype == ProtocolArchetype::PostConditionGuard
        })
        .collect();
    if !guards.is_empty() {
        let ensured = ensure_guard(&harness, &registry).await.unwrap();
        assert!(
            matches!(ensured.provenance, GuardProvenance::DeployedNow { .. }),
            "the guard was deployed on the fork: {:?}",
            ensured.provenance
        );
        let deployed = harness.latest_header().await.unwrap();
        let after = Tally::of(&rpc, &deployed, &guards).await.unwrap();
        assert_eq!(
            after.count(PinOutcome::PredictedDeployed),
            guards.len(),
            "every predicted guard holds its pinned code once deployed: {after:#?}"
        );
        assert!(after.dead_byte_waivers.is_empty(), "{after:#?}");
        println!(
            "  {} deployed at block {} with its pinned code",
            ensured.address, deployed.block_number
        );
    }
}

#[cfg(test)]
mod offline {
    //! The proof's decisions on canned reads; no node, no network.

    use std::collections::BTreeMap;
    use std::fs;
    use std::sync::OnceLock;

    use hpm_domain::ContractId;
    use hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_RUNTIME_CODE;

    use super::*;

    /// The tail of the Metarouter's runtime at the pin: `INVALID`, then solc's CBOR metadata
    /// (`ipfs` hash, `solc 0.8.36`) and its length `0x0033`. The hash holds `0xff`.
    const METAROUTER_TAIL: &str = "fea2646970667358221220b8a30eb1e02532ff610779827384314975eaddd07be359e3ffd777d2332607ad64736f6c63430008240033";

    /// A data section after the final `INVALID` (solc's constant table: two 32-byte words, one
    /// holding `0xff`), then a metadata trailer without one.
    const DATA_SECTION_TAIL: &str = "fec5a1aadfff9ea4e40a969aa0ca4f2f25d0898edd99413412fb94012f9e54ec8142f9b093e7720646a95b16a9ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef56a36ec0a133fa42db4951702e0f2f268ded6733b1ace7e7c90ec2dc45c58d30a1646970667358221220000000000000000000000000000000000000000000000000000000000000000000000029";

    const VERIFIED: Held = Held::clean(PinOutcome::Verified);

    /// Extracts a JSON string value immediately following `"<key>"` inside a single contract object.
    fn extract_json_str_field<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
        let needle = format!("\"{key}\"");
        let after_key = obj.split_once(&needle)?.1;
        let after_colon = after_key.trim_start().strip_prefix(':')?.trim_start();
        let rest = after_colon.strip_prefix('"')?;
        let end = rest.find('"')?;
        rest.get(..end)
    }

    /// Slices `contracts/manifest.json` down to the manifest header, empty `standards`, and only
    /// the requested `contract_ids` via `str::find` so offline pin tests avoid scanning or
    /// parsing 193 unused contracts and eagerly verifying 344 KiB of unused ABIs per process.
    fn filter_manifest_json_for_ids(raw: &str, contract_ids: &[&str]) -> (String, Vec<String>) {
        let standards_pos = raw.find("\"standards\"").unwrap();
        let tail_after_standards = raw.get(standards_pos..).unwrap();
        let contracts_key_pos = tail_after_standards.find("\"contracts\"").unwrap() + standards_pos;
        let arr_open = raw.get(contracts_key_pos..).unwrap().find('[').unwrap() + contracts_key_pos;
        let contracts_region = raw.get(arr_open..).unwrap();

        let mut out = String::with_capacity(6 * 1024);
        out.push_str(raw.get(..standards_pos).unwrap());
        out.push_str("\"standards\": [], \"contracts\": [");

        let mut abi_paths = Vec::with_capacity(contract_ids.len());
        let mut needle = String::with_capacity(64);
        for (kept, id) in contract_ids.iter().enumerate() {
            needle.clear();
            needle.push_str("\"id\": \"");
            needle.push_str(id);
            needle.push('"');
            let id_pos = contracts_region.find(&needle).unwrap();
            let obj_start = contracts_region
                .get(..id_pos)
                .and_then(|prefix| prefix.rfind('{'))
                .unwrap();
            let obj_tail = contracts_region.get(obj_start..).unwrap();
            let mut in_str = false;
            let mut escaped = false;
            let mut depth = 0usize;
            let mut obj_end = None;
            for (rel, &b) in obj_tail.as_bytes().iter().enumerate() {
                if in_str {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' => depth += 1,
                        b'}' => {
                            depth -= 1;
                            if depth == 0 {
                                obj_end = Some(rel);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
            let obj = obj_tail.get(..=obj_end.unwrap()).unwrap();
            if kept > 0 {
                out.push(',');
            }
            out.push_str(obj);
            if let Some(path) = extract_json_str_field(obj, "abi_path") {
                abi_paths.push(path.to_owned());
            }
        }
        out.push_str("]}");
        (out, abi_paths)
    }

    fn registry() -> &'static ContractRegistry {
        const OFFLINE_CONTRACT_IDS: [&str; 8] = [
            "aero_token_base",
            "gas_price_oracle_base",
            "l1_block_base",
            "moonwell_mweth_base",
            "moonwell_comptroller_base",
            "beefy_clm_strategy_base",
            "pendle_router_v4_base",
            "hpm_post_condition_guard_v1_base",
        ];
        static REGISTRY: OnceLock<ContractRegistry> = OnceLock::new();
        REGISTRY.get_or_init(|| {
            let dir = workspace_root_dir().join("contracts");
            let raw = fs::read_to_string(dir.join("manifest.json")).unwrap();
            let (filtered_json, abi_paths) =
                filter_manifest_json_for_ids(&raw, &OFFLINE_CONTRACT_IDS);
            let mut abis = BTreeMap::new();
            for path in abi_paths {
                // Offline pin tests inspect only verified contract metadata (codehashes, proxy/
                // beacon/diamond pins) and never parse ABIs; `from_in_memory_lazy` validates all
                // manifest pins and ABI path presence without eagerly hashing or parsing ABI JSON.
                abis.entry(path).or_insert_with(String::new);
            }
            ContractRegistry::from_in_memory_lazy(&filtered_json, abis).unwrap()
        })
    }

    fn entry(registry: &ContractRegistry, id: &str) -> VerifiedContract {
        registry
            .get_by_id(&ContractId::new(id).unwrap())
            .unwrap()
            .clone()
    }

    /// `PUSH1 0 PUSH1 0 RETURN` followed by `tail`.
    fn code_with_tail(tail: &str) -> Bytes {
        let mut code = vec![0x60, 0x00, 0x60, 0x00, 0xf3];
        code.extend(hex::decode(tail).unwrap());
        Bytes::from(code)
    }

    fn refused_with(result: &Result<Held, RegistryError>, expected: DiagCode) -> bool {
        matches!(result, Err(RegistryError::VerificationFailed { code, .. }) if *code == expected)
    }

    /// A plain entry pinned to `code`, observed holding `code`.
    fn plain(code: &Bytes) -> (VerifiedContract, Observed) {
        let mut pin = entry(registry(), "aero_token_base");
        pin.codehash = keccak256(code);
        let observed = Observed {
            code: code.clone(),
            ..Observed::default()
        };
        (pin, observed)
    }

    /// The proxy entry `id` pinned to canned proxy and implementation codes, observed running
    /// the pinned implementation code at `implementation`.
    fn proxy_running(
        registry: &ContractRegistry,
        id: &str,
        implementation: Address,
    ) -> (VerifiedContract, Observed) {
        let mut pin = entry(registry, id);
        let proxy_code = code_with_tail("00");
        let implementation_code = code_with_tail("0001");
        pin.codehash = keccak256(&proxy_code);
        pin.implementation_codehash = Some(keccak256(&implementation_code));
        let observed = Observed {
            code: proxy_code,
            implementation: Some(implementation),
            implementation_code: Some(implementation_code),
            unitroller_slot2: (pin.proxy_kind == ProxyKind::CompoundUnitroller)
                .then_some(implementation),
            beacon: None,
        };
        (pin, observed)
    }

    #[test]
    fn bytes_after_a_halt_cannot_run_until_a_jumpdest() {
        // CBOR metadata trailer (`METAROUTER_TAIL`) is stripped by `hpm-registry`'s scanner so
        // `0xff` bytes inside an IPFS metadata hash never trigger a false E3033 positive!
        let meta_code = code_with_tail(METAROUTER_TAIL);
        assert!(
            !scan_evm_bytecode_for_selfdestruct(&meta_code),
            "CBOR metadata trailer {METAROUTER_TAIL} must be stripped before SELFDESTRUCT scan"
        );
        assert!(
            !reachable_selfdestruct(&meta_code),
            "no flagged byte can run"
        );

        // Unreachable non-metadata data section (`DATA_SECTION_TAIL`) before the metadata trailer
        // is still flagged by the flat scanner and proven unreachable by `reachable_selfdestruct`.
        let data_code = code_with_tail(DATA_SECTION_TAIL);
        assert!(
            scan_evm_bytecode_for_selfdestruct(&data_code),
            "the registry's scan flags non-metadata dead data section {DATA_SECTION_TAIL}"
        );
        assert!(
            !reachable_selfdestruct(&data_code),
            "no flagged byte can run"
        );
        assert!(
            reachable_selfdestruct(&code_with_tail("fe5bff")),
            "a JUMPDEST makes what follows reachable"
        );
        assert!(
            !reachable_selfdestruct(&code_with_tail("fe5b2aff")),
            "0x2a is no instruction, so it halts again"
        );
        assert!(
            reachable_selfdestruct(&code_with_tail("fe5b01ff")),
            "ADD runs on"
        );
        assert!(
            reachable_selfdestruct(&[0xff]),
            "a leading SELFDESTRUCT runs"
        );
        assert!(
            reachable_selfdestruct(&[0x60, 0x01, 0x57, 0xff]),
            "JUMPI falls through"
        );
        let push32 = [[0x7f].as_slice(), [0xff; 32].as_slice()].concat();
        assert!(!reachable_selfdestruct(&push32), "a push immediate is data");
        assert!(
            !reachable_selfdestruct(&[0x7f, 0xff]),
            "a truncated push immediate is data"
        );
        assert!(
            !reachable_selfdestruct(&[0xfe, 0x60, 0x5b, 0xff]),
            "a 0x5b push immediate is no JUMPDEST"
        );
        assert!(
            reachable_selfdestruct(&[0x00, 0x5b, 0x5f, 0xff]),
            "PUSH0 runs on"
        );
        assert!(!reachable_selfdestruct(&[]), "empty code runs nothing");
        assert!(!reachable_selfdestruct(&[0xef]), "B20 marker code");
        for op in [
            0x00, 0x56, 0xf3, 0xfd, 0xfe, 0x0c, 0x21, 0x4b, 0xa5, 0xef, 0xf6, 0xfb,
        ] {
            assert!(ends_fallthrough(op), "{op:#04x} ends straight-line flow");
            assert!(
                !reachable_selfdestruct(&[op, 0xff]),
                "{op:#04x} ends straight-line flow"
            );
        }
        for op in [0x01, 0x1e, 0x20, 0x4a, 0x57, 0x5f, 0x80, 0xa4, 0xf1, 0xfa] {
            assert!(!ends_fallthrough(op), "{op:#04x} runs on");
        }
    }

    #[test]
    fn a_selfdestruct_that_can_run_is_not_excused() {
        let code = code_with_tail(&format!("5bff{METAROUTER_TAIL}"));
        assert!(reachable_selfdestruct(&code));
        let (pin, observed) = plain(&code);
        assert!(refused_with(
            &verify_entry(&pin, &observed),
            DiagCode::E3033
        ));

        // A proxy flagged on dead bytes does not excuse an implementation that can self-destruct.
        let registry = registry();
        let id = "gas_price_oracle_base";
        let (mut pin, mut observed) =
            proxy_running(registry, id, entry(registry, id).implementation.unwrap());
        observed.code = code_with_tail(DATA_SECTION_TAIL);
        pin.codehash = keccak256(&observed.code);
        assert_eq!(
            verify_entry(&pin, &observed).unwrap(),
            Held {
                outcome: PinOutcome::Verified,
                scan: SelfDestructScan::DeadBytesOnly
            }
        );
        let live = code_with_tail("5bff");
        pin.implementation_codehash = Some(keccak256(&live));
        observed.implementation_code = Some(live);
        assert!(refused_with(
            &verify_entry(&pin, &observed),
            DiagCode::E3033
        ));
    }

    #[test]
    fn plain_entries_verify_and_a_dead_byte_hit_is_named() {
        for clean_tail in [
            "fea1646970667358221220000000000000000000000000000000000000000000000000000000000000000000000029",
            METAROUTER_TAIL,
        ] {
            let (pin, observed) = plain(&code_with_tail(clean_tail));
            assert_eq!(verify_entry(&pin, &observed).unwrap(), VERIFIED);
        }

        let (pin, observed) = plain(&code_with_tail(DATA_SECTION_TAIL));
        assert_eq!(
            verify_entry(&pin, &observed).unwrap(),
            Held {
                outcome: PinOutcome::Verified,
                scan: SelfDestructScan::DeadBytesOnly
            }
        );
    }

    #[test]
    fn a_dead_byte_hit_does_not_excuse_other_code() {
        let flagged = code_with_tail(DATA_SECTION_TAIL);
        let (mut pin, observed) = plain(&flagged);
        pin.codehash = keccak256(b"other code");
        assert!(refused_with(
            &verify_entry(&pin, &observed),
            DiagCode::E3031
        ));
    }

    #[test]
    fn a_drifted_implementation_fails_its_proxy_pin() {
        let registry = registry();
        let id = "gas_price_oracle_base";
        let (pin, mut observed) =
            proxy_running(registry, id, entry(registry, id).implementation.unwrap());
        assert_eq!(verify_entry(&pin, &observed).unwrap(), VERIFIED);
        observed.implementation_code = Some(Bytes::from_static(&[0x60, 0x00]));
        assert!(refused_with(
            &verify_entry(&pin, &observed),
            DiagCode::E3032
        ));
    }

    /// The pinned implementation code is not enough: it must run at the pinned address.
    #[test]
    fn a_moved_implementation_fails_its_address_pin() {
        let registry = registry();
        for (id, kind, outcome) in [
            (
                "gas_price_oracle_base",
                ProxyKind::Eip1967,
                PinOutcome::Verified,
            ),
            ("l1_block_base", ProxyKind::Eip1967, PinOutcome::Verified),
            (
                "moonwell_mweth_base",
                ProxyKind::CompoundMTokenDelegator,
                PinOutcome::Verified,
            ),
            (
                "moonwell_comptroller_base",
                ProxyKind::CompoundUnitroller,
                PinOutcome::Verified,
            ),
            (
                "beefy_clm_strategy_base",
                ProxyKind::Eip1967Beacon,
                PinOutcome::BeaconUnpinned,
            ),
        ] {
            let pinned = entry(registry, id).implementation.unwrap();
            let (pin, at_pin) = proxy_running(registry, id, pinned);
            assert_eq!(pin.proxy_kind, kind, "{id}");
            assert_eq!(
                verify_entry(&pin, &at_pin).unwrap(),
                Held::clean(outcome),
                "{id} at its pinned address"
            );
            let elsewhere = Address::repeat_byte(0x99);
            assert_ne!(pinned, elsewhere);
            let (pin, moved) = proxy_running(registry, id, elsewhere);
            assert!(
                refused_with(&verify_entry(&pin, &moved), DiagCode::E3032),
                "{id} with its implementation code at {elsewhere}"
            );
        }
    }

    /// A beacon proxy whose entry pins its beacon (PR-11's Makina rows): proxy, beacon and
    /// implementation codes, each pinned by hash.
    fn pinned_beacon_proxy(beacon_code: &Bytes) -> (VerifiedContract, Observed) {
        let registry = registry();
        let implementation = Address::repeat_byte(0x1e);
        let (mut pin, mut observed) =
            proxy_running(registry, "beefy_clm_strategy_base", implementation);
        assert_eq!(pin.proxy_kind, ProxyKind::Eip1967Beacon);
        let beacon = Address::repeat_byte(0xbe);
        pin.implementation = Some(implementation);
        pin.beacon_address = Some(beacon);
        pin.beacon_codehash = Some(keccak256(beacon_code));
        observed.beacon = Some((beacon, beacon_code.clone()));
        (pin, observed)
    }

    #[test]
    fn a_pinned_beacon_holds_only_at_its_address_with_its_code() {
        let beacon_code = code_with_tail("000002");
        let (pin, observed) = pinned_beacon_proxy(&beacon_code);
        assert_eq!(verify_entry(&pin, &observed).unwrap(), VERIFIED);

        let mut elsewhere = observed.clone();
        elsewhere.beacon = Some((Address::repeat_byte(0xbf), beacon_code));
        let mut other_code = observed.clone();
        other_code.beacon = Some((Address::repeat_byte(0xbe), code_with_tail("000003")));
        let mut missing = observed.clone();
        missing.beacon = None;
        for drifted in [elsewhere, other_code, missing] {
            assert!(refused_with(&verify_entry(&pin, &drifted), DiagCode::E3032));
        }

        let mut half = pin;
        half.beacon_codehash = None;
        assert!(
            refused_with(&verify_entry(&half, &observed), DiagCode::E3032),
            "a beacon address without its codehash"
        );
    }

    #[test]
    fn a_beacon_flagged_on_dead_bytes_is_named() {
        let beacon_code = code_with_tail(DATA_SECTION_TAIL);
        let (pin, observed) = pinned_beacon_proxy(&beacon_code);
        assert_eq!(
            verify_entry(&pin, &observed).unwrap(),
            Held {
                outcome: PinOutcome::Verified,
                scan: SelfDestructScan::DeadBytesOnly
            }
        );
    }

    /// A beacon proxy whose entry pins no beacon is not reported as verified, whatever beacon
    /// the chain shows; the runtime's own beacon rule refuses the entry.
    #[test]
    fn an_unpinned_beacon_is_named_not_verified() {
        let registry = registry();
        let id = "beefy_clm_strategy_base";
        let manifest = entry(registry, id);
        assert_eq!(
            (manifest.beacon_address, manifest.beacon_codehash),
            (None, None)
        );
        assert!(manifest.validate_beacon_pin(None, None).is_err());
        let (pin, mut observed) = proxy_running(registry, id, manifest.implementation.unwrap());
        for beacon in [
            None,
            Some((Address::repeat_byte(0xab), code_with_tail("07"))),
        ] {
            observed.beacon = beacon;
            assert_eq!(
                verify_entry(&pin, &observed).unwrap(),
                Held::clean(PinOutcome::BeaconUnpinned)
            );
        }
    }

    #[test]
    fn a_diamond_is_checked_by_its_own_code_and_its_waiver_is_named() {
        let registry = registry();
        let mut pin = entry(registry, "pendle_router_v4_base");
        assert_eq!(pin.proxy_kind, ProxyKind::Eip2535Diamond);
        let code = code_with_tail("00");
        pin.codehash = keccak256(&code);
        let observed = Observed {
            code,
            ..Observed::default()
        };
        assert_eq!(
            verify_entry(&pin, &observed).unwrap(),
            Held::clean(PinOutcome::DiamondCodeOnly)
        );

        let flagged = code_with_tail(DATA_SECTION_TAIL);
        pin.codehash = keccak256(&flagged);
        let observed = Observed {
            code: flagged,
            ..Observed::default()
        };
        let held = verify_entry(&pin, &observed).unwrap();
        assert_eq!(
            held,
            Held {
                outcome: PinOutcome::DiamondCodeOnly,
                scan: SelfDestructScan::DeadBytesOnly
            }
        );
        let mut tally = Tally::default();
        tally.record("pendle_router_v4_base", held);
        assert_eq!(
            tally.ids(PinOutcome::DiamondCodeOnly),
            ["pendle_router_v4_base"]
        );
        assert_eq!(tally.dead_byte_waivers, ["pendle_router_v4_base"]);
    }

    #[test]
    fn a_predicted_entry_passes_without_code_or_with_its_pinned_code_only() {
        let guard = entry(registry(), "hpm_post_condition_guard_v1_base");
        assert_eq!(guard.status, DeploymentStatus::Predicted);
        let holding = |code: Bytes| Observed {
            code,
            ..Observed::default()
        };
        assert_eq!(
            verify_entry(&guard, &holding(Bytes::new())).unwrap(),
            Held::clean(PinOutcome::PredictedUndeployed)
        );
        assert_eq!(
            verify_entry(
                &guard,
                &holding(Bytes::from_static(HPM_POST_CONDITION_GUARD_RUNTIME_CODE))
            )
            .unwrap(),
            Held::clean(PinOutcome::PredictedDeployed)
        );
        assert!(refused_with(
            &verify_entry(&guard, &holding(code_with_tail("00"))),
            DiagCode::E3031
        ));
    }

    #[test]
    fn a_word_holds_exactly_one_address() {
        let address = Address::repeat_byte(0x11);
        assert_eq!(word_address(address.into_word()).unwrap(), address);
        assert_eq!(
            returned_address(address.into_word().as_slice()).unwrap(),
            address
        );
        assert!(
            word_address(B256::repeat_byte(0xff)).is_err(),
            "a word with non-zero high bytes holds no address"
        );
        let dirty = [[0x01].as_slice(), [0x00; 11].as_slice(), address.as_slice()].concat();
        assert!(
            word_address(B256::try_from(dirty.as_slice()).unwrap()).is_err(),
            "one non-zero high byte is enough"
        );
        assert!(returned_address(&[0x11; 31]).is_err());
        assert!(returned_address(&[0x00; 64]).is_err());
    }
}
