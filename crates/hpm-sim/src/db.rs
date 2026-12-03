//! Static-dispatch local REVM state backends (zero `dyn`):
//!
//! 1. [`OfflineWitnessDb`]: deterministic, immutable-snapshot-backed in-memory state witness DB.
//! 2. [`ErpcForkDb`]: EIP-1898 block-hash-pinned RPC-only DB wrapping [`hpm_rpc::ErpcClient`]
//!    with snapshot-keyed caching and deadlock-free dedicated-thread async bridging.
//! 3. [`SimBackendDb`]: closed enum uniting both backends behind [`revm::DatabaseRef`] and wrapped
//!    in per-candidate [`revm::database::CacheDB`] write overlays.

use core::fmt;
use std::collections::BTreeMap;
use std::sync::{Arc, mpsc};
use std::thread;

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256, keccak256};
use hpm_rpc::{ErpcClient, PinnedGasQuote, SnapshotHeader};
use parking_lot::RwLock;
use revm::DatabaseRef;
use revm::database::CacheDB;
use revm::state::{AccountInfo, Bytecode};

use crate::error::SimError;

/// Policy controlling how [`OfflineWitnessDb`] responds when REVM requests an account that was not
/// explicitly registered in the witness snapshot.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed witness miss handling policy ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WitnessMissPolicy {
    /// Strict fail-closed (`SPEC-03 §1` default): any unwitnessed account, codehash, or block hash
    /// returns `Err(SimError::MissingWitness)` — NEVER a silent empty account.
    FailClosed,
    /// Treats unwitnessed non-contract accounts (e.g., fresh recipient EOAs or block fee vaults in
    /// unit tests) as empty accounts (`Ok(None)`), while still failing closed on missing codehashes.
    AllowEmptyAccountLookup,
}

/// Immutable base state snapshot shared across concurrent candidate REVM simulations via `Arc`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OfflineWitnessSnapshot {
    /// Optional pinned block header this offline witness state was captured at (`FC-08`).
    /// When `Some(hdr)`, `Simulator::simulate_bundle` enforces exact header equality against
    /// `req.header` and `bundle.block_ref` (rejecting mismatched block A DB vs block B header!).
    pub pinned_header: Option<SnapshotHeader>,
    /// Pinned account states (`balance`, `nonce`, `code_hash`, optional inline `code`).
    pub accounts: BTreeMap<Address, AccountInfo>,
    /// Runtime bytecodes indexed by `keccak256(bytecode)`.
    pub code_by_hash: BTreeMap<B256, Bytecode>,
    /// Contract storage slots `(address, slot) -> value`.
    pub storage: BTreeMap<(Address, U256), U256>,
    /// Historical block hashes indexed by block number (for `BLOCKHASH` opcode).
    pub block_hashes: BTreeMap<u64, B256>,
}

impl OfflineWitnessSnapshot {
    /// Creates an empty witness snapshot.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty witness snapshot pinned explicitly to `header` (`FC-08`).
    #[must_use]
    pub fn pinned_to(header: SnapshotHeader) -> Self {
        let mut snap = Self {
            pinned_header: Some(header),
            ..Self::default()
        };
        if header.block_number > 0 {
            snap.block_hashes
                .insert(header.block_number.saturating_sub(1), header.parent_hash);
        }
        snap.block_hashes
            .insert(header.block_number, header.block_hash);
        snap
    }

    /// Pins this snapshot to `header` (`FC-08`) and seeds `header.block_hash` / `parent_hash`.
    pub fn set_pinned_header(&mut self, header: SnapshotHeader) -> &mut Self {
        self.pinned_header = Some(header);
        if header.block_number > 0 {
            self.block_hashes
                .insert(header.block_number.saturating_sub(1), header.parent_hash);
        }
        self.block_hashes
            .insert(header.block_number, header.block_hash);
        self
    }

    /// Registers an EOA with `balance` and `nonce`.
    pub fn insert_eoa(&mut self, address: Address, balance: U256, nonce: u64) -> &mut Self {
        let info = AccountInfo {
            balance,
            nonce,
            code_hash: revm::primitives::KECCAK_EMPTY,
            code: None,
            ..AccountInfo::default()
        };
        self.accounts.insert(address, info);
        self
    }

    /// Registers an explicitly witnessed empty account (balance 0, nonce 0, empty code).
    pub fn insert_empty_account(&mut self, address: Address) -> &mut Self {
        self.insert_eoa(address, U256::ZERO, 0)
    }

    /// Registers a deployed contract using checked bytecode decoding (`Bytecode::new_raw_checked`),
    /// returning a typed [`SimError::InvalidTxEnv`] instead of panicking on malformed EIP-7702 /
    /// EOF delegation bytecode (`FC-08`).
    ///
    /// # Errors
    ///
    /// Returns [`SimError::InvalidTxEnv`] if `runtime_bytecode` fails REVM bytecode validation.
    pub fn try_insert_contract(
        &mut self,
        address: Address,
        runtime_bytecode: &[u8],
        balance: U256,
        nonce: u64,
    ) -> Result<B256, SimError> {
        let code_hash = keccak256(runtime_bytecode);
        let bytecode = Bytecode::new_raw_checked(AlloyBytes::copy_from_slice(runtime_bytecode))
            .map_err(|e| {
                SimError::InvalidTxEnv(format!(
                    "malformed contract/delegation bytecode at {address}: {e:?}"
                ))
            })?;
        self.code_by_hash.insert(code_hash, bytecode.clone());
        let info = AccountInfo {
            balance,
            nonce,
            code_hash,
            code: Some(bytecode),
            ..AccountInfo::default()
        };
        self.accounts.insert(address, info);
        Ok(code_hash)
    }

    /// Registers a deployed contract with exact runtime bytecode, balance, and nonce.
    ///
    /// Automatically computes `keccak256(runtime_bytecode)` and indexes the bytecode in
    /// `code_by_hash`. Falls back to raw legacy bytecode storage if `runtime_bytecode` is an
    /// intentionally malformed delegation byte sequence in negative security tests (use
    /// [`Self::try_insert_contract`] when strict decode rejection is desired).
    pub fn insert_contract(
        &mut self,
        address: Address,
        runtime_bytecode: &[u8],
        balance: U256,
        nonce: u64,
    ) -> B256 {
        let code_hash = keccak256(runtime_bytecode);
        let raw = AlloyBytes::copy_from_slice(runtime_bytecode);
        let bytecode =
            Bytecode::new_raw_checked(raw.clone()).unwrap_or_else(|_| Bytecode::new_legacy(raw));
        self.code_by_hash.insert(code_hash, bytecode.clone());
        let info = AccountInfo {
            balance,
            nonce,
            code_hash,
            code: Some(bytecode),
            ..AccountInfo::default()
        };
        self.accounts.insert(address, info);
        code_hash
    }

    /// Registers a raw storage slot value for `address`.
    pub fn insert_storage(&mut self, address: Address, slot: U256, value: U256) -> &mut Self {
        self.storage.insert((address, slot), value);
        self
    }

    /// Registers a historical block hash for `BLOCKHASH(number)`.
    pub fn insert_block_hash(&mut self, block_number: u64, hash: B256) -> &mut Self {
        self.block_hashes.insert(block_number, hash);
        self
    }
}

/// Deterministic, air-gapped in-memory state database backed by an immutable
/// `Arc<OfflineWitnessSnapshot>`.
///
/// Cloning is `O(1)` (`Arc::clone`), allowing parallel candidate simulations to share a single
/// base snapshot while isolating mutations in per-candidate [`CacheDB`] overlays.
#[derive(Clone, Debug)]
pub struct OfflineWitnessDb {
    snapshot: Arc<OfflineWitnessSnapshot>,
    miss_policy: WitnessMissPolicy,
}

impl OfflineWitnessDb {
    /// Creates an [`OfflineWitnessDb`] wrapping `snapshot` with explicit [`WitnessMissPolicy`].
    #[must_use]
    pub fn new(snapshot: OfflineWitnessSnapshot, miss_policy: WitnessMissPolicy) -> Self {
        Self {
            snapshot: Arc::new(snapshot),
            miss_policy,
        }
    }

    /// Creates an [`OfflineWitnessDb`] from a pre-shared `Arc<OfflineWitnessSnapshot>`.
    #[must_use]
    pub const fn from_shared(
        snapshot: Arc<OfflineWitnessSnapshot>,
        miss_policy: WitnessMissPolicy,
    ) -> Self {
        Self {
            snapshot,
            miss_policy,
        }
    }

    /// Borrows the underlying immutable witness snapshot.
    #[must_use]
    pub fn snapshot(&self) -> &OfflineWitnessSnapshot {
        &self.snapshot
    }

    /// Returns the configured miss policy.
    #[must_use]
    pub const fn miss_policy(&self) -> WitnessMissPolicy {
        self.miss_policy
    }
}

impl DatabaseRef for OfflineWitnessDb {
    type Error = SimError;

    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        if let Some(info) = self.snapshot.accounts.get(&address) {
            return Ok(Some(info.clone()));
        }
        match self.miss_policy {
            WitnessMissPolicy::FailClosed => Err(SimError::MissingWitness {
                key: format!("account:{address}"),
            }),
            WitnessMissPolicy::AllowEmptyAccountLookup => Ok(None),
        }
    }

    fn code_by_hash_ref(&self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        if code_hash == revm::primitives::KECCAK_EMPTY || code_hash == B256::ZERO {
            return Ok(Bytecode::default());
        }
        self.snapshot
            .code_by_hash
            .get(&code_hash)
            .cloned()
            .ok_or_else(|| SimError::MissingWitness {
                key: format!("code_hash:{code_hash}"),
            })
    }

    fn storage_ref(&self, address: Address, index: U256) -> Result<U256, Self::Error> {
        if let Some(&val) = self.snapshot.storage.get(&(address, index)) {
            return Ok(val);
        }
        if self.snapshot.accounts.contains_key(&address)
            || self.miss_policy == WitnessMissPolicy::AllowEmptyAccountLookup
        {
            return Ok(U256::ZERO);
        }
        Err(SimError::MissingWitness {
            key: format!("storage:{address}:{index}"),
        })
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        self.snapshot
            .block_hashes
            .get(&number)
            .copied()
            .ok_or_else(|| SimError::MissingWitness {
                key: format!("block_hash:{number}"),
            })
    }
}

/// Snapshot-keyed shared cache for [`ErpcForkDb`].
#[derive(Debug, Default)]
struct ForkStateCache {
    accounts: BTreeMap<Address, AccountInfo>,
    code_by_hash: BTreeMap<B256, Bytecode>,
    storage: BTreeMap<(Address, U256), U256>,
    block_hashes: BTreeMap<u64, B256>,
}

/// Request sent to the dedicated OS-thread Tokio runtime bridging sync REVM DB reads to async
/// [`ErpcClient`] calls without ever calling `block_on` on a caller's Tokio reactor worker.
enum BridgeRequest {
    Basic {
        address: Address,
        reply: mpsc::SyncSender<Result<Option<AccountInfo>, SimError>>,
    },
    Storage {
        address: Address,
        slot: U256,
        reply: mpsc::SyncSender<Result<U256, SimError>>,
    },
    BlockHash {
        number: u64,
        reply: mpsc::SyncSender<Result<Vec<(u64, B256)>, SimError>>,
    },
    PinnedGasQuote {
        reply: mpsc::SyncSender<Result<PinnedGasQuote, SimError>>,
    },
    VerifyHeaderCanonical {
        reply: mpsc::SyncSender<Result<(), SimError>>,
    },
}

/// Dedicated background bridge runtime for deadlock-free sync-to-async RPC fetches (`SPEC-03 §2.2`).
struct ErpcDbBridge {
    tx: mpsc::Sender<BridgeRequest>,
}

impl fmt::Debug for ErpcDbBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErpcDbBridge").finish_non_exhaustive()
    }
}

impl ErpcDbBridge {
    fn spawn(client: Arc<ErpcClient>, header: SnapshotHeader) -> Result<Self, SimError> {
        let (tx, rx) = mpsc::channel::<BridgeRequest>();
        thread::Builder::new()
            .name(format!("hpm-erpc-db-{}", header.chain.chain_id().0))
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                while let Ok(req) = rx.recv() {
                    match req {
                        BridgeRequest::Basic { address, reply } => {
                            let res = rt.block_on(fetch_basic_pinned(&client, &header, address));
                            let _ = reply.send(res);
                        }
                        BridgeRequest::Storage {
                            address,
                            slot,
                            reply,
                        } => {
                            let res =
                                rt.block_on(fetch_storage_pinned(&client, &header, address, slot));
                            let _ = reply.send(res);
                        }
                        BridgeRequest::BlockHash { number, reply } => {
                            let res =
                                rt.block_on(fetch_ancestor_block_hashes(&client, &header, number));
                            let _ = reply.send(res);
                        }
                        BridgeRequest::PinnedGasQuote { reply } => {
                            let quote = rt
                                .block_on(client.fetch_pinned_gas_quote(&header))
                                .map_err(|error| SimError::RpcUnavailable {
                                    chain: header.chain,
                                    block_hash: header.block_hash,
                                    reason: error.to_string(),
                                });
                            let _ = reply.send(quote);
                        }
                        BridgeRequest::VerifyHeaderCanonical { reply } => {
                            let res = rt.block_on(verify_header_canonical_pinned(&client, &header));
                            let _ = reply.send(res);
                        }
                    }
                }
            })
            .map_err(|e| {
                SimError::EvmExecutionError(format!("failed spawning eRPC bridge: {e}"))
            })?;
        Ok(Self { tx })
    }
}

async fn verify_header_canonical_pinned(
    client: &ErpcClient,
    header: &SnapshotHeader,
) -> Result<(), SimError> {
    client
        .verify_header_canonical(header)
        .await
        .map_err(|e| match e {
            hpm_rpc::RpcError::ReorgDetected {
                expected, observed, ..
            } => SimError::ReorgDetected { expected, observed },
            other => SimError::RpcUnavailable {
                chain: header.chain,
                block_hash: header.block_hash,
                reason: other.to_string(),
            },
        })
}

async fn fetch_basic_pinned(
    client: &ErpcClient,
    header: &SnapshotHeader,
    address: Address,
) -> Result<Option<AccountInfo>, SimError> {
    let balance = client
        .get_balance_pinned(header, address)
        .await
        .map_err(|e| SimError::RpcUnavailable {
            chain: header.chain,
            block_hash: header.block_hash,
            reason: e.to_string(),
        })?;
    let code_bytes =
        client
            .get_code_pinned(header, address)
            .await
            .map_err(|e| SimError::RpcUnavailable {
                chain: header.chain,
                block_hash: header.block_hash,
                reason: e.to_string(),
            })?;
    // FC-08 (M13): ALWAYS fetch exact EIP-1898 block-hash-pinned `eth_getTransactionCount` rather
    // than accepting caller-supplied nonce overrides!
    let nonce = client
        .get_transaction_count_pinned(header, address)
        .await
        .map_err(|e| SimError::RpcUnavailable {
            chain: header.chain,
            block_hash: header.block_hash,
            reason: e.to_string(),
        })?;
    let is_contract = !code_bytes.is_empty();
    if is_contract {
        let code_hash = keccak256(&code_bytes);
        let bytecode = Bytecode::new_raw_checked(AlloyBytes::copy_from_slice(&code_bytes))
            .map_err(|e| {
                SimError::EvmExecutionError(format!(
                    "malformed contract/delegation bytecode from eRPC at {address}: {e:?}"
                ))
            })?;
        Ok(Some(AccountInfo {
            balance,
            nonce,
            code_hash,
            code: Some(bytecode),
            ..AccountInfo::default()
        }))
    } else if balance.is_zero() && nonce == 0 {
        // On standalone Base nodes (such as official Foundry `anvil --chain-id 8453` built with
        // `--features base`), `apply_base_genesis` seeds `Predeploys::L1_BLOCK_INFO`
        // (`0x4200...0015`) with `AccountInfo::default()` (empty bytecode, zero balance, zero
        // nonce) plus non-zero Fjord/Ecotone L1 fee storage slots (`1`, `3`, `7`). Returning
        // `Ok(None)` causes `revm::database::CacheDB::storage` to mark the account `NotExisting`
        // and short-circuit every `eth_getStorageAt` read to `0`, silently dropping Base L1 DA
        // fees. Returning `Ok(Some(AccountInfo::default()))` preserves empty-account EVM semantics
        // while ensuring `CacheDB::storage` always queries EIP-1898 `eth_getStorageAt` on
        // `BASE_L1_BLOCK_PREDEPLOY`.
        if header.chain == hpm_domain::Chain::Base
            && address == crate::chain_rules::BASE_L1_BLOCK_PREDEPLOY
        {
            Ok(Some(AccountInfo::default()))
        } else {
            Ok(None)
        }
    } else {
        Ok(Some(AccountInfo {
            balance,
            nonce,
            code_hash: revm::primitives::KECCAK_EMPTY,
            code: None,
            ..AccountInfo::default()
        }))
    }
}

async fn fetch_storage_pinned(
    client: &ErpcClient,
    header: &SnapshotHeader,
    address: Address,
    slot: U256,
) -> Result<U256, SimError> {
    let word = client
        .get_storage_at_pinned(header, address, slot)
        .await
        .map_err(|e| SimError::RpcUnavailable {
            chain: header.chain,
            block_hash: header.block_hash,
            reason: e.to_string(),
        })?;
    Ok(U256::from_be_bytes(word.0))
}

/// Resolves ancestor block hashes strictly by walking `parent_hash` links via
/// `ErpcClient::fetch_block_by_hash` from the pinned `header` (`FC-08`: immune to block-number
/// reorgs and never uses unpinned `eth_getBlockByNumber`!).
async fn fetch_ancestor_block_hashes(
    client: &ErpcClient,
    header: &SnapshotHeader,
    target_number: u64,
) -> Result<Vec<(u64, B256)>, SimError> {
    // EVM `BLOCKHASH(n)` is only defined for the last 256 ancestor blocks (`[H - 256, H - 1]`).
    if target_number == header.block_number {
        return Ok(vec![(header.block_number, header.block_hash)]);
    }
    if target_number > header.block_number
        || header.block_number.saturating_sub(target_number) > 256
    {
        return Ok(vec![(target_number, B256::ZERO)]);
    }

    let mut chain_links = Vec::new();
    let mut cur_number = header.block_number.saturating_sub(1);
    let mut cur_hash = header.parent_hash;
    chain_links.push((cur_number, cur_hash));

    while cur_number > target_number {
        let blk = client
            .fetch_block_by_hash(header.chain, cur_hash)
            .await
            .map_err(|e| SimError::RpcUnavailable {
                chain: header.chain,
                block_hash: header.block_hash,
                reason: e.to_string(),
            })?;
        if blk.block_number != cur_number {
            return Err(SimError::ReorgDetected {
                expected: cur_hash,
                observed: blk.block_hash,
            });
        }
        cur_number = cur_number.saturating_sub(1);
        cur_hash = blk.parent_hash;
        chain_links.push((cur_number, cur_hash));
    }

    Ok(chain_links)
}

#[derive(Debug)]
struct ErpcForkInner {
    header: SnapshotHeader,
    bridge: ErpcDbBridge,
    cache: RwLock<ForkStateCache>,
    known_nonces: BTreeMap<Address, u64>,
    gas_quote: parking_lot::Mutex<Option<PinnedGasQuote>>,
}

/// EIP-1898 block-hash-pinned RPC-only REVM state database wrapping [`ErpcClient`].
///
/// Uses a single shared `Arc` over a snapshot-keyed `parking_lot::RwLock` cache and a dedicated
/// OS-thread Tokio bridge so cloning is O(1) (8 bytes) and synchronous REVM callbacks NEVER call
/// `block_on` on a Tokio reactor worker.
#[derive(Clone, Debug)]
pub struct ErpcForkDb {
    inner: Arc<ErpcForkInner>,
}

impl ErpcForkDb {
    /// Creates a new EIP-1898 block-hash-pinned [`ErpcForkDb`].
    ///
    /// `known_nonces` optionally seeds known EOA nonces (such as the bundle sender nonce) before
    /// state execution.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::EvmExecutionError`] if spawning the dedicated RPC bridge thread fails.
    pub fn new(
        client: Arc<ErpcClient>,
        header: SnapshotHeader,
        known_nonces: BTreeMap<Address, u64>,
    ) -> Result<Self, SimError> {
        let bridge = ErpcDbBridge::spawn(client, header)?;
        Ok(Self {
            inner: Arc::new(ErpcForkInner {
                header,
                bridge,
                cache: RwLock::new(ForkStateCache::default()),
                known_nonces,
                gas_quote: parking_lot::Mutex::new(None),
            }),
        })
    }

    /// Returns the pinned [`SnapshotHeader`].
    #[must_use]
    pub fn header(&self) -> &SnapshotHeader {
        &self.inner.header
    }

    /// Returns `true` if caller supplied non-empty `known_nonces` overrides (forbidden for strict
    /// live-fork certification per `FC-08` / `M13`).
    #[must_use]
    pub fn has_nonce_overrides(&self) -> bool {
        !self.inner.known_nonces.is_empty()
    }

    /// Live-revalidates via `ErpcClient::verify_header_canonical` that this fork DB's pinned block
    /// header is STILL canonical on upstream RPC (`M15`), preventing stale 100%-cached fork runs
    /// from issuing a [`hpm_domain::SimulationCertificate`] after a chain reorg!
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ReorgDetected`] if the pinned block was reorged out, or
    /// [`SimError::RpcUnavailable`] on transport/channel failure.
    pub fn verify_header_canonical(&self) -> Result<(), SimError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.inner
            .bridge
            .tx
            .send(BridgeRequest::VerifyHeaderCanonical { reply: reply_tx })
            .map_err(|e| SimError::RpcUnavailable {
                chain: self.inner.header.chain,
                block_hash: self.inner.header.block_hash,
                reason: format!("eRPC bridge channel closed: {e}"),
            })?;
        reply_rx.recv().map_err(|e| SimError::RpcUnavailable {
            chain: self.inner.header.chain,
            block_hash: self.inner.header.block_hash,
            reason: format!("eRPC bridge reply dropped: {e}"),
        })?
    }

    pub(crate) fn pinned_gas_quote(&self) -> Result<PinnedGasQuote, SimError> {
        let mut cache = self.inner.gas_quote.lock();
        if let Some(quote) = *cache {
            return Ok(quote);
        }
        let rpc_error = |reason| SimError::RpcUnavailable {
            chain: self.inner.header.chain,
            block_hash: self.inner.header.block_hash,
            reason,
        };
        let (reply, result) = mpsc::sync_channel(1);
        self.inner
            .bridge
            .tx
            .send(BridgeRequest::PinnedGasQuote { reply })
            .map_err(|error| rpc_error(error.to_string()))?;
        let quote = result
            .recv()
            .map_err(|error| rpc_error(error.to_string()))??;
        *cache = Some(quote);
        Ok(quote)
    }

    /// Pre-warms the snapshot cache with a known account state (e.g., prefetched via `Multicall3`).
    pub fn seed_account(&self, address: Address, info: AccountInfo) {
        let mut guard = self.inner.cache.write();
        if let Some(ref code) = info.code {
            guard.code_by_hash.insert(info.code_hash, code.clone());
        }
        guard.accounts.insert(address, info);
    }

    /// Pre-warms a pinned storage slot into the snapshot cache.
    pub fn seed_storage(&self, address: Address, slot: U256, value: U256) {
        let mut guard = self.inner.cache.write();
        guard.storage.insert((address, slot), value);
    }
}

impl DatabaseRef for ErpcForkDb {
    type Error = SimError;

    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        let cached = self.inner.cache.read().accounts.get(&address).cloned();
        if let Some(info) = cached {
            return Ok(Some(info));
        }

        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.inner
            .bridge
            .tx
            .send(BridgeRequest::Basic {
                address,
                reply: reply_tx,
            })
            .map_err(|e| SimError::RpcUnavailable {
                chain: self.inner.header.chain,
                block_hash: self.inner.header.block_hash,
                reason: format!("eRPC bridge channel closed: {e}"),
            })?;

        let fetched = reply_rx.recv().map_err(|e| SimError::RpcUnavailable {
            chain: self.inner.header.chain,
            block_hash: self.inner.header.block_hash,
            reason: format!("eRPC bridge reply dropped: {e}"),
        })??;

        if let Some(ref info) = fetched {
            let mut guard = self.inner.cache.write();
            if let Some(ref code) = info.code {
                guard.code_by_hash.insert(info.code_hash, code.clone());
            }
            guard.accounts.insert(address, info.clone());
        }
        Ok(fetched)
    }

    fn code_by_hash_ref(&self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        if code_hash == revm::primitives::KECCAK_EMPTY || code_hash == B256::ZERO {
            return Ok(Bytecode::default());
        }
        let cached = self
            .inner
            .cache
            .read()
            .code_by_hash
            .get(&code_hash)
            .cloned();
        cached.ok_or_else(|| SimError::MissingWitness {
            key: format!("erpc_code_hash:{code_hash}"),
        })
    }

    fn storage_ref(&self, address: Address, index: U256) -> Result<U256, Self::Error> {
        let cached = self
            .inner
            .cache
            .read()
            .storage
            .get(&(address, index))
            .copied();
        if let Some(val) = cached {
            return Ok(val);
        }

        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.inner
            .bridge
            .tx
            .send(BridgeRequest::Storage {
                address,
                slot: index,
                reply: reply_tx,
            })
            .map_err(|e| SimError::RpcUnavailable {
                chain: self.inner.header.chain,
                block_hash: self.inner.header.block_hash,
                reason: format!("eRPC bridge channel closed: {e}"),
            })?;

        let val = reply_rx.recv().map_err(|e| SimError::RpcUnavailable {
            chain: self.inner.header.chain,
            block_hash: self.inner.header.block_hash,
            reason: format!("eRPC bridge reply dropped: {e}"),
        })??;

        self.inner
            .cache
            .write()
            .storage
            .insert((address, index), val);
        Ok(val)
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        if number == self.inner.header.block_number {
            return Ok(self.inner.header.block_hash);
        }
        if number == self.inner.header.block_number.saturating_sub(1)
            && self.inner.header.block_number > 0
        {
            return Ok(self.inner.header.parent_hash);
        }
        if number > self.inner.header.block_number
            || self.inner.header.block_number.saturating_sub(number) > 256
        {
            return Ok(B256::ZERO);
        }
        let cached = self.inner.cache.read().block_hashes.get(&number).copied();
        if let Some(hash) = cached {
            return Ok(hash);
        }

        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.inner
            .bridge
            .tx
            .send(BridgeRequest::BlockHash {
                number,
                reply: reply_tx,
            })
            .map_err(|e| SimError::RpcUnavailable {
                chain: self.inner.header.chain,
                block_hash: self.inner.header.block_hash,
                reason: format!("eRPC bridge channel closed: {e}"),
            })?;

        let links = reply_rx.recv().map_err(|e| SimError::RpcUnavailable {
            chain: self.inner.header.chain,
            block_hash: self.inner.header.block_hash,
            reason: format!("eRPC bridge reply dropped: {e}"),
        })??;

        let mut target_hash = B256::ZERO;
        let mut guard = self.inner.cache.write();
        for (blk_num, blk_hash) in links {
            guard.block_hashes.insert(blk_num, blk_hash);
            if blk_num == number {
                target_hash = blk_hash;
            }
        }
        Ok(target_hash)
    }
}

/// Closed enum selecting the local REVM database backend (static enum dispatch, zero `dyn`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed dual simulation state-backend ontology per SPEC-03 §2.1"
)]
#[derive(Clone, Debug)]
pub enum SimBackendDb {
    /// 100% offline air-gapped witness database.
    OfflineWitness(OfflineWitnessDb),
    /// EIP-1898 block-hash-pinned RPC-only fork database backed strictly by `ErpcClient`.
    ErpcFork(ErpcForkDb),
}

impl SimBackendDb {
    /// Returns the pinned [`SnapshotHeader`] bound to this state backend, if set (`FC-08`).
    ///
    /// Always `Some` for [`Self::ErpcFork`] and `Some` for [`Self::OfflineWitness`] whenever the
    /// witness snapshot was created with [`OfflineWitnessSnapshot::pinned_to`] or
    /// [`OfflineWitnessSnapshot::set_pinned_header`].
    #[must_use]
    pub fn pinned_header(&self) -> Option<&SnapshotHeader> {
        match self {
            Self::OfflineWitness(db) => db.snapshot().pinned_header.as_ref(),
            Self::ErpcFork(db) => Some(db.header()),
        }
    }

    /// Reads a contract's runtime codehash from the pinned backend's shared account cache.
    ///
    /// # Errors
    ///
    /// Returns an error if the backend cannot read the account.
    pub fn runtime_codehash(&self, address: Address) -> Result<Option<B256>, SimError> {
        Ok(self
            .basic_ref(address)?
            .map(|info| info.code_hash)
            .filter(|hash| !hash.is_zero() && *hash != alloy_primitives::KECCAK256_EMPTY))
    }

    /// Returns `true` if a live fork DB was constructed with non-empty caller `known_nonces`
    /// overrides (`FC-08` / `M13`).
    #[must_use]
    pub fn has_nonce_overrides(&self) -> bool {
        match self {
            Self::OfflineWitness(_) => false,
            Self::ErpcFork(db) => db.has_nonce_overrides(),
        }
    }

    /// Revalidates live canonicality before issuing a [`hpm_domain::SimulationCertificate`]
    /// (`M15`): no-op for air-gapped offline witnesses, live `eth_getBlockByNumber` canonicality
    /// check for [`Self::ErpcFork`] even on 100% cache hits!
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ReorgDetected`] or [`SimError::RpcUnavailable`] on canonicality failure.
    pub fn verify_canonical_before_certification(&self) -> Result<(), SimError> {
        match self {
            Self::OfflineWitness(_) => Ok(()),
            Self::ErpcFork(db) => db.verify_header_canonical(),
        }
    }

    /// Creates an isolated per-candidate [`CacheDB`] write overlay over this shared immutable
    /// backend snapshot (`O(1)` clone of `Arc` internals).
    #[must_use]
    pub fn into_candidate_overlay(&self) -> CacheDB<Self> {
        CacheDB::new(self.clone())
    }
}

impl DatabaseRef for SimBackendDb {
    type Error = SimError;

    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        match self {
            Self::OfflineWitness(db) => db.basic_ref(address),
            Self::ErpcFork(db) => db.basic_ref(address),
        }
    }

    fn code_by_hash_ref(&self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        match self {
            Self::OfflineWitness(db) => db.code_by_hash_ref(code_hash),
            Self::ErpcFork(db) => db.code_by_hash_ref(code_hash),
        }
    }

    fn storage_ref(&self, address: Address, index: U256) -> Result<U256, Self::Error> {
        match self {
            Self::OfflineWitness(db) => db.storage_ref(address, index),
            Self::ErpcFork(db) => db.storage_ref(address, index),
        }
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        match self {
            Self::OfflineWitness(db) => db.block_hash_ref(number),
            Self::ErpcFork(db) => db.block_hash_ref(number),
        }
    }
}
