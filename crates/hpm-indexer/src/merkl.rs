//! Canonical RPC reads of Merkl campaign configuration and imported Distributor proofs.

use std::sync::OnceLock;

use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::merkle::{hash_sorted_pair, verify_merkle_proof};
use hpm_domain::{BlockRef, Chain, ContractId, DomainError, MetamorphicPolicy, ProtocolArchetype};
use hpm_registry::{
    ContractRegistry, EIP1967_IMPLEMENTATION_SLOT, LiveContractObservation, MutableProxyPolicy,
    ProxyKind, ProxyVerificationMode, RegistryError, VerifiedContract, verify_live_contract,
};
use hpm_rpc::{ErpcClient, MulticallRequest, MulticallResult, RpcError, SnapshotHeader};

mod campaign;

pub use campaign::{
    MerklCampaignParameters, ObservedMerklCampaign, observe_merkl_campaign,
    observe_merkl_campaigns_batch,
};

/// Bounded chunk concurrency for batched `Multicall3` Merkl reads.
const MERKL_MULTICALL_CONCURRENCY: usize = 4;

const CLAIMED_CALLDATA_LEN: usize = 68;
const CLAIMED_RETURN_LEN: usize = 96;
const MERKLE_ROOT_RETURN_LEN: usize = 32;
const MERKLE_TRIE_MAX_PROBES: usize = 8;
const MERKLE_TRIE_MAX_PAIRS: usize = 4_096;
const MERKLE_TRIE_INLINE_SLOTS: usize = 512;
const MERKLE_TRIE_INLINE_NODES: usize = 322;
const MERKLE_STACK_DEPTH: usize = 32;
const MERKL_PARALLEL_MIN_PROOFS: usize = 32;
const MERKL_PARALLEL_MIN_HASHES: usize = 2_048;
const MERKL_PARALLEL_HASHES_PER_WORKER: usize = 1_024;
const MERKL_PARALLEL_MIN_PER_WORKER: usize = 16;
const MERKL_MAX_VERIFY_WORKERS: usize = 4;

static CACHED_MERKL_PARALLELISM: OnceLock<usize> = OnceLock::new();

mod abi {
    use super::sol;

    sol! {
        function getMerkleRoot() external view returns (bytes32);
        function claimed(address beneficiary, address token)
            external view returns (uint208 amount, uint48 timestamp, bytes32 merkleRoot);
    }
}

/// The wallet and token covered by a proof on its distribution chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MerklRewardScope {
    /// Distribution chain, which can differ from the chain where the reward was earned.
    pub chain: Chain,
    /// Beneficiary in the Merkle leaf.
    pub beneficiary: Address,
    /// ERC-20 contract in the leaf, before any delivery wrapper.
    pub token: Address,
}

/// Untrusted proof inputs from an imported reward record.
#[derive(Debug)]
pub struct ImportedMerklProof<'a> {
    /// Wallet and token to verify.
    pub scope: MerklRewardScope,
    /// Cumulative reward amount, in the leaf token's native units.
    pub cumulative_amount: U256,
    /// Sibling hashes ordered from the leaf to the root.
    pub siblings: &'a [B256],
}

/// Entitlement observed at one canonical block. A claim receipt and delivery evidence are
/// still required to create spendable inventory.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedMerklEntitlement {
    scope: MerklRewardScope,
    distributor: Address,
    block: BlockRef,
    effective_root: B256,
    cumulative_amount: U256,
    claimed_amount: U256,
    outstanding_amount: U256,
}

impl VerifiedMerklEntitlement {
    /// Wallet, leaf token and distribution chain covered by the proof.
    #[must_use]
    pub const fn scope(&self) -> MerklRewardScope {
        self.scope
    }

    /// Registry-pinned Distributor proxy address.
    #[must_use]
    pub const fn distributor(&self) -> Address {
        self.distributor
    }

    /// Canonical block at which the proof and counter were verified.
    #[must_use]
    pub const fn block(&self) -> BlockRef {
        self.block
    }

    /// Effective Distributor root at the verification block.
    #[must_use]
    pub const fn effective_root(&self) -> B256 {
        self.effective_root
    }

    /// Proven cumulative amount in the leaf token's native units.
    #[must_use]
    pub const fn cumulative_amount(&self) -> U256 {
        self.cumulative_amount
    }

    /// Cumulative amount already claimed at the verification block.
    #[must_use]
    pub const fn claimed_amount(&self) -> U256 {
        self.claimed_amount
    }

    /// Proven cumulative amount less the on-chain claimed counter.
    #[must_use]
    pub const fn outstanding_amount(&self) -> U256 {
        self.outstanding_amount
    }
}

/// Failure to establish canonical Merkl evidence.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MerklError {
    /// The proof's distribution chain differs from the snapshot network.
    #[error("Merkl proof and snapshot use different distribution chains")]
    ChainMismatch,
    /// The chain has no configured Merkl deployments.
    #[error("no pinned Merkl contracts on {0}")]
    UnsupportedChain(Chain),
    /// The trusted registry lacks a valid chain-specific EIP-1967 deployment record.
    #[error("missing or invalid Merkl deployment pin {0}")]
    InvalidDeploymentPin(&'static str),
    /// The EIP-1967 slot has drifted or contains invalid address padding.
    #[error("Merkl contract implementation differs from its registry pin")]
    ImplementationMismatch,
    /// The returned on-chain ID differs from the requested campaign.
    #[error("Merkl campaign response contains a different on-chain ID")]
    CampaignIdMismatch,
    /// Campaign parameters contain a zero campaign ID, creator, or reward token.
    #[error("invalid Merkl campaign parameters: {0}")]
    InvalidCampaignParameters(&'static str),
    /// The campaign contract points to a different Distributor than the registry.
    #[error("Merkl campaign contract points to an unpinned Distributor")]
    DistributorMismatch,
    /// The input amount does not fit the Distributor's cumulative claim counter.
    #[error("Merkl cumulative amount exceeds the Distributor's uint208 counter")]
    AmountOutOfRange,
    /// The Distributor returned an empty effective root.
    #[error("Merkl Distributor has no effective Merkle root")]
    EmptyRoot,
    /// The proof does not resolve to the effective root.
    #[error("Merkl proof does not match the Distributor's effective root")]
    InvalidProof,
    /// The verified cumulative amount is lower than the on-chain claimed amount.
    #[error("Merkl claimed counter exceeds the proven cumulative amount")]
    Overclaimed,
    /// A typed Merkl result could not be decoded.
    #[error("invalid Merkl contract ABI response")]
    Decode(#[from] alloy_sol_types::Error),
    /// Registry identifier validation failed.
    #[error(transparent)]
    Identifier(#[from] DomainError),
    /// Registry verification failed.
    #[error(transparent)]
    Registry(#[from] RegistryError),
    /// Pinned RPC or canonicality check failed.
    #[error(transparent)]
    Rpc(#[from] RpcError),
}

#[inline]
fn encode_claimed_calldata(beneficiary: Address, token: Address) -> Bytes {
    let mut buf = [0u8; CLAIMED_CALLDATA_LEN];
    if let Some(sel) = buf.get_mut(..4) {
        sel.copy_from_slice(&abi::claimedCall::SELECTOR);
    }
    if let Some(slot) = buf.get_mut(16..36) {
        slot.copy_from_slice(beneficiary.as_slice());
    }
    if let Some(slot) = buf.get_mut(48..68) {
        slot.copy_from_slice(token.as_slice());
    }
    Bytes::copy_from_slice(&buf)
}

fn build_entitlement_batch_calls(
    address: Address,
    proofs: &[ImportedMerklProof<'_>],
) -> Vec<MulticallRequest> {
    let mut calls = Vec::with_capacity(proofs.len().saturating_add(1));
    calls.push(MulticallRequest::revert_on_failure(
        address,
        Bytes::from_static(&abi::getMerkleRootCall::SELECTOR),
    ));
    let mut slab_buf = Vec::with_capacity(proofs.len().saturating_mul(CLAIMED_CALLDATA_LEN));
    let mut entry = [0u8; CLAIMED_CALLDATA_LEN];
    if let Some(sel) = entry.get_mut(..4) {
        sel.copy_from_slice(&abi::claimedCall::SELECTOR);
    }
    for proof in proofs {
        if let Some(slot) = entry.get_mut(16..36) {
            slot.copy_from_slice(proof.scope.beneficiary.as_slice());
        }
        if let Some(slot) = entry.get_mut(48..68) {
            slot.copy_from_slice(proof.scope.token.as_slice());
        }
        slab_buf.extend_from_slice(&entry);
    }
    let slab = Bytes::from(slab_buf);
    for idx in 0..proofs.len() {
        let start = idx.saturating_mul(CLAIMED_CALLDATA_LEN);
        let end = start.saturating_add(CLAIMED_CALLDATA_LEN);
        calls.push(MulticallRequest::revert_on_failure(
            address,
            slab.slice(start..end),
        ));
    }
    calls
}

#[cold]
#[inline(never)]
fn decode_merkle_root_cold(raw: &[u8]) -> Result<B256, MerklError> {
    Ok(abi::getMerkleRootCall::abi_decode_returns_validate(raw)?)
}

#[inline]
fn decode_merkle_root(raw: &[u8]) -> Result<B256, MerklError> {
    if raw.len() == MERKLE_ROOT_RETURN_LEN
        && let Ok(bytes) = <[u8; 32]>::try_from(raw)
    {
        return Ok(B256::from(bytes));
    }
    decode_merkle_root_cold(raw)
}

#[cold]
#[inline(never)]
fn decode_claimed_amount_cold(raw: &[u8]) -> Result<U256, MerklError> {
    let claimed = abi::claimedCall::abi_decode_returns_validate(raw)?;
    Ok(U256::from(claimed.amount))
}

#[inline]
fn decode_claimed_amount(raw: &[u8]) -> Result<U256, MerklError> {
    // Canonical `(uint208 amount, uint48 timestamp, bytes32 merkleRoot)` ABI layout:
    // word 0 (`0..32`): top 6 bytes must be zero (`uint208`);
    // word 1 (`32..64`): top 26 bytes must be zero (`uint48`);
    // word 2 (`64..96`): arbitrary `bytes32`.
    if raw.len() == CLAIMED_RETURN_LEN
        && raw.get(..6) == Some([0u8; 6].as_slice())
        && raw.get(32..58) == Some([0u8; 26].as_slice())
        && let Some(word0) = raw.get(..32)
        && let Ok(amount_bytes) = <[u8; 32]>::try_from(word0)
    {
        return Ok(U256::from_be_bytes(amount_bytes));
    }
    decode_claimed_amount_cold(raw)
}

#[inline]
fn compute_merkl_leaf(beneficiary: Address, token: Address, cumulative_amount: U256) -> B256 {
    let mut buf = [0u8; 96];
    if let Some(slot) = buf.get_mut(12..32) {
        slot.copy_from_slice(beneficiary.as_slice());
    }
    if let Some(slot) = buf.get_mut(44..64) {
        slot.copy_from_slice(token.as_slice());
    }
    if let Some(slot) = buf.get_mut(64..96) {
        slot.copy_from_slice(&cumulative_amount.to_be_bytes::<32>());
    }
    keccak256(buf)
}

#[derive(Clone, Copy, Default)]
struct MerkleTrieSlot {
    parent_id: u16,
    /// `0` marks an empty slot; non-zero (`>= 2`) indexes `nodes[sibling_id]`, whose paired
    /// verified target node is `nodes[sibling_id ^ 1]`.
    sibling_id: u16,
}

/// Dual-edge commutative verified-suffix trie over sorted-pair Keccak-256 Merkle proofs sharing
/// one `effective_root`.
///
/// Invariant: every inserted edge `(parent_id, sibling_id)` satisfies
/// `hash_sorted_pair(nodes[sibling_id ^ 1], nodes[sibling_id]) == nodes[parent_id]`, and
/// `nodes[0] == effective_root`. Therefore any top-down suffix match reaching `cur_id` proves
/// `fold(nodes[cur_id], &siblings[level..]) == effective_root` with zero cryptographic assumptions;
/// any mismatch falls back to hashing the full remaining path to `effective_root`, preserving
/// exact bit-for-bit parity with [`verify_merkle_proof`].
struct VerifiedMerkleSuffixCache<'a> {
    nodes: &'a mut [B256],
    nodes_len: usize,
    table: &'a mut [MerkleTrieSlot],
    mask: usize,
}

impl<'a> VerifiedMerkleSuffixCache<'a> {
    const fn init(
        effective_root: B256,
        nodes: &'a mut [B256],
        table: &'a mut [MerkleTrieSlot],
    ) -> Self {
        if let Some(first) = nodes.first_mut() {
            *first = effective_root;
        }
        let mask = table.len().saturating_sub(1);
        Self {
            nodes,
            nodes_len: 2,
            table,
            mask,
        }
    }

    #[inline]
    fn root(&self) -> B256 {
        self.nodes.first().copied().unwrap_or(B256::ZERO)
    }

    #[inline]
    fn slot_hash(parent_id: u16, sibling: &B256) -> usize {
        const FIB_MULT: u64 = 0x9E37_79B9_7F4A_7C15;
        let (words, _) = sibling.0.as_chunks::<8>();
        let mut acc = u64::from(parent_id).wrapping_mul(FIB_MULT);
        for &chunk in words {
            acc = acc.rotate_left(13).wrapping_add(u64::from_le_bytes(chunk));
        }
        usize::try_from((acc.wrapping_mul(FIB_MULT) >> 32) & 0xffff_ffff).unwrap_or(0)
    }

    #[inline]
    fn lookup(&self, parent_id: u16, sibling: B256) -> Option<u16> {
        let mut idx = Self::slot_hash(parent_id, &sibling) & self.mask;
        for _ in 0..MERKLE_TRIE_MAX_PROBES {
            let slot = *self.table.get(idx)?;
            if slot.sibling_id == 0 {
                return None;
            }
            let sib_idx = usize::from(slot.sibling_id);
            if slot.parent_id == parent_id
                && sib_idx < self.nodes_len
                && self.nodes.get(sib_idx).is_some_and(|&n| n == sibling)
            {
                return Some(slot.sibling_id ^ 1);
            }
            idx = idx.wrapping_add(1) & self.mask;
        }
        None
    }

    #[inline]
    fn insert_edge(&mut self, parent_id: u16, sibling_id: u16, sibling: B256) {
        let mut idx = Self::slot_hash(parent_id, &sibling) & self.mask;
        for _ in 0..MERKLE_TRIE_MAX_PROBES {
            let Some(slot) = self.table.get_mut(idx) else {
                return;
            };
            if slot.sibling_id == 0 {
                slot.parent_id = parent_id;
                slot.sibling_id = sibling_id;
                return;
            }
            let sib_idx = usize::from(slot.sibling_id);
            if slot.parent_id == parent_id
                && sib_idx < self.nodes_len
                && self.nodes.get(sib_idx).is_some_and(|&n| n == sibling)
            {
                return;
            }
            idx = idx.wrapping_add(1) & self.mask;
        }
    }

    fn insert_pair(&mut self, parent_id: u16, child: B256, sibling: B256) -> Option<u16> {
        let first = self.nodes_len;
        let end = first.checked_add(2)?;
        let [a, b] = self.nodes.get_mut(first..end)? else {
            return None;
        };
        let child_id = u16::try_from(first).ok()?;
        let sibling_id = child_id.checked_add(1)?;
        *a = child;
        *b = sibling;
        self.nodes_len = end;
        self.insert_edge(parent_id, sibling_id, sibling);
        if child != sibling {
            self.insert_edge(parent_id, child_id, child);
        }
        Some(child_id)
    }

    fn verify(&mut self, leaf: B256, siblings: &[B256]) -> bool {
        let mut cur_id = 0u16;
        let mut level = siblings.len();
        while level > 0 {
            let prev = level.saturating_sub(1);
            let Some(&sib) = siblings.get(prev) else {
                break;
            };
            if let Some(next_id) = self.lookup(cur_id, sib) {
                cur_id = next_id;
                level = prev;
            } else {
                break;
            }
        }
        let target_idx = usize::from(cur_id);
        let Some(&target_hash) = (target_idx < self.nodes_len)
            .then(|| self.nodes.get(target_idx))
            .flatten()
        else {
            return verify_merkle_proof(leaf, siblings, self.root());
        };

        let mut path_nodes = [B256::ZERO; MERKLE_STACK_DEPTH];
        let record_path = level <= MERKLE_STACK_DEPTH;
        let mut h = leaf;
        if let Some(prefix) = siblings.get(..level) {
            for (i, &sib) in prefix.iter().enumerate() {
                if record_path && let Some(slot) = path_nodes.get_mut(i) {
                    *slot = h;
                }
                h = hash_sorted_pair(h, sib);
            }
        }

        if h == target_hash {
            if record_path && level > 0 {
                let mut parent_id = cur_id;
                for i in (0..level).rev() {
                    let (Some(&child), Some(&sib)) = (path_nodes.get(i), siblings.get(i)) else {
                        break;
                    };
                    let Some(next_parent) = self.insert_pair(parent_id, child, sib) else {
                        break;
                    };
                    parent_id = next_parent;
                }
            }
            return true;
        }

        if let Some(tail) = siblings.get(level..) {
            for &sib in tail {
                h = hash_sorted_pair(h, sib);
            }
        }
        h == self.root()
    }
}

fn with_chunk_suffix_cache<T>(
    effective_root: B256,
    proofs: &[ImportedMerklProof<'_>],
    f: impl FnOnce(Option<&mut VerifiedMerkleSuffixCache<'_>>) -> T,
) -> T {
    let total_siblings: usize = proofs.iter().map(|p| p.siblings.len()).sum();
    if effective_root == B256::ZERO || proofs.len() < 2 || total_siblings == 0 {
        return f(None);
    }
    let clamped_pairs = proofs
        .len()
        .saturating_add(32)
        .min(total_siblings)
        .clamp(16, MERKLE_TRIE_MAX_PAIRS);
    let max_nodes = clamped_pairs.saturating_mul(2).saturating_add(2);
    let table_len = clamped_pairs.saturating_mul(3).next_power_of_two();
    if max_nodes <= MERKLE_TRIE_INLINE_NODES && table_len <= MERKLE_TRIE_INLINE_SLOTS {
        let mut nodes = [B256::ZERO; MERKLE_TRIE_INLINE_NODES];
        let mut table = [MerkleTrieSlot::default(); MERKLE_TRIE_INLINE_SLOTS];
        let nodes_slice = match nodes.split_at_mut_checked(max_nodes) {
            Some((prefix, _)) => prefix,
            None => nodes.as_mut_slice(),
        };
        let mut cache = VerifiedMerkleSuffixCache::init(effective_root, nodes_slice, &mut table);
        f(Some(&mut cache))
    } else {
        let mut nodes = vec![B256::ZERO; max_nodes];
        let mut table = vec![MerkleTrieSlot::default(); table_len];
        let mut cache = VerifiedMerkleSuffixCache::init(effective_root, &mut nodes, &mut table);
        f(Some(&mut cache))
    }
}

fn merkl_verify_worker_count(proofs: &[ImportedMerklProof<'_>]) -> usize {
    if proofs.len() < MERKL_PARALLEL_MIN_PROOFS {
        return 1;
    }
    let total_hashes: usize = proofs
        .iter()
        .map(|p| p.siblings.len().saturating_add(1))
        .sum();
    if total_hashes < MERKL_PARALLEL_MIN_HASHES {
        return 1;
    }
    let cpus = *CACHED_MERKL_PARALLELISM.get_or_init(|| {
        std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
    });
    cpus.clamp(1, MERKL_MAX_VERIFY_WORKERS)
        .min(total_hashes / MERKL_PARALLEL_HASHES_PER_WORKER)
        .min(proofs.len() / MERKL_PARALLEL_MIN_PER_WORKER)
        .max(1)
}

fn verify_entitlement_claimed(
    effective_root: B256,
    proof: &ImportedMerklProof<'_>,
    claimed_bytes: &[u8],
    cache: Option<&mut VerifiedMerkleSuffixCache<'_>>,
) -> Result<U256, MerklError> {
    let claimed_amount = decode_claimed_amount(claimed_bytes)?;
    if effective_root == B256::ZERO {
        return Err(MerklError::EmptyRoot);
    }
    let leaf = compute_merkl_leaf(
        proof.scope.beneficiary,
        proof.scope.token,
        proof.cumulative_amount,
    );
    let verified = cache.map_or_else(
        || verify_merkle_proof(leaf, proof.siblings, effective_root),
        |trie| trie.verify(leaf, proof.siblings),
    );
    if !verified {
        return Err(MerklError::InvalidProof);
    }
    if proof.cumulative_amount < claimed_amount {
        return Err(MerklError::Overclaimed);
    }
    Ok(claimed_amount)
}

#[inline]
fn build_verified_entitlement(
    block: BlockRef,
    distributor: Address,
    effective_root: B256,
    proof: &ImportedMerklProof<'_>,
    claimed_amount: U256,
) -> Result<VerifiedMerklEntitlement, MerklError> {
    let outstanding_amount = proof
        .cumulative_amount
        .checked_sub(claimed_amount)
        .ok_or(MerklError::Overclaimed)?;
    Ok(VerifiedMerklEntitlement {
        scope: proof.scope,
        distributor,
        block,
        effective_root,
        cumulative_amount: proof.cumulative_amount,
        claimed_amount,
        outstanding_amount,
    })
}

fn decode_and_verify_entitlement(
    block: BlockRef,
    distributor: Address,
    effective_root: B256,
    proof: &ImportedMerklProof<'_>,
    claimed_bytes: &[u8],
) -> Result<VerifiedMerklEntitlement, MerklError> {
    let claimed_amount = verify_entitlement_claimed(effective_root, proof, claimed_bytes, None)?;
    build_verified_entitlement(block, distributor, effective_root, proof, claimed_amount)
}

fn decode_and_verify_chunk_into(
    block: BlockRef,
    distributor: Address,
    effective_root: B256,
    proofs: &[ImportedMerklProof<'_>],
    claimed_results: &[MulticallResult],
    out: &mut Vec<VerifiedMerklEntitlement>,
) -> Result<(), MerklError> {
    with_chunk_suffix_cache(effective_root, proofs, |mut cache| {
        for (proof, claimed_result) in proofs.iter().zip(claimed_results.iter()) {
            if !claimed_result.succeeded {
                return Err(MerklError::Rpc(RpcError::RpcCallFailed {
                    chain: block.chain,
                    method: "eth_call",
                    detail: "Multicall3 Merkl claimed sub-call reverted".to_owned(),
                }));
            }
            let claimed_amount = verify_entitlement_claimed(
                effective_root,
                proof,
                &claimed_result.return_data,
                cache.as_deref_mut(),
            )?;
            out.push(build_verified_entitlement(
                block,
                distributor,
                effective_root,
                proof,
                claimed_amount,
            )?);
        }
        Ok(())
    })
}

fn verify_chunk_claimed_vec(
    chain: Chain,
    effective_root: B256,
    proofs: &[ImportedMerklProof<'_>],
    claimed_results: &[MulticallResult],
) -> Result<Vec<U256>, MerklError> {
    with_chunk_suffix_cache(effective_root, proofs, |mut cache| {
        let mut claimed = Vec::with_capacity(proofs.len());
        for (proof, claimed_result) in proofs.iter().zip(claimed_results.iter()) {
            if !claimed_result.succeeded {
                return Err(MerklError::Rpc(RpcError::RpcCallFailed {
                    chain,
                    method: "eth_call",
                    detail: "Multicall3 Merkl claimed sub-call reverted".to_owned(),
                }));
            }
            claimed.push(verify_entitlement_claimed(
                effective_root,
                proof,
                &claimed_result.return_data,
                cache.as_deref_mut(),
            )?);
        }
        Ok(claimed)
    })
}

type MerklClaimedChunk = Result<Vec<U256>, MerklError>;

enum ScopedMerklChunk<'scope> {
    Spawned(std::thread::ScopedJoinHandle<'scope, MerklClaimedChunk>),
    Inline(MerklClaimedChunk),
}

fn decode_and_verify_parallel(
    block: BlockRef,
    distributor: Address,
    effective_root: B256,
    proofs: &[ImportedMerklProof<'_>],
    matched_results: &[MulticallResult],
    workers: usize,
    entitlements: &mut Vec<VerifiedMerklEntitlement>,
) -> Result<(), MerklError> {
    let chunk_size = proofs.len().div_ceil(workers);
    let mut proof_chunks = proofs.chunks(chunk_size);
    let mut res_chunks = matched_results.chunks(chunk_size);
    let (Some(first_proofs), Some(first_res)) = (proof_chunks.next(), res_chunks.next()) else {
        return Ok(());
    };
    let tail_chunks: Vec<(&[ImportedMerklProof<'_>], &[MulticallResult])> =
        proof_chunks.zip(res_chunks).collect();

    let (first_status, tail_claimed): (Result<(), MerklError>, Vec<MerklClaimedChunk>) =
        std::thread::scope(|scope| {
            let mut tasks = Vec::with_capacity(tail_chunks.len());
            for &(p_chunk, r_chunk) in &tail_chunks {
                let task = std::thread::Builder::new()
                    .spawn_scoped(scope, move || {
                        verify_chunk_claimed_vec(block.chain, effective_root, p_chunk, r_chunk)
                    })
                    .map_or_else(
                        |_| {
                            ScopedMerklChunk::Inline(verify_chunk_claimed_vec(
                                block.chain,
                                effective_root,
                                p_chunk,
                                r_chunk,
                            ))
                        },
                        ScopedMerklChunk::Spawned,
                    );
                tasks.push(task);
            }
            let first = decode_and_verify_chunk_into(
                block,
                distributor,
                effective_root,
                first_proofs,
                first_res,
                entitlements,
            );
            let mut rest = Vec::with_capacity(tasks.len());
            for task in tasks {
                let chunk_res = match task {
                    ScopedMerklChunk::Spawned(handle) => handle.join().unwrap_or_else(|_| {
                        Err(MerklError::Rpc(RpcError::MulticallDecode(
                            "Merkl batch verification worker aborted".to_owned(),
                        )))
                    }),
                    ScopedMerklChunk::Inline(res) => res,
                };
                rest.push(chunk_res);
            }
            (first, rest)
        });

    first_status?;
    for ((p_chunk, _), claimed_res) in tail_chunks.into_iter().zip(tail_claimed) {
        let claimed_vec = claimed_res?;
        for (proof, claimed_amount) in p_chunk.iter().zip(claimed_vec) {
            entitlements.push(build_verified_entitlement(
                block,
                distributor,
                effective_root,
                proof,
                claimed_amount,
            )?);
        }
    }
    Ok(())
}

fn decode_and_verify_entitlement_batch(
    block: BlockRef,
    distributor: Address,
    proofs: &[ImportedMerklProof<'_>],
    results: &[MulticallResult],
) -> Result<Vec<VerifiedMerklEntitlement>, MerklError> {
    let Some((root_result, claimed_results)) = results.split_first() else {
        return Err(MerklError::Rpc(RpcError::MulticallDecode(
            "Multicall3 returned empty response for Merkl entitlement batch".to_owned(),
        )));
    };
    if !root_result.succeeded {
        return Err(MerklError::Rpc(RpcError::RpcCallFailed {
            chain: block.chain,
            method: "eth_call",
            detail: "Multicall3 Merkl getMerkleRoot sub-call reverted".to_owned(),
        }));
    }
    let effective_root = decode_merkle_root(&root_result.return_data)?;

    if claimed_results.len() < proofs.len() {
        // Preserve exact sequential first-error precedence before reporting missing results.
        let mut partial = Vec::with_capacity(claimed_results.len());
        decode_and_verify_chunk_into(
            block,
            distributor,
            effective_root,
            proofs.get(..claimed_results.len()).unwrap_or(&[]),
            claimed_results,
            &mut partial,
        )?;
        return Err(MerklError::Rpc(RpcError::MulticallDecode(
            "Multicall3 returned fewer results than Merkl entitlement calls".to_owned(),
        )));
    }

    let matched_results = claimed_results.get(..proofs.len()).unwrap_or(&[]);
    let workers = if effective_root == B256::ZERO {
        1
    } else {
        merkl_verify_worker_count(proofs)
    };

    let mut entitlements = Vec::with_capacity(proofs.len());
    if workers <= 1 {
        decode_and_verify_chunk_into(
            block,
            distributor,
            effective_root,
            proofs,
            matched_results,
            &mut entitlements,
        )?;
    } else {
        decode_and_verify_parallel(
            block,
            distributor,
            effective_root,
            proofs,
            matched_results,
            workers,
            &mut entitlements,
        )?;
    }

    if claimed_results.len() > proofs.len() {
        return Err(MerklError::Rpc(RpcError::MulticallDecode(
            "Multicall3 returned more results than Merkl entitlement calls".to_owned(),
        )));
    }
    Ok(entitlements)
}

/// Verifies an imported proof against the canonical Ethereum or Base Distributor.
///
/// The registry must be the operator's trusted contract manifest. All state reads use the
/// supplied snapshot hash. The canonical header is rechecked before returning evidence.
///
/// # Errors
///
/// Returns [`MerklError`] on chain, bytecode, proof, ABI, counter or canonicality failure.
/// Proxy verification errors always take precedence over state-read failures.
pub async fn verify_merkl_entitlement(
    rpc: &ErpcClient,
    registry: &ContractRegistry,
    header: &SnapshotHeader,
    proof: &ImportedMerklProof<'_>,
) -> Result<VerifiedMerklEntitlement, MerklError> {
    if header.chain != proof.scope.chain {
        return Err(MerklError::ChainMismatch);
    }
    if proof.cumulative_amount.bit_len() > 208 {
        return Err(MerklError::AmountOutOfRange);
    }
    let (id, distributor) = merkl_contract(registry, header.chain, MerklContract::Distributor)?;
    let proxy_check = prepare_merkl_proxy(id, distributor)?;
    let address = distributor.address;

    let (proxy_res, root_res, claimed_res) = tokio::join!(
        verify_merkl_proxy(rpc, header, &proxy_check),
        rpc.eth_call_pinned(
            header,
            address,
            Bytes::from_static(&abi::getMerkleRootCall::SELECTOR),
        ),
        rpc.eth_call_pinned(
            header,
            address,
            encode_claimed_calldata(proof.scope.beneficiary, proof.scope.token),
        ),
    );
    proxy_res?;
    let root_bytes = root_res?;
    let claimed_bytes = claimed_res?;

    let effective_root = decode_merkle_root(&root_bytes)?;
    let entitlement = decode_and_verify_entitlement(
        header.to_block_ref(),
        address,
        effective_root,
        proof,
        &claimed_bytes,
    )?;
    rpc.verify_header_canonical(header).await?;

    Ok(entitlement)
}

/// Verifies a batch of imported proofs against the canonical Ethereum or Base Distributor
/// at a shared pinned [`SnapshotHeader`].
///
/// All proof inputs and registry pins are validated before any RPC is issued. An empty slice
/// returns `Ok(Vec::new())` with zero RPCs, a single-item slice delegates to
/// [`verify_merkl_entitlement`], and multi-item batches verify the Distributor proxy once
/// uncached concurrently with batched `Multicall3` state reads before executing a single closing
/// canonicality check.
///
/// # Errors
///
/// Returns [`MerklError`] on chain, deployment pin, bytecode, proof, ABI, counter, or
/// canonicality failure. Proxy verification errors always take precedence over state-read
/// failures.
pub async fn verify_merkl_entitlements_batch(
    rpc: &ErpcClient,
    registry: &ContractRegistry,
    header: &SnapshotHeader,
    proofs: &[ImportedMerklProof<'_>],
) -> Result<Vec<VerifiedMerklEntitlement>, MerklError> {
    if proofs.is_empty() {
        return Ok(Vec::new());
    }
    if let [single] = proofs {
        return verify_merkl_entitlement(rpc, registry, header, single)
            .await
            .map(|entitlement| vec![entitlement]);
    }
    for proof in proofs {
        if header.chain != proof.scope.chain {
            return Err(MerklError::ChainMismatch);
        }
        if proof.cumulative_amount.bit_len() > 208 {
            return Err(MerklError::AmountOutOfRange);
        }
    }
    let (id, distributor) = merkl_contract(registry, header.chain, MerklContract::Distributor)?;
    let proxy_check = prepare_merkl_proxy(id, distributor)?;
    let address = distributor.address;

    let calls = build_entitlement_batch_calls(address, proofs);

    let (proxy_res, multicall_res) = tokio::join!(
        verify_merkl_proxy(rpc, header, &proxy_check),
        rpc.multicall3_pinned_concurrent(header, &calls, MERKL_MULTICALL_CONCURRENCY),
    );
    proxy_res?;
    let results = multicall_res?;

    let block = header.to_block_ref();
    let entitlements = decode_and_verify_entitlement_batch(block, address, proofs, &results)?;

    rpc.verify_header_canonical(header).await?;
    Ok(entitlements)
}

enum MerklContract {
    Distributor,
    DistributionCreator,
}

fn merkl_contract(
    registry: &ContractRegistry,
    chain: Chain,
    kind: MerklContract,
) -> Result<(&'static str, &VerifiedContract), MerklError> {
    let id = match (chain, kind) {
        (Chain::EthereumMainnet, MerklContract::Distributor) => "merkl_distributor_eth",
        (Chain::Base, MerklContract::Distributor) => "merkl_distributor_base",
        (Chain::EthereumMainnet, MerklContract::DistributionCreator) => "merkl_creator_eth",
        (Chain::Base, MerklContract::DistributionCreator) => "merkl_creator_base",
        _ => return Err(MerklError::UnsupportedChain(chain)),
    };
    let contract = registry
        .get_by_id(&ContractId::new(id)?)
        .filter(|contract| {
            contract.chain_id == chain.chain_id()
                && contract.protocol == "merkl"
                && contract.proxy_kind == ProxyKind::Eip1967
                && contract.archetype == ProtocolArchetype::IncentiveDistributor
        })
        .ok_or(MerklError::InvalidDeploymentPin(id))?;
    Ok((id, contract))
}

struct PreparedMerklProxy {
    address: Address,
    expected_codehash: B256,
    implementation: Address,
    mode: ProxyVerificationMode,
}

fn prepare_merkl_proxy(
    id: &'static str,
    contract: &VerifiedContract,
) -> Result<PreparedMerklProxy, MerklError> {
    let implementation = contract
        .implementation
        .ok_or(MerklError::InvalidDeploymentPin(id))?;
    let mode = contract.default_proxy_verification_mode(Vec::new())?;
    Ok(PreparedMerklProxy {
        address: contract.address,
        expected_codehash: contract.codehash,
        implementation,
        mode,
    })
}

async fn verify_merkl_proxy(
    rpc: &ErpcClient,
    header: &SnapshotHeader,
    prepared: &PreparedMerklProxy,
) -> Result<(), MerklError> {
    let address = prepared.address;
    let implementation = prepared.implementation;
    let (slot, proxy_code, implementation_code) = tokio::try_join!(
        rpc.get_storage_at_pinned(
            header,
            address,
            U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
        ),
        rpc.get_code_pinned_uncached(header, address),
        rpc.get_code_pinned_uncached(header, implementation),
    )?;
    if slot != implementation.into_word() {
        return Err(MerklError::ImplementationMismatch);
    }
    verify_live_contract(
        &prepared.mode,
        &LiveContractObservation {
            address,
            expected_codehash: prepared.expected_codehash,
            runtime_bytecode: proxy_code.as_ref(),
            observed_implementation: Some(implementation),
            implementation_runtime_bytecode: Some(implementation_code.as_ref()),
            unitroller_slot2_address: None,
            diamond_facets: &[],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::PinImplementationStrict,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::io::Write as _;
    use std::path::{Path, PathBuf};
    use std::pin::pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    use alloy_eips::BlockNumberOrTag;
    use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256, hex, keccak256};
    use alloy_sol_types::{SolCall, SolValue};
    use hpm_domain::merkle::hash_sorted_pair;
    use hpm_domain::{Chain, ContractId};
    use hpm_registry::{ContractRegistry, EIP1967_IMPLEMENTATION_SLOT, ManifestFile};
    use hpm_rpc::multicall::{Result3, aggregate3Call};
    use hpm_rpc::{
        ErpcClient, ErpcConfig, ErpcEndpointPolicy, MULTICALL3_ADDRESS, PathValidationMode,
        RpcError, SnapshotHeader,
    };
    use parking_lot::RwLock;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;
    use url::Url;

    use super::campaign::{distributorCall, getLatestCampaignParamsCall};
    use super::{
        ImportedMerklProof, MerklError, MerklRewardScope, ObservedMerklCampaign,
        VerifiedMerklEntitlement, abi, observe_merkl_campaign, observe_merkl_campaigns_batch,
        verify_merkl_entitlement, verify_merkl_entitlements_batch,
    };

    type CallKey = (B256, Address, Vec<u8>);
    type CallOutcome = (bool, Vec<u8>);

    fn ensure_eq<T: PartialEq + core::fmt::Debug>(
        got: &T,
        want: &T,
        msg: &str,
    ) -> Result<(), String> {
        if got == want {
            Ok(())
        } else {
            Err(format!("{msg}: got {got:?}, want {want:?}"))
        }
    }

    macro_rules! check_cond {
        ($cond:expr, $msg:expr $(,)?) => {
            if !($cond) {
                return Err(($msg).to_owned());
            }
        };
    }

    struct MockMerklRpc {
        block_number: u64,
        pinned_hash: B256,
        canonical_hash: B256,
        parent_hash: B256,
        state_root: B256,
        timestamp: u64,
        code_by_addr: HashMap<Address, Vec<u8>>,
        storage: HashMap<(B256, Address, U256), B256>,
        calls: HashMap<CallKey, CallOutcome>,
        overlap_gate_target: AtomicUsize,
        overlap_gate_notify: Arc<Notify>,
        hold_proxy_until_eth_calls: AtomicUsize,
        eth_calls_completed: AtomicUsize,
        eth_calls_completed_notify: Arc<Notify>,
        force_multicall_subcall_fail: bool,
        reorg_on_eth_call: Option<B256>,
        total_rpcs: AtomicUsize,
        multicall_rpcs: AtomicUsize,
        in_flight: AtomicUsize,
        peak_in_flight: AtomicUsize,
        saw_state_read_after_canonical_check: AtomicBool,
        canonical_check_count: AtomicUsize,
    }

    impl MockMerklRpc {
        fn reset_metrics(&self) {
            self.total_rpcs.store(0, Ordering::SeqCst);
            self.multicall_rpcs.store(0, Ordering::SeqCst);
            self.in_flight.store(0, Ordering::SeqCst);
            self.peak_in_flight.store(0, Ordering::SeqCst);
            self.eth_calls_completed.store(0, Ordering::SeqCst);
            self.saw_state_read_after_canonical_check
                .store(false, Ordering::SeqCst);
            self.canonical_check_count.store(0, Ordering::SeqCst);
        }

        fn block_json(&self, hash: B256) -> Value {
            static ZERO_BLOOM: OnceLock<String> = OnceLock::new();
            let bloom = ZERO_BLOOM.get_or_init(|| format!("0x{}", "00".repeat(256)));
            json!({
                "number": format!("{:#x}", self.block_number),
                "hash": format!("{hash:#x}"),
                "parentHash": format!("{:#x}", self.parent_hash),
                "stateRoot": format!("{:#x}", self.state_root),
                "timestamp": format!("{:#x}", self.timestamp),
                "baseFeePerGas": "0x3b9aca00",
                "mixHash": format!("{:#x}", B256::repeat_byte(0xaa)),
                "nonce": "0x0000000000000000",
                "sha3Uncles": format!("{:#x}", B256::ZERO),
                "logsBloom": bloom,
                "transactionsRoot": format!("{:#x}", B256::ZERO),
                "receiptsRoot": format!("{:#x}", B256::ZERO),
                "miner": format!("{:#x}", Address::ZERO),
                "difficulty": "0x0",
                "extraData": "0x",
                "gasLimit": "0x1c9c380",
                "gasUsed": "0x0",
                "transactions": []
            })
        }
    }

    fn hex_encode(bytes: &[u8]) -> String {
        hex::encode(bytes)
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        hex::decode(s.trim_start_matches("0x")).unwrap_or_default()
    }

    fn handle_eth_call(guard: &MockMerklRpc, id: &Value, params: &[Value]) -> Value {
        if guard.canonical_check_count.load(Ordering::SeqCst) > 0 {
            guard
                .saw_state_read_after_canonical_check
                .store(true, Ordering::SeqCst);
        }
        let tx = params.first();
        let to = tx
            .and_then(|v| v.get("to"))
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<Address>().ok())
            .unwrap_or(Address::ZERO);
        let input_hex = tx
            .and_then(|v| v.get("input").or_else(|| v.get("data")))
            .and_then(Value::as_str)
            .unwrap_or("0x");
        let input = hex_decode(input_hex);
        if to == MULTICALL3_ADDRESS {
            guard.multicall_rpcs.fetch_add(1, Ordering::SeqCst);
            let Ok(decoded) = aggregate3Call::abi_decode(&input) else {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "invalid aggregate3 calldata" }
                });
            };
            let mut res_vec = Vec::with_capacity(decoded.calls.len());
            for call in decoded.calls {
                if guard.force_multicall_subcall_fail {
                    res_vec.push(Result3 {
                        success: false,
                        returnData: AlloyBytes::new(),
                    });
                    continue;
                }
                let (ok, ret) = guard
                    .calls
                    .get(&(guard.pinned_hash, call.target, call.callData.to_vec()))
                    .map_or((false, Vec::new()), |(s, d)| (*s, d.clone()));
                if !ok && !call.allowFailure {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": 3, "message": "execution reverted" }
                    });
                }
                res_vec.push(Result3 {
                    success: ok,
                    returnData: ret.into(),
                });
            }
            let encoded = aggregate3Call::abi_encode_returns(&res_vec);
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": format!("0x{}", hex_encode(&encoded)),
            })
        } else {
            match guard.calls.get(&(guard.pinned_hash, to, input)) {
                Some((true, ret)) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": format!("0x{}", hex_encode(ret)),
                }),
                _ => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": 3, "message": "execution reverted" }
                }),
            }
        }
    }

    fn handle_rpc_request(
        state: &Arc<RwLock<MockMerklRpc>>,
        id: &Value,
        method: &str,
        params: &[Value],
    ) -> Value {
        if method == "eth_call" {
            let maybe_reorg = {
                let mut guard = state.write();
                guard.reorg_on_eth_call.take()
            };
            if let Some(new_hash) = maybe_reorg {
                state.write().canonical_hash = new_hash;
            }
        }
        let guard = state.read();
        guard.total_rpcs.fetch_add(1, Ordering::SeqCst);
        match method {
            "eth_getBlockByNumber" => {
                guard.canonical_check_count.fetch_add(1, Ordering::SeqCst);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": guard.block_json(guard.canonical_hash),
                })
            }
            "eth_getBlockByHash" => {
                let want = params
                    .first()
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<B256>().ok());
                let hash = want.unwrap_or(guard.pinned_hash);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": guard.block_json(hash),
                })
            }
            "eth_getCode" => {
                if guard.canonical_check_count.load(Ordering::SeqCst) > 0 {
                    guard
                        .saw_state_read_after_canonical_check
                        .store(true, Ordering::SeqCst);
                }
                let addr = params
                    .first()
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<Address>().ok())
                    .unwrap_or(Address::ZERO);
                let code = guard.code_by_addr.get(&addr).map_or(&[][..], Vec::as_slice);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": format!("0x{}", hex_encode(code)),
                })
            }
            "eth_getStorageAt" => {
                if guard.canonical_check_count.load(Ordering::SeqCst) > 0 {
                    guard
                        .saw_state_read_after_canonical_check
                        .store(true, Ordering::SeqCst);
                }
                let addr = params
                    .first()
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<Address>().ok())
                    .unwrap_or(Address::ZERO);
                let slot = params
                    .get(1)
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<U256>().ok())
                    .unwrap_or(U256::ZERO);
                let val = guard
                    .storage
                    .get(&(guard.pinned_hash, addr, slot))
                    .copied()
                    .unwrap_or(B256::ZERO);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": format!("{val:#x}"),
                })
            }
            "eth_call" => handle_eth_call(&guard, id, params),
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": "method not found" }
            }),
        }
    }

    async fn wait_mock_gates(st: &Arc<RwLock<MockMerklRpc>>, method: &str) {
        let (prev_max, active, overlap_target, overlap_notify, hold_target, eth_done_notify) = {
            let guard = st.read();
            let active = guard.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            let prev_max = guard.peak_in_flight.fetch_max(active, Ordering::SeqCst);
            (
                prev_max,
                active,
                guard.overlap_gate_target.load(Ordering::SeqCst),
                Arc::clone(&guard.overlap_gate_notify),
                guard.hold_proxy_until_eth_calls.load(Ordering::SeqCst),
                Arc::clone(&guard.eth_calls_completed_notify),
            )
        };
        if overlap_target > 0 && matches!(method, "eth_getCode" | "eth_getStorageAt" | "eth_call") {
            if prev_max.max(active) >= overlap_target {
                overlap_notify.notify_waiters();
            } else {
                let mut notified = pin!(overlap_notify.notified());
                notified.as_mut().enable();
                if st.read().peak_in_flight.load(Ordering::SeqCst) < overlap_target {
                    let _ = tokio::time::timeout(Duration::from_millis(200), notified).await;
                }
            }
        }
        if hold_target > 0 && matches!(method, "eth_getCode" | "eth_getStorageAt") {
            let mut notified = pin!(eth_done_notify.notified());
            notified.as_mut().enable();
            if st.read().eth_calls_completed.load(Ordering::SeqCst) < hold_target {
                let _ = tokio::time::timeout(Duration::from_millis(200), notified).await;
            }
        }
    }

    async fn spawn_mock_merkl_erpc(state: Arc<RwLock<MockMerklRpc>>) -> Result<ErpcClient, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(4096);
                    let mut body_buf = Vec::with_capacity(2048);
                    let mut resp_buf = Vec::with_capacity(2560);
                    let mut tmp = [0u8; 8192];
                    loop {
                        let header_end = loop {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos.saturating_add(4);
                            }
                            let Ok(n) = stream.read(&mut tmp).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
                        };
                        let header_str =
                            String::from_utf8_lossy(buf.get(..header_end).unwrap_or(&[]));
                        let content_len = header_str
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        let total_len = header_end.saturating_add(content_len);
                        while buf.len() < total_len {
                            let Ok(n) = stream.read(&mut tmp).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
                        }
                        let req_json: Value =
                            serde_json::from_slice(buf.get(header_end..total_len).unwrap_or(&[]))
                                .unwrap_or_else(|_| json!({}));
                        buf.drain(..total_len);

                        let method = req_json.get("method").and_then(Value::as_str).unwrap_or("");
                        wait_mock_gates(&st, method).await;
                        let id = req_json.get("id").cloned().unwrap_or_else(|| json!(1));
                        let params = req_json
                            .get("params")
                            .and_then(Value::as_array)
                            .map_or(&[][..], Vec::as_slice);
                        let resp_json = handle_rpc_request(&st, &id, method, params);
                        st.read().in_flight.fetch_sub(1, Ordering::SeqCst);

                        body_buf.clear();
                        if serde_json::to_writer(&mut body_buf, &resp_json).is_err() {
                            return;
                        }
                        resp_buf.clear();
                        let _ = write!(
                            &mut resp_buf,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            body_buf.len()
                        );
                        resp_buf.extend_from_slice(&body_buf);
                        if stream.write_all(&resp_buf).await.is_err() {
                            return;
                        }
                        if method == "eth_call" {
                            let guard = st.read();
                            let done = guard.eth_calls_completed.fetch_add(1, Ordering::SeqCst) + 1;
                            let target = guard.hold_proxy_until_eth_calls.load(Ordering::SeqCst);
                            if target > 0 && done >= target {
                                guard.eth_calls_completed_notify.notify_waiters();
                            }
                        }
                    }
                });
            }
        });

        let url = Url::parse(&format!("http://127.0.0.1:{port}/main/evm/8453"))
            .map_err(|e| e.to_string())?;
        let mut endpoints = BTreeMap::new();
        endpoints.insert(Chain::Base, url);
        let config = ErpcConfig::from_endpoints(
            endpoints,
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .map_err(|e| e.to_string())?;
        ErpcClient::new(config).map_err(|e| e.to_string())
    }

    struct MerklHarness {
        registry: ContractRegistry,
        state: Arc<RwLock<MockMerklRpc>>,
        client: ErpcClient,
        header: SnapshotHeader,
        distributor: Address,
        distributor_impl: Address,
        creator: Address,
        creator_impl: Address,
    }

    fn cached_base_manifest() -> Result<&'static (PathBuf, ManifestFile), String> {
        static CACHE: OnceLock<Result<(PathBuf, ManifestFile), String>> = OnceLock::new();
        CACHE
            .get_or_init(|| {
                let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("..")
                    .join("..")
                    .join("contracts");
                let manifest_text = std::fs::read_to_string(dir.join("manifest.toml"))
                    .map_err(|e| e.to_string())?;
                let mut manifest =
                    ManifestFile::from_toml_str(&manifest_text).map_err(|e| e.to_string())?;
                manifest.contracts.retain(|entry| {
                    matches!(
                        entry.id.as_str(),
                        "merkl_distributor_base" | "merkl_creator_base"
                    )
                });
                Ok((dir, manifest))
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    struct CachedMerklRegistry {
        registry: ContractRegistry,
        proxy_entries: Vec<(Address, Address)>,
        distributor: Address,
        distributor_impl: Address,
        creator: Address,
        creator_impl: Address,
    }

    fn build_cached_registry(
        dir: &Path,
        base_manifest: &ManifestFile,
        contract_ids: &[&str],
    ) -> Result<CachedMerklRegistry, String> {
        let mut manifest = base_manifest.clone();
        manifest
            .contracts
            .retain(|entry| contract_ids.contains(&entry.id.as_str()));
        let mut proxy_entries = Vec::with_capacity(manifest.contracts.len());
        let pcode = [0x60u8, 0x01, 0x00];
        let icode = [0x60u8, 0x02, 0x00];
        let pcode_hash = format!("{:#x}", keccak256(pcode));
        let icode_hash = format!("{:#x}", keccak256(icode));
        for entry in &mut manifest.contracts {
            let proxy: Address = entry.address.parse().map_err(|e| format!("{e}"))?;
            let imp: Address = entry
                .implementation
                .as_deref()
                .ok_or_else(|| "missing implementation".to_owned())?
                .parse()
                .map_err(|e| format!("{e}"))?;
            entry.codehash.clone_from(&pcode_hash);
            entry.implementation_codehash = Some(icode_hash.clone());
            proxy_entries.push((proxy, imp));
        }
        let registry =
            ContractRegistry::from_manifest(dir, &manifest).map_err(|e| e.to_string())?;
        let dist_contract = registry
            .get_by_id(&ContractId::new("merkl_distributor_base").map_err(|e| e.to_string())?);
        let creator_contract =
            registry.get_by_id(&ContractId::new("merkl_creator_base").map_err(|e| e.to_string())?);
        Ok(CachedMerklRegistry {
            distributor: dist_contract.map_or(Address::ZERO, |c| c.address),
            distributor_impl: dist_contract
                .and_then(|c| c.implementation)
                .unwrap_or(Address::ZERO),
            creator: creator_contract.map_or(Address::ZERO, |c| c.address),
            creator_impl: creator_contract
                .and_then(|c| c.implementation)
                .unwrap_or(Address::ZERO),
            registry,
            proxy_entries,
        })
    }

    fn cached_registry(contract_ids: &[&str]) -> Result<&'static CachedMerklRegistry, String> {
        static EMPTY: OnceLock<Result<CachedMerklRegistry, String>> = OnceLock::new();
        static DIST_ONLY: OnceLock<Result<CachedMerklRegistry, String>> = OnceLock::new();
        static BOTH: OnceLock<Result<CachedMerklRegistry, String>> = OnceLock::new();
        let slot = match contract_ids {
            [] => &EMPTY,
            ["merkl_distributor_base"] => &DIST_ONLY,
            ["merkl_distributor_base", "merkl_creator_base"] => &BOTH,
            _ => return Err(format!("unexpected contract_ids: {contract_ids:?}")),
        };
        slot.get_or_init(|| {
            let (dir, base_manifest) = cached_base_manifest()?;
            build_cached_registry(dir, base_manifest, contract_ids)
        })
        .as_ref()
        .map_err(Clone::clone)
    }

    async fn build_harness(contract_ids: &[&str]) -> Result<MerklHarness, String> {
        let cached = cached_registry(contract_ids)?;

        let pinned_hash = B256::repeat_byte(0x72);
        let mut mock = MockMerklRpc {
            block_number: 90,
            pinned_hash,
            canonical_hash: pinned_hash,
            parent_hash: B256::repeat_byte(0x71),
            state_root: B256::repeat_byte(0xc2),
            timestamp: 1_200,
            code_by_addr: HashMap::new(),
            storage: HashMap::new(),
            calls: HashMap::new(),
            overlap_gate_target: AtomicUsize::new(0),
            overlap_gate_notify: Arc::new(Notify::new()),
            hold_proxy_until_eth_calls: AtomicUsize::new(0),
            eth_calls_completed: AtomicUsize::new(0),
            eth_calls_completed_notify: Arc::new(Notify::new()),
            force_multicall_subcall_fail: false,
            reorg_on_eth_call: None,
            total_rpcs: AtomicUsize::new(0),
            multicall_rpcs: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            peak_in_flight: AtomicUsize::new(0),
            saw_state_read_after_canonical_check: AtomicBool::new(false),
            canonical_check_count: AtomicUsize::new(0),
        };
        let slot = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
        for &(proxy, imp) in &cached.proxy_entries {
            mock.code_by_addr.insert(proxy, vec![0x60, 0x01, 0x00]);
            mock.code_by_addr.insert(imp, vec![0x60, 0x02, 0x00]);
            mock.storage
                .insert((pinned_hash, proxy, slot), imp.into_word());
        }

        let state = Arc::new(RwLock::new(mock));
        let client = spawn_mock_merkl_erpc(Arc::clone(&state)).await?;
        let header = client
            .fetch_snapshot_header(Chain::Base, BlockNumberOrTag::Number(90))
            .await
            .map_err(|e| e.to_string())?;
        state.read().reset_metrics();

        Ok(MerklHarness {
            registry: cached.registry.clone(),
            state,
            client,
            header,
            distributor: cached.distributor,
            distributor_impl: cached.distributor_impl,
            creator: cached.creator,
            creator_impl: cached.creator_impl,
        })
    }

    fn build_merkle_tree(leaves: &[B256]) -> Result<(B256, Vec<Vec<B256>>), String> {
        let size = leaves.len().next_power_of_two();
        let mut level = Vec::with_capacity(size);
        level.extend_from_slice(leaves);
        while level.len() < size {
            level.push(B256::ZERO);
        }
        let mut proofs = vec![Vec::new(); leaves.len()];
        let mut span = 1usize;
        while level.len() > 1 {
            for (idx, proof) in proofs.iter_mut().enumerate() {
                let sib_idx = (idx / span) ^ 1;
                let sib = level
                    .get(sib_idx)
                    .copied()
                    .ok_or_else(|| "missing sibling".to_owned())?;
                proof.push(sib);
            }
            let mut next = Vec::with_capacity(level.len() / 2);
            let (pairs, _) = level.as_chunks::<2>();
            for &[left, right] in pairs {
                next.push(hash_sorted_pair(left, right));
            }
            level = next;
            span = span.saturating_mul(2);
        }
        let root = level
            .first()
            .copied()
            .ok_or_else(|| "missing root".to_owned())?;
        Ok((root, proofs))
    }

    fn address_from_index(tag: u8, idx: usize) -> Result<Address, String> {
        let idx_u16 = u16::try_from(idx.saturating_add(1)).map_err(|e| e.to_string())?;
        let [hi, lo] = idx_u16.to_be_bytes();
        let mut raw = [0u8; 20];
        if let Some(first) = raw.first_mut() {
            *first = tag;
        }
        if let Some(slot) = raw.get_mut(18) {
            *slot = hi;
        }
        if let Some(slot) = raw.get_mut(19) {
            *slot = lo;
        }
        Ok(Address::from(raw))
    }

    fn campaign_id_from_index(idx: usize) -> Result<B256, String> {
        let idx_u16 = u16::try_from(idx.saturating_add(1)).map_err(|e| e.to_string())?;
        let [hi, lo] = idx_u16.to_be_bytes();
        let mut raw = [0u8; 32];
        if let Some(first) = raw.first_mut() {
            *first = 0x93;
        }
        if let Some(slot) = raw.get_mut(30) {
            *slot = hi;
        }
        if let Some(slot) = raw.get_mut(31) {
            *slot = lo;
        }
        Ok(B256::from(raw))
    }

    struct EntitlementFixture {
        scopes: Vec<MerklRewardScope>,
        amounts: Vec<U256>,
        siblings: Vec<Vec<B256>>,
        root: B256,
    }

    fn seed_entitlements(
        harness: &MerklHarness,
        count: usize,
    ) -> Result<EntitlementFixture, String> {
        let mut scopes = Vec::with_capacity(count);
        let mut amounts = Vec::with_capacity(count);
        let mut leaves = Vec::with_capacity(count);
        for idx in 0..count {
            let beneficiary = address_from_index(0x11, idx)?;
            let token = address_from_index(0x22, idx)?;
            let idx_u64 = u64::try_from(idx).map_err(|e| e.to_string())?;
            let cumulative_amount =
                U256::from(1_000_000u64.saturating_add(idx_u64.saturating_mul(100)));
            scopes.push(MerklRewardScope {
                chain: Chain::Base,
                beneficiary,
                token,
            });
            amounts.push(cumulative_amount);
            leaves.push(keccak256(
                (beneficiary, token, cumulative_amount).abi_encode_params(),
            ));
        }
        let (root, siblings) = build_merkle_tree(&leaves)?;
        let mut guard = harness.state.write();
        guard.calls.insert(
            (
                harness.header.block_hash,
                harness.distributor,
                abi::getMerkleRootCall {}.abi_encode(),
            ),
            (true, root.to_vec()),
        );
        for (idx, scope) in scopes.iter().enumerate() {
            let idx_u64 = u64::try_from(idx).map_err(|e| e.to_string())?;
            let claimed_cd = abi::claimedCall {
                beneficiary: scope.beneficiary,
                token: scope.token,
            }
            .abi_encode();
            let claimed_resp = (
                U256::from(500u64.saturating_add(idx_u64)),
                U256::from(123u64),
                B256::ZERO,
            )
                .abi_encode_params();
            guard.calls.insert(
                (harness.header.block_hash, harness.distributor, claimed_cd),
                (true, claimed_resp),
            );
        }
        Ok(EntitlementFixture {
            scopes,
            amounts,
            siblings,
            root,
        })
    }

    fn seed_campaigns(harness: &MerklHarness, count: usize) -> Result<Vec<B256>, String> {
        let mut ids = Vec::with_capacity(count);
        let mut guard = harness.state.write();
        guard.calls.insert(
            (
                harness.header.block_hash,
                harness.creator,
                distributorCall {}.abi_encode(),
            ),
            (true, harness.distributor.into_word().to_vec()),
        );
        for idx in 0..count {
            let cid = campaign_id_from_index(idx)?;
            let idx_u64 = u64::try_from(idx).map_err(|e| e.to_string())?;
            let tag_byte = u8::try_from(idx % 251).map_err(|e| e.to_string())?;
            let payload = AlloyBytes::from(vec![0xde, 0xad, tag_byte]);
            let resp = ((
                cid,
                Address::repeat_byte(0x14),
                Address::repeat_byte(0x24),
                U256::from(1_000_000u64.saturating_add(idx_u64)),
                0x1234_u32,
                900_u32,
                300_u32,
                &payload,
            ),)
                .abi_encode_params();
            let cd = getLatestCampaignParamsCall { campaignId: cid }.abi_encode();
            guard.calls.insert(
                (harness.header.block_hash, harness.creator, cd),
                (true, resp),
            );
            ids.push(cid);
        }
        Ok(ids)
    }

    fn digest_entitlements(items: &[VerifiedMerklEntitlement]) -> blake3::Hash {
        let mut hasher = blake3::Hasher::new();
        for item in items {
            hasher.update(item.scope().beneficiary.as_slice());
            hasher.update(item.scope().token.as_slice());
            hasher.update(item.distributor().as_slice());
            hasher.update(item.effective_root().as_slice());
            hasher.update(&item.cumulative_amount().to_be_bytes::<32>());
            hasher.update(&item.claimed_amount().to_be_bytes::<32>());
            hasher.update(&item.outstanding_amount().to_be_bytes::<32>());
        }
        hasher.finalize()
    }

    fn digest_campaigns(items: &[ObservedMerklCampaign]) -> blake3::Hash {
        let mut hasher = blake3::Hasher::new();
        for item in items {
            hasher.update(item.distribution_creator().as_slice());
            hasher.update(item.distributor().as_slice());
            let p = item.parameters();
            hasher.update(p.id.as_slice());
            hasher.update(p.creator.as_slice());
            hasher.update(p.reward_token.as_slice());
            hasher.update(&p.reward_amount.to_be_bytes::<32>());
            hasher.update(&p.campaign_type.to_be_bytes());
            hasher.update(&p.starts_at.to_be_bytes());
            hasher.update(&p.duration.to_be_bytes());
            hasher.update(p.payload.as_ref());
        }
        hasher.finalize()
    }

    fn make_proofs(fixture: &EntitlementFixture) -> Vec<ImportedMerklProof<'_>> {
        fixture
            .scopes
            .iter()
            .zip(fixture.amounts.iter())
            .zip(fixture.siblings.iter())
            .map(
                |((&scope, &cumulative_amount), siblings)| ImportedMerklProof {
                    scope,
                    cumulative_amount,
                    siblings: siblings.as_slice(),
                },
            )
            .collect()
    }

    #[tokio::test]
    async fn single_call_overlaps_proxy_and_state_reads_with_closing_canonical_barrier()
    -> Result<(), String> {
        let harness = build_harness(&["merkl_distributor_base", "merkl_creator_base"]).await?;
        let fixture = seed_entitlements(&harness, 1)?;
        let campaign_ids = seed_campaigns(&harness, 1)?;
        harness
            .state
            .read()
            .overlap_gate_target
            .store(4, Ordering::SeqCst);

        let proofs = make_proofs(&fixture);
        let proof = proofs.first().ok_or_else(|| "missing proof".to_owned())?;
        harness.state.read().reset_metrics();
        let ent =
            verify_merkl_entitlement(&harness.client, &harness.registry, &harness.header, proof)
                .await
                .map_err(|e| e.to_string())?;
        ensure_eq(
            &ent.effective_root(),
            &fixture.root,
            "single entitlement must return seeded Merkle root",
        )?;
        {
            let guard = harness.state.read();
            ensure_eq(
                &guard.total_rpcs.load(Ordering::SeqCst),
                &6,
                "single entitlement uses 6 total RPCs",
            )?;
            check_cond!(
                guard.peak_in_flight.load(Ordering::SeqCst) >= 4,
                "proxy checks and eth_calls must execute concurrently in Round 1",
            );
            check_cond!(
                !guard
                    .saw_state_read_after_canonical_check
                    .load(Ordering::SeqCst),
                "closing canonical header check must run strictly after all state reads",
            );
        }

        let cid = *campaign_ids
            .first()
            .ok_or_else(|| "missing campaign id".to_owned())?;
        harness.state.read().reset_metrics();
        let observed =
            observe_merkl_campaign(&harness.client, &harness.registry, &harness.header, cid)
                .await
                .map_err(|e| e.to_string())?;
        ensure_eq(
            &observed.parameters().id,
            &cid,
            "single campaign observation must preserve requested campaign ID",
        )?;
        {
            let guard = harness.state.read();
            ensure_eq(
                &guard.total_rpcs.load(Ordering::SeqCst),
                &6,
                "single campaign uses 6 total RPCs",
            )?;
            check_cond!(
                guard.peak_in_flight.load(Ordering::SeqCst) >= 4,
                "campaign proxy checks and eth_calls must overlap concurrently in Round 1",
            );
            check_cond!(
                !guard
                    .saw_state_read_after_canonical_check
                    .load(Ordering::SeqCst),
                "campaign closing canonical check must execute strictly after all state reads",
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn single_call_proxy_error_takes_precedence_over_fast_eth_call_failure()
    -> Result<(), String> {
        let harness = build_harness(&["merkl_distributor_base", "merkl_creator_base"]).await?;
        let fixture = seed_entitlements(&harness, 1)?;
        let campaign_ids = seed_campaigns(&harness, 1)?;
        let slot = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
        let proofs = make_proofs(&fixture);
        let proof = proofs.first().ok_or_else(|| "missing proof".to_owned())?;
        let cid = *campaign_ids
            .first()
            .ok_or_else(|| "missing campaign id".to_owned())?;

        // Hold proxy RPCs until both eth_calls have written their reverts: proxy error MUST win.
        {
            let mut guard = harness.state.write();
            guard.hold_proxy_until_eth_calls.store(2, Ordering::SeqCst);
            guard.calls.clear();
            guard.storage.insert(
                (harness.header.block_hash, harness.distributor, slot),
                Address::repeat_byte(0x99).into_word(),
            );
            guard.storage.insert(
                (harness.header.block_hash, harness.creator, slot),
                Address::repeat_byte(0x99).into_word(),
            );
        }
        harness.state.read().reset_metrics();
        check_cond!(
            matches!(
                verify_merkl_entitlement(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    proof
                )
                .await,
                Err(MerklError::ImplementationMismatch)
            ),
            "single entitlement must prioritize ImplementationMismatch over fast eth_call revert",
        );
        harness.state.read().reset_metrics();
        check_cond!(
            matches!(
                observe_merkl_campaign(&harness.client, &harness.registry, &harness.header, cid)
                    .await,
                Err(MerklError::ImplementationMismatch)
            ),
            "single campaign must prioritize ImplementationMismatch over fast eth_call revert",
        );

        // Restore slots and corrupt implementation bytecode: Registry error MUST still win.
        {
            let mut guard = harness.state.write();
            guard.storage.insert(
                (harness.header.block_hash, harness.distributor, slot),
                harness.distributor_impl.into_word(),
            );
            guard.storage.insert(
                (harness.header.block_hash, harness.creator, slot),
                harness.creator_impl.into_word(),
            );
            guard
                .code_by_addr
                .insert(harness.distributor_impl, vec![0xff]);
            guard.code_by_addr.insert(harness.creator_impl, vec![0xff]);
        }
        harness.state.read().reset_metrics();
        check_cond!(
            matches!(
                verify_merkl_entitlement(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    proof
                )
                .await,
                Err(MerklError::Registry(_))
            ),
            "single entitlement must prioritize Registry error over fast eth_call revert",
        );
        harness.state.read().reset_metrics();
        check_cond!(
            matches!(
                observe_merkl_campaign(&harness.client, &harness.registry, &harness.header, cid)
                    .await,
                Err(MerklError::Registry(_))
            ),
            "single campaign must prioritize Registry error over fast eth_call revert",
        );
        Ok(())
    }

    #[tokio::test]
    async fn single_call_detects_mid_call_reorg_on_closing_canonical_check() -> Result<(), String> {
        let harness = build_harness(&["merkl_distributor_base", "merkl_creator_base"]).await?;
        let fixture = seed_entitlements(&harness, 1)?;
        let campaign_ids = seed_campaigns(&harness, 1)?;
        let proofs = make_proofs(&fixture);
        let proof = proofs.first().ok_or_else(|| "missing proof".to_owned())?;
        let cid = *campaign_ids
            .first()
            .ok_or_else(|| "missing campaign id".to_owned())?;

        harness.state.write().reorg_on_eth_call = Some(B256::repeat_byte(0x73));
        check_cond!(
            matches!(
                verify_merkl_entitlement(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    proof
                )
                .await,
                Err(MerklError::Rpc(RpcError::ReorgDetected { .. }))
            ),
            "mid-call reorg during entitlement read must fail closed at closing canonical check",
        );

        {
            let mut guard = harness.state.write();
            guard.canonical_hash = guard.pinned_hash;
            guard.reorg_on_eth_call = Some(B256::repeat_byte(0x74));
        }
        check_cond!(
            matches!(
                observe_merkl_campaign(&harness.client, &harness.registry, &harness.header, cid)
                    .await,
                Err(MerklError::Rpc(RpcError::ReorgDetected { .. }))
            ),
            "mid-call reorg during campaign read must fail closed at closing canonical check",
        );
        Ok(())
    }

    #[tokio::test]
    async fn entitlements_batch_matches_single_call_for_n0_n1_n10_n32() -> Result<(), String> {
        let harness = build_harness(&["merkl_distributor_base"]).await?;

        harness.state.read().reset_metrics();
        let empty = verify_merkl_entitlements_batch(
            &harness.client,
            &harness.registry,
            &harness.header,
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;
        check_cond!(empty.is_empty(), "N=0 batch must return empty Vec");
        ensure_eq(
            &harness.state.read().total_rpcs.load(Ordering::SeqCst),
            &0,
            "N=0 batch must issue 0 RPCs",
        )?;

        for count in [1usize, 10, 32] {
            let fixture = seed_entitlements(&harness, count)?;
            let proofs = make_proofs(&fixture);
            let mut expected = Vec::with_capacity(count);
            for proof in &proofs {
                expected.push(
                    verify_merkl_entitlement(
                        &harness.client,
                        &harness.registry,
                        &harness.header,
                        proof,
                    )
                    .await
                    .map_err(|e| e.to_string())?,
                );
            }

            harness.state.read().reset_metrics();
            let actual = verify_merkl_entitlements_batch(
                &harness.client,
                &harness.registry,
                &harness.header,
                &proofs,
            )
            .await
            .map_err(|e| e.to_string())?;
            ensure_eq(
                &actual,
                &expected,
                "entitlements batch must match single-call",
            )?;
            ensure_eq(
                &digest_entitlements(&actual),
                &digest_entitlements(&expected),
                "entitlements batch BLAKE3 digest must match single-call",
            )?;
            let guard = harness.state.read();
            let expected_multicall = usize::from(count > 1);
            let expected_rpcs = if count == 1 { 6 } else { 5 };
            ensure_eq(
                &guard.multicall_rpcs.load(Ordering::SeqCst),
                &expected_multicall,
                "entitlements batch Multicall3 RPC count",
            )?;
            ensure_eq(
                &guard.total_rpcs.load(Ordering::SeqCst),
                &expected_rpcs,
                "entitlements batch total RPC count",
            )?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn entitlements_batch_handles_multi_chunk_n260_cleanly() -> Result<(), String> {
        let harness = build_harness(&["merkl_distributor_base"]).await?;
        let fixture = seed_entitlements(&harness, 260)?;
        let proofs = make_proofs(&fixture);
        harness.state.read().reset_metrics();
        let multi_chunk = verify_merkl_entitlements_batch(
            &harness.client,
            &harness.registry,
            &harness.header,
            &proofs,
        )
        .await
        .map_err(|e| e.to_string())?;
        ensure_eq(&multi_chunk.len(), &260, "N=260 batch length")?;
        for (idx, ent) in multi_chunk.iter().enumerate() {
            let idx_u64 = u64::try_from(idx).map_err(|e| e.to_string())?;
            let expected_claimed = U256::from(500u64.saturating_add(idx_u64));
            let expected_cum = U256::from(1_000_000u64.saturating_add(idx_u64.saturating_mul(100)));
            ensure_eq(
                &ent.claimed_amount(),
                &expected_claimed,
                "multi-chunk entitlement claimed amount",
            )?;
            ensure_eq(
                &ent.outstanding_amount(),
                &expected_cum.saturating_sub(expected_claimed),
                "multi-chunk entitlement outstanding amount",
            )?;
        }
        let guard = harness.state.read();
        ensure_eq(
            &guard.multicall_rpcs.load(Ordering::SeqCst),
            &2,
            "N=260 batch must span 2 Multicall3 chunks",
        )?;
        ensure_eq(
            &guard.total_rpcs.load(Ordering::SeqCst),
            &6,
            "N=260 batch total RPC count",
        )?;
        Ok(())
    }

    #[tokio::test]
    async fn campaigns_batch_matches_single_call_for_n0_n1_n10_n32_and_n260() -> Result<(), String>
    {
        let harness = build_harness(&["merkl_distributor_base", "merkl_creator_base"]).await?;

        harness.state.read().reset_metrics();
        let empty =
            observe_merkl_campaigns_batch(&harness.client, &harness.registry, &harness.header, &[])
                .await
                .map_err(|e| e.to_string())?;
        check_cond!(empty.is_empty(), "N=0 campaign batch must return empty Vec");
        ensure_eq(
            &harness.state.read().total_rpcs.load(Ordering::SeqCst),
            &0,
            "N=0 campaign batch must issue 0 RPCs",
        )?;

        let ids_32 = seed_campaigns(&harness, 32)?;
        let mut expected_32 = Vec::with_capacity(32);
        for &cid in &ids_32 {
            expected_32.push(
                observe_merkl_campaign(&harness.client, &harness.registry, &harness.header, cid)
                    .await
                    .map_err(|e| e.to_string())?,
            );
        }
        for count in [1usize, 10, 32] {
            let ids = ids_32
                .get(..count)
                .ok_or_else(|| "missing ids".to_owned())?;
            let expected = expected_32
                .get(..count)
                .ok_or_else(|| "missing expected".to_owned())?;
            harness.state.read().reset_metrics();
            let actual = observe_merkl_campaigns_batch(
                &harness.client,
                &harness.registry,
                &harness.header,
                ids,
            )
            .await
            .map_err(|e| e.to_string())?;
            ensure_eq(
                &actual.as_slice(),
                &expected,
                "campaigns batch must match single-call",
            )?;
            ensure_eq(
                &digest_campaigns(&actual),
                &digest_campaigns(expected),
                "campaigns batch BLAKE3 digest must match single-call",
            )?;
            let guard = harness.state.read();
            let expected_multicall = usize::from(count > 1);
            let expected_rpcs = if count == 1 { 6 } else { 5 };
            ensure_eq(
                &guard.multicall_rpcs.load(Ordering::SeqCst),
                &expected_multicall,
                "campaigns batch Multicall3 RPC count",
            )?;
            ensure_eq(
                &guard.total_rpcs.load(Ordering::SeqCst),
                &expected_rpcs,
                "campaigns batch total RPC count",
            )?;
        }

        let ids = seed_campaigns(&harness, 260)?;
        harness.state.read().reset_metrics();
        let multi_chunk = observe_merkl_campaigns_batch(
            &harness.client,
            &harness.registry,
            &harness.header,
            &ids,
        )
        .await
        .map_err(|e| e.to_string())?;
        ensure_eq(&multi_chunk.len(), &260, "N=260 campaign batch length")?;
        for (idx, (observed, &expected_id)) in multi_chunk.iter().zip(ids.iter()).enumerate() {
            let idx_u64 = u64::try_from(idx).map_err(|e| e.to_string())?;
            ensure_eq(
                &observed.parameters().id,
                &expected_id,
                "multi-chunk campaign ID order",
            )?;
            ensure_eq(
                &observed.parameters().reward_amount,
                &U256::from(1_000_000u64.saturating_add(idx_u64)),
                "multi-chunk campaign reward amount",
            )?;
        }
        let guard = harness.state.read();
        ensure_eq(
            &guard.multicall_rpcs.load(Ordering::SeqCst),
            &2,
            "N=260 campaign batch must span 2 Multicall3 chunks",
        )?;
        ensure_eq(
            &guard.total_rpcs.load(Ordering::SeqCst),
            &6,
            "N=260 campaign batch total RPC count",
        )?;
        Ok(())
    }

    #[tokio::test]
    async fn batch_prevalidates_all_inputs_with_zero_rpcs() -> Result<(), String> {
        let harness = build_harness(&["merkl_distributor_base", "merkl_creator_base"]).await?;
        let valid_scope = MerklRewardScope {
            chain: Chain::Base,
            beneficiary: Address::repeat_byte(0x11),
            token: Address::repeat_byte(0x22),
        };
        let wrong_chain_scope = MerklRewardScope {
            chain: Chain::EthereumMainnet,
            beneficiary: Address::repeat_byte(0x12),
            token: Address::repeat_byte(0x23),
        };
        let valid = |amt: u64| ImportedMerklProof {
            scope: valid_scope,
            cumulative_amount: U256::from(amt),
            siblings: &[],
        };
        let overflow = ImportedMerklProof {
            scope: valid_scope,
            cumulative_amount: U256::from(1u8) << 208,
            siblings: &[],
        };
        let wrong_chain = || ImportedMerklProof {
            scope: wrong_chain_scope,
            cumulative_amount: U256::from(100),
            siblings: &[],
        };

        harness.state.read().reset_metrics();
        check_cond!(
            matches!(
                verify_merkl_entitlements_batch(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    &[valid(100), overflow, wrong_chain()],
                )
                .await,
                Err(MerklError::AmountOutOfRange)
            ),
            "first-invalid entitlement error precedence must hold",
        );
        check_cond!(
            matches!(
                verify_merkl_entitlements_batch(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    &[valid(100), wrong_chain()],
                )
                .await,
                Err(MerklError::ChainMismatch)
            ),
            "chain mismatch on later batch item must fail before any RPC",
        );
        check_cond!(
            matches!(
                observe_merkl_campaigns_batch(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    &[B256::repeat_byte(0x01), B256::ZERO],
                )
                .await,
                Err(MerklError::InvalidCampaignParameters(_))
            ),
            "zero campaign_id in batch must fail before any RPC",
        );
        ensure_eq(
            &harness.state.read().total_rpcs.load(Ordering::SeqCst),
            &0,
            "invalid batch inputs must issue 0 RPCs",
        )?;
        Ok(())
    }

    #[tokio::test]
    async fn batch_rejects_missing_deployment_pins_with_zero_rpcs() -> Result<(), String> {
        let empty_reg = build_harness(&[]).await?;
        let scope = MerklRewardScope {
            chain: Chain::Base,
            beneficiary: Address::repeat_byte(0x11),
            token: Address::repeat_byte(0x22),
        };
        let p0 = ImportedMerklProof {
            scope,
            cumulative_amount: U256::from(100),
            siblings: &[],
        };
        let p1 = ImportedMerklProof {
            scope,
            cumulative_amount: U256::from(200),
            siblings: &[],
        };
        check_cond!(
            matches!(
                verify_merkl_entitlements_batch(
                    &empty_reg.client,
                    &empty_reg.registry,
                    &empty_reg.header,
                    &[p0, p1],
                )
                .await,
                Err(MerklError::InvalidDeploymentPin("merkl_distributor_base"))
            ),
            "missing distributor pin must fail before any RPC",
        );
        check_cond!(
            matches!(
                observe_merkl_campaigns_batch(
                    &empty_reg.client,
                    &empty_reg.registry,
                    &empty_reg.header,
                    &[B256::repeat_byte(0x01), B256::repeat_byte(0x02)],
                )
                .await,
                Err(MerklError::InvalidDeploymentPin("merkl_creator_base"))
            ),
            "missing creator pin must fail before any RPC",
        );
        ensure_eq(
            &empty_reg.state.read().total_rpcs.load(Ordering::SeqCst),
            &0,
            "missing pin validation must issue 0 RPCs",
        )?;
        Ok(())
    }

    #[tokio::test]
    async fn batch_proxy_failure_takes_precedence_over_fast_multicall_failure() -> Result<(), String>
    {
        let harness = build_harness(&["merkl_distributor_base", "merkl_creator_base"]).await?;
        let fixture = seed_entitlements(&harness, 4)?;
        let campaign_ids = seed_campaigns(&harness, 4)?;
        let slot = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
        let proofs = make_proofs(&fixture);

        {
            let mut guard = harness.state.write();
            guard.hold_proxy_until_eth_calls.store(1, Ordering::SeqCst);
            guard.calls.clear();
            guard.storage.insert(
                (harness.header.block_hash, harness.distributor, slot),
                Address::repeat_byte(0x88).into_word(),
            );
            guard.storage.insert(
                (harness.header.block_hash, harness.creator, slot),
                Address::repeat_byte(0x88).into_word(),
            );
        }
        harness.state.read().reset_metrics();
        check_cond!(
            matches!(
                verify_merkl_entitlements_batch(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    &proofs,
                )
                .await,
                Err(MerklError::ImplementationMismatch)
            ),
            "entitlement batch must prioritize ImplementationMismatch over fast Multicall3 revert",
        );
        harness.state.read().reset_metrics();
        check_cond!(
            matches!(
                observe_merkl_campaigns_batch(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    &campaign_ids,
                )
                .await,
                Err(MerklError::ImplementationMismatch)
            ),
            "campaign batch must prioritize ImplementationMismatch over fast Multicall3 revert",
        );

        {
            let mut guard = harness.state.write();
            guard.storage.insert(
                (harness.header.block_hash, harness.distributor, slot),
                harness.distributor_impl.into_word(),
            );
            guard.storage.insert(
                (harness.header.block_hash, harness.creator, slot),
                harness.creator_impl.into_word(),
            );
            guard
                .code_by_addr
                .insert(harness.distributor_impl, vec![0xff]);
            guard.code_by_addr.insert(harness.creator_impl, vec![0xff]);
        }
        harness.state.read().reset_metrics();
        check_cond!(
            matches!(
                verify_merkl_entitlements_batch(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    &proofs,
                )
                .await,
                Err(MerklError::Registry(_))
            ),
            "entitlement batch must prioritize Registry error over fast Multicall3 revert",
        );
        harness.state.read().reset_metrics();
        check_cond!(
            matches!(
                observe_merkl_campaigns_batch(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    &campaign_ids,
                )
                .await,
                Err(MerklError::Registry(_))
            ),
            "campaign batch must prioritize Registry error over fast Multicall3 revert",
        );
        Ok(())
    }

    #[tokio::test]
    async fn batch_detects_mid_batch_reorg() -> Result<(), String> {
        let harness = build_harness(&["merkl_distributor_base", "merkl_creator_base"]).await?;
        let fixture = seed_entitlements(&harness, 3)?;
        let campaign_ids = seed_campaigns(&harness, 3)?;
        let proofs = make_proofs(&fixture);

        harness.state.write().reorg_on_eth_call = Some(B256::repeat_byte(0x75));
        check_cond!(
            matches!(
                verify_merkl_entitlements_batch(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    &proofs,
                )
                .await,
                Err(MerklError::Rpc(RpcError::ReorgDetected { .. }))
            ),
            "mid-batch reorg during entitlement Multicall3 must fail closed on canonical check",
        );
        {
            let mut guard = harness.state.write();
            guard.canonical_hash = guard.pinned_hash;
            guard.reorg_on_eth_call = Some(B256::repeat_byte(0x76));
        }
        check_cond!(
            matches!(
                observe_merkl_campaigns_batch(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    &campaign_ids,
                )
                .await,
                Err(MerklError::Rpc(RpcError::ReorgDetected { .. }))
            ),
            "mid-batch reorg during campaign Multicall3 must fail closed on canonical check",
        );
        Ok(())
    }

    #[tokio::test]
    async fn batch_rejects_subcall_failures_empty_root_and_distributor_mismatch()
    -> Result<(), String> {
        let harness = build_harness(&["merkl_distributor_base", "merkl_creator_base"]).await?;
        let fixture = seed_entitlements(&harness, 3)?;
        let campaign_ids = seed_campaigns(&harness, 3)?;
        let proofs = make_proofs(&fixture);

        harness.state.write().force_multicall_subcall_fail = true;
        check_cond!(
            matches!(
                verify_merkl_entitlements_batch(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    &proofs,
                )
                .await,
                Err(MerklError::Rpc(RpcError::RpcCallFailed { .. }))
            ),
            "entitlement batch must fail closed on Multicall3 sub-call failure",
        );
        check_cond!(
            matches!(
                observe_merkl_campaigns_batch(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    &campaign_ids,
                )
                .await,
                Err(MerklError::Rpc(RpcError::RpcCallFailed { .. }))
            ),
            "campaign batch must fail closed on Multicall3 sub-call failure",
        );

        {
            let mut guard = harness.state.write();
            guard.force_multicall_subcall_fail = false;
            guard.calls.insert(
                (
                    harness.header.block_hash,
                    harness.distributor,
                    abi::getMerkleRootCall {}.abi_encode(),
                ),
                (true, B256::ZERO.to_vec()),
            );
            guard.calls.insert(
                (
                    harness.header.block_hash,
                    harness.creator,
                    distributorCall {}.abi_encode(),
                ),
                (true, B256::ZERO.to_vec()),
            );
        }
        check_cond!(
            matches!(
                verify_merkl_entitlements_batch(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    &proofs,
                )
                .await,
                Err(MerklError::EmptyRoot)
            ),
            "entitlement batch must reject zero Merkle root",
        );
        check_cond!(
            matches!(
                observe_merkl_campaigns_batch(
                    &harness.client,
                    &harness.registry,
                    &harness.header,
                    &campaign_ids,
                )
                .await,
                Err(MerklError::DistributorMismatch)
            ),
            "campaign batch must reject mismatched distributor address",
        );
        Ok(())
    }

    #[test]
    fn slab_calldata_and_leaf_match_alloy_sol_types() -> Result<(), String> {
        let distributor = Address::repeat_byte(0x55);
        let mut scopes = Vec::with_capacity(64);
        let mut amounts = Vec::with_capacity(64);
        for idx in 0..64usize {
            let beneficiary = address_from_index(0x11, idx)?;
            let token = address_from_index(0x22, idx)?;
            let amount = if idx == 0 {
                U256::ZERO
            } else if idx == 63 {
                (U256::from(1u8) << 208) - U256::from(1u8)
            } else {
                U256::from(1_000_000u64.saturating_add(u64::try_from(idx).unwrap_or(0)))
            };
            scopes.push(MerklRewardScope {
                chain: Chain::Base,
                beneficiary,
                token,
            });
            amounts.push(amount);
            ensure_eq(
                &super::encode_claimed_calldata(beneficiary, token).to_vec(),
                &abi::claimedCall { beneficiary, token }.abi_encode(),
                "single claimed calldata parity",
            )?;
            ensure_eq(
                &super::compute_merkl_leaf(beneficiary, token, amount),
                &keccak256((beneficiary, token, amount).abi_encode_params()),
                "stack leaf hash parity",
            )?;
        }

        let proofs: Vec<ImportedMerklProof<'_>> = scopes
            .iter()
            .zip(amounts.iter())
            .map(|(&scope, &cumulative_amount)| ImportedMerklProof {
                scope,
                cumulative_amount,
                siblings: &[],
            })
            .collect();
        for count in [0usize, 1, 2, 17, 64] {
            let slice = proofs.get(..count).ok_or("slice")?;
            let calls = super::build_entitlement_batch_calls(distributor, slice);
            ensure_eq(&calls.len(), &(count + 1), "batch calls count")?;
            ensure_eq(
                &calls.first().ok_or("root call")?.call_data.as_ref(),
                &abi::getMerkleRootCall {}.abi_encode().as_slice(),
                "root selector parity",
            )?;
            for (call, proof) in calls.iter().skip(1).zip(slice.iter()) {
                ensure_eq(
                    &call.call_data.as_ref(),
                    &abi::claimedCall {
                        beneficiary: proof.scope.beneficiary,
                        token: proof.scope.token,
                    }
                    .abi_encode()
                    .as_slice(),
                    "batch claimed calldata parity",
                )?;
            }
        }
        Ok(())
    }

    #[test]
    fn abi_decoders_match_alloy_sol_types_on_valid_and_malformed_inputs() -> Result<(), String> {
        let max_u208 = (U256::from(1u8) << 208) - U256::from(1u8);
        let max_u48 = U256::from((1u64 << 48) - 1);
        let valid_claimed = (max_u208, max_u48, B256::repeat_byte(0xab)).abi_encode_params();
        ensure_eq(
            &super::decode_claimed_amount(&valid_claimed).map_err(|e| e.to_string())?,
            &max_u208,
            "max uint208/uint48 claimed decode",
        )?;

        let mut dirty_u208 = valid_claimed.clone();
        if let Some(b) = dirty_u208.get_mut(5) {
            *b = 1;
        }
        let mut dirty_u48 = valid_claimed.clone();
        if let Some(b) = dirty_u48.get_mut(57) {
            *b = 1;
        }
        let trailing_claimed = [valid_claimed.as_slice(), &[0u8]].concat();
        for raw in [
            Vec::new(),
            vec![0u8; 31],
            vec![0u8; 95],
            dirty_u208,
            dirty_u48,
            trailing_claimed,
        ] {
            let fast = super::decode_claimed_amount(&raw).map_err(|e| e.to_string());
            let reference = abi::claimedCall::abi_decode_returns_validate(&raw)
                .map(|c| U256::from(c.amount))
                .map_err(|e| MerklError::from(e).to_string());
            ensure_eq(&fast, &reference, "claimed ABI edge-case parity")?;
        }

        for raw in [
            Vec::new(),
            vec![0u8; 31],
            B256::repeat_byte(0x33).to_vec(),
            vec![0x44u8; 33],
        ] {
            let fast = super::decode_merkle_root(&raw).map_err(|e| e.to_string());
            let reference = abi::getMerkleRootCall::abi_decode_returns_validate(&raw)
                .map_err(|e| MerklError::from(e).to_string());
            ensure_eq(&fast, &reference, "root ABI edge-case parity")?;
        }
        Ok(())
    }

    struct SyntheticBatchFixture {
        scopes: Vec<MerklRewardScope>,
        amounts: Vec<U256>,
        siblings: Vec<Vec<B256>>,
        root: B256,
        claimed_resps: Vec<Vec<u8>>,
    }

    fn build_synthetic_batch_fixture(
        count: usize,
        extra_depth: u8,
    ) -> Result<SyntheticBatchFixture, String> {
        let mut scopes = Vec::with_capacity(count);
        let mut amounts = Vec::with_capacity(count);
        let mut leaves = Vec::with_capacity(count);
        let mut claimed_resps = Vec::with_capacity(count);
        for idx in 0..count {
            let beneficiary = address_from_index(0x11, idx)?;
            let token = address_from_index(0x22, idx)?;
            let idx_u64 = u64::try_from(idx).map_err(|e| e.to_string())?;
            let amt = U256::from(10_000u64.saturating_add(idx_u64.saturating_mul(10)));
            scopes.push(MerklRewardScope {
                chain: Chain::Base,
                beneficiary,
                token,
            });
            amounts.push(amt);
            leaves.push(super::compute_merkl_leaf(beneficiary, token, amt));
            claimed_resps.push(
                (
                    U256::from(500u64.saturating_add(idx_u64)),
                    U256::from(1u64),
                    B256::ZERO,
                )
                    .abi_encode_params(),
            );
        }
        let (sub_root, mut siblings) = build_merkle_tree(&leaves)?;
        let mut root = sub_root;
        for lvl in 0..extra_depth {
            let sib = keccak256([0x61u8, lvl]);
            for s in &mut siblings {
                s.push(sib);
            }
            root = hash_sorted_pair(root, sib);
        }
        Ok(SyntheticBatchFixture {
            scopes,
            amounts,
            siblings,
            root,
            claimed_resps,
        })
    }

    fn build_reversed_proofs_and_results(
        fixture: &SyntheticBatchFixture,
    ) -> Result<(Vec<ImportedMerklProof<'_>>, Vec<hpm_rpc::MulticallResult>), String> {
        let count = fixture.scopes.len();
        let mut proofs = Vec::with_capacity(count + 1);
        let mut mc_results = Vec::with_capacity(count + 2);
        mc_results.push(hpm_rpc::MulticallResult {
            succeeded: true,
            return_data: bytes::Bytes::copy_from_slice(fixture.root.as_slice()),
        });
        for idx in (0..count).rev() {
            proofs.push(ImportedMerklProof {
                scope: *fixture.scopes.get(idx).ok_or("scope")?,
                cumulative_amount: *fixture.amounts.get(idx).ok_or("amt")?,
                siblings: fixture.siblings.get(idx).ok_or("sib")?.as_slice(),
            });
            mc_results.push(hpm_rpc::MulticallResult {
                succeeded: true,
                return_data: bytes::Bytes::copy_from_slice(
                    fixture.claimed_resps.get(idx).ok_or("resp")?.as_slice(),
                ),
            });
        }
        proofs.push(ImportedMerklProof {
            scope: *fixture.scopes.last().ok_or("last scope")?,
            cumulative_amount: *fixture.amounts.last().ok_or("last amt")?,
            siblings: fixture.siblings.last().ok_or("last sib")?.as_slice(),
        });
        mc_results.push(hpm_rpc::MulticallResult {
            succeeded: true,
            return_data: bytes::Bytes::copy_from_slice(
                fixture.claimed_resps.last().ok_or("last resp")?.as_slice(),
            ),
        });
        Ok((proofs, mc_results))
    }

    #[test]
    fn dual_edge_trie_parallel_batch_matches_oracle_and_error_precedence() -> Result<(), String> {
        let block = hpm_domain::BlockRef {
            chain: Chain::Base,
            number: 90,
            hash: B256::repeat_byte(0x72),
            parent_hash: B256::repeat_byte(0x71),
            state_root: B256::repeat_byte(0xc2),
            timestamp: 1_200,
        };
        let distributor = Address::repeat_byte(0x55);
        let fixture = build_synthetic_batch_fixture(128, 9)?;
        let (proofs, mc_results) = build_reversed_proofs_and_results(&fixture)?;

        let batch_out =
            super::decode_and_verify_entitlement_batch(block, distributor, &proofs, &mc_results)
                .map_err(|e| e.to_string())?;
        let mut oracle_out = Vec::with_capacity(proofs.len());
        for (proof, res) in proofs.iter().zip(mc_results.iter().skip(1)) {
            oracle_out.push(
                super::decode_and_verify_entitlement(
                    block,
                    distributor,
                    fixture.root,
                    proof,
                    &res.return_data,
                )
                .map_err(|e| e.to_string())?,
            );
        }
        ensure_eq(&batch_out, &oracle_out, "parallel batch vs oracle parity")?;

        let mut mixed_err_mc = mc_results.clone();
        if let Some(slot) = mixed_err_mc.get_mut(1) {
            slot.return_data = bytes::Bytes::from(
                (U256::from(999_999_999u64), U256::from(1u64), B256::ZERO).abi_encode_params(),
            );
        }
        if let Some(slot) = mixed_err_mc.get_mut(80) {
            slot.return_data = bytes::Bytes::from_static(&[0xde, 0xad]);
        }
        check_cond!(
            matches!(
                super::decode_and_verify_entitlement_batch(
                    block,
                    distributor,
                    &proofs,
                    &mixed_err_mc,
                ),
                Err(MerklError::Overclaimed)
            ),
            "chunk 0 Overclaimed must take precedence over later chunk Decode",
        );

        let mut short_mc = mc_results.clone();
        short_mc.truncate(10);
        check_cond!(
            matches!(
                super::decode_and_verify_entitlement_batch(block, distributor, &proofs, &short_mc),
                Err(MerklError::Rpc(RpcError::MulticallDecode(_)))
            ),
            "truncated MulticallResult must fail with MulticallDecode",
        );
        let mut extra_mc = mc_results;
        extra_mc.push(hpm_rpc::MulticallResult {
            succeeded: true,
            return_data: bytes::Bytes::new(),
        });
        check_cond!(
            matches!(
                super::decode_and_verify_entitlement_batch(block, distributor, &proofs, &extra_mc),
                Err(MerklError::Rpc(RpcError::MulticallDecode(_)))
            ),
            "extra MulticallResult must fail with MulticallDecode",
        );
        Ok(())
    }

    #[test]
    fn deep_self_paired_proofs_and_empty_root_precedence_match_oracle() -> Result<(), String> {
        let block = hpm_domain::BlockRef {
            chain: Chain::Base,
            number: 90,
            hash: B256::repeat_byte(0x72),
            parent_hash: B256::repeat_byte(0x71),
            state_root: B256::repeat_byte(0xc2),
            timestamp: 1_200,
        };
        let distributor = Address::repeat_byte(0x55);
        let deep_scope = MerklRewardScope {
            chain: Chain::Base,
            beneficiary: address_from_index(0x31, 0)?,
            token: address_from_index(0x32, 0)?,
        };
        let deep_leaf =
            super::compute_merkl_leaf(deep_scope.beneficiary, deep_scope.token, U256::from(777u64));
        let mut deep_sibs = Vec::with_capacity(40);
        let mut deep_cur = deep_leaf;
        for step in 0..40u8 {
            let sib = if step == 0 {
                deep_leaf
            } else {
                keccak256([0x99u8, step])
            };
            deep_sibs.push(sib);
            deep_cur = hash_sorted_pair(deep_cur, sib);
        }
        let deep_proofs = [
            ImportedMerklProof {
                scope: deep_scope,
                cumulative_amount: U256::from(777u64),
                siblings: deep_sibs.as_slice(),
            },
            ImportedMerklProof {
                scope: deep_scope,
                cumulative_amount: U256::from(777u64),
                siblings: deep_sibs.as_slice(),
            },
        ];
        let deep_claimed = (U256::from(10u64), U256::from(1u64), B256::ZERO).abi_encode_params();
        let deep_mc = vec![
            hpm_rpc::MulticallResult {
                succeeded: true,
                return_data: bytes::Bytes::copy_from_slice(deep_cur.as_slice()),
            },
            hpm_rpc::MulticallResult {
                succeeded: true,
                return_data: bytes::Bytes::copy_from_slice(&deep_claimed),
            },
            hpm_rpc::MulticallResult {
                succeeded: true,
                return_data: bytes::Bytes::copy_from_slice(&deep_claimed),
            },
        ];
        let deep_out =
            super::decode_and_verify_entitlement_batch(block, distributor, &deep_proofs, &deep_mc)
                .map_err(|e| e.to_string())?;
        ensure_eq(&deep_out.len(), &2, "deep proof batch length")?;

        let zero_root_bad_claimed = vec![
            hpm_rpc::MulticallResult {
                succeeded: true,
                return_data: bytes::Bytes::copy_from_slice(B256::ZERO.as_slice()),
            },
            hpm_rpc::MulticallResult {
                succeeded: true,
                return_data: bytes::Bytes::from_static(&[0x01]),
            },
            hpm_rpc::MulticallResult {
                succeeded: true,
                return_data: bytes::Bytes::copy_from_slice(&deep_claimed),
            },
        ];
        check_cond!(
            matches!(
                super::decode_and_verify_entitlement_batch(
                    block,
                    distributor,
                    &deep_proofs,
                    &zero_root_bad_claimed,
                ),
                Err(MerklError::Decode(_))
            ),
            "Decode must precede EmptyRoot on index 0",
        );
        Ok(())
    }
}
