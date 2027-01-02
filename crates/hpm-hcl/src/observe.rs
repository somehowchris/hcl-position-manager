//! Sans-IO observation session for schema-2.0.0 strategies (design §5.1 "Observation session").
//!
//! [`ObservationSession`] plans deterministic, deduplicated [`ReadBatch`] layers per chain at
//! caller-pinned blocks, verifies dynamic target code pins (including EIP-1167 `clone_of`
//! implementation bytecode pins, Rev-5.1 P2-2), evaluates resource `vars`, `present`, `state`,
//! `absorbs`, and `valuation`, schedules ERC-721 custody probes (DD-45) for bound positions, and
//! collects the final balance and allowance layer (§5.1 step 6).
//!
//! Strictly sans-IO: performs zero networking, zero filesystem reads, zero `tokio`, zero `dyn`,
//! and zero `unsafe`.
//!
//! ## Log Scan Encoding
//!
//! For [`ReadKind::Logs`] (`ApprovalForAll` operator scans), the executor encodes the discovered
//! operator addresses in [`ReadOutcome::Returned`] as either empty bytes (no matching logs) or
//! standard ABI-encoded `address[]`.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes, U256, b256, keccak256};
use hpm_domain::{
    AssetId, AssetKind, BlockRef, Bps, CanonicalWriter, Chain, DiagCode, MetamorphicPolicy,
    ResourceAddress, ResourceTypeRef, UnavailableReason,
};
use hpm_execution_ir::model::{
    AbiScalar, AbiShape, AbiValue, AbsorbTarget, AccountDecl, AttrKind, AttrName, AttrValue,
    BindingIdentity, CodeIdentity, DesiredResource, DesiredState, Holding, IdentityKind,
    ManifestProxyEvidence, NftCustody, Observed, ObservedAttr, ObservedState, OperatorScan,
    PrecompileClass, ReadBatch, ReadCall, ReadCallId, ReadEntry, ReadKind, ReadOutcome, ReadResult,
    ReadValues, ResourceObservation, StateSnapshot, TokenStandard, TransitionKey,
    VerifiedDiamondFacet,
};
use hpm_registry::{
    COMPOUND_UNITROLLER_IMPL_SLOT, COMPTROLLER_IMPL_SELECTOR, EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT, FACET_ADDRESS_SELECTOR, IMPLEMENTATION_SELECTOR,
    LiveContractObservation, MutableProxyPolicy, ObservedDiamondFacet, ProxyVerificationMode,
    extract_eip1167_clone_target, extract_eip7702_delegate, scan_evm_bytecode_for_selfdestruct,
    verify::{NATIVE_PRECOMPILE_CODE, PrecompileClass as RegistryPrecompileClass},
    verify_beacon_runtime_bytecode, verify_live_contract,
};
use smallvec::SmallVec;

use crate::abi_shape::decode_outputs;
use crate::contracts::{CompiledContract, ContractSource};
use crate::provider::{
    CallNamespace, CompiledAbsorbs, CompiledProvider, CompiledResource, ProviderCall,
    ProviderObservation, ProviderPin, ProviderReadKind,
};
use crate::recipe::eval::ReadMapRef;
use crate::recipe::{
    self, MAX_COLLECTION, MapKey, Node, PlanValues, RecipeError, RecipeValue, Scope, Slot,
    TypedExpr, eval,
};
use crate::v2::CompiledStrategy;

/// Reserved `ReadValues` key recording the observed bound token id (`self.id`) for downstream
/// sans-IO sessions (`TransitionResolver`, `CallBinder`, `evaluate_import`).
pub(crate) const BOUND_ID_READ_KEY: &str = "__hpm_bound_id";

/// Standard ERC-20 `balanceOf(address)` 4-byte selector (`0x70a08231`).
pub(crate) const ERC20_BALANCE_OF_SELECTOR: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
/// Standard ERC-20 `allowance(address,address)` 4-byte selector (`0xdd62ed3e`).
pub(crate) const ERC20_ALLOWANCE_SELECTOR: [u8; 4] = [0xdd, 0x62, 0xed, 0x3e];
/// Standard ERC-20/ERC-721 `approve(address,uint256)` 4-byte selector (`0x095ea7b3`).
pub(crate) const ERC20_APPROVE_SELECTOR: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];
/// Standard ERC-20 `transfer(address,uint256)` 4-byte selector (`0xa9059cbb`).
pub(crate) const ERC20_TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
/// Standard ERC-721 `ownerOf(uint256)` 4-byte selector (`0x6352211e`).
pub(crate) const ERC721_OWNER_OF_SELECTOR: [u8; 4] = [0x63, 0x52, 0x21, 0x1e];
/// Standard ERC-721 `getApproved(uint256)` 4-byte selector (`0x081812fc`).
pub(crate) const ERC721_GET_APPROVED_SELECTOR: [u8; 4] = [0x08, 0x18, 0x12, 0xfc];
/// Standard ERC-721 `isApprovedForAll(address,address)` 4-byte selector (`0xe985e9c5`).
pub(crate) const ERC721_IS_APPROVED_FOR_ALL_SELECTOR: [u8; 4] = [0xe9, 0x85, 0xe9, 0xc5];
/// `keccak256("Transfer(address,address,uint256)")`.
pub(crate) const ERC721_TRANSFER_TOPIC0: B256 =
    b256!("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");
/// `keccak256("ApprovalForAll(address,address,bool)")`.
pub(crate) const ERC721_APPROVAL_FOR_ALL_TOPIC0: B256 =
    b256!("17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31");

/// Error returned by [`ObservationSession`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed observation session error taxonomy"
)]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ObserveError {
    /// Strategy does not declare exactly one risk mandate (`E5050`).
    #[error("desired-state strategy must declare exactly one risk_mandate")]
    MissingMandate,
    /// Caller omitted the pinned block for a chain referenced by the strategy (`E6100`).
    #[error("missing pinned block for chain {chain}")]
    MissingBlock {
        /// Chain lacking a pinned block reference.
        chain: Chain,
    },
    /// Pinned block map key does not match `block.chain` (`E6100`).
    #[error("pinned block for {expected} carries block reference for {actual}")]
    BlockChainMismatch {
        /// Map key chain.
        expected: Chain,
        /// Chain inside [`BlockRef`].
        actual: Chain,
    },
    /// Desired resource refers to a provider type absent from the library (`E2100`).
    #[error("unknown resource type `{resource}` from `{module_source}`")]
    UnknownResourceType {
        /// Module source path.
        module_source: String,
        /// Resource name.
        resource: String,
    },
    /// Desired resource references an undeclared account (`E2102`).
    #[error("resource `{address}` references unknown account `{account}`")]
    MissingAccount {
        /// Resource instance address.
        address: ResourceAddress,
        /// Missing account name.
        account: String,
    },
    /// [`ObservationSession::finish`] called before all read batches were drained (`E6001`).
    #[error("observation session still has pending read batches")]
    Incomplete,
    /// [`ObservationSession::ingest`] called when no batch was in flight (`E6100`).
    #[error("cannot ingest read results when no read batch is in flight")]
    UnexpectedIngest,
    /// Ingested result carried a [`ReadCallId`] not requested in the active batch (`E6100`).
    #[error("read result {id} was not requested in the active batch")]
    UnexpectedReadResult {
        /// Unexpected read call id.
        id: ReadCallId,
    },
    /// Active batch contained a read id omitted from the ingested results (`E6100`).
    #[error("missing read result for {id} in active batch")]
    MissingReadResult {
        /// Missing read call id.
        id: ReadCallId,
    },
    /// Duplicate results for the same [`ReadCallId`] disagreed on their outcome (`E6100`).
    #[error("conflicting duplicate read results for {id}")]
    InconsistentReadResult {
        /// Conflicting read call id.
        id: ReadCallId,
    },
}

impl ObserveError {
    /// Stable diagnostic code for this error.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::MissingMandate => DiagCode::E5050,
            Self::MissingBlock { .. }
            | Self::BlockChainMismatch { .. }
            | Self::UnexpectedIngest
            | Self::UnexpectedReadResult { .. }
            | Self::MissingReadResult { .. }
            | Self::InconsistentReadResult { .. } => DiagCode::E6100,
            Self::UnknownResourceType { .. } => DiagCode::E2100,
            Self::MissingAccount { .. } => DiagCode::E2102,
            Self::Incomplete => DiagCode::E6001,
        }
    }
}

/// Completed observations produced by [`ObservationSession::finish`] (design §5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservationParts {
    /// Observed state of every desired resource instance.
    pub resources: BTreeMap<ResourceAddress, ResourceObservation>,
    /// Observed token and native balances by `(chain, holder, asset)`.
    pub balances: BTreeMap<(Chain, Address, AssetId), Observed<U256>>,
    /// Observed ERC-20 allowances by `(chain, owner, token, spender)`.
    pub allowances: BTreeMap<(Chain, Address, Address, Address), Observed<U256>>,
    /// Observed ERC-721 single-token approvals by `(chain, collection, id)`.
    pub nft_approvals: BTreeMap<(Chain, Address, U256), Observed<Address>>,
    /// Verified code identities recorded at the pinned block by `(chain, address)`.
    pub code: BTreeMap<(Chain, Address), CodeIdentity>,
    /// Observed ERC-721 custody state for bound NFT positions by `(chain, collection, id)` (DD-45).
    pub nft_custody: BTreeMap<(Chain, Address, U256), NftCustody>,
}

/// Fast deterministic 64-bit hasher for fixed-width byte keys (`ReadCallId`, `Address`, session pins).
#[derive(Default)]
pub(crate) struct FastBytesHasher(u64);

impl Hasher for FastBytesHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        let (chunks, remainder) = bytes.as_chunks::<8>();
        for &chunk in chunks {
            h = (h ^ u64::from_ne_bytes(chunk)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        for &byte in remainder {
            h = (h ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
        self.0 = h ^ (h >> 33);
    }
}

/// [`BuildHasher`] producing [`FastBytesHasher`] instances.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct FastBytesBuildHasher;

impl BuildHasher for FastBytesBuildHasher {
    type Hasher = FastBytesHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastBytesHasher(0xcbf2_9ce4_8422_2325)
    }
}

type FastHashMap<K, V> = HashMap<K, V, FastBytesBuildHasher>;
type FastHashSet<K> = HashSet<K, FastBytesBuildHasher>;

/// Borrowed, zero-allocation pin requirement scoped to a session's lifetime `'a`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum PinReqRef<'a> {
    Manifest(&'a str),
    CloneOf {
        impl_address: Address,
        impl_id: &'a str,
    },
    AttestedBy {
        by: ReadCallId,
    },
    B20,
    Observed,
}

/// Zero-allocation verified/pending/failed pin cache key inside [`ObservationSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct SessionPinKey<'a> {
    chain: Chain,
    address: Address,
    req: PinReqRef<'a>,
}

/// Result of checking a pin during wave planning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PinPlanStatus {
    Ready,
    Pending,
    Failed,
}

type CloneImplKey<'a> = (Chain, Address, &'a str);

#[derive(Debug)]
enum CloneImplState {
    Verified {
        identity: CodeIdentity,
        recorded: bool,
    },
    NeedReads(Vec<ReadCall>),
    Failed,
}

#[derive(Clone, Copy, Debug)]
enum ForEachTargetProj<'a> {
    EachValue,
    EachValueField {
        position: usize,
        name: Option<&'a str>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ForEachCallMode {
    PerItem,
    Invariant,
    AccountInvariant,
}

#[derive(Clone, Copy, Debug)]
struct ForEachDynPlan<'a> {
    target_proj: Option<ForEachTargetProj<'a>>,
    call_mode: ForEachCallMode,
    pin_invariant: bool,
}

enum HoistedForEachPin<'a> {
    Fixed(PinReqRef<'a>),
    AttestedCached(ReadCallId),
    AttestedLocal(ReadCallId, FastHashSet<Address>),
    Failed,
}

#[derive(Clone, Copy)]
struct ForEachDynCtx<'a> {
    inst_idx: usize,
    plan_id: usize,
    read_idx: usize,
    holder: Address,
    chain: Chain,
    block: BlockRef,
    call_spec: &'a ProviderCall,
    provider: &'a CompiledProvider,
    plan: ForEachDynPlan<'a>,
}

/// Precomputed dependency and static-target metadata for one read inside a `ProviderObservation`.
#[derive(Debug)]
struct ReadDepMeta<'a> {
    dep_reads: SmallVec<[usize; 4]>,
    dep_vars: SmallVec<[usize; 4]>,
    dep_read_mask: u64,
    dep_var_mask: u64,
    static_target_pin: Option<(Address, PinReqRef<'a>)>,
    for_each_pure_each_value: bool,
    account_only_static_call: bool,
    for_each_dyn: Option<ForEachDynPlan<'a>>,
}

/// Precomputed dependency metadata for one observe `vars` entry.
#[derive(Debug)]
struct VarDepMeta {
    dep_reads: SmallVec<[usize; 4]>,
    dep_vars: SmallVec<[usize; 4]>,
    dep_read_mask: u64,
    dep_var_mask: u64,
    uses_self_id: bool,
}

/// Pre-filtered static approval entry for tail balance/allowance collection.
#[derive(Debug)]
struct StaticTailApprove<'a> {
    asset: &'a TypedExpr,
    spender: &'a TypedExpr,
    amount: &'a TypedExpr,
    standard: TokenStandard,
    amount_is_static: bool,
}

/// Per-`(module_source, resource, chain)` precomputed observation plan shared by all instances
/// of that resource type on that chain.
#[derive(Debug)]
struct ObservePlanMeta<'a> {
    use_bitmasks: bool,
    read_deps: Vec<ReadDepMeta<'a>>,
    var_deps: Vec<VarDepMeta>,
    static_tail_consumes: Vec<&'a TypedExpr>,
    static_tail_approves: Vec<StaticTailApprove<'a>>,
    has_origin_assets: bool,
}

/// Typed scalar cache key for `for_each` pure-`each.value` read call deduplication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ForEachCacheKey {
    Uint(U256),
    Address(Address),
}

#[inline]
const fn for_each_cache_key(val: &RecipeValue) -> Option<ForEachCacheKey> {
    match *val {
        RecipeValue::Uint(u) => Some(ForEachCacheKey::Uint(u)),
        RecipeValue::Address(a) => Some(ForEachCacheKey::Address(a)),
        _ => None,
    }
}

/// Sans-IO session that drives pinned observation batches for a [`CompiledStrategy`].
#[derive(Debug)]
pub struct ObservationSession<'a> {
    strategy: &'a CompiledStrategy,
    max_slippage_bps: Bps,
    metamorphic: MetamorphicPolicy,
    blocks: BTreeMap<Chain, BlockRef>,
    ordered_chains: Vec<Chain>,
    plan_metas: Vec<ObservePlanMeta<'a>>,
    instances: Vec<InstanceState<'a>>,
    active_by_chain: BTreeMap<Chain, Vec<usize>>,
    awaiting_pin: BTreeMap<Chain, Vec<PendingReadEntry<'a>>>,
    answered: FastHashMap<ReadCallId, ReadOutcome>,
    decoded_calls: FastHashMap<(ReadCallId, usize, usize), Observed<AbiValue>>,
    for_each_scalar_calls: FastHashMap<(usize, usize, ForEachCacheKey), ReadCallId>,
    for_each_dyn_calls: FastHashMap<(usize, usize, Address, Address), ReadCallId>,
    account_static_calls: FastHashMap<(usize, usize, Address), ReadCallId>,
    eip55_cache: FastHashMap<Address, String>,
    attested_read_addrs: FastHashMap<ReadCallId, FastHashSet<Address>>,
    owned_ids_logs_cache: FastHashMap<ReadCallId, Result<Vec<U256>, UnavailableReason>>,
    owned_ids_verify_plans: FastHashMap<(Chain, Address, ReadCallId), Vec<(U256, ReadCallId)>>,
    owned_ids_verified_cache: FastHashMap<(Chain, Address, ReadCallId, Address), Vec<U256>>,
    custody_logs_cache: FastHashMap<ReadCallId, Result<Vec<Address>, UnavailableReason>>,
    in_flight: Option<InFlightBatch<'a>>,
    phase: SessionPhase,
    finalized_resources: BTreeMap<ResourceAddress, ResourceObservation>,
    balances: BTreeMap<(Chain, Address, AssetId), Observed<U256>>,
    allowances: BTreeMap<(Chain, Address, Address, Address), Observed<U256>>,
    nft_approvals: BTreeMap<(Chain, Address, U256), Observed<Address>>,
    code: BTreeMap<(Chain, Address), CodeIdentity>,
    verified_pins: FastHashSet<SessionPinKey<'a>>,
    failed_pins: FastHashSet<SessionPinKey<'a>>,
    pending_pin_reads: FastHashMap<SessionPinKey<'a>, Vec<ReadCall>>,
    clone_impl_states: FastHashMap<CloneImplKey<'a>, CloneImplState>,
    nft_custody: BTreeMap<(Chain, Address, U256), NftCustody>,
    custody_states: Vec<CustodyState>,
    custody_op_groups: Vec<CustodyOpsGroup>,
    custody_op_group_index: HashMap<CustodyOpsKey, usize>,
    tail_requests: BTreeMap<Chain, TailChainRequests>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionPhase {
    Reads,
    CustodyScan,
    CustodyOperators,
    BalancesAndAllowances,
    Done,
}

#[derive(Debug)]
enum InFlightBatch<'a> {
    Reads {
        chain: Chain,
        expected: FastHashSet<ReadCallId>,
        entries: Vec<PendingReadEntry<'a>>,
    },
    CustodyScan {
        expected: FastHashSet<ReadCallId>,
        indices: Vec<usize>,
        group_indices: Vec<usize>,
    },
    CustodyOperators {
        expected: FastHashSet<ReadCallId>,
        group_indices: Vec<usize>,
    },
    Tail {
        chain: Chain,
        expected: FastHashSet<ReadCallId>,
    },
}

#[derive(Debug)]
enum PendingReadEntry<'a> {
    Single {
        instance_idx: usize,
        read_idx: usize,
        target: Address,
        requirement: PinReqRef<'a>,
        eth_call_id: ReadCallId,
    },
    KeyedStatic {
        instance_idx: usize,
        read_idx: usize,
        target: Address,
        requirement: PinReqRef<'a>,
        items: Vec<(String, ReadCallId)>,
    },
    Keyed {
        instance_idx: usize,
        read_idx: usize,
        items: Vec<PendingKeyedItem<'a>>,
    },
    OwnedIdsScan {
        instance_idx: usize,
        read_idx: usize,
        collection: Address,
        requirement: PinReqRef<'a>,
        logs_call_id: ReadCallId,
    },
    OwnedIdsVerify {
        instance_idx: usize,
        read_idx: usize,
        collection: Address,
        logs_call_id: ReadCallId,
    },
}

#[derive(Debug)]
struct PendingKeyedItem<'a> {
    key: String,
    target: Address,
    requirement: PinReqRef<'a>,
    eth_call_id: ReadCallId,
}

#[derive(Debug)]
struct InstanceState<'a> {
    address: &'a ResourceAddress,
    desired: &'a DesiredResource,
    provider: &'a CompiledProvider,
    resource: &'a CompiledResource,
    obs_recipe: &'a ProviderObservation,
    plan_id: usize,
    holder: Address,
    bound_id: Option<U256>,
    binding_operators: Option<&'a OperatorScan>,
    attrs: BTreeMap<String, RecipeValue>,
    contract_maps: Arc<ContractMaps>,
    resolved_reads: BTreeMap<String, ReadEntry>,
    resolved_reads_mask: u64,
    awaiting_reads_mask: u64,
    awaiting_reads_overflow: Vec<usize>,
    resolved_read_flags: Vec<bool>,
    has_unavailable_read: bool,
    resolved_vars: BTreeMap<String, RecipeValue>,
    var_failures: BTreeMap<String, UnavailableReason>,
    done_vars_mask: u64,
    done_var_flags: Vec<bool>,
    read_call_ids: BTreeMap<String, ReadCallId>,
    owned_ids_logs_calls: BTreeMap<usize, ReadCallId>,
    remaining_reads: Vec<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadDisposition {
    Known,
    Unavailable,
}

impl InstanceState<'_> {
    #[inline]
    fn mark_read_resolved(&mut self, read_idx: usize, disposition: ReadDisposition) {
        self.clear_read_awaiting(read_idx);
        self.remaining_reads.retain(|&idx| idx != read_idx);
        if read_idx < 64 {
            self.resolved_reads_mask |= 1_u64 << read_idx;
        } else if let Some(slot) = self.resolved_read_flags.get_mut(read_idx) {
            *slot = true;
        }
        if disposition == ReadDisposition::Unavailable {
            self.has_unavailable_read = true;
        }
    }

    #[inline]
    fn is_read_resolved(&self, read_idx: usize) -> bool {
        if read_idx < 64 {
            (self.resolved_reads_mask & (1_u64 << read_idx)) != 0
        } else {
            self.resolved_read_flags
                .get(read_idx)
                .copied()
                .unwrap_or(false)
        }
    }

    #[inline]
    fn mark_read_awaiting(&mut self, read_idx: usize) {
        if read_idx < 64 {
            self.awaiting_reads_mask |= 1_u64 << read_idx;
        } else if !self.awaiting_reads_overflow.contains(&read_idx) {
            self.awaiting_reads_overflow.push(read_idx);
        }
    }

    #[inline]
    fn clear_read_awaiting(&mut self, read_idx: usize) {
        if read_idx < 64 {
            self.awaiting_reads_mask &= !(1_u64 << read_idx);
        } else {
            self.awaiting_reads_overflow.retain(|&idx| idx != read_idx);
        }
    }

    #[inline]
    fn is_read_awaiting(&self, read_idx: usize) -> bool {
        if read_idx < 64 {
            (self.awaiting_reads_mask & (1_u64 << read_idx)) != 0
        } else {
            self.awaiting_reads_overflow.contains(&read_idx)
        }
    }

    #[inline]
    fn mark_var_done(&mut self, var_idx: usize) {
        if var_idx < 64 {
            self.done_vars_mask |= 1_u64 << var_idx;
        } else if let Some(slot) = self.done_var_flags.get_mut(var_idx) {
            *slot = true;
        }
    }

    #[inline]
    fn is_var_done(&self, var_idx: usize) -> bool {
        if var_idx < 64 {
            (self.done_vars_mask & (1_u64 << var_idx)) != 0
        } else {
            self.done_var_flags.get(var_idx).copied().unwrap_or(false)
        }
    }
}

type CustodyOpsKey = (Chain, Address, Address, u64, Vec<Address>);

#[derive(Debug)]
struct CustodyOpsGroup {
    chain: Chain,
    holder: Address,
    collection: Address,
    from_block: u64,
    prior_operators: Vec<Address>,
    logs_id: Option<ReadCallId>,
    candidate_operators: BTreeSet<Address>,
    operator_calls: BTreeMap<Address, ReadCallId>,
    logs_failed: Option<UnavailableReason>,
    scan_done: bool,
    ops_done: bool,
}

#[derive(Debug)]
struct CustodyState {
    chain: Chain,
    collection: Address,
    token_id: U256,
    ops_group_idx: usize,
    get_approved_id: Option<ReadCallId>,
    approved_outcome: Option<Observed<Address>>,
    scan_done: bool,
}

#[derive(Debug, Default)]
struct TailChainRequests {
    emitted: bool,
    balances: Vec<(Address, AssetId, ReadCallId, Option<ReadKind>)>,
    allowances: Vec<(Address, Address, Address, ReadCallId, Option<ReadKind>)>,
    nft_approvals: Vec<(Address, U256, ReadCallId, Option<ReadKind>)>,
}

impl<'a> ObservationSession<'a> {
    /// Creates a new sans-IO observation session for `strategy` pinned to `blocks`.
    ///
    /// Fails closed with [`ObserveError::MissingMandate`] (`E5050`) before scheduling any reads
    /// if the strategy does not hold exactly one risk mandate.
    ///
    /// # Errors
    ///
    /// Returns [`ObserveError`] if the mandate is missing/ambiguous, a required chain block is
    /// missing or mismatched, or a desired resource references an unknown resource type or account.
    pub fn new(
        strategy: &'a CompiledStrategy,
        records: &'a StateSnapshot,
        blocks: &BTreeMap<Chain, BlockRef>,
    ) -> Result<Self, ObserveError> {
        let mandate = strategy
            .mandate()
            .map_err(|_| ObserveError::MissingMandate)?;
        let max_slippage_bps = mandate.max_slippage_bps();
        let metamorphic = if mandate.allow_metamorphic() {
            MetamorphicPolicy::AllowExplicitlyWaived
        } else {
            MetamorphicPolicy::RejectSelfDestruct
        };

        let mut owned_blocks = BTreeMap::new();
        for (&chain, block) in blocks {
            if block.chain != chain {
                return Err(ObserveError::BlockChainMismatch {
                    expected: chain,
                    actual: block.chain,
                });
            }
            owned_blocks.insert(chain, *block);
        }

        let mut chain_set: BTreeSet<Chain> = owned_blocks.keys().copied().collect();
        let mut instances = Vec::with_capacity(strategy.desired.resources.len());
        let mut active_by_chain: BTreeMap<Chain, Vec<usize>> = BTreeMap::new();
        let mut contract_maps_cache: HashMap<(&'a str, Chain), Arc<ContractMaps>> = HashMap::new();
        let mut plan_metas: Vec<ObservePlanMeta<'a>> = Vec::new();
        let mut plan_meta_index: HashMap<(&'a str, &'a str, Chain), usize> = HashMap::new();

        for (addr, desired) in &strategy.desired.resources {
            if !owned_blocks.contains_key(&desired.chain) {
                return Err(ObserveError::MissingBlock {
                    chain: desired.chain,
                });
            }
            chain_set.insert(desired.chain);
            let inst_idx = instances.len();
            let inst = build_instance_state(
                strategy,
                records,
                addr,
                desired,
                &mut contract_maps_cache,
                &mut plan_metas,
                &mut plan_meta_index,
            )?;
            if !inst.remaining_reads.is_empty() {
                active_by_chain
                    .entry(desired.chain)
                    .or_default()
                    .push(inst_idx);
            }
            instances.push(inst);
        }

        let mut ordered_chains: Vec<Chain> = chain_set.into_iter().collect();
        ordered_chains.sort_by_key(|c| c.chain_id().0);

        Ok(Self {
            strategy,
            max_slippage_bps,
            metamorphic,
            blocks: owned_blocks,
            ordered_chains,
            plan_metas,
            instances,
            active_by_chain,
            awaiting_pin: BTreeMap::new(),
            answered: FastHashMap::with_hasher(FastBytesBuildHasher),
            decoded_calls: FastHashMap::with_hasher(FastBytesBuildHasher),
            for_each_scalar_calls: FastHashMap::with_hasher(FastBytesBuildHasher),
            for_each_dyn_calls: FastHashMap::with_hasher(FastBytesBuildHasher),
            account_static_calls: FastHashMap::with_hasher(FastBytesBuildHasher),
            eip55_cache: FastHashMap::with_hasher(FastBytesBuildHasher),
            attested_read_addrs: FastHashMap::with_hasher(FastBytesBuildHasher),
            owned_ids_logs_cache: FastHashMap::with_hasher(FastBytesBuildHasher),
            owned_ids_verify_plans: FastHashMap::with_hasher(FastBytesBuildHasher),
            owned_ids_verified_cache: FastHashMap::with_hasher(FastBytesBuildHasher),
            custody_logs_cache: FastHashMap::with_hasher(FastBytesBuildHasher),
            in_flight: None,
            phase: SessionPhase::Reads,
            finalized_resources: BTreeMap::new(),
            balances: BTreeMap::new(),
            allowances: BTreeMap::new(),
            nft_approvals: BTreeMap::new(),
            code: BTreeMap::new(),
            verified_pins: FastHashSet::with_hasher(FastBytesBuildHasher),
            failed_pins: FastHashSet::with_hasher(FastBytesBuildHasher),
            pending_pin_reads: FastHashMap::with_hasher(FastBytesBuildHasher),
            clone_impl_states: FastHashMap::with_hasher(FastBytesBuildHasher),
            nft_custody: BTreeMap::new(),
            custody_states: Vec::new(),
            custody_op_groups: Vec::new(),
            custody_op_group_index: HashMap::new(),
            tail_requests: BTreeMap::new(),
        })
    }

    /// Returns the next deduplicated [`ReadBatch`] to execute, or `None` when observation is
    /// complete (or a batch is already in flight awaiting [`Self::ingest`]).
    pub fn next_batch(&mut self) -> Option<ReadBatch> {
        if self.in_flight.is_some() {
            return None;
        }
        loop {
            match self.phase {
                SessionPhase::Reads => {
                    if let Some(batch) = self.plan_next_read_batch() {
                        return Some(batch);
                    }
                    self.finalize_read_phase();
                    self.phase = SessionPhase::CustodyScan;
                }
                SessionPhase::CustodyScan => {
                    if let Some(batch) = self.plan_next_custody_scan_batch() {
                        return Some(batch);
                    }
                    self.phase = SessionPhase::CustodyOperators;
                }
                SessionPhase::CustodyOperators => {
                    if let Some(batch) = self.plan_next_custody_ops_batch() {
                        return Some(batch);
                    }
                    self.finalize_custody_phase();
                    self.prepare_tail_requests();
                    self.phase = SessionPhase::BalancesAndAllowances;
                }
                SessionPhase::BalancesAndAllowances => {
                    if let Some(batch) = self.plan_next_tail_batch() {
                        return Some(batch);
                    }
                    self.phase = SessionPhase::Done;
                    return None;
                }
                SessionPhase::Done => return None,
            }
        }
    }

    /// Ingests raw [`ReadResult`]s for the active batch emitted by [`Self::next_batch`].
    ///
    /// Order-invariant and duplicate-tolerant: identical duplicates for the same [`ReadCallId`]
    /// are accepted idempotently; conflicting duplicates, unknown ids, or missing batch ids fail
    /// closed with `E6100`.
    ///
    /// # Errors
    ///
    /// Returns [`ObserveError`] if no batch is in flight or the results are inconsistent with
    /// the active batch.
    pub fn ingest(&mut self, results: Vec<ReadResult>) -> Result<(), ObserveError> {
        let Some(batch) = self.in_flight.take() else {
            return Err(ObserveError::UnexpectedIngest);
        };
        let expected = match &batch {
            InFlightBatch::Reads { expected, .. }
            | InFlightBatch::CustodyScan { expected, .. }
            | InFlightBatch::CustodyOperators { expected, .. }
            | InFlightBatch::Tail { expected, .. } => expected,
        };

        let ingested = validate_and_dedup_results_hashed(expected, results)?;
        self.answered.extend(ingested);
        self.pending_pin_reads.clear();
        self.clone_impl_states
            .retain(|_, state| !matches!(state, CloneImplState::NeedReads(_)));

        match batch {
            InFlightBatch::Reads { chain, entries, .. } => {
                self.apply_read_entries(chain, entries);
            }
            InFlightBatch::CustodyScan {
                indices,
                group_indices,
                ..
            } => {
                self.apply_custody_scan_results(&indices, &group_indices);
            }
            InFlightBatch::CustodyOperators { group_indices, .. } => {
                self.apply_custody_ops_results(&group_indices);
            }
            InFlightBatch::Tail { chain, .. } => {
                self.apply_tail_results(chain);
            }
        }
        Ok(())
    }

    /// Consumes a finished session and returns the canonical [`ObservationParts`].
    ///
    /// # Errors
    ///
    /// Returns [`ObserveError::Incomplete`] (`E6001`) if any batches remain unexecuted or
    /// uningested.
    pub fn finish(mut self) -> Result<ObservationParts, ObserveError> {
        if self.in_flight.is_some() {
            return Err(ObserveError::Incomplete);
        }
        if self.phase != SessionPhase::Done && self.next_batch().is_some() {
            return Err(ObserveError::Incomplete);
        }
        Ok(ObservationParts {
            resources: self.finalized_resources,
            balances: self.balances,
            allowances: self.allowances,
            nft_approvals: self.nft_approvals,
            code: self.code,
            nft_custody: self.nft_custody,
        })
    }

    fn plan_next_read_batch(&mut self) -> Option<ReadBatch> {
        let chains_len = self.ordered_chains.len();
        let mut chain_pos = 0usize;
        while chain_pos < chains_len {
            let Some(&chain) = self.ordered_chains.get(chain_pos) else {
                break;
            };
            chain_pos = chain_pos.saturating_add(1);
            if let Some(batch) = self.plan_read_batch_for_chain(chain) {
                return Some(batch);
            }
        }
        None
    }

    fn plan_read_batch_for_chain(&mut self, chain: Chain) -> Option<ReadBatch> {
        let block = *self.blocks.get(&chain)?;
        loop {
            let mut batch_calls: FastHashMap<ReadCallId, ReadCall> =
                FastHashMap::with_hasher(FastBytesBuildHasher);
            let mut enqueued_pins: FastHashSet<SessionPinKey<'a>> =
                FastHashSet::with_hasher(FastBytesBuildHasher);
            let mut entries: Vec<PendingReadEntry<'a>> = Vec::new();
            let mut resolved_inline = false;

            // Drain any entries from the prior wave whose eth_call/logs already completed but whose
            // multi-round proxy/clone pin needed another round of code/storage reads.
            if let Some(awaiting) = self.awaiting_pin.get_mut(&chain).map(std::mem::take) {
                for entry in awaiting {
                    self.requeue_awaiting_pin_entry(
                        entry,
                        chain,
                        &mut batch_calls,
                        &mut enqueued_pins,
                        &mut entries,
                        &mut resolved_inline,
                    );
                }
            }

            let active_list = self
                .active_by_chain
                .get_mut(&chain)
                .map_or_default(std::mem::take);
            let mut still_active = Vec::with_capacity(active_list.len());
            let mut ready_buf: SmallVec<[usize; 8]> = SmallVec::new();

            for inst_idx in active_list {
                let Some(plan_id) = self.instances.get(inst_idx).map(|i| i.plan_id) else {
                    continue;
                };
                let Some(meta) = self.plan_metas.get(plan_id) else {
                    continue;
                };
                if let Some(inst) = self.instances.get_mut(inst_idx) {
                    if inst.remaining_reads.is_empty() {
                        continue;
                    }
                    // Refresh observe `vars` whose read/var dependencies are already known so
                    // downstream `for_each = vars.<name>` reads can expand immediately.
                    refresh_ready_observe_vars(inst, meta, &block, self.max_slippage_bps);
                    ready_buf.clear();
                    collect_ready_reads_into(inst, meta, &mut ready_buf);
                }
                for &read_idx in &ready_buf {
                    self.schedule_or_resolve_read(
                        inst_idx,
                        read_idx,
                        chain,
                        &block,
                        &mut batch_calls,
                        &mut enqueued_pins,
                        &mut entries,
                        &mut resolved_inline,
                    );
                }
                if self
                    .instances
                    .get(inst_idx)
                    .is_some_and(|i| !i.remaining_reads.is_empty())
                {
                    still_active.push(inst_idx);
                }
            }
            if !still_active.is_empty() {
                self.active_by_chain.insert(chain, still_active);
            }

            if !batch_calls.is_empty() {
                let mut expected: FastHashSet<ReadCallId> =
                    FastHashSet::with_capacity_and_hasher(batch_calls.len(), FastBytesBuildHasher);
                let mut calls: Vec<ReadCall> = Vec::with_capacity(batch_calls.len());
                for (id, call) in batch_calls {
                    expected.insert(id);
                    calls.push(call);
                }
                calls.sort_unstable_by_key(|c| c.id);
                self.in_flight = Some(InFlightBatch::Reads {
                    chain,
                    expected,
                    entries,
                });
                return Some(ReadBatch {
                    chain,
                    block,
                    calls,
                });
            }

            if !entries.is_empty() {
                // Every call in this layer was already cached in `self.answered`.
                self.apply_read_entries(chain, entries);
                resolved_inline = true;
            }

            if !resolved_inline {
                return None;
            }
        }
    }

    fn ensure_clone_impl_state(&mut self, key: CloneImplKey<'a>, provider: &'a CompiledProvider) {
        if self.clone_impl_states.contains_key(&key) {
            return;
        }
        let (chain, impl_address, impl_id) = key;
        let manifest_pin = SessionPinKey {
            chain,
            address: impl_address,
            req: PinReqRef::Manifest(impl_id),
        };
        if self.verified_pins.contains(&manifest_pin)
            && let Some(existing) = self.code.get(&(chain, impl_address))
        {
            self.clone_impl_states.insert(
                key,
                CloneImplState::Verified {
                    identity: copy_code_identity(existing),
                    recorded: true,
                },
            );
            return;
        }
        let state = match provider.namespaces.contract_by_id_str(impl_id, chain) {
            None => CloneImplState::Failed,
            Some(contract) => match verify_manifest_contract_step(
                contract,
                impl_address,
                chain,
                OutcomeLookup::Hashed(&self.answered),
                self.metamorphic,
            ) {
                PinStepOutcome::NeedReads(reads) => CloneImplState::NeedReads(reads),
                PinStepOutcome::Verified(outcome) => match *outcome {
                    VerifiedPinOutcome::Single(identity) => CloneImplState::Verified {
                        identity,
                        recorded: false,
                    },
                    VerifiedPinOutcome::Clone { .. } => CloneImplState::Failed,
                },
                PinStepOutcome::Failed => CloneImplState::Failed,
            },
        };
        self.clone_impl_states.insert(key, state);
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "evaluates one EIP-1167 clone pin reusing session-cached implementation verification"
    )]
    fn evaluate_clone_pin_cached(
        &mut self,
        chain: Chain,
        target: Address,
        impl_address: Address,
        impl_id: &'a str,
        provider: &'a CompiledProvider,
        batch_calls: Option<&mut FastHashMap<ReadCallId, ReadCall>>,
        enqueued_pins: Option<&mut FastHashSet<SessionPinKey<'a>>>,
    ) -> PinPlanStatus {
        let pin_key = SessionPinKey {
            chain,
            address: target,
            req: PinReqRef::CloneOf {
                impl_address,
                impl_id,
            },
        };
        let impl_key: CloneImplKey<'a> = (chain, impl_address, impl_id);
        self.ensure_clone_impl_state(impl_key, provider);
        if matches!(
            self.clone_impl_states.get(&impl_key),
            None | Some(CloneImplState::Failed)
        ) {
            self.failed_pins.insert(pin_key);
            return PinPlanStatus::Failed;
        }
        let target_code_id = code_read_id(chain, target);
        let target_outcome = self.answered.get(&target_code_id);
        let impl_pending = matches!(
            self.clone_impl_states.get(&impl_key),
            Some(CloneImplState::NeedReads(_))
        );
        if target_outcome.is_none() || impl_pending {
            if let Some(batch) = batch_calls {
                if target_outcome.is_none() {
                    batch.entry(target_code_id).or_insert_with(|| ReadCall {
                        id: target_code_id,
                        kind: ReadKind::Code { address: target },
                    });
                }
                if let Some(CloneImplState::NeedReads(reads)) =
                    self.clone_impl_states.get(&impl_key)
                {
                    for rc in reads {
                        if !self.answered.contains_key(&rc.id) {
                            batch.entry(rc.id).or_insert_with(|| copy_read_call(rc));
                        }
                    }
                }
            }
            if let Some(enqueued) = enqueued_pins {
                enqueued.insert(pin_key);
            }
            return PinPlanStatus::Pending;
        }
        let Some(ReadOutcome::Returned(code)) = target_outcome else {
            self.failed_pins.insert(pin_key);
            return PinPlanStatus::Failed;
        };
        if extract_eip1167_clone_target(code.as_ref()) != Some(impl_address) {
            self.failed_pins.insert(pin_key);
            return PinPlanStatus::Failed;
        }
        upgrade_code_identity(
            &mut self.code,
            chain,
            target,
            &CodeIdentity::Clone {
                implementation: impl_address,
            },
        );
        if let Some(CloneImplState::Verified { identity, recorded }) =
            self.clone_impl_states.get_mut(&impl_key)
            && !*recorded
        {
            *recorded = true;
            upgrade_code_identity(&mut self.code, chain, impl_address, identity);
            self.verified_pins.insert(SessionPinKey {
                chain,
                address: impl_address,
                req: PinReqRef::Manifest(impl_id),
            });
        }
        self.verified_pins.insert(pin_key);
        PinPlanStatus::Ready
    }

    fn ensure_pin_ready_for_wave(
        &mut self,
        chain: Chain,
        target: Address,
        requirement: PinReqRef<'a>,
        provider: &'a CompiledProvider,
        batch_calls: &mut FastHashMap<ReadCallId, ReadCall>,
        enqueued_pins: &mut FastHashSet<SessionPinKey<'a>>,
    ) -> PinPlanStatus {
        let pin_key = SessionPinKey {
            chain,
            address: target,
            req: requirement,
        };
        if self.verified_pins.contains(&pin_key) {
            return PinPlanStatus::Ready;
        }
        if self.failed_pins.contains(&pin_key) {
            return PinPlanStatus::Failed;
        }
        if enqueued_pins.contains(&pin_key) {
            return PinPlanStatus::Pending;
        }
        if let PinReqRef::CloneOf {
            impl_address,
            impl_id,
        } = requirement
        {
            return self.evaluate_clone_pin_cached(
                chain,
                target,
                impl_address,
                impl_id,
                provider,
                Some(batch_calls),
                Some(enqueued_pins),
            );
        }
        if let Some(cached_reads) = self.pending_pin_reads.get(&pin_key) {
            for rc in cached_reads {
                if !self.answered.contains_key(&rc.id) {
                    batch_calls
                        .entry(rc.id)
                        .or_insert_with(|| copy_read_call(rc));
                }
            }
            enqueued_pins.insert(pin_key);
            return PinPlanStatus::Pending;
        }
        match evaluate_pin_step_ref(
            requirement,
            provider,
            chain,
            target,
            OutcomeLookup::Hashed(&self.answered),
            self.metamorphic,
        ) {
            PinStepOutcome::Failed => {
                self.failed_pins.insert(pin_key);
                PinPlanStatus::Failed
            }
            PinStepOutcome::Verified(verified) => {
                record_verified_pin_ref(
                    chain,
                    target,
                    requirement,
                    *verified,
                    &mut self.verified_pins,
                    &mut self.code,
                );
                PinPlanStatus::Ready
            }
            PinStepOutcome::NeedReads(pin_reads) => {
                for rc in &pin_reads {
                    if !self.answered.contains_key(&rc.id) {
                        batch_calls
                            .entry(rc.id)
                            .or_insert_with(|| copy_read_call(rc));
                    }
                }
                self.pending_pin_reads.insert(pin_key, pin_reads);
                enqueued_pins.insert(pin_key);
                PinPlanStatus::Pending
            }
        }
    }

    fn fail_read_code_pin(
        &mut self,
        instance_idx: usize,
        read_idx: usize,
        resolved_inline: &mut bool,
    ) {
        if let Some(inst) = self.instances.get_mut(instance_idx)
            && let Some(read_spec) = inst.obs_recipe.reads.get(read_idx)
        {
            inst.mark_read_resolved(read_idx, ReadDisposition::Unavailable);
            inst.resolved_reads.insert(
                String::from(read_spec.name.as_str()),
                ReadEntry::Single(Observed::Unavailable(UnavailableReason::CodePin)),
            );
            *resolved_inline = true;
        }
    }

    fn requeue_awaiting_pin_entry(
        &mut self,
        entry: PendingReadEntry<'a>,
        chain: Chain,
        batch_calls: &mut FastHashMap<ReadCallId, ReadCall>,
        enqueued_pins: &mut FastHashSet<SessionPinKey<'a>>,
        entries: &mut Vec<PendingReadEntry<'a>>,
        resolved_inline: &mut bool,
    ) {
        match &entry {
            PendingReadEntry::Single {
                instance_idx,
                read_idx,
                target,
                requirement,
                ..
            }
            | PendingReadEntry::KeyedStatic {
                instance_idx,
                read_idx,
                target,
                requirement,
                ..
            }
            | PendingReadEntry::OwnedIdsScan {
                instance_idx,
                read_idx,
                collection: target,
                requirement,
                ..
            } => {
                let (instance_idx, read_idx, target, requirement) =
                    (*instance_idx, *read_idx, *target, *requirement);
                let Some(provider) = self.instances.get(instance_idx).map(|i| i.provider) else {
                    return;
                };
                if self.ensure_pin_ready_for_wave(
                    chain,
                    target,
                    requirement,
                    provider,
                    batch_calls,
                    enqueued_pins,
                ) == PinPlanStatus::Failed
                {
                    self.fail_read_code_pin(instance_idx, read_idx, resolved_inline);
                    return;
                }
            }
            PendingReadEntry::Keyed {
                instance_idx,
                read_idx,
                items,
            } => {
                let (instance_idx, read_idx) = (*instance_idx, *read_idx);
                let Some(provider) = self.instances.get(instance_idx).map(|i| i.provider) else {
                    return;
                };
                for item in items {
                    if self.ensure_pin_ready_for_wave(
                        chain,
                        item.target,
                        item.requirement,
                        provider,
                        batch_calls,
                        enqueued_pins,
                    ) == PinPlanStatus::Failed
                    {
                        self.fail_read_code_pin(instance_idx, read_idx, resolved_inline);
                        return;
                    }
                }
            }
            PendingReadEntry::OwnedIdsVerify { .. } => {}
        }
        entries.push(entry);
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "internal DAG layer scheduler handles single, keyed for_each, and owned_ids reads"
    )]
    fn schedule_or_resolve_read(
        &mut self,
        inst_idx: usize,
        read_idx: usize,
        chain: Chain,
        block: &BlockRef,
        batch_calls: &mut FastHashMap<ReadCallId, ReadCall>,
        enqueued_pins: &mut FastHashSet<SessionPinKey<'a>>,
        entries: &mut Vec<PendingReadEntry<'a>>,
        resolved_inline: &mut bool,
    ) {
        let Some(inst) = self.instances.get(inst_idx) else {
            return;
        };
        let Some(read_spec) = inst.obs_recipe.reads.get(read_idx) else {
            return;
        };
        let provider = inst.provider;
        let plan_id = inst.plan_id;
        let static_target_pin = self
            .plan_metas
            .get(plan_id)
            .and_then(|m| m.read_deps.get(read_idx))
            .and_then(|d| d.static_target_pin);
        let for_each_pure_each_value = self
            .plan_metas
            .get(plan_id)
            .and_then(|m| m.read_deps.get(read_idx))
            .is_some_and(|d| d.for_each_pure_each_value);
        let account_only_static_call = self
            .plan_metas
            .get(plan_id)
            .and_then(|m| m.read_deps.get(read_idx))
            .is_some_and(|d| d.account_only_static_call);

        // Bound resource without a binding skips reads referencing `self.id` (design §5.1 step 1).
        if inst.resource.header.spec.identity == IdentityKind::Bound
            && inst.bound_id.is_none()
            && read_spec.uses_self_id
        {
            if let Some(inst_mut) = self.instances.get_mut(inst_idx) {
                inst_mut.mark_read_resolved(read_idx, ReadDisposition::Unavailable);
                inst_mut.resolved_reads.insert(
                    String::from(read_spec.name.as_str()),
                    ReadEntry::Single(Observed::Unavailable(UnavailableReason::MissingWitness)),
                );
            }
            *resolved_inline = true;
            return;
        }

        // Handle `owned_ids = contract.<c>` (2 layers: ERC-721 Transfer log scan -> ownerOf).
        if let ProviderReadKind::OwnedIds {
            contract_id,
            collection,
            first_block,
        } = &read_spec.kind
        {
            if let Some(&logs_call_id) = inst.owned_ids_logs_calls.get(&read_idx) {
                let plan_key = (chain, *collection, logs_call_id);
                if !self.owned_ids_verify_plans.contains_key(&plan_key) {
                    let cands = match self.owned_ids_logs_cache.get(&logs_call_id) {
                        Some(Ok(ids)) => ids.as_slice(),
                        _ => &[],
                    };
                    if cands.is_empty() {
                        if let Some(inst_mut) = self.instances.get_mut(inst_idx) {
                            inst_mut.mark_read_resolved(read_idx, ReadDisposition::Known);
                            inst_mut.resolved_reads.insert(
                                String::from(read_spec.name.as_str()),
                                ReadEntry::Single(Observed::Known(AbiValue::Array(Vec::new()))),
                            );
                        }
                        *resolved_inline = true;
                        return;
                    }
                    let mut pairs = Vec::with_capacity(cands.len());
                    for &tid in cands {
                        let raw = encode_u256_call_array(ERC721_OWNER_OF_SELECTOR, tid);
                        let id = eth_call_read_id(chain, *collection, &raw);
                        if !self.answered.contains_key(&id) {
                            batch_calls.entry(id).or_insert_with(|| ReadCall {
                                id,
                                kind: ReadKind::EthCall {
                                    target: *collection,
                                    calldata: Bytes::copy_from_slice(&raw),
                                },
                            });
                        }
                        pairs.push((tid, id));
                    }
                    self.owned_ids_verify_plans.insert(plan_key, pairs);
                }
                entries.push(PendingReadEntry::OwnedIdsVerify {
                    instance_idx: inst_idx,
                    read_idx,
                    collection: *collection,
                    logs_call_id,
                });
                return;
            }

            let requirement = PinReqRef::Manifest(contract_id.as_str());
            let holder = inst.holder;
            if self.ensure_pin_ready_for_wave(
                chain,
                *collection,
                requirement,
                provider,
                batch_calls,
                enqueued_pins,
            ) == PinPlanStatus::Failed
            {
                self.mark_read_unavailable(
                    inst_idx,
                    read_idx,
                    read_spec.name.as_str(),
                    UnavailableReason::CodePin,
                    resolved_inline,
                );
                return;
            }

            let logs_call = ReadCall::new(
                chain,
                ReadKind::Logs {
                    address: *collection,
                    topics: Box::new([
                        Some(ERC721_TRANSFER_TOPIC0),
                        None,
                        Some(pad_address_topic(holder)),
                        None,
                    ]),
                    from_block: *first_block,
                },
            );
            let logs_call_id = logs_call.id;
            if !self.answered.contains_key(&logs_call_id) {
                batch_calls.entry(logs_call_id).or_insert(logs_call);
            }
            entries.push(PendingReadEntry::OwnedIdsScan {
                instance_idx: inst_idx,
                read_idx,
                collection: *collection,
                requirement,
                logs_call_id,
            });
            return;
        }

        let ProviderReadKind::Call(call_spec) = &read_spec.kind else {
            return;
        };

        // Handle `for_each` keyed reads (`ReadEntry::Keyed`).
        if let Some(fe_expr) = &read_spec.for_each {
            if (inst.has_unavailable_read || !inst.var_failures.is_empty())
                && let Some(reason) =
                    unavailable_expr_dependency(fe_expr, &inst.resolved_reads, &inst.var_failures)
            {
                self.mark_read_unavailable(
                    inst_idx,
                    read_idx,
                    read_spec.name.as_str(),
                    reason,
                    resolved_inline,
                );
                return;
            }
            let pairs = match self.extract_for_each_pairs(inst_idx, fe_expr, block) {
                Ok(p) => p,
                Err(reason) => {
                    self.mark_read_unavailable(
                        inst_idx,
                        read_idx,
                        read_spec.name.as_str(),
                        reason,
                        resolved_inline,
                    );
                    return;
                }
            };
            if pairs.len() > MAX_COLLECTION {
                self.mark_read_unavailable(
                    inst_idx,
                    read_idx,
                    read_spec.name.as_str(),
                    UnavailableReason::ViewCallReverted,
                    resolved_inline,
                );
                return;
            }
            if pairs.is_empty() {
                if let Some(inst_mut) = self.instances.get_mut(inst_idx) {
                    inst_mut.mark_read_resolved(read_idx, ReadDisposition::Known);
                    inst_mut.resolved_reads.insert(
                        String::from(read_spec.name.as_str()),
                        ReadEntry::Keyed(BTreeMap::new()),
                    );
                }
                *resolved_inline = true;
                return;
            }

            // Fast path: static contract `for_each` hoists target & pin verification once outside
            // the loop, and caches pure `each.value: U256 | Address` calls across instances.
            if let Some((static_target, static_req)) = static_target_pin {
                let mut static_items = Vec::with_capacity(pairs.len());
                let mut eval_err_reason: Option<UnavailableReason> = None;
                let mut pin_checked = false;
                let mut pin_failed = false;

                for (k_str, v_val) in pairs {
                    let scalar_key = if for_each_pure_each_value {
                        for_each_cache_key(&v_val)
                    } else {
                        None
                    };
                    let cached_id = if let Some(key) = scalar_key
                        && let Some(&id) = self.for_each_scalar_calls.get(&(plan_id, read_idx, key))
                        && (self.answered.contains_key(&id) || batch_calls.contains_key(&id))
                    {
                        Some(id)
                    } else {
                        None
                    };

                    let eth_call_id = if let Some(id) = cached_id {
                        if !pin_checked {
                            pin_checked = true;
                            if self.ensure_pin_ready_for_wave(
                                chain,
                                static_target,
                                static_req,
                                provider,
                                batch_calls,
                                enqueued_pins,
                            ) == PinPlanStatus::Failed
                            {
                                pin_failed = true;
                                break;
                            }
                        }
                        id
                    } else {
                        let Some(inst_cur) = self.instances.get(inst_idx) else {
                            return;
                        };
                        let cur_reads = ReadMapRef::Map(&inst_cur.resolved_reads);
                        let each_scope = make_observe_scope(
                            inst_cur,
                            block,
                            self.max_slippage_bps,
                            cur_reads,
                            Some(&inst_cur.resolved_vars),
                        )
                        .with_each(k_str.as_str(), &v_val);
                        let calldata = match eval(&call_spec.call, &each_scope) {
                            Ok(RecipeValue::Call(bytes)) => bytes,
                            Ok(_) => {
                                eval_err_reason = Some(UnavailableReason::ViewCallReverted);
                                break;
                            }
                            Err(err) => {
                                eval_err_reason = Some(recipe_error_to_unavailable(
                                    &err,
                                    cur_reads,
                                    None,
                                    Some(&inst_cur.var_failures),
                                ));
                                break;
                            }
                        };
                        if !pin_checked {
                            pin_checked = true;
                            if self.ensure_pin_ready_for_wave(
                                chain,
                                static_target,
                                static_req,
                                provider,
                                batch_calls,
                                enqueued_pins,
                            ) == PinPlanStatus::Failed
                            {
                                pin_failed = true;
                                break;
                            }
                        }
                        let eth_call = ReadCall::new(
                            chain,
                            ReadKind::EthCall {
                                target: static_target,
                                calldata,
                            },
                        );
                        let id = eth_call.id;
                        if !self.answered.contains_key(&id) {
                            batch_calls.entry(id).or_insert(eth_call);
                        }
                        if let Some(key) = scalar_key {
                            self.for_each_scalar_calls
                                .insert((plan_id, read_idx, key), id);
                        }
                        id
                    };
                    static_items.push((k_str, eth_call_id));
                }

                if let Some(reason) = pin_failed
                    .then_some(UnavailableReason::CodePin)
                    .or(eval_err_reason)
                {
                    self.mark_read_unavailable(
                        inst_idx,
                        read_idx,
                        read_spec.name.as_str(),
                        reason,
                        resolved_inline,
                    );
                    return;
                }
                entries.push(PendingReadEntry::KeyedStatic {
                    instance_idx: inst_idx,
                    read_idx,
                    target: static_target,
                    requirement: static_req,
                    items: static_items,
                });
                return;
            }

            let Some(holder) = self.instances.get(inst_idx).map(|i| i.holder) else {
                return;
            };
            let dyn_plan = self
                .plan_metas
                .get(plan_id)
                .and_then(|m| m.read_deps.get(read_idx))
                .and_then(|d| d.for_each_dyn)
                .unwrap_or(ForEachDynPlan {
                    target_proj: None,
                    call_mode: ForEachCallMode::PerItem,
                    pin_invariant: false,
                });
            let ctx = ForEachDynCtx {
                inst_idx,
                plan_id,
                read_idx,
                holder,
                chain,
                block: *block,
                call_spec,
                provider,
                plan: dyn_plan,
            };
            self.schedule_dynamic_for_each_read(
                ctx,
                read_spec.name.as_str(),
                pairs,
                batch_calls,
                enqueued_pins,
                entries,
                resolved_inline,
            );
            return;
        }

        // Single ABI call read: fast cache for account-only static reads (e.g. getUserAccountData).
        if account_only_static_call
            && let Some((st_target, st_req)) = static_target_pin
            && let Some(&cached_id) =
                self.account_static_calls
                    .get(&(plan_id, read_idx, inst.holder))
            && (self.answered.contains_key(&cached_id) || batch_calls.contains_key(&cached_id))
        {
            if self.ensure_pin_ready_for_wave(
                chain,
                st_target,
                st_req,
                provider,
                batch_calls,
                enqueued_pins,
            ) == PinPlanStatus::Failed
            {
                self.mark_read_unavailable(
                    inst_idx,
                    read_idx,
                    read_spec.name.as_str(),
                    UnavailableReason::CodePin,
                    resolved_inline,
                );
                return;
            }
            entries.push(PendingReadEntry::Single {
                instance_idx: inst_idx,
                read_idx,
                target: st_target,
                requirement: st_req,
                eth_call_id: cached_id,
            });
            return;
        }

        // Single ABI call read: propagate any already-unavailable dependency read (preferring CodePin).
        if inst.has_unavailable_read
            && let Some(reason) = unavailable_read_dependency(call_spec, &inst.resolved_reads)
        {
            self.mark_read_unavailable(
                inst_idx,
                read_idx,
                read_spec.name.as_str(),
                reason,
                resolved_inline,
            );
            return;
        }

        let single_prep: Result<(Address, ReadCall, PinReqRef<'a>), UnavailableReason> = {
            let read_values = ReadMapRef::Map(&inst.resolved_reads);
            let scope = make_observe_scope(
                inst,
                block,
                self.max_slippage_bps,
                read_values,
                Some(&inst.resolved_vars),
            );
            if let Some((st_target, st_req)) = static_target_pin {
                match eval(&call_spec.call, &scope) {
                    Ok(RecipeValue::Call(calldata)) => Ok((
                        st_target,
                        ReadCall::new(
                            chain,
                            ReadKind::EthCall {
                                target: st_target,
                                calldata,
                            },
                        ),
                        st_req,
                    )),
                    Ok(_) => Err(UnavailableReason::ViewCallReverted),
                    Err(err) => Err(recipe_error_to_unavailable(
                        &err,
                        read_values,
                        None,
                        Some(&inst.var_failures),
                    )),
                }
            } else {
                prepare_provider_eth_call(
                    call_spec,
                    provider,
                    chain,
                    &scope,
                    read_values,
                    Some(&inst.var_failures),
                )
                .and_then(|(target, eth_call)| {
                    resolve_pin_requirement_ref(
                        call_spec,
                        provider,
                        chain,
                        target,
                        &scope,
                        &inst.resolved_reads,
                        &inst.read_call_ids,
                    )
                    .map(|req| (target, eth_call, req))
                })
            }
        };
        let (target, eth_call, requirement) = match single_prep {
            Ok(v) => v,
            Err(reason) => {
                self.mark_read_unavailable(
                    inst_idx,
                    read_idx,
                    read_spec.name.as_str(),
                    reason,
                    resolved_inline,
                );
                return;
            }
        };

        if self.ensure_pin_ready_for_wave(
            chain,
            target,
            requirement,
            provider,
            batch_calls,
            enqueued_pins,
        ) == PinPlanStatus::Failed
        {
            self.mark_read_unavailable(
                inst_idx,
                read_idx,
                read_spec.name.as_str(),
                UnavailableReason::CodePin,
                resolved_inline,
            );
            return;
        }

        let eth_call_id = eth_call.id;
        if !self.answered.contains_key(&eth_call_id) {
            batch_calls.entry(eth_call_id).or_insert(eth_call);
        }
        if account_only_static_call
            && let Some(holder) = self.instances.get(inst_idx).map(|i| i.holder)
        {
            self.account_static_calls
                .insert((plan_id, read_idx, holder), eth_call_id);
        }

        entries.push(PendingReadEntry::Single {
            instance_idx: inst_idx,
            read_idx,
            target,
            requirement,
            eth_call_id,
        });
    }

    fn mark_read_unavailable(
        &mut self,
        inst_idx: usize,
        read_idx: usize,
        read_name: &str,
        reason: UnavailableReason,
        resolved_inline: &mut bool,
    ) {
        if let Some(inst) = self.instances.get_mut(inst_idx) {
            inst.mark_read_resolved(read_idx, ReadDisposition::Unavailable);
            inst.resolved_reads.insert(
                String::from(read_name),
                ReadEntry::Single(Observed::Unavailable(reason)),
            );
        }
        *resolved_inline = true;
    }

    fn extract_for_each_pairs(
        &mut self,
        inst_idx: usize,
        fe_expr: &TypedExpr,
        block: &BlockRef,
    ) -> Result<Vec<(String, RecipeValue)>, UnavailableReason> {
        let Self {
            instances,
            eip55_cache,
            max_slippage_bps,
            ..
        } = self;
        let Some(inst) = instances.get(inst_idx) else {
            return Ok(Vec::new());
        };
        if let Node::Slot(Slot::Read(read_name)) = &fe_expr.node
            && let Some(ReadEntry::Single(Observed::Known(AbiValue::Array(items)))) =
                inst.resolved_reads.get(read_name.as_str())
            && items.iter().all(|i| matches!(i, AbiValue::Address(_)))
        {
            let mut seen: FastHashSet<Address> =
                FastHashSet::with_capacity_and_hasher(items.len(), FastBytesBuildHasher);
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                if let AbiValue::Address(a) = *item
                    && seen.insert(a)
                {
                    let s = eip55_cache.entry(a).or_insert_with(|| a.to_checksum(None));
                    out.push((String::from(s.as_str()), RecipeValue::Address(a)));
                }
            }
            return Ok(out);
        }
        let reads = ReadMapRef::Map(&inst.resolved_reads);
        let scope = make_observe_scope(
            inst,
            block,
            *max_slippage_bps,
            reads,
            Some(&inst.resolved_vars),
        );
        let fe_val = eval(fe_expr, &scope).map_err(|err| {
            recipe_error_to_unavailable(&err, reads, None, Some(&inst.var_failures))
        })?;
        Ok(extract_for_each_entries_cached(fe_val, eip55_cache))
    }

    fn with_each_scope<R>(
        &self,
        ctx: ForEachDynCtx<'_>,
        k_str: &str,
        v_val: &RecipeValue,
        f: impl FnOnce(&InstanceState<'a>, &Scope<'_>, ReadMapRef<'_>) -> Result<R, UnavailableReason>,
    ) -> Result<R, UnavailableReason> {
        let Some(inst) = self.instances.get(ctx.inst_idx) else {
            return Err(UnavailableReason::MissingWitness);
        };
        let reads = ReadMapRef::Map(&inst.resolved_reads);
        let scope = make_observe_scope(
            inst,
            &ctx.block,
            self.max_slippage_bps,
            reads,
            Some(&inst.resolved_vars),
        )
        .with_each(k_str, v_val);
        f(inst, &scope, reads)
    }

    fn eval_for_each_call_bytes(
        &self,
        ctx: ForEachDynCtx<'_>,
        k_str: &str,
        v_val: &RecipeValue,
    ) -> Result<Bytes, UnavailableReason> {
        self.with_each_scope(ctx, k_str, v_val, |inst, scope, reads| {
            match eval(&ctx.call_spec.call, scope) {
                Ok(RecipeValue::Call(bytes)) => Ok(bytes),
                Ok(_) => Err(UnavailableReason::ViewCallReverted),
                Err(err) => Err(recipe_error_to_unavailable(
                    &err,
                    reads,
                    None,
                    Some(&inst.var_failures),
                )),
            }
        })
    }

    fn resolve_hoisted_for_each_pin(&mut self, ctx: ForEachDynCtx<'a>) -> HoistedForEachPin<'a> {
        let Some(inst) = self.instances.get(ctx.inst_idx) else {
            return HoistedForEachPin::Failed;
        };
        if let ProviderPin::AttestedBy(expr) = &ctx.call_spec.pin {
            let Some(&by) = first_read_slot_name(expr).and_then(|n| inst.read_call_ids.get(n))
            else {
                return HoistedForEachPin::Failed;
            };
            if let Node::Slot(Slot::Read(read_name)) = &expr.node {
                if let std::collections::hash_map::Entry::Vacant(slot) =
                    self.attested_read_addrs.entry(by)
                {
                    let Some(ReadEntry::Single(Observed::Known(abi_val))) =
                        inst.resolved_reads.get(read_name.as_str())
                    else {
                        return HoistedForEachPin::Failed;
                    };
                    let mut addrs: FastHashSet<Address> =
                        FastHashSet::with_hasher(FastBytesBuildHasher);
                    collect_abi_addresses(abi_val, &mut addrs);
                    slot.insert(addrs);
                }
                return HoistedForEachPin::AttestedCached(by);
            }
            let reads = ReadMapRef::Map(&inst.resolved_reads);
            let scope = make_observe_scope(
                inst,
                &ctx.block,
                self.max_slippage_bps,
                reads,
                Some(&inst.resolved_vars),
            );
            let mut addrs: FastHashSet<Address> = FastHashSet::with_hasher(FastBytesBuildHasher);
            return if collect_attested_expr_addrs(expr, &scope, &inst.resolved_reads, &mut addrs) {
                HoistedForEachPin::AttestedLocal(by, addrs)
            } else {
                HoistedForEachPin::Failed
            };
        }
        let reads = ReadMapRef::Map(&inst.resolved_reads);
        let scope = make_observe_scope(
            inst,
            &ctx.block,
            self.max_slippage_bps,
            reads,
            Some(&inst.resolved_vars),
        );
        resolve_pin_requirement_ref(
            ctx.call_spec,
            ctx.provider,
            ctx.chain,
            Address::ZERO,
            &scope,
            &inst.resolved_reads,
            &inst.read_call_ids,
        )
        .map_or(HoistedForEachPin::Failed, HoistedForEachPin::Fixed)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "schedules dynamic-target for_each reads with hoisted calldata, O(1) attested pin index, and cross-instance deduplication"
    )]
    fn schedule_dynamic_for_each_read(
        &mut self,
        ctx: ForEachDynCtx<'a>,
        read_name: &str,
        pairs: Vec<(String, RecipeValue)>,
        batch_calls: &mut FastHashMap<ReadCallId, ReadCall>,
        enqueued_pins: &mut FastHashSet<SessionPinKey<'a>>,
        entries: &mut Vec<PendingReadEntry<'a>>,
        resolved_inline: &mut bool,
    ) {
        let mut shared_cd: Option<Bytes> = None;
        let mut hoisted_pin: Option<HoistedForEachPin<'a>> = None;
        let mut pending_items = Vec::with_capacity(pairs.len());

        let result: Result<(), UnavailableReason> = (|| {
            for (k_str, v_val) in pairs {
                let target = ctx.plan.target_proj.map_or_else(
                    || {
                        self.with_each_scope(ctx, k_str.as_str(), &v_val, |inst, scope, reads| {
                            resolve_call_target_address(
                                ctx.call_spec,
                                ctx.provider,
                                ctx.chain,
                                scope,
                                reads,
                                Some(&inst.var_failures),
                            )
                        })
                    },
                    |proj| extract_for_each_target(proj, &v_val),
                )?;
                let (eth_call_id, new_call) = self.prepare_for_each_eth_call(
                    ctx,
                    target,
                    &mut shared_cd,
                    k_str.as_str(),
                    &v_val,
                    batch_calls,
                )?;
                let req = self.resolve_for_each_item_pin(
                    ctx,
                    target,
                    &mut hoisted_pin,
                    k_str.as_str(),
                    &v_val,
                )?;
                if self.ensure_pin_ready_for_wave(
                    ctx.chain,
                    target,
                    req,
                    ctx.provider,
                    batch_calls,
                    enqueued_pins,
                ) == PinPlanStatus::Failed
                {
                    return Err(UnavailableReason::CodePin);
                }
                if let Some(eth_call) = new_call {
                    batch_calls.entry(eth_call_id).or_insert(eth_call);
                }
                pending_items.push(PendingKeyedItem {
                    key: k_str,
                    target,
                    requirement: req,
                    eth_call_id,
                });
            }
            Ok(())
        })();

        if let Err(reason) = result {
            self.mark_read_unavailable(
                ctx.inst_idx,
                ctx.read_idx,
                read_name,
                reason,
                resolved_inline,
            );
            return;
        }
        entries.push(PendingReadEntry::Keyed {
            instance_idx: ctx.inst_idx,
            read_idx: ctx.read_idx,
            items: pending_items,
        });
    }

    fn prepare_for_each_eth_call(
        &mut self,
        ctx: ForEachDynCtx<'_>,
        target: Address,
        shared_cd: &mut Option<Bytes>,
        k_str: &str,
        v_val: &RecipeValue,
        batch_calls: &FastHashMap<ReadCallId, ReadCall>,
    ) -> Result<(ReadCallId, Option<ReadCall>), UnavailableReason> {
        if ctx.plan.call_mode == ForEachCallMode::PerItem {
            let calldata = self.eval_for_each_call_bytes(ctx, k_str, v_val)?;
            let eth_call = ReadCall::new(ctx.chain, ReadKind::EthCall { target, calldata });
            let id = eth_call.id;
            return Ok((
                id,
                (!self.answered.contains_key(&id) && !batch_calls.contains_key(&id))
                    .then_some(eth_call),
            ));
        }
        let account_cache = ctx.plan.call_mode == ForEachCallMode::AccountInvariant;
        if account_cache
            && let Some(&id) =
                self.for_each_dyn_calls
                    .get(&(ctx.plan_id, ctx.read_idx, ctx.holder, target))
            && (self.answered.contains_key(&id) || batch_calls.contains_key(&id))
        {
            return Ok((id, None));
        }
        if shared_cd.is_none() {
            *shared_cd = Some(self.eval_for_each_call_bytes(ctx, k_str, v_val)?);
        }
        let Some(cd) = shared_cd.as_ref() else {
            return Err(UnavailableReason::ViewCallReverted);
        };
        let id = eth_call_read_id(ctx.chain, target, cd.as_ref());
        let opt = (!self.answered.contains_key(&id) && !batch_calls.contains_key(&id)).then(|| {
            ReadCall {
                id,
                kind: ReadKind::EthCall {
                    target,
                    calldata: Bytes::clone(cd),
                },
            }
        });
        if account_cache {
            self.for_each_dyn_calls
                .insert((ctx.plan_id, ctx.read_idx, ctx.holder, target), id);
        }
        Ok((id, opt))
    }

    fn resolve_for_each_item_pin(
        &mut self,
        ctx: ForEachDynCtx<'a>,
        target: Address,
        hoisted_pin: &mut Option<HoistedForEachPin<'a>>,
        k_str: &str,
        v_val: &RecipeValue,
    ) -> Result<PinReqRef<'a>, UnavailableReason> {
        if ctx.plan.pin_invariant {
            if hoisted_pin.is_none() {
                *hoisted_pin = Some(self.resolve_hoisted_for_each_pin(ctx));
            }
            return match hoisted_pin.as_ref() {
                Some(HoistedForEachPin::Fixed(req)) => Ok(*req),
                Some(HoistedForEachPin::AttestedCached(by)) => self
                    .attested_read_addrs
                    .get(by)
                    .is_some_and(|s| s.contains(&target))
                    .then_some(PinReqRef::AttestedBy { by: *by })
                    .ok_or(UnavailableReason::CodePin),
                Some(HoistedForEachPin::AttestedLocal(by, addrs)) => addrs
                    .contains(&target)
                    .then_some(PinReqRef::AttestedBy { by: *by })
                    .ok_or(UnavailableReason::CodePin),
                Some(HoistedForEachPin::Failed) | None => Err(UnavailableReason::CodePin),
            };
        }
        self.with_each_scope(ctx, k_str, v_val, |inst, scope, _| {
            resolve_pin_requirement_ref(
                ctx.call_spec,
                ctx.provider,
                ctx.chain,
                target,
                scope,
                &inst.resolved_reads,
                &inst.read_call_ids,
            )
        })
    }

    fn check_pin_after_ingest(
        &mut self,
        chain: Chain,
        target: Address,
        requirement: PinReqRef<'a>,
        provider: &'a CompiledProvider,
    ) -> PinPlanStatus {
        let pin_key = SessionPinKey {
            chain,
            address: target,
            req: requirement,
        };
        if self.verified_pins.contains(&pin_key) {
            return PinPlanStatus::Ready;
        }
        if self.failed_pins.contains(&pin_key) {
            return PinPlanStatus::Failed;
        }
        if self.pending_pin_reads.contains_key(&pin_key) {
            return PinPlanStatus::Pending;
        }
        if let PinReqRef::CloneOf {
            impl_address,
            impl_id,
        } = requirement
        {
            return self.evaluate_clone_pin_cached(
                chain,
                target,
                impl_address,
                impl_id,
                provider,
                None,
                None,
            );
        }
        match evaluate_pin_step_ref(
            requirement,
            provider,
            chain,
            target,
            OutcomeLookup::Hashed(&self.answered),
            self.metamorphic,
        ) {
            PinStepOutcome::NeedReads(next_reads) => {
                self.pending_pin_reads.insert(pin_key, next_reads);
                PinPlanStatus::Pending
            }
            PinStepOutcome::Failed => {
                self.failed_pins.insert(pin_key);
                PinPlanStatus::Failed
            }
            PinStepOutcome::Verified(verified) => {
                record_verified_pin_ref(
                    chain,
                    target,
                    requirement,
                    *verified,
                    &mut self.verified_pins,
                    &mut self.code,
                );
                PinPlanStatus::Ready
            }
        }
    }

    fn decode_call_outcome_cached(
        &mut self,
        eth_call_id: ReadCallId,
        plan_id: usize,
        read_idx: usize,
        call_expr: &TypedExpr,
    ) -> Observed<AbiValue> {
        let key = (eth_call_id, plan_id, read_idx);
        if let Some(cached) = self.decoded_calls.get(&key) {
            return copy_observed_abi_value(cached);
        }
        let decoded = decode_call_outcome(self.answered.get(&eth_call_id), call_expr);
        self.decoded_calls
            .insert(key, copy_observed_abi_value(&decoded));
        decoded
    }

    #[expect(
        clippy::too_many_lines,
        reason = "applies single, keyed for_each, and two-stage owned_ids read results"
    )]
    fn apply_read_entries(&mut self, chain: Chain, entries: Vec<PendingReadEntry<'a>>) {
        if !self.blocks.contains_key(&chain) {
            return;
        }
        for entry in entries {
            match entry {
                PendingReadEntry::Single {
                    instance_idx,
                    read_idx,
                    target,
                    requirement,
                    eth_call_id,
                } => {
                    let Some((provider, plan_id, read_spec)) =
                        self.instances.get(instance_idx).and_then(|inst| {
                            inst.obs_recipe
                                .reads
                                .get(read_idx)
                                .map(|rs| (inst.provider, inst.plan_id, rs))
                        })
                    else {
                        continue;
                    };
                    let Some(call_spec) = read_spec.call() else {
                        continue;
                    };
                    match self.check_pin_after_ingest(chain, target, requirement, provider) {
                        PinPlanStatus::Pending => {
                            if let Some(inst) = self.instances.get_mut(instance_idx) {
                                inst.mark_read_awaiting(read_idx);
                            }
                            self.awaiting_pin.entry(chain).or_default().push(
                                PendingReadEntry::Single {
                                    instance_idx,
                                    read_idx,
                                    target,
                                    requirement,
                                    eth_call_id,
                                },
                            );
                            continue;
                        }
                        PinPlanStatus::Failed => {
                            if let Some(inst) = self.instances.get_mut(instance_idx) {
                                inst.mark_read_resolved(read_idx, ReadDisposition::Unavailable);
                                inst.resolved_reads.insert(
                                    String::from(read_spec.name.as_str()),
                                    ReadEntry::Single(Observed::Unavailable(
                                        UnavailableReason::CodePin,
                                    )),
                                );
                            }
                            continue;
                        }
                        PinPlanStatus::Ready => {}
                    }
                    let decoded = self.decode_call_outcome_cached(
                        eth_call_id,
                        plan_id,
                        read_idx,
                        &call_spec.call,
                    );
                    let disposition = if matches!(decoded, Observed::Unavailable(_)) {
                        ReadDisposition::Unavailable
                    } else {
                        ReadDisposition::Known
                    };
                    if let Some(inst) = self.instances.get_mut(instance_idx) {
                        inst.mark_read_resolved(read_idx, disposition);
                        inst.read_call_ids
                            .insert(String::from(read_spec.name.as_str()), eth_call_id);
                        inst.resolved_reads.insert(
                            String::from(read_spec.name.as_str()),
                            ReadEntry::Single(decoded),
                        );
                    }
                }
                PendingReadEntry::KeyedStatic {
                    instance_idx,
                    read_idx,
                    target,
                    requirement,
                    items,
                } => {
                    let Some((provider, plan_id, read_spec)) =
                        self.instances.get(instance_idx).and_then(|inst| {
                            inst.obs_recipe
                                .reads
                                .get(read_idx)
                                .map(|rs| (inst.provider, inst.plan_id, rs))
                        })
                    else {
                        continue;
                    };
                    let Some(call_spec) = read_spec.call() else {
                        continue;
                    };
                    match self.check_pin_after_ingest(chain, target, requirement, provider) {
                        PinPlanStatus::Pending => {
                            if let Some(inst) = self.instances.get_mut(instance_idx) {
                                inst.mark_read_awaiting(read_idx);
                            }
                            self.awaiting_pin.entry(chain).or_default().push(
                                PendingReadEntry::KeyedStatic {
                                    instance_idx,
                                    read_idx,
                                    target,
                                    requirement,
                                    items,
                                },
                            );
                            continue;
                        }
                        PinPlanStatus::Failed => {
                            let mut results = BTreeMap::new();
                            for (key, _) in items {
                                results
                                    .insert(key, Observed::Unavailable(UnavailableReason::CodePin));
                            }
                            if let Some(inst) = self.instances.get_mut(instance_idx) {
                                inst.mark_read_resolved(read_idx, ReadDisposition::Unavailable);
                                inst.resolved_reads.insert(
                                    String::from(read_spec.name.as_str()),
                                    ReadEntry::Keyed(results),
                                );
                            }
                            continue;
                        }
                        PinPlanStatus::Ready => {}
                    }
                    let mut results = BTreeMap::new();
                    let mut any_unavail = false;
                    for (key, eth_call_id) in items {
                        let decoded = self.decode_call_outcome_cached(
                            eth_call_id,
                            plan_id,
                            read_idx,
                            &call_spec.call,
                        );
                        if matches!(decoded, Observed::Unavailable(_)) {
                            any_unavail = true;
                        }
                        results.insert(key, decoded);
                    }
                    let disposition = if any_unavail {
                        ReadDisposition::Unavailable
                    } else {
                        ReadDisposition::Known
                    };
                    if let Some(inst) = self.instances.get_mut(instance_idx) {
                        inst.mark_read_resolved(read_idx, disposition);
                        inst.resolved_reads.insert(
                            String::from(read_spec.name.as_str()),
                            ReadEntry::Keyed(results),
                        );
                    }
                }
                PendingReadEntry::Keyed {
                    instance_idx,
                    read_idx,
                    items,
                } => {
                    let Some((provider, plan_id, read_spec)) =
                        self.instances.get(instance_idx).and_then(|inst| {
                            inst.obs_recipe
                                .reads
                                .get(read_idx)
                                .map(|rs| (inst.provider, inst.plan_id, rs))
                        })
                    else {
                        continue;
                    };
                    let Some(call_spec) = read_spec.call() else {
                        continue;
                    };
                    let mut statuses: SmallVec<[PinPlanStatus; 32]> =
                        SmallVec::with_capacity(items.len());
                    let mut awaiting_followup = false;
                    for item in &items {
                        let st = self.check_pin_after_ingest(
                            chain,
                            item.target,
                            item.requirement,
                            provider,
                        );
                        if st == PinPlanStatus::Pending {
                            awaiting_followup = true;
                        }
                        statuses.push(st);
                    }
                    if awaiting_followup {
                        if let Some(inst) = self.instances.get_mut(instance_idx) {
                            inst.mark_read_awaiting(read_idx);
                        }
                        self.awaiting_pin
                            .entry(chain)
                            .or_default()
                            .push(PendingReadEntry::Keyed {
                                instance_idx,
                                read_idx,
                                items,
                            });
                        continue;
                    }
                    let mut results = BTreeMap::new();
                    let mut any_unavail = false;
                    for (item, pin_status) in items.into_iter().zip(statuses) {
                        if pin_status == PinPlanStatus::Failed {
                            any_unavail = true;
                            results.insert(
                                item.key,
                                Observed::Unavailable(UnavailableReason::CodePin),
                            );
                            continue;
                        }
                        let decoded = self.decode_call_outcome_cached(
                            item.eth_call_id,
                            plan_id,
                            read_idx,
                            &call_spec.call,
                        );
                        if matches!(decoded, Observed::Unavailable(_)) {
                            any_unavail = true;
                        }
                        results.insert(item.key, decoded);
                    }
                    let disposition = if any_unavail {
                        ReadDisposition::Unavailable
                    } else {
                        ReadDisposition::Known
                    };
                    if let Some(inst) = self.instances.get_mut(instance_idx) {
                        inst.mark_read_resolved(read_idx, disposition);
                        inst.resolved_reads.insert(
                            String::from(read_spec.name.as_str()),
                            ReadEntry::Keyed(results),
                        );
                    }
                }
                PendingReadEntry::OwnedIdsScan {
                    instance_idx,
                    read_idx,
                    collection,
                    requirement,
                    logs_call_id,
                } => {
                    let Some((provider, read_spec)) =
                        self.instances.get(instance_idx).and_then(|inst| {
                            inst.obs_recipe
                                .reads
                                .get(read_idx)
                                .map(|rs| (inst.provider, rs))
                        })
                    else {
                        continue;
                    };
                    match self.check_pin_after_ingest(chain, collection, requirement, provider) {
                        PinPlanStatus::Pending => {
                            if let Some(inst) = self.instances.get_mut(instance_idx) {
                                inst.mark_read_awaiting(read_idx);
                            }
                            self.awaiting_pin.entry(chain).or_default().push(
                                PendingReadEntry::OwnedIdsScan {
                                    instance_idx,
                                    read_idx,
                                    collection,
                                    requirement,
                                    logs_call_id,
                                },
                            );
                            continue;
                        }
                        PinPlanStatus::Failed => {
                            if let Some(inst) = self.instances.get_mut(instance_idx) {
                                inst.mark_read_resolved(read_idx, ReadDisposition::Unavailable);
                                inst.resolved_reads.insert(
                                    String::from(read_spec.name.as_str()),
                                    ReadEntry::Single(Observed::Unavailable(
                                        UnavailableReason::CodePin,
                                    )),
                                );
                            }
                            continue;
                        }
                        PinPlanStatus::Ready => {}
                    }
                    let scan_status = if let Some(cached) =
                        self.owned_ids_logs_cache.get(&logs_call_id)
                    {
                        match cached {
                            Ok(ids) => Ok(ids.is_empty()),
                            Err(r) => Err(copy_unavailable_reason(r)),
                        }
                    } else {
                        let res = decode_owned_ids_logs_outcome(self.answered.get(&logs_call_id));
                        let status = match &res {
                            Ok(ids) => Ok(ids.is_empty()),
                            Err(r) => Err(copy_unavailable_reason(r)),
                        };
                        self.owned_ids_logs_cache.insert(logs_call_id, res);
                        status
                    };
                    if let Some(inst) = self.instances.get_mut(instance_idx) {
                        inst.clear_read_awaiting(read_idx);
                        match scan_status {
                            Ok(true) => {
                                inst.mark_read_resolved(read_idx, ReadDisposition::Known);
                                inst.resolved_reads.insert(
                                    String::from(read_spec.name.as_str()),
                                    ReadEntry::Single(Observed::Known(AbiValue::Array(Vec::new()))),
                                );
                            }
                            Ok(false) => {
                                inst.owned_ids_logs_calls.insert(read_idx, logs_call_id);
                            }
                            Err(reason) => {
                                inst.mark_read_resolved(read_idx, ReadDisposition::Unavailable);
                                inst.resolved_reads.insert(
                                    String::from(read_spec.name.as_str()),
                                    ReadEntry::Single(Observed::Unavailable(reason)),
                                );
                            }
                        }
                    }
                }
                PendingReadEntry::OwnedIdsVerify {
                    instance_idx,
                    read_idx,
                    collection,
                    logs_call_id,
                } => {
                    let Some((holder, read_name)) =
                        self.instances.get(instance_idx).and_then(|inst| {
                            inst.obs_recipe
                                .reads
                                .get(read_idx)
                                .map(|rs| (inst.holder, rs.name.as_str()))
                        })
                    else {
                        continue;
                    };
                    let verified_key = (chain, collection, logs_call_id, holder);
                    if !self.owned_ids_verified_cache.contains_key(&verified_key) {
                        let mut verified = Vec::new();
                        if let Some(pairs) =
                            self.owned_ids_verify_plans
                                .get(&(chain, collection, logs_call_id))
                        {
                            for &(tid, call_id) in pairs {
                                if let Observed::Known(owner) =
                                    decode_address_outcome(self.answered.get(&call_id))
                                    && owner == holder
                                {
                                    verified.push(tid);
                                }
                            }
                        }
                        self.owned_ids_verified_cache.insert(verified_key, verified);
                    }
                    let owned = self
                        .owned_ids_verified_cache
                        .get(&verified_key)
                        .map_or_else(Vec::new, |ids| {
                            ids.iter().map(|&tid| AbiValue::Uint(tid, 256)).collect()
                        });
                    if let Some(inst) = self.instances.get_mut(instance_idx) {
                        inst.mark_read_resolved(read_idx, ReadDisposition::Known);
                        inst.resolved_reads.insert(
                            String::from(read_name),
                            ReadEntry::Single(Observed::Known(AbiValue::Array(owned))),
                        );
                    }
                }
            }
        }
    }

    fn finalize_read_phase(&mut self) {
        for inst in &mut self.instances {
            let Some(&block) = self.blocks.get(&inst.desired.chain) else {
                continue;
            };
            let Some(meta) = self.plan_metas.get(inst.plan_id) else {
                continue;
            };
            let obs = finalize_one_resource(inst, meta, &block, self.max_slippage_bps);
            self.finalized_resources
                .insert(copy_resource_address(inst.address), obs);

            // Schedule ERC-721 custody probes (DD-45) for bound positions with a known binding id.
            if let Some(token_id) = inst.bound_id {
                let custody_target = inst.binding_operators.map_or_else(
                    || find_bound_collection(inst).map(|(col, fb)| (col, fb, Vec::new())),
                    |ops| {
                        let mut prior = Vec::with_capacity(ops.approved.len());
                        prior.extend_from_slice(&ops.approved);
                        Some((
                            ops.collection,
                            ops.scanned_to_block.saturating_add(1),
                            prior,
                        ))
                    },
                );
                if let Some((collection, from_block, mut prior_operators)) = custody_target {
                    prior_operators.sort_unstable();
                    prior_operators.dedup();
                    let group_key: CustodyOpsKey = (
                        inst.desired.chain,
                        collection,
                        inst.holder,
                        from_block,
                        copy_address_vec(&prior_operators),
                    );
                    let ops_group_idx =
                        if let Some(&idx) = self.custody_op_group_index.get(&group_key) {
                            idx
                        } else {
                            let idx = self.custody_op_groups.len();
                            self.custody_op_groups.push(CustodyOpsGroup {
                                chain: inst.desired.chain,
                                holder: inst.holder,
                                collection,
                                from_block,
                                prior_operators,
                                logs_id: None,
                                candidate_operators: BTreeSet::new(),
                                operator_calls: BTreeMap::new(),
                                logs_failed: None,
                                scan_done: false,
                                ops_done: false,
                            });
                            self.custody_op_group_index.insert(group_key, idx);
                            idx
                        };
                    self.custody_states.push(CustodyState {
                        chain: inst.desired.chain,
                        collection,
                        token_id,
                        ops_group_idx,
                        get_approved_id: None,
                        approved_outcome: None,
                        scan_done: false,
                    });
                }
            }
        }
    }

    fn plan_next_custody_scan_batch(&mut self) -> Option<ReadBatch> {
        let chains_len = self.ordered_chains.len();
        for chain_pos in 0..chains_len {
            let Some(&chain) = self.ordered_chains.get(chain_pos) else {
                break;
            };
            let Some(&block) = self.blocks.get(&chain) else {
                continue;
            };
            let mut batch_calls: FastHashMap<ReadCallId, ReadCall> =
                FastHashMap::with_hasher(FastBytesBuildHasher);
            let mut indices = Vec::new();
            let mut group_indices = Vec::new();
            let mut seen_logs_key: FastHashMap<(Address, Address, u64), ReadCallId> =
                FastHashMap::with_hasher(FastBytesBuildHasher);

            for (idx, state) in self.custody_states.iter_mut().enumerate() {
                if state.chain != chain || state.scan_done {
                    continue;
                }
                let raw = encode_u256_call_array(ERC721_GET_APPROVED_SELECTOR, state.token_id);
                let id = eth_call_read_id(chain, state.collection, &raw);
                state.get_approved_id = Some(id);
                if !self.answered.contains_key(&id) {
                    batch_calls.entry(id).or_insert_with(|| ReadCall {
                        id,
                        kind: ReadKind::EthCall {
                            target: state.collection,
                            calldata: Bytes::copy_from_slice(&raw),
                        },
                    });
                }
                indices.push(idx);
            }

            for (g_idx, group) in self.custody_op_groups.iter_mut().enumerate() {
                if group.chain != chain || group.scan_done {
                    continue;
                }
                let logs_key = (group.collection, group.holder, group.from_block);
                let logs_id = if let Some(&cached_id) = seen_logs_key.get(&logs_key) {
                    cached_id
                } else {
                    let logs = ReadCall::new(
                        chain,
                        ReadKind::Logs {
                            address: group.collection,
                            topics: Box::new([
                                Some(ERC721_APPROVAL_FOR_ALL_TOPIC0),
                                Some(pad_address_topic(group.holder)),
                                None,
                                None,
                            ]),
                            from_block: group.from_block,
                        },
                    );
                    let id = logs.id;
                    if !self.answered.contains_key(&id) {
                        batch_calls.entry(id).or_insert(logs);
                    }
                    seen_logs_key.insert(logs_key, id);
                    id
                };
                group.logs_id = Some(logs_id);
                group_indices.push(g_idx);
            }

            if indices.is_empty() && group_indices.is_empty() {
                continue;
            }
            if batch_calls.is_empty() {
                self.apply_custody_scan_results(&indices, &group_indices);
                continue;
            }
            let mut expected: FastHashSet<ReadCallId> =
                FastHashSet::with_capacity_and_hasher(batch_calls.len(), FastBytesBuildHasher);
            let mut calls: Vec<ReadCall> = Vec::with_capacity(batch_calls.len());
            for (id, call) in batch_calls {
                expected.insert(id);
                calls.push(call);
            }
            calls.sort_unstable_by_key(|c| c.id);
            self.in_flight = Some(InFlightBatch::CustodyScan {
                expected,
                indices,
                group_indices,
            });
            return Some(ReadBatch {
                chain,
                block,
                calls,
            });
        }
        None
    }

    fn apply_custody_scan_results(&mut self, indices: &[usize], group_indices: &[usize]) {
        for &idx in indices {
            let Some(state) = self.custody_states.get_mut(idx) else {
                continue;
            };
            state.scan_done = true;
            if let Some(id) = state.get_approved_id {
                state.approved_outcome = Some(decode_address_outcome(self.answered.get(&id)));
            }
        }
        for &g_idx in group_indices {
            let Some(group) = self.custody_op_groups.get_mut(g_idx) else {
                continue;
            };
            group.scan_done = true;
            for &op in &group.prior_operators {
                group.candidate_operators.insert(op);
            }
            if let Some(logs_id) = group.logs_id {
                if !self.custody_logs_cache.contains_key(&logs_id) {
                    let decoded = decode_custody_logs_outcome(self.answered.get(&logs_id));
                    self.custody_logs_cache.insert(logs_id, decoded);
                }
                match self.custody_logs_cache.get(&logs_id) {
                    Some(Ok(ops)) => {
                        for &op in ops {
                            group.candidate_operators.insert(op);
                        }
                    }
                    Some(Err(reason)) => {
                        group.logs_failed = Some(copy_unavailable_reason(reason));
                    }
                    None => {
                        group.logs_failed = Some(UnavailableReason::MissingWitness);
                    }
                }
            }
        }
    }

    fn plan_next_custody_ops_batch(&mut self) -> Option<ReadBatch> {
        let chains_len = self.ordered_chains.len();
        for chain_pos in 0..chains_len {
            let Some(&chain) = self.ordered_chains.get(chain_pos) else {
                break;
            };
            let Some(&block) = self.blocks.get(&chain) else {
                continue;
            };
            let mut batch_calls: FastHashMap<ReadCallId, ReadCall> =
                FastHashMap::with_hasher(FastBytesBuildHasher);
            let mut group_indices = Vec::new();
            let mut seen_op_calls: FastHashMap<(Address, Address, Address), ReadCallId> =
                FastHashMap::with_hasher(FastBytesBuildHasher);

            for (g_idx, group) in self.custody_op_groups.iter_mut().enumerate() {
                if group.chain != chain || group.ops_done {
                    continue;
                }
                if group.logs_failed.is_some() || group.candidate_operators.is_empty() {
                    group.ops_done = true;
                    continue;
                }
                for &op in &group.candidate_operators {
                    let op_key = (group.collection, group.holder, op);
                    let call_id = if let Some(&cached_id) = seen_op_calls.get(&op_key) {
                        cached_id
                    } else {
                        let raw = encode_two_addr_call_array(
                            ERC721_IS_APPROVED_FOR_ALL_SELECTOR,
                            group.holder,
                            op,
                        );
                        let id = eth_call_read_id(chain, group.collection, &raw);
                        if !self.answered.contains_key(&id) {
                            batch_calls.entry(id).or_insert_with(|| ReadCall {
                                id,
                                kind: ReadKind::EthCall {
                                    target: group.collection,
                                    calldata: Bytes::copy_from_slice(&raw),
                                },
                            });
                        }
                        seen_op_calls.insert(op_key, id);
                        id
                    };
                    group.operator_calls.insert(op, call_id);
                }
                group_indices.push(g_idx);
            }

            if group_indices.is_empty() {
                continue;
            }
            if batch_calls.is_empty() {
                self.apply_custody_ops_results(&group_indices);
                continue;
            }
            let mut expected: FastHashSet<ReadCallId> =
                FastHashSet::with_capacity_and_hasher(batch_calls.len(), FastBytesBuildHasher);
            let mut calls: Vec<ReadCall> = Vec::with_capacity(batch_calls.len());
            for (id, call) in batch_calls {
                expected.insert(id);
                calls.push(call);
            }
            calls.sort_unstable_by_key(|c| c.id);
            self.in_flight = Some(InFlightBatch::CustodyOperators {
                expected,
                group_indices,
            });
            return Some(ReadBatch {
                chain,
                block,
                calls,
            });
        }
        None
    }

    fn apply_custody_ops_results(&mut self, group_indices: &[usize]) {
        for &g_idx in group_indices {
            if let Some(group) = self.custody_op_groups.get_mut(g_idx) {
                group.ops_done = true;
            }
        }
    }

    fn finalize_custody_phase(&mut self) {
        let mut resolved_groups: Vec<Observed<Vec<Address>>> =
            Vec::with_capacity(self.custody_op_groups.len());
        for group in &self.custody_op_groups {
            let operators = if let Some(reason) = &group.logs_failed {
                Observed::Unavailable(copy_unavailable_reason(reason))
            } else {
                let mut active = Vec::new();
                let mut failed: Option<UnavailableReason> = None;
                for (&op, &call_id) in &group.operator_calls {
                    match decode_bool_outcome(self.answered.get(&call_id)) {
                        Observed::Known(true) => active.push(op),
                        Observed::Known(false) => {}
                        Observed::Unavailable(reason) => {
                            failed = Some(reason);
                            break;
                        }
                    }
                }
                failed.map_or(Observed::Known(active), Observed::Unavailable)
            };
            resolved_groups.push(operators);
        }

        for state in &self.custody_states {
            let Some(block) = self.blocks.get(&state.chain) else {
                continue;
            };
            let approved = match &state.approved_outcome {
                Some(Observed::Known(addr)) => Observed::Known(*addr),
                Some(Observed::Unavailable(r)) => Observed::Unavailable(copy_unavailable_reason(r)),
                None => Observed::Unavailable(UnavailableReason::MissingWitness),
            };
            let operators = resolved_groups.get(state.ops_group_idx).map_or(
                Observed::Unavailable(UnavailableReason::MissingWitness),
                |obs| match obs {
                    Observed::Known(ops) => Observed::Known(copy_address_vec(ops)),
                    Observed::Unavailable(r) => Observed::Unavailable(copy_unavailable_reason(r)),
                },
            );
            let approved_for_map = match &approved {
                Observed::Known(addr) => Observed::Known(*addr),
                Observed::Unavailable(r) => Observed::Unavailable(copy_unavailable_reason(r)),
            };
            self.nft_approvals.insert(
                (state.chain, state.collection, state.token_id),
                approved_for_map,
            );
            self.nft_custody.insert(
                (state.chain, state.collection, state.token_id),
                NftCustody {
                    approved,
                    operators,
                    scanned_to_block: block.number,
                },
            );
        }
    }

    fn prepare_tail_requests(&mut self) {
        let mut balance_keys: FastHashSet<(Chain, Address, AssetId)> =
            FastHashSet::with_hasher(FastBytesBuildHasher);
        let mut allowance_keys: FastHashSet<(Chain, Address, Address, Address)> =
            FastHashSet::with_hasher(FastBytesBuildHasher);
        let mut nft_keys: FastHashSet<(Chain, Address, U256)> =
            FastHashSet::with_hasher(FastBytesBuildHasher);

        self.collect_account_tail_keys(&mut balance_keys);
        self.collect_instance_tail_keys(&mut balance_keys, &mut allowance_keys, &mut nft_keys);

        for (chain, holder, asset) in balance_keys {
            let (id, kind_opt) = if let Some(token) = asset_address(asset) {
                let raw = encode_addr_call_array(ERC20_BALANCE_OF_SELECTOR, holder);
                let id = eth_call_read_id(chain, token, &raw);
                let kind_opt = (!self.answered.contains_key(&id)).then(|| ReadKind::EthCall {
                    target: token,
                    calldata: Bytes::copy_from_slice(&raw),
                });
                (id, kind_opt)
            } else {
                let kind = ReadKind::NativeBalance { address: holder };
                let id = ReadCallId::of(chain, &kind);
                let kind_opt = (!self.answered.contains_key(&id)).then_some(kind);
                (id, kind_opt)
            };
            self.tail_requests
                .entry(chain)
                .or_default()
                .balances
                .push((holder, asset, id, kind_opt));
        }
        for (chain, holder, token, spender) in allowance_keys {
            let raw = encode_two_addr_call_array(ERC20_ALLOWANCE_SELECTOR, holder, spender);
            let id = eth_call_read_id(chain, token, &raw);
            let kind_opt = (!self.answered.contains_key(&id)).then(|| ReadKind::EthCall {
                target: token,
                calldata: Bytes::copy_from_slice(&raw),
            });
            self.tail_requests
                .entry(chain)
                .or_default()
                .allowances
                .push((holder, token, spender, id, kind_opt));
        }
        for (chain, collection, token_id) in nft_keys {
            if self
                .nft_approvals
                .contains_key(&(chain, collection, token_id))
            {
                continue;
            }
            let raw = encode_u256_call_array(ERC721_GET_APPROVED_SELECTOR, token_id);
            let id = eth_call_read_id(chain, collection, &raw);
            let kind_opt = (!self.answered.contains_key(&id)).then(|| ReadKind::EthCall {
                target: collection,
                calldata: Bytes::copy_from_slice(&raw),
            });
            self.tail_requests
                .entry(chain)
                .or_default()
                .nft_approvals
                .push((collection, token_id, id, kind_opt));
        }
    }

    fn collect_account_tail_keys(&self, balance_keys: &mut FastHashSet<(Chain, Address, AssetId)>) {
        let mut holders_by_chain: BTreeMap<Chain, FastHashSet<Address>> = BTreeMap::new();
        for account in self.strategy.desired.accounts.values() {
            let (addr, chains, reserves) = match account {
                AccountDecl::Eoa {
                    address,
                    chains,
                    reserves,
                    ..
                }
                | AccountDecl::Safe {
                    address,
                    chains,
                    reserves,
                    ..
                } => (*address, chains, reserves),
            };
            for &chain in chains {
                if self.blocks.contains_key(&chain) {
                    holders_by_chain
                        .entry(chain)
                        .or_insert_with(|| FastHashSet::with_hasher(FastBytesBuildHasher))
                        .insert(addr);
                    balance_keys.insert((chain, addr, AssetId::native(chain)));
                }
            }
            for reserve in reserves {
                if self.blocks.contains_key(&reserve.asset.chain) {
                    balance_keys.insert((reserve.asset.chain, addr, reserve.asset));
                }
            }
        }
        for inst in &self.instances {
            holders_by_chain
                .entry(inst.desired.chain)
                .or_insert_with(|| FastHashSet::with_hasher(FastBytesBuildHasher))
                .insert(inst.holder);
            balance_keys.insert((
                inst.desired.chain,
                inst.holder,
                AssetId::native(inst.desired.chain),
            ));
        }
        let base_chain = self.strategy.desired.base_currency.chain;
        if let Some(holders) = holders_by_chain.get(&base_chain) {
            for &holder in holders {
                balance_keys.insert((base_chain, holder, self.strategy.desired.base_currency));
            }
        }
        if let Ok(mandate) = self.strategy.mandate() {
            for cap in mandate.outflow_caps() {
                let cap_chain = cap.asset.chain;
                if let Some(holders) = holders_by_chain.get(&cap_chain) {
                    for &holder in holders {
                        balance_keys.insert((cap_chain, holder, cap.asset));
                    }
                }
            }
        }
    }

    fn collect_instance_tail_keys(
        &self,
        balance_keys: &mut FastHashSet<(Chain, Address, AssetId)>,
        allowance_keys: &mut FastHashSet<(Chain, Address, Address, Address)>,
        nft_keys: &mut FastHashSet<(Chain, Address, U256)>,
    ) {
        for inst in &self.instances {
            let chain = inst.desired.chain;
            let holder = inst.holder;
            for attr_val in inst.desired.attrs.values() {
                if let AttrValue::Asset(asset) = attr_val {
                    balance_keys.insert((chain, holder, *asset));
                }
            }
            if let Some(initial) = inst.desired.initial {
                balance_keys.insert((chain, holder, initial.asset));
            }
            if let Some(res_obs) = self.finalized_resources.get(inst.address) {
                for holding in &res_obs.valuation {
                    balance_keys.insert((chain, holder, holding.asset));
                }
                for est in &res_obs.estimates {
                    balance_keys.insert((chain, holder, est.asset));
                }
                if let Some(Observed::Known(absorb)) = &res_obs.absorbs {
                    match absorb {
                        AbsorbTarget::Single(asset) => {
                            balance_keys.insert((chain, holder, *asset));
                        }
                        AbsorbTarget::Pair { token0, token1 } => {
                            balance_keys.insert((chain, holder, *token0));
                            balance_keys.insert((chain, holder, *token1));
                        }
                    }
                }
            }
            let Some(meta) = self.plan_metas.get(inst.plan_id) else {
                continue;
            };
            if meta.static_tail_consumes.is_empty() && meta.static_tail_approves.is_empty() {
                continue;
            }
            let Some(&block) = self.blocks.get(&chain) else {
                continue;
            };
            let reads_ref = self
                .finalized_resources
                .get(inst.address)
                .map_or(ReadMapRef::Map(&inst.resolved_reads), |res_obs| {
                    ReadMapRef::Values(&res_obs.reads)
                });
            let scope = make_observe_scope(
                inst,
                &block,
                self.max_slippage_bps,
                reads_ref,
                Some(&inst.resolved_vars),
            );
            collect_action_tail_keys(inst, meta, &scope, balance_keys, allowance_keys, nft_keys);
        }
    }

    fn plan_next_tail_batch(&mut self) -> Option<ReadBatch> {
        let chains_len = self.ordered_chains.len();
        for idx in 0..chains_len {
            let Some(&chain) = self.ordered_chains.get(idx) else {
                break;
            };
            let Some(&block) = self.blocks.get(&chain) else {
                continue;
            };
            let already_emitted = self
                .tail_requests
                .get(&chain)
                .is_none_or(|reqs| reqs.emitted);
            if already_emitted {
                continue;
            }
            let mut batch_calls: FastHashMap<ReadCallId, ReadCall> =
                FastHashMap::with_hasher(FastBytesBuildHasher);
            if let Some(reqs) = self.tail_requests.get_mut(&chain) {
                reqs.emitted = true;
                for (holder, asset, id, cached_kind) in &mut reqs.balances {
                    if !self.answered.contains_key(id) {
                        let kind = cached_kind
                            .take()
                            .unwrap_or_else(|| balance_read_kind(*holder, *asset));
                        batch_calls.entry(*id).or_insert(ReadCall { id: *id, kind });
                    }
                }
                for (holder, token, spender, id, cached_kind) in &mut reqs.allowances {
                    if !self.answered.contains_key(id) {
                        let kind = cached_kind.take().unwrap_or_else(|| ReadKind::EthCall {
                            target: *token,
                            calldata: encode_two_addr_call(
                                ERC20_ALLOWANCE_SELECTOR,
                                *holder,
                                *spender,
                            ),
                        });
                        batch_calls.entry(*id).or_insert(ReadCall { id: *id, kind });
                    }
                }
                for (collection, token_id, id, cached_kind) in &mut reqs.nft_approvals {
                    if !self.answered.contains_key(id) {
                        let kind = cached_kind.take().unwrap_or_else(|| ReadKind::EthCall {
                            target: *collection,
                            calldata: encode_u256_call(ERC721_GET_APPROVED_SELECTOR, *token_id),
                        });
                        batch_calls.entry(*id).or_insert(ReadCall { id: *id, kind });
                    }
                }
            }
            if batch_calls.is_empty() {
                self.apply_tail_results(chain);
                continue;
            }
            let mut expected: FastHashSet<ReadCallId> =
                FastHashSet::with_capacity_and_hasher(batch_calls.len(), FastBytesBuildHasher);
            let mut calls: Vec<ReadCall> = Vec::with_capacity(batch_calls.len());
            for (id, call) in batch_calls {
                expected.insert(id);
                calls.push(call);
            }
            calls.sort_unstable_by_key(|c| c.id);
            self.in_flight = Some(InFlightBatch::Tail { chain, expected });
            return Some(ReadBatch {
                chain,
                block,
                calls,
            });
        }
        None
    }

    fn apply_tail_results(&mut self, chain: Chain) {
        let Some(reqs) = self.tail_requests.get(&chain) else {
            return;
        };
        for &(holder, asset, id, _) in &reqs.balances {
            let val = decode_u256_outcome(self.answered.get(&id));
            self.balances.insert((chain, holder, asset), val);
        }
        for &(holder, token, spender, id, _) in &reqs.allowances {
            let val = decode_u256_outcome(self.answered.get(&id));
            self.allowances.insert((chain, holder, token, spender), val);
        }
        for &(collection, token_id, id, _) in &reqs.nft_approvals {
            let val = decode_address_outcome(self.answered.get(&id));
            self.nft_approvals
                .insert((chain, collection, token_id), val);
        }
    }
}

// ============================================================================
// Shared crate-internal helpers reused by resolve.rs, bind.rs, and import.rs
// ============================================================================

/// Concrete, evaluated code-pin requirement for a single call target at a pinned block.
///
/// Keying verified evidence by `(block, address, PinRequirement)` ensures a weaker observation
/// (e.g., `observed()`) can never satisfy a stronger call-site pin (e.g., `clone_of(...)`,
/// `manifest(...)`, `attested_by(...)`, or `precompile("b20")`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PinRequirement {
    /// Target must match manifest contract id (including its live proxy/impl rules).
    Manifest(String),
    /// Target must be a 45-byte EIP-1167 minimal proxy of manifest contract `impl_id`,
    /// and `impl_id` must pass live manifest + proxy verification.
    CloneOf {
        impl_address: Address,
        impl_id: String,
    },
    /// Target must hold clean live bytecode and be attested by manifest-verified read `by`.
    AttestedBy { by: ReadCallId },
    /// Target must be a Base B20 native precompile holding exact `0xef` code.
    B20,
    /// Target must hold clean live bytecode (commits `CodeIdentity::Observed(keccak256(code))`).
    Observed,
}

/// Verified code-pin cache key scoped to `(block, address, PinRequirement)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct VerifiedPinKey {
    pub chain: Chain,
    pub number: u64,
    pub hash: B256,
    pub address: Address,
    pub requirement: PinRequirement,
}

impl VerifiedPinKey {
    pub(crate) const fn new(
        block: &BlockRef,
        address: Address,
        requirement: PinRequirement,
    ) -> Self {
        Self {
            chain: block.chain,
            number: block.number,
            hash: block.hash,
            address,
            requirement,
        }
    }
}

/// Shared contract and deployment address maps for one `(provider, chain)` pair.
#[derive(Debug)]
pub(crate) struct ContractMaps {
    pub contracts: BTreeMap<String, Address>,
    pub deployments: BTreeMap<String, Address>,
}

/// Returns shared contract/deployment maps for `(module_source, chain)`, building them at most
/// once per unique provider/chain pair within a session.
pub(crate) fn cached_contract_maps<'a>(
    cache: &mut HashMap<(&'a str, Chain), Arc<ContractMaps>>,
    module_source: &'a str,
    provider: &CompiledProvider,
    chain: Chain,
) -> Arc<ContractMaps> {
    if let Some(existing) = cache.get(&(module_source, chain)) {
        return Arc::clone(existing);
    }
    let (contracts, deployments) = build_contract_maps(provider, chain);
    let shared = Arc::new(ContractMaps {
        contracts,
        deployments,
    });
    cache.insert((module_source, chain), Arc::clone(&shared));
    shared
}

/// Verified code identity produced by [`evaluate_pin_step`].
#[derive(Debug)]
pub(crate) enum VerifiedPinOutcome {
    Single(CodeIdentity),
    Clone {
        clone: CodeIdentity,
        impl_address: Address,
        impl_id: String,
        impl_identity: CodeIdentity,
    },
}

/// Result of advancing live code-pin verification by one sans-IO step.
#[derive(Debug)]
pub(crate) enum PinStepOutcome {
    /// Additional pinned RPC reads required before verification can complete.
    NeedReads(Vec<ReadCall>),
    /// Code pin (including live proxy/implementation checks) verified cleanly.
    Verified(Box<VerifiedPinOutcome>),
    /// Code pin failed (mismatch, tampered proxy/impl, missing/reverted read, or unsafe code).
    Failed,
}

fn build_read_dep_meta<'a>(
    provider: &'a CompiledProvider,
    obs_recipe: &'a ProviderObservation,
    chain: Chain,
    read_index: &HashMap<&'a str, usize>,
    var_index: &HashMap<&'a str, usize>,
) -> Vec<ReadDepMeta<'a>> {
    let mut read_deps = Vec::with_capacity(obs_recipe.reads.len());
    for read_spec in &obs_recipe.reads {
        let mut dep_reads: SmallVec<[usize; 4]> = SmallVec::new();
        let mut dep_vars: SmallVec<[usize; 4]> = SmallVec::new();
        let mut dep_read_mask = 0_u64;
        let mut dep_var_mask = 0_u64;
        let mut collect = |node: &Node| {
            match node {
                Node::Slot(Slot::Read(dep)) => {
                    if let Some(&idx) = read_index.get(dep.as_str()) {
                        if !dep_reads.contains(&idx) {
                            dep_reads.push(idx);
                        }
                        if idx < 64 {
                            dep_read_mask |= 1_u64 << idx;
                        }
                    }
                }
                Node::Slot(Slot::Var(dep)) => {
                    if let Some(&idx) = var_index.get(dep.as_str()) {
                        if !dep_vars.contains(&idx) {
                            dep_vars.push(idx);
                        }
                        if idx < 64 {
                            dep_var_mask |= 1_u64 << idx;
                        }
                    }
                }
                _ => {}
            }
            true
        };
        if let Some(call) = read_spec.call() {
            let _ = provider_call_all_nodes(call, &mut collect);
        }
        if let Some(fe) = &read_spec.for_each {
            let _ = expr_all_nodes(fe, &mut collect);
        }

        let static_target_pin = read_spec.call().and_then(|call| {
            if call.target.is_some() {
                return None;
            }
            let resolved = provider
                .namespaces
                .resolve(call.namespace.as_str(), chain, call.call.span)
                .ok()?;
            let CallNamespace::Contract(contract) = resolved else {
                return None;
            };
            let ContractSource::VerifiedHash { contract_id, .. } = &contract.source else {
                return None;
            };
            Some((contract.address, PinReqRef::Manifest(contract_id.as_str())))
        });

        let for_each_pure_each_value = read_spec.for_each.is_some()
            && static_target_pin.is_some()
            && read_spec.call().is_some_and(|call| {
                expr_all_nodes(&call.call, &mut |node| match node {
                    Node::Slot(slot) => matches!(
                        slot,
                        Slot::EachValue
                            | Slot::Chain
                            | Slot::Timestamp
                            | Slot::Number
                            | Slot::Contract(_)
                            | Slot::Deployment(_)
                    ),
                    _ => true,
                })
            });

        let account_only_static_call = read_spec.for_each.is_none()
            && static_target_pin.is_some()
            && read_spec.call().is_some_and(|call| {
                expr_all_nodes(&call.call, &mut |node| match node {
                    Node::Slot(slot) => matches!(
                        slot,
                        Slot::Account
                            | Slot::Chain
                            | Slot::Timestamp
                            | Slot::Number
                            | Slot::Contract(_)
                            | Slot::Deployment(_)
                    ),
                    _ => true,
                })
            });

        read_deps.push(ReadDepMeta {
            dep_reads,
            dep_vars,
            dep_read_mask,
            dep_var_mask,
            static_target_pin,
            for_each_pure_each_value,
            account_only_static_call,
            for_each_dyn: (read_spec.for_each.is_some() && static_target_pin.is_none())
                .then(|| read_spec.call().map(build_for_each_dyn_plan))
                .flatten(),
        });
    }
    read_deps
}

fn build_var_dep_meta<'a>(
    obs_recipe: &'a ProviderObservation,
    read_index: &HashMap<&'a str, usize>,
    var_index: &HashMap<&'a str, usize>,
) -> Vec<VarDepMeta> {
    let mut var_deps = Vec::with_capacity(obs_recipe.vars.len());
    for (name, expr) in &obs_recipe.vars {
        let mut dep_reads: SmallVec<[usize; 4]> = SmallVec::new();
        let mut dep_vars: SmallVec<[usize; 4]> = SmallVec::new();
        let mut dep_read_mask = 0_u64;
        let mut dep_var_mask = 0_u64;
        let _ = expr_all_nodes(expr, &mut |node| {
            match node {
                Node::Slot(Slot::Read(dep)) => {
                    if let Some(&idx) = read_index.get(dep.as_str()) {
                        if !dep_reads.contains(&idx) {
                            dep_reads.push(idx);
                        }
                        if idx < 64 {
                            dep_read_mask |= 1_u64 << idx;
                        }
                    }
                }
                Node::Slot(Slot::Var(dep)) => {
                    if let Some(&idx) = var_index.get(dep.as_str()) {
                        if !dep_vars.contains(&idx) {
                            dep_vars.push(idx);
                        }
                        if idx < 64 {
                            dep_var_mask |= 1_u64 << idx;
                        }
                    }
                }
                _ => {}
            }
            true
        });
        let uses_self_id = obs_recipe.vars_using_self_id.contains(name.as_str());
        var_deps.push(VarDepMeta {
            dep_reads,
            dep_vars,
            dep_read_mask,
            dep_var_mask,
            uses_self_id,
        });
    }
    var_deps
}

fn build_static_tail_meta(
    resource: &CompiledResource,
    chain: Chain,
) -> (Vec<&TypedExpr>, Vec<StaticTailApprove<'_>>, bool) {
    let mut static_tail_consumes = Vec::new();
    let mut static_tail_approves = Vec::new();
    let mut has_origin_assets = false;
    for ((act_chain, _), action) in &resource.actions {
        if *act_chain != chain {
            continue;
        }
        for flow in &action.consumes {
            if !expr_uses_plan_or_quote(&flow.asset) {
                static_tail_consumes.push(&flow.asset);
            }
        }
        for approve in &action.approves {
            if !expr_uses_plan_or_quote(&approve.asset)
                && !expr_uses_plan_or_quote(&approve.spender)
            {
                static_tail_approves.push(StaticTailApprove {
                    asset: &approve.asset,
                    spender: &approve.spender,
                    amount: &approve.amount,
                    standard: approve.standard,
                    amount_is_static: !expr_uses_plan_or_quote(&approve.amount),
                });
            }
        }
        if !has_origin_assets
            && action
                .yields_discovered
                .iter()
                .any(|yd| yd.origin_assets.is_some())
        {
            has_origin_assets = true;
        }
    }
    (
        static_tail_consumes,
        static_tail_approves,
        has_origin_assets,
    )
}

fn build_observe_plan_meta<'a>(
    provider: &'a CompiledProvider,
    resource: &'a CompiledResource,
    obs_recipe: &'a ProviderObservation,
    chain: Chain,
) -> ObservePlanMeta<'a> {
    let read_count = obs_recipe.reads.len();
    let var_count = obs_recipe.vars.len();
    let use_bitmasks = read_count <= 64 && var_count <= 64;

    let mut read_index: HashMap<&'a str, usize> = HashMap::with_capacity(read_count);
    for (idx, r) in obs_recipe.reads.iter().enumerate() {
        read_index.insert(r.name.as_str(), idx);
    }
    let mut var_index: HashMap<&'a str, usize> = HashMap::with_capacity(var_count);
    for (idx, (name, _)) in obs_recipe.vars.iter().enumerate() {
        var_index.insert(name.as_str(), idx);
    }

    let read_deps = build_read_dep_meta(provider, obs_recipe, chain, &read_index, &var_index);
    let var_deps = build_var_dep_meta(obs_recipe, &read_index, &var_index);
    let (static_tail_consumes, static_tail_approves, has_origin_assets) =
        build_static_tail_meta(resource, chain);

    ObservePlanMeta {
        use_bitmasks,
        read_deps,
        var_deps,
        static_tail_consumes,
        static_tail_approves,
        has_origin_assets,
    }
}

fn build_instance_state<'a>(
    strategy: &'a CompiledStrategy,
    records: &'a StateSnapshot,
    addr: &'a ResourceAddress,
    desired: &'a DesiredResource,
    contract_maps_cache: &mut HashMap<(&'a str, Chain), Arc<ContractMaps>>,
    plan_metas: &mut Vec<ObservePlanMeta<'a>>,
    plan_meta_index: &mut HashMap<(&'a str, &'a str, Chain), usize>,
) -> Result<InstanceState<'a>, ObserveError> {
    let Some(provider) = strategy
        .providers
        .provider_for_source(desired.type_ref.module_source.as_str())
    else {
        return Err(ObserveError::UnknownResourceType {
            module_source: String::from(desired.type_ref.module_source.as_str()),
            resource: String::from(desired.type_ref.resource.as_str()),
        });
    };
    let Some(resource) = strategy.providers.resource(&desired.type_ref) else {
        return Err(ObserveError::UnknownResourceType {
            module_source: String::from(desired.type_ref.module_source.as_str()),
            resource: String::from(desired.type_ref.resource.as_str()),
        });
    };
    let Some(obs_recipe) = resource.observation(desired.chain) else {
        return Err(ObserveError::UnknownResourceType {
            module_source: String::from(desired.type_ref.module_source.as_str()),
            resource: String::from(desired.type_ref.resource.as_str()),
        });
    };
    let Some(holder) = holder_address(&strategy.desired, desired.account.as_str()) else {
        return Err(ObserveError::MissingAccount {
            address: copy_resource_address(addr),
            account: String::from(desired.account.as_str()),
        });
    };

    let meta_key = (
        desired.type_ref.module_source.as_str(),
        desired.type_ref.resource.as_str(),
        desired.chain,
    );
    let plan_id = if let Some(&id) = plan_meta_index.get(&meta_key) {
        id
    } else {
        let id = plan_metas.len();
        plan_metas.push(build_observe_plan_meta(
            provider,
            resource,
            obs_recipe,
            desired.chain,
        ));
        plan_meta_index.insert(meta_key, id);
        id
    };

    let binding = records
        .bindings
        .get(addr)
        .filter(|b| b.chain == desired.chain && b.holder == holder);
    let bound_id = binding.and_then(|b| match b.identity {
        BindingIdentity::Bound { id } => Some(id),
        BindingIdentity::Derived { .. } => None,
    });
    let binding_operators = binding.and_then(|b| b.operators.as_ref());

    let attrs = desired_attrs_to_recipe(&desired.attrs);
    let contract_maps = cached_contract_maps(
        contract_maps_cache,
        desired.type_ref.module_source.as_str(),
        provider,
        desired.chain,
    );
    let read_count = obs_recipe.reads.len();
    let var_count = obs_recipe.vars.len();
    let remaining_reads = (0..read_count).collect();
    let resolved_read_flags = if read_count > 64 {
        vec![false; read_count]
    } else {
        Vec::new()
    };
    let done_var_flags = if var_count > 64 {
        vec![false; var_count]
    } else {
        Vec::new()
    };

    Ok(InstanceState {
        address: addr,
        desired,
        provider,
        resource,
        obs_recipe,
        plan_id,
        holder,
        bound_id,
        binding_operators,
        attrs,
        contract_maps,
        resolved_reads: BTreeMap::new(),
        resolved_reads_mask: 0,
        awaiting_reads_mask: 0,
        awaiting_reads_overflow: Vec::new(),
        resolved_read_flags,
        has_unavailable_read: false,
        resolved_vars: BTreeMap::new(),
        var_failures: BTreeMap::new(),
        done_vars_mask: 0,
        done_var_flags,
        read_call_ids: BTreeMap::new(),
        owned_ids_logs_calls: BTreeMap::new(),
        remaining_reads,
    })
}

fn collect_action_tail_keys(
    inst: &InstanceState<'_>,
    meta: &ObservePlanMeta<'_>,
    scope: &Scope<'_>,
    balance_keys: &mut FastHashSet<(Chain, Address, AssetId)>,
    allowance_keys: &mut FastHashSet<(Chain, Address, Address, Address)>,
    nft_keys: &mut FastHashSet<(Chain, Address, U256)>,
) {
    let chain = inst.desired.chain;
    let holder = inst.holder;
    for asset_expr in &meta.static_tail_consumes {
        if let Ok(RecipeValue::Asset(asset)) = eval(asset_expr, scope) {
            balance_keys.insert((chain, holder, asset));
        }
    }
    for approve in &meta.static_tail_approves {
        let token_opt = match eval(approve.asset, scope) {
            Ok(RecipeValue::Asset(asset)) => {
                balance_keys.insert((chain, holder, asset));
                asset_address(asset)
            }
            Ok(RecipeValue::Address(addr)) => Some(addr),
            _ => None,
        };
        let Ok(RecipeValue::Address(spender)) = eval(approve.spender, scope) else {
            continue;
        };
        if let Some(token) = token_opt {
            match approve.standard {
                TokenStandard::Erc20 => {
                    allowance_keys.insert((chain, holder, token, spender));
                }
                TokenStandard::Erc721 => {
                    if approve.amount_is_static
                        && let Ok(RecipeValue::Uint(token_id)) = eval(approve.amount, scope)
                    {
                        nft_keys.insert((chain, token, token_id));
                    }
                }
            }
        }
    }
}

fn balance_read_kind(holder: Address, asset: AssetId) -> ReadKind {
    asset_address(asset).map_or(ReadKind::NativeBalance { address: holder }, |token| {
        ReadKind::EthCall {
            target: token,
            calldata: encode_addr_call(ERC20_BALANCE_OF_SELECTOR, holder),
        }
    })
}

pub(crate) fn decode_call_outcome(
    outcome: Option<&ReadOutcome>,
    call_expr: &TypedExpr,
) -> Observed<AbiValue> {
    match outcome {
        Some(ReadOutcome::Returned(bytes)) => {
            let Some(shape) = call_output_shape(call_expr) else {
                return Observed::Unavailable(UnavailableReason::ViewCallReverted);
            };
            if let AbiShape::Tuple(fields) = shape
                && let [(_, AbiShape::Scalar(scalar))] = fields.as_slice()
            {
                let raw = bytes.as_ref();
                match *scalar {
                    AbiScalar::Uint(256) => {
                        return raw.first_chunk::<32>().filter(|_| raw.len() == 32).map_or(
                            Observed::Unavailable(UnavailableReason::ViewCallReverted),
                            |w| Observed::Known(AbiValue::Uint(U256::from_be_bytes(*w), 256)),
                        );
                    }
                    AbiScalar::Address => {
                        return raw
                            .first_chunk::<32>()
                            .filter(|_| raw.len() == 32)
                            .and_then(decode_address_word)
                            .map_or(
                                Observed::Unavailable(UnavailableReason::ViewCallReverted),
                                |a| Observed::Known(AbiValue::Address(a)),
                            );
                    }
                    AbiScalar::Bool => {
                        return match decode_bool_outcome(outcome) {
                            Observed::Known(b) => Observed::Known(AbiValue::Bool(b)),
                            Observed::Unavailable(r) => Observed::Unavailable(r),
                        };
                    }
                    _ => {}
                }
            }
            decode_outputs(bytes.as_ref(), shape).map_or(
                Observed::Unavailable(UnavailableReason::ViewCallReverted),
                Observed::Known,
            )
        }
        Some(ReadOutcome::Reverted(_)) => {
            Observed::Unavailable(UnavailableReason::ViewCallReverted)
        }
        Some(ReadOutcome::Unavailable(reason)) => {
            Observed::Unavailable(copy_unavailable_reason(reason))
        }
        None => Observed::Unavailable(UnavailableReason::MissingWitness),
    }
}

pub(crate) const fn asset_address(asset: AssetId) -> Option<Address> {
    match asset.kind {
        AssetKind::Native => None,
        AssetKind::Erc20(addr) => Some(addr),
    }
}

pub(crate) const fn is_native_asset(asset: AssetId) -> bool {
    matches!(asset.kind, AssetKind::Native)
}

pub(crate) fn resolve_call_target_address(
    call: &ProviderCall,
    provider: &CompiledProvider,
    chain: Chain,
    scope: &Scope<'_>,
    reads: ReadMapRef<'_>,
    var_failures: Option<&BTreeMap<String, UnavailableReason>>,
) -> Result<Address, UnavailableReason> {
    if let Some(target_expr) = &call.target {
        match eval(target_expr, scope) {
            Ok(RecipeValue::Address(addr)) => Ok(addr),
            Ok(RecipeValue::Asset(asset)) => {
                asset_address(asset).ok_or(UnavailableReason::ViewCallReverted)
            }
            Ok(_) => Err(UnavailableReason::ViewCallReverted),
            Err(err) => Err(recipe_error_to_unavailable(&err, reads, None, var_failures)),
        }
    } else {
        let resolved = provider
            .namespaces
            .resolve(call.namespace.as_str(), chain, call.call.span)
            .map_err(|_| UnavailableReason::MissingWitness)?;
        match resolved {
            CallNamespace::Contract(contract) => Ok(contract.address),
            CallNamespace::Interface { .. } => Err(UnavailableReason::MissingWitness),
        }
    }
}

pub(crate) fn prepare_provider_eth_call(
    call: &ProviderCall,
    provider: &CompiledProvider,
    chain: Chain,
    scope: &Scope<'_>,
    reads: ReadMapRef<'_>,
    var_failures: Option<&BTreeMap<String, UnavailableReason>>,
) -> Result<(Address, ReadCall), UnavailableReason> {
    let target = resolve_call_target_address(call, provider, chain, scope, reads, var_failures)?;
    let calldata = match eval(&call.call, scope) {
        Ok(RecipeValue::Call(bytes)) => bytes,
        Ok(_) => return Err(UnavailableReason::ViewCallReverted),
        Err(err) => return Err(recipe_error_to_unavailable(&err, reads, None, var_failures)),
    };
    let eth_call = ReadCall::new(chain, ReadKind::EthCall { target, calldata });
    Ok((target, eth_call))
}

pub(crate) fn prepare_call_and_pin(
    call: &ProviderCall,
    provider: &CompiledProvider,
    chain: Chain,
    scope: &Scope<'_>,
    reads: ReadMapRef<'_>,
    read_call_ids: &BTreeMap<String, ReadCallId>,
) -> Result<(Address, ReadCall, PinRequirement), UnavailableReason> {
    let (target, eth_call) = prepare_provider_eth_call(call, provider, chain, scope, reads, None)?;
    let requirement = resolve_pin_requirement(call, provider, chain, target, scope, read_call_ids)?;
    Ok((target, eth_call, requirement))
}

fn abi_value_contains_address(value: &AbiValue, target: Address) -> bool {
    match value {
        AbiValue::Address(addr) => *addr == target,
        AbiValue::Array(items) => items.iter().any(|v| abi_value_contains_address(v, target)),
        AbiValue::Tuple(fields) => fields
            .iter()
            .any(|(_, v)| abi_value_contains_address(v, target)),
        AbiValue::Bool(_)
        | AbiValue::Uint(..)
        | AbiValue::Int(..)
        | AbiValue::FixedBytes(..)
        | AbiValue::Bytes(_)
        | AbiValue::Text(_) => false,
    }
}

fn resolve_pin_requirement_ref<'a>(
    call: &'a ProviderCall,
    provider: &'a CompiledProvider,
    chain: Chain,
    target: Address,
    scope: &Scope<'_>,
    resolved_reads: &BTreeMap<String, ReadEntry>,
    read_call_ids: &BTreeMap<String, ReadCallId>,
) -> Result<PinReqRef<'a>, UnavailableReason> {
    if call.target.is_none() {
        let resolved = provider
            .namespaces
            .resolve(call.namespace.as_str(), chain, call.call.span)
            .map_err(|_| UnavailableReason::CodePin)?;
        let CallNamespace::Contract(contract) = resolved else {
            return Err(UnavailableReason::CodePin);
        };
        let ContractSource::VerifiedHash { contract_id, .. } = &contract.source else {
            return Err(UnavailableReason::CodePin);
        };
        return Ok(PinReqRef::Manifest(contract_id.as_str()));
    }

    match &call.pin {
        ProviderPin::Manifest(id) => Ok(PinReqRef::Manifest(id.as_str())),
        ProviderPin::ManifestExpr(expr) => {
            let Ok(RecipeValue::Address(expected_addr)) = eval(expr, scope) else {
                return Err(UnavailableReason::CodePin);
            };
            let contract = find_contract_by_address(provider, chain, expected_addr)
                .ok_or(UnavailableReason::CodePin)?;
            let ContractSource::VerifiedHash { contract_id, .. } = &contract.source else {
                return Err(UnavailableReason::CodePin);
            };
            Ok(PinReqRef::Manifest(contract_id.as_str()))
        }
        ProviderPin::CloneOf(impl_id) => {
            let impl_contract = provider
                .namespaces
                .contract_by_id(impl_id, chain)
                .ok_or(UnavailableReason::CodePin)?;
            Ok(PinReqRef::CloneOf {
                impl_address: impl_contract.address,
                impl_id: impl_id.as_str(),
            })
        }
        ProviderPin::CloneOfExpr(expr) => {
            let Ok(RecipeValue::Address(impl_addr)) = eval(expr, scope) else {
                return Err(UnavailableReason::CodePin);
            };
            let impl_contract = find_contract_by_address(provider, chain, impl_addr)
                .ok_or(UnavailableReason::CodePin)?;
            let ContractSource::VerifiedHash { contract_id, .. } = &impl_contract.source else {
                return Err(UnavailableReason::CodePin);
            };
            Ok(PinReqRef::CloneOf {
                impl_address: impl_addr,
                impl_id: contract_id.as_str(),
            })
        }
        ProviderPin::AttestedBy(expr) => {
            // Fast zero-alloc path for the common `attested_by(read.<name>)` form: check the
            // borrowed `AbiValue` directly without materializing a `RecipeValue` tree.
            if let Node::Slot(Slot::Read(read_name)) = &expr.node {
                let Some(ReadEntry::Single(Observed::Known(abi_val))) =
                    resolved_reads.get(read_name.as_str())
                else {
                    return Err(UnavailableReason::CodePin);
                };
                if !abi_value_contains_address(abi_val, target) {
                    return Err(UnavailableReason::CodePin);
                }
                let Some(&by) = read_call_ids.get(read_name.as_str()) else {
                    return Err(UnavailableReason::CodePin);
                };
                return Ok(PinReqRef::AttestedBy { by });
            }
            let Ok(attested_val) = eval(expr, scope) else {
                return Err(UnavailableReason::CodePin);
            };
            if !value_contains_address(&attested_val, target) {
                return Err(UnavailableReason::CodePin);
            }
            let Some(&by) = first_read_slot_name(expr).and_then(|n| read_call_ids.get(n)) else {
                return Err(UnavailableReason::CodePin);
            };
            Ok(PinReqRef::AttestedBy { by })
        }
        ProviderPin::B20 => Ok(PinReqRef::B20),
        ProviderPin::Observed => Ok(PinReqRef::Observed),
    }
}

pub(crate) fn resolve_pin_requirement(
    call: &ProviderCall,
    provider: &CompiledProvider,
    chain: Chain,
    target: Address,
    scope: &Scope<'_>,
    read_call_ids: &BTreeMap<String, ReadCallId>,
) -> Result<PinRequirement, UnavailableReason> {
    if call.target.is_none() {
        let resolved = provider
            .namespaces
            .resolve(call.namespace.as_str(), chain, call.call.span)
            .map_err(|_| UnavailableReason::CodePin)?;
        let CallNamespace::Contract(contract) = resolved else {
            return Err(UnavailableReason::CodePin);
        };
        let ContractSource::VerifiedHash { contract_id, .. } = &contract.source else {
            return Err(UnavailableReason::CodePin);
        };
        return Ok(PinRequirement::Manifest(String::from(contract_id.as_str())));
    }

    match &call.pin {
        ProviderPin::Manifest(id) => Ok(PinRequirement::Manifest(String::from(id.as_str()))),
        ProviderPin::ManifestExpr(expr) => {
            let Ok(RecipeValue::Address(expected_addr)) = eval(expr, scope) else {
                return Err(UnavailableReason::CodePin);
            };
            let contract = find_contract_by_address(provider, chain, expected_addr)
                .ok_or(UnavailableReason::CodePin)?;
            let ContractSource::VerifiedHash { contract_id, .. } = &contract.source else {
                return Err(UnavailableReason::CodePin);
            };
            Ok(PinRequirement::Manifest(String::from(contract_id.as_str())))
        }
        ProviderPin::CloneOf(impl_id) => {
            let impl_contract = provider
                .namespaces
                .contract_by_id(impl_id, chain)
                .ok_or(UnavailableReason::CodePin)?;
            Ok(PinRequirement::CloneOf {
                impl_address: impl_contract.address,
                impl_id: String::from(impl_id.as_str()),
            })
        }
        ProviderPin::CloneOfExpr(expr) => {
            let Ok(RecipeValue::Address(impl_addr)) = eval(expr, scope) else {
                return Err(UnavailableReason::CodePin);
            };
            let impl_contract = find_contract_by_address(provider, chain, impl_addr)
                .ok_or(UnavailableReason::CodePin)?;
            let ContractSource::VerifiedHash { contract_id, .. } = &impl_contract.source else {
                return Err(UnavailableReason::CodePin);
            };
            Ok(PinRequirement::CloneOf {
                impl_address: impl_addr,
                impl_id: String::from(contract_id.as_str()),
            })
        }
        ProviderPin::AttestedBy(expr) => {
            let Ok(attested_val) = eval(expr, scope) else {
                return Err(UnavailableReason::CodePin);
            };
            if !value_contains_address(&attested_val, target) {
                return Err(UnavailableReason::CodePin);
            }
            let Some(&by) = first_read_slot_name(expr).and_then(|n| read_call_ids.get(n)) else {
                return Err(UnavailableReason::CodePin);
            };
            Ok(PinRequirement::AttestedBy { by })
        }
        ProviderPin::B20 => Ok(PinRequirement::B20),
        ProviderPin::Observed => Ok(PinRequirement::Observed),
    }
}

pub(crate) fn copy_pin_requirement(req: &PinRequirement) -> PinRequirement {
    match req {
        PinRequirement::Manifest(id) => PinRequirement::Manifest(String::from(id.as_str())),
        PinRequirement::CloneOf {
            impl_address,
            impl_id,
        } => PinRequirement::CloneOf {
            impl_address: *impl_address,
            impl_id: String::from(impl_id.as_str()),
        },
        PinRequirement::AttestedBy { by } => PinRequirement::AttestedBy { by: *by },
        PinRequirement::B20 => PinRequirement::B20,
        PinRequirement::Observed => PinRequirement::Observed,
    }
}

pub(crate) fn copy_verified_pin_key(key: &VerifiedPinKey) -> VerifiedPinKey {
    VerifiedPinKey {
        chain: key.chain,
        number: key.number,
        hash: key.hash,
        address: key.address,
        requirement: copy_pin_requirement(&key.requirement),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "advances one pin step and enqueues any required reads without cloning session state"
)]
pub(crate) fn enqueue_pin_reads_or_record(
    block: &BlockRef,
    target: Address,
    requirement: &PinRequirement,
    provider: &CompiledProvider,
    answered: &BTreeMap<ReadCallId, ReadOutcome>,
    metamorphic: MetamorphicPolicy,
    verified_pins: &mut BTreeMap<VerifiedPinKey, CodeIdentity>,
    code_out: Option<&mut BTreeMap<(Chain, Address), CodeIdentity>>,
    batch_calls: &mut BTreeMap<ReadCallId, ReadCall>,
) -> bool {
    match evaluate_pin_step(
        requirement,
        provider,
        block.chain,
        target,
        answered,
        metamorphic,
    ) {
        PinStepOutcome::Failed => false,
        PinStepOutcome::Verified(verified) => {
            record_verified_pin(
                block,
                target,
                requirement,
                *verified,
                verified_pins,
                code_out,
            );
            true
        }
        PinStepOutcome::NeedReads(pin_reads) => {
            for rc in pin_reads {
                if !answered.contains_key(&rc.id) {
                    batch_calls.entry(rc.id).or_insert(rc);
                }
            }
            true
        }
    }
}

/// Zero-clone lookup over owned `BTreeMap`, borrowed `BTreeMap`, or hashed `HashMap` answered
/// [`ReadOutcome`] tables.
#[derive(Clone, Copy)]
pub(crate) enum OutcomeLookup<'a> {
    Owned(&'a BTreeMap<ReadCallId, ReadOutcome>),
    Borrowed(&'a BTreeMap<ReadCallId, &'a ReadOutcome>),
    Hashed(&'a HashMap<ReadCallId, ReadOutcome, FastBytesBuildHasher>),
}

impl<'a> OutcomeLookup<'a> {
    #[must_use]
    pub(crate) fn get(self, id: &ReadCallId) -> Option<&'a ReadOutcome> {
        match self {
            Self::Owned(map) => map.get(id),
            Self::Borrowed(map) => map.get(id).copied(),
            Self::Hashed(map) => map.get(id),
        }
    }

    #[must_use]
    pub(crate) fn contains_key(self, id: &ReadCallId) -> bool {
        self.get(id).is_some()
    }
}

/// Builds the expected static [`ManifestProxyEvidence`] committed for a manifest contract.
#[must_use]
pub(crate) fn expected_manifest_proxy_evidence(
    contract: &CompiledContract,
) -> Option<ManifestProxyEvidence> {
    let ContractSource::VerifiedHash { proxy_mode, .. } = &contract.source else {
        return None;
    };
    match proxy_mode {
        ProxyVerificationMode::None | ProxyVerificationMode::NativePrecompile { .. } => None,
        ProxyVerificationMode::Eip1967 {
            expected_impl_codehash,
        }
        | ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash,
        }
        | ProxyVerificationMode::CompoundMTokenDelegator {
            expected_impl_codehash,
        }
        | ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash,
        } => contract.implementation_address.map(|implementation| {
            ManifestProxyEvidence::SingleImpl {
                implementation,
                implementation_codehash: *expected_impl_codehash,
            }
        }),
        ProxyVerificationMode::Eip7702DelegatedEoa {
            expected_delegate_codehash,
        } => contract.implementation_address.map(|implementation| {
            ManifestProxyEvidence::SingleImpl {
                implementation,
                implementation_codehash: *expected_delegate_codehash,
            }
        }),
        ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash,
        } => {
            let beacon = contract.beacon_address?;
            let beacon_codehash = contract.beacon_codehash?;
            let implementation = contract.implementation_address?;
            Some(ManifestProxyEvidence::Beacon {
                beacon,
                beacon_codehash,
                implementation,
                implementation_codehash: *expected_impl_codehash,
            })
        }
        ProxyVerificationMode::Eip2535Diamond { selector_facets } => {
            if selector_facets.is_empty() {
                return None;
            }
            let mut facets: Vec<VerifiedDiamondFacet> = selector_facets
                .iter()
                .map(|pin| VerifiedDiamondFacet {
                    selector: pin.selector,
                    facet_address: pin.expected_facet_address,
                    facet_codehash: pin.expected_facet_codehash,
                })
                .collect();
            facets.sort();
            Some(ManifestProxyEvidence::Diamond { facets })
        }
    }
}

/// Emits every known round-1 and manifest-pinned follow-up read required to verify `contract`
/// (outer proxy shell, proxy/beacon/unitroller/diamond probes, plus statically pinned beacon,
/// implementation, and facet runtime bytecode).
#[must_use]
pub(crate) fn manifest_prefetched_pin_reads(
    contract: &CompiledContract,
    chain: Chain,
) -> Vec<ReadCall> {
    let ContractSource::VerifiedHash { proxy_mode, .. } = &contract.source else {
        return Vec::new();
    };
    let mut reads = manifest_round1_reads(contract.address, chain, proxy_mode);
    match proxy_mode {
        ProxyVerificationMode::None | ProxyVerificationMode::NativePrecompile { .. } => {}
        ProxyVerificationMode::Eip1967 { .. }
        | ProxyVerificationMode::Eip1167Clone { .. }
        | ProxyVerificationMode::CompoundMTokenDelegator { .. }
        | ProxyVerificationMode::CompoundUnitroller { .. }
        | ProxyVerificationMode::Eip7702DelegatedEoa { .. } => {
            if let Some(impl_addr) = contract.implementation_address {
                reads.push(ReadCall::new(chain, ReadKind::Code { address: impl_addr }));
            }
        }
        ProxyVerificationMode::Eip1967Beacon { .. } => {
            if let Some(beacon_addr) = contract.beacon_address {
                reads.push(ReadCall::new(
                    chain,
                    ReadKind::Code {
                        address: beacon_addr,
                    },
                ));
                reads.push(ReadCall::new(
                    chain,
                    ReadKind::EthCall {
                        target: beacon_addr,
                        calldata: Bytes::copy_from_slice(&IMPLEMENTATION_SELECTOR),
                    },
                ));
            }
            if let Some(impl_addr) = contract.implementation_address {
                reads.push(ReadCall::new(chain, ReadKind::Code { address: impl_addr }));
            }
        }
        ProxyVerificationMode::Eip2535Diamond { selector_facets } => {
            for pin in selector_facets {
                reads.push(ReadCall::new(
                    chain,
                    ReadKind::Code {
                        address: pin.expected_facet_address,
                    },
                ));
            }
        }
    }
    reads
}

fn evaluate_pin_step_ref(
    req: PinReqRef<'_>,
    provider: &CompiledProvider,
    chain: Chain,
    target: Address,
    answered: OutcomeLookup<'_>,
    metamorphic: MetamorphicPolicy,
) -> PinStepOutcome {
    match req {
        PinReqRef::Manifest(id) => provider.namespaces.contract_by_id_str(id, chain).map_or(
            PinStepOutcome::Failed,
            |contract| {
                verify_manifest_contract_step(contract, target, chain, answered, metamorphic)
            },
        ),
        PinReqRef::CloneOf {
            impl_address,
            impl_id,
        } => verify_clone_pin_step(
            provider,
            chain,
            target,
            impl_address,
            impl_id,
            answered,
            metamorphic,
        ),
        PinReqRef::AttestedBy { by } => {
            verify_simple_code_pin(chain, target, answered, metamorphic, |_| {
                Some(CodeIdentity::Attested { by })
            })
        }
        PinReqRef::B20 => {
            if !RegistryPrecompileClass::B20.contains(target) {
                return PinStepOutcome::Failed;
            }
            let code_call = ReadCall::new(chain, ReadKind::Code { address: target });
            let Some(outcome) = answered.get(&code_call.id) else {
                return PinStepOutcome::NeedReads(vec![code_call]);
            };
            match outcome {
                ReadOutcome::Returned(code) if code.as_ref() == NATIVE_PRECOMPILE_CODE => {
                    PinStepOutcome::Verified(Box::new(VerifiedPinOutcome::Single(
                        CodeIdentity::NativePrecompile {
                            class: PrecompileClass::B20,
                            upgrade: String::new(),
                        },
                    )))
                }
                _ => PinStepOutcome::Failed,
            }
        }
        PinReqRef::Observed => {
            verify_simple_code_pin(chain, target, answered, metamorphic, |code| {
                Some(CodeIdentity::Observed(keccak256(code)))
            })
        }
    }
}

pub(crate) fn evaluate_pin_step(
    req: &PinRequirement,
    provider: &CompiledProvider,
    chain: Chain,
    target: Address,
    answered: &BTreeMap<ReadCallId, ReadOutcome>,
    metamorphic: MetamorphicPolicy,
) -> PinStepOutcome {
    let req_ref = match req {
        PinRequirement::Manifest(id) => PinReqRef::Manifest(id.as_str()),
        PinRequirement::CloneOf {
            impl_address,
            impl_id,
        } => PinReqRef::CloneOf {
            impl_address: *impl_address,
            impl_id: impl_id.as_str(),
        },
        PinRequirement::AttestedBy { by } => PinReqRef::AttestedBy { by: *by },
        PinRequirement::B20 => PinReqRef::B20,
        PinRequirement::Observed => PinReqRef::Observed,
    };
    evaluate_pin_step_ref(
        req_ref,
        provider,
        chain,
        target,
        OutcomeLookup::Owned(answered),
        metamorphic,
    )
}

fn verify_simple_code_pin(
    chain: Chain,
    target: Address,
    answered: OutcomeLookup<'_>,
    metamorphic: MetamorphicPolicy,
    build: impl FnOnce(&[u8]) -> Option<CodeIdentity>,
) -> PinStepOutcome {
    let code_call = ReadCall::new(chain, ReadKind::Code { address: target });
    let Some(outcome) = answered.get(&code_call.id) else {
        return PinStepOutcome::NeedReads(vec![code_call]);
    };
    let ReadOutcome::Returned(code) = outcome else {
        return PinStepOutcome::Failed;
    };
    if !bytecode_is_clean(code.as_ref(), metamorphic) {
        return PinStepOutcome::Failed;
    }
    build(code.as_ref()).map_or(PinStepOutcome::Failed, |id| {
        PinStepOutcome::Verified(Box::new(VerifiedPinOutcome::Single(id)))
    })
}

fn verify_clone_pin_step(
    provider: &CompiledProvider,
    chain: Chain,
    target: Address,
    impl_address: Address,
    impl_id: &str,
    answered: OutcomeLookup<'_>,
    metamorphic: MetamorphicPolicy,
) -> PinStepOutcome {
    let Some(impl_contract) = provider.namespaces.contract_by_id_str(impl_id, chain) else {
        return PinStepOutcome::Failed;
    };
    let target_code_call = ReadCall::new(chain, ReadKind::Code { address: target });
    let target_outcome = answered.get(&target_code_call.id);
    let impl_step =
        verify_manifest_contract_step(impl_contract, impl_address, chain, answered, metamorphic);

    let mut missing = Vec::new();
    if target_outcome.is_none() {
        missing.push(target_code_call);
    }
    let impl_identity = match impl_step {
        PinStepOutcome::Failed => return PinStepOutcome::Failed,
        PinStepOutcome::NeedReads(reads) => {
            missing.extend(reads);
            None
        }
        PinStepOutcome::Verified(outcome) => match *outcome {
            VerifiedPinOutcome::Single(id) => Some(id),
            VerifiedPinOutcome::Clone { .. } => return PinStepOutcome::Failed,
        },
    };
    if !missing.is_empty() {
        return PinStepOutcome::NeedReads(missing);
    }
    let Some(ReadOutcome::Returned(target_code)) = target_outcome else {
        return PinStepOutcome::Failed;
    };
    let Some(impl_identity) = impl_identity else {
        return PinStepOutcome::Failed;
    };
    if extract_eip1167_clone_target(target_code.as_ref()) != Some(impl_address) {
        return PinStepOutcome::Failed;
    }
    PinStepOutcome::Verified(Box::new(VerifiedPinOutcome::Clone {
        clone: CodeIdentity::Clone {
            implementation: impl_address,
        },
        impl_address,
        impl_id: String::from(impl_id),
        impl_identity,
    }))
}

pub(crate) fn verify_manifest_contract_step(
    contract: &CompiledContract,
    target: Address,
    chain: Chain,
    answered: OutcomeLookup<'_>,
    metamorphic: MetamorphicPolicy,
) -> PinStepOutcome {
    if target != contract.address {
        return PinStepOutcome::Failed;
    }
    let ContractSource::VerifiedHash {
        contract_id,
        expected_codehash,
        proxy_mode,
    } = &contract.source
    else {
        return PinStepOutcome::Failed;
    };
    let round1 = manifest_round1_reads(contract.address, chain, proxy_mode);
    let missing: Vec<ReadCall> = round1
        .into_iter()
        .filter(|rc| !answered.contains_key(&rc.id))
        .collect();
    if !missing.is_empty() {
        return PinStepOutcome::NeedReads(missing);
    }

    let code_id = ReadCallId::of(
        chain,
        &ReadKind::Code {
            address: contract.address,
        },
    );
    let Some(ReadOutcome::Returned(proxy_code)) = answered.get(&code_id) else {
        return PinStepOutcome::Failed;
    };
    let proxy_bytes = proxy_code.as_ref();

    match proxy_mode {
        ProxyVerificationMode::None | ProxyVerificationMode::NativePrecompile { .. } => {
            finalize_manifest_live(
                contract_id.as_str(),
                *expected_codehash,
                proxy_mode,
                None,
                &LiveContractObservation {
                    address: contract.address,
                    expected_codehash: *expected_codehash,
                    runtime_bytecode: proxy_bytes,
                    observed_implementation: None,
                    implementation_runtime_bytecode: None,
                    unitroller_slot2_address: None,
                    diamond_facets: &[],
                },
                metamorphic,
            )
        }
        ProxyVerificationMode::Eip1967 { .. }
        | ProxyVerificationMode::Eip1167Clone { .. }
        | ProxyVerificationMode::CompoundMTokenDelegator { .. }
        | ProxyVerificationMode::CompoundUnitroller { .. }
        | ProxyVerificationMode::Eip7702DelegatedEoa { .. } => verify_single_impl_proxy_step(
            contract,
            contract_id.as_str(),
            *expected_codehash,
            proxy_mode,
            proxy_bytes,
            chain,
            answered,
            metamorphic,
        ),
        ProxyVerificationMode::Eip1967Beacon { .. } => verify_beacon_proxy_step(
            contract,
            contract_id.as_str(),
            *expected_codehash,
            proxy_mode,
            proxy_bytes,
            chain,
            answered,
            metamorphic,
        ),
        ProxyVerificationMode::Eip2535Diamond { selector_facets } => verify_diamond_proxy_step(
            contract,
            contract_id.as_str(),
            *expected_codehash,
            proxy_mode,
            selector_facets,
            proxy_bytes,
            chain,
            answered,
            metamorphic,
        ),
    }
}

fn manifest_round1_reads(
    address: Address,
    chain: Chain,
    proxy_mode: &ProxyVerificationMode,
) -> Vec<ReadCall> {
    let mut reads = vec![ReadCall::new(chain, ReadKind::Code { address })];
    match proxy_mode {
        ProxyVerificationMode::None
        | ProxyVerificationMode::NativePrecompile { .. }
        | ProxyVerificationMode::Eip1167Clone { .. }
        | ProxyVerificationMode::Eip7702DelegatedEoa { .. } => {}
        ProxyVerificationMode::Eip1967 { .. } => {
            reads.push(ReadCall::new(
                chain,
                ReadKind::Storage {
                    address,
                    slot: EIP1967_IMPLEMENTATION_SLOT,
                },
            ));
        }
        ProxyVerificationMode::Eip1967Beacon { .. } => {
            reads.push(ReadCall::new(
                chain,
                ReadKind::Storage {
                    address,
                    slot: EIP1967_BEACON_SLOT,
                },
            ));
        }
        ProxyVerificationMode::CompoundMTokenDelegator { .. } => {
            reads.push(ReadCall::new(
                chain,
                ReadKind::EthCall {
                    target: address,
                    calldata: Bytes::copy_from_slice(&IMPLEMENTATION_SELECTOR),
                },
            ));
        }
        ProxyVerificationMode::CompoundUnitroller { .. } => {
            reads.push(ReadCall::new(
                chain,
                ReadKind::Storage {
                    address,
                    slot: COMPOUND_UNITROLLER_IMPL_SLOT,
                },
            ));
            reads.push(ReadCall::new(
                chain,
                ReadKind::EthCall {
                    target: address,
                    calldata: Bytes::copy_from_slice(&COMPTROLLER_IMPL_SELECTOR),
                },
            ));
        }
        ProxyVerificationMode::Eip2535Diamond { selector_facets } => {
            for pin in selector_facets {
                reads.push(ReadCall::new(
                    chain,
                    ReadKind::EthCall {
                        target: address,
                        calldata: encode_facet_address_call(pin.selector),
                    },
                ));
            }
        }
    }
    reads
}

#[expect(
    clippy::too_many_arguments,
    reason = "verifies single-implementation proxy step without allocating intermediate state"
)]
fn verify_single_impl_proxy_step(
    contract: &CompiledContract,
    contract_id: &str,
    expected_codehash: B256,
    proxy_mode: &ProxyVerificationMode,
    proxy_bytes: &[u8],
    chain: Chain,
    answered: OutcomeLookup<'_>,
    metamorphic: MetamorphicPolicy,
) -> PinStepOutcome {
    let addr = contract.address;
    if !matches!(
        proxy_mode,
        ProxyVerificationMode::Eip7702DelegatedEoa { .. }
    ) && (!bytecode_is_clean(proxy_bytes, metamorphic)
        || keccak256(proxy_bytes) != expected_codehash)
    {
        return PinStepOutcome::Failed;
    }

    let (impl_addr, unitroller_slot2) = match proxy_mode {
        ProxyVerificationMode::Eip1967 { .. } => {
            let slot_id = ReadCallId::of(
                chain,
                &ReadKind::Storage {
                    address: addr,
                    slot: EIP1967_IMPLEMENTATION_SLOT,
                },
            );
            let Some(impl_addr) = decode_word_address(answered.get(&slot_id)) else {
                return PinStepOutcome::Failed;
            };
            (impl_addr, None)
        }
        ProxyVerificationMode::Eip1167Clone { .. } => {
            let Some(impl_addr) = extract_eip1167_clone_target(proxy_bytes) else {
                return PinStepOutcome::Failed;
            };
            (impl_addr, None)
        }
        ProxyVerificationMode::Eip7702DelegatedEoa { .. } => {
            let Some(delegate) = extract_eip7702_delegate(proxy_bytes) else {
                return PinStepOutcome::Failed;
            };
            (delegate, None)
        }
        ProxyVerificationMode::CompoundMTokenDelegator { .. } => {
            let call_id = ReadCallId::of(
                chain,
                &ReadKind::EthCall {
                    target: addr,
                    calldata: Bytes::copy_from_slice(&IMPLEMENTATION_SELECTOR),
                },
            );
            let Some(impl_addr) = decode_word_address(answered.get(&call_id)) else {
                return PinStepOutcome::Failed;
            };
            (impl_addr, None)
        }
        ProxyVerificationMode::CompoundUnitroller { .. } => {
            let slot_id = ReadCallId::of(
                chain,
                &ReadKind::Storage {
                    address: addr,
                    slot: COMPOUND_UNITROLLER_IMPL_SLOT,
                },
            );
            let call_id = ReadCallId::of(
                chain,
                &ReadKind::EthCall {
                    target: addr,
                    calldata: Bytes::copy_from_slice(&COMPTROLLER_IMPL_SELECTOR),
                },
            );
            let Some(slot2_addr) = decode_word_address(answered.get(&slot_id)) else {
                return PinStepOutcome::Failed;
            };
            let Some(call_addr) = decode_word_address(answered.get(&call_id)) else {
                return PinStepOutcome::Failed;
            };
            (call_addr, Some(slot2_addr))
        }
        _ => return PinStepOutcome::Failed,
    };

    verify_impl_and_finalize(
        contract,
        contract_id,
        expected_codehash,
        proxy_mode,
        proxy_bytes,
        chain,
        answered,
        metamorphic,
        impl_addr,
        unitroller_slot2,
        None,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "verifies EIP-1967 beacon -> implementation -> impl bytecode in deterministic sans-IO layers"
)]
fn verify_beacon_proxy_step(
    contract: &CompiledContract,
    contract_id: &str,
    expected_codehash: B256,
    proxy_mode: &ProxyVerificationMode,
    proxy_bytes: &[u8],
    chain: Chain,
    answered: OutcomeLookup<'_>,
    metamorphic: MetamorphicPolicy,
) -> PinStepOutcome {
    if !bytecode_is_clean(proxy_bytes, metamorphic) || keccak256(proxy_bytes) != expected_codehash {
        return PinStepOutcome::Failed;
    }
    // Fail closed if the manifest entry lacks explicit beacon address or codehash pins.
    let (Some(expected_beacon_addr), Some(expected_beacon_codehash)) =
        (contract.beacon_address, contract.beacon_codehash)
    else {
        return PinStepOutcome::Failed;
    };
    let beacon_slot_id = ReadCallId::of(
        chain,
        &ReadKind::Storage {
            address: contract.address,
            slot: EIP1967_BEACON_SLOT,
        },
    );
    let Some(beacon_addr) = decode_word_address(answered.get(&beacon_slot_id)) else {
        return PinStepOutcome::Failed;
    };
    if beacon_addr != expected_beacon_addr {
        return PinStepOutcome::Failed;
    }
    let beacon_code_call = ReadCall::new(
        chain,
        ReadKind::Code {
            address: beacon_addr,
        },
    );
    let beacon_impl_call = ReadCall::new(
        chain,
        ReadKind::EthCall {
            target: beacon_addr,
            calldata: Bytes::copy_from_slice(&IMPLEMENTATION_SELECTOR),
        },
    );
    let beacon_code_id = beacon_code_call.id;
    let beacon_impl_id = beacon_impl_call.id;
    let mut missing = Vec::new();
    if !answered.contains_key(&beacon_code_id) {
        missing.push(beacon_code_call);
    }
    if !answered.contains_key(&beacon_impl_id) {
        missing.push(beacon_impl_call);
    }
    if !missing.is_empty() {
        return PinStepOutcome::NeedReads(missing);
    }
    let Some(ReadOutcome::Returned(beacon_code)) = answered.get(&beacon_code_id) else {
        return PinStepOutcome::Failed;
    };
    let Ok(verified_beacon_hash) = verify_beacon_runtime_bytecode(
        contract.address,
        beacon_addr,
        expected_beacon_addr,
        expected_beacon_codehash,
        beacon_code.as_ref(),
        metamorphic,
    ) else {
        return PinStepOutcome::Failed;
    };
    let Some(impl_addr) = decode_word_address(answered.get(&beacon_impl_id)) else {
        return PinStepOutcome::Failed;
    };
    verify_impl_and_finalize(
        contract,
        contract_id,
        expected_codehash,
        proxy_mode,
        proxy_bytes,
        chain,
        answered,
        metamorphic,
        impl_addr,
        None,
        Some((beacon_addr, verified_beacon_hash)),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared implementation bytecode fetch and final manifest verification step"
)]
fn verify_impl_and_finalize(
    contract: &CompiledContract,
    contract_id: &str,
    expected_codehash: B256,
    proxy_mode: &ProxyVerificationMode,
    proxy_bytes: &[u8],
    chain: Chain,
    answered: OutcomeLookup<'_>,
    metamorphic: MetamorphicPolicy,
    impl_addr: Address,
    unitroller_slot2: Option<Address>,
    verified_beacon: Option<(Address, B256)>,
) -> PinStepOutcome {
    if let Some(expected_impl) = contract.implementation_address
        && impl_addr != expected_impl
    {
        return PinStepOutcome::Failed;
    }
    let impl_code_call = ReadCall::new(chain, ReadKind::Code { address: impl_addr });
    let Some(impl_outcome) = answered.get(&impl_code_call.id) else {
        return PinStepOutcome::NeedReads(vec![impl_code_call]);
    };
    let ReadOutcome::Returned(impl_code) = impl_outcome else {
        return PinStepOutcome::Failed;
    };
    finalize_manifest_live(
        contract_id,
        expected_codehash,
        proxy_mode,
        verified_beacon,
        &LiveContractObservation {
            address: contract.address,
            expected_codehash,
            runtime_bytecode: proxy_bytes,
            observed_implementation: Some(impl_addr),
            implementation_runtime_bytecode: Some(impl_code.as_ref()),
            unitroller_slot2_address: unitroller_slot2,
            diamond_facets: &[],
        },
        metamorphic,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "verifies EIP-2535 Diamond facets in deterministic sans-IO layers"
)]
fn verify_diamond_proxy_step(
    contract: &CompiledContract,
    contract_id: &str,
    expected_codehash: B256,
    proxy_mode: &ProxyVerificationMode,
    selector_facets: &[hpm_registry::DiamondFacetPin],
    proxy_bytes: &[u8],
    chain: Chain,
    answered: OutcomeLookup<'_>,
    metamorphic: MetamorphicPolicy,
) -> PinStepOutcome {
    if selector_facets.is_empty()
        || !bytecode_is_clean(proxy_bytes, metamorphic)
        || keccak256(proxy_bytes) != expected_codehash
    {
        return PinStepOutcome::Failed;
    }
    let mut facet_addrs = Vec::with_capacity(selector_facets.len());
    let mut missing = Vec::new();
    let mut seen_code_ids = BTreeSet::new();
    for pin in selector_facets {
        let call_id = ReadCallId::of(
            chain,
            &ReadKind::EthCall {
                target: contract.address,
                calldata: encode_facet_address_call(pin.selector),
            },
        );
        let Some(facet_addr) = decode_word_address(answered.get(&call_id)) else {
            return PinStepOutcome::Failed;
        };
        facet_addrs.push((pin.selector, facet_addr));
        let code_call = ReadCall::new(
            chain,
            ReadKind::Code {
                address: facet_addr,
            },
        );
        if !answered.contains_key(&code_call.id) && seen_code_ids.insert(code_call.id) {
            missing.push(code_call);
        }
    }
    if !missing.is_empty() {
        return PinStepOutcome::NeedReads(missing);
    }
    let mut observed_facets = Vec::with_capacity(facet_addrs.len());
    for (selector, facet_addr) in facet_addrs {
        let code_id = ReadCallId::of(
            chain,
            &ReadKind::Code {
                address: facet_addr,
            },
        );
        let Some(ReadOutcome::Returned(code)) = answered.get(&code_id) else {
            return PinStepOutcome::Failed;
        };
        observed_facets.push(ObservedDiamondFacet {
            selector,
            facet_address: facet_addr,
            facet_runtime_bytecode: code.as_ref().to_vec(),
        });
    }
    finalize_manifest_live(
        contract_id,
        expected_codehash,
        proxy_mode,
        None,
        &LiveContractObservation {
            address: contract.address,
            expected_codehash,
            runtime_bytecode: proxy_bytes,
            observed_implementation: None,
            implementation_runtime_bytecode: None,
            unitroller_slot2_address: None,
            diamond_facets: &observed_facets,
        },
        metamorphic,
    )
}

fn finalize_manifest_live(
    contract_id: &str,
    expected_codehash: B256,
    proxy_mode: &ProxyVerificationMode,
    verified_beacon: Option<(Address, B256)>,
    obs: &LiveContractObservation<'_>,
    metamorphic: MetamorphicPolicy,
) -> PinStepOutcome {
    let Ok(receipt) = verify_live_contract(
        proxy_mode,
        obs,
        metamorphic,
        MutableProxyPolicy::PinImplementationStrict,
    ) else {
        return PinStepOutcome::Failed;
    };
    let proxy = match proxy_mode {
        ProxyVerificationMode::None | ProxyVerificationMode::NativePrecompile { .. } => None,
        ProxyVerificationMode::Eip1967 { .. }
        | ProxyVerificationMode::Eip1167Clone { .. }
        | ProxyVerificationMode::CompoundMTokenDelegator { .. }
        | ProxyVerificationMode::CompoundUnitroller { .. }
        | ProxyVerificationMode::Eip7702DelegatedEoa { .. } => {
            let (Some(implementation), Some(implementation_codehash)) = (
                receipt.verified_implementation,
                receipt.verified_impl_codehash,
            ) else {
                return PinStepOutcome::Failed;
            };
            Some(ManifestProxyEvidence::SingleImpl {
                implementation,
                implementation_codehash,
            })
        }
        ProxyVerificationMode::Eip1967Beacon { .. } => {
            let (Some((beacon, beacon_codehash)), Some(implementation), Some(impl_hash)) = (
                verified_beacon,
                receipt.verified_implementation,
                receipt.verified_impl_codehash,
            ) else {
                return PinStepOutcome::Failed;
            };
            Some(ManifestProxyEvidence::Beacon {
                beacon,
                beacon_codehash,
                implementation,
                implementation_codehash: impl_hash,
            })
        }
        ProxyVerificationMode::Eip2535Diamond { .. } => {
            if receipt.verified_facets.is_empty() {
                return PinStepOutcome::Failed;
            }
            let mut facets: Vec<VerifiedDiamondFacet> = receipt
                .verified_facets
                .into_iter()
                .map(|pin| VerifiedDiamondFacet {
                    selector: pin.selector,
                    facet_address: pin.expected_facet_address,
                    facet_codehash: pin.expected_facet_codehash,
                })
                .collect();
            facets.sort();
            Some(ManifestProxyEvidence::Diamond { facets })
        }
    };
    PinStepOutcome::Verified(Box::new(VerifiedPinOutcome::Single(
        CodeIdentity::Manifest {
            id: String::from(contract_id),
            codehash: expected_codehash,
            proxy: proxy.map(Box::new),
        },
    )))
}

fn encode_facet_address_call(selector: [u8; 4]) -> Bytes {
    let mut out = [0u8; 36];
    out[0..4].copy_from_slice(&FACET_ADDRESS_SELECTOR);
    out[4..8].copy_from_slice(&selector);
    Bytes::copy_from_slice(&out)
}

fn decode_word_address(outcome: Option<&ReadOutcome>) -> Option<Address> {
    let ReadOutcome::Returned(bytes) = outcome? else {
        return None;
    };
    let slice = bytes.as_ref();
    if slice.len() != 32 {
        return None;
    }
    if !slice.get(0..12)?.iter().all(|&b| b == 0) {
        return None;
    }
    let addr = Address::from_slice(slice.get(12..32)?);
    if addr.is_zero() {
        return None;
    }
    Some(addr)
}

fn record_verified_pin_ref<'a>(
    chain: Chain,
    target: Address,
    req: PinReqRef<'a>,
    outcome: VerifiedPinOutcome,
    verified_pins: &mut FastHashSet<SessionPinKey<'a>>,
    code_out: &mut BTreeMap<(Chain, Address), CodeIdentity>,
) {
    match outcome {
        VerifiedPinOutcome::Single(id) => {
            upgrade_code_identity(code_out, chain, target, &id);
            verified_pins.insert(SessionPinKey {
                chain,
                address: target,
                req,
            });
        }
        VerifiedPinOutcome::Clone {
            clone,
            impl_address,
            impl_identity,
            ..
        } => {
            upgrade_code_identity(code_out, chain, target, &clone);
            upgrade_code_identity(code_out, chain, impl_address, &impl_identity);
            if let PinReqRef::CloneOf { impl_id, .. } = req {
                verified_pins.insert(SessionPinKey {
                    chain,
                    address: impl_address,
                    req: PinReqRef::Manifest(impl_id),
                });
            }
            verified_pins.insert(SessionPinKey {
                chain,
                address: target,
                req,
            });
        }
    }
}

pub(crate) fn record_verified_pin(
    block: &BlockRef,
    target: Address,
    req: &PinRequirement,
    outcome: VerifiedPinOutcome,
    verified_pins: &mut BTreeMap<VerifiedPinKey, CodeIdentity>,
    code_out: Option<&mut BTreeMap<(Chain, Address), CodeIdentity>>,
) {
    match outcome {
        VerifiedPinOutcome::Single(id) => {
            if let Some(code_map) = code_out {
                upgrade_code_identity(code_map, block.chain, target, &id);
            }
            verified_pins.insert(
                VerifiedPinKey::new(block, target, copy_pin_requirement(req)),
                id,
            );
        }
        VerifiedPinOutcome::Clone {
            clone,
            impl_address,
            impl_id,
            impl_identity,
        } => {
            if let Some(code_map) = code_out {
                upgrade_code_identity(code_map, block.chain, target, &clone);
                upgrade_code_identity(code_map, block.chain, impl_address, &impl_identity);
            }
            verified_pins.insert(
                VerifiedPinKey::new(block, impl_address, PinRequirement::Manifest(impl_id)),
                impl_identity,
            );
            verified_pins.insert(
                VerifiedPinKey::new(block, target, copy_pin_requirement(req)),
                clone,
            );
        }
    }
}

pub(crate) const fn code_identity_rank(id: &CodeIdentity) -> u8 {
    match id {
        CodeIdentity::Observed(_) => 0,
        CodeIdentity::Attested { .. } => 1,
        CodeIdentity::Clone { .. } => 2,
        CodeIdentity::NativePrecompile { .. } => 3,
        CodeIdentity::Manifest { proxy: None, .. } => 4,
        CodeIdentity::Manifest { proxy: Some(_), .. } => 5,
    }
}

pub(crate) fn upgrade_code_identity(
    code_out: &mut BTreeMap<(Chain, Address), CodeIdentity>,
    chain: Chain,
    address: Address,
    candidate: &CodeIdentity,
) {
    let should_replace = code_out
        .get(&(chain, address))
        .is_none_or(|existing| code_identity_rank(candidate) > code_identity_rank(existing));
    if should_replace {
        code_out.insert((chain, address), copy_code_identity(candidate));
    }
}

fn manifest_proxy_evidence_matches(
    contract: &CompiledContract,
    proxy_mode: &ProxyVerificationMode,
    stored_proxy: Option<&ManifestProxyEvidence>,
) -> bool {
    match proxy_mode {
        ProxyVerificationMode::None | ProxyVerificationMode::NativePrecompile { .. } => {
            stored_proxy.is_none()
        }
        ProxyVerificationMode::Eip1967 {
            expected_impl_codehash,
        }
        | ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash,
        }
        | ProxyVerificationMode::CompoundMTokenDelegator {
            expected_impl_codehash,
        }
        | ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash,
        } => {
            let Some(ManifestProxyEvidence::SingleImpl {
                implementation,
                implementation_codehash,
            }) = stored_proxy
            else {
                return false;
            };
            !implementation.is_zero()
                && *implementation_codehash == *expected_impl_codehash
                && contract
                    .implementation_address
                    .is_none_or(|expected| *implementation == expected)
        }
        ProxyVerificationMode::Eip7702DelegatedEoa {
            expected_delegate_codehash,
        } => {
            let Some(ManifestProxyEvidence::SingleImpl {
                implementation,
                implementation_codehash,
            }) = stored_proxy
            else {
                return false;
            };
            !implementation.is_zero() && *implementation_codehash == *expected_delegate_codehash
        }
        ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash,
        } => {
            let (
                Some(expected_beacon),
                Some(expected_beacon_hash),
                Some(ManifestProxyEvidence::Beacon {
                    beacon,
                    beacon_codehash,
                    implementation,
                    implementation_codehash,
                }),
            ) = (
                contract.beacon_address,
                contract.beacon_codehash,
                stored_proxy,
            )
            else {
                return false;
            };
            !beacon.is_zero()
                && !implementation.is_zero()
                && *beacon == expected_beacon
                && *beacon_codehash == expected_beacon_hash
                && *implementation_codehash == *expected_impl_codehash
                && contract
                    .implementation_address
                    .is_none_or(|expected| *implementation == expected)
        }
        ProxyVerificationMode::Eip2535Diamond { selector_facets } => {
            if selector_facets.is_empty() {
                return false;
            }
            let Some(ManifestProxyEvidence::Diamond { facets }) = stored_proxy else {
                return false;
            };
            selector_facets.iter().all(|pin| {
                facets.iter().any(|f| {
                    (f.selector, f.facet_address, f.facet_codehash)
                        == (
                            pin.selector,
                            pin.expected_facet_address,
                            pin.expected_facet_codehash,
                        )
                })
            })
        }
    }
}

pub(crate) fn obs_code_satisfies_requirement(
    obs: &ObservedState,
    block: &BlockRef,
    target: Address,
    req: &PinRequirement,
    provider: &CompiledProvider,
) -> Option<CodeIdentity> {
    let chain_obs = obs.chains.get(&block.chain)?;
    if chain_obs.block != *block {
        return None;
    }
    let stored = chain_obs.code.get(&target)?;
    match (req, stored) {
        (
            PinRequirement::Manifest(expected_id),
            CodeIdentity::Manifest {
                id: stored_id,
                codehash: stored_hash,
                proxy: stored_proxy,
            },
        ) => {
            let contract = provider
                .namespaces
                .contract_by_id_str(expected_id.as_str(), block.chain)?;
            let ContractSource::VerifiedHash {
                contract_id,
                expected_codehash,
                proxy_mode,
            } = &contract.source
            else {
                return None;
            };
            if contract.address == target
                && stored_id.as_str() == contract_id.as_str()
                && *stored_hash == *expected_codehash
                && manifest_proxy_evidence_matches(contract, proxy_mode, stored_proxy.as_deref())
            {
                Some(copy_code_identity(stored))
            } else {
                None
            }
        }
        (
            PinRequirement::CloneOf {
                impl_address,
                impl_id,
            },
            CodeIdentity::Clone { implementation },
        ) => {
            if *implementation != *impl_address {
                return None;
            }
            let impl_req = PinRequirement::Manifest(String::from(impl_id.as_str()));
            obs_code_satisfies_requirement(obs, block, *impl_address, &impl_req, provider)?;
            Some(copy_code_identity(stored))
        }
        (PinRequirement::AttestedBy { by }, CodeIdentity::Attested { by: stored_by }) => {
            (*stored_by == *by).then(|| copy_code_identity(stored))
        }
        (
            PinRequirement::B20,
            CodeIdentity::NativePrecompile {
                class: PrecompileClass::B20,
                ..
            },
        ) => RegistryPrecompileClass::B20
            .contains(target)
            .then(|| copy_code_identity(stored)),
        (PinRequirement::Observed, CodeIdentity::Observed(_)) => Some(copy_code_identity(stored)),
        _ => None,
    }
}

pub(crate) fn lookup_verified_pin(
    obs: &ObservedState,
    verified_pins: &BTreeMap<VerifiedPinKey, CodeIdentity>,
    block: &BlockRef,
    target: Address,
    req: &PinRequirement,
    provider: &CompiledProvider,
) -> Option<CodeIdentity> {
    let key = VerifiedPinKey::new(block, target, copy_pin_requirement(req));
    if let Some(id) = verified_pins.get(&key) {
        return Some(copy_code_identity(id));
    }
    obs_code_satisfies_requirement(obs, block, target, req, provider)
}

pub(crate) fn strongest_verified_code(
    obs: &ObservedState,
    verified_pins: &BTreeMap<VerifiedPinKey, CodeIdentity>,
    block: &BlockRef,
    address: Address,
) -> Option<CodeIdentity> {
    let mut best: Option<&CodeIdentity> = obs
        .chains
        .get(&block.chain)
        .filter(|co| co.block == *block)
        .and_then(|co| co.code.get(&address));
    let low = VerifiedPinKey::new(block, address, PinRequirement::Manifest(String::new()));
    let high = VerifiedPinKey::new(block, address, PinRequirement::Observed);
    for (_, id) in verified_pins.range(low..=high) {
        if best.is_none_or(|cur| code_identity_rank(id) > code_identity_rank(cur)) {
            best = Some(id);
        }
    }
    best.map(copy_code_identity)
}

pub(crate) fn bytecode_is_clean(code: &[u8], metamorphic: MetamorphicPolicy) -> bool {
    if code.is_empty() || extract_eip7702_delegate(code).is_some() {
        return false;
    }
    if metamorphic == MetamorphicPolicy::RejectSelfDestruct
        && scan_evm_bytecode_for_selfdestruct(code)
    {
        return false;
    }
    true
}

pub(crate) fn value_contains_address(value: &RecipeValue, target: Address) -> bool {
    match value {
        RecipeValue::Address(addr) => *addr == target,
        RecipeValue::Asset(asset) => asset_address(*asset) == Some(target),
        RecipeValue::List(items) => items.iter().any(|v| value_contains_address(v, target)),
        RecipeValue::Map(entries) => entries.values().any(|v| value_contains_address(v, target)),
        RecipeValue::Tuple(fields) => fields
            .iter()
            .any(|(_, v)| value_contains_address(v, target)),
        RecipeValue::Bool(_)
        | RecipeValue::Uint(_)
        | RecipeValue::Int(_)
        | RecipeValue::Bytes(_)
        | RecipeValue::FixedBytes(..)
        | RecipeValue::Text(_)
        | RecipeValue::Reversibility(_)
        | RecipeValue::Call(_) => false,
    }
}

pub(crate) fn first_read_slot_name(expr: &TypedExpr) -> Option<&str> {
    match &expr.node {
        Node::Slot(Slot::Read(name)) => Some(name.as_str()),
        Node::Field { base, .. } | Node::Index { base, .. } | Node::Coerce { inner: base, .. } => {
            first_read_slot_name(base)
        }
        _ => None,
    }
}

pub(crate) fn call_output_shape(call_expr: &TypedExpr) -> Option<&AbiShape> {
    match &call_expr.node {
        Node::Call { function, .. } => Some(&function.outputs),
        Node::Coerce { inner, .. } => call_output_shape(inner),
        _ => None,
    }
}

pub(crate) fn holder_address(desired: &DesiredState, account_name: &str) -> Option<Address> {
    desired.accounts.get(account_name).map(|acc| match acc {
        AccountDecl::Eoa { address, .. } | AccountDecl::Safe { address, .. } => *address,
    })
}

pub(crate) fn build_contract_maps(
    provider: &CompiledProvider,
    chain: Chain,
) -> (BTreeMap<String, Address>, BTreeMap<String, Address>) {
    let contracts = provider
        .namespaces
        .contract_addresses_on(chain)
        .map(|(alias, addr)| (String::from(alias), addr))
        .collect();
    let deployments = provider
        .namespaces
        .deployment_addresses_on(chain)
        .map(|(name, addr)| (String::from(name), addr))
        .collect();
    (contracts, deployments)
}

fn find_contract_by_address(
    provider: &CompiledProvider,
    chain: Chain,
    address: Address,
) -> Option<&CompiledContract> {
    provider
        .namespaces
        .contract_addresses_on(chain)
        .find(|&(_, addr)| addr == address)
        .and_then(|(alias, _)| provider.namespaces.contract(alias))
}

pub(crate) fn desired_attrs_to_recipe(
    attrs: &BTreeMap<AttrName, AttrValue>,
) -> BTreeMap<String, RecipeValue> {
    attrs
        .iter()
        .map(|(name, val)| (String::from(name.as_str()), attr_value_to_recipe(val)))
        .collect()
}

pub(crate) fn attr_value_to_recipe(val: &AttrValue) -> RecipeValue {
    match val {
        AttrValue::Asset(asset) => RecipeValue::Asset(*asset),
        AttrValue::Address(addr) => RecipeValue::Address(*addr),
        AttrValue::Quantity(qty) => RecipeValue::Uint(*qty),
        AttrValue::Flag(flag) => RecipeValue::Bool(*flag),
        AttrValue::Enum(text) => RecipeValue::Text(String::from(text.as_str())),
        AttrValue::TickRange { lower, upper } => RecipeValue::Tuple(vec![
            (
                Some(String::from("lower")),
                RecipeValue::Int(alloy_primitives::I256::try_from(*lower).unwrap_or_default()),
            ),
            (
                Some(String::from("upper")),
                RecipeValue::Int(alloy_primitives::I256::try_from(*upper).unwrap_or_default()),
            ),
        ]),
        AttrValue::PoolKey {
            token0,
            token1,
            tick_spacing,
        } => RecipeValue::Tuple(vec![
            (Some(String::from("token0")), RecipeValue::Address(*token0)),
            (Some(String::from("token1")), RecipeValue::Address(*token1)),
            (
                Some(String::from("tick_spacing")),
                RecipeValue::Int(
                    alloy_primitives::I256::try_from(*tick_spacing).unwrap_or_default(),
                ),
            ),
        ]),
        AttrValue::Term(term) => RecipeValue::Text(format!("{term:?}")),
        AttrValue::Weights(weights) => RecipeValue::List(
            weights
                .entries()
                .iter()
                .map(|&(addr, share)| {
                    RecipeValue::Tuple(vec![
                        (Some(String::from("key")), RecipeValue::Address(addr)),
                        (
                            Some(String::from("share")),
                            RecipeValue::Uint(U256::from(share.raw())),
                        ),
                    ])
                })
                .collect(),
        ),
        AttrValue::Object(obj) => RecipeValue::Tuple(
            obj.fields
                .iter()
                .map(|(k, v)| (Some(String::from(k.as_str())), object_field_to_recipe(v)))
                .collect(),
        ),
    }
}

fn object_field_to_recipe(field: &hpm_execution_ir::model::ObjectField) -> RecipeValue {
    match field {
        hpm_execution_ir::model::ObjectField::Address(addr) => RecipeValue::Address(*addr),
        hpm_execution_ir::model::ObjectField::Asset(asset) => RecipeValue::Asset(*asset),
        hpm_execution_ir::model::ObjectField::Uint(n) => RecipeValue::Uint(*n),
        hpm_execution_ir::model::ObjectField::Text(s) => {
            RecipeValue::Text(String::from(s.as_str()))
        }
    }
}

fn validate_and_dedup_results_hashed(
    expected: &FastHashSet<ReadCallId>,
    results: Vec<ReadResult>,
) -> Result<FastHashMap<ReadCallId, ReadOutcome>, ObserveError> {
    let mut map: FastHashMap<ReadCallId, ReadOutcome> =
        FastHashMap::with_capacity_and_hasher(expected.len(), FastBytesBuildHasher);
    for result in results {
        if !expected.contains(&result.id) {
            return Err(ObserveError::UnexpectedReadResult { id: result.id });
        }
        if let Some(prev) = map.get(&result.id) {
            if *prev != result.outcome {
                return Err(ObserveError::InconsistentReadResult { id: result.id });
            }
            continue;
        }
        map.insert(result.id, result.outcome);
    }
    if map.len() != expected.len()
        && let Some(&missing) = expected.iter().filter(|id| !map.contains_key(*id)).min()
    {
        return Err(ObserveError::MissingReadResult { id: missing });
    }
    Ok(map)
}

fn copy_read_call(call: &ReadCall) -> ReadCall {
    let kind = match &call.kind {
        ReadKind::EthCall { target, calldata } => ReadKind::EthCall {
            target: *target,
            calldata: Bytes::clone(calldata),
        },
        ReadKind::Code { address } => ReadKind::Code { address: *address },
        ReadKind::NativeBalance { address } => ReadKind::NativeBalance { address: *address },
        ReadKind::Nonce { address } => ReadKind::Nonce { address: *address },
        ReadKind::Storage { address, slot } => ReadKind::Storage {
            address: *address,
            slot: *slot,
        },
        ReadKind::Logs {
            address,
            topics,
            from_block,
        } => ReadKind::Logs {
            address: *address,
            topics: Box::new(**topics),
            from_block: *from_block,
        },
    };
    ReadCall { id: call.id, kind }
}

fn copy_abi_value(val: &AbiValue) -> AbiValue {
    match val {
        AbiValue::Bool(b) => AbiValue::Bool(*b),
        AbiValue::Uint(u, bits) => AbiValue::Uint(*u, *bits),
        AbiValue::Int(i, bits) => AbiValue::Int(*i, *bits),
        AbiValue::Address(a) => AbiValue::Address(*a),
        AbiValue::FixedBytes(w, len) => AbiValue::FixedBytes(*w, *len),
        AbiValue::Bytes(b) => AbiValue::Bytes(Bytes::clone(b)),
        AbiValue::Text(s) => AbiValue::Text(String::from(s.as_str())),
        AbiValue::Array(items) => AbiValue::Array(items.iter().map(copy_abi_value).collect()),
        AbiValue::Tuple(fields) => AbiValue::Tuple(
            fields
                .iter()
                .map(|(n, v)| (n.as_deref().map(String::from), copy_abi_value(v)))
                .collect(),
        ),
    }
}

fn copy_observed_abi_value(obs: &Observed<AbiValue>) -> Observed<AbiValue> {
    match obs {
        Observed::Known(v) => Observed::Known(copy_abi_value(v)),
        Observed::Unavailable(r) => Observed::Unavailable(copy_unavailable_reason(r)),
    }
}

fn decode_abi_array_header(raw: &[u8]) -> Option<&[[u8; 32]]> {
    let header = raw.get(..64)?;
    if decode_usize_word(header.first_chunk::<32>()?) != Some(32) {
        return None;
    }
    let count = decode_usize_word(header.last_chunk::<32>()?)?;
    if 64_usize.checked_add(count.checked_mul(32)?) != Some(raw.len()) {
        return None;
    }
    let (words, rem) = raw.get(64..)?.as_chunks::<32>();
    (rem.is_empty() && words.len() == count).then_some(words)
}

fn decode_owned_ids_logs_outcome(
    outcome: Option<&ReadOutcome>,
) -> Result<Vec<U256>, UnavailableReason> {
    match outcome {
        Some(ReadOutcome::Returned(bytes)) => {
            let raw = bytes.as_ref();
            if raw.is_empty() {
                return Ok(Vec::new());
            }
            let Some(words) = decode_abi_array_header(raw) else {
                return Err(UnavailableReason::ViewCallReverted);
            };
            let mut ids: Vec<U256> = words.iter().map(|w| U256::from_be_bytes(*w)).collect();
            ids.sort_unstable();
            ids.dedup();
            Ok(ids)
        }
        Some(ReadOutcome::Reverted(_)) => Err(UnavailableReason::ViewCallReverted),
        Some(ReadOutcome::Unavailable(r)) => Err(copy_unavailable_reason(r)),
        None => Err(UnavailableReason::MissingWitness),
    }
}

fn decode_custody_logs_outcome(
    outcome: Option<&ReadOutcome>,
) -> Result<Vec<Address>, UnavailableReason> {
    match outcome {
        Some(ReadOutcome::Returned(bytes)) => {
            let raw = bytes.as_ref();
            if raw.is_empty() {
                return Ok(Vec::new());
            }
            let Some(words) = decode_abi_array_header(raw) else {
                return Err(UnavailableReason::ViewCallReverted);
            };
            let mut out = Vec::with_capacity(words.len());
            for w in words {
                let Some(addr) = decode_address_word(w) else {
                    return Err(UnavailableReason::ViewCallReverted);
                };
                out.push(addr);
            }
            Ok(out)
        }
        Some(ReadOutcome::Reverted(_)) => Err(UnavailableReason::ViewCallReverted),
        Some(ReadOutcome::Unavailable(reason)) => Err(copy_unavailable_reason(reason)),
        None => Err(UnavailableReason::MissingWitness),
    }
}

pub(crate) fn validate_and_dedup_results(
    expected: &BTreeSet<ReadCallId>,
    results: Vec<ReadResult>,
) -> Result<BTreeMap<ReadCallId, ReadOutcome>, ObserveError> {
    let mut map: BTreeMap<ReadCallId, ReadOutcome> = BTreeMap::new();
    for result in results {
        if !expected.contains(&result.id) {
            return Err(ObserveError::UnexpectedReadResult { id: result.id });
        }
        if let Some(prev) = map.get(&result.id) {
            if *prev != result.outcome {
                return Err(ObserveError::InconsistentReadResult { id: result.id });
            }
            continue;
        }
        map.insert(result.id, result.outcome);
    }
    for &id in expected {
        if !map.contains_key(&id) {
            return Err(ObserveError::MissingReadResult { id });
        }
    }
    Ok(map)
}

fn collect_ready_reads_into(
    inst: &InstanceState<'_>,
    meta: &ObservePlanMeta<'_>,
    out: &mut SmallVec<[usize; 8]>,
) {
    for &read_idx in &inst.remaining_reads {
        if inst.is_read_awaiting(read_idx) {
            continue;
        }
        let Some(dep) = meta.read_deps.get(read_idx) else {
            continue;
        };
        let ready = if meta.use_bitmasks {
            (dep.dep_read_mask & !inst.resolved_reads_mask) == 0
                && (dep.dep_var_mask & !inst.done_vars_mask) == 0
        } else {
            dep.dep_reads.iter().all(|&idx| inst.is_read_resolved(idx))
                && dep.dep_vars.iter().all(|&idx| inst.is_var_done(idx))
        };
        if ready {
            out.push(read_idx);
        }
    }
}

fn refresh_ready_observe_vars(
    inst: &mut InstanceState<'_>,
    meta: &ObservePlanMeta<'_>,
    block: &BlockRef,
    max_slippage_bps: Bps,
) {
    let total_vars = inst.obs_recipe.vars.len();
    if total_vars == 0
        || inst
            .resolved_vars
            .len()
            .saturating_add(inst.var_failures.len())
            >= total_vars
    {
        return;
    }
    let unbound_bound_resource =
        inst.resource.header.spec.identity == IdentityKind::Bound && inst.bound_id.is_none();
    for (var_idx, (name, expr)) in inst.obs_recipe.vars.iter().enumerate() {
        if inst.is_var_done(var_idx) {
            continue;
        }
        let Some(dep) = meta.var_deps.get(var_idx) else {
            continue;
        };
        if unbound_bound_resource && dep.uses_self_id {
            inst.var_failures.insert(
                String::from(name.as_str()),
                UnavailableReason::MissingWitness,
            );
            inst.mark_var_done(var_idx);
            continue;
        }
        let deps_ready = if meta.use_bitmasks {
            (dep.dep_read_mask & !inst.resolved_reads_mask) == 0
                && (dep.dep_var_mask & !inst.done_vars_mask) == 0
        } else {
            dep.dep_reads.iter().all(|&idx| inst.is_read_resolved(idx))
                && dep.dep_vars.iter().all(|&idx| inst.is_var_done(idx))
        };
        if !deps_ready {
            continue;
        }
        let read_values = ReadMapRef::Map(&inst.resolved_reads);
        let scope = make_observe_scope(
            inst,
            block,
            max_slippage_bps,
            read_values,
            Some(&inst.resolved_vars),
        );
        match eval(expr, &scope) {
            Ok(val) => {
                inst.resolved_vars.insert(String::from(name.as_str()), val);
            }
            Err(err) => {
                let reason =
                    recipe_error_to_unavailable(&err, read_values, None, Some(&inst.var_failures));
                inst.var_failures
                    .insert(String::from(name.as_str()), reason);
            }
        }
        inst.mark_var_done(var_idx);
    }
}

fn unavailable_expr_dependency(
    expr: &TypedExpr,
    resolved: &BTreeMap<String, ReadEntry>,
    var_failures: &BTreeMap<String, UnavailableReason>,
) -> Option<UnavailableReason> {
    let mut code_pin = false;
    let mut best_read: Option<(&str, UnavailableReason)> = None;
    let mut best_var: Option<(&str, UnavailableReason)> = None;
    expr_all_nodes(expr, &mut |node| {
        match node {
            Node::Slot(Slot::Read(dep)) => {
                if let Some(entry) = resolved.get(dep.as_str())
                    && let Some(reason) = read_entry_unavailable_reason(entry)
                {
                    if reason == UnavailableReason::CodePin {
                        code_pin = true;
                        return false;
                    }
                    if best_read
                        .as_ref()
                        .is_none_or(|(cur, _)| dep.as_str() < *cur)
                    {
                        best_read = Some((dep.as_str(), reason));
                    }
                }
            }
            Node::Slot(Slot::Var(dep)) => {
                if let Some(reason) = var_failures.get(dep.as_str()) {
                    if *reason == UnavailableReason::CodePin {
                        code_pin = true;
                        return false;
                    }
                    if best_var.as_ref().is_none_or(|(cur, _)| dep.as_str() < *cur) {
                        best_var = Some((dep.as_str(), copy_unavailable_reason(reason)));
                    }
                }
            }
            _ => {}
        }
        true
    });
    if code_pin {
        return Some(UnavailableReason::CodePin);
    }
    best_read.or(best_var).map(|(_, reason)| reason)
}

fn extract_for_each_entries_cached(
    val: RecipeValue,
    eip55_cache: &mut FastHashMap<Address, String>,
) -> Vec<(String, RecipeValue)> {
    match val {
        RecipeValue::Map(entries) => entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        RecipeValue::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            if items.iter().all(|i| matches!(i, RecipeValue::Uint(_))) {
                let mut seen: FastHashSet<U256> =
                    FastHashSet::with_capacity_and_hasher(items.len(), FastBytesBuildHasher);
                for item in items {
                    if let RecipeValue::Uint(u) = item
                        && seen.insert(u)
                    {
                        out.push((u.to_string(), RecipeValue::Uint(u)));
                    }
                }
                return out;
            }
            if items.iter().all(|i| matches!(i, RecipeValue::Address(_))) {
                let mut seen: FastHashSet<Address> =
                    FastHashSet::with_capacity_and_hasher(items.len(), FastBytesBuildHasher);
                for item in items {
                    if let RecipeValue::Address(a) = item
                        && seen.insert(a)
                    {
                        let s = eip55_cache.entry(a).or_insert_with(|| a.to_checksum(None));
                        out.push((String::from(s.as_str()), RecipeValue::Address(a)));
                    }
                }
                return out;
            }
            let mut seen = HashSet::with_capacity(items.len());
            for (idx, item) in items.into_iter().enumerate() {
                let key = match &item {
                    RecipeValue::Uint(u) => u.to_string(),
                    RecipeValue::Address(a) => {
                        let s = eip55_cache.entry(*a).or_insert_with(|| a.to_checksum(None));
                        String::from(s.as_str())
                    }
                    RecipeValue::Text(s) => String::from(s.as_str()),
                    _ => idx.to_string(),
                };
                if seen.insert(String::from(key.as_str())) {
                    out.push((key, item));
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

fn expr_uses_each(expr: &TypedExpr) -> bool {
    !expr_all_nodes(expr, &mut |node| {
        !matches!(node, Node::Slot(Slot::EachKey | Slot::EachValue))
    })
}

fn build_for_each_dyn_plan(call: &ProviderCall) -> ForEachDynPlan<'_> {
    let target_proj = call.target.as_ref().and_then(match_for_each_target_proj);
    let call_mode = if expr_uses_each(&call.call) {
        ForEachCallMode::PerItem
    } else if expr_all_nodes(&call.call, &mut |node| match node {
        Node::Slot(slot) => matches!(
            slot,
            Slot::Account
                | Slot::Chain
                | Slot::Timestamp
                | Slot::Number
                | Slot::Contract(_)
                | Slot::Deployment(_)
        ),
        _ => true,
    }) {
        ForEachCallMode::AccountInvariant
    } else {
        ForEachCallMode::Invariant
    };
    let pin_uses_each = match &call.pin {
        ProviderPin::AttestedBy(e) => expr_uses_each(e),
        ProviderPin::ManifestExpr(e) | ProviderPin::CloneOfExpr(e) => expr_uses_each(e),
        ProviderPin::Manifest(_)
        | ProviderPin::CloneOf(_)
        | ProviderPin::B20
        | ProviderPin::Observed => false,
    };
    ForEachDynPlan {
        target_proj,
        call_mode,
        pin_invariant: !pin_uses_each,
    }
}

fn match_for_each_target_proj(expr: &TypedExpr) -> Option<ForEachTargetProj<'_>> {
    let inner = match &expr.node {
        Node::Coerce {
            coercion: recipe::Coercion::AssetToAddress,
            inner,
        } => inner.as_ref(),
        _ => expr,
    };
    match &inner.node {
        Node::Slot(Slot::EachValue) => Some(ForEachTargetProj::EachValue),
        Node::Field {
            base,
            position,
            name,
        } if matches!(base.node, Node::Slot(Slot::EachValue)) => {
            Some(ForEachTargetProj::EachValueField {
                position: *position,
                name: name.as_deref(),
            })
        }
        _ => None,
    }
}

fn extract_for_each_target(
    proj: ForEachTargetProj<'_>,
    val: &RecipeValue,
) -> Result<Address, UnavailableReason> {
    let leaf = match proj {
        ForEachTargetProj::EachValue => val,
        ForEachTargetProj::EachValueField { position, name } => {
            let RecipeValue::Tuple(fields) = val else {
                return Err(UnavailableReason::ViewCallReverted);
            };
            match fields.get(position) {
                Some((found, fv)) if name.is_none() || found.as_deref() == name => fv,
                _ => return Err(UnavailableReason::ViewCallReverted),
            }
        }
    };
    match leaf {
        RecipeValue::Address(addr) => Ok(*addr),
        RecipeValue::Asset(asset) => {
            asset_address(*asset).ok_or(UnavailableReason::ViewCallReverted)
        }
        _ => Err(UnavailableReason::ViewCallReverted),
    }
}

fn collect_abi_addresses(value: &AbiValue, out: &mut FastHashSet<Address>) {
    match value {
        AbiValue::Address(addr) => {
            out.insert(*addr);
        }
        AbiValue::Array(items) => items.iter().for_each(|v| collect_abi_addresses(v, out)),
        AbiValue::Tuple(fields) => fields
            .iter()
            .for_each(|(_, v)| collect_abi_addresses(v, out)),
        _ => {}
    }
}

fn collect_recipe_addresses(value: &RecipeValue, out: &mut FastHashSet<Address>) {
    match value {
        RecipeValue::Address(addr) => {
            out.insert(*addr);
        }
        RecipeValue::Asset(asset) => {
            if let Some(addr) = asset_address(*asset) {
                out.insert(addr);
            }
        }
        RecipeValue::List(items) => items.iter().for_each(|v| collect_recipe_addresses(v, out)),
        RecipeValue::Map(entries) => entries
            .values()
            .for_each(|v| collect_recipe_addresses(v, out)),
        RecipeValue::Tuple(fields) => fields
            .iter()
            .for_each(|(_, v)| collect_recipe_addresses(v, out)),
        _ => {}
    }
}

fn collect_attested_expr_addrs(
    expr: &TypedExpr,
    scope: &Scope<'_>,
    resolved_reads: &BTreeMap<String, ReadEntry>,
    out: &mut FastHashSet<Address>,
) -> bool {
    if let Node::Field {
        base,
        position,
        name,
    } = &expr.node
        && let Node::Slot(Slot::Read(read_name)) = &base.node
    {
        let Some(ReadEntry::Single(Observed::Known(AbiValue::Tuple(fields)))) =
            resolved_reads.get(read_name.as_str())
        else {
            return false;
        };
        return match fields.get(*position) {
            Some((found, fv)) if name.is_none() || found.as_deref() == name.as_deref() => {
                collect_abi_addresses(fv, out);
                true
            }
            _ => false,
        };
    }
    let Ok(val) = eval(expr, scope) else {
        return false;
    };
    collect_recipe_addresses(&val, out);
    true
}

#[inline]
fn code_read_id(chain: Chain, address: Address) -> ReadCallId {
    let mut w = CanonicalWriter::new("hpm.dev/v2/read-call");
    w.write_u64(chain.chain_id().0);
    w.write_u8(1).write_address(address);
    ReadCallId(w.finalize())
}

fn eval_discover_observed(
    expr: &TypedExpr,
    scope: &Scope<'_>,
    reads: ReadMapRef<'_>,
    var_failures: &BTreeMap<String, UnavailableReason>,
) -> Observed<Vec<U256>> {
    match eval(expr, scope) {
        Ok(RecipeValue::List(items)) => {
            let mut set = BTreeSet::new();
            for item in items {
                let RecipeValue::Uint(id) = item else {
                    return Observed::Unavailable(UnavailableReason::ViewCallReverted);
                };
                set.insert(id);
            }
            Observed::Known(set.into_iter().collect())
        }
        Ok(_) => Observed::Unavailable(UnavailableReason::ViewCallReverted),
        Err(err) => Observed::Unavailable(recipe_error_to_unavailable(
            &err,
            reads,
            None,
            Some(var_failures),
        )),
    }
}

fn eval_origin_assets_into(
    expr: &TypedExpr,
    scope: &Scope<'_>,
    out: &mut BTreeMap<Address, Vec<AssetId>>,
) {
    let Ok(RecipeValue::Map(entries)) = eval(expr, scope) else {
        return;
    };
    for (k, v) in entries {
        let origin = match k {
            MapKey::Address(addr) => addr,
            MapKey::Text(s) => match s.parse::<Address>() {
                Ok(addr) => addr,
                Err(_) => continue,
            },
            MapKey::Uint(_) => continue,
        };
        let RecipeValue::List(items) = v else {
            continue;
        };
        let mut assets = Vec::with_capacity(items.len());
        for item in items {
            match item {
                RecipeValue::Asset(a) => assets.push(a),
                RecipeValue::Address(addr) => assets.push(AssetId::erc20(scope.chain(), addr)),
                _ => {}
            }
        }
        out.insert(origin, assets);
    }
}

fn find_bound_collection(inst: &InstanceState<'_>) -> Option<(Address, u64)> {
    if let Some(create) = inst
        .resource
        .action(inst.desired.chain, &TransitionKey::Create)
        && let Some(binds) = &create.binds
    {
        let fb = inst
            .provider
            .namespaces
            .contract_by_id(&binds.collection_contract_id, inst.desired.chain)
            .and_then(|c| c.first_block)
            .unwrap_or(0);
        return Some((binds.emitter, fb));
    }
    for read in &inst.obs_recipe.reads {
        if let ProviderReadKind::OwnedIds {
            collection,
            first_block,
            ..
        } = &read.kind
        {
            return Some((*collection, *first_block));
        }
    }
    None
}

fn unavailable_read_dependency(
    call: &ProviderCall,
    resolved: &BTreeMap<String, ReadEntry>,
) -> Option<UnavailableReason> {
    let mut code_pin = false;
    let mut best: Option<(&str, UnavailableReason)> = None;
    provider_call_all_nodes(call, &mut |node| {
        if let Node::Slot(Slot::Read(dep)) = node
            && let Some(entry) = resolved.get(dep.as_str())
            && let Some(reason) = read_entry_unavailable_reason(entry)
        {
            if reason == UnavailableReason::CodePin {
                code_pin = true;
                return false;
            }
            if best.as_ref().is_none_or(|(cur, _)| dep.as_str() < *cur) {
                best = Some((dep.as_str(), reason));
            }
        }
        true
    });
    if code_pin {
        return Some(UnavailableReason::CodePin);
    }
    best.map(|(_, reason)| reason)
}

pub(crate) fn unavailable_provider_call_quote_dep(
    call: &ProviderCall,
    resolved: &BTreeMap<String, ReadEntry>,
) -> Option<UnavailableReason> {
    let mut code_pin = false;
    let mut best: Option<(&str, UnavailableReason)> = None;
    provider_call_all_nodes(call, &mut |node| {
        if let Node::Slot(Slot::Quote(dep)) = node
            && let Some(entry) = resolved.get(dep.as_str())
            && let Some(reason) = read_entry_unavailable_reason(entry)
        {
            if reason == UnavailableReason::CodePin {
                code_pin = true;
                return false;
            }
            if best.as_ref().is_none_or(|(cur, _)| dep.as_str() < *cur) {
                best = Some((dep.as_str(), reason));
            }
        }
        true
    });
    if code_pin {
        return Some(UnavailableReason::CodePin);
    }
    best.map(|(_, reason)| reason)
}

pub(crate) fn read_entry_unavailable_reason(entry: &ReadEntry) -> Option<UnavailableReason> {
    match entry {
        ReadEntry::Single(Observed::Known(_)) => None,
        ReadEntry::Single(Observed::Unavailable(r)) => Some(copy_unavailable_reason(r)),
        ReadEntry::Keyed(entries) => {
            let mut fallback = None;
            for obs in entries.values() {
                if let Observed::Unavailable(r) = obs {
                    if *r == UnavailableReason::CodePin {
                        return Some(UnavailableReason::CodePin);
                    }
                    if fallback.is_none() {
                        fallback = Some(copy_unavailable_reason(r));
                    }
                }
            }
            fallback
        }
    }
}

pub(crate) fn provider_call_all_nodes<'a, F: FnMut(&'a Node) -> bool>(
    call: &'a ProviderCall,
    pred: &mut F,
) -> bool {
    if !expr_all_nodes(&call.call, pred) {
        return false;
    }
    if let Some(target) = &call.target
        && !expr_all_nodes(target, pred)
    {
        return false;
    }
    match &call.pin {
        ProviderPin::AttestedBy(expr) => expr_all_nodes(expr, pred),
        ProviderPin::ManifestExpr(expr) | ProviderPin::CloneOfExpr(expr) => {
            expr_all_nodes(expr, pred)
        }
        ProviderPin::Manifest(_)
        | ProviderPin::CloneOf(_)
        | ProviderPin::B20
        | ProviderPin::Observed => true,
    }
}

pub(crate) fn expr_uses_plan_or_quote(expr: &TypedExpr) -> bool {
    !expr_all_nodes(expr, &mut |node| {
        !matches!(
            node,
            Node::Slot(Slot::Plan(_) | Slot::Quote(_) | Slot::Var(_))
        )
    })
}

pub(crate) fn expr_uses_plan_var(expr: &TypedExpr, target: recipe::PlanVar) -> bool {
    !expr_all_nodes(
        expr,
        &mut |node| !matches!(node, Node::Slot(Slot::Plan(v)) if *v == target),
    )
}

pub(crate) fn expr_all_nodes<'a, F: FnMut(&'a Node) -> bool>(
    expr: &'a TypedExpr,
    pred: &mut F,
) -> bool {
    let mut stack: SmallVec<[&'a TypedExpr; 16]> = SmallVec::new();
    stack.push(expr);
    while let Some(current) = stack.pop() {
        if !pred(&current.node) {
            return false;
        }
        match &current.node {
            Node::Literal(_) | Node::Slot(_) | Node::Local(_) => {}
            Node::Field { base, .. } | Node::Not(base) | Node::Coerce { inner: base, .. } => {
                stack.push(base);
            }
            Node::Index { base, key } => {
                stack.push(base);
                stack.push(key);
            }
            Node::Binary { lhs, rhs, .. } => {
                stack.push(lhs);
                stack.push(rhs);
            }
            Node::Conditional {
                condition,
                then,
                otherwise,
            } => {
                stack.push(condition);
                stack.push(then);
                stack.push(otherwise);
            }
            Node::List(items)
            | Node::Builtin { args: items, .. }
            | Node::Call { args: items, .. } => {
                for item in items {
                    stack.push(item);
                }
            }
            Node::Tuple(fields) => {
                for (_, val) in fields {
                    stack.push(val);
                }
            }
            Node::For(comp) => {
                stack.push(&comp.collection);
                if let Some(key) = &comp.key {
                    stack.push(key);
                }
                stack.push(&comp.value);
                if let Some(filter) = &comp.filter {
                    stack.push(filter);
                }
            }
        }
    }
    true
}

fn make_observe_scope<'a>(
    inst: &'a InstanceState<'a>,
    block: &'a BlockRef,
    max_slippage_bps: Bps,
    reads: ReadMapRef<'a>,
    vars: Option<&'a BTreeMap<String, RecipeValue>>,
) -> Scope<'a> {
    let mut scope = Scope::new(inst.holder, block, max_slippage_bps)
        .with_attrs(&inst.attrs)
        .with_reads_ref(reads)
        .with_contracts(&inst.contract_maps.contracts)
        .with_deployments(&inst.contract_maps.deployments);
    if let Some(id) = inst.bound_id {
        scope = scope.with_id(id);
    }
    if let Some(initial) = inst.desired.initial {
        scope = scope.with_initial(initial);
    }
    if let Some(v) = vars {
        scope = scope.with_vars(v);
    }
    scope
}

fn eval_remaining_observe_vars(
    inst: &mut InstanceState<'_>,
    block: &BlockRef,
    max_slippage_bps: Bps,
    reads_ref: ReadMapRef<'_>,
) {
    if inst
        .resolved_vars
        .len()
        .saturating_add(inst.var_failures.len())
        >= inst.obs_recipe.vars.len()
    {
        return;
    }
    for (var_idx, (name, expr)) in inst.obs_recipe.vars.iter().enumerate() {
        if inst.is_var_done(var_idx) {
            continue;
        }
        let scope = make_observe_scope(
            inst,
            block,
            max_slippage_bps,
            reads_ref,
            Some(&inst.resolved_vars),
        );
        match eval(expr, &scope) {
            Ok(val) => {
                inst.resolved_vars.insert(String::from(name.as_str()), val);
            }
            Err(err) => {
                let reason =
                    recipe_error_to_unavailable(&err, reads_ref, None, Some(&inst.var_failures));
                inst.var_failures
                    .insert(String::from(name.as_str()), reason);
            }
        }
        inst.mark_var_done(var_idx);
    }
}

fn finalize_one_resource(
    inst: &mut InstanceState<'_>,
    meta: &ObservePlanMeta<'_>,
    block: &BlockRef,
    max_slippage_bps: Bps,
) -> ResourceObservation {
    refresh_ready_observe_vars(inst, meta, block, max_slippage_bps);
    let mut read_map = std::mem::take(&mut inst.resolved_reads);
    if let Some(id) = inst.bound_id {
        read_map.insert(
            String::from(BOUND_ID_READ_KEY),
            ReadEntry::Single(Observed::Known(AbiValue::Uint(id, 256))),
        );
    }
    let read_values = ReadValues::from(read_map);
    let reads_ref = ReadMapRef::Values(&read_values);
    // Evaluate any observe vars whose dependencies only settled on the final read wave
    // (or in declaration order if any remained).
    eval_remaining_observe_vars(inst, block, max_slippage_bps, reads_ref);
    let scope = make_observe_scope(
        inst,
        block,
        max_slippage_bps,
        reads_ref,
        Some(&inst.resolved_vars),
    );
    let var_failures = &inst.var_failures;

    // Bound resource without a binding has present = Known(false) (design §5.1 step 1).
    let present =
        if inst.resource.header.spec.identity == IdentityKind::Bound && inst.bound_id.is_none() {
            Observed::Known(false)
        } else {
            eval_bool_observed(&inst.obs_recipe.present, &scope, reads_ref, var_failures)
        };

    let mut attrs = BTreeMap::new();
    for (attr_name_str, expr) in &inst.obs_recipe.state {
        let Ok(attr_name) = AttrName::new(attr_name_str.as_str()) else {
            continue;
        };
        let kind = inst
            .resource
            .header
            .spec
            .attrs
            .get(&attr_name)
            .map(|spec| &spec.kind);
        let obs_attr = eval_state_attr(expr, kind, &scope, reads_ref, var_failures);
        attrs.insert(attr_name, obs_attr);
    }

    let absorbs = inst
        .resource
        .absorbs
        .get(&inst.desired.chain)
        .map(|compiled| eval_absorbs_observed(compiled, &scope, reads_ref, var_failures));

    let discovered = inst
        .obs_recipe
        .discover
        .as_ref()
        .map(|disc| eval_discover_observed(&disc.ids, &scope, reads_ref, var_failures));

    let mut origin_assets: BTreeMap<Address, Vec<AssetId>> = BTreeMap::new();
    if meta.has_origin_assets {
        for ((act_chain, _), action) in &inst.resource.actions {
            if *act_chain != inst.desired.chain {
                continue;
            }
            for yd in &action.yields_discovered {
                if let Some(expr) = &yd.origin_assets {
                    eval_origin_assets_into(expr, &scope, &mut origin_assets);
                }
            }
        }
    }

    let mut valuation = Vec::new();
    if let Some(val_spec) = inst.resource.valuations.get(&inst.desired.chain) {
        for flow in &val_spec.holdings {
            if let (Ok(RecipeValue::Asset(asset)), Ok(RecipeValue::Uint(amount))) =
                (eval(&flow.asset, &scope), eval(&flow.amount, &scope))
            {
                valuation.push(Holding { asset, amount });
            }
        }
    }

    ResourceObservation {
        present,
        attrs,
        absorbs,
        origin_assets,
        discovered,
        valuation,
        estimates: Vec::new(),
        reads: read_values,
    }
}

fn eval_absorbs_observed(
    compiled: &CompiledAbsorbs,
    scope: &Scope<'_>,
    reads: ReadMapRef<'_>,
    var_failures: &BTreeMap<String, UnavailableReason>,
) -> Observed<AbsorbTarget> {
    match compiled {
        CompiledAbsorbs::Single(expr) => {
            eval_asset_observed(expr, scope, reads, var_failures).map(AbsorbTarget::Single)
        }
        CompiledAbsorbs::Pair(e0, e1) => match (
            eval_asset_observed(e0, scope, reads, var_failures),
            eval_asset_observed(e1, scope, reads, var_failures),
        ) {
            (Observed::Known(token0), Observed::Known(token1)) => {
                Observed::Known(AbsorbTarget::Pair { token0, token1 })
            }
            (Observed::Unavailable(UnavailableReason::CodePin), _)
            | (_, Observed::Unavailable(UnavailableReason::CodePin)) => {
                Observed::Unavailable(UnavailableReason::CodePin)
            }
            (Observed::Unavailable(r), _) | (_, Observed::Unavailable(r)) => {
                Observed::Unavailable(r)
            }
        },
    }
}

pub(crate) fn recipe_error_to_unavailable(
    err: &RecipeError,
    reads: ReadMapRef<'_>,
    quotes: Option<ReadMapRef<'_>>,
    var_failures: Option<&BTreeMap<String, UnavailableReason>>,
) -> UnavailableReason {
    match err {
        RecipeError::Unavailable { what } => {
            if let Some(name) = what.strip_prefix("read.")
                && let Some(entry) = reads.get(name)
                && let Some(reason) = read_entry_unavailable_reason(entry)
            {
                return reason;
            }
            if let Some(name) = what.strip_prefix("quote.")
                && let Some(entry) = quotes.and_then(|q| q.get(name))
                && let Some(reason) = read_entry_unavailable_reason(entry)
            {
                return reason;
            }
            UnavailableReason::ViewCallReverted
        }
        RecipeError::Unbound { name } => {
            if let Some(var_name) = name.strip_prefix("vars.")
                && let Some(reason) = var_failures.and_then(|f| f.get(var_name))
            {
                return copy_unavailable_reason(reason);
            }
            UnavailableReason::MissingWitness
        }
        _ => UnavailableReason::ViewCallReverted,
    }
}

fn eval_bool_observed(
    expr: &TypedExpr,
    scope: &Scope<'_>,
    reads: ReadMapRef<'_>,
    var_failures: &BTreeMap<String, UnavailableReason>,
) -> Observed<bool> {
    match eval(expr, scope) {
        Ok(RecipeValue::Bool(flag)) => Observed::Known(flag),
        Ok(_) => Observed::Unavailable(UnavailableReason::ViewCallReverted),
        Err(err) => Observed::Unavailable(recipe_error_to_unavailable(
            &err,
            reads,
            None,
            Some(var_failures),
        )),
    }
}

fn eval_asset_observed(
    expr: &TypedExpr,
    scope: &Scope<'_>,
    reads: ReadMapRef<'_>,
    var_failures: &BTreeMap<String, UnavailableReason>,
) -> Observed<AssetId> {
    match eval(expr, scope) {
        Ok(RecipeValue::Asset(asset)) => Observed::Known(asset),
        Ok(_) => Observed::Unavailable(UnavailableReason::ViewCallReverted),
        Err(err) => Observed::Unavailable(recipe_error_to_unavailable(
            &err,
            reads,
            None,
            Some(var_failures),
        )),
    }
}

fn eval_state_attr(
    expr: &TypedExpr,
    kind: Option<&AttrKind>,
    scope: &Scope<'_>,
    reads: ReadMapRef<'_>,
    var_failures: &BTreeMap<String, UnavailableReason>,
) -> Observed<ObservedAttr> {
    match eval(expr, scope) {
        Ok(val) => match (kind, val) {
            (Some(AttrKind::Quantity { .. }), RecipeValue::Uint(qty)) => {
                Observed::Known(ObservedAttr::Quantity(qty))
            }
            (Some(AttrKind::Exact), RecipeValue::Bool(flag)) => {
                Observed::Known(ObservedAttr::Exact(AttrValue::Flag(flag)))
            }
            (Some(AttrKind::Exact), RecipeValue::Text(text)) => {
                Observed::Known(ObservedAttr::Exact(AttrValue::Enum(text)))
            }
            (Some(AttrKind::Exact), RecipeValue::Address(addr)) => {
                Observed::Known(ObservedAttr::Exact(AttrValue::Address(addr)))
            }
            (Some(AttrKind::Exact), RecipeValue::Asset(asset)) => {
                Observed::Known(ObservedAttr::Exact(AttrValue::Asset(asset)))
            }
            (Some(AttrKind::Exact), RecipeValue::Uint(n)) => {
                Observed::Known(ObservedAttr::Exact(AttrValue::Quantity(n)))
            }
            (Some(AttrKind::Exact), RecipeValue::Tuple(fields)) => eval_exact_tuple_attr(&fields),
            _ => Observed::Unavailable(UnavailableReason::ViewCallReverted),
        },
        Err(err) => Observed::Unavailable(recipe_error_to_unavailable(
            &err,
            reads,
            None,
            Some(var_failures),
        )),
    }
}

fn eval_exact_tuple_attr(fields: &[(Option<String>, RecipeValue)]) -> Observed<ObservedAttr> {
    let find = |name: &str| {
        fields
            .iter()
            .find(|(n, _)| n.as_deref() == Some(name))
            .map(|(_, v)| v)
    };
    if let (Some(RecipeValue::Int(lo)), Some(RecipeValue::Int(hi))) = (find("lower"), find("upper"))
        && let (Ok(lower), Ok(upper)) = (i32::try_from(*lo), i32::try_from(*hi))
    {
        return Observed::Known(ObservedAttr::Exact(AttrValue::TickRange { lower, upper }));
    }
    if let (Some(t0_val), Some(t1_val), Some(RecipeValue::Int(ts))) =
        (find("token0"), find("token1"), find("tick_spacing"))
        && let Ok(tick_spacing) = i32::try_from(*ts)
    {
        let addr_of = |v: &RecipeValue| match v {
            RecipeValue::Address(a) => Some(*a),
            RecipeValue::Asset(a) => asset_address(*a),
            _ => None,
        };
        if let (Some(token0), Some(token1)) = (addr_of(t0_val), addr_of(t1_val)) {
            return Observed::Known(ObservedAttr::Exact(AttrValue::PoolKey {
                token0,
                token1,
                tick_spacing,
            }));
        }
    }
    Observed::Unavailable(UnavailableReason::ViewCallReverted)
}

// ============================================================================
// Standard ABI call encoders & decoders (zero-clone)
// ============================================================================

pub(crate) fn encode_addr_call(selector: [u8; 4], addr: Address) -> Bytes {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&selector);
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(addr.as_slice());
    Bytes::from(out)
}

pub(crate) fn encode_two_addr_call(selector: [u8; 4], a: Address, b: Address) -> Bytes {
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(&selector);
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(a.as_slice());
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(b.as_slice());
    Bytes::from(out)
}

pub(crate) fn encode_u256_call(selector: [u8; 4], value: U256) -> Bytes {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&selector);
    out.extend_from_slice(&value.to_be_bytes::<32>());
    Bytes::from(out)
}

pub(crate) fn encode_addr_u256_call(selector: [u8; 4], addr: Address, value: U256) -> Bytes {
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(&selector);
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(addr.as_slice());
    out.extend_from_slice(&value.to_be_bytes::<32>());
    Bytes::from(out)
}

#[inline]
fn eth_call_read_id(chain: Chain, target: Address, calldata: &[u8]) -> ReadCallId {
    let mut w = CanonicalWriter::new("hpm.dev/v2/read-call");
    w.write_u64(chain.chain_id().0);
    w.write_u8(0).write_address(target).write_bytes(calldata);
    ReadCallId(w.finalize())
}

#[inline]
fn encode_u256_call_array(selector: [u8; 4], value: U256) -> [u8; 36] {
    let mut out = [0_u8; 36];
    if let Some(dst) = out.get_mut(..4) {
        dst.copy_from_slice(&selector);
    }
    if let Some(dst) = out.get_mut(4..36) {
        dst.copy_from_slice(&value.to_be_bytes::<32>());
    }
    out
}

#[inline]
fn encode_addr_call_array(selector: [u8; 4], addr: Address) -> [u8; 36] {
    let mut out = [0_u8; 36];
    if let Some(dst) = out.get_mut(..4) {
        dst.copy_from_slice(&selector);
    }
    if let Some(dst) = out.get_mut(16..36) {
        dst.copy_from_slice(addr.as_slice());
    }
    out
}

#[inline]
fn encode_two_addr_call_array(selector: [u8; 4], a: Address, b: Address) -> [u8; 68] {
    let mut out = [0_u8; 68];
    if let Some(dst) = out.get_mut(..4) {
        dst.copy_from_slice(&selector);
    }
    if let Some(dst) = out.get_mut(16..36) {
        dst.copy_from_slice(a.as_slice());
    }
    if let Some(dst) = out.get_mut(48..68) {
        dst.copy_from_slice(b.as_slice());
    }
    out
}

fn copy_address_vec(src: &[Address]) -> Vec<Address> {
    let mut out = Vec::with_capacity(src.len());
    out.extend_from_slice(src);
    out
}

#[inline]
fn decode_usize_word(word: &[u8; 32]) -> Option<usize> {
    let (chunks, _) = word.as_chunks::<8>();
    let [a, b, c, d] = chunks else {
        return None;
    };
    let hi = u64::from_ne_bytes(*a) | u64::from_ne_bytes(*b) | u64::from_ne_bytes(*c);
    (hi == 0)
        .then(|| usize::try_from(u64::from_be_bytes(*d)).ok())
        .flatten()
}

#[inline]
fn decode_address_word(word: &[u8; 32]) -> Option<Address> {
    let hi = u64::from_ne_bytes(*word.first_chunk::<8>()?);
    let lo = u32::from_ne_bytes(*word.get(8..12)?.first_chunk::<4>()?);
    ((hi | u64::from(lo)) == 0).then(|| Address::from(*word.last_chunk::<20>().unwrap_or(&[0; 20])))
}

fn pad_address_topic(addr: Address) -> B256 {
    let mut word = [0u8; 32];
    if let Some(tail) = word.get_mut(12..32) {
        tail.copy_from_slice(addr.as_slice());
    }
    B256::from(word)
}

fn decode_u256_outcome(outcome: Option<&ReadOutcome>) -> Observed<U256> {
    match outcome {
        Some(ReadOutcome::Returned(bytes)) => {
            let raw = bytes.as_ref();
            raw.first_chunk::<32>().filter(|_| raw.len() == 32).map_or(
                Observed::Unavailable(UnavailableReason::ViewCallReverted),
                |w| Observed::Known(U256::from_be_bytes(*w)),
            )
        }
        Some(ReadOutcome::Reverted(_)) => {
            Observed::Unavailable(UnavailableReason::ViewCallReverted)
        }
        Some(ReadOutcome::Unavailable(r)) => Observed::Unavailable(copy_unavailable_reason(r)),
        None => Observed::Unavailable(UnavailableReason::MissingWitness),
    }
}

fn decode_address_outcome(outcome: Option<&ReadOutcome>) -> Observed<Address> {
    match outcome {
        Some(ReadOutcome::Returned(bytes)) => {
            let raw = bytes.as_ref();
            raw.first_chunk::<32>()
                .filter(|_| raw.len() == 32)
                .and_then(decode_address_word)
                .map_or(
                    Observed::Unavailable(UnavailableReason::ViewCallReverted),
                    Observed::Known,
                )
        }
        Some(ReadOutcome::Reverted(_)) => {
            Observed::Unavailable(UnavailableReason::ViewCallReverted)
        }
        Some(ReadOutcome::Unavailable(r)) => Observed::Unavailable(copy_unavailable_reason(r)),
        None => Observed::Unavailable(UnavailableReason::MissingWitness),
    }
}

fn decode_bool_outcome(outcome: Option<&ReadOutcome>) -> Observed<bool> {
    match outcome {
        Some(ReadOutcome::Returned(bytes)) => {
            let raw = bytes.as_ref();
            if raw.len() == 32
                && let Some(word) = raw.first_chunk::<32>()
                && let ([a, b, c, d], _) = word.as_chunks::<8>()
            {
                let hi = u64::from_ne_bytes(*a) | u64::from_ne_bytes(*b) | u64::from_ne_bytes(*c);
                let tail = u64::from_be_bytes(*d);
                if hi == 0 && tail <= 1 {
                    return Observed::Known(tail == 1);
                }
            }
            Observed::Unavailable(UnavailableReason::ViewCallReverted)
        }
        Some(ReadOutcome::Reverted(_)) => {
            Observed::Unavailable(UnavailableReason::ViewCallReverted)
        }
        Some(ReadOutcome::Unavailable(r)) => Observed::Unavailable(copy_unavailable_reason(r)),
        None => Observed::Unavailable(UnavailableReason::MissingWitness),
    }
}

// ============================================================================
// Allocation-disciplined copy helpers (zero `.clone()` calls)
// ============================================================================

pub(crate) const fn copy_unavailable_reason(reason: &UnavailableReason) -> UnavailableReason {
    match reason {
        UnavailableReason::ArchiveUnavailable => UnavailableReason::ArchiveUnavailable,
        UnavailableReason::ViewCallReverted => UnavailableReason::ViewCallReverted,
        UnavailableReason::MissingWitness => UnavailableReason::MissingWitness,
        UnavailableReason::CodePin => UnavailableReason::CodePin,
        _ => UnavailableReason::RpcTimeout,
    }
}

pub(crate) fn copy_code_identity(id: &CodeIdentity) -> CodeIdentity {
    match id {
        CodeIdentity::Manifest {
            id,
            codehash,
            proxy,
        } => CodeIdentity::Manifest {
            id: String::from(id.as_str()),
            codehash: *codehash,
            proxy: proxy
                .as_deref()
                .map(|ev| Box::new(copy_manifest_proxy_evidence(ev))),
        },
        CodeIdentity::Clone { implementation } => CodeIdentity::Clone {
            implementation: *implementation,
        },
        CodeIdentity::Attested { by } => CodeIdentity::Attested { by: *by },
        CodeIdentity::NativePrecompile { class, upgrade } => CodeIdentity::NativePrecompile {
            class: *class,
            upgrade: String::from(upgrade.as_str()),
        },
        CodeIdentity::Observed(hash) => CodeIdentity::Observed(*hash),
    }
}

pub(crate) fn copy_manifest_proxy_evidence(ev: &ManifestProxyEvidence) -> ManifestProxyEvidence {
    match ev {
        ManifestProxyEvidence::SingleImpl {
            implementation,
            implementation_codehash,
        } => ManifestProxyEvidence::SingleImpl {
            implementation: *implementation,
            implementation_codehash: *implementation_codehash,
        },
        ManifestProxyEvidence::Beacon {
            beacon,
            beacon_codehash,
            implementation,
            implementation_codehash,
        } => ManifestProxyEvidence::Beacon {
            beacon: *beacon,
            beacon_codehash: *beacon_codehash,
            implementation: *implementation,
            implementation_codehash: *implementation_codehash,
        },
        ManifestProxyEvidence::Diamond { facets } => {
            let mut copy = Vec::with_capacity(facets.len());
            copy.extend_from_slice(facets);
            ManifestProxyEvidence::Diamond { facets: copy }
        }
    }
}

pub(crate) fn copy_resource_address(addr: &ResourceAddress) -> ResourceAddress {
    ResourceAddress::clone(addr)
}

pub(crate) fn copy_type_ref(type_ref: &ResourceTypeRef) -> ResourceTypeRef {
    ResourceTypeRef {
        module_source: String::from(type_ref.module_source.as_str()),
        module_sha256: type_ref.module_sha256,
        resource: String::from(type_ref.resource.as_str()),
    }
}

pub(crate) fn copy_attr_name(name: &AttrName) -> AttrName {
    AttrName::clone(name)
}

pub(crate) fn copy_transition_key(key: &TransitionKey) -> TransitionKey {
    match key {
        TransitionKey::Create => TransitionKey::Create,
        TransitionKey::Increase => TransitionKey::Increase,
        TransitionKey::Decrease => TransitionKey::Decrease,
        TransitionKey::Update(attr) => TransitionKey::Update(copy_attr_name(attr)),
        TransitionKey::Harvest => TransitionKey::Harvest,
        TransitionKey::Destroy => TransitionKey::Destroy,
    }
}

pub(crate) fn primary_observed_quantity(
    resource: &CompiledResource,
    obs: &ResourceObservation,
) -> Option<U256> {
    for (attr_name, spec) in &resource.header.spec.attrs {
        if matches!(spec.kind, AttrKind::Quantity { .. })
            && let Some(Observed::Known(ObservedAttr::Quantity(v))) = obs.attrs.get(attr_name)
        {
            return Some(*v);
        }
    }
    None
}

/// Borrowed evaluation context for action/import recipe expressions.
pub(crate) struct ActionScopeCtx<'a> {
    pub holder: Address,
    pub block: &'a BlockRef,
    pub max_slippage_bps: Bps,
    pub desired: &'a DesiredResource,
    pub attrs: &'a BTreeMap<String, RecipeValue>,
    pub contracts: &'a BTreeMap<String, Address>,
    pub deployments: &'a BTreeMap<String, Address>,
    pub reads: ReadMapRef<'a>,
    pub quotes: Option<ReadMapRef<'a>>,
    pub vars: Option<&'a BTreeMap<String, RecipeValue>>,
    pub plan: PlanValues,
}

impl<'a> ActionScopeCtx<'a> {
    pub(crate) fn to_scope(&self) -> Scope<'a> {
        let mut scope = Scope::new(self.holder, self.block, self.max_slippage_bps)
            .with_attrs(self.attrs)
            .with_reads_ref(self.reads)
            .with_contracts(self.contracts)
            .with_deployments(self.deployments)
            .with_plan(self.plan);
        if let Some(ReadEntry::Single(Observed::Known(AbiValue::Uint(id, _)))) =
            self.reads.get(BOUND_ID_READ_KEY)
        {
            scope = scope.with_id(*id);
        }
        if let Some(initial) = self.desired.initial {
            scope = scope.with_initial(initial);
        }
        if let Some(q) = self.quotes {
            scope = scope.with_quotes_ref(q);
        }
        if let Some(v) = self.vars {
            scope = scope.with_vars(v);
        }
        scope
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;
    use hpm_execution_ir::model::{ChainObservation, ChainRulesProbe};

    use super::*;

    fn test_block(chain: Chain, number: u64, hash_byte: u8) -> BlockRef {
        BlockRef {
            chain,
            number,
            hash: B256::repeat_byte(hash_byte),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_750_000_000,
        }
    }

    fn linear_strongest_verified_code(
        obs: &ObservedState,
        verified_pins: &BTreeMap<VerifiedPinKey, CodeIdentity>,
        block: &BlockRef,
        address: Address,
    ) -> Option<CodeIdentity> {
        let mut best: Option<&CodeIdentity> = obs
            .chains
            .get(&block.chain)
            .filter(|co| co.block == *block)
            .and_then(|co| co.code.get(&address));
        for (key, id) in verified_pins {
            if key.chain == block.chain
                && key.number == block.number
                && key.hash == block.hash
                && key.address == address
                && best.is_none_or(|cur| code_identity_rank(id) > code_identity_rank(cur))
            {
                best = Some(id);
            }
        }
        best.map(copy_code_identity)
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "parity test populates all five PinRequirement variants across chains and blocks"
    )]
    fn strongest_verified_code_range_matches_linear_across_all_pin_variants() {
        let base_blk = test_block(Chain::Base, 100, 0xaa);
        let other_blk = test_block(Chain::Base, 101, 0xbb);
        let eth_blk = test_block(Chain::EthereumMainnet, 100, 0xaa);
        let addr_a = address!("0x1111111111111111111111111111111111111111");
        let addr_b = address!("0x2222222222222222222222222222222222222222");
        let addr_c = address!("0x3333333333333333333333333333333333333333");

        let mut verified_pins = BTreeMap::new();
        // Insert all 5 PinRequirement variants on addr_a at base_blk
        verified_pins.insert(
            VerifiedPinKey::new(&base_blk, addr_a, PinRequirement::Observed),
            CodeIdentity::Observed(B256::repeat_byte(0x01)),
        );
        verified_pins.insert(
            VerifiedPinKey::new(&base_blk, addr_a, PinRequirement::B20),
            CodeIdentity::NativePrecompile {
                class: PrecompileClass::B20,
                upgrade: String::from("b20"),
            },
        );
        verified_pins.insert(
            VerifiedPinKey::new(
                &base_blk,
                addr_a,
                PinRequirement::AttestedBy {
                    by: ReadCallId(B256::repeat_byte(0x02)),
                },
            ),
            CodeIdentity::Attested {
                by: ReadCallId(B256::repeat_byte(0x02)),
            },
        );
        verified_pins.insert(
            VerifiedPinKey::new(
                &base_blk,
                addr_a,
                PinRequirement::CloneOf {
                    impl_address: addr_c,
                    impl_id: String::from("impl"),
                },
            ),
            CodeIdentity::Clone {
                implementation: addr_c,
            },
        );
        verified_pins.insert(
            VerifiedPinKey::new(
                &base_blk,
                addr_a,
                PinRequirement::Manifest(String::from("pool_base")),
            ),
            CodeIdentity::Manifest {
                id: String::from("pool_base"),
                codehash: B256::repeat_byte(0x05),
                proxy: None,
            },
        );
        // Stronger pin on another block must not leak into base_blk.
        verified_pins.insert(
            VerifiedPinKey::new(
                &other_blk,
                addr_b,
                PinRequirement::Manifest(String::from("other")),
            ),
            CodeIdentity::Manifest {
                id: String::from("other"),
                codehash: B256::repeat_byte(0x09),
                proxy: None,
            },
        );
        verified_pins.insert(
            VerifiedPinKey::new(&base_blk, addr_b, PinRequirement::Observed),
            CodeIdentity::Observed(B256::repeat_byte(0x03)),
        );
        // Same address on a different chain must not collide.
        verified_pins.insert(
            VerifiedPinKey::new(
                &eth_blk,
                addr_b,
                PinRequirement::Manifest(String::from("eth")),
            ),
            CodeIdentity::Manifest {
                id: String::from("eth"),
                codehash: B256::repeat_byte(0x07),
                proxy: None,
            },
        );

        let mut obs_code = BTreeMap::new();
        obs_code.insert(
            addr_c,
            CodeIdentity::Manifest {
                id: String::from("obs_only"),
                codehash: B256::repeat_byte(0x08),
                proxy: None,
            },
        );
        let obs = ObservedState {
            chains: BTreeMap::from([(
                Chain::Base,
                ChainObservation {
                    block: base_blk,
                    base_fee_per_gas: 1,
                    priority_fee_per_gas: 1,
                    accounts: BTreeMap::new(),
                    balances: BTreeMap::new(),
                    allowances: BTreeMap::new(),
                    nft_approvals: BTreeMap::new(),
                    code: obs_code,
                    resources: BTreeMap::new(),
                    prices: BTreeMap::new(),
                    nft_custody: BTreeMap::new(),
                    outflows: BTreeMap::new(),
                    chain_rules: ChainRulesProbe::default(),
                },
            )]),
        };

        for blk in [&base_blk, &other_blk, &eth_blk] {
            for addr in [addr_a, addr_b, addr_c, Address::ZERO] {
                assert_eq!(
                    strongest_verified_code(&obs, &verified_pins, blk, addr),
                    linear_strongest_verified_code(&obs, &verified_pins, blk, addr),
                    "parity for chain={:?} num={} addr={addr}",
                    blk.chain,
                    blk.number
                );
            }
        }
    }

    #[test]
    fn direct_scalar_outcome_decoders_match_abi_decode_outputs() {
        let u256_shape = AbiShape::Tuple(vec![(None, AbiShape::Scalar(AbiScalar::Uint(256)))]);
        let addr_shape = AbiShape::Tuple(vec![(None, AbiShape::Scalar(AbiScalar::Address))]);
        let bool_shape = AbiShape::Tuple(vec![(None, AbiShape::Scalar(AbiScalar::Bool))]);

        let valid_u256 = Bytes::copy_from_slice(&U256::from(123_456_u64).to_be_bytes::<32>());
        let mut valid_addr = [0_u8; 32];
        if let Some(tail) = valid_addr.get_mut(12..32) {
            tail.copy_from_slice(address!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").as_slice());
        }
        let mut dirty_addr = valid_addr;
        if let Some(b) = dirty_addr.get_mut(0) {
            *b = 1;
        }
        let mut bool_true = [0_u8; 32];
        if let Some(b) = bool_true.get_mut(31) {
            *b = 1;
        }
        let mut bool_two = [0_u8; 32];
        if let Some(b) = bool_two.get_mut(31) {
            *b = 2;
        }
        let mut bool_dirty = bool_true;
        if let Some(b) = bool_dirty.get_mut(0) {
            *b = 1;
        }

        for payload in [
            valid_u256,
            Bytes::copy_from_slice(&valid_addr),
            Bytes::copy_from_slice(&dirty_addr),
            Bytes::copy_from_slice(&bool_true),
            Bytes::copy_from_slice(&bool_two),
            Bytes::copy_from_slice(&bool_dirty),
            Bytes::from_static(&[0_u8; 31]),
            Bytes::from_static(&[0_u8; 33]),
            Bytes::new(),
        ] {
            let outcome = ReadOutcome::Returned(Bytes::clone(&payload));
            let ref_u256 = match decode_outputs(payload.as_ref(), &u256_shape) {
                Ok(AbiValue::Uint(v, _)) => Observed::Known(v),
                _ => Observed::Unavailable(UnavailableReason::ViewCallReverted),
            };
            assert_eq!(decode_u256_outcome(Some(&outcome)), ref_u256);

            let ref_addr = match decode_outputs(payload.as_ref(), &addr_shape) {
                Ok(AbiValue::Address(a)) => Observed::Known(a),
                _ => Observed::Unavailable(UnavailableReason::ViewCallReverted),
            };
            assert_eq!(decode_address_outcome(Some(&outcome)), ref_addr);

            let ref_bool = match decode_outputs(payload.as_ref(), &bool_shape) {
                Ok(AbiValue::Bool(f)) => Observed::Known(f),
                _ => Observed::Unavailable(UnavailableReason::ViewCallReverted),
            };
            assert_eq!(decode_bool_outcome(Some(&outcome)), ref_bool);
        }
    }

    #[test]
    fn validate_and_dedup_results_hashed_matches_btree_on_missing_unexpected_and_conflict() {
        let id_a = ReadCallId(B256::repeat_byte(0x11));
        let id_b = ReadCallId(B256::repeat_byte(0x22));
        let id_c = ReadCallId(B256::repeat_byte(0x33));
        let id_extra = ReadCallId(B256::repeat_byte(0x44));

        let expected_btree: BTreeSet<ReadCallId> = [id_a, id_b, id_c].into_iter().collect();
        let mut expected_hash: FastHashSet<ReadCallId> =
            FastHashSet::with_hasher(FastBytesBuildHasher);
        expected_hash.extend([id_c, id_a, id_b]);

        // Deterministic minimum missing id parity.
        let partial = vec![ReadResult {
            id: id_c,
            outcome: ReadOutcome::Returned(Bytes::from_static(&[1])),
        }];
        let err_btree = validate_and_dedup_results(&expected_btree, partial.clone());
        let err_hash = validate_and_dedup_results_hashed(&expected_hash, partial);
        assert_eq!(
            err_btree.err(),
            Some(ObserveError::MissingReadResult { id: id_a })
        );
        assert_eq!(
            err_hash.err(),
            Some(ObserveError::MissingReadResult { id: id_a })
        );

        // Duplicate identical ok, conflicting rejected, unexpected rejected.
        let conflict = vec![
            ReadResult {
                id: id_a,
                outcome: ReadOutcome::Returned(Bytes::from_static(&[1])),
            },
            ReadResult {
                id: id_a,
                outcome: ReadOutcome::Returned(Bytes::from_static(&[2])),
            },
        ];
        assert_eq!(
            validate_and_dedup_results_hashed(&expected_hash, conflict).err(),
            Some(ObserveError::InconsistentReadResult { id: id_a })
        );

        let unexpected = vec![ReadResult {
            id: id_extra,
            outcome: ReadOutcome::Returned(Bytes::new()),
        }];
        assert_eq!(
            validate_and_dedup_results_hashed(&expected_hash, unexpected).err(),
            Some(ObserveError::UnexpectedReadResult { id: id_extra })
        );

        let complete = vec![
            ReadResult {
                id: id_b,
                outcome: ReadOutcome::Returned(Bytes::from_static(&[2])),
            },
            ReadResult {
                id: id_a,
                outcome: ReadOutcome::Returned(Bytes::from_static(&[1])),
            },
            ReadResult {
                id: id_a,
                outcome: ReadOutcome::Returned(Bytes::from_static(&[1])),
            },
            ReadResult {
                id: id_c,
                outcome: ReadOutcome::Reverted(Bytes::new()),
            },
        ];
        let got = validate_and_dedup_results_hashed(&expected_hash, complete.clone());
        let want = validate_and_dedup_results(&expected_btree, complete);
        assert!(got.is_ok() && want.is_ok());
        if let (Ok(g), Ok(w)) = (got, want) {
            assert_eq!(g.len(), w.len());
            for (k, v) in w {
                assert_eq!(g.get(&k), Some(&v));
            }
        }
    }

    #[test]
    fn abi_value_contains_address_matches_recipe_value_contains_address() {
        let target = address!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let other = address!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        let cases = [
            AbiValue::Address(target),
            AbiValue::Address(other),
            AbiValue::Uint(U256::from(42_u64), 256),
            AbiValue::Array(vec![AbiValue::Address(other), AbiValue::Address(target)]),
            AbiValue::Tuple(vec![
                (Some(String::from("a")), AbiValue::Bool(true)),
                (
                    Some(String::from("b")),
                    AbiValue::Tuple(vec![(
                        Some(String::from("nested")),
                        AbiValue::Address(target),
                    )]),
                ),
            ]),
            AbiValue::Tuple(vec![
                (Some(String::from("a")), AbiValue::Address(other)),
                (Some(String::from("b")), AbiValue::Text(String::from("x"))),
            ]),
        ];
        for abi in &cases {
            let recipe = RecipeValue::from_abi(abi);
            assert_eq!(
                abi_value_contains_address(abi, target),
                value_contains_address(&recipe, target)
            );
            assert_eq!(
                copy_observed_abi_value(&Observed::Known(copy_abi_value(abi))),
                Observed::Known(abi.clone())
            );
        }
    }

    #[test]
    fn decode_owned_ids_logs_outcome_sorts_and_dedups_matching_btreeset() {
        let raw_ids = [
            U256::from(42_u64),
            U256::from(7_u64),
            U256::from(42_u64),
            U256::from(1_u64),
            U256::from(999_u64),
            U256::from(7_u64),
        ];
        let encoded = alloy_dyn_abi::DynSolValue::Array(
            raw_ids
                .iter()
                .map(|&id| alloy_dyn_abi::DynSolValue::Uint(id, 256))
                .collect(),
        )
        .abi_encode();
        let outcome = ReadOutcome::Returned(Bytes::from(encoded));
        let expected: Vec<U256> = raw_ids
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(decode_owned_ids_logs_outcome(Some(&outcome)), Ok(expected));
        assert_eq!(
            decode_owned_ids_logs_outcome(Some(&ReadOutcome::Returned(Bytes::new()))),
            Ok(Vec::new())
        );
        assert_eq!(
            decode_owned_ids_logs_outcome(Some(&ReadOutcome::Reverted(Bytes::new()))),
            Err(UnavailableReason::ViewCallReverted)
        );
        assert_eq!(
            decode_owned_ids_logs_outcome(None),
            Err(UnavailableReason::MissingWitness)
        );
    }

    #[test]
    fn for_each_cache_key_supports_uint_and_address_and_rejects_other_variants() {
        let u = U256::from(123_u64);
        let a = address!("0x1234567890abcdef1234567890abcdef12345678");
        assert_eq!(
            for_each_cache_key(&RecipeValue::Uint(u)),
            Some(ForEachCacheKey::Uint(u))
        );
        assert_eq!(
            for_each_cache_key(&RecipeValue::Address(a)),
            Some(ForEachCacheKey::Address(a))
        );
        assert_eq!(for_each_cache_key(&RecipeValue::Bool(true)), None);
        assert_eq!(
            for_each_cache_key(&RecipeValue::Text(String::from("x"))),
            None
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end multi-position owned_ids and Address for_each observation session test"
    )]
    fn owned_ids_multi_position_and_foreach_address_caches_match_exact_owners() {
        let holder_a = address!("0x1111111111111111111111111111111111111111");
        let other = address!("0x3333333333333333333333333333333333333333");
        let collection = address!("0x4857DB576eE0e45F10525eC59527BfD10beeC60b");
        let usdc = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
        let synthetic_runtime: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0xf3];
        let synthetic_hash = format!("{:#x}", keccak256(synthetic_runtime));

        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .map_or_default(std::path::Path::to_path_buf);
        let contracts_dir = root.join("contracts");
        let manifest_text = std::fs::read_to_string(contracts_dir.join("manifest.toml"));
        assert!(manifest_text.is_ok());
        let Ok(manifest_text) = manifest_text else {
            return;
        };
        let manifest_parsed = hpm_registry::ManifestFile::from_toml_str(&manifest_text);
        assert!(manifest_parsed.is_ok());
        let Ok(mut manifest) = manifest_parsed else {
            return;
        };
        manifest.contracts.retain(|c| c.id == "aero_cl_nfpm_base");
        if let Some(entry) = manifest.contracts.first_mut() {
            entry.codehash.clone_from(&synthetic_hash);
        }
        let reg = hpm_registry::ContractRegistry::from_manifest(&contracts_dir, &manifest);
        assert!(reg.is_ok());
        let Ok(reg) = reg else {
            return;
        };

        let provider_hcl = format!(
            r#"
protocol "test_nft" {{
  display_name            = "Test NFT"
  version                 = "1.0.0"
  archetype               = "ve_dex"
  chains                  = ["base"]
  yield_kinds             = ["swap_fees"]
  requires_fungible_input = false
}}

contract "nfpm" {{
  chain         = "base"
  address       = "{}"
  registry_ref  = "aero_cl_nfpm_base"
  verified_hash = "{synthetic_hash}"
}}

resource "slot" {{
  identity = "bound"
  id_type  = "uint256"
  chains   = ["base"]
  absorbs  = self.token
  schema {{
    token  = {{ type = "asset", role = "identity" }}
    active = {{ type = "flag", role = "identity" }}
  }}
  observe {{
    read "wallet_ids" {{
      owned_ids = contract.nfpm
    }}
    read "cand_owner" {{
      for_each = read.wallet_ids
      call     = nfpm::ownerOf(each.value)
    }}
    read "owner_balances" {{
      for_each = [for _, owner in read.cand_owner : owner]
      call     = nfpm::balanceOf(each.value)
    }}
    discover {{
      ids = [for k, _ in read.cand_owner : uint(k)]
    }}
    present = false
    state {{
      active = self.active
    }}
  }}
}}
"#,
            collection.to_checksum(None),
        );

        let pin = format!(
            "sha256:{}",
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
                provider_hcl.as_bytes()
            ))
        );
        let strategy_hcl = format!(
            r#"
workspace "multi_pos_owned_ids" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder_a
}}
account "holder_a" {{
  kind    = "eoa"
  address = "{}"
}}
module "test_nft" {{
  source  = "protocols/test_nft/provider.hcl"
  version = "1.0.0"
  sha256  = "{pin}"
}}
asset "usdc" {{
  chain    = "base"
  address  = "{}"
  decimals = 6
  symbol   = "USDC"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["test_nft"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}}
position "p1" {{
  type   = test_nft.slot
  chain  = "base"
  token  = asset.usdc
  active = true
}}
position "p2" {{
  type   = test_nft.slot
  chain  = "base"
  token  = asset.usdc
  active = false
}}
position "p3" {{
  type   = test_nft.slot
  chain  = "base"
  token  = asset.usdc
  active = true
}}
position "p4" {{
  type   = test_nft.slot
  chain  = "base"
  token  = asset.usdc
  active = false
}}
"#,
            holder_a.to_checksum(None),
            usdc.to_checksum(None),
        );

        let mut modules = BTreeMap::new();
        modules.insert(
            String::from("protocols/test_nft/provider.hcl"),
            provider_hcl,
        );
        let file = hpm_domain::SourceFile::new(hpm_domain::FileId(0), "test.hcl", strategy_hcl);
        assert!(file.is_ok());
        let Ok(file) = file else {
            return;
        };
        let opts = crate::CompileOptions {
            mode: crate::CompileMode::Check,
            module_resolution: crate::ModuleResolutionPolicy::RegistryOnly,
            modules,
            ..crate::CompileOptions::default()
        };
        let compiled = crate::compile_any(&file, Some(&reg), &opts);
        assert!(
            !compiled.diagnostics.has_errors(),
            "unexpected compile diagnostics: {:?}",
            compiled.diagnostics.diagnostics
        );
        let Some(crate::CompiledFile::V2(strategy)) = compiled.file else {
            return;
        };

        let mut blocks = BTreeMap::new();
        blocks.insert(Chain::Base, test_block(Chain::Base, 100, 0xaa));
        let state = StateSnapshot::default();
        let sess_res = ObservationSession::new(&strategy, &state, &blocks);
        assert!(sess_res.is_ok());
        let Ok(mut sess) = sess_res else {
            return;
        };

        // Historical transfers include unsorted duplicates, owned (1, 4), transferred-out (2),
        // and burned/reverted (3).
        let cands = Bytes::from(
            alloy_dyn_abi::DynSolValue::Array(vec![
                alloy_dyn_abi::DynSolValue::Uint(U256::from(4_u64), 256),
                alloy_dyn_abi::DynSolValue::Uint(U256::from(1_u64), 256),
                alloy_dyn_abi::DynSolValue::Uint(U256::from(2_u64), 256),
                alloy_dyn_abi::DynSolValue::Uint(U256::from(4_u64), 256),
                alloy_dyn_abi::DynSolValue::Uint(U256::from(3_u64), 256),
            ])
            .abi_encode(),
        );
        let enc_addr =
            |a: Address| Bytes::from(alloy_dyn_abi::DynSolValue::Address(a).abi_encode());
        let zero_u256 = Bytes::from(alloy_dyn_abi::DynSolValue::Uint(U256::ZERO, 256).abi_encode());

        let mut owner_of_rpc_calls = 0usize;
        let mut balance_of_rpc_calls = 0usize;
        while let Some(batch) = sess.next_batch() {
            let mut results = Vec::with_capacity(batch.calls.len());
            for call in &batch.calls {
                let outcome = match &call.kind {
                    ReadKind::Code { address } if *address == collection => {
                        ReadOutcome::Returned(Bytes::from_static(synthetic_runtime))
                    }
                    ReadKind::Code { .. } => ReadOutcome::Returned(Bytes::new()),
                    ReadKind::Logs { .. } => ReadOutcome::Returned(cands.clone()),
                    ReadKind::EthCall { target, calldata }
                        if *target == collection
                            && calldata.starts_with(&ERC721_OWNER_OF_SELECTOR) =>
                    {
                        owner_of_rpc_calls = owner_of_rpc_calls.saturating_add(1);
                        let id = calldata
                            .get(4..36)
                            .and_then(|s| <[u8; 32]>::try_from(s).ok())
                            .map_or(0_u64, |w| U256::from_be_bytes(w).to::<u64>());
                        match id {
                            1 | 4 => ReadOutcome::Returned(enc_addr(holder_a)),
                            2 => ReadOutcome::Returned(enc_addr(other)),
                            _ => ReadOutcome::Reverted(Bytes::new()),
                        }
                    }
                    ReadKind::EthCall { target, calldata }
                        if *target == collection
                            && calldata.starts_with(&ERC20_BALANCE_OF_SELECTOR) =>
                    {
                        balance_of_rpc_calls = balance_of_rpc_calls.saturating_add(1);
                        ReadOutcome::Returned(zero_u256.clone())
                    }
                    ReadKind::NativeBalance { .. } | ReadKind::EthCall { .. } => {
                        ReadOutcome::Returned(zero_u256.clone())
                    }
                    _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
                };
                results.push(ReadResult {
                    id: call.id,
                    outcome,
                });
            }
            assert!(sess.ingest(results).is_ok());
        }

        // Only 4 distinct token ids (1, 2, 3, 4) and 1 balanceOf(holder_a) across all 4 positions.
        assert_eq!(owner_of_rpc_calls, 4);
        assert_eq!(balance_of_rpc_calls, 1);
        assert_eq!(sess.owned_ids_verify_plans.len(), 1);
        assert_eq!(sess.owned_ids_verified_cache.len(), 1);
        assert!(
            sess.for_each_scalar_calls
                .keys()
                .any(|&(_, _, k)| k == ForEachCacheKey::Uint(U256::from(1_u64)))
        );
        assert!(
            sess.for_each_scalar_calls
                .keys()
                .any(|&(_, _, k)| k == ForEachCacheKey::Address(holder_a))
        );

        let parts = sess.finish();
        assert!(parts.is_ok());
        let Ok(parts) = parts else {
            return;
        };
        let expected = Some(Observed::Known(vec![U256::from(1_u64), U256::from(4_u64)]));
        for name in ["p1", "p2", "p3", "p4"] {
            let discovered = ResourceAddress::new(name, None)
                .ok()
                .and_then(|addr| parts.resources.get(&addr))
                .and_then(|r| r.discovered.as_ref())
                .cloned();
            assert_eq!(discovered, expected, "position {name} discovered mismatch");
        }
    }

    #[test]
    fn stack_eth_call_read_id_and_direct_log_decoders_match_canonical_reference() {
        let target = address!("0x1234567890abcdef1234567890abcdef12345678");
        let a = address!("0x1111111111111111111111111111111111111111");
        let b = address!("0x2222222222222222222222222222222222222222");
        let val = U256::from(0xdead_beef_u64);

        for chain in [
            Chain::EthereumMainnet,
            Chain::Base,
            Chain::ArbitrumOne,
            Chain::Optimism,
        ] {
            let u_arr = encode_u256_call_array(ERC721_OWNER_OF_SELECTOR, val);
            let u_kind = ReadKind::EthCall {
                target,
                calldata: encode_u256_call(ERC721_OWNER_OF_SELECTOR, val),
            };
            assert_eq!(
                eth_call_read_id(chain, target, &u_arr),
                ReadCallId::of(chain, &u_kind)
            );
            let a_arr = encode_addr_call_array(ERC20_BALANCE_OF_SELECTOR, a);
            let a_kind = ReadKind::EthCall {
                target,
                calldata: encode_addr_call(ERC20_BALANCE_OF_SELECTOR, a),
            };
            assert_eq!(
                eth_call_read_id(chain, target, &a_arr),
                ReadCallId::of(chain, &a_kind)
            );
            let two_arr = encode_two_addr_call_array(ERC721_IS_APPROVED_FOR_ALL_SELECTOR, a, b);
            let two_kind = ReadKind::EthCall {
                target,
                calldata: encode_two_addr_call(ERC721_IS_APPROVED_FOR_ALL_SELECTOR, a, b),
            };
            assert_eq!(
                eth_call_read_id(chain, target, &two_arr),
                ReadCallId::of(chain, &two_kind)
            );
        }

        // Direct custody address[] decoder matches canonical strictness (empty, valid, dirty pad, bad len).
        assert_eq!(
            decode_custody_logs_outcome(Some(&ReadOutcome::Returned(Bytes::new()))),
            Ok(Vec::new())
        );
        let valid_ops = Bytes::from(
            alloy_dyn_abi::DynSolValue::Array(vec![
                alloy_dyn_abi::DynSolValue::Address(a),
                alloy_dyn_abi::DynSolValue::Address(b),
            ])
            .abi_encode(),
        );
        assert_eq!(
            decode_custody_logs_outcome(Some(&ReadOutcome::Returned(valid_ops.clone()))),
            Ok(vec![a, b])
        );
        let mut dirty_addr = valid_ops.to_vec();
        if let Some(slot) = dirty_addr.get_mut(64) {
            *slot = 0x01;
        }
        assert_eq!(
            decode_custody_logs_outcome(Some(&ReadOutcome::Returned(Bytes::from(dirty_addr)))),
            Err(UnavailableReason::ViewCallReverted)
        );
        let mut trailing = valid_ops.to_vec();
        trailing.push(0);
        assert_eq!(
            decode_custody_logs_outcome(Some(&ReadOutcome::Returned(Bytes::from(trailing)))),
            Err(UnavailableReason::ViewCallReverted)
        );
        let mut bad_offset = valid_ops.to_vec();
        if let Some(slot) = bad_offset.get_mut(31) {
            *slot = 64;
        }
        assert_eq!(
            decode_custody_logs_outcome(Some(&ReadOutcome::Returned(Bytes::from(bad_offset)))),
            Err(UnavailableReason::ViewCallReverted)
        );
        assert_eq!(
            decode_custody_logs_outcome(Some(&ReadOutcome::Reverted(Bytes::new()))),
            Err(UnavailableReason::ViewCallReverted)
        );
        assert_eq!(
            decode_custody_logs_outcome(None),
            Err(UnavailableReason::MissingWitness)
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies CustodyOpsGroup deduplication across shared and distinct operator groups"
    )]
    fn custody_ops_groups_deduplicate_shared_prior_operators_and_isolate_distinct_scans() {
        let holder = address!("0x1111111111111111111111111111111111111111");
        let op_a = address!("0x2222222222222222222222222222222222222222");
        let op_b = address!("0x3333333333333333333333333333333333333333");
        let op_c = address!("0x4444444444444444444444444444444444444444");
        let collection = address!("0x4857DB576eE0e45F10525eC59527BfD10beeC60b");
        let usdc = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
        let synthetic_runtime: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0xf3];
        let synthetic_hash = format!("{:#x}", keccak256(synthetic_runtime));

        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .map_or_default(std::path::Path::to_path_buf);
        let contracts_dir = root.join("contracts");
        let Ok(manifest_text) = std::fs::read_to_string(contracts_dir.join("manifest.toml")) else {
            return;
        };
        let Ok(mut manifest) = hpm_registry::ManifestFile::from_toml_str(&manifest_text) else {
            return;
        };
        manifest.contracts.retain(|c| c.id == "aero_cl_nfpm_base");
        if let Some(entry) = manifest.contracts.first_mut() {
            entry.codehash.clone_from(&synthetic_hash);
        }
        let Ok(reg) = hpm_registry::ContractRegistry::from_manifest(&contracts_dir, &manifest)
        else {
            return;
        };

        let provider_hcl = format!(
            r#"
protocol "test_nft" {{
  display_name            = "Test NFT"
  version                 = "1.0.0"
  archetype               = "ve_dex"
  chains                  = ["base"]
  yield_kinds             = ["swap_fees"]
  requires_fungible_input = false
}}
contract "nfpm" {{
  chain         = "base"
  address       = "{}"
  registry_ref  = "aero_cl_nfpm_base"
  verified_hash = "{synthetic_hash}"
}}
resource "slot" {{
  identity = "bound"
  id_type  = "uint256"
  chains   = ["base"]
  absorbs  = self.token
  schema {{
    token  = {{ type = "asset", role = "identity" }}
    active = {{ type = "flag", role = "identity" }}
  }}
  observe {{
    read "owner" {{
      call = nfpm::ownerOf(self.id)
    }}
    present = read.owner == self.account
    state {{
      active = self.active
    }}
  }}
}}
"#,
            collection.to_checksum(None)
        );
        let pin = format!(
            "sha256:{}",
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
                provider_hcl.as_bytes()
            ))
        );
        let strategy_hcl = format!(
            r#"
workspace "custody_group_test" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder_a
}}
account "holder_a" {{
  kind    = "eoa"
  address = "{}"
}}
module "test_nft" {{
  source  = "protocols/test_nft/provider.hcl"
  version = "1.0.0"
  sha256  = "{pin}"
}}
asset "usdc" {{
  chain    = "base"
  address  = "{}"
  decimals = 6
  symbol   = "USDC"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["test_nft"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}}
position "p1" {{
  type   = test_nft.slot
  chain  = "base"
  token  = asset.usdc
  active = true
}}
position "p2" {{
  type   = test_nft.slot
  chain  = "base"
  token  = asset.usdc
  active = true
}}
position "p3" {{
  type   = test_nft.slot
  chain  = "base"
  token  = asset.usdc
  active = true
}}
"#,
            holder.to_checksum(None),
            usdc.to_checksum(None),
        );
        let mut modules = BTreeMap::new();
        modules.insert(
            String::from("protocols/test_nft/provider.hcl"),
            provider_hcl,
        );
        let Ok(file) = hpm_domain::SourceFile::new(hpm_domain::FileId(0), "test.hcl", strategy_hcl)
        else {
            return;
        };
        let opts = crate::CompileOptions {
            mode: crate::CompileMode::Check,
            module_resolution: crate::ModuleResolutionPolicy::RegistryOnly,
            modules,
            ..crate::CompileOptions::default()
        };
        let compiled = crate::compile_any(&file, Some(&reg), &opts);
        assert!(
            !compiled.diagnostics.has_errors(),
            "fe_att test diagnostics: {:?}",
            compiled.diagnostics
        );
        let Some(crate::CompiledFile::V2(strategy)) = compiled.file else {
            return;
        };

        // p1 & p2 share the same scan block and canonicalized prior operators (unsorted/duplicated);
        // p3 scans from a different block so it forms a distinct CustodyOpsGroup.
        let mut state = StateSnapshot::default();
        let type_ref = ResourceTypeRef {
            module_source: String::from("protocols/test_nft/provider.hcl"),
            resource: String::from("slot"),
            module_sha256: B256::ZERO,
        };
        for (name, id, scanned_to, prior) in [
            ("p1", 1_u64, 50_u64, vec![op_b, op_a, op_b]),
            ("p2", 2_u64, 50_u64, vec![op_a, op_b]),
            ("p3", 3_u64, 80_u64, vec![op_c]),
        ] {
            let Ok(ra) = ResourceAddress::new(name, None) else {
                return;
            };
            state.bindings.insert(
                ra.clone(),
                hpm_execution_ir::model::BindingRecord {
                    schema_version: 1,
                    workspace: String::from("custody_group_test"),
                    address: ra,
                    type_ref: type_ref.clone(),
                    chain: Chain::Base,
                    holder,
                    identity: BindingIdentity::Bound { id: U256::from(id) },
                    management: hpm_execution_ir::model::Management::Managed,
                    origin: hpm_execution_ir::model::BindingOrigin::Imported { block: scanned_to },
                    basis: None,
                    last_intent: None,
                    finality: hpm_execution_ir::model::Finality::Settled {
                        block: scanned_to,
                        block_hash: B256::repeat_byte(0xbb),
                    },
                    updated_at_block: scanned_to,
                    operators: Some(OperatorScan {
                        collection,
                        scanned_to_block: scanned_to,
                        approved: prior,
                    }),
                },
            );
        }

        let mut blocks = BTreeMap::new();
        blocks.insert(Chain::Base, test_block(Chain::Base, 100, 0xaa));
        let Ok(mut sess) = ObservationSession::new(&strategy, &state, &blocks) else {
            return;
        };

        let enc_addr =
            |a: Address| Bytes::from(alloy_dyn_abi::DynSolValue::Address(a).abi_encode());
        let enc_bool =
            |flag: bool| Bytes::from(alloy_dyn_abi::DynSolValue::Bool(flag).abi_encode());
        let zero_u256 = Bytes::from(alloy_dyn_abi::DynSolValue::Uint(U256::ZERO, 256).abi_encode());
        let logs_51 = Bytes::from(
            alloy_dyn_abi::DynSolValue::Array(vec![alloy_dyn_abi::DynSolValue::Address(op_c)])
                .abi_encode(),
        );

        let mut logs_calls = 0_usize;
        let mut is_approved_calls = 0_usize;
        while let Some(batch) = sess.next_batch() {
            let mut results = Vec::with_capacity(batch.calls.len());
            for call in &batch.calls {
                let outcome = match &call.kind {
                    ReadKind::Code { address } if *address == collection => {
                        ReadOutcome::Returned(Bytes::from_static(synthetic_runtime))
                    }
                    ReadKind::Logs { from_block, .. } => {
                        logs_calls = logs_calls.saturating_add(1);
                        if *from_block == 51 {
                            ReadOutcome::Returned(logs_51.clone())
                        } else {
                            ReadOutcome::Returned(Bytes::new())
                        }
                    }
                    ReadKind::EthCall { calldata, .. }
                        if calldata.starts_with(&ERC721_OWNER_OF_SELECTOR) =>
                    {
                        ReadOutcome::Returned(enc_addr(holder))
                    }
                    ReadKind::EthCall { calldata, .. }
                        if calldata.starts_with(&ERC721_GET_APPROVED_SELECTOR) =>
                    {
                        ReadOutcome::Returned(enc_addr(Address::ZERO))
                    }
                    ReadKind::EthCall { calldata, .. }
                        if calldata.starts_with(&ERC721_IS_APPROVED_FOR_ALL_SELECTOR) =>
                    {
                        is_approved_calls = is_approved_calls.saturating_add(1);
                        let op = calldata
                            .get(48..68)
                            .map_or(Address::ZERO, Address::from_slice);
                        ReadOutcome::Returned(enc_bool(op == op_a || op == op_c))
                    }
                    _ => ReadOutcome::Returned(zero_u256.clone()),
                };
                results.push(ReadResult {
                    id: call.id,
                    outcome,
                });
            }
            assert!(sess.ingest(results).is_ok());
        }

        // p1 & p2 collapsed into 1 CustodyOpsGroup; p3 is group 2 -> exactly 2 groups, 2 log scans,
        // and 3 distinct isApprovedForAll calls (op_a, op_b, op_c).
        assert_eq!(sess.custody_op_groups.len(), 2);
        assert_eq!(logs_calls, 2);
        assert_eq!(is_approved_calls, 3);
        let Ok(parts) = sess.finish() else {
            return;
        };
        assert_eq!(
            parts
                .nft_custody
                .get(&(Chain::Base, collection, U256::from(1_u64)))
                .map(|c| &c.operators),
            Some(&Observed::Known(vec![op_a, op_c]))
        );
        assert_eq!(
            parts
                .nft_custody
                .get(&(Chain::Base, collection, U256::from(2_u64)))
                .map(|c| &c.operators),
            Some(&Observed::Known(vec![op_a, op_c]))
        );
        assert_eq!(
            parts
                .nft_custody
                .get(&(Chain::Base, collection, U256::from(3_u64)))
                .map(|c| &c.operators),
            Some(&Observed::Known(vec![op_c]))
        );
    }

    fn make_eip1167_clone(impl_addr: Address) -> Bytes {
        let mut code = Vec::with_capacity(45);
        code.extend_from_slice(&[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73]);
        code.extend_from_slice(impl_addr.as_slice());
        code.extend_from_slice(&[
            0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b,
            0xf3,
        ]);
        Bytes::from(code)
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies EIP-1167 clone_of impl cache reuse, tampered clone rejection, and failed-clone code isolation"
    )]
    fn clone_impl_cache_verifies_once_rejects_tampered_and_isolates_failed_impl_recording() {
        let holder = address!("0x1111111111111111111111111111111111111111");
        let usdc = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
        let tok_a = address!("0x2222222222222222222222222222222222222222");
        let tok_b = address!("0x3333333333333333333333333333333333333333");
        let tok_bad = address!("0x4444444444444444444444444444444444444444");
        let clone_a = address!("0xa000000000000000000000000000000000000001");
        let clone_b = address!("0xa000000000000000000000000000000000000002");
        let clone_bad = address!("0xa000000000000000000000000000000000000003");
        let synthetic_runtime: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0xf3];
        let synthetic_hash = format!("{:#x}", keccak256(synthetic_runtime));

        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .map_or_default(std::path::Path::to_path_buf);
        let contracts_dir = root.join("contracts");
        let Ok(manifest_text) = std::fs::read_to_string(contracts_dir.join("manifest.toml")) else {
            return;
        };
        let Ok(mut manifest) = hpm_registry::ManifestFile::from_toml_str(&manifest_text) else {
            return;
        };
        manifest
            .contracts
            .retain(|c| c.id == "aero_cl_factory_base" || c.id == "aero_cl_pool_impl_base");
        let mut factory_addr = Address::ZERO;
        let mut pool_impl_addr = Address::ZERO;
        for entry in &mut manifest.contracts {
            entry.codehash.clone_from(&synthetic_hash);
            if let Ok(addr) = entry.address.parse::<Address>() {
                if entry.id == "aero_cl_factory_base" {
                    factory_addr = addr;
                } else if entry.id == "aero_cl_pool_impl_base" {
                    pool_impl_addr = addr;
                }
            }
        }
        let Ok(reg) = hpm_registry::ContractRegistry::from_manifest(&contracts_dir, &manifest)
        else {
            return;
        };

        let provider_hcl = format!(
            r#"
protocol "test_clones" {{
  display_name            = "Test Clones"
  version                 = "1.0.0"
  archetype               = "ve_dex"
  chains                  = ["base"]
  yield_kinds             = ["swap_fees"]
  requires_fungible_input = false
}}
contract "factory" {{
  chain         = "base"
  address       = "{}"
  registry_ref  = "aero_cl_factory_base"
  verified_hash = "{synthetic_hash}"
}}
contract "pool_impl" {{
  chain         = "base"
  address       = "{}"
  registry_ref  = "aero_cl_pool_impl_base"
  verified_hash = "{synthetic_hash}"
}}
interface "cl_pool" {{
  abi = "aero-cl/ICLPool"
}}
resource "pool" {{
  identity = "derived"
  chains   = ["base"]
  absorbs  = self.token
  schema {{
    token  = {{ type = "asset", role = "identity" }}
    peer   = {{ type = "address", role = "identity" }}
    active = {{ type = "flag", role = "target" }}
  }}
  observe {{
    read "pool_addr" {{
      call = factory::getPool(self.token, self.peer, 100)
    }}
    read "liq" {{
      target = read.pool_addr
      call   = cl_pool::liquidity()
      pin    = clone_of(contract.pool_impl)
    }}
    present = read.liq > 0
    state {{
      active = read.liq > 0
    }}
  }}
}}
"#,
            factory_addr.to_checksum(None),
            pool_impl_addr.to_checksum(None),
        );
        let pin = format!(
            "sha256:{}",
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
                provider_hcl.as_bytes()
            ))
        );
        let build_strategy = |positions_hcl: &str| {
            let src = format!(
                r#"
workspace "clone_cache_test" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder_a
}}
account "holder_a" {{
  kind    = "eoa"
  address = "{}"
}}
module "test_clones" {{
  source  = "protocols/test_clones/provider.hcl"
  version = "1.0.0"
  sha256  = "{pin}"
}}
asset "usdc" {{
  chain    = "base"
  address  = "{}"
  decimals = 6
  symbol   = "USDC"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["test_clones"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}}
{positions_hcl}
"#,
                holder.to_checksum(None),
                usdc.to_checksum(None),
            );
            let mut modules = BTreeMap::new();
            modules.insert(
                String::from("protocols/test_clones/provider.hcl"),
                provider_hcl.clone(),
            );
            let Ok(file) = hpm_domain::SourceFile::new(hpm_domain::FileId(0), "test.hcl", src)
            else {
                return None;
            };
            let opts = crate::CompileOptions {
                mode: crate::CompileMode::Check,
                module_resolution: crate::ModuleResolutionPolicy::RegistryOnly,
                modules,
                ..crate::CompileOptions::default()
            };
            let compiled = crate::compile_any(&file, Some(&reg), &opts);
            assert!(
                !compiled.diagnostics.has_errors(),
                "clone test diagnostics: {:?}",
                compiled.diagnostics
            );
            match compiled.file {
                Some(crate::CompiledFile::V2(s)) => Some(s),
                _ => None,
            }
        };

        let clone_code = make_eip1167_clone(pool_impl_addr);
        let tampered_code = Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0xf3]);
        let enc_addr =
            |a: Address| Bytes::from(alloy_dyn_abi::DynSolValue::Address(a).abi_encode());
        let enc_u256 =
            |v: u64| Bytes::from(alloy_dyn_abi::DynSolValue::Uint(U256::from(v), 256).abi_encode());

        let run_session = |strategy: &CompiledStrategy| {
            let mut blocks = BTreeMap::new();
            blocks.insert(Chain::Base, test_block(Chain::Base, 200, 0xcc));
            let state = StateSnapshot::default();
            let Ok(mut sess) = ObservationSession::new(strategy, &state, &blocks) else {
                return None;
            };
            let mut impl_code_reads = 0_usize;
            while let Some(batch) = sess.next_batch() {
                let mut results = Vec::with_capacity(batch.calls.len());
                for call in &batch.calls {
                    let outcome = match &call.kind {
                        ReadKind::Code { address } if *address == factory_addr => {
                            ReadOutcome::Returned(Bytes::from_static(synthetic_runtime))
                        }
                        ReadKind::Code { address } if *address == pool_impl_addr => {
                            impl_code_reads = impl_code_reads.saturating_add(1);
                            ReadOutcome::Returned(Bytes::from_static(synthetic_runtime))
                        }
                        ReadKind::Code { address }
                            if *address == clone_a || *address == clone_b =>
                        {
                            ReadOutcome::Returned(clone_code.clone())
                        }
                        ReadKind::Code { address } if *address == clone_bad => {
                            ReadOutcome::Returned(tampered_code.clone())
                        }
                        ReadKind::EthCall { target, calldata } if *target == factory_addr => {
                            let peer = calldata
                                .get(48..68)
                                .map_or(Address::ZERO, Address::from_slice);
                            let out = if peer == tok_a {
                                clone_a
                            } else if peer == tok_b {
                                clone_b
                            } else {
                                clone_bad
                            };
                            ReadOutcome::Returned(enc_addr(out))
                        }
                        ReadKind::EthCall { target, .. }
                            if *target == clone_a || *target == clone_b =>
                        {
                            ReadOutcome::Returned(enc_u256(777))
                        }
                        _ => ReadOutcome::Returned(enc_u256(0)),
                    };
                    results.push(ReadResult {
                        id: call.id,
                        outcome,
                    });
                }
                assert!(sess.ingest(results).is_ok());
            }
            let cached_impls = sess.clone_impl_states.len();
            sess.finish()
                .ok()
                .map(|parts| (parts, impl_code_reads, cached_impls))
        };

        // Session 1: two valid clones + one tampered clone.
        let pos_mixed = format!(
            r#"
position "p1" {{
  type   = test_clones.pool
  chain  = "base"
  token  = asset.usdc
  peer   = "{}"
  active = true
}}
position "p2" {{
  type   = test_clones.pool
  chain  = "base"
  token  = asset.usdc
  peer   = "{}"
  active = true
}}
position "p3" {{
  type   = test_clones.pool
  chain  = "base"
  token  = asset.usdc
  peer   = "{}"
  active = true
}}
"#,
            tok_a.to_checksum(None),
            tok_b.to_checksum(None),
            tok_bad.to_checksum(None),
        );
        let Some(strat_mixed) = build_strategy(&pos_mixed) else {
            return;
        };
        let Some((parts_mixed, impl_reads_mixed, cached_impls)) = run_session(&strat_mixed) else {
            return;
        };
        assert_eq!(impl_reads_mixed, 1);
        assert_eq!(cached_impls, 1);
        let Ok(ra1) = ResourceAddress::new("p1", None) else {
            return;
        };
        let Ok(ra2) = ResourceAddress::new("p2", None) else {
            return;
        };
        let Ok(ra3) = ResourceAddress::new("p3", None) else {
            return;
        };
        assert_eq!(
            parts_mixed.resources.get(&ra1).map(|r| &r.present),
            Some(&Observed::Known(true))
        );
        assert_eq!(
            parts_mixed.resources.get(&ra2).map(|r| &r.present),
            Some(&Observed::Known(true))
        );
        assert_eq!(
            parts_mixed.resources.get(&ra3).map(|r| &r.present),
            Some(&Observed::Unavailable(UnavailableReason::CodePin))
        );
        assert_eq!(
            parts_mixed.code.get(&(Chain::Base, clone_a)),
            Some(&CodeIdentity::Clone {
                implementation: pool_impl_addr
            })
        );
        assert_eq!(
            parts_mixed.code.get(&(Chain::Base, clone_b)),
            Some(&CodeIdentity::Clone {
                implementation: pool_impl_addr
            })
        );
        assert!(
            parts_mixed
                .code
                .contains_key(&(Chain::Base, pool_impl_addr))
        );
        assert!(!parts_mixed.code.contains_key(&(Chain::Base, clone_bad)));

        // Session 2: ONLY the tampered clone -> pool_impl_addr must NOT be recorded in parts.code.
        let pos_only_bad = format!(
            r#"
position "p3" {{
  type   = test_clones.pool
  chain  = "base"
  token  = asset.usdc
  peer   = "{}"
  active = true
}}
"#,
            tok_bad.to_checksum(None),
        );
        let Some(strat_bad) = build_strategy(&pos_only_bad) else {
            return;
        };
        let Some((parts_bad, _, _)) = run_session(&strat_bad) else {
            return;
        };
        assert_eq!(
            parts_bad.resources.get(&ra3).map(|r| &r.present),
            Some(&Observed::Unavailable(UnavailableReason::CodePin))
        );
        assert!(!parts_bad.code.contains_key(&(Chain::Base, pool_impl_addr)));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies hoisted dynamic for_each attested_by pin cache, unattested rejection, and shared read cache"
    )]
    fn dynamic_for_each_hoists_attested_pin_and_rejects_unattested_target() {
        let holder = address!("0x1111111111111111111111111111111111111111");
        let usdc = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
        let res_a = address!("0xb000000000000000000000000000000000000001");
        let res_b = address!("0xb000000000000000000000000000000000000002");
        let res_unattested = address!("0xb000000000000000000000000000000000000099");
        let pool_impl = address!("0xc000000000000000000000000000000000000001");
        let synthetic_runtime: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0xf3];
        let synthetic_hash = format!("{:#x}", keccak256(synthetic_runtime));

        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .map_or_default(std::path::Path::to_path_buf);
        let contracts_dir = root.join("contracts");
        let Ok(manifest_text) = std::fs::read_to_string(contracts_dir.join("manifest.toml")) else {
            return;
        };
        let Ok(mut manifest) = hpm_registry::ManifestFile::from_toml_str(&manifest_text) else {
            return;
        };
        manifest
            .contracts
            .retain(|c| c.id == "aave_v3_pool_base" || c.id == "aero_cl_factory_base");
        let mut pool_addr = Address::ZERO;
        let mut factory_addr = Address::ZERO;
        for entry in &mut manifest.contracts {
            entry.codehash.clone_from(&synthetic_hash);
            if entry.implementation_codehash.is_some() {
                entry.implementation_codehash = Some(synthetic_hash.clone());
            }
            if entry.implementation.is_some() {
                entry.implementation = Some(pool_impl.to_checksum(None));
            }
            if let Ok(addr) = entry.address.parse::<Address>() {
                if entry.id == "aave_v3_pool_base" {
                    pool_addr = addr;
                } else if entry.id == "aero_cl_factory_base" {
                    factory_addr = addr;
                }
            }
        }
        let Ok(reg) = hpm_registry::ContractRegistry::from_manifest(&contracts_dir, &manifest)
        else {
            return;
        };

        let provider_hcl = format!(
            r#"
protocol "test_fe_att" {{
  display_name            = "Test FE Attested"
  version                 = "1.0.0"
  archetype               = "lending"
  chains                  = ["base"]
  yield_kinds             = ["lending_interest"]
  requires_fungible_input = false
}}
contract "pool" {{
  chain         = "base"
  address       = "{}"
  registry_ref  = "aave_v3_pool_base"
  verified_hash = "{synthetic_hash}"
}}
contract "factory" {{
  chain         = "base"
  address       = "{}"
  registry_ref  = "aero_cl_factory_base"
  verified_hash = "{synthetic_hash}"
}}
interface "erc20" {{
  abi = "standards/ERC20"
}}
resource "slot" {{
  identity = "derived"
  chains   = ["base"]
  absorbs  = self.token
  schema {{
    token  = {{ type = "asset", role = "identity" }}
    extra  = {{ type = "address", role = "identity" }}
    active = {{ type = "flag", role = "target" }}
  }}
  observe {{
    read "reserves" {{
      call = pool::getReservesList()
    }}
    read "candidate" {{
      call = factory::getPool(self.token, self.extra, 100)
    }}
    read "bals" {{
      for_each = read.reserves
      target   = each.value
      call     = erc20::balanceOf(self.account)
      pin      = attested_by(read.reserves)
    }}
    read "checked_extra" {{
      for_each = [read.candidate]
      target   = each.value
      call     = erc20::balanceOf(self.account)
      pin      = attested_by(read.reserves)
    }}
    present = sum([for v in values(read.bals) : v]) > 0 && sum([for v in values(read.checked_extra) : v]) > 0
    state {{
      active = sum([for v in values(read.bals) : v]) > 0
    }}
  }}
}}
"#,
            pool_addr.to_checksum(None),
            factory_addr.to_checksum(None),
        );
        let pin = format!(
            "sha256:{}",
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
                provider_hcl.as_bytes()
            ))
        );
        let strategy_hcl = format!(
            r#"
workspace "fe_att_test" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder_a
}}
account "holder_a" {{
  kind    = "eoa"
  address = "{}"
}}
module "test_fe_att" {{
  source  = "protocols/test_fe_att/provider.hcl"
  version = "1.0.0"
  sha256  = "{pin}"
}}
asset "usdc" {{
  chain    = "base"
  address  = "{}"
  decimals = 6
  symbol   = "USDC"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["test_fe_att"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}}
position "p_ok" {{
  type   = test_fe_att.slot
  chain  = "base"
  token  = asset.usdc
  extra  = "{}"
  active = true
}}
position "p_unattested" {{
  type   = test_fe_att.slot
  chain  = "base"
  token  = asset.usdc
  extra  = "{}"
  active = true
}}
"#,
            holder.to_checksum(None),
            usdc.to_checksum(None),
            res_a.to_checksum(None),
            res_unattested.to_checksum(None),
        );
        let mut modules = BTreeMap::new();
        modules.insert(
            String::from("protocols/test_fe_att/provider.hcl"),
            provider_hcl,
        );
        let Ok(file) = hpm_domain::SourceFile::new(hpm_domain::FileId(0), "test.hcl", strategy_hcl)
        else {
            return;
        };
        let opts = crate::CompileOptions {
            mode: crate::CompileMode::Check,
            module_resolution: crate::ModuleResolutionPolicy::RegistryOnly,
            modules,
            ..crate::CompileOptions::default()
        };
        let compiled = crate::compile_any(&file, Some(&reg), &opts);
        assert!(
            !compiled.diagnostics.has_errors(),
            "fe_att test diagnostics: {:?}",
            compiled.diagnostics
        );
        let Some(crate::CompiledFile::V2(strategy)) = compiled.file else {
            return;
        };

        let mut blocks = BTreeMap::new();
        blocks.insert(Chain::Base, test_block(Chain::Base, 200, 0xdd));
        let state = StateSnapshot::default();
        let Ok(mut sess) = ObservationSession::new(&strategy, &state, &blocks) else {
            return;
        };

        let reserves_ret = Bytes::from(
            alloy_dyn_abi::DynSolValue::Array(vec![
                alloy_dyn_abi::DynSolValue::Address(res_a),
                alloy_dyn_abi::DynSolValue::Address(res_b),
            ])
            .abi_encode(),
        );
        let mut slot_val = [0_u8; 32];
        slot_val[12..32].copy_from_slice(pool_impl.as_slice());
        let enc_addr =
            |a: Address| Bytes::from(alloy_dyn_abi::DynSolValue::Address(a).abi_encode());
        let enc_u256 =
            |v: u64| Bytes::from(alloy_dyn_abi::DynSolValue::Uint(U256::from(v), 256).abi_encode());

        while let Some(batch) = sess.next_batch() {
            let mut results = Vec::with_capacity(batch.calls.len());
            for call in &batch.calls {
                let outcome = match &call.kind {
                    ReadKind::Code { .. } => {
                        ReadOutcome::Returned(Bytes::from_static(synthetic_runtime))
                    }
                    ReadKind::Storage { slot, .. } if *slot == EIP1967_IMPLEMENTATION_SLOT => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(&slot_val))
                    }
                    ReadKind::EthCall { target, .. } if *target == pool_addr => {
                        ReadOutcome::Returned(reserves_ret.clone())
                    }
                    ReadKind::EthCall { target, calldata } if *target == factory_addr => {
                        let extra = calldata
                            .get(48..68)
                            .map_or(Address::ZERO, Address::from_slice);
                        ReadOutcome::Returned(enc_addr(extra))
                    }
                    ReadKind::EthCall { target, .. } if *target == res_a || *target == res_b => {
                        ReadOutcome::Returned(enc_u256(500))
                    }
                    _ => ReadOutcome::Returned(enc_u256(0)),
                };
                results.push(ReadResult {
                    id: call.id,
                    outcome,
                });
            }
            assert!(sess.ingest(results).is_ok());
        }

        assert_eq!(sess.attested_read_addrs.len(), 1);
        let Ok(parts) = sess.finish() else {
            return;
        };
        let Ok(ra_ok) = ResourceAddress::new("p_ok", None) else {
            return;
        };
        let Ok(ra_bad) = ResourceAddress::new("p_unattested", None) else {
            return;
        };
        assert_eq!(
            parts.resources.get(&ra_ok).map(|r| &r.present),
            Some(&Observed::Known(true))
        );
        assert_eq!(
            parts.resources.get(&ra_bad).map(|r| &r.present),
            Some(&Observed::Unavailable(UnavailableReason::CodePin))
        );
    }
}
