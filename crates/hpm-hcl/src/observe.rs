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
use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes, U256, b256, keccak256};
use hpm_domain::{
    AssetId, AssetKind, BlockRef, Bps, Chain, DiagCode, MetamorphicPolicy, ResourceAddress,
    ResourceTypeRef, UnavailableReason,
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

/// Sans-IO session that drives pinned observation batches for a [`CompiledStrategy`].
#[derive(Debug)]
pub struct ObservationSession<'a> {
    strategy: &'a CompiledStrategy,
    max_slippage_bps: Bps,
    metamorphic: MetamorphicPolicy,
    blocks: BTreeMap<Chain, BlockRef>,
    ordered_chains: Vec<Chain>,
    instances: Vec<InstanceState<'a>>,
    answered: BTreeMap<ReadCallId, ReadOutcome>,
    in_flight: Option<InFlightBatch>,
    phase: SessionPhase,
    finalized_resources: BTreeMap<ResourceAddress, ResourceObservation>,
    balances: BTreeMap<(Chain, Address, AssetId), Observed<U256>>,
    allowances: BTreeMap<(Chain, Address, Address, Address), Observed<U256>>,
    nft_approvals: BTreeMap<(Chain, Address, U256), Observed<Address>>,
    code: BTreeMap<(Chain, Address), CodeIdentity>,
    verified_pins: BTreeMap<VerifiedPinKey, CodeIdentity>,
    nft_custody: BTreeMap<(Chain, Address, U256), NftCustody>,
    custody_states: Vec<CustodyState>,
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
enum InFlightBatch {
    Reads {
        chain: Chain,
        expected: BTreeSet<ReadCallId>,
        entries: Vec<PendingReadEntry>,
    },
    CustodyScan {
        expected: BTreeSet<ReadCallId>,
        indices: Vec<usize>,
    },
    CustodyOperators {
        expected: BTreeSet<ReadCallId>,
        indices: Vec<usize>,
    },
    Tail {
        chain: Chain,
        expected: BTreeSet<ReadCallId>,
    },
}

#[derive(Debug)]
enum PendingReadEntry {
    Single {
        instance_idx: usize,
        read_idx: usize,
        target: Address,
        requirement: PinRequirement,
        eth_call_id: ReadCallId,
    },
    Keyed {
        instance_idx: usize,
        read_idx: usize,
        items: Vec<PendingKeyedItem>,
    },
    OwnedIdsScan {
        instance_idx: usize,
        read_idx: usize,
        collection: Address,
        requirement: PinRequirement,
        logs_call_id: ReadCallId,
    },
    OwnedIdsVerify {
        instance_idx: usize,
        read_idx: usize,
        candidates: Vec<(U256, ReadCallId)>,
    },
}

#[derive(Debug)]
struct PendingKeyedItem {
    key: String,
    target: Address,
    requirement: PinRequirement,
    eth_call_id: ReadCallId,
}

#[derive(Debug)]
struct InstanceState<'a> {
    address: &'a ResourceAddress,
    desired: &'a DesiredResource,
    provider: &'a CompiledProvider,
    resource: &'a CompiledResource,
    obs_recipe: &'a ProviderObservation,
    holder: Address,
    bound_id: Option<U256>,
    binding_operators: Option<&'a OperatorScan>,
    attrs: BTreeMap<String, RecipeValue>,
    contract_maps: Arc<ContractMaps>,
    resolved_reads: BTreeMap<String, ReadEntry>,
    resolved_vars: BTreeMap<String, RecipeValue>,
    var_failures: BTreeMap<String, UnavailableReason>,
    read_call_ids: BTreeMap<String, ReadCallId>,
    owned_ids_candidates: BTreeMap<usize, Vec<U256>>,
    remaining_reads: Vec<usize>,
}

#[derive(Debug)]
struct CustodyState {
    chain: Chain,
    holder: Address,
    collection: Address,
    token_id: U256,
    from_block: u64,
    prior_operators: Vec<Address>,
    get_approved_id: Option<ReadCallId>,
    logs_id: Option<ReadCallId>,
    approved_outcome: Option<Observed<Address>>,
    candidate_operators: BTreeSet<Address>,
    operator_calls: BTreeMap<Address, ReadCallId>,
    logs_failed: Option<UnavailableReason>,
    scan_done: bool,
    ops_done: bool,
}

#[derive(Debug, Default)]
struct TailChainRequests {
    emitted: bool,
    balances: Vec<(Address, AssetId, ReadCallId)>,
    allowances: Vec<(Address, Address, Address, ReadCallId)>,
    nft_approvals: Vec<(Address, U256, ReadCallId)>,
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
        let mut contract_maps_cache: HashMap<(&'a str, Chain), Arc<ContractMaps>> = HashMap::new();

        for (addr, desired) in &strategy.desired.resources {
            if !owned_blocks.contains_key(&desired.chain) {
                return Err(ObserveError::MissingBlock {
                    chain: desired.chain,
                });
            }
            chain_set.insert(desired.chain);
            instances.push(build_instance_state(
                strategy,
                records,
                addr,
                desired,
                &mut contract_maps_cache,
            )?);
        }

        let mut ordered_chains: Vec<Chain> = chain_set.into_iter().collect();
        ordered_chains.sort_by_key(|c| c.chain_id().0);

        Ok(Self {
            strategy,
            max_slippage_bps,
            metamorphic,
            blocks: owned_blocks,
            ordered_chains,
            instances,
            answered: BTreeMap::new(),
            in_flight: None,
            phase: SessionPhase::Reads,
            finalized_resources: BTreeMap::new(),
            balances: BTreeMap::new(),
            allowances: BTreeMap::new(),
            nft_approvals: BTreeMap::new(),
            code: BTreeMap::new(),
            verified_pins: BTreeMap::new(),
            nft_custody: BTreeMap::new(),
            custody_states: Vec::new(),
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

        let ingested = validate_and_dedup_results(expected, results)?;
        for (id, outcome) in ingested {
            self.answered.insert(id, outcome);
        }

        match batch {
            InFlightBatch::Reads { chain, entries, .. } => {
                self.apply_read_entries(chain, entries);
            }
            InFlightBatch::CustodyScan { indices, .. } => {
                self.apply_custody_scan_results(&indices);
            }
            InFlightBatch::CustodyOperators { indices, .. } => {
                self.apply_custody_ops_results(&indices);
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
            let mut batch_calls: BTreeMap<ReadCallId, ReadCall> = BTreeMap::new();
            let mut entries: Vec<PendingReadEntry> = Vec::new();
            let mut resolved_inline = false;

            for inst_idx in 0..self.instances.len() {
                if let Some(inst) = self.instances.get_mut(inst_idx) {
                    if inst.desired.chain != chain || inst.remaining_reads.is_empty() {
                        continue;
                    }
                    // Refresh observe `vars` whose read/var dependencies are already known so
                    // downstream `for_each = vars.<name>` reads can expand immediately.
                    refresh_ready_observe_vars(inst, &block, self.max_slippage_bps);
                }
                let Some(inst) = self.instances.get(inst_idx) else {
                    continue;
                };
                let ready = collect_ready_reads(inst);
                if ready.is_empty() {
                    continue;
                }
                for read_idx in ready {
                    self.schedule_or_resolve_read(
                        inst_idx,
                        read_idx,
                        chain,
                        &block,
                        &mut batch_calls,
                        &mut entries,
                        &mut resolved_inline,
                    );
                }
            }

            if !batch_calls.is_empty() {
                let expected: BTreeSet<ReadCallId> = batch_calls.keys().copied().collect();
                let calls: Vec<ReadCall> = batch_calls.into_values().collect();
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
        batch_calls: &mut BTreeMap<ReadCallId, ReadCall>,
        entries: &mut Vec<PendingReadEntry>,
        resolved_inline: &mut bool,
    ) {
        let Some(inst) = self.instances.get_mut(inst_idx) else {
            return;
        };
        let Some(read_spec) = inst.obs_recipe.reads.get(read_idx) else {
            return;
        };

        // Bound resource without a binding skips reads referencing `self.id` (design §5.1 step 1).
        if inst.resource.header.spec.identity == IdentityKind::Bound
            && inst.bound_id.is_none()
            && read_spec.uses_self_id
        {
            inst.remaining_reads.retain(|&idx| idx != read_idx);
            inst.resolved_reads.insert(
                String::from(read_spec.name.as_str()),
                ReadEntry::Single(Observed::Unavailable(UnavailableReason::MissingWitness)),
            );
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
            if let Some(cands) = inst.owned_ids_candidates.get(&read_idx) {
                if cands.is_empty() {
                    inst.remaining_reads.retain(|&idx| idx != read_idx);
                    inst.resolved_reads.insert(
                        String::from(read_spec.name.as_str()),
                        ReadEntry::Single(Observed::Known(AbiValue::Array(Vec::new()))),
                    );
                    *resolved_inline = true;
                    return;
                }
                let mut pairs = Vec::with_capacity(cands.len());
                for &tid in cands {
                    let call = ReadCall::new(
                        chain,
                        ReadKind::EthCall {
                            target: *collection,
                            calldata: encode_u256_call(ERC721_OWNER_OF_SELECTOR, tid),
                        },
                    );
                    let id = call.id;
                    if !self.answered.contains_key(&id) {
                        batch_calls.entry(id).or_insert(call);
                    }
                    pairs.push((tid, id));
                }
                entries.push(PendingReadEntry::OwnedIdsVerify {
                    instance_idx: inst_idx,
                    read_idx,
                    candidates: pairs,
                });
                return;
            }

            let requirement = PinRequirement::Manifest(String::from(contract_id.as_str()));
            let pin_key =
                VerifiedPinKey::new(block, *collection, copy_pin_requirement(&requirement));
            if !self.verified_pins.contains_key(&pin_key)
                && !enqueue_pin_reads_or_record(
                    block,
                    *collection,
                    &requirement,
                    inst.provider,
                    &self.answered,
                    self.metamorphic,
                    &mut self.verified_pins,
                    Some(&mut self.code),
                    batch_calls,
                )
            {
                inst.remaining_reads.retain(|&idx| idx != read_idx);
                inst.resolved_reads.insert(
                    String::from(read_spec.name.as_str()),
                    ReadEntry::Single(Observed::Unavailable(UnavailableReason::CodePin)),
                );
                *resolved_inline = true;
                return;
            }

            let logs_call = ReadCall::new(
                chain,
                ReadKind::Logs {
                    address: *collection,
                    topics: Box::new([
                        Some(ERC721_TRANSFER_TOPIC0),
                        None,
                        Some(pad_address_topic(inst.holder)),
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
            if let Some(reason) =
                unavailable_expr_dependency(fe_expr, &inst.resolved_reads, &inst.var_failures)
            {
                inst.remaining_reads.retain(|&idx| idx != read_idx);
                inst.resolved_reads.insert(
                    String::from(read_spec.name.as_str()),
                    ReadEntry::Single(Observed::Unavailable(reason)),
                );
                *resolved_inline = true;
                return;
            }
            let read_values = ReadMapRef::Map(&inst.resolved_reads);
            let base_scope = make_observe_scope(
                inst,
                block,
                self.max_slippage_bps,
                read_values,
                Some(&inst.resolved_vars),
            );
            let fe_val = match eval(fe_expr, &base_scope) {
                Ok(v) => v,
                Err(err) => {
                    let reason = recipe_error_to_unavailable(
                        &err,
                        read_values,
                        None,
                        Some(&inst.var_failures),
                    );
                    inst.remaining_reads.retain(|&idx| idx != read_idx);
                    inst.resolved_reads.insert(
                        String::from(read_spec.name.as_str()),
                        ReadEntry::Single(Observed::Unavailable(reason)),
                    );
                    *resolved_inline = true;
                    return;
                }
            };
            let pairs = extract_for_each_entries(fe_val);
            if pairs.len() > MAX_COLLECTION {
                inst.remaining_reads.retain(|&idx| idx != read_idx);
                inst.resolved_reads.insert(
                    String::from(read_spec.name.as_str()),
                    ReadEntry::Single(Observed::Unavailable(UnavailableReason::ViewCallReverted)),
                );
                *resolved_inline = true;
                return;
            }
            if pairs.is_empty() {
                inst.remaining_reads.retain(|&idx| idx != read_idx);
                inst.resolved_reads.insert(
                    String::from(read_spec.name.as_str()),
                    ReadEntry::Keyed(BTreeMap::new()),
                );
                *resolved_inline = true;
                return;
            }

            let mut pending_items = Vec::with_capacity(pairs.len());
            let mut failed_pin = false;
            let mut eval_err_reason: Option<UnavailableReason> = None;
            for (k_str, v_val) in pairs {
                let each_scope = make_observe_scope(
                    inst,
                    block,
                    self.max_slippage_bps,
                    read_values,
                    Some(&inst.resolved_vars),
                )
                .with_each(k_str.as_str(), &v_val);
                let (target, eth_call) = match prepare_provider_eth_call(
                    call_spec,
                    inst.provider,
                    chain,
                    &each_scope,
                    read_values,
                    Some(&inst.var_failures),
                ) {
                    Ok(pair) => pair,
                    Err(reason) => {
                        eval_err_reason = Some(reason);
                        break;
                    }
                };
                let requirement = match resolve_pin_requirement(
                    call_spec,
                    inst.provider,
                    chain,
                    target,
                    &each_scope,
                    &inst.read_call_ids,
                ) {
                    Ok(req) => req,
                    Err(reason) => {
                        eval_err_reason = Some(reason);
                        break;
                    }
                };
                let pin_key =
                    VerifiedPinKey::new(block, target, copy_pin_requirement(&requirement));
                if !self.verified_pins.contains_key(&pin_key)
                    && !enqueue_pin_reads_or_record(
                        block,
                        target,
                        &requirement,
                        inst.provider,
                        &self.answered,
                        self.metamorphic,
                        &mut self.verified_pins,
                        Some(&mut self.code),
                        batch_calls,
                    )
                {
                    failed_pin = true;
                    break;
                }
                let eth_call_id = eth_call.id;
                if !self.answered.contains_key(&eth_call_id) {
                    batch_calls.entry(eth_call_id).or_insert(eth_call);
                }
                pending_items.push(PendingKeyedItem {
                    key: k_str,
                    target,
                    requirement,
                    eth_call_id,
                });
            }
            if failed_pin {
                inst.remaining_reads.retain(|&idx| idx != read_idx);
                inst.resolved_reads.insert(
                    String::from(read_spec.name.as_str()),
                    ReadEntry::Single(Observed::Unavailable(UnavailableReason::CodePin)),
                );
                *resolved_inline = true;
                return;
            }
            if let Some(reason) = eval_err_reason {
                inst.remaining_reads.retain(|&idx| idx != read_idx);
                inst.resolved_reads.insert(
                    String::from(read_spec.name.as_str()),
                    ReadEntry::Single(Observed::Unavailable(reason)),
                );
                *resolved_inline = true;
                return;
            }
            entries.push(PendingReadEntry::Keyed {
                instance_idx: inst_idx,
                read_idx,
                items: pending_items,
            });
            return;
        }

        // Single ABI call read: propagate any already-unavailable dependency read (preferring CodePin).
        if let Some(reason) = unavailable_read_dependency(call_spec, &inst.resolved_reads) {
            inst.remaining_reads.retain(|&idx| idx != read_idx);
            inst.resolved_reads.insert(
                String::from(read_spec.name.as_str()),
                ReadEntry::Single(Observed::Unavailable(reason)),
            );
            *resolved_inline = true;
            return;
        }

        let read_values = ReadMapRef::Map(&inst.resolved_reads);
        let scope = make_observe_scope(
            inst,
            block,
            self.max_slippage_bps,
            read_values,
            Some(&inst.resolved_vars),
        );

        let (target, eth_call) = match prepare_provider_eth_call(
            call_spec,
            inst.provider,
            chain,
            &scope,
            read_values,
            Some(&inst.var_failures),
        ) {
            Ok(pair) => pair,
            Err(reason) => {
                inst.remaining_reads.retain(|&idx| idx != read_idx);
                inst.resolved_reads.insert(
                    String::from(read_spec.name.as_str()),
                    ReadEntry::Single(Observed::Unavailable(reason)),
                );
                *resolved_inline = true;
                return;
            }
        };

        let requirement = match resolve_pin_requirement(
            call_spec,
            inst.provider,
            chain,
            target,
            &scope,
            &inst.read_call_ids,
        ) {
            Ok(req) => req,
            Err(reason) => {
                inst.remaining_reads.retain(|&idx| idx != read_idx);
                inst.resolved_reads.insert(
                    String::from(read_spec.name.as_str()),
                    ReadEntry::Single(Observed::Unavailable(reason)),
                );
                *resolved_inline = true;
                return;
            }
        };

        let pin_key = VerifiedPinKey::new(block, target, copy_pin_requirement(&requirement));
        if !self.verified_pins.contains_key(&pin_key)
            && !enqueue_pin_reads_or_record(
                block,
                target,
                &requirement,
                inst.provider,
                &self.answered,
                self.metamorphic,
                &mut self.verified_pins,
                Some(&mut self.code),
                batch_calls,
            )
        {
            inst.remaining_reads.retain(|&idx| idx != read_idx);
            inst.resolved_reads.insert(
                String::from(read_spec.name.as_str()),
                ReadEntry::Single(Observed::Unavailable(UnavailableReason::CodePin)),
            );
            *resolved_inline = true;
            return;
        }

        let eth_call_id = eth_call.id;
        if !self.answered.contains_key(&eth_call_id) {
            batch_calls.entry(eth_call_id).or_insert(eth_call);
        }

        entries.push(PendingReadEntry::Single {
            instance_idx: inst_idx,
            read_idx,
            target,
            requirement,
            eth_call_id,
        });
    }

    #[expect(
        clippy::too_many_lines,
        reason = "applies single, keyed for_each, and two-stage owned_ids read results"
    )]
    fn apply_read_entries(&mut self, chain: Chain, entries: Vec<PendingReadEntry>) {
        let Some(&block) = self.blocks.get(&chain) else {
            return;
        };
        for entry in entries {
            match entry {
                PendingReadEntry::Single {
                    instance_idx,
                    read_idx,
                    target,
                    requirement,
                    eth_call_id,
                } => {
                    let Some(inst) = self.instances.get_mut(instance_idx) else {
                        continue;
                    };
                    let Some(read_spec) = inst.obs_recipe.reads.get(read_idx) else {
                        continue;
                    };
                    let Some(call_spec) = read_spec.call() else {
                        continue;
                    };
                    let pin_key =
                        VerifiedPinKey::new(&block, target, copy_pin_requirement(&requirement));
                    if !self.verified_pins.contains_key(&pin_key) {
                        match evaluate_pin_step(
                            &requirement,
                            inst.provider,
                            chain,
                            target,
                            &self.answered,
                            self.metamorphic,
                        ) {
                            PinStepOutcome::NeedReads(_) => continue,
                            PinStepOutcome::Failed => {
                                inst.remaining_reads.retain(|&idx| idx != read_idx);
                                inst.resolved_reads.insert(
                                    String::from(read_spec.name.as_str()),
                                    ReadEntry::Single(Observed::Unavailable(
                                        UnavailableReason::CodePin,
                                    )),
                                );
                                continue;
                            }
                            PinStepOutcome::Verified(verified) => {
                                record_verified_pin(
                                    &block,
                                    target,
                                    &requirement,
                                    *verified,
                                    &mut self.verified_pins,
                                    Some(&mut self.code),
                                );
                            }
                        }
                    }
                    inst.remaining_reads.retain(|&idx| idx != read_idx);
                    inst.read_call_ids
                        .insert(String::from(read_spec.name.as_str()), eth_call_id);
                    let decoded =
                        decode_call_outcome(self.answered.get(&eth_call_id), &call_spec.call);
                    inst.resolved_reads.insert(
                        String::from(read_spec.name.as_str()),
                        ReadEntry::Single(decoded),
                    );
                }
                PendingReadEntry::Keyed {
                    instance_idx,
                    read_idx,
                    items,
                } => {
                    let Some(inst) = self.instances.get_mut(instance_idx) else {
                        continue;
                    };
                    let Some(read_spec) = inst.obs_recipe.reads.get(read_idx) else {
                        continue;
                    };
                    let Some(call_spec) = read_spec.call() else {
                        continue;
                    };
                    let mut awaiting_followup = false;
                    let mut results = BTreeMap::new();
                    for item in items {
                        let pin_key = VerifiedPinKey::new(
                            &block,
                            item.target,
                            copy_pin_requirement(&item.requirement),
                        );
                        if !self.verified_pins.contains_key(&pin_key) {
                            match evaluate_pin_step(
                                &item.requirement,
                                inst.provider,
                                chain,
                                item.target,
                                &self.answered,
                                self.metamorphic,
                            ) {
                                PinStepOutcome::NeedReads(_) => {
                                    awaiting_followup = true;
                                    continue;
                                }
                                PinStepOutcome::Failed => {
                                    results.insert(
                                        item.key,
                                        Observed::Unavailable(UnavailableReason::CodePin),
                                    );
                                    continue;
                                }
                                PinStepOutcome::Verified(verified) => {
                                    record_verified_pin(
                                        &block,
                                        item.target,
                                        &item.requirement,
                                        *verified,
                                        &mut self.verified_pins,
                                        Some(&mut self.code),
                                    );
                                }
                            }
                        }
                        let decoded = decode_call_outcome(
                            self.answered.get(&item.eth_call_id),
                            &call_spec.call,
                        );
                        results.insert(item.key, decoded);
                    }
                    if !awaiting_followup {
                        inst.remaining_reads.retain(|&idx| idx != read_idx);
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
                    let Some(inst) = self.instances.get_mut(instance_idx) else {
                        continue;
                    };
                    let Some(read_spec) = inst.obs_recipe.reads.get(read_idx) else {
                        continue;
                    };
                    let pin_key =
                        VerifiedPinKey::new(&block, collection, copy_pin_requirement(&requirement));
                    if !self.verified_pins.contains_key(&pin_key) {
                        match evaluate_pin_step(
                            &requirement,
                            inst.provider,
                            chain,
                            collection,
                            &self.answered,
                            self.metamorphic,
                        ) {
                            PinStepOutcome::NeedReads(_) => continue,
                            PinStepOutcome::Failed => {
                                inst.remaining_reads.retain(|&idx| idx != read_idx);
                                inst.resolved_reads.insert(
                                    String::from(read_spec.name.as_str()),
                                    ReadEntry::Single(Observed::Unavailable(
                                        UnavailableReason::CodePin,
                                    )),
                                );
                                continue;
                            }
                            PinStepOutcome::Verified(verified) => {
                                record_verified_pin(
                                    &block,
                                    collection,
                                    &requirement,
                                    *verified,
                                    &mut self.verified_pins,
                                    Some(&mut self.code),
                                );
                            }
                        }
                    }
                    match self.answered.get(&logs_call_id) {
                        Some(ReadOutcome::Returned(bytes)) => {
                            let cands = if bytes.is_empty() {
                                Vec::new()
                            } else {
                                let shape = AbiShape::Tuple(vec![(
                                    None,
                                    AbiShape::Array(Box::new(AbiShape::Scalar(AbiScalar::Uint(
                                        256,
                                    )))),
                                )]);
                                if let Ok(AbiValue::Array(items)) =
                                    decode_outputs(bytes.as_ref(), &shape)
                                {
                                    let mut set = BTreeSet::new();
                                    for item in items {
                                        if let AbiValue::Uint(id, _) = item {
                                            set.insert(id);
                                        }
                                    }
                                    set.into_iter().collect()
                                } else {
                                    inst.remaining_reads.retain(|&idx| idx != read_idx);
                                    inst.resolved_reads.insert(
                                        String::from(read_spec.name.as_str()),
                                        ReadEntry::Single(Observed::Unavailable(
                                            UnavailableReason::ViewCallReverted,
                                        )),
                                    );
                                    continue;
                                }
                            };
                            if cands.is_empty() {
                                inst.remaining_reads.retain(|&idx| idx != read_idx);
                                inst.resolved_reads.insert(
                                    String::from(read_spec.name.as_str()),
                                    ReadEntry::Single(Observed::Known(AbiValue::Array(Vec::new()))),
                                );
                            } else {
                                inst.owned_ids_candidates.insert(read_idx, cands);
                            }
                        }
                        Some(ReadOutcome::Reverted(_)) => {
                            inst.remaining_reads.retain(|&idx| idx != read_idx);
                            inst.resolved_reads.insert(
                                String::from(read_spec.name.as_str()),
                                ReadEntry::Single(Observed::Unavailable(
                                    UnavailableReason::ViewCallReverted,
                                )),
                            );
                        }
                        Some(ReadOutcome::Unavailable(r)) => {
                            inst.remaining_reads.retain(|&idx| idx != read_idx);
                            inst.resolved_reads.insert(
                                String::from(read_spec.name.as_str()),
                                ReadEntry::Single(Observed::Unavailable(copy_unavailable_reason(
                                    r,
                                ))),
                            );
                        }
                        None => {
                            inst.remaining_reads.retain(|&idx| idx != read_idx);
                            inst.resolved_reads.insert(
                                String::from(read_spec.name.as_str()),
                                ReadEntry::Single(Observed::Unavailable(
                                    UnavailableReason::MissingWitness,
                                )),
                            );
                        }
                    }
                }
                PendingReadEntry::OwnedIdsVerify {
                    instance_idx,
                    read_idx,
                    candidates,
                } => {
                    let Some(inst) = self.instances.get_mut(instance_idx) else {
                        continue;
                    };
                    let Some(read_spec) = inst.obs_recipe.reads.get(read_idx) else {
                        continue;
                    };
                    let mut owned = Vec::new();
                    for (tid, call_id) in candidates {
                        if let Observed::Known(owner) =
                            decode_address_outcome(self.answered.get(&call_id))
                            && owner == inst.holder
                        {
                            owned.push(AbiValue::Uint(tid, 256));
                        }
                    }
                    inst.remaining_reads.retain(|&idx| idx != read_idx);
                    inst.resolved_reads.insert(
                        String::from(read_spec.name.as_str()),
                        ReadEntry::Single(Observed::Known(AbiValue::Array(owned))),
                    );
                }
            }
        }
    }

    fn finalize_read_phase(&mut self) {
        for inst in &mut self.instances {
            let Some(&block) = self.blocks.get(&inst.desired.chain) else {
                continue;
            };
            let obs = finalize_one_resource(inst, &block, self.max_slippage_bps);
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
                if let Some((collection, from_block, prior_operators)) = custody_target {
                    self.custody_states.push(CustodyState {
                        chain: inst.desired.chain,
                        holder: inst.holder,
                        collection,
                        token_id,
                        from_block,
                        prior_operators,
                        get_approved_id: None,
                        logs_id: None,
                        approved_outcome: None,
                        candidate_operators: BTreeSet::new(),
                        operator_calls: BTreeMap::new(),
                        logs_failed: None,
                        scan_done: false,
                        ops_done: false,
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
            let mut batch_calls: BTreeMap<ReadCallId, ReadCall> = BTreeMap::new();
            let mut indices = Vec::new();

            for (idx, state) in self.custody_states.iter_mut().enumerate() {
                if state.chain != chain || state.scan_done {
                    continue;
                }
                let get_approved = ReadCall::new(
                    chain,
                    ReadKind::EthCall {
                        target: state.collection,
                        calldata: encode_u256_call(ERC721_GET_APPROVED_SELECTOR, state.token_id),
                    },
                );
                let logs = ReadCall::new(
                    chain,
                    ReadKind::Logs {
                        address: state.collection,
                        topics: Box::new([
                            Some(ERC721_APPROVAL_FOR_ALL_TOPIC0),
                            Some(pad_address_topic(state.holder)),
                            None,
                            None,
                        ]),
                        from_block: state.from_block,
                    },
                );
                state.get_approved_id = Some(get_approved.id);
                state.logs_id = Some(logs.id);
                if !self.answered.contains_key(&get_approved.id) {
                    batch_calls.entry(get_approved.id).or_insert(get_approved);
                }
                if !self.answered.contains_key(&logs.id) {
                    batch_calls.entry(logs.id).or_insert(logs);
                }
                indices.push(idx);
            }

            if indices.is_empty() {
                continue;
            }
            if batch_calls.is_empty() {
                self.apply_custody_scan_results(&indices);
                continue;
            }
            let expected: BTreeSet<ReadCallId> = batch_calls.keys().copied().collect();
            let calls: Vec<ReadCall> = batch_calls.into_values().collect();
            self.in_flight = Some(InFlightBatch::CustodyScan { expected, indices });
            return Some(ReadBatch {
                chain,
                block,
                calls,
            });
        }
        None
    }

    fn apply_custody_scan_results(&mut self, indices: &[usize]) {
        for &idx in indices {
            let Some(state) = self.custody_states.get_mut(idx) else {
                continue;
            };
            state.scan_done = true;
            if let Some(id) = state.get_approved_id {
                state.approved_outcome = Some(decode_address_outcome(self.answered.get(&id)));
            }
            for &op in &state.prior_operators {
                state.candidate_operators.insert(op);
            }
            if let Some(logs_id) = state.logs_id {
                match self.answered.get(&logs_id) {
                    Some(ReadOutcome::Returned(bytes)) => {
                        if bytes.is_empty() {
                            // No ApprovalForAll logs in range.
                        } else {
                            let shape = AbiShape::Tuple(vec![(
                                None,
                                AbiShape::Array(Box::new(AbiShape::Scalar(AbiScalar::Address))),
                            )]);
                            match decode_outputs(bytes.as_ref(), &shape) {
                                Ok(AbiValue::Array(items)) => {
                                    for item in items {
                                        if let AbiValue::Address(op) = item {
                                            state.candidate_operators.insert(op);
                                        }
                                    }
                                }
                                _ => {
                                    state.logs_failed = Some(UnavailableReason::ViewCallReverted);
                                }
                            }
                        }
                    }
                    Some(ReadOutcome::Reverted(_)) => {
                        state.logs_failed = Some(UnavailableReason::ViewCallReverted);
                    }
                    Some(ReadOutcome::Unavailable(reason)) => {
                        state.logs_failed = Some(copy_unavailable_reason(reason));
                    }
                    None => {
                        state.logs_failed = Some(UnavailableReason::MissingWitness);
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
            let mut batch_calls: BTreeMap<ReadCallId, ReadCall> = BTreeMap::new();
            let mut indices = Vec::new();

            for (idx, state) in self.custody_states.iter_mut().enumerate() {
                if state.chain != chain || state.ops_done {
                    continue;
                }
                if state.logs_failed.is_some() || state.candidate_operators.is_empty() {
                    state.ops_done = true;
                    continue;
                }
                for &op in &state.candidate_operators {
                    let call = ReadCall::new(
                        chain,
                        ReadKind::EthCall {
                            target: state.collection,
                            calldata: encode_two_addr_call(
                                ERC721_IS_APPROVED_FOR_ALL_SELECTOR,
                                state.holder,
                                op,
                            ),
                        },
                    );
                    state.operator_calls.insert(op, call.id);
                    if !self.answered.contains_key(&call.id) {
                        batch_calls.entry(call.id).or_insert(call);
                    }
                }
                indices.push(idx);
            }

            if indices.is_empty() {
                continue;
            }
            if batch_calls.is_empty() {
                self.apply_custody_ops_results(&indices);
                continue;
            }
            let expected: BTreeSet<ReadCallId> = batch_calls.keys().copied().collect();
            let calls: Vec<ReadCall> = batch_calls.into_values().collect();
            self.in_flight = Some(InFlightBatch::CustodyOperators { expected, indices });
            return Some(ReadBatch {
                chain,
                block,
                calls,
            });
        }
        None
    }

    fn apply_custody_ops_results(&mut self, indices: &[usize]) {
        for &idx in indices {
            let Some(state) = self.custody_states.get_mut(idx) else {
                continue;
            };
            state.ops_done = true;
        }
    }

    fn finalize_custody_phase(&mut self) {
        for state in &self.custody_states {
            let Some(block) = self.blocks.get(&state.chain) else {
                continue;
            };
            let approved = match &state.approved_outcome {
                Some(Observed::Known(addr)) => Observed::Known(*addr),
                Some(Observed::Unavailable(r)) => Observed::Unavailable(copy_unavailable_reason(r)),
                None => Observed::Unavailable(UnavailableReason::MissingWitness),
            };
            let operators = if let Some(reason) = &state.logs_failed {
                Observed::Unavailable(copy_unavailable_reason(reason))
            } else {
                let mut active = Vec::new();
                let mut failed: Option<UnavailableReason> = None;
                for (&op, &call_id) in &state.operator_calls {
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
        let mut balance_keys: BTreeSet<(Chain, Address, AssetId)> = BTreeSet::new();
        let mut allowance_keys: BTreeSet<(Chain, Address, Address, Address)> = BTreeSet::new();
        let mut nft_keys: BTreeSet<(Chain, Address, U256)> = BTreeSet::new();

        self.collect_account_tail_keys(&mut balance_keys);
        self.collect_instance_tail_keys(&mut balance_keys, &mut allowance_keys, &mut nft_keys);

        for (chain, holder, asset) in balance_keys {
            let kind = balance_read_kind(holder, asset);
            let id = ReadCallId::of(chain, &kind);
            self.tail_requests
                .entry(chain)
                .or_default()
                .balances
                .push((holder, asset, id));
        }
        for (chain, holder, token, spender) in allowance_keys {
            let kind = ReadKind::EthCall {
                target: token,
                calldata: encode_two_addr_call(ERC20_ALLOWANCE_SELECTOR, holder, spender),
            };
            let id = ReadCallId::of(chain, &kind);
            self.tail_requests
                .entry(chain)
                .or_default()
                .allowances
                .push((holder, token, spender, id));
        }
        for (chain, collection, token_id) in nft_keys {
            if self
                .nft_approvals
                .contains_key(&(chain, collection, token_id))
            {
                continue;
            }
            let kind = ReadKind::EthCall {
                target: collection,
                calldata: encode_u256_call(ERC721_GET_APPROVED_SELECTOR, token_id),
            };
            let id = ReadCallId::of(chain, &kind);
            self.tail_requests
                .entry(chain)
                .or_default()
                .nft_approvals
                .push((collection, token_id, id));
        }
    }

    fn collect_account_tail_keys(&self, balance_keys: &mut BTreeSet<(Chain, Address, AssetId)>) {
        let mut holders_by_chain: BTreeMap<Chain, BTreeSet<Address>> = BTreeMap::new();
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
                    holders_by_chain.entry(chain).or_default().insert(addr);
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
                .or_default()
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
        balance_keys: &mut BTreeSet<(Chain, Address, AssetId)>,
        allowance_keys: &mut BTreeSet<(Chain, Address, Address, Address)>,
        nft_keys: &mut BTreeSet<(Chain, Address, U256)>,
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
            collect_action_tail_keys(inst, &scope, balance_keys, allowance_keys, nft_keys);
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
            let mut batch_calls: BTreeMap<ReadCallId, ReadCall> = BTreeMap::new();
            if let Some(reqs) = self.tail_requests.get_mut(&chain) {
                reqs.emitted = true;
                for &(holder, asset, id) in &reqs.balances {
                    if !self.answered.contains_key(&id) {
                        let kind = balance_read_kind(holder, asset);
                        batch_calls.entry(id).or_insert(ReadCall { id, kind });
                    }
                }
                for &(holder, token, spender, id) in &reqs.allowances {
                    if !self.answered.contains_key(&id) {
                        let kind = ReadKind::EthCall {
                            target: token,
                            calldata: encode_two_addr_call(
                                ERC20_ALLOWANCE_SELECTOR,
                                holder,
                                spender,
                            ),
                        };
                        batch_calls.entry(id).or_insert(ReadCall { id, kind });
                    }
                }
                for &(collection, token_id, id) in &reqs.nft_approvals {
                    if !self.answered.contains_key(&id) {
                        let kind = ReadKind::EthCall {
                            target: collection,
                            calldata: encode_u256_call(ERC721_GET_APPROVED_SELECTOR, token_id),
                        };
                        batch_calls.entry(id).or_insert(ReadCall { id, kind });
                    }
                }
            }
            if batch_calls.is_empty() {
                self.apply_tail_results(chain);
                continue;
            }
            let expected: BTreeSet<ReadCallId> = batch_calls.keys().copied().collect();
            let calls: Vec<ReadCall> = batch_calls.into_values().collect();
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
        for &(holder, asset, id) in &reqs.balances {
            let val = decode_u256_outcome(self.answered.get(&id));
            self.balances.insert((chain, holder, asset), val);
        }
        for &(holder, token, spender, id) in &reqs.allowances {
            let val = decode_u256_outcome(self.answered.get(&id));
            self.allowances.insert((chain, holder, token, spender), val);
        }
        for &(collection, token_id, id) in &reqs.nft_approvals {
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

fn build_instance_state<'a>(
    strategy: &'a CompiledStrategy,
    records: &'a StateSnapshot,
    addr: &'a ResourceAddress,
    desired: &'a DesiredResource,
    contract_maps_cache: &mut HashMap<(&'a str, Chain), Arc<ContractMaps>>,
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
    let remaining_reads = (0..obs_recipe.reads.len()).collect();

    Ok(InstanceState {
        address: addr,
        desired,
        provider,
        resource,
        obs_recipe,
        holder,
        bound_id,
        binding_operators,
        attrs,
        contract_maps,
        resolved_reads: BTreeMap::new(),
        resolved_vars: BTreeMap::new(),
        var_failures: BTreeMap::new(),
        read_call_ids: BTreeMap::new(),
        owned_ids_candidates: BTreeMap::new(),
        remaining_reads,
    })
}

fn collect_action_tail_keys(
    inst: &InstanceState<'_>,
    scope: &Scope<'_>,
    balance_keys: &mut BTreeSet<(Chain, Address, AssetId)>,
    allowance_keys: &mut BTreeSet<(Chain, Address, Address, Address)>,
    nft_keys: &mut BTreeSet<(Chain, Address, U256)>,
) {
    let chain = inst.desired.chain;
    let holder = inst.holder;
    for ((act_chain, _), action) in &inst.resource.actions {
        if *act_chain != chain {
            continue;
        }
        for flow in &action.consumes {
            if !expr_uses_plan_or_quote(&flow.asset)
                && let Ok(RecipeValue::Asset(asset)) = eval(&flow.asset, scope)
            {
                balance_keys.insert((chain, holder, asset));
            }
        }
        for approve in &action.approves {
            if expr_uses_plan_or_quote(&approve.asset) || expr_uses_plan_or_quote(&approve.spender)
            {
                continue;
            }
            let token_opt = match eval(&approve.asset, scope) {
                Ok(RecipeValue::Asset(asset)) => {
                    balance_keys.insert((chain, holder, asset));
                    asset_address(asset)
                }
                Ok(RecipeValue::Address(addr)) => Some(addr),
                _ => None,
            };
            let Ok(RecipeValue::Address(spender)) = eval(&approve.spender, scope) else {
                continue;
            };
            if let Some(token) = token_opt {
                match approve.standard {
                    TokenStandard::Erc20 => {
                        allowance_keys.insert((chain, holder, token, spender));
                    }
                    TokenStandard::Erc721 => {
                        if !expr_uses_plan_or_quote(&approve.amount)
                            && let Ok(RecipeValue::Uint(token_id)) = eval(&approve.amount, scope)
                        {
                            nft_keys.insert((chain, token, token_id));
                        }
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
        Some(ReadOutcome::Returned(bytes)) => call_output_shape(call_expr).map_or(
            Observed::Unavailable(UnavailableReason::ViewCallReverted),
            |shape| {
                decode_outputs(bytes.as_ref(), shape).map_or(
                    Observed::Unavailable(UnavailableReason::ViewCallReverted),
                    Observed::Known,
                )
            },
        ),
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

/// Zero-clone lookup over either owned or borrowed answered [`ReadOutcome`] maps.
#[derive(Clone, Copy)]
pub(crate) enum OutcomeLookup<'a> {
    Owned(&'a BTreeMap<ReadCallId, ReadOutcome>),
    Borrowed(&'a BTreeMap<ReadCallId, &'a ReadOutcome>),
}

impl<'a> OutcomeLookup<'a> {
    #[must_use]
    pub(crate) fn get(self, id: &ReadCallId) -> Option<&'a ReadOutcome> {
        match self {
            Self::Owned(map) => map.get(id),
            Self::Borrowed(map) => map.get(id).copied(),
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

pub(crate) fn evaluate_pin_step(
    req: &PinRequirement,
    provider: &CompiledProvider,
    chain: Chain,
    target: Address,
    answered: &BTreeMap<ReadCallId, ReadOutcome>,
    metamorphic: MetamorphicPolicy,
) -> PinStepOutcome {
    match req {
        PinRequirement::Manifest(id) => provider
            .namespaces
            .contract_by_id_str(id.as_str(), chain)
            .map_or(PinStepOutcome::Failed, |contract| {
                verify_manifest_contract_step(
                    contract,
                    target,
                    chain,
                    OutcomeLookup::Owned(answered),
                    metamorphic,
                )
            }),
        PinRequirement::CloneOf {
            impl_address,
            impl_id,
        } => verify_clone_pin_step(
            provider,
            chain,
            target,
            *impl_address,
            impl_id.as_str(),
            answered,
            metamorphic,
        ),
        PinRequirement::AttestedBy { by } => {
            verify_simple_code_pin(chain, target, answered, metamorphic, |_| {
                Some(CodeIdentity::Attested { by: *by })
            })
        }
        PinRequirement::B20 => {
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
        PinRequirement::Observed => {
            verify_simple_code_pin(chain, target, answered, metamorphic, |code| {
                Some(CodeIdentity::Observed(keccak256(code)))
            })
        }
    }
}

fn verify_simple_code_pin(
    chain: Chain,
    target: Address,
    answered: &BTreeMap<ReadCallId, ReadOutcome>,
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
    answered: &BTreeMap<ReadCallId, ReadOutcome>,
    metamorphic: MetamorphicPolicy,
) -> PinStepOutcome {
    let Some(impl_contract) = provider.namespaces.contract_by_id_str(impl_id, chain) else {
        return PinStepOutcome::Failed;
    };
    let target_code_call = ReadCall::new(chain, ReadKind::Code { address: target });
    let target_outcome = answered.get(&target_code_call.id);
    let impl_step = verify_manifest_contract_step(
        impl_contract,
        impl_address,
        chain,
        OutcomeLookup::Owned(answered),
        metamorphic,
    );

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

fn collect_ready_reads(inst: &InstanceState<'_>) -> Vec<usize> {
    let mut ready = Vec::new();
    for &read_idx in &inst.remaining_reads {
        let Some(read_spec) = inst.obs_recipe.reads.get(read_idx) else {
            continue;
        };
        let mut dep_ready = |node: &Node| match node {
            Node::Slot(Slot::Read(dep)) => inst.resolved_reads.contains_key(dep.as_str()),
            Node::Slot(Slot::Var(dep)) => {
                inst.resolved_vars.contains_key(dep.as_str())
                    || inst.var_failures.contains_key(dep.as_str())
            }
            _ => true,
        };
        let call_ok = read_spec
            .call()
            .is_none_or(|call| provider_call_all_nodes(call, &mut dep_ready));
        let fe_ok = call_ok
            && read_spec
                .for_each
                .as_ref()
                .is_none_or(|fe| expr_all_nodes(fe, &mut dep_ready));
        if fe_ok {
            ready.push(read_idx);
        }
    }
    ready
}

fn refresh_ready_observe_vars(
    inst: &mut InstanceState<'_>,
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
    for (name, expr) in &inst.obs_recipe.vars {
        if inst.resolved_vars.contains_key(name.as_str())
            || inst.var_failures.contains_key(name.as_str())
        {
            continue;
        }
        if inst.resource.header.spec.identity == IdentityKind::Bound
            && inst.bound_id.is_none()
            && inst.obs_recipe.vars_using_self_id.contains(name.as_str())
        {
            inst.var_failures.insert(
                String::from(name.as_str()),
                UnavailableReason::MissingWitness,
            );
            continue;
        }
        let deps_ready = expr_all_nodes(expr, &mut |node| match node {
            Node::Slot(Slot::Read(dep)) => inst.resolved_reads.contains_key(dep.as_str()),
            Node::Slot(Slot::Var(dep)) => {
                inst.resolved_vars.contains_key(dep.as_str())
                    || inst.var_failures.contains_key(dep.as_str())
            }
            _ => true,
        });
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

fn extract_for_each_entries(val: RecipeValue) -> Vec<(String, RecipeValue)> {
    match val {
        RecipeValue::Map(entries) => entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        RecipeValue::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            if items
                .iter()
                .all(|item| matches!(item, RecipeValue::Uint(_)))
            {
                let mut seen = HashSet::with_capacity(items.len());
                for item in items {
                    if let RecipeValue::Uint(u) = item
                        && seen.insert(u)
                    {
                        out.push((u.to_string(), RecipeValue::Uint(u)));
                    }
                }
                return out;
            }
            if items
                .iter()
                .all(|item| matches!(item, RecipeValue::Address(_)))
            {
                let mut seen = HashSet::with_capacity(items.len());
                for item in items {
                    if let RecipeValue::Address(a) = item
                        && seen.insert(a)
                    {
                        out.push((a.to_checksum(None), RecipeValue::Address(a)));
                    }
                }
                return out;
            }
            let mut seen = HashSet::with_capacity(items.len());
            for (idx, item) in items.into_iter().enumerate() {
                let key = match &item {
                    RecipeValue::Uint(u) => u.to_string(),
                    RecipeValue::Address(a) => a.to_checksum(None),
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

fn finalize_one_resource(
    inst: &mut InstanceState<'_>,
    block: &BlockRef,
    max_slippage_bps: Bps,
) -> ResourceObservation {
    let mut read_map = std::mem::take(&mut inst.resolved_reads);
    if let Some(id) = inst.bound_id {
        read_map.insert(
            String::from(BOUND_ID_READ_KEY),
            ReadEntry::Single(Observed::Known(AbiValue::Uint(id, 256))),
        );
    }
    let read_values = ReadValues::from(read_map);
    let reads_ref = ReadMapRef::Values(&read_values);
    let (vars, var_failures) = if inst.obs_recipe.vars.is_empty() {
        (BTreeMap::new(), BTreeMap::new())
    } else {
        eval_vars_block(
            &inst.obs_recipe.vars,
            inst,
            block,
            max_slippage_bps,
            reads_ref,
        )
    };
    let scope = make_observe_scope(inst, block, max_slippage_bps, reads_ref, Some(&vars));

    // Bound resource without a binding has present = Known(false) (design §5.1 step 1).
    let present =
        if inst.resource.header.spec.identity == IdentityKind::Bound && inst.bound_id.is_none() {
            Observed::Known(false)
        } else {
            eval_bool_observed(&inst.obs_recipe.present, &scope, reads_ref, &var_failures)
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
        let obs_attr = eval_state_attr(expr, kind, &scope, reads_ref, &var_failures);
        attrs.insert(attr_name, obs_attr);
    }

    let absorbs = inst
        .resource
        .absorbs
        .get(&inst.desired.chain)
        .map(|compiled| eval_absorbs_observed(compiled, &scope, reads_ref, &var_failures));

    let discovered = inst
        .obs_recipe
        .discover
        .as_ref()
        .map(|disc| eval_discover_observed(&disc.ids, &scope, reads_ref, &var_failures));

    let mut origin_assets: BTreeMap<Address, Vec<AssetId>> = BTreeMap::new();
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

    inst.resolved_vars = vars;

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

fn eval_vars_block(
    var_specs: &[(String, TypedExpr)],
    inst: &InstanceState<'_>,
    block: &BlockRef,
    max_slippage_bps: Bps,
    reads: ReadMapRef<'_>,
) -> (
    BTreeMap<String, RecipeValue>,
    BTreeMap<String, UnavailableReason>,
) {
    let mut vars = BTreeMap::new();
    let mut failures = BTreeMap::new();
    for (name, expr) in var_specs {
        let scope = make_observe_scope(inst, block, max_slippage_bps, reads, Some(&vars));
        match eval(expr, &scope) {
            Ok(val) => {
                vars.insert(String::from(name.as_str()), val);
            }
            Err(err) => {
                let reason = recipe_error_to_unavailable(&err, reads, None, Some(&failures));
                failures.insert(String::from(name.as_str()), reason);
            }
        }
    }
    (vars, failures)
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
            if bytes.len() == 32 {
                Observed::Known(U256::from_be_slice(bytes.as_ref()))
            } else {
                Observed::Unavailable(UnavailableReason::ViewCallReverted)
            }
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
            if raw.len() == 32
                && let (Some(pad), Some(addr)) = (raw.get(..12), raw.get(12..32))
                && pad.iter().all(|&b| b == 0)
            {
                Observed::Known(Address::from_slice(addr))
            } else {
                Observed::Unavailable(UnavailableReason::ViewCallReverted)
            }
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
                && let (Some(pad), Some(&last)) = (raw.get(..31), raw.get(31))
                && pad.iter().all(|&b| b == 0)
                && last <= 1
            {
                Observed::Known(last == 1)
            } else {
                Observed::Unavailable(UnavailableReason::ViewCallReverted)
            }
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
}
