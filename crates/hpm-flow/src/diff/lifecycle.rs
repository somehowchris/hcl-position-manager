//! The lifecycle table of the typed diff (design §5.4.1; DD-40, DD-45).
//!
//! [`classify`] is one exhaustive `match` over `(desired, binding, present, pending, custody)`
//! whose arms follow the table's rows, so the first matching row wins: a pending position
//! first, then one whose presence is unavailable, then the rest. A desired bound position with
//! no binding is decided by the ids discovery found (DD-40), and so is the create of a replace;
//! a managed position the chain holds goes on to the per-attribute rules (`attr.rs`).

use std::collections::hash_map::Entry as HashMapEntry;
use std::collections::{BTreeSet, HashMap, HashSet};

use alloy_primitives::{Address, U256};
use hpm_domain::{Chain, ResourceAddress, ResourceTypeRef, RunId, UnavailableReason};
use hpm_execution_ir::model::{
    ApplyRun, AttrName, BindingIdentity, BindingRecord, BucketDestination, ChainObservation,
    DesiredResource, DestroyMode, Discovery, Fungibility, IdentityKind, IntentKind, Management,
    NftCustody, Observed, ObservedState, PendingKind, PendingState, RequestQuantity,
    ResourceObservation, ResourceSpec, ResourceSpecs, RunState, StateOp, StateSnapshot,
    TransitionKey,
};

use super::attr::{self, Change, Outcome};
use crate::error::{DiffError, Exposure, ImportReason, Mismatch, Unobserved};

/// What the table decides for one position.
#[derive(Debug)]
pub(super) enum Verdict {
    /// The position cannot be planned.
    Blocked(DiffError),
    /// The position's changes, or the rule that blocks it as a whole, with the custody that
    /// holds back every transition of an exposed position.
    Changes(Result<Outcome, DiffError>, Custody),
    /// Stop managing the position and leave it on chain (`destroy = "unmanage"`).
    Unmanage,
    /// Drop the binding of a managed position the chain no longer holds.
    Forget,
    /// Desired, and nothing to do (converged, or left to a policy leg to create).
    Unchanged,
    /// Neither desired nor managed: the diff says nothing about it.
    Nothing,
}

/// Whether someone besides the holder may move or claim a bound position's NFT (DD-45).
///
/// `Clean` for a derived position. A bound one is `Exposed` while its NFT has an approved
/// address or its holder an approved operator on the collection (`E6113`), and also while
/// either cannot be read or the binding names no collection to read them from (`E6001`):
/// custody that is not known fails closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Custody {
    /// Only the holder can move or claim it.
    Clean,
    /// Someone else may, or it is not known that no one can.
    Exposed(Exposure),
}

/// The binding of a position, as the table sees it.
#[derive(Clone, Debug)]
enum Binding<'a> {
    /// No binding.
    None,
    /// A managed binding.
    Managed(&'a BindingRecord),
    /// An unmanaged binding.
    Unmanaged,
    /// A binding of another chain or resource type than the desired position declares
    /// (design §5.3.4): the store does not describe this position.
    Mismatched(Mismatch),
}

/// Whether the chain holds the position, with the observation that says so.
#[derive(Clone, Copy, Debug)]
enum Present<'a> {
    /// `present` is known true.
    Yes(&'a ResourceObservation),
    /// `present` is known false.
    No(&'a ResourceObservation),
    /// `present` failed its code pin (`E6101`).
    CodePin,
    /// `present` could not be read (`E6001`).
    Unavailable,
    /// The observation has no entry for the position at all.
    NotObserved,
}

/// Whether an outstanding transaction or an active run touches the position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pending {
    /// It does: the position is blocked (`E6106`).
    Yes,
    /// It does not.
    No,
}

/// Claims recorded for one `(type_ref, chain, nft_id)` across `records.bindings`.
#[derive(Debug)]
enum BoundClaim<'a> {
    /// Claimed only by unmanaged binding(s).
    UnmanagedOnly,
    /// Claimed by a single managed binding (avoids a heap `Vec` in the common unshared case).
    ManagedOne(&'a ResourceAddress),
    /// Claimed by two or more managed bindings, in ascending address order (`E6104 SharedId`).
    ManagedMany(Vec<&'a ResourceAddress>),
}

/// The inputs every position of one diff reads, indexed once.
#[derive(Debug)]
pub(super) struct Inputs<'a> {
    /// Provider specs by resource type.
    specs: &'a ResourceSpecs,
    /// What outstanding transactions and active runs touch.
    touched: Touched<'a>,
    /// Every bound NFT id claimed by any binding (managed or unmanaged) of `(type_ref, chain)`,
    /// together with the managed positions bound to it in ascending address order.
    bound_claims: HashMap<(&'a ResourceTypeRef, Chain, U256), BoundClaim<'a>>,
    /// Lazily indexed per-spec `followed_by` dependency graphs reused across positions.
    followed_by_graphs: HashMap<&'a ResourceTypeRef, attr::FollowedByGraph<'a>>,
}

impl<'a> Inputs<'a> {
    /// Indexes the records once for every position.
    pub(super) fn new(specs: &'a ResourceSpecs, records: &'a StateSnapshot) -> Self {
        let mut bound_claims: HashMap<(&'a ResourceTypeRef, Chain, U256), BoundClaim<'a>> =
            HashMap::new();
        for (address, binding) in &records.bindings {
            if let BindingIdentity::Bound { id } = binding.identity {
                let key = (&binding.type_ref, binding.chain, id);
                match bound_claims.entry(key) {
                    HashMapEntry::Vacant(slot) => {
                        let claim = match binding.management {
                            Management::Managed => BoundClaim::ManagedOne(address),
                            Management::Unmanaged => BoundClaim::UnmanagedOnly,
                        };
                        slot.insert(claim);
                    }
                    HashMapEntry::Occupied(mut slot) => {
                        if binding.management == Management::Managed {
                            let claim = slot.get_mut();
                            match claim {
                                BoundClaim::UnmanagedOnly => {
                                    *claim = BoundClaim::ManagedOne(address);
                                }
                                BoundClaim::ManagedOne(first) => {
                                    *claim = BoundClaim::ManagedMany(vec![*first, address]);
                                }
                                BoundClaim::ManagedMany(positions) => {
                                    positions.push(address);
                                }
                            }
                        }
                    }
                }
            }
        }
        Self {
            specs,
            touched: Touched::new(records),
            bound_claims,
            followed_by_graphs: HashMap::new(),
        }
    }

    /// The spec of `type_ref`; `E2100` when no provider declares it.
    fn spec(&self, type_ref: &ResourceTypeRef) -> Result<&'a ResourceSpec, DiffError> {
        self.specs
            .get(type_ref)
            .ok_or_else(|| DiffError::UnknownType(type_ref.clone()))
    }

    /// `E6104` when another managed binding of the same resource type and chain records the
    /// binding's NFT id: the store does not say which position the NFT is, so no transition
    /// moves it. Unmanaged bindings do not count, because a forgotten or unmanaged binding
    /// stays in the store when its NFT is imported again under another name (design §8.3).
    fn unshared(&self, binding: &BindingRecord) -> Result<(), DiffError> {
        let BindingIdentity::Bound { id } = binding.identity else {
            return Ok(());
        };
        match self
            .bound_claims
            .get(&(&binding.type_ref, binding.chain, id))
        {
            Some(BoundClaim::ManagedMany(positions)) => {
                Err(DiffError::ImportRequired(ImportReason::SharedId {
                    id,
                    positions: positions.iter().copied().cloned().collect(),
                }))
            }
            Some(BoundClaim::UnmanagedOnly | BoundClaim::ManagedOne(_)) | None => Ok(()),
        }
    }
}

/// Classifies the position at `address`, desired as `desired` (if it is), by the lifecycle
/// table.
pub(super) fn classify(
    inputs: &mut Inputs<'_>,
    address: &ResourceAddress,
    desired: Option<&DesiredResource>,
    binding: Option<&BindingRecord>,
    observed: &ObservedState,
) -> Verdict {
    let Some(chain) = desired
        .map(|desired| desired.chain)
        .or_else(|| binding.map(|binding| binding.chain))
    else {
        return Verdict::Nothing;
    };
    let on_chain = observed.chains.get(&chain);
    let observation = on_chain.and_then(|on_chain| on_chain.resources.get(address));
    let row = (
        desired,
        binding_of(desired, binding),
        present(observation),
        inputs.touched.touches(address, chain),
        custody(binding, on_chain),
    );
    match row {
        (_, _, _, Pending::Yes, _) => Verdict::Blocked(DiffError::Pending),
        (_, _, Present::CodePin, Pending::No, _) => Verdict::Blocked(DiffError::CodePin),
        (_, _, Present::Unavailable, Pending::No, _) => unknown_presence(),
        // The last row ("nothing"), ahead of a missing observation: a position that is neither
        // declared nor managed needs no observation, so the observer may leave it unread.
        (None, Binding::None | Binding::Unmanaged | Binding::Mismatched(_), _, Pending::No, _) => {
            Verdict::Nothing
        }
        (_, _, Present::NotObserved, Pending::No, _) => unknown_presence(),
        (Some(desired), Binding::None, Present::No(observation), Pending::No, _) => {
            or_blocked(create_unbound(inputs, desired, observation))
        }
        (Some(_), Binding::None, Present::Yes(_), Pending::No, _) => import(ImportReason::Held),
        // Two rows: custody `Clean` diffs every attribute; `Exposed` holds back every
        // transition and blocks it with the policy's harvests (`E6113`, DD-45).
        (
            Some(desired),
            Binding::Managed(binding),
            Present::Yes(observation),
            Pending::No,
            custody,
        ) => converge(inputs, desired, binding, observation, custody),
        (Some(desired), Binding::Managed(binding), Present::No(observation), Pending::No, _) => {
            or_blocked(recreate(inputs, desired, binding, observation))
        }
        (Some(_), Binding::Unmanaged, _, Pending::No, _) => import(ImportReason::Unmanaged),
        (Some(_), Binding::Mismatched(mismatch), _, Pending::No, _) => {
            import(ImportReason::Mismatched(mismatch))
        }
        // Two rows: custody `Clean` destroys; `Exposed` blocks the destroy (`E6113`). Both
        // unmanage a resource whose provider says `destroy = "unmanage"`.
        (None, Binding::Managed(binding), Present::Yes(observation), Pending::No, custody) => {
            remove(inputs, binding, observation, custody)
        }
        (None, Binding::Managed(_), Present::No(_), Pending::No, _) => Verdict::Forget,
    }
}

/// The table's verdict, or the block a row's rule raised.
fn or_blocked(verdict: Result<Verdict, DiffError>) -> Verdict {
    verdict.unwrap_or_else(Verdict::Blocked)
}

/// `E6104`: the position must be imported.
const fn import(reason: ImportReason) -> Verdict {
    Verdict::Blocked(DiffError::ImportRequired(reason))
}

/// `E6001`: whether the position exists is not known.
const fn unknown_presence() -> Verdict {
    Verdict::Blocked(DiffError::Unobserved(Unobserved::Presence))
}

/// The binding column: none, managed, unmanaged, or one that does not describe the desired
/// position.
fn binding_of<'a>(
    desired: Option<&DesiredResource>,
    binding: Option<&'a BindingRecord>,
) -> Binding<'a> {
    let Some(binding) = binding else {
        return Binding::None;
    };
    if let Some(mismatch) = desired.and_then(|desired| mismatch(desired, binding)) {
        return Binding::Mismatched(mismatch);
    }
    match binding.management {
        Management::Managed => Binding::Managed(binding),
        Management::Unmanaged => Binding::Unmanaged,
    }
}

/// The first of the chain, provider file, resource name and provider file digest in which
/// `binding` differs from the desired position, if any (design §5.3.4: the whole `type_ref`
/// must match). The observation is read on the declared chain, so a binding of another chain
/// does not describe the position either.
fn mismatch(desired: &DesiredResource, binding: &BindingRecord) -> Option<Mismatch> {
    let (declared, recorded) = (&desired.type_ref, &binding.type_ref);
    if desired.chain != binding.chain {
        Some(Mismatch::Chain {
            recorded: binding.chain,
            declared: desired.chain,
        })
    } else if declared.module_source != recorded.module_source {
        Some(Mismatch::ModuleSource(recorded.module_source.clone()))
    } else if declared.resource != recorded.resource {
        Some(Mismatch::Resource(recorded.resource.clone()))
    } else if declared.module_sha256 != recorded.module_sha256 {
        Some(Mismatch::ModuleDigest {
            recorded: recorded.module_sha256,
            declared: declared.module_sha256,
        })
    } else {
        None
    }
}

/// The present column.
const fn present(observation: Option<&ResourceObservation>) -> Present<'_> {
    match observation {
        Some(
            observation @ ResourceObservation {
                present: Observed::Known(true),
                ..
            },
        ) => Present::Yes(observation),
        Some(
            observation @ ResourceObservation {
                present: Observed::Known(false),
                ..
            },
        ) => Present::No(observation),
        Some(ResourceObservation {
            present: Observed::Unavailable(UnavailableReason::CodePin),
            ..
        }) => Present::CodePin,
        Some(ResourceObservation {
            present: Observed::Unavailable(_),
            ..
        }) => Present::Unavailable,
        None => Present::NotObserved,
    }
}

/// The custody column (DD-45): read at `(collection, id)` of a bound binding, where the
/// binding's operator scan names the collection.
fn custody(binding: Option<&BindingRecord>, on_chain: Option<&ChainObservation>) -> Custody {
    let Some(BindingRecord {
        identity: BindingIdentity::Bound { id },
        operators: scan,
        ..
    }) = binding
    else {
        return Custody::Clean;
    };
    let Some(scan) = scan else {
        return Custody::Exposed(Exposure::NoCollection);
    };
    let observed = on_chain.and_then(|on_chain| on_chain.nft_custody.get(&(scan.collection, *id)));
    let Some(NftCustody {
        approved: Observed::Known(approved),
        operators: Observed::Known(operators),
        ..
    }) = observed
    else {
        return Custody::Exposed(Exposure::Unknown);
    };
    let approved = (*approved != Address::ZERO).then_some(*approved);
    if approved.is_none() && operators.is_empty() {
        Custody::Clean
    } else {
        Custody::Exposed(Exposure::Approved {
            approved,
            operators: operators.iter().copied().collect(),
        })
    }
}

/// A desired position with no binding that the chain does not hold (row 3): created when
/// [`new_position`] allows it; otherwise a bound one has nothing to manage and a derived one is
/// left to a policy leg.
fn create_unbound(
    inputs: &Inputs<'_>,
    desired: &DesiredResource,
    observation: &ResourceObservation,
) -> Result<Verdict, DiffError> {
    let spec = inputs.spec(&desired.type_ref)?;
    match (
        new_position(inputs, desired, spec, observation)?,
        spec.identity,
    ) {
        (Some(quantity), _) => Ok(Verdict::Changes(
            Ok(Outcome::single(Change::create(quantity))),
            Custody::Clean,
        )),
        (None, IdentityKind::Bound) => {
            Err(DiffError::ImportRequired(ImportReason::NothingToManage))
        }
        (None, IdentityKind::Derived) => Ok(Verdict::Unchanged),
    }
}

/// What a create of a declared position that no binding describes yet is funded with (row 3,
/// and the create of a replace): `attr::create_quantity`, once a bound position's discovery
/// found no id that a binding does not claim (DD-40, "only an empty discovery allows
/// `Create`"). `None` when nothing funds it.
fn new_position(
    inputs: &Inputs<'_>,
    desired: &DesiredResource,
    spec: &ResourceSpec,
    observation: &ResourceObservation,
) -> Result<Option<RequestQuantity>, DiffError> {
    if spec.identity == IdentityKind::Bound {
        let unbound = unbound_ids(inputs, desired, spec, observation)?;
        if !unbound.is_empty() {
            return Err(DiffError::ImportRequired(ImportReason::Unbound(unbound)));
        }
    }
    let quantity = attr::create_quantity(desired, spec)?;
    if quantity.is_some() {
        attr::create_code_pin_block(desired, spec, observation)?;
    }
    Ok(quantity)
}

/// The ids discovery found for a desired bound position that no binding of the same resource
/// type on the same chain claims (DD-40).
///
/// Only bindings of the same type count: an id is a number per collection, and the type is the
/// diff's proxy for the collection of a position that has no binding yet, so a binding of
/// another collection with an equal id must not hide an unbound one. A resource whose provider
/// declares no discovery is never created; a declared discovery that is unavailable or missing
/// fails closed.
fn unbound_ids(
    inputs: &Inputs<'_>,
    desired: &DesiredResource,
    spec: &ResourceSpec,
    observation: &ResourceObservation,
) -> Result<BTreeSet<U256>, DiffError> {
    let ids = match (spec.discovery, &observation.discovered) {
        (Discovery::Absent, _) => {
            return Err(DiffError::ImportRequired(ImportReason::NoDiscovery));
        }
        (Discovery::Declared, Some(Observed::Known(ids))) => ids,
        (Discovery::Declared, Some(Observed::Unavailable(_)) | None) => {
            return Err(DiffError::Unobserved(Unobserved::Discovery));
        }
    };
    Ok(ids
        .iter()
        .copied()
        .filter(|&id| {
            !inputs
                .bound_claims
                .contains_key(&(&desired.type_ref, desired.chain, id))
        })
        .collect())
}

/// A desired, managed position the chain holds (rows 5 and 6): replaced when an identity
/// attribute differs, else diffed attribute by attribute.
///
/// A rule that blocks the whole position still travels with the custody, so an exposed position
/// keeps its custody entry (and its harvest stays blocked) whatever else is wrong with it.
fn converge(
    inputs: &mut Inputs<'_>,
    desired: &DesiredResource,
    binding: &BindingRecord,
    observation: &ResourceObservation,
    custody: Custody,
) -> Verdict {
    let outcome = inputs.unshared(binding).and_then(|()| {
        let spec = inputs.spec(&desired.type_ref)?;
        if let Some(attr) = attr::identity_mismatch(desired, spec, observation)? {
            replace(inputs, desired, spec, observation, attr)
        } else {
            attr::converge(
                desired,
                spec,
                observation,
                binding,
                &mut inputs.followed_by_graphs,
            )
        }
    });
    Verdict::Changes(outcome, custody)
}

/// A replace for differing identity attribute `attr` (design §5.4.1): destroy the whole
/// observed position, then create the declared one.
///
/// The create follows row 3's rule ([`new_position`]). When that rule refuses a bound position
/// (discovery found an unbound id or is not known, or nothing funds it), the whole replace is
/// blocked and the old position stays: a destroy alone would withdraw a position the strategy
/// still declares, which no later plan could create either. A derived position without funding
/// is only destroyed, and a policy leg funds the new one, as in row 3. The create joins the
/// destroy's round or follows in a later one; that is the intent builder's decision (DD-07).
fn replace(
    inputs: &Inputs<'_>,
    desired: &DesiredResource,
    spec: &ResourceSpec,
    observation: &ResourceObservation,
    attr: &AttrName,
) -> Result<Outcome, DiffError> {
    let destroy = Change::replace(
        attr,
        TransitionKey::Destroy,
        attr::whole(spec, observation)?,
    );
    let create = match (
        new_position(inputs, desired, spec, observation)?,
        spec.identity,
    ) {
        (Some(quantity), _) => Ok(Some(Change::replace(attr, TransitionKey::Create, quantity))),
        (None, IdentityKind::Derived) => Ok(None),
        (None, IdentityKind::Bound) => Err(DiffError::ImportRequired(
            ImportReason::ReplaceUnfunded(attr.clone()),
        )),
    }?;
    Ok(Outcome {
        changes: core::iter::once(destroy).chain(create).collect(),
        ..Outcome::default()
    })
}

/// A desired, managed position the chain no longer holds (row 7): a derived fungible balance
/// that went out of band is created again; any other position is absent (`E6102`).
fn recreate(
    inputs: &Inputs<'_>,
    desired: &DesiredResource,
    binding: &BindingRecord,
    observation: &ResourceObservation,
) -> Result<Verdict, DiffError> {
    let spec = inputs.spec(&desired.type_ref)?;
    if (spec.identity, spec.fungibility) != (IdentityKind::Derived, Fungibility::Fungible) {
        return Err(DiffError::Absent);
    }
    let create = attr::create_quantity(desired, spec)?;
    if create.is_some() {
        attr::create_code_pin_block(desired, spec, observation)?;
    }
    let outcome = Outcome {
        changes: create.map(Change::create).into_iter().collect(),
        drift_blocked: Vec::new(),
        basis: attr::absent_basis(spec, binding)?,
    };
    Ok(Verdict::Changes(Ok(outcome), Custody::Clean))
}

/// A managed position the strategy no longer declares and the chain holds (rows 9 and 10):
/// destroyed as a whole (`destroy = "action"`, blocked while exposed) or unmanaged. As in
/// [`converge`], a block travels with the custody.
fn remove(
    inputs: &Inputs<'_>,
    binding: &BindingRecord,
    observation: &ResourceObservation,
    custody: Custody,
) -> Verdict {
    match inputs.spec(&binding.type_ref) {
        Ok(ResourceSpec {
            destroy: DestroyMode::Unmanage,
            ..
        }) => Verdict::Unmanage,
        Ok(spec) => {
            let destroy = inputs
                .unshared(binding)
                .and_then(|()| attr::whole(spec, observation))
                .map(|quantity| Outcome::single(Change::destroy(quantity)));
            Verdict::Changes(destroy, custody)
        }
        Err(error) => Verdict::Changes(Err(error), custody),
    }
}

/// The positions an outstanding transaction or an active run touches (design §5.4.1
/// "Pending").
///
/// A pending record is outstanding until it is settled, reverted, dropped or abandoned; a run
/// is active until it finishes or aborts. An outstanding record touches the positions its kind
/// names and those of its run; an active run touches the positions its intents and buckets
/// name. An outstanding record that names no position and whose run is not in the records
/// touches every position on its chain, so a store that lost a run fails closed.
const fn chain_bit(chain: Chain) -> u8 {
    match chain {
        Chain::EthereumMainnet => 1 << 0,
        Chain::Base => 1 << 1,
        Chain::Optimism => 1 << 2,
        Chain::ArbitrumOne => 1 << 3,
    }
}

#[derive(Debug)]
struct Touched<'a> {
    /// Positions touched by name.
    positions: HashSet<&'a ResourceAddress>,
    /// Bitmask of chains every position of which is touched.
    chains_mask: u8,
}

impl<'a> Touched<'a> {
    /// Indexes the outstanding records and active runs of `records`.
    fn new(records: &'a StateSnapshot) -> Self {
        let has_outstanding = records
            .pending
            .iter()
            .any(|record| is_outstanding(&record.state));
        let mut touched = Self {
            positions: HashSet::new(),
            chains_mask: 0,
        };
        if !has_outstanding {
            for run in &records.runs {
                if is_active(&run.state) {
                    touched.positions.extend(run_positions(run));
                }
            }
            return touched;
        }

        let mut runs: HashMap<RunId, &'a ApplyRun> = HashMap::with_capacity(records.runs.len());
        let mut expanded_runs: HashSet<RunId> = HashSet::new();
        for run in &records.runs {
            runs.insert(run.run, run);
            if is_active(&run.state) && expanded_runs.insert(run.run) {
                touched.positions.extend(run_positions(run));
            }
        }
        for record in records
            .pending
            .iter()
            .filter(|record| is_outstanding(&record.state))
        {
            let named = pending_positions(&record.kind);
            touched.positions.extend(named);
            match runs.get(&record.run) {
                Some(run) => {
                    if expanded_runs.insert(record.run) {
                        touched.positions.extend(run_positions(run));
                    }
                }
                None if named.is_empty() => {
                    touched.chains_mask |= chain_bit(record.chain);
                }
                None => {}
            }
        }
        touched
    }

    /// The pending column for the position at `address` on `chain`.
    fn touches(&self, address: &ResourceAddress, chain: Chain) -> Pending {
        if (self.chains_mask & chain_bit(chain)) != 0 || self.positions.contains(address) {
            Pending::Yes
        } else {
            Pending::No
        }
    }
}

/// Whether a pending record still has an outcome to wait for.
const fn is_outstanding(state: &PendingState) -> bool {
    match state {
        PendingState::Written { .. }
        | PendingState::Exported { .. }
        | PendingState::Broadcast { .. }
        | PendingState::Included { .. } => true,
        PendingState::Settled { .. }
        | PendingState::Reverted { .. }
        | PendingState::Dropped { .. }
        | PendingState::Abandoned => false,
    }
}

/// Whether a run may still send a transaction.
const fn is_active(state: &RunState) -> bool {
    match state {
        RunState::Active | RunState::AwaitingSignatures => true,
        RunState::Finished | RunState::Aborted { .. } => false,
    }
}

/// The positions a pending record's kind names.
const fn pending_positions(kind: &PendingKind) -> &[ResourceAddress] {
    match kind {
        PendingKind::Create { resource }
        | PendingKind::Update { resource }
        | PendingKind::Destroy { resource }
        | PendingKind::DeferredRequest { resource } => core::slice::from_ref(resource),
        PendingKind::Harvest { resources } => resources.as_slice(),
        PendingKind::Swap { .. }
        | PendingKind::Approval
        | PendingKind::Revoke
        | PendingKind::Transfer { .. }
        | PendingKind::SafeBatch { .. }
        | PendingKind::ApproveHash { .. } => &[],
    }
}

/// The positions a run's intents act on and its buckets pay into.
fn run_positions(run: &ApplyRun) -> impl Iterator<Item = &ResourceAddress> {
    let set = &run.artifact.intent_set;
    let intents = set.intents.iter().filter_map(|intent| match &intent.kind {
        IntentKind::Transition(transition) => Some(&transition.request.resource),
        IntentKind::StateOnly(
            StateOp::Unmanage { resource, .. } | StateOp::Forget { resource },
        ) => Some(resource),
        IntentKind::StateOnly(
            StateOp::ResplitEarmarks { .. } | StateOp::ReleaseEarmarks { .. },
        )
        | IntentKind::Approve(_)
        | IntentKind::Revoke(_)
        | IntentKind::Swap(_)
        | IntentKind::Transfer(_) => None,
    });
    let buckets = set
        .buckets
        .iter()
        .filter_map(|bucket| match &bucket.destination {
            BucketDestination::Position(resource) => Some(resource),
            BucketDestination::Recipient(_) | BucketDestination::Hold => None,
        });
    intents.chain(buckets)
}
