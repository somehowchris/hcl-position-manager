//! Typed diff: what each position needs to go from its observed state to its declared one
//! (design §5.4.1).
//!
//! [`diff()`] classifies every desired or bound position by the lifecycle table
//! (`lifecycle.rs`), then diffs a managed position the chain holds attribute by attribute
//! (`attr.rs`). It is pure and total: equal inputs give an equal [`DiffSet`], nothing depends
//! on the order of the records' lists, and every problem becomes a blocked entry instead of an
//! error, so one position never stops another.

#![deny(clippy::arithmetic_side_effects)]

mod attr;
mod lifecycle;

use std::collections::BTreeSet;

use alloy_primitives::U256;
use hpm_domain::{DiagCode, ResourceAddress};
use hpm_execution_ir::model::{
    DesiredState, ObservedState, ResourceSpecs, StateOp, StateSnapshot, TransitionRequest,
};

use self::attr::{Change, Outcome};
use self::lifecycle::{Custody, Inputs, Verdict};
use crate::error::DiffError;

/// What the diff decides for every desired or bound position (design §5.4.1).
///
/// Every list is in position-address order (the text order of [`ResourceAddress`]); one
/// position's requests come in rule order (its quantity, then its other targets by attribute
/// name; a replace's destroy before its create).
///
/// `blocked` is per action, not per position: a position may have requests and blocked entries
/// at once. A provider's drift verdict blocks one update while the rest of the position still
/// converges (`E6103`). Custody exposure holds back every transition of the position (no action
/// is known not to move value: an update can unstake an NFT) and blocks them, together with the
/// policy's harvests, in one entry (`E6113`, or `E6001` while custody is unknown, DD-45); an
/// exposed position keeps that entry, last, whatever else blocks it. A position that is blocked
/// as a whole has only its blocked entries. A desired position with neither requests nor
/// blocked entries is `unchanged`.
///
/// A consumer that plans a harvest of a position (a policy) treats every blocked entry of that
/// position as blocking the harvest, except `E6103`, which blocks one attribute update only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiffSet {
    /// Transitions to resolve against their provider recipes.
    pub requests: Vec<TransitionRequest>,
    /// Positions, or some of their actions, that this plan cannot carry: code and reason.
    pub blocked: Vec<(ResourceAddress, DiagCode, String)>,
    /// Record-only changes: `Unmanage` and `Forget`. `Unmanage.ends_at` is always `None` until
    /// the observation carries the provider's `unmanage_ends_at`.
    pub state_ops: Vec<StateOp>,
    /// Desired positions that need no transition.
    pub unchanged: Vec<ResourceAddress>,
    /// Principal bases of accruing quantities that this plan lowers (`min(basis, observed)`,
    /// DD-30), to be written back at settlement. Listed only when a basis changes.
    pub basis: Vec<(ResourceAddress, U256)>,
}

/// Diffs the desired state against the observation and the records (design §5.4.1).
///
/// Every position that is desired, bound, or both is classified once, in address order. The
/// observation of a position is read on the chain the strategy declares for it, or for a
/// position the strategy no longer declares, on its binding's chain.
///
/// `records` must hold the records of every (chain, holder) the desired state declares, merged
/// into one snapshot (the store returns one per chain and holder): a declared position whose
/// binding is missing from it is planned as one without a binding.
#[must_use]
pub fn diff(
    desired: &DesiredState,
    observed: &ObservedState,
    records: &StateSnapshot,
    specs: &ResourceSpecs,
) -> DiffSet {
    let inputs = Inputs::new(specs, records);
    let positions: BTreeSet<&ResourceAddress> = desired
        .resources
        .keys()
        .chain(records.bindings.keys())
        .collect();
    let mut set = DiffSet::default();
    for address in positions {
        let verdict =
            lifecycle::classify(&inputs, address, desired.resources.get(address), observed);
        Entries {
            set: &mut set,
            address,
        }
        .record(verdict);
    }
    set
}

/// Writes the entries of one position into a [`DiffSet`].
struct Entries<'a> {
    /// The set being built.
    set: &'a mut DiffSet,
    /// The position.
    address: &'a ResourceAddress,
}

impl Entries<'_> {
    /// Records one verdict of the lifecycle table.
    fn record(mut self, verdict: Verdict) {
        match verdict {
            Verdict::Blocked(error) => self.block(&error),
            Verdict::Changes(outcome, custody) => self.changes(outcome, custody),
            Verdict::Unmanage => {
                let resource = self.address();
                self.set.state_ops.push(StateOp::Unmanage {
                    resource,
                    ends_at: None,
                });
            }
            Verdict::Forget => {
                let resource = self.address();
                self.set.state_ops.push(StateOp::Forget { resource });
            }
            Verdict::Unchanged => self.unchanged(),
            Verdict::Nothing => {}
        }
    }

    /// Records a position's changes, or the rule that blocks it as a whole. An exposed custody
    /// holds back every transition and blocks them, together with the policy's harvests, in one
    /// entry after the others (DD-45).
    fn changes(&mut self, outcome: Result<Outcome, DiffError>, custody: Custody) {
        match outcome {
            Ok(Outcome {
                changes,
                drift_blocked,
                basis,
            }) => {
                if custody == Custody::Clean {
                    if changes.is_empty() && drift_blocked.is_empty() {
                        self.unchanged();
                    }
                    for change in changes {
                        self.request(change);
                    }
                }
                for error in &drift_blocked {
                    self.block(error);
                }
                if let Some(basis) = basis {
                    let resource = self.address();
                    self.set.basis.push((resource, basis));
                }
            }
            Err(error) => self.block(&error),
        }
        if let Custody::Exposed(exposure) = custody {
            self.block(&DiffError::Exposed(exposure));
        }
    }

    /// Records a transition request.
    fn request(&mut self, change: Change) {
        let Change {
            transition,
            reason,
            quantity,
        } = change;
        let resource = self.address();
        self.set.requests.push(TransitionRequest {
            resource,
            transition,
            reason,
            quantity,
        });
    }

    /// Records a blocked entry with the error's code and reason.
    fn block(&mut self, error: &DiffError) {
        let resource = self.address();
        self.set
            .blocked
            .push((resource, error.diag_code(), error.to_string()));
    }

    /// Records the position as `unchanged`.
    fn unchanged(&mut self) {
        let resource = self.address();
        self.set.unchanged.push(resource);
    }

    /// An owned copy of the position's address for one entry.
    fn address(&self) -> ResourceAddress {
        self.address.clone()
    }
}
