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

use core::cmp::Ordering;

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
    let mut inputs = Inputs::new(specs, records);
    let mut set = DiffSet::default();
    let mut desired_iter = desired.resources.iter().peekable();
    let mut binding_iter = records.bindings.iter().peekable();
    loop {
        let (address, desired_res, binding_rec) = match (desired_iter.peek(), binding_iter.peek()) {
            (Some(&(da, _)), Some(&(ba, _))) => match da.cmp(ba) {
                Ordering::Less => {
                    let Some((addr, res)) = desired_iter.next() else {
                        break;
                    };
                    (addr, Some(res), None)
                }
                Ordering::Greater => {
                    let Some((addr, binding)) = binding_iter.next() else {
                        break;
                    };
                    (addr, None, Some(binding))
                }
                Ordering::Equal => {
                    let Some((addr, res)) = desired_iter.next() else {
                        break;
                    };
                    let binding = binding_iter.next().map(|(_, b)| b);
                    (addr, Some(res), binding)
                }
            },
            (Some(_), None) => {
                let Some((addr, res)) = desired_iter.next() else {
                    break;
                };
                (addr, Some(res), None)
            }
            (None, Some(_)) => {
                let Some((addr, binding)) = binding_iter.next() else {
                    break;
                };
                (addr, None, Some(binding))
            }
            (None, None) => break,
        };
        let verdict = lifecycle::classify(&mut inputs, address, desired_res, binding_rec, observed);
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

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "unit tests combine ? propagation with assert_eq! diagnostics"
)]
mod diff_opt_parity_tests {
    use std::collections::{BTreeMap, BTreeSet};

    use alloy_primitives::{Address, B256, U256, address};
    use hpm_domain::{
        AccountStack, AssetId, AssetKind, BlockRef, Bps, Chain, DiagCode, EoaAccount, EoaCode,
        ExecutableId, IntentId, ResourceAddress, ResourceTypeRef, RunId,
    };
    use hpm_execution_ir::model::{
        AbsorbsDecl, AccountDecl, Accrual, ApplyRun, AttrKind, AttrName, AttrRole, AttrSpec,
        AttrValue, BindingIdentity, BindingOrigin, BindingRecord, ChainObservation,
        ChainRulesProbe, DesiredResource, DesiredState, DestroyMode, Discovery, Finality,
        FundingMode, Fungibility, IdentityKind, InitialFunding, InitialPolicy, Intent, IntentIndex,
        IntentKind, IntentSet, IntentStatus, Management, MinChange, NftCustody, Observed,
        ObservedAttr, ObservedState, OperatorScan, PLAN_ARTIFACT_SCHEMA, PendingKind,
        PendingRecord, PendingState, PlanApproval, PlanArtifact, RECORD_SCHEMA_VERSION, ReadValues,
        ReceiptRules, ResourceObservation, ResourceSpec, ResourceSpecs, RunState, StateOp,
        StateSnapshot, TransitionKey,
    };

    use super::diff;

    const HOLDER: Address = address!("0x1000000000000000000000000000000000000001");
    const TOKEN: Address = address!("0x2000000000000000000000000000000000000002");
    const COLLECTION: Address = address!("0x3000000000000000000000000000000000000003");

    fn addr(name: &str) -> Result<ResourceAddress, String> {
        ResourceAddress::new(name, None).map_err(|e| format!("{e:?}"))
    }

    fn attr(name: &str) -> Result<AttrName, String> {
        AttrName::new(name).map_err(|e| format!("{e:?}"))
    }

    fn bound_type() -> ResourceTypeRef {
        ResourceTypeRef {
            module_source: "protocols/fixture/provider.hcl".to_owned(),
            module_sha256: B256::repeat_byte(0x22),
            resource: "nft_pos".to_owned(),
        }
    }

    fn make_specs() -> Result<ResourceSpecs, String> {
        let amt = attr("amount")?;
        let tr = bound_type();
        let spec = ResourceSpec {
            type_ref: tr.clone(),
            identity: IdentityKind::Bound,
            fungibility: Fungibility::NonFungible,
            chains: BTreeSet::from([Chain::Base, Chain::Optimism]),
            attrs: BTreeMap::from([(
                amt,
                AttrSpec {
                    role: AttrRole::Target,
                    kind: AttrKind::Quantity {
                        tolerance_bps: Bps::ZERO,
                        min_change: MinChange::Raw(U256::from(1u64)),
                        accrual: Accrual::None,
                    },
                    required: true,
                },
            )]),
            transitions: BTreeSet::from([
                TransitionKey::Create,
                TransitionKey::Increase,
                TransitionKey::Destroy,
            ]),
            followed_by: BTreeMap::new(),
            destroy: DestroyMode::Action,
            absorbs: AbsorbsDecl::Declared,
            discovery: Discovery::Declared,
            initial: InitialPolicy::Accepted,
            funding: FundingMode::Single,
        };
        Ok(BTreeMap::from([(tr, spec)]))
    }

    fn make_chain_obs(chain: Chain) -> ChainObservation {
        ChainObservation {
            block: BlockRef {
                chain,
                number: 1_000,
                hash: B256::repeat_byte(0x01),
                parent_hash: B256::repeat_byte(0x00),
                state_root: B256::repeat_byte(0x02),
                timestamp: 1_764_500_000,
            },
            base_fee_per_gas: 1_000,
            priority_fee_per_gas: 1,
            accounts: BTreeMap::new(),
            balances: BTreeMap::new(),
            allowances: BTreeMap::new(),
            nft_approvals: BTreeMap::new(),
            resources: BTreeMap::new(),
            prices: BTreeMap::new(),
            code: BTreeMap::new(),
            nft_custody: BTreeMap::new(),
            outflows: BTreeMap::new(),
            chain_rules: ChainRulesProbe {
                upgrade: None,
                predeploys: BTreeMap::new(),
                canary: None,
            },
        }
    }

    fn make_desired(
        chain: Chain,
        ra: &ResourceAddress,
        amount: u64,
    ) -> Result<DesiredResource, String> {
        Ok(DesiredResource {
            address: ra.clone(),
            type_ref: bound_type(),
            chain,
            account: "main".to_owned(),
            attrs: BTreeMap::from([(attr("amount")?, AttrValue::Quantity(U256::from(amount)))]),
            quantity_decimals: BTreeMap::new(),
            initial: Some(InitialFunding {
                asset: AssetId {
                    chain,
                    kind: AssetKind::Erc20(TOKEN),
                },
                amount: U256::from(amount),
            }),
        })
    }

    fn make_binding(
        chain: Chain,
        ra: &ResourceAddress,
        nft_id: u64,
        management: Management,
    ) -> BindingRecord {
        BindingRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            workspace: "fixture".to_owned(),
            address: ra.clone(),
            type_ref: bound_type(),
            chain,
            holder: HOLDER,
            identity: BindingIdentity::Bound {
                id: U256::from(nft_id),
            },
            management,
            origin: BindingOrigin::Imported { block: 900 },
            basis: None,
            last_intent: None,
            finality: Finality::Final,
            updated_at_block: 900,
            operators: Some(OperatorScan {
                collection: COLLECTION,
                approved: Vec::new(),
                scanned_to_block: 900,
            }),
        }
    }

    fn make_obs(
        present: Observed<bool>,
        amount: u64,
        discovered: Option<Vec<U256>>,
    ) -> Result<ResourceObservation, String> {
        Ok(ResourceObservation {
            present,
            attrs: BTreeMap::from([(
                attr("amount")?,
                Observed::Known(ObservedAttr::Quantity(U256::from(amount))),
            )]),
            absorbs: None,
            origin_assets: BTreeMap::new(),
            discovered: discovered.map(Observed::Known),
            valuation: Vec::new(),
            estimates: Vec::new(),
            reads: ReadValues::default(),
        })
    }

    fn make_desired_state() -> DesiredState {
        DesiredState {
            workspace: "fixture".to_owned(),
            base_currency: AssetId {
                chain: Chain::Base,
                kind: AssetKind::Erc20(TOKEN),
            },
            accounts: BTreeMap::from([(
                "main".to_owned(),
                AccountDecl::Eoa {
                    address: HOLDER,
                    chains: BTreeSet::from([Chain::Base, Chain::Optimism]),
                    reserves: Vec::new(),
                    gas_reserve_wei: None,
                },
            )]),
            resources: BTreeMap::new(),
            policies: BTreeMap::new(),
            mandates: BTreeMap::new(),
        }
    }

    fn clean_custody() -> NftCustody {
        NftCustody {
            approved: Observed::Known(Address::ZERO),
            operators: Observed::Known(Vec::new()),
            scanned_to_block: 1_000,
        }
    }

    #[test]
    fn diff_sorted_merge_covers_desired_only_binding_only_and_both_in_address_order()
    -> Result<(), String> {
        let specs = make_specs()?;
        let mut desired = make_desired_state();
        let mut obs_base = make_chain_obs(Chain::Base);
        let mut records = StateSnapshot::default();

        // Interleaved addresses:
        // "a_bind_only" (managed binding only, absent on chain -> Forget)
        // "b_both"      (desired + managed binding, converged -> Unchanged)
        // "c_des_only"  (desired only, absent on chain, no unbound ids -> Create)
        // "d_unmanaged" (unmanaged binding only -> Nothing)
        let a = addr("a_bind_only")?;
        let b = addr("b_both")?;
        let c = addr("c_des_only")?;
        let d = addr("d_unmanaged")?;

        records.bindings.insert(
            a.clone(),
            make_binding(Chain::Base, &a, 1, Management::Managed),
        );
        obs_base
            .resources
            .insert(a.clone(), make_obs(Observed::Known(false), 0, None)?);

        desired
            .resources
            .insert(b.clone(), make_desired(Chain::Base, &b, 500)?);
        records.bindings.insert(
            b.clone(),
            make_binding(Chain::Base, &b, 2, Management::Managed),
        );
        obs_base
            .resources
            .insert(b.clone(), make_obs(Observed::Known(true), 500, None)?);
        obs_base
            .nft_custody
            .insert((COLLECTION, U256::from(2u64)), clean_custody());

        desired
            .resources
            .insert(c.clone(), make_desired(Chain::Base, &c, 700)?);
        obs_base.resources.insert(
            c.clone(),
            make_obs(Observed::Known(false), 0, Some(Vec::new()))?,
        );

        records.bindings.insert(
            d.clone(),
            make_binding(Chain::Base, &d, 4, Management::Unmanaged),
        );

        let observed = ObservedState {
            chains: BTreeMap::from([(Chain::Base, obs_base)]),
        };
        let out = diff(&desired, &observed, &records, &specs);
        assert_eq!(out.state_ops, vec![StateOp::Forget { resource: a }]);
        assert_eq!(out.unchanged, vec![b]);
        assert_eq!(out.requests.len(), 1);
        assert_eq!(out.requests.first().map(|r| &r.resource), Some(&c));
        assert_eq!(out.blocked, Vec::new());
        Ok(())
    }

    fn make_active_run(
        run: RunId,
        intent: IntentId,
        block: BlockRef,
        resources: &[ResourceAddress],
    ) -> ApplyRun {
        let intents = resources
            .iter()
            .enumerate()
            .map(|(idx, ra)| Intent {
                index: IntentIndex(u32::try_from(idx).unwrap_or(0)),
                kind: IntentKind::StateOnly(StateOp::Forget {
                    resource: ra.clone(),
                }),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            })
            .collect();
        ApplyRun {
            schema_version: RECORD_SCHEMA_VERSION,
            run,
            intent,
            artifact: PlanArtifact {
                schema: PLAN_ARTIFACT_SCHEMA.to_owned(),
                intent_id: intent,
                workspace: "fixture".to_owned(),
                desired_digest: B256::ZERO,
                mandate_hash: B256::ZERO,
                providers: Vec::new(),
                account: AccountStack::Eoa(EoaAccount {
                    address: HOLDER,
                    code: EoaCode::Empty,
                }),
                blocks: BTreeMap::from([(Chain::Base, block)]),
                inputs_digest: B256::ZERO,
                intent_set: IntentSet {
                    intents,
                    buckets: Vec::new(),
                    spend_ceilings: BTreeMap::new(),
                },
                intents: Vec::new(),
                next_round: Vec::new(),
                executables: Vec::new(),
                simulation: Vec::new(),
                approval: PlanApproval {
                    intent_id: intent,
                    executables: Vec::new(),
                    fee_ceilings: BTreeMap::new(),
                    cancel_fee_ceilings: BTreeMap::new(),
                    expires_at_unix: 1_764_503_600,
                    digest: run,
                },
            },
            next_step: 0,
            state: RunState::Active,
            started_at_unix: 1_764_500_100,
        }
    }

    fn make_pending(
        exec_byte: u8,
        run: RunId,
        intent: IntentId,
        step: u16,
        kind: PendingKind,
    ) -> PendingRecord {
        PendingRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            executable: ExecutableId(B256::repeat_byte(exec_byte)),
            run,
            intent,
            step,
            chain: Chain::Base,
            holder: HOLDER,
            kind,
            rules: ReceiptRules::default(),
            spends: Vec::new(),
            state: PendingState::Broadcast {
                tx_hash: B256::repeat_byte(exec_byte),
                nonce: u64::from(step),
            },
        }
    }

    #[test]
    fn diff_overlapping_pending_runs_and_missing_run_chain_fallback() -> Result<(), String> {
        let specs = make_specs()?;
        let mut desired = make_desired_state();
        let mut obs_base = make_chain_obs(Chain::Base);
        let mut obs_op = make_chain_obs(Chain::Optimism);
        let mut records = StateSnapshot::default();

        let p_in_run_1 = addr("p_run_1")?;
        let p_in_run_2 = addr("p_run_2")?;
        let p_base_other = addr("p_base_other")?;
        let p_op_other = addr("p_op_other")?;

        for (id, ra) in [(10u64, &p_in_run_1), (11, &p_in_run_2), (12, &p_base_other)] {
            desired
                .resources
                .insert(ra.clone(), make_desired(Chain::Base, ra, 100)?);
            records.bindings.insert(
                ra.clone(),
                make_binding(Chain::Base, ra, id, Management::Managed),
            );
            obs_base
                .resources
                .insert(ra.clone(), make_obs(Observed::Known(true), 100, None)?);
            obs_base
                .nft_custody
                .insert((COLLECTION, U256::from(id)), clean_custody());
        }
        desired.resources.insert(
            p_op_other.clone(),
            make_desired(Chain::Optimism, &p_op_other, 100)?,
        );
        records.bindings.insert(
            p_op_other.clone(),
            make_binding(Chain::Optimism, &p_op_other, 13, Management::Managed),
        );
        obs_op.resources.insert(
            p_op_other.clone(),
            make_obs(Observed::Known(true), 100, None)?,
        );
        obs_op
            .nft_custody
            .insert((COLLECTION, U256::from(13u64)), clean_custody());

        let active_run_id = RunId(B256::repeat_byte(0xAA));
        let active_intent_id = IntentId(B256::repeat_byte(0xAB));
        let missing_run_id = RunId(B256::repeat_byte(0xFF));
        let missing_intent_id = IntentId(B256::repeat_byte(0xFE));

        // Active run touching `p_in_run_1` and `p_in_run_2`, referenced by two overlapping
        // pending records.
        records.runs.push(make_active_run(
            active_run_id,
            active_intent_id,
            obs_base.block,
            &[p_in_run_1.clone(), p_in_run_2.clone()],
        ));
        for step in 0u16..2 {
            records.pending.push(make_pending(
                u8::try_from(step).unwrap_or(0),
                active_run_id,
                active_intent_id,
                step,
                PendingKind::Update {
                    resource: p_in_run_1.clone(),
                },
            ));
        }

        // First missing-run record has non-empty `named` (`p_in_run_1`), second has empty `named`
        // (`Approval`) on `Chain::Base` -> must still fall back to touching all of `Chain::Base`,
        // while leaving `Chain::Optimism` untouched.
        records.pending.push(make_pending(
            0x20,
            missing_run_id,
            missing_intent_id,
            0,
            PendingKind::Update {
                resource: p_in_run_1.clone(),
            },
        ));
        records.pending.push(make_pending(
            0x22,
            missing_run_id,
            missing_intent_id,
            1,
            PendingKind::Approval,
        ));

        let observed = ObservedState {
            chains: BTreeMap::from([(Chain::Base, obs_base), (Chain::Optimism, obs_op)]),
        };
        let out = diff(&desired, &observed, &records, &specs);
        let blocked_addrs: Vec<&ResourceAddress> = out.blocked.iter().map(|(a, _, _)| a).collect();
        assert_eq!(blocked_addrs, vec![&p_base_other, &p_in_run_1, &p_in_run_2]);
        for (_, code, _) in &out.blocked {
            assert_eq!(*code, DiagCode::E6106);
        }
        assert_eq!(out.unchanged, vec![p_op_other]);
        Ok(())
    }

    #[test]
    fn diff_bound_claims_multi_claim_and_unmanaged_managed_mix() -> Result<(), String> {
        let specs = make_specs()?;
        let mut desired = make_desired_state();
        let mut obs_base = make_chain_obs(Chain::Base);
        let mut records = StateSnapshot::default();

        // Case A: 1 unmanaged + 1 managed on NFT id 42 -> managed is NOT shared (converged).
        let unm_42 = addr("a_unmanaged_42")?;
        let mgr_42 = addr("b_managed_42")?;
        records.bindings.insert(
            unm_42.clone(),
            make_binding(Chain::Base, &unm_42, 42, Management::Unmanaged),
        );
        records.bindings.insert(
            mgr_42.clone(),
            make_binding(Chain::Base, &mgr_42, 42, Management::Managed),
        );
        desired
            .resources
            .insert(mgr_42.clone(), make_desired(Chain::Base, &mgr_42, 100)?);
        obs_base
            .resources
            .insert(mgr_42.clone(), make_obs(Observed::Known(true), 100, None)?);
        obs_base
            .nft_custody
            .insert((COLLECTION, U256::from(42u64)), clean_custody());

        // Case B: 1 unmanaged + 2 managed on NFT id 77 -> SharedId lists ONLY the 2 managed
        // addresses in ascending order.
        let unm_77 = addr("c_unmanaged_77")?;
        let mgr_77_a = addr("d_managed_77_a")?;
        let mgr_77_b = addr("e_managed_77_b")?;
        records.bindings.insert(
            unm_77.clone(),
            make_binding(Chain::Base, &unm_77, 77, Management::Unmanaged),
        );
        for ra in [&mgr_77_a, &mgr_77_b] {
            records.bindings.insert(
                ra.clone(),
                make_binding(Chain::Base, ra, 77, Management::Managed),
            );
            desired
                .resources
                .insert(ra.clone(), make_desired(Chain::Base, ra, 100)?);
            obs_base
                .resources
                .insert(ra.clone(), make_obs(Observed::Known(true), 100, None)?);
        }
        obs_base
            .nft_custody
            .insert((COLLECTION, U256::from(77u64)), clean_custody());

        // Case C: Unmanaged-only binding on NFT id 99 still excludes id 99 from unbound discovery
        // so an unbound desired position discovering `[99]` can create without E6104.
        let unm_99 = addr("f_unmanaged_99")?;
        let fresh_pos = addr("g_fresh_create")?;
        records.bindings.insert(
            unm_99.clone(),
            make_binding(Chain::Base, &unm_99, 99, Management::Unmanaged),
        );
        desired.resources.insert(
            fresh_pos.clone(),
            make_desired(Chain::Base, &fresh_pos, 200)?,
        );
        obs_base.resources.insert(
            fresh_pos.clone(),
            make_obs(Observed::Known(false), 0, Some(vec![U256::from(99u64)]))?,
        );

        let observed = ObservedState {
            chains: BTreeMap::from([(Chain::Base, obs_base)]),
        };
        let out = diff(&desired, &observed, &records, &specs);

        assert_eq!(out.unchanged, vec![mgr_42]);
        assert_eq!(out.requests.len(), 1);
        assert_eq!(out.requests.first().map(|r| &r.resource), Some(&fresh_pos));
        assert_eq!(out.blocked.len(), 2);
        for (idx, expected_ra) in [&mgr_77_a, &mgr_77_b].iter().enumerate() {
            let entry = out
                .blocked
                .get(idx)
                .ok_or_else(|| "missing blocked entry".to_owned())?;
            assert_eq!(&entry.0, *expected_ra);
            assert_eq!(entry.1, DiagCode::E6104);
            let pos_a = entry.2.find("position.d_managed_77_a");
            let pos_b = entry.2.find("position.e_managed_77_b");
            assert!(
                pos_a.is_some() && pos_b.is_some() && pos_a < pos_b,
                "ascending order: {}",
                entry.2
            );
            assert!(
                !entry.2.contains("c_unmanaged_77"),
                "unmanaged excluded: {}",
                entry.2
            );
        }
        Ok(())
    }
}
