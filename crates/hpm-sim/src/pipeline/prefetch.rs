//! Cold-state prefetch target collection for [`crate::ErpcForkDb`] (`SPEC-03 §2.2`, `ADR-001`).
//!
//! Collects every statically known Step 1/2/3/4 address, proxy/system storage slot, and advisory
//! `eth_createAccessList` probe for one or more `(LoweredBundle, SimulationRequest)` candidates
//! without mutating state or cloning bundles.
#![deny(clippy::arithmetic_side_effects)]
#![expect(
    clippy::redundant_pub_crate,
    reason = "private submodule re-exports pub(crate) prefetch plan while satisfying workspace unreachable_pub lint"
)]

use std::collections::BTreeSet;

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, TxKind, U256};
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use alloy_sol_types::SolCall;
use hashbrown::HashSet;
use hpm_domain::Chain;
use hpm_execution_ir::{LoweredBundle, LoweredPayload, SealedProxyExpectation};
use hpm_registry::{
    COMPOUND_UNITROLLER_IMPL_SLOT, COMPTROLLER_IMPL_SELECTOR, EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT, IMPLEMENTATION_SELECTOR, ProxyVerificationMode,
};
use hpm_rpc::SnapshotHeader;

use super::observe::{
    encode_allowance_calldata, encode_balance_of_calldata, encode_single_address_calldata,
};
use super::prestate::{encode_facet_address_calldata, expected_sealed_impl_address};
use super::request::{ProtocolHealthProbe, SimulationRequest};
use super::{getAccountLiquidityCall, getUserAccountDataCall};
use crate::chain_rules::{
    BASE_FEE_VAULT, BASE_L1_BLOCK_PREDEPLOY, BASE_L1_FEE_VAULT, BASE_OPERATOR_FEE_VAULT,
    BaseL1BlockInfo, BaseL1FeeConfig,
};

/// Deduplicated cold-prefetch targets gathered across one or more candidate bundles pinned to a
/// single [`SnapshotHeader`].
pub(crate) struct BundlePrefetchPlan {
    /// All statically known accounts read across Steps 1–4.
    pub(crate) accounts: BTreeSet<Address>,
    /// All statically known storage slots read across Steps 1–4.
    pub(crate) storage: BTreeSet<(Address, U256)>,
    /// Subset of `storage` whose 32-byte words hold proxy implementation or beacon addresses to
    /// follow up in Round 2.
    pub(crate) proxy_address_slots: BTreeSet<(Address, U256)>,
    /// Deduplicated `(probe_hash, request)` advisory `eth_createAccessList` probes.
    pub(crate) access_list_probes: Vec<(B256, TransactionRequest)>,
}

impl BundlePrefetchPlan {
    const fn new() -> Self {
        Self {
            accounts: BTreeSet::new(),
            storage: BTreeSet::new(),
            proxy_address_slots: BTreeSet::new(),
            access_list_probes: Vec::new(),
        }
    }

    fn insert_proxy_slot(&mut self, addr: Address, slot: B256) {
        let key = (addr, U256::from_be_bytes(slot.0));
        self.storage.insert(key);
        self.proxy_address_slots.insert(key);
    }
}

struct PrefetchCollector {
    block_hash: B256,
    plan: BundlePrefetchPlan,
    seen_probes: HashSet<B256>,
}

impl PrefetchCollector {
    fn new(block_hash: B256) -> Self {
        Self {
            block_hash,
            plan: BundlePrefetchPlan::new(),
            seen_probes: HashSet::new(),
        }
    }

    fn push_view_probe(&mut self, to: Address, calldata: &[u8]) {
        // Match the caller that local static views use. A node defaulting an omitted
        // sender to zero can trace a different branch and miss the view's storage.
        self.push_probe(
            Some(crate::DEFAULT_VIEW_CALLER),
            to,
            U256::ZERO,
            calldata,
            None,
        );
    }

    fn push_probe(
        &mut self,
        from: Option<Address>,
        to: Address,
        value: U256,
        calldata: &[u8],
        gas_limit: Option<u64>,
    ) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"hpm.sim.prefetch.access_list.v1");
        hasher.update(self.block_hash.as_slice());
        if let Some(sender) = from {
            hasher.update(&[1]);
            hasher.update(sender.as_slice());
        } else {
            hasher.update(&[0]);
        }
        hasher.update(to.as_slice());
        hasher.update(&value.to_be_bytes::<32>());
        if let Some(limit) = gas_limit {
            hasher.update(&[1]);
            hasher.update(&limit.to_be_bytes());
        } else {
            hasher.update(&[0]);
        }
        hasher.update(calldata);
        let key = B256::from(*hasher.finalize().as_bytes());
        if !self.seen_probes.insert(key) {
            return;
        }

        let req = TransactionRequest {
            from,
            to: Some(TxKind::Call(to)),
            value: (!value.is_zero()).then_some(value),
            input: TransactionInput::new(AlloyBytes::copy_from_slice(calldata)),
            gas: gas_limit,
            ..TransactionRequest::default()
        };
        self.plan.access_list_probes.push((key, req));
    }

    fn collect_sealed_code_pins(&mut self, bundle: &LoweredBundle, req: &SimulationRequest<'_>) {
        let chain_id = bundle.chain.chain_id();
        for pin in &bundle.sealed_code_pins {
            self.plan.accounts.insert(pin.address);
            if let Some(imp) = expected_sealed_impl_address(&pin.proxy) {
                self.plan.accounts.insert(imp);
            }
            match &pin.proxy {
                SealedProxyExpectation::None
                | SealedProxyExpectation::Eip1167Clone { .. }
                | SealedProxyExpectation::Eip7702DelegatedEoa { .. } => {}
                SealedProxyExpectation::Eip1967 { .. } => {
                    self.plan
                        .insert_proxy_slot(pin.address, EIP1967_IMPLEMENTATION_SLOT);
                }
                SealedProxyExpectation::Eip1967Beacon {
                    expected_beacon_address,
                    ..
                } => {
                    self.plan
                        .insert_proxy_slot(pin.address, EIP1967_BEACON_SLOT);
                    let beacon = expected_beacon_address.or_else(|| {
                        req.registry
                            .and_then(|r| r.get_by_address(chain_id, pin.address))
                            .and_then(|c| c.beacon_address)
                    });
                    if let Some(b) = beacon {
                        self.plan.accounts.insert(b);
                        self.push_view_probe(b, &IMPLEMENTATION_SELECTOR);
                    }
                }
                SealedProxyExpectation::CompoundMTokenDelegator { .. } => {
                    self.push_view_probe(pin.address, &IMPLEMENTATION_SELECTOR);
                }
                SealedProxyExpectation::CompoundUnitroller { .. } => {
                    self.plan
                        .insert_proxy_slot(pin.address, COMPOUND_UNITROLLER_IMPL_SLOT);
                    self.push_view_probe(pin.address, &COMPTROLLER_IMPL_SELECTOR);
                }
                SealedProxyExpectation::Eip2535Diamond { selector_facets } => {
                    for facet in selector_facets {
                        self.plan.accounts.insert(facet.expected_facet_address);
                        let cd = encode_facet_address_calldata(facet.selector);
                        self.push_view_probe(pin.address, &cd);
                    }
                }
            }
        }
    }

    fn collect_contract_checks(&mut self, bundle: &LoweredBundle, req: &SimulationRequest<'_>) {
        let chain_id = bundle.chain.chain_id();
        for spec in &req.contract_checks {
            self.plan.accounts.insert(spec.address);
            if let Some(b) = spec.expected_beacon_address {
                self.plan.accounts.insert(b);
            }
            match &spec.mode {
                ProxyVerificationMode::None
                | ProxyVerificationMode::Eip1167Clone { .. }
                | ProxyVerificationMode::Eip7702DelegatedEoa { .. }
                | ProxyVerificationMode::NativePrecompile { .. } => {}
                ProxyVerificationMode::Eip1967 { .. } => {
                    self.plan
                        .insert_proxy_slot(spec.address, EIP1967_IMPLEMENTATION_SLOT);
                }
                ProxyVerificationMode::Eip1967Beacon { .. } => {
                    self.plan
                        .insert_proxy_slot(spec.address, EIP1967_BEACON_SLOT);
                    let beacon = spec.expected_beacon_address.or_else(|| {
                        req.registry
                            .and_then(|r| r.get_by_address(chain_id, spec.address))
                            .and_then(|c| c.beacon_address)
                    });
                    if let Some(b) = beacon {
                        self.plan.accounts.insert(b);
                        self.push_view_probe(b, &IMPLEMENTATION_SELECTOR);
                    }
                }
                ProxyVerificationMode::CompoundMTokenDelegator { .. } => {
                    self.push_view_probe(spec.address, &IMPLEMENTATION_SELECTOR);
                }
                ProxyVerificationMode::CompoundUnitroller { .. } => {
                    self.plan
                        .insert_proxy_slot(spec.address, COMPOUND_UNITROLLER_IMPL_SLOT);
                    self.push_view_probe(spec.address, &COMPTROLLER_IMPL_SELECTOR);
                }
                ProxyVerificationMode::Eip2535Diamond { selector_facets } => {
                    for facet in selector_facets {
                        self.plan.accounts.insert(facet.expected_facet_address);
                        let cd = encode_facet_address_calldata(facet.selector);
                        self.push_view_probe(spec.address, &cd);
                    }
                }
            }
        }
    }

    fn collect_op_base_system_state(&mut self, req: &SimulationRequest<'_>) {
        if !matches!(req.header.chain, Chain::Base | Chain::Optimism) {
            return;
        }
        self.plan.accounts.insert(BASE_FEE_VAULT);
        self.plan.accounts.insert(BASE_L1_FEE_VAULT);
        self.plan.accounts.insert(BASE_OPERATOR_FEE_VAULT);
        if matches!(req.base_l1_fee_config, BaseL1FeeConfig::LoadFromPredeploy) {
            self.plan.accounts.insert(BASE_L1_BLOCK_PREDEPLOY);
            for slot in [
                BaseL1BlockInfo::L1_BASE_FEE_SLOT,
                BaseL1BlockInfo::ECOTONE_L1_FEE_SCALARS_SLOT,
                BaseL1BlockInfo::L1_OVERHEAD_SLOT,
                BaseL1BlockInfo::ECOTONE_L1_BLOB_BASE_FEE_SLOT,
                BaseL1BlockInfo::OPERATOR_FEE_SCALARS_SLOT,
            ] {
                self.plan.storage.insert((BASE_L1_BLOCK_PREDEPLOY, slot));
            }
        }
    }

    fn collect_tracked_and_health_queries(&mut self, req: &SimulationRequest<'_>) {
        for q in &req.tracked_balances {
            self.plan.accounts.insert(q.account);
            self.plan.accounts.insert(q.token);
            let cd = encode_balance_of_calldata(q.account);
            self.push_view_probe(q.token, &cd);
        }

        for q in &req.tracked_allowances {
            self.plan.accounts.insert(q.owner);
            self.plan.accounts.insert(q.token);
            self.plan.accounts.insert(q.spender);
            let cd = encode_allowance_calldata(q.owner, q.spender);
            self.push_view_probe(q.token, &cd);
        }

        for probe in &req.health_probes {
            match probe {
                ProtocolHealthProbe::AaveV3 { pool, account, .. } => {
                    self.plan.accounts.insert(*pool);
                    self.plan.accounts.insert(*account);
                    let cd =
                        encode_single_address_calldata(getUserAccountDataCall::SELECTOR, *account);
                    self.push_view_probe(*pool, &cd);
                }
                ProtocolHealthProbe::CompoundV2 {
                    comptroller,
                    account,
                    ..
                } => {
                    self.plan.accounts.insert(*comptroller);
                    self.plan.accounts.insert(*account);
                    let cd =
                        encode_single_address_calldata(getAccountLiquidityCall::SELECTOR, *account);
                    self.push_view_probe(*comptroller, &cd);
                }
            }
        }
    }

    fn collect_candidate(&mut self, bundle: &LoweredBundle, req: &SimulationRequest<'_>) {
        self.plan.accounts.insert(bundle.sender);
        self.plan.accounts.insert(bundle.executor);
        self.plan.accounts.insert(bundle.target_address);
        self.plan.accounts.insert(req.beneficiary);
        self.plan
            .accounts
            .extend(req.managed_accounts.iter().copied());
        self.plan
            .accounts
            .extend(req.allowed_recipients.iter().copied());
        self.plan
            .accounts
            .extend(bundle.verified_codehashes.keys().copied());
        self.plan
            .accounts
            .extend(bundle.verified_impl_codehashes.keys().copied());

        if let Some(pc) = &bundle.postcondition_commitment {
            self.plan.accounts.insert(pc.guard_address);
        }
        if let LoweredPayload::Multicall3 { calls } = &bundle.payload {
            for call in calls {
                self.plan.accounts.insert(call.target);
            }
        }

        self.collect_sealed_code_pins(bundle, req);
        self.collect_contract_checks(bundle, req);
        self.collect_op_base_system_state(req);
        self.collect_tracked_and_health_queries(req);

        for tx in &bundle.transactions {
            self.plan.accounts.insert(tx.to);
            // Empty calldata can still execute a contract's receive or fallback function.
            // Limit the extra advisory probes to targets with a nonempty runtime pin.
            if !tx.data.is_empty()
                || bundle
                    .verified_codehashes
                    .get(&tx.to)
                    .is_some_and(|&hash| !hpm_registry::is_empty_or_zero_codehash(hash))
            {
                self.push_probe(
                    Some(bundle.sender),
                    tx.to,
                    tx.value,
                    tx.data.as_ref(),
                    Some(bundle.gas_limit),
                );
            }
        }
    }
}

/// Collects every statically known Step 1/2/3/4 address, proxy/system storage slot, and advisory
/// `eth_createAccessList` probe across all matching `(bundle, req)` candidates.
pub(crate) fn collect_bundle_prefetch_plan(
    candidates: &[(&LoweredBundle, &SimulationRequest<'_>)],
    pinned_header: &SnapshotHeader,
) -> BundlePrefetchPlan {
    let mut collector = PrefetchCollector::new(pinned_header.block_hash);
    for &(bundle, req) in candidates {
        if req.header.chain == pinned_header.chain
            && req.header.block_hash == pinned_header.block_hash
        {
            collector.collect_candidate(bundle, req);
        }
    }
    collector.plan
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_probes_use_local_caller_and_stay_distinct_from_transactions() {
        let token = Address::repeat_byte(0x12);
        let sender = Address::repeat_byte(0x34);
        let data = encode_balance_of_calldata(sender);
        let mut collector = PrefetchCollector::new(B256::repeat_byte(0x56));
        collector.push_view_probe(token, &data);
        collector.push_view_probe(token, &data);
        collector.push_probe(Some(sender), token, U256::ZERO, &data, Some(80_000));

        let probes = collector.plan.access_list_probes;
        assert_eq!(probes.len(), 2);
        let (view_key, view) = probes.first().expect("view probe");
        let (tx_key, tx) = probes.last().expect("transaction probe");
        assert_ne!(view_key, tx_key);
        assert_eq!(view.from, Some(crate::DEFAULT_VIEW_CALLER));
        assert_eq!(view.gas, None);
        assert_eq!(tx.from, Some(sender));
        assert_eq!(tx.gas, Some(80_000));
    }
}
