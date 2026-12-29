//! Pinned execution tests for the production Stage-5 shortlist.

#![expect(
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "integration fixtures assert exact balances, fees, and ranks"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use alloy_primitives::{Address, B256, U256, keccak256};
use hpm_domain::{AssetId, Chain, ExecutionTarget, MakinaDialect, PlanId, ProgramId, SwapWireAbi};
use hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_RUNTIME_CODE;
use hpm_lowering::{
    AtomicityRequirement, CallArg, CallArgRole, CallFailureMode, CallKind,
    CallerContextRequirement, LoweringCall, LoweringPolicy, LoweringRequest, MakinaContext,
    MakinaInstructionMetadata, ReturnCaptureMode, SwapBatchLeg, SwapBatchPlan, SwapVenueEncoding,
    SwapVmConfig, WeirollDialect, compile_weiroll_program_for_dialect, compute_medici_v1_leaf,
    compute_slot_index_bitmap, encode_lowering_call_calldata, prepare_vm_swap_batch,
};
use hpm_pool_state::{
    CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag, PoolLocator,
    PoolSnapshot, PoolSnapshotHeader, TokenFlags, TokenId, TokenMeta, UniV2SoA,
};
use hpm_protocols::amm_registry::{is_executable_descriptor, venues_for_chain};
use hpm_registry::{ContractRegistry, ManifestFile};
use hpm_routing::{
    CandidateValidationStatus, FinalistLimit, NettingMode, RouteRequest, SolveBudget, TokenDemand,
};
use hpm_rpc::{ErpcClient, ErpcConfig, PinnedGasQuote, RollupDaModel, SnapshotHeader};
use hpm_runtime::{HpmRuntime, RouteValidationRequest, RuntimeConfig, SimulationContextInput};
use hpm_sim::{
    AssetBasePrice, BASE_BERYL_TIMESTAMP, BaseL1FeeConfig, ErpcForkDb, OfflineWitnessDb,
    OfflineWitnessSnapshot, SimBackendDb, SimulationBlockMode, WitnessMissPolicy,
};

const CHAIN: Chain = Chain::Base;
const OWNER: Address = Address::repeat_byte(0xa1);
const EXECUTOR: Address = Address::repeat_byte(0xa2);
const GUARD: Address = Address::repeat_byte(0xa3);
const INPUT: Address = Address::repeat_byte(0xa4);
const OUTPUT: Address = Address::repeat_byte(0xa5);
const IN: AssetId = AssetId::erc20(CHAIN, INPUT);
const OUT: AssetId = AssetId::erc20(CHAIN, OUTPUT);
const NATIVE: AssetId = AssetId::native(CHAIN);
const AMOUNT: u128 = 1_000_000_000_000_000_000;
const PORTFOLIO: ProgramId = ProgramId(B256::repeat_byte(1));

struct Fixture {
    runtime: HpmRuntime,
    snapshot: Arc<PoolSnapshot>,
    witness: OfflineWitnessSnapshot,
    sim: SimulationContextInput,
    gas_quote: PinnedGasQuote,
    routers: Vec<Address>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ManifestMode {
    PinMockRouters,
    Unmodified,
}

fn load_top_n_test_registry(
    manifest_mode: ManifestMode,
    routers: &[Address],
    router_bytecode: &[u8],
) -> Arc<ContractRegistry> {
    static PINNED_MOCK_REG: OnceLock<Arc<ContractRegistry>> = OnceLock::new();
    static UNMODIFIED_REG: OnceLock<Arc<ContractRegistry>> = OnceLock::new();

    let slot = match manifest_mode {
        ManifestMode::PinMockRouters => &PINNED_MOCK_REG,
        ManifestMode::Unmodified => &UNMODIFIED_REG,
    };
    Arc::clone(slot.get_or_init(|| {
        let contracts_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let raw_toml =
            std::fs::read_to_string(contracts_dir.join("manifest.toml")).expect("manifest");
        let mut manifest = ManifestFile::from_toml_str(&raw_toml).expect("parse manifest");
        // This suite exercises only the five Base UniV2 routers selected from
        // `venues_for_chain(Chain::Base)`; retaining strictly those five entries avoids loading
        // and SHA-256 verifying 196 unrelated contracts & ABIs per `nextest` process while
        // keeping unmodified strict-manifest codehash verification 100% identical.
        manifest.standards.clear();
        manifest.contracts.retain(|entry| {
            entry.chain_id == CHAIN.chain_id().0
                && entry
                    .address
                    .parse::<Address>()
                    .is_ok_and(|addr| routers.contains(&addr))
        });
        if manifest_mode == ManifestMode::PinMockRouters {
            let mock_router_codehash = format!("{:#x}", keccak256(router_bytecode));
            for entry in &mut manifest.contracts {
                entry.codehash.clone_from(&mock_router_codehash);
            }
        }
        Arc::new(ContractRegistry::from_manifest(&contracts_dir, &manifest).expect("test registry"))
    }))
}

impl Fixture {
    fn new(payouts: [u128; 5]) -> Self {
        Self::build(payouts, ManifestMode::PinMockRouters)
    }

    fn new_with_unmodified_manifest(payouts: [u128; 5]) -> Self {
        Self::build(payouts, ManifestMode::Unmodified)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "builds the five-pool pinned REVM witness"
    )]
    fn build(payouts: [u128; 5], manifest_mode: ManifestMode) -> Self {
        let header = SnapshotHeader {
            chain: CHAIN,
            block_number: 46_000_000,
            timestamp: BASE_BERYL_TIMESTAMP + 600,
            block_hash: B256::repeat_byte(0xec),
            parent_hash: B256::repeat_byte(0xeb),
            state_root: B256::repeat_byte(0xea),
            base_fee_per_gas: 10_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0xdd)),
        };
        let gas_quote = PinnedGasQuote {
            chain: CHAIN,
            block_number: header.block_number,
            block_hash: header.block_hash,
            base_fee_wei: header.base_fee_per_gas,
            priority_fee_wei: 100_000,
            effective_gas_price_wei: header.base_fee_per_gas + 100_000,
            da_model: RollupDaModel::OpStack {
                l1_base_fee_wei: 2_000_000_000,
                blob_base_fee_wei: 1_000_000,
                base_fee_scalar: 2_269,
                blob_fee_scalar: 1_055_762,
                is_fjord: true,
                operator_fee_scalar: 2,
                operator_fee_constant: 1_000,
            },
        };
        let venues = venues_for_chain(CHAIN)
            .filter(|venue| {
                venue.pool_kind == PoolKindTag::UniV2
                    && venue.wire_abi == SwapWireAbi::UniV2
                    && is_executable_descriptor(venue)
            })
            .take(5)
            .collect::<Vec<_>>();
        assert_eq!(
            venues.len(),
            5,
            "fixture requires five independently deployed routers"
        );
        let routers = venues
            .iter()
            .map(|v| v.router.expect("router"))
            .collect::<Vec<_>>();
        let router = hex::decode(include_str!("fixtures/top_n/Router.bin-runtime"))
            .expect("router bytecode");
        let registry = load_top_n_test_registry(manifest_mode, &routers, &router);
        let config = RuntimeConfig::strict_defaults(NATIVE).expect("runtime config");
        let sim = SimulationContextInput {
            plan_id: PlanId(B256::repeat_byte(2)),
            header,
            block_mode: SimulationBlockMode::HistoricalReplay,
            beneficiary: Address::ZERO,
            prevrandao: header.prevrandao.expect("prevrandao"),
            base_l1_fee_config: BaseL1FeeConfig::realistic_offline_post_jovian(header.block_number),
            mandate: config.mandate.clone(),
            base_currency: Some(NATIVE),
            postcondition_enforcement: None,
            registry_enforcement: None,
            contract_checks: Vec::new(),
            tracked_balances: Vec::new(),
            tracked_allowances: Vec::new(),
            allowed_spenders: BTreeSet::new(),
            allowed_recipients: BTreeSet::new(),
            managed_accounts: BTreeSet::new(),
            void_return_erc20_allowlist: BTreeSet::new(),
            expected_safe_module: None,
            asset_prices: [
                (NATIVE, AssetBasePrice::one()),
                (IN, AssetBasePrice::one()),
                (OUT, AssetBasePrice::one()),
            ]
            .into_iter()
            .collect(),
            realizable_unwind_override_base: None,
            health_readings: Vec::new(),
            health_probes: Vec::new(),
            expected_outputs: Vec::new(),
            max_call_frames: None,
        };
        let runtime = HpmRuntime::new(config, registry);
        let pools = [0x31, 0x32, 0x33, 0x34, 0x35].map(Address::repeat_byte);
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let pair: &[TokenId] = &[TokenId(1), TokenId(2)];
        let csr = PoolGraphCsr::build(
            3,
            &[pair; 5],
            (0..5)
                .map(|row_index| PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index,
                })
                .collect(),
        )
        .expect("CSR");
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        let _ = bitmaps.liquid_tier_pools.insert_range(0..5);
        let mut snapshot = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(header.to_block_ref()),
            [Address::ZERO, INPUT, OUTPUT]
                .into_iter()
                .map(|address| TokenMeta {
                    address: address.into(),
                    decimals: 18,
                    flags: TokenFlags::new(0),
                    custody_kind: if address.is_zero() {
                        CustodyKind::Native
                    } else {
                        CustodyKind::FungibleErc20
                    },
                    base_price_hint_e18: AMOUNT,
                })
                .collect(),
            csr,
            bitmaps,
        );
        snapshot.uni_v2 = UniV2SoA {
            pool_ids: (0..5).map(PoolId).collect(),
            addresses: pools.into_iter().map(Into::into).collect(),
            reserve0: vec![AMOUNT * 1_000; 5],
            reserve1: [104, 103, 102, 101, 100]
                .map(|mult| AMOUNT * 10 * mult)
                .to_vec(),
            fee_bps: vec![30; 5],
            gas_overhead: vec![110_000; 5],
            ..UniV2SoA::default()
        };
        for venue in venues {
            snapshot.push_venue_meta(venue.to_pool_venue_meta());
        }

        let mut witness = OfflineWitnessSnapshot::pinned_to(header);
        let _ = witness.insert_eoa(OWNER, U256::from(AMOUNT * 50), 0);
        let token =
            hex::decode(include_str!("fixtures/top_n/Token.bin-runtime")).expect("token bytecode");
        let executor = hex::decode(include_str!("fixtures/top_n/Executor.bin-runtime"))
            .expect("executor bytecode");
        let pool =
            hex::decode(include_str!("fixtures/top_n/Pool.bin-runtime")).expect("pool bytecode");
        let _ = witness.insert_contract(INPUT, &token, U256::ZERO, 1);
        let _ = witness.insert_contract(OUTPUT, &token, U256::ZERO, 1);
        let _ = witness.insert_contract(EXECUTOR, &executor, U256::ZERO, 1);
        let _ =
            witness.insert_contract(GUARD, HPM_POST_CONDITION_GUARD_RUNTIME_CODE, U256::ZERO, 1);
        let _ = witness.insert_storage(INPUT, map_slot(OWNER, U256::ZERO), U256::from(AMOUNT));
        for (&router_addr, &pool_addr) in routers.iter().zip(&pools) {
            let _ = witness.insert_storage(
                INPUT,
                map_slot(router_addr, map_slot(OWNER, U256::ONE)),
                U256::ZERO,
            );
            let _ = witness.insert_contract(router_addr, &router, U256::ZERO, 1);
            let _ = witness.insert_contract(pool_addr, &pool, U256::ZERO, 1);
            let _ = witness.insert_storage(
                router_addr,
                U256::ZERO,
                U256::from_be_slice(pool_addr.as_slice()),
            );
            let _ = witness.insert_storage(
                OUTPUT,
                map_slot(pool_addr, U256::ZERO),
                U256::from(AMOUNT * 100),
            );
        }
        for ((pool_addr, payout), work) in pools
            .into_iter()
            .zip(payouts)
            .zip([0_u64, 0, 1_000, 500, 0])
        {
            let _ = witness.insert_storage(pool_addr, U256::ZERO, U256::from(payout));
            let _ = witness.insert_storage(pool_addr, U256::ONE, U256::from(work));
        }
        let _ = witness.insert_storage(
            INPUT,
            map_slot(EXECUTOR, map_slot(OWNER, U256::ONE)),
            U256::from(AMOUNT),
        );

        Self {
            runtime,
            snapshot: Arc::new(snapshot),
            witness,
            sim,
            gas_quote,
            routers,
        }
    }

    fn route(&self, demand: TokenDemand) -> RouteRequest {
        let mut route =
            RouteRequest::single_swap(self.sim.header.to_block_ref(), demand, NATIVE, 0);
        route.max_hops = 1;
        route.max_splits = 1;
        route.max_slippage_bps = 500;
        route.budget = SolveBudget::DETERMINISTIC;
        route.netting = NettingMode::FlowOnly;
        route
    }

    fn lowering(&self, target: ExecutionTarget) -> LoweringRequest {
        let executor = if target == ExecutionTarget::RawCalldata {
            OWNER
        } else {
            EXECUTOR
        };
        LoweringRequest {
            bundle_id: 0,
            program_id: PORTFOLIO,
            wave: 0,
            required_boundaries: Vec::new(),
            chain: CHAIN,
            target,
            sender: OWNER,
            executor,
            target_address: executor,
            native_value: U256::ZERO,
            nonce: 0,
            max_fee_per_gas: 0,
            max_priority_fee_per_gas: 0,
            gas_limit: 2_000_000,
            block_ref: self.sim.header.to_block_ref(),
            verified_codehashes: BTreeMap::new(),
            verified_impl_codehashes: BTreeMap::new(),
            sealed_code_pins: Vec::new(),
            mandate_hash: self.sim.mandate.canonical_hash(),
            expires_at_unix_secs: self.sim.header.timestamp + 600,
            atomicity: AtomicityRequirement::AtomicSingleTx,
            calls: Vec::new(),
            post_condition_guard: None,
            makina: None,
        }
    }

    fn request<'a>(
        &'a self,
        route: RouteRequest,
        lowering: &'a LoweringRequest,
    ) -> RouteValidationRequest<'a> {
        RouteValidationRequest {
            snapshot: Arc::clone(&self.snapshot),
            route,
            limit: FinalistLimit::default(),
            gas_quote: self.gas_quote,
            lowering,
            swap_insertion_index: 0,
            holder: OWNER,
            vm: Some(SwapVmConfig {
                guard: GUARD,
                delta_math: None,
            }),
            backend: SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
                self.witness.clone(),
                WitnessMissPolicy::AllowEmptyAccountLookup,
            )),
            simulation: &self.sim,
            rpc: None,
            page_cache: None,
        }
    }
}

fn map_slot(addr: Address, slot: U256) -> U256 {
    let mut preimage = [0; 64];
    preimage[12..32].copy_from_slice(addr.as_slice());
    preimage[32..].copy_from_slice(&slot.to_be_bytes::<32>());
    U256::from_be_slice(keccak256(preimage).as_slice())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_finalist_runs_and_lower_rank_wins_on_observed_execution_and_da() {
    let fixture = Fixture::new([0, 1, AMOUNT, AMOUNT, AMOUNT]);
    let mut route = fixture.route(TokenDemand::simple(
        IN,
        OUT,
        U256::from(AMOUNT / 2),
        U256::ZERO,
    ));
    route.demands.push(TokenDemand::simple(
        IN,
        OUT,
        U256::from(AMOUNT / 2),
        U256::ZERO,
    ));
    let lowering = fixture.lowering(ExecutionTarget::RawCalldata);
    let (rpc, reads, server) = serve_pinned_witness(&fixture).await;
    let mut request = fixture.request(route, &lowering);
    request.backend = SimBackendDb::ErpcFork(
        ErpcForkDb::new(rpc, fixture.sim.header, BTreeMap::new()).expect("live shared fork state"),
    );
    let result = fixture
        .runtime
        .validate_top_n_routes(request)
        .await
        .expect("batch");
    server.abort();
    assert_eq!(
        reads.load(Ordering::Relaxed),
        1,
        "five candidates must share one pinned read of the holder's input balance"
    );
    let records = &result.validations;
    assert_eq!(records.len(), 5);
    assert_eq!(
        records[0].status,
        CandidateValidationStatus::Reverted,
        "{records:#?}"
    );
    assert_eq!(
        records[1].status,
        CandidateValidationStatus::FloorMissed,
        "{records:#?}"
    );
    for passing in &records[2..] {
        assert_eq!(
            passing.status,
            CandidateValidationStatus::Verified,
            "{records:#?}"
        );
        assert_eq!(passing.observed_in, Some(U256::from(AMOUNT)));
        assert_eq!(passing.observed_out, Some(U256::from(AMOUNT)));
        assert!(passing.da_fee_wei > U256::ZERO);
    }
    assert!(records[4].signed_score > records[3].signed_score);
    assert!(records[4].signed_score > records[2].signed_score);
    let winner = result.winner.expect("measured winner");
    assert_eq!(Some(winner.sealed.execution_id), records[4].execution_id);
    assert_eq!(
        winner
            .simulation
            .report
            .certificate
            .expect("certificate")
            .execution_id,
        winner.sealed.execution_id.0
    );
}

#[tokio::test]
async fn exact_out_is_ranked_by_measured_input_and_fee() {
    let fixture = Fixture::new([0, 1, AMOUNT, AMOUNT, AMOUNT]);
    let route = fixture.route(TokenDemand::cover_deficit(
        IN,
        OUT,
        U256::from(AMOUNT),
        U256::from(AMOUNT / 2),
        U256::ZERO,
    ));
    let lowering = fixture.lowering(ExecutionTarget::RawCalldata);
    let result = fixture
        .runtime
        .validate_top_n_routes(fixture.request(route, &lowering))
        .await
        .expect("batch");
    let winner = result.winner.expect("passing exact-out route");
    let record = result
        .validations
        .iter()
        .find(|v| v.execution_id == Some(winner.sealed.execution_id))
        .expect("winner");
    assert_eq!(record.status, CandidateValidationStatus::Verified);
    assert!(record.observed_in.expect("input") <= U256::from(AMOUNT));
    assert!(record.observed_out.expect("output") >= U256::from(AMOUNT / 2));
    assert!(
        record.signed_score.is_negative(),
        "exact-out ranks by the negative of spend plus fees"
    );
}

#[tokio::test]
async fn all_failed_routes_have_terminal_results() {
    let fixture = Fixture::new([0; 5]);
    let route = fixture.route(TokenDemand::simple(IN, OUT, U256::from(AMOUNT), U256::ZERO));
    let lowering = fixture.lowering(ExecutionTarget::RawCalldata);
    let result = fixture
        .runtime
        .validate_top_n_routes(fixture.request(route, &lowering))
        .await
        .expect("batch");
    assert!(result.winner.is_none());
    assert_eq!(result.validations.len(), 5);
    assert!(
        result
            .validations
            .iter()
            .all(|v| v.status == CandidateValidationStatus::Reverted)
    );
}

fn read_holder_output_balance() -> LoweringCall {
    LoweringCall {
        target: OUTPUT,
        selector: Some([0x70, 0xa0, 0x82, 0x31]),
        raw_calldata_override: None,
        call_kind: CallKind::StaticCall,
        native_value: U256::ZERO,
        args: vec![CallArg::pinned_address(OWNER, CallArgRole::TargetAddress)],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    }
}

fn guarded_holder_output_balance() -> LoweringCall {
    LoweringCall {
        target: GUARD,
        selector: Some([0xb6, 0x0e, 0x95, 0x0b]),
        args: vec![
            CallArg::pinned_address(OUTPUT, CallArgRole::TokenAddress),
            CallArg::pinned_address(OWNER, CallArgRole::TargetAddress),
        ],
        ..read_holder_output_balance()
    }
}

#[tokio::test]
async fn ordered_holder_sequence_scores_the_swap_before_the_suffix_spends_its_output() {
    use hpm_lowering::ArgMutability;
    let mut fixture = Fixture::new([AMOUNT; 5]);
    let _ = fixture.sim.managed_accounts.insert(EXECUTOR);
    let mut lowering = fixture.lowering(ExecutionTarget::RawCalldata);
    let prefix = read_holder_output_balance();
    let suffix = LoweringCall {
        selector: Some(hpm_lowering::ERC20_TRANSFER_SELECTOR),
        call_kind: CallKind::Call,
        args: vec![
            CallArg::pinned_address(EXECUTOR, CallArgRole::Recipient),
            CallArg::u256(
                U256::from(AMOUNT),
                CallArgRole::BoundedAmount,
                ArgMutability::Pinned,
            ),
        ],
        caller_context: CallerContextRequirement::RequiresHolderMsgSender,
        ..prefix.clone()
    };
    let prefix_data = encode_lowering_call_calldata(&prefix).expect("prefix bytes");
    let suffix_data = encode_lowering_call_calldata(&suffix).expect("suffix bytes");
    lowering.calls = vec![prefix, suffix];
    let route = fixture.route(TokenDemand::simple(IN, OUT, U256::from(AMOUNT), U256::ZERO));
    let mut req = fixture.request(route, &lowering);
    req.swap_insertion_index = 1;
    let result = fixture
        .runtime
        .validate_top_n_routes(req)
        .await
        .expect("shortlist");
    assert_eq!(result.validations.len(), 5);
    for candidate in &result.validations {
        assert_eq!(
            candidate.status,
            CandidateValidationStatus::Verified,
            "{candidate:?}"
        );
        assert_eq!(candidate.observed_in, Some(U256::from(AMOUNT)));
        assert_eq!(candidate.observed_out, Some(U256::from(AMOUNT)));
    }
    let winner = result
        .winner
        .expect("exact ordered bundle should have a winner");
    let txs = &winner.sealed.bundle.transactions;
    assert_eq!(txs.len(), 4);
    assert_eq!(txs[0].data.as_ref(), prefix_data);
    assert_eq!(txs[3].data.as_ref(), suffix_data);
    for (nonce, tx) in (0..).zip(txs) {
        assert_eq!(tx.nonce, nonce);
    }
    let top_frames = winner
        .simulation
        .call_frames
        .iter()
        .filter(|f| f.depth == 0)
        .collect::<Vec<_>>();
    assert_eq!(top_frames.len(), txs.len());
    for (frame, tx) in top_frames.into_iter().zip(txs) {
        assert!(frame.committed);
        assert_eq!(frame.target, tx.to);
        assert_eq!(frame.input.as_ref(), tx.data.as_ref());
    }
    let report = winner.simulation.report;
    assert!(report.success);
    assert_eq!(
        report
            .certificate
            .expect("execution certificate")
            .execution_id,
        winner.sealed.execution_id.0
    );
    let holder_out = report
        .token_deltas
        .iter()
        .find(|d| d.account == OWNER && d.asset == OUT);
    assert_eq!(
        holder_out
            .expect("bundle-wide holder delta")
            .delta_raw_signed,
        "0"
    );
}

#[tokio::test]
async fn same_shortlist_validates_private_multicall_and_weiroll() {
    let fixture = Fixture::new([AMOUNT * 2; 5]);
    for target in [ExecutionTarget::Multicall3, ExecutionTarget::Weiroll] {
        let route = fixture.route(TokenDemand::simple(IN, OUT, U256::from(AMOUNT), U256::ZERO));
        let mut lowering = fixture.lowering(target);
        lowering.calls = vec![
            guarded_holder_output_balance(),
            guarded_holder_output_balance(),
        ];
        let mut request = fixture.request(route, &lowering);
        request.swap_insertion_index = 1;
        let outcome = fixture
            .runtime
            .validate_top_n_routes(request)
            .await
            .expect("authorized atomic route");
        assert_eq!(outcome.validations.len(), 5);
        assert!(
            outcome.winner.is_some(),
            "{target:?}: {:#?}",
            outcome.validations
        );
        assert!(
            outcome
                .validations
                .iter()
                .all(|v| v.status == CandidateValidationStatus::Verified),
            "{target:?}: {:#?}",
            outcome.validations
        );
        assert_ordered_atomic_reads(outcome.winner.expect("atomic winner"));
    }
}

fn assert_ordered_atomic_reads(winner: hpm_runtime::LowerAndSimulateOutput) {
    let txs = &winner.sealed.bundle.transactions;
    assert_eq!(txs.len(), 1, "the atomic backend must seal one transaction");
    let tx = txs.first().expect("sealed atomic transaction");
    let reads =
        encode_lowering_call_calldata(&guarded_holder_output_balance()).expect("balance calldata");
    let frames = &winner.simulation.call_frames;
    let top = frames.first().expect("atomic transaction frame");
    assert_eq!(top.target, tx.to, "REVM must call the sealed target");
    assert_eq!(
        top.input.as_ref(),
        tx.data.as_ref(),
        "REVM must run the sealed ABI envelope verbatim"
    );
    let observed = frames
        .iter()
        .filter(|f| {
            f.committed && f.target == GUARD && f.caller == EXECUTOR && f.input.as_ref() == reads
        })
        .map(|f| U256::from_be_slice(f.output.as_ref()))
        .collect::<Vec<_>>();
    assert_eq!(
        observed,
        [U256::ZERO, U256::from(AMOUNT * 2)],
        "the reads must bracket settlement"
    );
    assert!(
        winner.simulation.report.success,
        "all ordered calls must succeed"
    );
    assert_eq!(
        winner
            .simulation
            .report
            .certificate
            .expect("atomic certificate")
            .execution_id,
        winner.sealed.execution_id.0,
        "the certificate must bind the exact ordered execution"
    );
}

#[tokio::test]
async fn makina_requires_an_active_proof_for_the_exact_prepared_program() {
    let mut fixture = Fixture::new([AMOUNT * 2; 5]);
    let target = ExecutionTarget::Makina {
        dialect: MakinaDialect::MediciV1,
    };
    let mut lowering = fixture.lowering(target);
    lowering.calls = vec![
        guarded_holder_output_balance(),
        guarded_holder_output_balance(),
    ];
    let demand = TokenDemand::simple(IN, OUT, U256::from(AMOUNT), U256::ZERO);
    let mut request = fixture.request(fixture.route(demand.clone()), &lowering);
    request.swap_insertion_index = 1;
    let without = fixture
        .runtime
        .validate_top_n_routes(request)
        .await
        .expect("missing authorization diagnostics");
    assert!(without.winner.is_none());
    assert_eq!(without.validations.len(), 5);
    assert!(
        without
            .validations
            .iter()
            .all(|result| result.status == CandidateValidationStatus::LoweringRefused)
    );

    let first = &without.routing.finalists[0].trades[0];
    let legs: Vec<_> = first
        .legs
        .iter()
        .map(|leg| SwapBatchLeg {
            pool_address: leg.pool_address,
            token_in: leg.token_in,
            token_out: leg.token_out,
            amount_in: leg.amount_in,
            min_amount_out: leg.min_amount_out,
            venue: SwapVenueEncoding::UniV2 {
                router: fixture.routers[usize::try_from(leg.pool_id.0).expect("venue index")],
            },
        })
        .collect();
    let plan = SwapBatchPlan {
        chain: CHAIN,
        holder: OWNER,
        executor: EXECUTOR,
        token_in: IN,
        token_out: OUT,
        total_amount_in: first.amount_in,
        deadline: lowering.expires_at_unix_secs,
        legs: &legs,
        zero_reset_tokens: &BTreeSet::new(),
    };
    let config = SwapVmConfig {
        guard: GUARD,
        delta_math: None,
    };
    let root = ordered_makina_root(&plan, config);
    lowering.makina = Some(MakinaContext {
        metadata: MakinaInstructionMetadata::MediciV1,
        expected_root: root,
        merkle_proof: Vec::new(),
    });
    let mut request = fixture.request(fixture.route(demand.clone()), &lowering);
    request.swap_insertion_index = 1;
    let inactive = fixture
        .runtime
        .validate_top_n_routes(request)
        .await
        .expect("inactive authorization diagnostics");
    assert!(inactive.winner.is_none(), "{:#?}", inactive.validations);
    assert_eq!(
        inactive.validations[0].status,
        CandidateValidationStatus::Reverted,
        "{:#?}",
        inactive.validations
    );

    let _ =
        fixture
            .witness
            .insert_storage(EXECUTOR, U256::ZERO, U256::from_be_slice(root.as_slice()));
    let mut request = fixture.request(fixture.route(demand), &lowering);
    request.swap_insertion_index = 1;
    let active = fixture
        .runtime
        .validate_top_n_routes(request)
        .await
        .expect("active authorization");
    assert!(active.winner.is_some(), "{:#?}", active.validations);
    assert_eq!(
        active.validations[0].status,
        CandidateValidationStatus::Verified
    );
    assert!(
        active.validations[1..]
            .iter()
            .all(|result| result.status == CandidateValidationStatus::LoweringRefused)
    );
    assert_ordered_atomic_reads(active.winner.expect("authorized ordered Makina winner"));
}

fn ordered_makina_root(plan: &SwapBatchPlan<'_>, config: SwapVmConfig) -> B256 {
    let mut prepared = prepare_vm_swap_batch(plan, config).expect("prepare the authorized route");
    if prepared.calls.last() == Some(&prepared.guard.guard_call) {
        let _ = prepared.calls.pop();
    }
    let mut calls = vec![guarded_holder_output_balance()];
    calls.extend(prepared.calls);
    calls.push(guarded_holder_output_balance());
    calls.push(prepared.guard.guard_call);
    let program = compile_weiroll_program_for_dialect(
        &calls,
        WeirollDialect::MakinaVerifiedVm,
        &LoweringPolicy::default(),
    )
    .expect("compile authorized commands");
    let bitmap =
        compute_slot_index_bitmap(&program.commitments, program.state.len()).expect("bitmap");
    compute_medici_v1_leaf(&program.commands, &program.state, bitmap).expect("leaf")
}

#[derive(Clone)]
struct WitnessRpc {
    witness: Arc<OfflineWitnessSnapshot>,
    block: Arc<serde_json::Value>,
    holder_slot_reads: Arc<AtomicUsize>,
}

async fn serve_pinned_witness(
    fixture: &Fixture,
) -> (
    Arc<ErpcClient>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let header = fixture.sim.header;
    let block = serde_json::json!({
        "number": format!("{:#x}", header.block_number),
        "hash": header.block_hash,
        "parentHash": header.parent_hash,
        "nonce": "0x0000000000000000",
        "sha3Uncles": B256::ZERO,
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "transactionsRoot": B256::ZERO,
        "stateRoot": header.state_root,
        "receiptsRoot": B256::ZERO,
        "miner": Address::ZERO,
        "mixHash": header.prevrandao,
        "difficulty": "0x0",
        "extraData": "0x",
        "gasLimit": "0x1c9c380",
        "gasUsed": "0x5208",
        "timestamp": format!("{:#x}", header.timestamp),
        "baseFeePerGas": format!("{:#x}", header.base_fee_per_gas),
        "excessBlobGas": "0x0",
        "transactions": [],
        "uncles": [],
    });
    let reads = Arc::new(AtomicUsize::new(0));
    let state = WitnessRpc {
        witness: Arc::new(fixture.witness.clone()),
        block: Arc::new(block),
        holder_slot_reads: Arc::clone(&reads),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("local witness RPC");
    let addr = listener.local_addr().expect("bound witness RPC");
    let router = axum::Router::new()
        .route("/main/evm/8453", axum::routing::post(witness_rpc))
        .with_state(state);
    let server = tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("serve pinned witness");
    });
    let cfg = ErpcConfig::from_base_url(&format!("http://{addr}"), &[CHAIN]).expect("RPC settings");
    (
        Arc::new(ErpcClient::new(cfg).expect("RPC client")),
        reads,
        server,
    )
}

async fn witness_rpc(
    axum::extract::State(state): axum::extract::State<WitnessRpc>,
    axum::Json(request): axum::Json<serde_json::Value>,
) -> axum::Json<serde_json::Value> {
    use serde_json::{Value, json};
    let params = &request["params"];
    let account = params[0]
        .as_str()
        .and_then(|raw| raw.parse::<Address>().ok())
        .unwrap_or_default();
    let info = state.witness.accounts.get(&account);
    let method = request["method"].as_str().unwrap_or_default();
    if matches!(
        method,
        "eth_getCode" | "eth_getBalance" | "eth_getTransactionCount" | "eth_getStorageAt"
    ) {
        let block = if method == "eth_getStorageAt" {
            &params[2]
        } else {
            &params[1]
        };
        assert_eq!(
            block["blockHash"], state.block["hash"],
            "every witness read is hash-pinned"
        );
    }
    let result = match method {
        "eth_getBlockByNumber" | "eth_getBlockByHash" => Value::clone(&state.block),
        "eth_getCode" => {
            let code = info
                .and_then(|account| {
                    account
                        .code
                        .as_ref()
                        .or_else(|| state.witness.code_by_hash.get(&account.code_hash))
                })
                .map_or(&[][..], |code| code.original_byte_slice());
            json!(format!("0x{}", hex::encode(code)))
        }
        "eth_getBalance" => json!(format!("{:#x}", info.map_or(U256::ZERO, |a| a.balance))),
        "eth_getTransactionCount" => json!(format!("{:#x}", info.map_or(0, |a| a.nonce))),
        "eth_getStorageAt" => {
            let slot = params[1]
                .as_str()
                .and_then(|raw| raw.parse::<U256>().ok())
                .unwrap_or_default();
            if account == INPUT && slot == map_slot(OWNER, U256::ZERO) {
                let _ = state.holder_slot_reads.fetch_add(1, Ordering::Relaxed);
            }
            let value = state
                .witness
                .storage
                .get(&(account, slot))
                .copied()
                .unwrap_or_default();
            json!(format!("{value:#066x}"))
        }
        _ => Value::Null,
    };
    axum::Json(json!({"jsonrpc":"2.0", "id":request["id"], "result":result}))
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "compiles and executes the full three-swap HCL fixture"
)]
async fn multi_statement_hcl_nets_once_before_measured_routing() {
    let fixture = Fixture::new([AMOUNT; 5]);
    let source = format!(
        r#"
workspace "batch" {{
  schema_version = "1.0.0"
  base_currency = asset.funding
  owner = "{OWNER}"
}}
asset "funding" {{
  chain = "base"
  address = "{INPUT}"
  decimals = 18
  symbol = "FUND"
}}
asset "proceeds" {{
  chain = "base"
  address = "{OUTPUT}"
  decimals = 18
  symbol = "OUT"
}}
swap "first" {{
  chain = "base"
  asset_in = asset.funding
  asset_out = asset.proceeds
  amount_in = units("0.5", asset.funding)
}}
swap "second" {{
  chain = "base"
  asset_in = asset.funding
  asset_out = asset.proceeds
  amount_in = units("0.5", asset.funding)
}}
swap "offset" {{
  chain = "base"
  asset_in = asset.proceeds
  asset_out = asset.funding
  amount_in = units("0.26", asset.proceeds)
}}
"#,
    );
    let program = hpm_hcl::compile_str(
        "batch.hcl",
        &source,
        Some(fixture.runtime.registry()),
        &hpm_hcl::CompileOptions::default(),
    )
    .into_result()
    .expect("compiled HCL swaps");
    let plan = fixture
        .runtime
        .plan_and_route(hpm_runtime::PlanAndRouteRequest {
            input: hpm_runtime::PlanInput::for_backend(
                &program,
                ExecutionTarget::RawCalldata,
                OWNER,
                OWNER,
            )
            .expect("flow arena"),
            planner_config: None,
            initial_diagnostics: Vec::new(),
            route_request: None,
            pool_snapshot: None,
        })
        .expect("strategy planning");
    let bundle = &plan.plan.response.dag.atomic_bundles[0];
    let (rpc, _, server) = serve_pinned_witness(&fixture).await;
    let mut route =
        hpm_runtime::compiled_bundle_route_request(&program, bundle, OWNER, &rpc, &fixture.sim)
            .await
            .expect("bundle demand extraction");
    server.abort();
    assert_eq!(
        route.demands.len(),
        3,
        "all three HCL statements are present"
    );
    route.max_hops = 1;
    route.max_splits = 1;
    let lowering = fixture.lowering(ExecutionTarget::RawCalldata);
    let output = fixture
        .runtime
        .validate_top_n_routes(fixture.request(route, &lowering))
        .await
        .expect("measured HCL routing");
    assert_eq!(output.cow_netting.len(), 1, "opposing demands net once");
    assert!(
        output.winner.is_some(),
        "no HCL route winner: {:#?}",
        output.validations
    );
    let artifact = output.winner.expect("route winner");
    let chosen = output
        .validations
        .iter()
        .find(|result| result.execution_id == Some(artifact.sealed.execution_id))
        .expect("winner observations");
    assert_eq!(
        chosen.observed_in,
        Some(U256::from(3 * AMOUNT / 4)),
        "only net input reaches the AMM"
    );
}

#[tokio::test]
async fn desired_state_exact_out_records_measured_fees_in_flow_pricing() {
    use hpm_execution_ir::model::{
        HolderRef, IntentIndex, RouteQuery, RouteQueryId, RouteQueryKind,
    };
    let fixture = Fixture::new([AMOUNT; 5]);
    let lowering = fixture.lowering(ExecutionTarget::RawCalldata);
    let route = fixture.route(TokenDemand::simple(IN, OUT, U256::from(AMOUNT), U256::ZERO));
    let query_id = RouteQueryId(0);
    let queries = [RouteQuery {
        id: query_id,
        holder: HolderRef {
            chain: CHAIN,
            holder: OWNER,
        },
        kind: RouteQueryKind::CoverDeficit {
            asset_in: IN,
            asset_out: OUT,
            amount_out: U256::from(AMOUNT / 2),
        },
        demand: IntentIndex(0),
    }];
    let input_ceilings = std::iter::once((query_id, U256::from(AMOUNT))).collect();
    let mut fill = hpm_flow::RouteFillConfig::new(ExecutionTarget::RawCalldata, OWNER);
    let result = fixture
        .runtime
        .validate_desired_state_routes(hpm_runtime::DesiredRouteValidationRequest {
            validation: fixture.request(route, &lowering),
            queries: &queries,
            input_ceilings: &input_ceilings,
            fill: &mut fill,
        })
        .await
        .expect("desired-state route simulation");
    let winner = result.winner.expect("winner");
    let pricing = &fill.route_pricing[&query_id];
    assert_eq!(
        pricing.total_gas_units, winner.simulation.report.gas_breakdown.tx_gas_used,
        "flow pricing uses observed bundle gas"
    );
    assert!(
        pricing.total_fee_in_base_units > U256::ZERO,
        "flow pricing includes execution and DA"
    );
}

#[tokio::test]
async fn desired_state_prices_each_winning_trade_in_the_shared_output_token() {
    use hpm_execution_ir::model::{
        HolderRef, IntentIndex, RouteQuery, RouteQueryId, RouteQueryKind,
    };
    let mut fixture = Fixture::new([AMOUNT; 5]);
    // Each pool pays a different gas weight, with three wei per output unit.
    let snapshot = Arc::make_mut(&mut fixture.snapshot);
    snapshot.tokens[2].base_price_hint_e18 = 3 * AMOUNT;
    for id in 0..5 {
        let mut venue = snapshot.venue_meta(PoolId(id)).expect("venue");
        venue.base_gas_units = 100_000 + id * 10_000;
        snapshot
            .set_pool_venue_meta(PoolId(id), venue)
            .expect("weight");
    }
    let lowering = fixture.lowering(ExecutionTarget::RawCalldata);
    let route = fixture.route(TokenDemand::simple(IN, OUT, U256::from(AMOUNT), U256::ZERO));
    // Exact-output queries remain separate trades even when the pair is identical.
    let queries = [0, 1].map(|i| RouteQuery {
        id: RouteQueryId(i),
        holder: HolderRef {
            chain: CHAIN,
            holder: OWNER,
        },
        kind: RouteQueryKind::CoverDeficit {
            asset_in: IN,
            asset_out: OUT,
            amount_out: U256::from(AMOUNT / 6),
        },
        demand: IntentIndex(i),
    });
    let input_ceilings = queries
        .iter()
        .map(|q| (q.id, U256::from(AMOUNT / 3)))
        .collect();
    let mut fill = hpm_flow::RouteFillConfig::new(ExecutionTarget::RawCalldata, OWNER);
    let result = fixture
        .runtime
        .validate_desired_state_routes(hpm_runtime::DesiredRouteValidationRequest {
            validation: fixture.request(route, &lowering),
            queries: &queries,
            input_ceilings: &input_ceilings,
            fill: &mut fill,
        })
        .await
        .expect("desired-state route simulation");
    let winner = result.winner.expect("passing portfolio");
    let gas = winner.simulation.report.gas_breakdown;
    assert_ne!(
        fill.route_pricing[&queries[0].id].total_fee_in_base_units,
        fill.route_pricing[&queries[1].id].total_fee_in_base_units,
        "the converter must handle distinct shares for a repeated output token"
    );
    let mut units = 0;
    let mut wei = U256::ZERO;
    for query in queries {
        let pricing = &fill.route_pricing[&query.id];
        units += pricing.total_gas_units;
        wei += pricing.total_fee_in_base_units;
        assert_eq!(
            pricing.total_fee_in_output_units,
            hpm_routing::convert_wei_fee_to_token_units_ceil(
                &result.snapshot,
                pricing.total_fee_in_base_units,
                TokenId(2)
            )
            .expect("single conversion"),
            "each trade pays its own rounded output fee"
        );
    }
    assert_eq!(units, gas.tx_gas_used, "all measured gas is allocated");
    assert_eq!(
        wei.to_string(),
        gas.total_native_fee_wei,
        "all wei are allocated"
    );
}

#[tokio::test]
async fn strict_manifest_enforcement_rejects_mismatched_router_bytecode() {
    let fixture = Fixture::new_with_unmodified_manifest([AMOUNT * 2; 5]);
    let lowering = fixture.lowering(ExecutionTarget::RawCalldata);
    let route = fixture.route(TokenDemand::simple(IN, OUT, U256::from(AMOUNT), U256::ZERO));
    let outcome = fixture
        .runtime
        .validate_top_n_routes(fixture.request(route, &lowering))
        .await
        .expect("strict enforcement returns deterministic candidate refusal");
    assert!(
        outcome.validations.iter().any(|v| {
            v.status == CandidateValidationStatus::LoweringRefused
                && v.failure_detail
                    .as_deref()
                    .is_some_and(|d| d.contains("disagrees with manifest codehash"))
        }),
        "mismatched manifest router bytecode must be refused under RequireManifestForCertification: {:#?}",
        outcome.validations
    );
}
