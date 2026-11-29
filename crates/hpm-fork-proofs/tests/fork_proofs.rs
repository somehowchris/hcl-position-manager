//! Deterministic & Live Ephemeral Anvil Real-EOA Fork Proofs (`SPEC-03`, `ADR-003`, `SIM-002`,
//! `FC-01`, `FC-10`).
//!
//! Strictly enforces:
//! - ZERO account impersonation or cheatcodes anywhere in this file.
//! - ZERO `alloy-signer-local` imports (all signing occurs strictly inside `hpm-exec`).
//! - Real ECDSA-signed EIP-1559 transactions executed on live ephemeral Foundry `anvil` nodes.

#![expect(
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "end-to-end Anvil fork proof tests assert loudly on setup, simulation, and parity invariants"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, TxKind, U256};
use alloy_sol_types::SolCall;
use hpm_domain::{AssetId, Chain, ExecutionTarget, Known, PlanId, ProgramId, ProtocolId};
use hpm_exec::{ExecutionMode, ReconciliationOutcome};
use hpm_execution_ir::{SealedCodePin, SealedProxyExpectation};
use hpm_flow::{FlowPlannerConfig, VerifiedBundleAttestation};
use hpm_fork_proofs::harness::{approveCall, deposit_0Call, deposit_1Call, transferCall};
use hpm_fork_proofs::{
    AnvilLaunchConfig, DeployedProofSuite, EphemeralAnvilHarness, run_live_rpc_fork_proof,
    workspace_root_dir, zero_l1_fee_base_config,
};
use hpm_hcl::{CompileMode, CompileOptions};
use hpm_indexer::{
    AssetBasePrice as IndexerAssetBasePrice, CheckpointCacheMode, CheckpointCadence,
    HistoricalPricingTable, IndexerStore, WalletDiscoveryRequest, WalletHistoryRequest,
};
use hpm_lowering::{
    ArgMutability, AtomicityRequirement, BalanceFloorCheck, CallArg, CallArgRole, CallFailureMode,
    CallKind, CallerContextRequirement, CodehashCheck, LoweringCall, LoweringRequest,
    PostConditionBundle, ReturnCaptureMode, ZeroAllowanceCheck, build_post_condition_guard_spec,
};
use hpm_rpc::SnapshotHeader;
use hpm_runtime::{
    AnalyzeWalletHistoryRequest, ApprovalGrant, ExecuteApprovedRequest, ExecutionSigningInput,
    HpmRuntime, LowerAndSimulateOutput, LowerAndSimulateRequest, PlanAndRouteRequest, PlanInput,
    RuntimeError, SimulationContextInput,
};
use hpm_sim::{
    AssetBasePrice, BaseL1FeeConfig, PostConditionEnforcement, RegistryEnforcement,
    SimulationBlockMode, TrackedAllowanceQuery, TrackedBalanceQuery,
};
use tempfile::TempDir;

const ONE_ETH: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);
const TWO_ETH: U256 = U256::from_limbs([2_000_000_000_000_000_000, 0, 0, 0]);
const FIVE_ETH: U256 = U256::from_limbs([5_000_000_000_000_000_000, 0, 0, 0]);
const POINT_ONE_ETH: U256 = U256::from_limbs([100_000_000_000_000_000, 0, 0, 0]);

fn build_hcl_weth_wrap_program(chain: Chain, owner: Address, weth_codehash: B256) -> String {
    let (chain_slug, weth_id, weth_addr) = match chain {
        Chain::Base => (
            "base",
            "weth_base",
            "0x4200000000000000000000000000000000000006",
        ),
        _ => (
            "mainnet",
            "weth_eth",
            "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
        ),
    };
    format!(
        r#"
workspace "e2e_fork_proof" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.eth
}}

asset "eth" {{
  chain    = "{chain_slug}"
  native   = true
  decimals = 18
}}

asset "weth" {{
  chain    = "{chain_slug}"
  address  = "{weth_addr}"
  decimals = 18
}}

contract "weth9" {{
  chain         = "{chain_slug}"
  address       = "{weth_addr}"
  verified_hash = "keccak256:{weth_codehash}"
  registry_ref  = "{weth_id}"
}}

position "weth_vault_entry" {{
  chain            = "{chain_slug}"
  owner            = "{owner}"
  protocol         = "weth"
  base_currency    = asset.eth
  layer_kind       = "base_asset"
  receipt_standard = "erc20"
  receipt_asset    = asset.weth
}}

deposit "wrap_and_enter" {{
  position     = position.weth_vault_entry
  mode         = "create"
  assets       = {{ (asset.eth) = units("1.0", asset.eth) }}
  slippage_bps = bps(25)
}}
"#
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "helper constructs explicit typed lowering request for WETH9 wrap + ERC-4626 vault deposit + HpmPostConditionGuard"
)]
fn build_guarded_vault_deposit_request(
    bundle_id: u32,
    program_id: ProgramId,
    chain: Chain,
    suite: DeployedProofSuite,
    user_eoa: Address,
    user_nonce: u64,
    pre_header: SnapshotHeader,
    deposit_wei: U256,
    min_shares_out: U256,
    fixed_gas_price_wei: u128,
    mandate_hash: B256,
    expires_at: u64,
) -> LoweringRequest {
    let guard_bundle = PostConditionBundle {
        deadline: U256::from(expires_at),
        codeChecks: vec![
            CodehashCheck {
                target: suite.weth,
                expectedHash: suite.weth_codehash,
            },
            CodehashCheck {
                target: suite.vault,
                expectedHash: suite.vault_codehash,
            },
            CodehashCheck {
                target: suite.guard,
                expectedHash: suite.guard_codehash,
            },
        ],
        balanceFloors: vec![BalanceFloorCheck {
            token: suite.vault,
            account: user_eoa,
            minPostBal: min_shares_out,
        }],
        zeroAllowances: vec![ZeroAllowanceCheck {
            token: suite.weth,
            owner: suite.multicall3,
            spender: suite.vault,
        }],
        ..PostConditionBundle::default()
    };

    let mut verified_codehashes = BTreeMap::new();
    verified_codehashes.insert(suite.multicall3, suite.multicall3_codehash);
    verified_codehashes.insert(suite.weth, suite.weth_codehash);
    verified_codehashes.insert(suite.vault, suite.vault_codehash);
    verified_codehashes.insert(suite.guard, suite.guard_codehash);

    LoweringRequest {
        bundle_id,
        program_id,
        wave: 0,
        required_boundaries: Vec::new(),
        chain,
        target: ExecutionTarget::Multicall3,
        sender: user_eoa,
        executor: suite.multicall3,
        target_address: suite.multicall3,
        native_value: deposit_wei,
        nonce: user_nonce,
        max_fee_per_gas: fixed_gas_price_wei,
        max_priority_fee_per_gas: fixed_gas_price_wei,
        gas_limit: 650_000,
        block_ref: pre_header.to_block_ref(),
        verified_codehashes,
        verified_impl_codehashes: BTreeMap::new(),
        sealed_code_pins: vec![
            SealedCodePin {
                address: suite.multicall3,
                expected_runtime_codehash: suite.multicall3_codehash,
                invoked_selectors: Vec::new(),
                proxy: SealedProxyExpectation::None,
            },
            SealedCodePin {
                address: suite.weth,
                expected_runtime_codehash: suite.weth_codehash,
                invoked_selectors: vec![deposit_0Call::SELECTOR, approveCall::SELECTOR],
                proxy: SealedProxyExpectation::None,
            },
            SealedCodePin {
                address: suite.vault,
                expected_runtime_codehash: suite.vault_codehash,
                invoked_selectors: vec![deposit_1Call::SELECTOR],
                proxy: SealedProxyExpectation::None,
            },
            SealedCodePin {
                address: suite.guard,
                expected_runtime_codehash: suite.guard_codehash,
                invoked_selectors: Vec::new(),
                proxy: SealedProxyExpectation::None,
            },
        ],
        mandate_hash,
        expires_at_unix_secs: expires_at,
        atomicity: AtomicityRequirement::AtomicSingleTx,
        calls: vec![
            // Call 0: WETH9.deposit{value: deposit_wei}() (mints WETH to Multicall3)
            LoweringCall {
                target: suite.weth,
                selector: Some(deposit_0Call::SELECTOR),
                raw_calldata_override: None,
                call_kind: CallKind::CallWithValue,
                native_value: deposit_wei,
                args: Vec::new(),
                return_mode: ReturnCaptureMode::Discard,
                caller_context: CallerContextRequirement::ContextAgnostic,
                failure_mode: CallFailureMode::MustSucceed,
            },
            // Call 1: WETH9.approve(vault, deposit_wei) (spent to 0 inside Call 2)
            LoweringCall {
                target: suite.weth,
                selector: Some(approveCall::SELECTOR),
                raw_calldata_override: None,
                call_kind: CallKind::Call,
                native_value: U256::ZERO,
                args: vec![
                    CallArg::pinned_address(suite.vault, CallArgRole::Spender),
                    CallArg::u256(
                        deposit_wei,
                        CallArgRole::BoundedAmount,
                        ArgMutability::Pinned,
                    ),
                ],
                return_mode: ReturnCaptureMode::Discard,
                caller_context: CallerContextRequirement::ContextAgnostic,
                failure_mode: CallFailureMode::MustSucceed,
            },
            // Call 2: ProofErc4626Vault.deposit(deposit_wei, user_eoa)
            LoweringCall {
                target: suite.vault,
                selector: Some(deposit_1Call::SELECTOR),
                raw_calldata_override: None,
                call_kind: CallKind::Call,
                native_value: U256::ZERO,
                args: vec![
                    CallArg::u256(
                        deposit_wei,
                        CallArgRole::BoundedAmount,
                        ArgMutability::Pinned,
                    ),
                    CallArg::pinned_address(user_eoa, CallArgRole::Recipient),
                ],
                return_mode: ReturnCaptureMode::Discard,
                caller_context: CallerContextRequirement::ContextAgnostic,
                failure_mode: CallFailureMode::MustSucceed,
            },
        ],
        post_condition_guard: Some(build_post_condition_guard_spec(suite.guard, &guard_bundle)),
        makina: None,
    }
}

fn build_sim_context(
    plan_id: PlanId,
    chain: Chain,
    suite: DeployedProofSuite,
    user_eoa: Address,
    pre_header: SnapshotHeader,
    base_l1_fee_config: BaseL1FeeConfig,
) -> SimulationContextInput {
    let base_currency = AssetId::native(chain);
    let mut asset_prices = BTreeMap::new();
    asset_prices.insert(base_currency, AssetBasePrice::one());
    asset_prices.insert(AssetId::erc20(chain, suite.weth), AssetBasePrice::one());
    asset_prices.insert(AssetId::erc20(chain, suite.vault), AssetBasePrice::one());

    let mut allowed_spenders = BTreeSet::new();
    allowed_spenders.insert(suite.vault);

    let mut allowed_recipients = BTreeSet::new();
    allowed_recipients.insert(suite.weth);
    allowed_recipients.insert(suite.vault);
    allowed_recipients.insert(user_eoa);

    SimulationContextInput {
        plan_id,
        header: pre_header,
        block_mode: SimulationBlockMode::HypotheticalChildBlock {
            next_block_number: pre_header.block_number + 1,
            next_timestamp: pre_header.timestamp + 1,
            next_base_fee: None,
        },
        beneficiary: Address::ZERO,
        prevrandao: pre_header
            .prevrandao
            .filter(|p| !p.is_zero())
            .unwrap_or_else(|| B256::repeat_byte(0x42)),
        base_l1_fee_config,
        mandate: None,
        base_currency: Some(base_currency),
        postcondition_enforcement: Some(PostConditionEnforcement::MandatoryForStateChanging),
        registry_enforcement: Some(RegistryEnforcement::RequireManifestForCertification),
        contract_checks: Vec::new(),
        tracked_balances: vec![
            TrackedBalanceQuery {
                account: user_eoa,
                token: suite.vault,
            },
            TrackedBalanceQuery {
                account: suite.vault,
                token: suite.weth,
            },
            TrackedBalanceQuery {
                account: suite.multicall3,
                token: suite.weth,
            },
        ],
        tracked_allowances: vec![TrackedAllowanceQuery {
            owner: suite.multicall3,
            token: suite.weth,
            spender: suite.vault,
        }],
        allowed_spenders,
        allowed_recipients,
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: BTreeSet::new(),
        expected_safe_module: None,
        asset_prices,
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: None,
    }
}

fn apply_revm_signed_delta(
    sim_out: &LowerAndSimulateOutput,
    pre_balance: U256,
    account: Address,
    asset: AssetId,
) -> Option<U256> {
    let raw = &sim_out
        .simulation
        .report
        .token_deltas
        .iter()
        .find(|d| d.account == account && d.asset == asset)?
        .delta_raw_signed;
    if let Some(neg) = raw.strip_prefix('-') {
        let mag = U256::from_str_radix(neg, 10).ok()?;
        pre_balance.checked_sub(mag)
    } else {
        let pos = raw.strip_prefix('+').unwrap_or(raw);
        let mag = U256::from_str_radix(pos, 10).ok()?;
        pre_balance.checked_add(mag)
    }
}

#[tokio::test]
async fn e2e_mainnet_real_eoa_compile_lower_revm_broadcast_parity() {
    let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_mainnet())
        .await
        .expect("spawn ephemeral mainnet anvil");
    let ws_root = workspace_root_dir();
    let tmp = TempDir::new().expect("tempdir");

    let suite = harness
        .deploy_proof_suite(&ws_root)
        .await
        .expect("deploy real Solidity suite via signed EIP-1559 CREATE txs");
    let user_signer = harness
        .create_funded_eoa(FIVE_ETH)
        .await
        .expect("fund fresh EOA via real signed EIP-1559 transfer");
    let user_eoa = user_signer.address();

    let runtime = harness
        .build_runtime(&ws_root, &tmp.path().join("mainnet_exec.redb"))
        .expect("build HpmRuntime");

    // 1. Pin live Anvil header & observed EOA balance, then compile HCL -> 5-pass Flow DAG.
    let pre_header = harness.latest_header().await.expect("latest header");
    let pre_user_eth = harness
        .erpc()
        .get_balance_pinned(&pre_header, user_eoa)
        .await
        .expect("pre ETH balance");
    let pre_user_shares = harness
        .query_erc20_balance(&pre_header, suite.vault, user_eoa)
        .await
        .expect("pre vault shares");
    let user_nonce = harness
        .erpc()
        .get_transaction_count_pinned(&pre_header, user_eoa)
        .await
        .expect("fetch EOA nonce");
    assert_eq!(user_nonce, 0, "freshly funded EOA must start at nonce 0");

    let weth_entry = runtime
        .registry()
        .get_by_id(&hpm_domain::ContractId::new("weth_eth").expect("weth_eth id"))
        .expect("weth_eth in manifest");
    let hcl_source =
        build_hcl_weth_wrap_program(Chain::EthereumMainnet, user_eoa, weth_entry.codehash);
    let compiled = runtime
        .compile_hcl(
            "mainnet_vault.hcl",
            &hcl_source,
            &CompileOptions {
                mode: CompileMode::Plan,
                ..CompileOptions::default()
            },
        )
        .expect("compile HCL");
    let mut planner_cfg = FlowPlannerConfig::new(AssetId::native(Chain::EthereumMainnet));
    planner_cfg.observed_balances.insert(
        (
            Chain::EthereumMainnet,
            user_eoa,
            AssetId::native(Chain::EthereumMainnet),
        ),
        u128::try_from(pre_user_eth).expect("pre_user_eth fits u128"),
    );
    let mut planned = runtime
        .plan_and_route(PlanAndRouteRequest {
            input: PlanInput::Compiled {
                program: &compiled,
                default_target: Some(ExecutionTarget::Multicall3),
                default_sender: user_eoa,
                default_executor: suite.multicall3,
            },
            planner_config: Some(planner_cfg),
            initial_diagnostics: Vec::new(),
            route_request: None,
            pool_snapshot: None,
        })
        .expect("plan Flow DAG");
    assert!(
        !planned.plan.response.can_approve,
        "plan must NOT self-approve prior to simulation"
    );
    let bundle_id = planned.plan.response.dag.atomic_bundles[0].bundle_id;

    // 2. Lower with HpmPostConditionGuard and simulate in local REVM 42 over live ErpcForkDb.

    // Setting max_fee_per_gas == max_priority_fee_per_gas fixes effective_gas_price exactly across
    // REVM and Anvil regardless of 12.5% EIP-1559 child-block base-fee step!
    let fixed_gas_price: u128 = 2_000_000_000;
    let expires_at = pre_header.timestamp + 600;
    let lowering_req = build_guarded_vault_deposit_request(
        bundle_id,
        planned.plan.program_id,
        Chain::EthereumMainnet,
        suite,
        user_eoa,
        user_nonce,
        pre_header,
        ONE_ETH,
        ONE_ETH,
        fixed_gas_price,
        runtime.config().mandate.canonical_hash(),
        expires_at,
    );

    let fork_db = runtime
        .build_live_fork_db(pre_header)
        .expect("build ErpcForkDb");
    let sim_ctx = build_sim_context(
        planned.plan.response.plan_id,
        Chain::EthereumMainnet,
        suite,
        user_eoa,
        pre_header,
        BaseL1FeeConfig::LoadFromPredeploy,
    );

    let sim_out = runtime
        .lower_and_simulate(LowerAndSimulateRequest {
            lowering_request: &lowering_req,
            lowering_policy: None,
            backend: fork_db,
            sim_context: sim_ctx,
            accounting: None,
            plan_output: Some(&mut planned.plan),
            expected_approval_digest: None,
            now_unix_secs: pre_header.timestamp + 2,
        })
        .expect("lower_and_simulate over live Anvil ErpcForkDb");

    assert!(
        sim_out.simulation.report.success,
        "local REVM simulation must succeed; alerts={:?} revert={:?}",
        sim_out.simulation.report.risk_alerts, sim_out.simulation.report.revert_reason
    );
    let cert = sim_out
        .simulation
        .report
        .certificate
        .as_ref()
        .expect("certified REVM simulation must emit SimulationCertificate");
    assert!(
        !sim_out.approval_eligible && !planned.plan.response.can_approve,
        "lower_and_simulate must never self-approve without external digest"
    );

    // 3. Explicit operator attestation -> can_approve becomes true -> broadcast via Broadcaster!
    let operator_digest = sim_out.simulation.report.approval_digest;
    let eligible = HpmRuntime::bind_plan_approval_eligibility(
        &mut planned.plan,
        &[VerifiedBundleAttestation {
            lowered_bundle: &sim_out.sealed.bundle,
            expected_approval_digest: operator_digest,
            certificate: cert,
        }],
        pre_header.timestamp + 2,
    );
    assert!(eligible && planned.plan.response.can_approve);

    let broadcast = runtime
        .execute_approved(ExecuteApprovedRequest {
            bundle: &sim_out.sealed.bundle,
            certificate: Some(cert),
            grant: ApprovalGrant {
                execution_id: sim_out.sealed.execution_id,
                expected_approval_digest: operator_digest,
                now_unix_secs: pre_header.timestamp + 2,
                mode: ExecutionMode::LiveBroadcast,
            },
            boundary_envelopes: &[],
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await
        .expect("broadcast real signed bundle to live Anvil");
    assert_eq!(broadcast.transactions.len(), 1);
    let tx_hash = broadcast.transactions[0].tx_hash;

    let receipt = harness
        .wait_for_receipt(tx_hash, Duration::from_secs(15))
        .await
        .expect("wait for mined Anvil receipt");
    assert!(
        receipt.status(),
        "real guarded WETH9 + ERC-4626 bundle must succeed on Anvil (status == 1)"
    );

    let recon = runtime
        .reconcile_execution(sim_out.sealed.execution_id, 0, pre_header.timestamp + 5)
        .await
        .expect("reconcile confirmed tx in redb journal");
    assert!(
        matches!(
            recon,
            ReconciliationOutcome::Confirmed {
                evm_succeeded: true,
                ..
            }
        ),
        "journal reconciliation must confirm evm_succeeded=true, got {recon:?}"
    );

    // 4. SIM-002: Assert EXACT 0-wei parity between local REVM 42 prediction and live Anvil state!
    let post_header = harness.latest_header().await.expect("post header");
    let anvil_post_eth = harness
        .erpc()
        .get_balance_pinned(&post_header, user_eoa)
        .await
        .expect("post ETH balance");
    let anvil_post_vault_shares = harness
        .query_erc20_balance(&post_header, suite.vault, user_eoa)
        .await
        .expect("post vault shares");
    let anvil_post_vault_weth = harness
        .query_erc20_balance(&post_header, suite.weth, suite.vault)
        .await
        .expect("post vault WETH");
    let anvil_post_mc3_weth = harness
        .query_erc20_balance(&post_header, suite.weth, suite.multicall3)
        .await
        .expect("post multicall3 WETH");
    let anvil_post_allowance = harness
        .query_erc20_allowance(&post_header, suite.weth, suite.multicall3, suite.vault)
        .await
        .expect("post residual allowance");

    let revm_gas = sim_out.simulation.report.gas_breakdown.tx_gas_used;
    assert_eq!(
        revm_gas, receipt.gas_used,
        "SIM-002 exact 0-gas parity between REVM 42 and live Anvil"
    );

    let revm_post_eth = apply_revm_signed_delta(
        &sim_out,
        pre_user_eth,
        user_eoa,
        AssetId::native(Chain::EthereumMainnet),
    )
    .expect("REVM predicted post ETH delta");
    let revm_post_shares = apply_revm_signed_delta(
        &sim_out,
        pre_user_shares,
        user_eoa,
        AssetId::erc20(Chain::EthereumMainnet, suite.vault),
    )
    .expect("REVM predicted post vault shares delta");

    assert_eq!(
        anvil_post_eth, revm_post_eth,
        "SIM-002 exact 0-wei ETH parity between REVM 42 and live Anvil"
    );
    assert_eq!(
        anvil_post_vault_shares, revm_post_shares,
        "SIM-002 exact 0-wei ERC-4626 vault shares parity between REVM 42 and live Anvil"
    );
    assert_eq!(anvil_post_vault_shares, ONE_ETH);
    assert_eq!(anvil_post_vault_weth, ONE_ETH);
    assert_eq!(anvil_post_mc3_weth, U256::ZERO);
    assert_eq!(anvil_post_allowance, U256::ZERO);
}

#[tokio::test]
async fn e2e_base_chain_real_eoa_guarded_execution() {
    let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_base())
        .await
        .expect("spawn ephemeral Base chainId 8453 anvil");
    let ws_root = workspace_root_dir();
    let tmp = TempDir::new().expect("tempdir");

    let suite = harness
        .deploy_proof_suite(&ws_root)
        .await
        .expect("deploy Solidity suite on Base anvil");
    let user_signer = harness
        .create_funded_eoa(FIVE_ETH)
        .await
        .expect("fund fresh Base EOA via signed EIP-1559 transfer");
    let user_eoa = user_signer.address();

    let runtime = harness
        .build_runtime(&ws_root, &tmp.path().join("base_exec.redb"))
        .expect("build Base HpmRuntime");

    let pre_header = harness.latest_header().await.expect("latest Base header");
    assert_eq!(pre_header.chain, Chain::Base);
    let pre_base_eth = harness
        .erpc()
        .get_balance_pinned(&pre_header, user_eoa)
        .await
        .expect("Base pre ETH");
    let pre_base_shares = harness
        .query_erc20_balance(&pre_header, suite.vault, user_eoa)
        .await
        .expect("Base pre shares");
    let user_nonce = harness
        .erpc()
        .get_transaction_count_pinned(&pre_header, user_eoa)
        .await
        .expect("Base EOA nonce");

    let weth_base_entry = runtime
        .registry()
        .get_by_id(&hpm_domain::ContractId::new("weth_base").expect("weth_base id"))
        .expect("weth_base in manifest");
    let hcl_source = build_hcl_weth_wrap_program(Chain::Base, user_eoa, weth_base_entry.codehash);
    let compiled = runtime
        .compile_hcl(
            "base_vault.hcl",
            &hcl_source,
            &CompileOptions {
                mode: CompileMode::Plan,
                ..CompileOptions::default()
            },
        )
        .expect("compile Base HCL");
    let mut base_planner_cfg = FlowPlannerConfig::new(AssetId::native(Chain::Base));
    base_planner_cfg.observed_balances.insert(
        (Chain::Base, user_eoa, AssetId::native(Chain::Base)),
        u128::try_from(pre_base_eth).expect("pre_base_eth fits u128"),
    );
    let mut planned = runtime
        .plan_and_route(PlanAndRouteRequest {
            input: PlanInput::Compiled {
                program: &compiled,
                default_target: Some(ExecutionTarget::Multicall3),
                default_sender: user_eoa,
                default_executor: suite.multicall3,
            },
            planner_config: Some(base_planner_cfg),
            initial_diagnostics: Vec::new(),
            route_request: None,
            pool_snapshot: None,
        })
        .expect("plan Base Flow DAG");
    let bundle_id = planned.plan.response.dag.atomic_bundles[0].bundle_id;

    let fixed_gas_price: u128 = 50_000_000;
    let expires_at = pre_header.timestamp + 600;
    let lowering_req = build_guarded_vault_deposit_request(
        bundle_id,
        planned.plan.program_id,
        Chain::Base,
        suite,
        user_eoa,
        user_nonce,
        pre_header,
        ONE_ETH,
        ONE_ETH,
        fixed_gas_price,
        runtime.config().mandate.canonical_hash(),
        expires_at,
    );

    // 1. Verify BaseSimContext / Beryl post-Jovian L1 DA + operator fee modeling produces non-zero fees.
    let fee_check_db = runtime
        .build_live_fork_db(pre_header)
        .expect("Base fork DB for L1 DA fee verification");
    let fee_check_ctx = build_sim_context(
        planned.plan.response.plan_id,
        Chain::Base,
        suite,
        user_eoa,
        pre_header,
        BaseL1FeeConfig::realistic_offline_post_jovian(pre_header.block_number + 1),
    );
    let fee_sim = runtime
        .lower_and_simulate(LowerAndSimulateRequest {
            lowering_request: &lowering_req,
            lowering_policy: None,
            backend: fee_check_db,
            sim_context: fee_check_ctx,
            accounting: None,
            plan_output: None,
            expected_approval_digest: None,
            now_unix_secs: pre_header.timestamp + 2,
        })
        .expect("Base Beryl L1 DA + Jovian operator fee simulation");
    assert!(fee_sim.simulation.report.success);
    assert!(
        U256::from_str_radix(&fee_sim.simulation.report.gas_breakdown.l1_data_fee_wei, 10)
            .is_ok_and(|v| v > U256::ZERO),
        "BaseSimContext Beryl must account non-zero Fjord L1 DA fee"
    );

    // 2. Simulate under BaseSimContext Beryl matched to local Anvil fee schedule & broadcast!
    let fork_db = runtime
        .build_live_fork_db(pre_header)
        .expect("Base ErpcForkDb");
    let sim_ctx = build_sim_context(
        planned.plan.response.plan_id,
        Chain::Base,
        suite,
        user_eoa,
        pre_header,
        zero_l1_fee_base_config(pre_header.block_number + 1),
    );
    let sim_out = runtime
        .lower_and_simulate(LowerAndSimulateRequest {
            lowering_request: &lowering_req,
            lowering_policy: None,
            backend: fork_db,
            sim_context: sim_ctx,
            accounting: None,
            plan_output: Some(&mut planned.plan),
            expected_approval_digest: None,
            now_unix_secs: pre_header.timestamp + 2,
        })
        .expect("Base lower_and_simulate");
    assert!(sim_out.simulation.report.success);
    assert!(
        !sim_out.approval_eligible && !planned.plan.response.can_approve,
        "Base lower_and_simulate must never self-approve without external digest"
    );
    let cert = sim_out
        .simulation
        .report
        .certificate
        .as_ref()
        .expect("Base SimulationCertificate");
    let base_eligible = HpmRuntime::bind_plan_approval_eligibility(
        &mut planned.plan,
        &[VerifiedBundleAttestation {
            lowered_bundle: &sim_out.sealed.bundle,
            expected_approval_digest: sim_out.simulation.report.approval_digest,
            certificate: cert,
        }],
        pre_header.timestamp + 2,
    );
    assert!(
        base_eligible && planned.plan.response.can_approve,
        "explicit Base attestation must enable can_approve"
    );

    let broadcast = runtime
        .execute_approved(ExecuteApprovedRequest {
            bundle: &sim_out.sealed.bundle,
            certificate: Some(cert),
            grant: ApprovalGrant {
                execution_id: sim_out.sealed.execution_id,
                expected_approval_digest: sim_out.simulation.report.approval_digest,
                now_unix_secs: pre_header.timestamp + 2,
                mode: ExecutionMode::LiveBroadcast,
            },
            boundary_envelopes: &[],
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await
        .expect("broadcast Base bundle");

    let tx_hash = broadcast.transactions[0].tx_hash;
    let receipt = harness
        .wait_for_receipt(tx_hash, Duration::from_secs(15))
        .await
        .expect("Base receipt");
    assert!(
        receipt.status(),
        "Base guarded bundle must succeed on-chain"
    );

    let post_header = harness.latest_header().await.expect("Base post header");
    let anvil_post_eth = harness
        .erpc()
        .get_balance_pinned(&post_header, user_eoa)
        .await
        .expect("Base post ETH");
    let anvil_post_shares = harness
        .query_erc20_balance(&post_header, suite.vault, user_eoa)
        .await
        .expect("Base post vault shares");

    let revm_post_eth = apply_revm_signed_delta(
        &sim_out,
        pre_base_eth,
        user_eoa,
        AssetId::native(Chain::Base),
    )
    .expect("Base REVM post ETH");
    let revm_post_shares = apply_revm_signed_delta(
        &sim_out,
        pre_base_shares,
        user_eoa,
        AssetId::erc20(Chain::Base, suite.vault),
    )
    .expect("Base REVM post shares");

    assert_eq!(anvil_post_eth, revm_post_eth, "Base 0-wei ETH parity");
    assert_eq!(
        anvil_post_shares, revm_post_shares,
        "Base 0-wei share parity"
    );
    assert_eq!(anvil_post_shares, ONE_ETH);
    assert_eq!(
        sim_out.simulation.report.gas_breakdown.tx_gas_used, receipt.gas_used,
        "Base 0-gas parity"
    );
}

#[tokio::test]
async fn fc10_live_anvil_competing_tx_drift_reverts_guard_atomically() {
    let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_mainnet())
        .await
        .expect("spawn ephemeral mainnet anvil");
    let ws_root = workspace_root_dir();
    let tmp = TempDir::new().expect("tempdir");

    let suite = harness
        .deploy_proof_suite(&ws_root)
        .await
        .expect("deploy Solidity suite");

    // Fund TWO independent real EOAs via real signed EIP-1559 ETH transfers!
    let user_signer = harness
        .create_funded_eoa(FIVE_ETH)
        .await
        .expect("fund user EOA #1");
    let competitor_signer = harness
        .create_funded_eoa(FIVE_ETH)
        .await
        .expect("fund competing EOA #2");
    let user_eoa = user_signer.address();
    let competitor_eoa = competitor_signer.address();

    let runtime = harness
        .build_runtime(&ws_root, &tmp.path().join("fc10_exec.redb"))
        .expect("build HpmRuntime");

    // 1. User #1 simulates & approves guarded 1 ETH -> >= 1e18 vault shares at 1:1 exchange rate.
    let pre_header = harness.latest_header().await.expect("pre header");
    let user_pre_eth = harness
        .erpc()
        .get_balance_pinned(&pre_header, user_eoa)
        .await
        .expect("user pre ETH");
    let user_nonce = harness
        .erpc()
        .get_transaction_count_pinned(&pre_header, user_eoa)
        .await
        .expect("user nonce");
    let fixed_gas_price: u128 = 2_000_000_000;
    let expires_at = pre_header.timestamp + 600;

    let lowering_req = build_guarded_vault_deposit_request(
        1,
        ProgramId(B256::repeat_byte(0xC1)),
        Chain::EthereumMainnet,
        suite,
        user_eoa,
        user_nonce,
        pre_header,
        ONE_ETH,
        ONE_ETH,
        fixed_gas_price,
        runtime.config().mandate.canonical_hash(),
        expires_at,
    );

    let fork_db = runtime.build_live_fork_db(pre_header).expect("fork db");
    let sim_ctx = build_sim_context(
        PlanId(B256::repeat_byte(0xC2)),
        Chain::EthereumMainnet,
        suite,
        user_eoa,
        pre_header,
        BaseL1FeeConfig::LoadFromPredeploy,
    );
    let sim_out = runtime
        .lower_and_simulate(LowerAndSimulateRequest {
            lowering_request: &lowering_req,
            lowering_policy: None,
            backend: fork_db,
            sim_context: sim_ctx,
            accounting: None,
            plan_output: None,
            expected_approval_digest: None,
            now_unix_secs: pre_header.timestamp + 2,
        })
        .expect("user #1 pre-drift simulation succeeds");
    assert!(sim_out.simulation.report.success);
    let cert = sim_out
        .simulation
        .report
        .certificate
        .as_ref()
        .expect("SimulationCertificate");

    // 2. BEFORE user #1's tx is included, competing EOA #2 executes real signed EIP-1559 txs
    //    that move vault share price 2x (deposit 1 WETH -> 1e18 shares, then donate 1 WETH to vault
    //    so totalAssets=2 WETH / totalSupply=1e18 -> 1 WETH now mints only 0.5e18 shares!).
    let r1 = harness
        .send_signed_eip1559_tx(
            &competitor_signer,
            TxKind::Call(suite.weth),
            TWO_ETH,
            AlloyBytes::from(deposit_0Call {}.abi_encode()),
            100_000,
        )
        .await
        .expect("competitor wrap 2 ETH");
    assert!(r1.status());

    let r2 = harness
        .send_signed_eip1559_tx(
            &competitor_signer,
            TxKind::Call(suite.weth),
            U256::ZERO,
            AlloyBytes::from(
                approveCall {
                    spender: suite.vault,
                    amount: ONE_ETH,
                }
                .abi_encode(),
            ),
            100_000,
        )
        .await
        .expect("competitor approve vault");
    assert!(r2.status());

    let r3 = harness
        .send_signed_eip1559_tx(
            &competitor_signer,
            TxKind::Call(suite.vault),
            U256::ZERO,
            AlloyBytes::from(
                deposit_1Call {
                    assets: ONE_ETH,
                    receiver: competitor_eoa,
                }
                .abi_encode(),
            ),
            200_000,
        )
        .await
        .expect("competitor deposit 1 WETH");
    assert!(r3.status());

    let r4 = harness
        .send_signed_eip1559_tx(
            &competitor_signer,
            TxKind::Call(suite.weth),
            U256::ZERO,
            AlloyBytes::from(
                transferCall {
                    to: suite.vault,
                    amount: ONE_ETH,
                }
                .abi_encode(),
            ),
            100_000,
        )
        .await
        .expect("competitor donate 1 WETH to drift vault exchange rate");
    assert!(r4.status());

    // 3. Now user #1 broadcasts the pre-approved guarded bundle via Broadcaster ->
    //    HpmPostConditionGuard.assertPostConditions MUST atomically revert on-chain (status == 0)!
    let broadcast = runtime
        .execute_approved(ExecuteApprovedRequest {
            bundle: &sim_out.sealed.bundle,
            certificate: Some(cert),
            grant: ApprovalGrant {
                execution_id: sim_out.sealed.execution_id,
                expected_approval_digest: sim_out.simulation.report.approval_digest,
                now_unix_secs: pre_header.timestamp + 10,
                mode: ExecutionMode::LiveBroadcast,
            },
            boundary_envelopes: &[],
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await
        .expect("broadcast approved bundle onto drifted state");

    let tx_hash = broadcast.transactions[0].tx_hash;
    let receipt = harness
        .wait_for_receipt(tx_hash, Duration::from_secs(15))
        .await
        .expect("wait for drifted tx receipt");
    assert!(
        !receipt.status(),
        "FC-10: HpmPostConditionGuard MUST atomically revert on-chain (status == 0) when competing tx drifts share price!"
    );

    let recon = runtime
        .reconcile_execution(sim_out.sealed.execution_id, 0, pre_header.timestamp + 12)
        .await
        .expect("reconcile reverted tx in journal");
    assert!(
        matches!(
            recon,
            ReconciliationOutcome::Confirmed {
                evm_succeeded: false,
                ..
            }
        ),
        "journal must persist ReceiptExecutionStatus::Reverted, got {recon:?}"
    );

    // 4. Prove ZERO user asset loss: entire 1 ETH principal refunded atomically on revert!
    let post_header = harness.latest_header().await.expect("post header");
    let user_post_eth = harness
        .erpc()
        .get_balance_pinned(&post_header, user_eoa)
        .await
        .expect("user post ETH");
    let user_post_shares = harness
        .query_erc20_balance(&post_header, suite.vault, user_eoa)
        .await
        .expect("user post shares");
    let user_wrapped_after = harness
        .query_erc20_balance(&post_header, suite.weth, user_eoa)
        .await
        .expect("user post WETH");
    let mc3_post_weth = harness
        .query_erc20_balance(&post_header, suite.weth, suite.multicall3)
        .await
        .expect("multicall3 post WETH");

    let exact_gas_paid =
        U256::from(receipt.gas_used).saturating_mul(U256::from(receipt.effective_gas_price));
    assert_eq!(
        user_pre_eth - exact_gas_paid,
        user_post_eth,
        "FC-10 zero user asset loss: user ETH must drop ONLY by gas paid (1 ETH principal fully refunded)"
    );
    assert_eq!(user_post_shares, U256::ZERO);
    assert_eq!(user_wrapped_after, U256::ZERO);
    assert_eq!(mc3_post_weth, U256::ZERO);
}

#[tokio::test]
async fn fc01_hpm_exec_blocks_tampered_bundle_and_expired_cert_before_anvil_broadcast() {
    let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_mainnet())
        .await
        .expect("spawn ephemeral mainnet anvil");
    let ws_root = workspace_root_dir();
    let tmp = TempDir::new().expect("tempdir");

    let suite = harness
        .deploy_proof_suite(&ws_root)
        .await
        .expect("deploy Solidity suite");
    let user_signer = harness
        .create_funded_eoa(FIVE_ETH)
        .await
        .expect("fund user EOA");
    let user_eoa = user_signer.address();

    let runtime = harness
        .build_runtime(&ws_root, &tmp.path().join("fc01_exec.redb"))
        .expect("build HpmRuntime");

    let pre_header = harness.latest_header().await.expect("pre header");
    let pre_nonce = harness
        .erpc()
        .get_transaction_count_pinned(&pre_header, user_eoa)
        .await
        .expect("pre nonce");
    let fixed_gas_price: u128 = 2_000_000_000;
    let expires_at = pre_header.timestamp + 600;

    let lowering_req = build_guarded_vault_deposit_request(
        1,
        ProgramId(B256::repeat_byte(0xD1)),
        Chain::EthereumMainnet,
        suite,
        user_eoa,
        pre_nonce,
        pre_header,
        ONE_ETH,
        ONE_ETH,
        fixed_gas_price,
        runtime.config().mandate.canonical_hash(),
        expires_at,
    );
    let fork_db = runtime.build_live_fork_db(pre_header).expect("fork db");
    let sim_ctx = build_sim_context(
        PlanId(B256::repeat_byte(0xD2)),
        Chain::EthereumMainnet,
        suite,
        user_eoa,
        pre_header,
        BaseL1FeeConfig::LoadFromPredeploy,
    );
    let sim_out = runtime
        .lower_and_simulate(LowerAndSimulateRequest {
            lowering_request: &lowering_req,
            lowering_policy: None,
            backend: fork_db,
            sim_context: sim_ctx,
            accounting: None,
            plan_output: None,
            expected_approval_digest: None,
            now_unix_secs: pre_header.timestamp + 2,
        })
        .expect("certified simulation");
    let cert = sim_out
        .simulation
        .report
        .certificate
        .as_ref()
        .expect("SimulationCertificate");
    let approved_digest = sim_out.simulation.report.approval_digest;

    // 1. 1-byte tampered bundle calldata MUST be rejected before signing or broadcasting!
    let mut tampered = sim_out.sealed.bundle.clone();
    let mut raw_data = tampered.transactions[0].data.to_vec();
    let last_idx = raw_data.len() - 1;
    raw_data[last_idx] ^= 0x01;
    tampered.transactions[0].data = bytes::Bytes::from(raw_data);

    let tamper_err = runtime
        .execute_approved(ExecuteApprovedRequest {
            bundle: &tampered,
            certificate: Some(cert),
            grant: ApprovalGrant {
                execution_id: sim_out.sealed.execution_id,
                expected_approval_digest: approved_digest,
                now_unix_secs: pre_header.timestamp + 2,
                mode: ExecutionMode::LiveBroadcast,
            },
            boundary_envelopes: &[],
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await;
    assert!(
        matches!(tamper_err, Err(RuntimeError::ApprovalRejected { .. })),
        "1-byte calldata tamper must fail closed before broadcast, got {tamper_err:?}"
    );

    // 2. Expired certificate (now_unix_secs == expires_at) MUST be rejected before broadcast!
    let expired_err = runtime
        .execute_approved(ExecuteApprovedRequest {
            bundle: &sim_out.sealed.bundle,
            certificate: Some(cert),
            grant: ApprovalGrant {
                execution_id: sim_out.sealed.execution_id,
                expected_approval_digest: approved_digest,
                now_unix_secs: expires_at,
                mode: ExecutionMode::LiveBroadcast,
            },
            boundary_envelopes: &[],
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await;
    assert!(
        expired_err.is_err(),
        "expired SimulationCertificate must fail closed before broadcast"
    );

    // 3. Mismatched approval digest MUST be rejected before broadcast!
    let wrong_digest_err = runtime
        .execute_approved(ExecuteApprovedRequest {
            bundle: &sim_out.sealed.bundle,
            certificate: Some(cert),
            grant: ApprovalGrant {
                execution_id: sim_out.sealed.execution_id,
                expected_approval_digest: B256::repeat_byte(0xEE),
                now_unix_secs: pre_header.timestamp + 2,
                mode: ExecutionMode::LiveBroadcast,
            },
            boundary_envelopes: &[],
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await;
    assert!(
        wrong_digest_err.is_err(),
        "mismatched expected_approval_digest must fail closed before broadcast"
    );

    // 4. DryRunPreview MUST be rejected before broadcast!
    let dry_err = runtime
        .execute_approved(ExecuteApprovedRequest {
            bundle: &sim_out.sealed.bundle,
            certificate: Some(cert),
            grant: ApprovalGrant {
                execution_id: sim_out.sealed.execution_id,
                expected_approval_digest: approved_digest,
                now_unix_secs: pre_header.timestamp + 2,
                mode: ExecutionMode::DryRunPreview,
            },
            boundary_envelopes: &[],
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await;
    assert!(
        dry_err.is_err(),
        "DryRunPreview must fail closed before broadcast"
    );

    // 5. Verify directly on live Anvil that EOA nonce AND block height stayed 100% UNCHANGED!
    let post_header = harness.latest_header().await.expect("post header");
    let post_nonce = harness
        .erpc()
        .get_transaction_count_pinned(&post_header, user_eoa)
        .await
        .expect("post nonce");
    assert_eq!(
        post_nonce, pre_nonce,
        "FC-01: EOA nonce on Anvil MUST stay unchanged when pre-broadcast gate rejects"
    );
    assert_eq!(
        post_header.block_number, pre_header.block_number,
        "FC-01: zero transactions may reach Anvil mempool when pre-broadcast gate rejects"
    );
}

#[tokio::test]
async fn e2e_wallet_history_analytics_arbitrary_fresh_eoa_on_anvil() {
    let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_base())
        .await
        .expect("spawn local Base anvil for wallet history proof");
    let ws_root = workspace_root_dir();
    let tmp = TempDir::new().expect("tempdir");

    // Fund a real sender EOA via signed EIP-1559 tx, then fund an arbitrary target wallet
    // across two real Anvil blocks so its balance grows from 1 ETH -> 3 ETH onchain.
    let sender = harness
        .create_funded_eoa(FIVE_ETH)
        .await
        .expect("fund real sender EOA");
    let tracked_wallet = harness
        .create_funded_eoa(ONE_ETH)
        .await
        .expect("fund fresh arbitrary wallet")
        .address();
    let h1 = harness.latest_header().await.expect("checkpoint 1 header");

    let topup_receipt = harness
        .send_signed_eip1559_tx(
            &sender,
            TxKind::Call(tracked_wallet),
            TWO_ETH,
            AlloyBytes::new(),
            21_000,
        )
        .await
        .expect("real signed 2 ETH transfer to tracked wallet");
    assert!(topup_receipt.status());
    let h2 = harness.latest_header().await.expect("checkpoint 2 header");
    assert!(
        h2.block_number > h1.block_number && h2.timestamp > h1.timestamp,
        "second mined block must advance block number and timestamp"
    );

    let indexer_store =
        Arc::new(IndexerStore::open(&tmp.path().join("idx")).expect("indexer store"));
    let runtime = harness
        .build_runtime(&ws_root, &tmp.path().join("hist_exec.redb"))
        .expect("build runtime")
        .with_indexer_store(indexer_store);

    let base_currency = AssetId::native(Chain::Base);
    let mut discovery = WalletDiscoveryRequest::new(
        Chain::Base,
        tracked_wallet,
        h1.block_number,
        h2.block_number,
    );
    discovery.snapshot_header = Some(h2);
    // Protocol with zero Base manifest contracts keeps local Anvil proof 100% pure RPC without
    // requiring Multicall3 at 0xcA11... (no cheatcodes!).
    discovery.protocols = vec![ProtocolId::EtherFi];

    let mut history = WalletHistoryRequest::new(
        Chain::Base,
        tracked_wallet,
        h1.timestamp,
        h2.timestamp,
        CheckpointCadence::ExplicitTimestamps(vec![h1.timestamp, h2.timestamp]),
        h1.block_number..=h2.block_number,
        base_currency,
    );
    history.protocols = vec![ProtocolId::EtherFi];
    history.cache_mode = CheckpointCacheMode::UseAndPopulateCache;
    let mut pricing = HistoricalPricingTable::default();
    let one_eth_price =
        IndexerAssetBasePrice::from_base_units_per_token(18, ONE_ETH).expect("native 1:1 price");
    pricing
        .native_by_block
        .insert(h1.block_number, Known::Known(one_eth_price));
    pricing
        .native_by_block
        .insert(h2.block_number, Known::Known(one_eth_price));
    history.pricing = pricing;

    let req = AnalyzeWalletHistoryRequest {
        discovery,
        history,
        cost_basis_method: None,
        max_stale_blocks: None,
    };

    let analytics = runtime
        .analyze_wallet_history(&req)
        .await
        .expect("analyze_wallet_history on arbitrary fresh EOA");
    let three_eth = ONE_ETH + TWO_ETH;
    assert_eq!(analytics.discovery.native_balance, Known::Known(three_eth));
    assert_eq!(analytics.history.checkpoints.len(), 2);
    assert_eq!(
        analytics.history.checkpoints[0].native_balance,
        Known::Known(ONE_ETH)
    );
    assert_eq!(
        analytics.history.checkpoints[1].native_balance,
        Known::Known(three_eth)
    );
    assert_eq!(analytics.export.address, tracked_wallet);
    assert_eq!(analytics.export.series.len(), 2);
    assert!(!analytics.csv.is_empty(), "CSV export must be non-empty");
    let parsed_json: serde_json::Value =
        serde_json::from_str(&analytics.json).expect("JSON export must be valid JSON");
    assert_eq!(parsed_json["series"].as_array().map(Vec::len), Some(2));

    // Second invocation must hit the persistent redb timestamp/checkpoint cache!
    let cached = runtime
        .analyze_wallet_history(&req)
        .await
        .expect("cached analyze_wallet_history");
    assert!(
        cached.history.cached_timestamp_resolutions >= 2,
        "second history run must reuse redb timestamp cache"
    );
}

#[tokio::test]
#[ignore = "live network RPC fork"]
async fn live_mainnet_rpc_fork_real_eoa_weth_wrap_and_guard() {
    let fork_url = std::env::var("HPM_MAINNET_FORK_URL")
        .unwrap_or_else(|_| String::from("https://ethereum-rpc.publicnode.com"));
    let report = run_live_rpc_fork_proof(Chain::EthereumMainnet, fork_url, POINT_ONE_ETH)
        .await
        .expect("live Mainnet fork WETH9 wrap + HpmPostConditionGuard proof");
    assert_eq!(report.post_weth_balance, POINT_ONE_ETH);
    assert_eq!(report.revm_gas_used, report.anvil_gas_used);
}

#[tokio::test]
#[ignore = "live network RPC fork"]
async fn live_base_rpc_fork_real_eoa_weth_wrap_and_guard() {
    let fork_url = std::env::var("HPM_BASE_FORK_URL")
        .unwrap_or_else(|_| String::from("https://base-rpc.publicnode.com"));
    let report = run_live_rpc_fork_proof(Chain::Base, fork_url, POINT_ONE_ETH)
        .await
        .expect("live Base fork WETH9 wrap + HpmPostConditionGuard proof");
    assert_eq!(report.post_weth_balance, POINT_ONE_ETH);
    assert_eq!(report.revm_gas_used, report.anvil_gas_used);
}
