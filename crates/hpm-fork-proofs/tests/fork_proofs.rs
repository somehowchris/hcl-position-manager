//! Deterministic & Live Ephemeral Anvil Real-EOA Fork Proofs (`SPEC-03`, `ADR-003`, `SIM-002`,
//! `FC-01`, `FC-10`).
//!
//! Strictly enforces:
//! - ZERO account impersonation or state cheats anywhere in this file; the clock moves only through
//!   `ChainClock`.
//! - ZERO `alloy-signer-local` imports (all signing occurs strictly inside `hpm-exec`).
//! - Real ECDSA-signed EIP-1559 transactions executed on live ephemeral Foundry `anvil` nodes.

#![expect(
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "end-to-end Anvil fork proof tests assert loudly on setup, simulation, and parity invariants"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, TxKind, U256, address};
use alloy_sol_types::{SolCall, SolEvent, sol};
use hpm_bridge::{
    ApprovePostAsyncRequest, ArrivalCheckOutcome, ArrivalProtocolProbe, ArrivalScanWindow,
    ArrivalVerificationRequest, ArrivalVerifier, BridgeProtocol, ConfirmationPolicy,
    CreateSagaRequest, CrossChainSagaStore, ReservationCasOutcome, SagaState,
    SourceBridgeCorrelationId, SourceBroadcastRecord, VerifiedArrival, canonical_wrapped_native,
};
use hpm_domain::{
    AssetId, AsyncExecutionStrategy, BoundaryId, Chain, ExecutionId, ExecutionTarget, Known,
    PlanId, ProgramId, ProtocolId,
};
use hpm_exec::{ExecutionMode, ReconciliationOutcome};
use hpm_execution_ir::{IrOp, SealedCodePin, SealedProxyExpectation};
use hpm_flow::{FlowPlannerConfig, VerifiedBundleAttestation};
use hpm_fork_proofs::abi::{approveCall, deposit_0Call, deposit_1Call, transferCall};
use hpm_fork_proofs::{
    AnvilLaunchConfig, DeployedProofSuite, EphemeralAnvilHarness, build_authorised_proof_mandate,
    run_live_rpc_fork_proof, workspace_root_dir,
};
use hpm_hcl::{CompileMode, CompileOptions, CompiledCallArgValue};
use hpm_indexer::{
    AssetBasePrice as IndexerAssetBasePrice, CheckpointCacheMode, CheckpointCadence,
    HistoricalPricingTable, IndexerStore, WalletDiscoveryRequest, WalletHistoryRequest,
};
use hpm_lowering::{
    ArgMutability, AtomicityRequirement, BalanceFloorCheck, CallArg, CallArgRole, CallFailureMode,
    CallKind, CallerContextRequirement, CodehashCheck, LoweringCall, LoweringRequest,
    PostConditionBundle, ReturnCaptureMode, ZeroAllowanceCheck, build_post_condition_guard_spec,
};
use hpm_protocols::ProtocolModuleRegistry;
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, SnapshotHeader};
use hpm_runtime::{
    AnalyzeWalletHistoryRequest, ApprovalGrant, ExecuteApprovedRequest, ExecutionSigningInput,
    HpmRuntime, LowerAndSimulateOutput, LowerAndSimulateRequest, PlanAndRouteRequest, PlanInput,
    RuntimeError, SimulationContextInput,
};
use hpm_sim::{
    AssetBasePrice, BaseL1FeeConfig, MAINNET_BPO2_TIMESTAMP, PostConditionEnforcement,
    RegistryEnforcement, SimulationBlockMode, TrackedAllowanceQuery, TrackedBalanceQuery,
};
use tempfile::TempDir;
use url::Url;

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
) -> Result<SimulationContextInput, hpm_fork_proofs::ForkProofError> {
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

    Ok(SimulationContextInput {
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
        mandate: build_authorised_proof_mandate(chain)?,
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
    })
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

    // 2. Lower with HpmPostConditionGuard and simulate in local revm 43 over live ErpcForkDb.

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
    )
    .expect("build sim context");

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

    // The runtime broadcasts only under the harness's write permit, released once it settled.
    let permit = harness
        .write_permit()
        .await
        .expect("hold the harness's write permit while the runtime broadcasts");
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
            simulation: Some(&sim_out.simulation),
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
    permit
        .release()
        .await
        .expect("every broadcast under the permit settled");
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

    // 4. SIM-002: Assert EXACT 0-wei parity between local revm 43 prediction and live Anvil state!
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
        "SIM-002 exact 0-gas parity between revm 43 and live Anvil"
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
        "SIM-002 exact 0-wei ETH parity between revm 43 and live Anvil"
    );
    assert_eq!(
        anvil_post_vault_shares, revm_post_shares,
        "SIM-002 exact 0-wei ERC-4626 vault shares parity between revm 43 and live Anvil"
    );
    assert_eq!(anvil_post_vault_shares, ONE_ETH);
    assert_eq!(anvil_post_vault_weth, ONE_ETH);
    assert_eq!(anvil_post_mc3_weth, U256::ZERO);
    assert_eq!(anvil_post_allowance, U256::ZERO);
    harness
        .finish()
        .await
        .expect("the node this proof started answered every call");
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
    )
    .expect("build fee check sim context");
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

    // 2. Simulate under BaseSimContext Beryl loading live L1Block predeploy storage directly from
    //    Anvil (matches BOTH official Foundry 1.10.0 Base genesis L1 fees AND non-Base Anvil 0-slot
    //    storage to 0 wei!) & broadcast!
    let fork_db = runtime
        .build_live_fork_db(pre_header)
        .expect("Base ErpcForkDb");
    let sim_ctx = build_sim_context(
        planned.plan.response.plan_id,
        Chain::Base,
        suite,
        user_eoa,
        pre_header,
        BaseL1FeeConfig::LoadFromPredeploy,
    )
    .expect("build sim context");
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

    // The runtime broadcasts only under the harness's write permit, released once it settled.
    let permit = harness
        .write_permit()
        .await
        .expect("hold the harness's write permit while the runtime broadcasts");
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
            simulation: Some(&sim_out.simulation),
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await
        .expect("broadcast Base bundle");

    let tx_hash = broadcast.transactions[0].tx_hash;
    let receipt = harness
        .wait_for_receipt(tx_hash, Duration::from_secs(15))
        .await
        .expect("Base receipt");
    permit
        .release()
        .await
        .expect("every broadcast under the permit settled");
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

    assert_eq!(
        sim_out.simulation.report.gas_breakdown.tx_gas_used, receipt.gas_used,
        "Base 0-gas parity"
    );
    let revm_signed_post_eth = harness
        .verify_exact_eth_parity_for_signed_tx(
            &runtime,
            pre_header,
            SimulationBlockMode::HypotheticalChildBlock {
                next_block_number: pre_header.block_number + 1,
                next_timestamp: pre_header.timestamp + 1,
                next_base_fee: None,
            },
            &sim_out,
            revm_post_eth,
            anvil_post_eth,
            receipt.gas_used,
        )
        .await
        .expect("Base 0-wei ETH parity (incl. pinned L1Block predeploy Fjord/Jovian fees)");
    assert_eq!(
        anvil_post_eth, revm_signed_post_eth,
        "Base 0-wei ETH parity"
    );
    assert_eq!(
        anvil_post_shares, revm_post_shares,
        "Base 0-wei share parity"
    );
    assert_eq!(anvil_post_shares, ONE_ETH);
    harness
        .finish()
        .await
        .expect("the node this proof started answered every call");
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
    )
    .expect("build sim context");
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
    // The runtime broadcasts only under the harness's write permit, released once it settled.
    let permit = harness
        .write_permit()
        .await
        .expect("hold the harness's write permit while the runtime broadcasts");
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
            simulation: Some(&sim_out.simulation),
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await
        .expect("broadcast approved bundle onto drifted state");

    let tx_hash = broadcast.transactions[0].tx_hash;
    let receipt = harness
        .wait_for_receipt(tx_hash, Duration::from_secs(15))
        .await
        .expect("wait for drifted tx receipt");
    permit
        .release()
        .await
        .expect("every broadcast under the permit settled");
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
    harness
        .finish()
        .await
        .expect("the node this proof started answered every call");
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
    )
    .expect("build sim context");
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

    // The runtime broadcasts only under the harness's write permit, released once it settled.
    let permit = harness
        .write_permit()
        .await
        .expect("hold the harness's write permit while the runtime broadcasts");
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
            simulation: Some(&sim_out.simulation),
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
            simulation: Some(&sim_out.simulation),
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
            simulation: Some(&sim_out.simulation),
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
            simulation: Some(&sim_out.simulation),
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await;
    assert!(
        dry_err.is_err(),
        "DryRunPreview must fail closed before broadcast"
    );
    permit
        .release()
        .await
        .expect("every broadcast under the permit settled");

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
    harness
        .finish()
        .await
        .expect("the node this proof started answered every call");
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
    // requiring Multicall3 at 0xcA11... (no impersonation or state cheats).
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
    harness
        .finish()
        .await
        .expect("the node this proof started answered every call");
}

const SRC_SPOKE_POOL_MAINNET: Address = address!("0x5c7BCd6E7De5423a257D81B442095A1a6ced35C5");
const CANONICAL_BASE_WETH: Address = address!("0x4200000000000000000000000000000000000006");

sol! {
    event V3FundsDeposited(
        address inputToken,
        address outputToken,
        uint256 inputAmount,
        uint256 outputAmount,
        uint256 indexed destinationChainId,
        uint32 indexed depositId,
        uint32 quoteTimestamp,
        uint32 fillDeadline,
        uint32 exclusivityDeadline,
        address indexed depositor,
        address recipient,
        address exclusiveRelayer,
        bytes message
    );

    struct V3RelayExecutionEventInfo {
        address updatedRecipient;
        bytes updatedMessage;
        uint256 updatedOutputAmount;
        uint8 fillType;
    }

    event FilledV3Relay(
        address inputToken,
        address outputToken,
        uint256 inputAmount,
        uint256 outputAmount,
        uint256 repaymentChainId,
        uint256 indexed originChainId,
        uint32 indexed depositId,
        uint32 fillDeadline,
        uint32 exclusivityDeadline,
        address exclusiveRelayer,
        address indexed relayer,
        address depositor,
        address recipient,
        bytes message,
        V3RelayExecutionEventInfo relayExecutionInfo
    );
}

#[expect(
    clippy::expect_used,
    clippy::too_many_arguments,
    reason = "integration test helper serving canonical source bridge receipt over loopback mock RPC"
)]
async fn confirm_across_source_on_mock_rpc(
    saga_store: &CrossChainSagaStore,
    saga_id: B256,
    deposit_id: u32,
    output_token: Address,
    output_amount: U256,
    src_block_number: u64,
    src_block_hash: B256,
    now_unix_secs: u64,
) {
    let saga = saga_store
        .load_saga(saga_id)
        .expect("load saga")
        .expect("saga exists");
    let tx_hash = saga.source_tx_hash.expect("source_tx_hash");
    let log_data = V3FundsDeposited {
        inputToken: output_token,
        outputToken: output_token,
        inputAmount: output_amount,
        outputAmount: output_amount,
        destinationChainId: U256::from(saga.dst_chain.chain_id().0),
        depositId: deposit_id,
        quoteTimestamp: 1,
        fillDeadline: u32::MAX,
        exclusivityDeadline: 0,
        depositor: saga.sender,
        recipient: saga.recipient,
        exclusiveRelayer: Address::ZERO,
        message: AlloyBytes::new(),
    }
    .encode_log_data();
    let topics_json: Vec<String> = log_data
        .topics()
        .iter()
        .map(|t| format!("{t:#x}"))
        .collect();
    let data_hex = format!("0x{}", hex::encode(log_data.data.as_ref()));
    let tx_hash_hex = format!("{tx_hash:#x}");
    let block_hash_hex = format!("{src_block_hash:#x}");
    let block_num_hex = format!("{src_block_number:#x}");
    let emitter_hex = format!("{SRC_SPOKE_POOL_MAINNET:#x}");
    let sender_hex = format!("{:#x}", saga.sender);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock src rpc");
    let port = listener.local_addr().expect("local addr").port();
    listener.set_nonblocking(true).expect("set nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv = thread::spawn(move || {
        while !stop_srv.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(2));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let mut buf = [0u8; 8_192];
            let Ok(n) = stream.read(&mut buf) else {
                continue;
            };
            let raw = String::from_utf8_lossy(&buf[..n]);
            let body = raw.split("\r\n\r\n").nth(1).unwrap_or("{}");
            let req_v: serde_json::Value =
                serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
            let id = req_v
                .get("id")
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));
            let method = req_v
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let result = match method {
                "eth_getTransactionReceipt" => serde_json::json!({
                    "transactionHash": tx_hash_hex,
                    "transactionIndex": "0x0",
                    "blockHash": block_hash_hex,
                    "blockNumber": block_num_hex,
                    "from": sender_hex,
                    "to": emitter_hex,
                    "cumulativeGasUsed": "0x5208",
                    "effectiveGasPrice": "0x3b9aca00",
                    "gasUsed": "0x5208",
                    "contractAddress": null,
                    "logs": [{
                        "address": emitter_hex,
                        "topics": topics_json,
                        "data": data_hex,
                        "blockHash": block_hash_hex,
                        "blockNumber": block_num_hex,
                        "transactionHash": tx_hash_hex,
                        "transactionIndex": "0x0",
                        "logIndex": "0x0",
                        "removed": false
                    }],
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "type": "0x2",
                    "status": "0x1"
                }),
                "eth_getBlockByHash" | "eth_getBlockByNumber" => serde_json::json!({
                    "number": block_num_hex,
                    "hash": block_hash_hex,
                    "parentHash": format!("{:#x}", B256::repeat_byte(0x99)),
                    "nonce": "0x0000000000000000",
                    "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "stateRoot": format!("{:#x}", B256::repeat_byte(0x88)),
                    "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "miner": "0x0000000000000000000000000000000000000000",
                    "mixHash": format!("{:#x}", B256::repeat_byte(0x77)),
                    "difficulty": "0x0",
                    "extraData": "0x",
                    "gasLimit": "0x1c9c380",
                    "gasUsed": "0x5208",
                    "timestamp": format!("{:#x}", MAINNET_BPO2_TIMESTAMP + 3_600),
                    "baseFeePerGas": "0x3b9aca00",
                    "transactions": [],
                    "uncles": []
                }),
                _ => serde_json::json!(null),
            };
            let resp_body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            })
            .to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    let mut endpoints = BTreeMap::new();
    endpoints.insert(
        saga.src_chain,
        Url::parse(&format!("http://127.0.0.1:{port}")).expect("mock src url"),
    );
    let src_erpc = ErpcClient::new(
        ErpcConfig::from_endpoints(
            endpoints,
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .expect("src erpc cfg"),
    )
    .expect("src erpc client");
    let confirmation = ArrivalVerifier::new(&src_erpc)
        .verify_source_tx_confirmation(saga_store, saga_id, now_unix_secs)
        .await
        .expect("verify canonical source receipt");
    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
    let _ = saga_store
        .record_source_confirmed(&confirmation)
        .expect("record verified source confirmation");
}

#[expect(
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments,
    reason = "integration test helper minting a genuine sealed VerifiedArrival over loopback mock destination RPC"
)]
async fn verify_across_arrival_on_mock_rpc(
    src_chain: Chain,
    dst_chain: Chain,
    spoke_pool: Address,
    deposit_id: u32,
    dst_asset: AssetId,
    recipient: Address,
    delivered_amount: U256,
    dst_header: SnapshotHeader,
    dst_tx_hash: B256,
) -> VerifiedArrival {
    let output_token = match dst_asset.kind {
        hpm_domain::AssetKind::Erc20(addr) => addr,
        hpm_domain::AssetKind::Native => canonical_wrapped_native(dst_chain),
    };
    let log_data = FilledV3Relay {
        inputToken: output_token,
        outputToken: output_token,
        inputAmount: delivered_amount,
        outputAmount: delivered_amount,
        repaymentChainId: U256::from(src_chain.chain_id().0),
        originChainId: U256::from(src_chain.chain_id().0),
        depositId: deposit_id,
        fillDeadline: u32::MAX,
        exclusivityDeadline: 0,
        exclusiveRelayer: Address::ZERO,
        relayer: Address::repeat_byte(0xAA),
        depositor: recipient,
        recipient,
        message: AlloyBytes::new(),
        relayExecutionInfo: V3RelayExecutionEventInfo {
            updatedRecipient: recipient,
            updatedMessage: AlloyBytes::new(),
            updatedOutputAmount: delivered_amount,
            fillType: 0,
        },
    }
    .encode_log_data();
    let topics_json: Vec<String> = log_data
        .topics()
        .iter()
        .map(|t| format!("{t:#x}"))
        .collect();
    let data_hex = format!("0x{}", hex::encode(log_data.data.as_ref()));
    let tx_hash_hex = format!("{dst_tx_hash:#x}");
    let block_hash_hex = format!("{:#x}", dst_header.block_hash);
    let block_num_hex = format!("{:#x}", dst_header.block_number);
    let emitter_hex = format!("{spoke_pool:#x}");
    let ts_hex = format!("{:#x}", dst_header.timestamp);
    let bal_hex = format!("{delivered_amount:#x}");
    let bal_word_hex = format!("0x{delivered_amount:064x}");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock dst rpc");
    let port = listener.local_addr().expect("local addr").port();
    listener.set_nonblocking(true).expect("set nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv = thread::spawn(move || {
        while !stop_srv.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(2));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let mut buf = [0u8; 8_192];
            let Ok(n) = stream.read(&mut buf) else {
                continue;
            };
            let raw = String::from_utf8_lossy(&buf[..n]);
            let body = raw.split("\r\n\r\n").nth(1).unwrap_or("{}");
            let req_v: serde_json::Value =
                serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
            let id = req_v
                .get("id")
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));
            let method = req_v
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let result = match method {
                "eth_getLogs" => serde_json::json!([{
                    "address": emitter_hex,
                    "topics": topics_json,
                    "data": data_hex,
                    "blockHash": block_hash_hex,
                    "blockNumber": block_num_hex,
                    "transactionHash": tx_hash_hex,
                    "transactionIndex": "0x0",
                    "logIndex": "0x0",
                    "removed": false
                }]),
                "eth_getBalance" => serde_json::json!(bal_hex),
                "eth_call" => serde_json::json!(bal_word_hex),
                "eth_getBlockByHash" | "eth_getBlockByNumber" => serde_json::json!({
                    "number": block_num_hex,
                    "hash": block_hash_hex,
                    "parentHash": format!("{:#x}", B256::repeat_byte(0x99)),
                    "nonce": "0x0000000000000000",
                    "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "stateRoot": format!("{:#x}", B256::repeat_byte(0x88)),
                    "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "miner": "0x0000000000000000000000000000000000000000",
                    "mixHash": format!("{:#x}", B256::repeat_byte(0x77)),
                    "difficulty": "0x0",
                    "extraData": "0x",
                    "gasLimit": "0x1c9c380",
                    "gasUsed": "0x5208",
                    "timestamp": ts_hex,
                    "baseFeePerGas": "0x3b9aca00",
                    "transactions": [],
                    "uncles": []
                }),
                _ => serde_json::json!(null),
            };
            let resp_body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            })
            .to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    let mut endpoints = BTreeMap::new();
    endpoints.insert(
        dst_chain,
        Url::parse(&format!("http://127.0.0.1:{port}")).expect("mock dst url"),
    );
    let dst_erpc = ErpcClient::new(
        ErpcConfig::from_endpoints(
            endpoints,
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .expect("dst erpc cfg"),
    )
    .expect("dst erpc client");
    let outcome = ArrivalVerifier::new(&dst_erpc)
        .verify_arrival(
            &ArrivalVerificationRequest {
                src_chain,
                dst_chain,
                dst_asset,
                recipient,
                min_amount_out: delivered_amount,
                probe: ArrivalProtocolProbe::AcrossV3 {
                    spoke_pool,
                    deposit_id: U256::from(deposit_id),
                },
            },
            &ArrivalScanWindow {
                from_block: dst_header.block_number,
                to_block: dst_header.block_number,
                policy: ConfirmationPolicy::Finalized,
            },
        )
        .await
        .expect("verify sealed Across arrival");
    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
    match outcome {
        ArrivalCheckOutcome::Finalized(arrival) => arrival,
        other => panic!("expected Finalized VerifiedArrival from mock RPC, got {other:?}"),
    }
}

#[tokio::test]
async fn b1_m2_live_anvil_wave1_cross_chain_saga_live_store_and_verified_settlement() {
    let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_base())
        .await
        .expect("spawn local Base anvil for B1/M2 live proof");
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

    let saga_store =
        Arc::new(CrossChainSagaStore::open(tmp.path().join("b1_m2_saga.redb")).expect("saga"));
    let runtime = harness
        .build_runtime(&ws_root, &tmp.path().join("b1_m2_exec.redb"))
        .expect("build runtime")
        .with_saga_store(Arc::clone(&saga_store));

    let pre_header = harness.latest_header().await.expect("latest Base header");
    let user_nonce = harness
        .erpc()
        .get_transaction_count_pinned(&pre_header, user_eoa)
        .await
        .expect("Base EOA nonce");
    let boundary_id = BoundaryId(11);
    let saga_id = B256::repeat_byte(0xB1);
    let dst_asset = AssetId::native(Chain::Base);
    let dst_emitter = suite.vault;
    let source_bridge_id = SourceBridgeCorrelationId::AcrossDepositId(U256::from(777u64));

    // Seed durable saga through finalized destination credit reservation (`CreditReserved`).
    let _ = saga_store
        .create_saga(CreateSagaRequest {
            saga_id,
            boundary_id,
            protocol: BridgeProtocol::AcrossV3,
            strategy: AsyncExecutionStrategy::ParallelPreAsync,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: user_eoa,
            recipient: user_eoa,
            expected_src_emitter: SRC_SPOKE_POOL_MAINNET,
            expected_dst_asset: dst_asset,
            expected_dst_emitter: dst_emitter,
            expected_source_bridge_id: Some(source_bridge_id),
            amount_in: ONE_ETH,
            min_amount_out: ONE_ETH,
            fill_deadline_unix_secs: pre_header.timestamp + 3_600,
            sla_timeout_unix_secs: pre_header.timestamp + 7_200,
            now_unix_secs: pre_header.timestamp,
        })
        .expect("create saga");
    let _ = saga_store
        .record_source_broadcasted(
            saga_id,
            SourceBroadcastRecord {
                source_exec_id: ExecutionId(B256::repeat_byte(0x61)),
                approval_expires_at_unix_secs: pre_header.timestamp + 600,
                source_nonce_lease_digest: B256::repeat_byte(0x62),
                source_tx_hash: B256::repeat_byte(0x63),
                now_unix_secs: pre_header.timestamp + 1,
            },
        )
        .expect("record source broadcast");
    confirm_across_source_on_mock_rpc(
        &saga_store,
        saga_id,
        777,
        CANONICAL_BASE_WETH,
        ONE_ETH,
        25_000_050,
        B256::repeat_byte(0x64),
        pre_header.timestamp + 2,
    )
    .await;
    let arrival = verify_across_arrival_on_mock_rpc(
        Chain::EthereumMainnet,
        Chain::Base,
        dst_emitter,
        777,
        dst_asset,
        user_eoa,
        ONE_ETH,
        pre_header,
        B256::repeat_byte(0x65),
    )
    .await;
    let cas = saga_store
        .finalize_and_reserve_credit(saga_id, &arrival, pre_header.timestamp + 3)
        .expect("reserve credit");
    assert!(matches!(cas, ReservationCasOutcome::Reserved(_)));

    // Build & simulate a Wave-1 Base destination bundle spending ONE_ETH of reserved native ETH!
    let fixed_gas_price: u128 = 50_000_000;
    let expires_at = pre_header.timestamp + 600;
    let mut wave1_req = build_guarded_vault_deposit_request(
        11,
        ProgramId(B256::repeat_byte(0xB2)),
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
    wave1_req.wave = 1;
    wave1_req.required_boundaries = vec![boundary_id];

    let fork_db = runtime
        .build_live_fork_db(pre_header)
        .expect("Base fork DB");
    let sim_ctx = build_sim_context(
        PlanId(B256::repeat_byte(0xB3)),
        Chain::Base,
        suite,
        user_eoa,
        pre_header,
        BaseL1FeeConfig::LoadFromPredeploy,
    )
    .expect("build sim context");
    let sim_out = runtime
        .lower_and_simulate(LowerAndSimulateRequest {
            lowering_request: &wave1_req,
            lowering_policy: None,
            backend: fork_db,
            sim_context: sim_ctx,
            accounting: None,
            plan_output: None,
            expected_approval_digest: None,
            now_unix_secs: pre_header.timestamp + 4,
        })
        .expect("simulate Wave-1 Base bundle");
    let cert = sim_out
        .simulation
        .report
        .certificate
        .as_ref()
        .expect("Wave-1 SimulationCertificate");
    let wave1_exec_id = sim_out.sealed.execution_id;

    // The runtime broadcasts only under the harness's write permit, released once it settled.
    let permit = harness
        .write_permit()
        .await
        .expect("hold the harness's write permit while the runtime broadcasts");
    // B1 Check 1: Saga is still CreditReserved (NOT PostAsyncApproved) -> MUST reject before broadcast!
    let not_approved = runtime
        .execute_approved(ExecuteApprovedRequest {
            bundle: &sim_out.sealed.bundle,
            certificate: Some(cert),
            simulation: Some(&sim_out.simulation),
            grant: ApprovalGrant {
                execution_id: wave1_exec_id,
                expected_approval_digest: sim_out.simulation.report.approval_digest,
                now_unix_secs: pre_header.timestamp + 5,
                mode: ExecutionMode::LiveBroadcast,
            },
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await;
    assert!(
        matches!(not_approved, Err(RuntimeError::ApprovalRejected { .. })),
        "B1: Wave 1+ must fail closed when saga is not PostAsyncApproved, got {not_approved:?}"
    );

    // B1 Check 2: Approve only POINT_ONE_ETH while bundle actually debits ONE_ETH -> MUST reject!
    let _ = saga_store
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: wave1_exec_id,
            spend_amt: POINT_ONE_ETH,
            expires_at_unix_secs: pre_header.timestamp + 300,
            now_unix_secs: pre_header.timestamp + 5,
        })
        .expect("approve smaller spend");
    let spend_mismatch = runtime
        .execute_approved(ExecuteApprovedRequest {
            bundle: &sim_out.sealed.bundle,
            certificate: Some(cert),
            simulation: Some(&sim_out.simulation),
            grant: ApprovalGrant {
                execution_id: wave1_exec_id,
                expected_approval_digest: sim_out.simulation.report.approval_digest,
                now_unix_secs: pre_header.timestamp + 6,
                mode: ExecutionMode::LiveBroadcast,
            },
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await;
    assert!(
        spend_mismatch.is_err(),
        "B1: bundle spending 1 ETH against 0.1 ETH saga approval MUST fail closed"
    );

    // Confirm zero txs reached Anvil during rejected attempts.
    let mid_header = harness.latest_header().await.expect("mid header");
    let mid_nonce = harness
        .erpc()
        .get_transaction_count_pinned(&mid_header, user_eoa)
        .await
        .expect("mid nonce");
    assert_eq!(
        mid_nonce, 0,
        "rejected Wave-1 attempts must not consume EOA nonce"
    );

    // B1 Happy Path: Move to custody hold -> re-approve exact ONE_ETH spend -> live broadcast!
    let _ = saga_store
        .enter_recoverable_custody_hold(
            saga_id,
            "re-approving exact 1 ETH bundle spend",
            pre_header.timestamp + 7,
        )
        .expect("enter custody hold");
    let _ = saga_store
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: wave1_exec_id,
            spend_amt: ONE_ETH,
            expires_at_unix_secs: pre_header.timestamp + 600,
            now_unix_secs: pre_header.timestamp + 8,
        })
        .expect("approve exact 1 ETH spend");

    // B1 Check 3: Passing now_unix_secs >= saga approval expiry MUST fail closed!
    let expired_saga_approval = runtime
        .execute_approved(ExecuteApprovedRequest {
            bundle: &sim_out.sealed.bundle,
            certificate: Some(cert),
            simulation: Some(&sim_out.simulation),
            grant: ApprovalGrant {
                execution_id: wave1_exec_id,
                expected_approval_digest: sim_out.simulation.report.approval_digest,
                now_unix_secs: pre_header.timestamp + 600,
                mode: ExecutionMode::LiveBroadcast,
            },
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await;
    assert!(
        expired_saga_approval.is_err(),
        "B1: expired live saga approval MUST fail closed before broadcast"
    );

    // R3-B2 Check 4: Tampering `simulation.report.token_deltas` by even 1 wei MUST fail sealed
    // `CertifiedWaveSpendAttestation` minting BEFORE acquiring a claim or hitting Anvil!
    let mut tampered_sim = sim_out.simulation.clone();
    tampered_sim.report.token_deltas[0].delta_raw_signed = String::from("-1");
    let tampered_report_err = runtime
        .execute_approved(ExecuteApprovedRequest {
            bundle: &sim_out.sealed.bundle,
            certificate: Some(cert),
            simulation: Some(&tampered_sim),
            grant: ApprovalGrant {
                execution_id: wave1_exec_id,
                expected_approval_digest: sim_out.simulation.report.approval_digest,
                now_unix_secs: pre_header.timestamp + 9,
                mode: ExecutionMode::LiveBroadcast,
            },
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await;
    assert!(
        matches!(
            tampered_report_err,
            Err(RuntimeError::ApprovalRejected { .. })
        ),
        "R2-B2: 1-wei tampered SimulationReport must fail closed before broadcast, got {tampered_report_err:?}"
    );

    // Now broadcast with valid live PostAsyncApproved saga + store-backed submission claim + exact 1 ETH spend!
    let broadcast = runtime
        .execute_approved(ExecuteApprovedRequest {
            bundle: &sim_out.sealed.bundle,
            certificate: Some(cert),
            simulation: Some(&sim_out.simulation),
            grant: ApprovalGrant {
                execution_id: wave1_exec_id,
                expected_approval_digest: sim_out.simulation.report.approval_digest,
                now_unix_secs: pre_header.timestamp + 9,
                mode: ExecutionMode::LiveBroadcast,
            },
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await
        .expect("live Wave-1 broadcast succeeds against PostAsyncApproved saga");
    let tx_hash = broadcast.transactions[0].tx_hash;
    let receipt = harness
        .wait_for_receipt(tx_hash, Duration::from_secs(15))
        .await
        .expect("Wave-1 receipt");
    permit
        .release()
        .await
        .expect("every broadcast under the permit settled");
    assert!(
        receipt.status(),
        "Wave-1 destination tx must succeed on Anvil"
    );

    // R2-M1 / M2 Check 1: Unjournaled synthetic execution ID MUST fail closed!
    let fake_settle = runtime
        .commit_post_async_settlement(
            saga_id,
            ExecutionId(B256::repeat_byte(0xAA)),
            pre_header.timestamp + 15,
        )
        .await;
    assert!(
        fake_settle.is_err(),
        "R2-M1: unjournaled execution MUST fail closed on settlement, got {fake_settle:?}"
    );

    // R2-M1 / M2 Check 2: Verified settlement reconciles ALL journal envelopes + canonical Anvil receipt -> Settled!
    let settled = runtime
        .commit_post_async_settlement(saga_id, wave1_exec_id, pre_header.timestamp + 15)
        .await
        .expect("verified R2-M1 settlement succeeds against live Anvil receipt");
    assert_eq!(settled.state, SagaState::Settled);
    assert_eq!(settled.post_async_tx_hash, Some(tx_hash));
    assert_eq!(settled.post_async_block_hash, receipt.block_hash);
    assert_eq!(settled.post_async_block_number, receipt.block_number);
    harness
        .finish()
        .await
        .expect("the node this proof started answered every call");
}

#[tokio::test]
async fn hcl_protocol_module_dogfooding_live_anvil_weth_wrap_and_guard() {
    let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_mainnet())
        .await
        .expect("spawn ephemeral Mainnet Anvil");
    let ws_root = workspace_root_dir();
    let tmp = TempDir::new().expect("tempdir");

    let suite = harness
        .deploy_proof_suite(&ws_root)
        .await
        .expect("deploy real ProofSuite via signed EIP-1559 txs");
    let user_signer = harness
        .create_funded_eoa(FIVE_ETH)
        .await
        .expect("fund fresh real EOA via signed EIP-1559 transfer");
    let user_eoa = user_signer.address();

    let runtime = harness
        .build_runtime(&ws_root, &tmp.path().join("hcl_dogfood_journal.redb"))
        .expect("build HpmRuntime");

    // 1. Load workspace `protocols/` HCL modules and compile a strategy importing
    //    `protocols/weth/protocol.hcl` pinned by its exact content-addressed SHA-256 digest.
    let protocol_modules = ProtocolModuleRegistry::load_from_workspace(&ws_root)
        .expect("load workspace protocols/ HCL modules");
    let weth_sha = format!(
        "sha256:{}",
        protocol_modules
            .module_sha256("protocols/weth/protocol.hcl")
            .expect("weth protocol.hcl sha256 pin")
    );
    let strategy_hcl = format!(
        r#"
workspace "live_anvil_weth_dogfood" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.eth_mainnet
  owner           = "{user_eoa}"
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "{weth_sha}"
}}

asset "eth_mainnet" {{
  chain    = "mainnet"
  native   = true
  decimals = 18
}}

asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{weth_addr}"
  decimals = 18
}}

position "eth_root" {{
  chain            = "mainnet"
  receipt_standard = "native"
  receipt_asset    = asset.eth_mainnet
  base_currency    = asset.eth_mainnet
  layer_kind       = "funding_root"
}}

use "weth_pos" {{
  template = "weth.position"
  params = {{
    parent        = position.eth_root
    chain         = "mainnet"
    wrapped_asset = asset.weth_mainnet
    base_currency = asset.eth_mainnet
  }}
}}

use "wrap_eth" {{
  template = "weth.wrap_and_transfer_at"
  params = {{
    chain        = "mainnet"
    weth_address = "{weth_addr}"
    amount       = 1000000000000000000
    recipient    = address("{user_eoa}")
  }}
}}
"#,
        weth_addr = suite.weth
    );

    let compile_outcome = protocol_modules.compile_strategy_hcl(
        "strategies/live_anvil_weth_dogfood.hcl",
        &strategy_hcl,
        runtime.registry(),
        CompileMode::Plan,
    );
    assert!(
        !compile_outcome.diagnostics.has_errors(),
        "HCL protocol-module strategy failed to compile: {:#?}",
        compile_outcome.diagnostics.diagnostics
    );
    let compiled = compile_outcome
        .program
        .expect("compiled HCL protocol-module strategy program");
    assert!(
        compiled.protocols.contains_key("weth"),
        "compiled program must declare weth protocol from protocols/weth/protocol.hcl"
    );
    assert_eq!(compiled.positions.len(), 2);

    // R2-M9: Verify `protocols/weth/protocol.hcl`'s `weth.wrap_and_transfer_at` emitted BOTH
    // executable calls (payable `deposit(){value: 1 ETH}` + `transfer(user_eoa, 1 ETH)`) directly
    // into `compiled.contract_calls` with verified target, payable native_value, args, and ABI
    // calldata — zero hand-reconstructed target, value, or transfer in Rust!
    assert_eq!(
        compiled.contract_calls.len(),
        2,
        "weth.wrap_and_transfer_at must emit exactly 2 executable CompiledContractCalls"
    );
    let total_hcl_native_value = compiled
        .total_contract_call_native_value()
        .expect("compiled HCL contract calls total native_value");
    assert_eq!(total_hcl_native_value, ONE_ETH);
    assert_eq!(compiled.contract_calls[0].target, suite.weth);
    assert_eq!(
        compiled.contract_calls[0].selector,
        Some(deposit_0Call::SELECTOR)
    );
    assert_eq!(compiled.contract_calls[0].native_value, ONE_ETH);
    assert_eq!(compiled.contract_calls[1].target, suite.weth);
    assert_eq!(
        compiled.contract_calls[1].selector,
        Some(transferCall::SELECTOR)
    );
    assert_eq!(compiled.contract_calls[1].native_value, U256::ZERO);
    assert!(
        compiled
            .ir
            .graph
            .nodes()
            .iter()
            .any(|node| matches!(&node.op, IrOp::ContractCall { selector: Some(s), .. } if *s == deposit_0Call::SELECTOR)),
        "SSA IR graph must contain WETH9.deposit() IrOp::ContractCall"
    );

    // 2. Pin live Anvil state and flow-plan the compiled HCL module DAG (`hpm-flow`).
    let pre_header = harness.latest_header().await.expect("latest header");
    let pre_native_eth = harness
        .erpc()
        .get_balance_pinned(&pre_header, user_eoa)
        .await
        .expect("pre ETH balance");
    let pre_weth_bal = harness
        .query_erc20_balance(&pre_header, suite.weth, user_eoa)
        .await
        .expect("pre WETH balance");
    assert_eq!(pre_weth_bal, U256::ZERO);
    let user_nonce = harness
        .erpc()
        .get_transaction_count_pinned(&pre_header, user_eoa)
        .await
        .expect("fetch EOA nonce");
    assert_eq!(user_nonce, 0);

    let base_currency = AssetId::native(Chain::EthereumMainnet);
    let mut planner_cfg = FlowPlannerConfig::new(base_currency);
    planner_cfg.observed_balances.insert(
        (Chain::EthereumMainnet, user_eoa, base_currency),
        u128::try_from(pre_native_eth).expect("pre_native_eth fits u128"),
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
        .expect("flow-plan HCL protocol-module DAG");
    assert!(
        !planned.plan.response.can_approve,
        "plan must never self-approve prior to REVM certification"
    );
    let bundle_id = planned.plan.response.dag.atomic_bundles[0].bundle_id;

    // 3. Translate `compiled.contract_calls` 1:1 directly from `hpm-hcl` IR into `LoweringRequest`
    //    (preserving exact target, selector, payable `native_value`, and typed arguments!) plus
    //    mandatory terminal `HpmPostConditionGuard`, and simulate in local revm 43 over Anvil.
    let fixed_gas_price: u128 = 2_000_000_000;
    let expires_at = pre_header.timestamp + 600;
    let ir_target_weth = compiled.contract_calls[0].target;
    let mut ir_invoked_selectors = Vec::with_capacity(compiled.contract_calls.len());
    let mut ir_lowering_calls = Vec::with_capacity(compiled.contract_calls.len());
    for compiled_call in &compiled.contract_calls {
        let sel = compiled_call
            .selector
            .expect("HCL ABI call must carry verified 4-byte selector");
        ir_invoked_selectors.push(sel);
        let expected_encoded = compiled_call
            .encoded_calldata
            .as_deref()
            .expect("static HCL call must carry ABI-encoded calldata");
        assert!(
            expected_encoded.starts_with(&sel),
            "HCL encoded_calldata must start with selector"
        );
        let mapped_args: Vec<CallArg> = compiled_call
            .args
            .iter()
            .map(|arg| match &arg.value {
                CompiledCallArgValue::Address(addr) => {
                    Ok(CallArg::pinned_address(*addr, CallArgRole::Recipient))
                }
                CompiledCallArgValue::Uint256(val) => Ok(CallArg::u256(
                    *val,
                    CallArgRole::BoundedAmount,
                    ArgMutability::Pinned,
                )),
                other => Err(format!("unexpected HCL WETH call arg variant: {other:?}")),
            })
            .collect::<Result<Vec<_>, _>>()
            .expect("translate compiled HCL WETH call args");
        ir_lowering_calls.push(LoweringCall {
            target: compiled_call.target,
            selector: compiled_call.selector,
            raw_calldata_override: None,
            call_kind: if compiled_call.native_value > U256::ZERO {
                CallKind::CallWithValue
            } else {
                CallKind::Call
            },
            native_value: compiled_call.native_value,
            args: mapped_args,
            return_mode: ReturnCaptureMode::Discard,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        });
    }

    let guard_bundle = PostConditionBundle {
        deadline: U256::from(expires_at),
        codeChecks: vec![CodehashCheck {
            target: ir_target_weth,
            expectedHash: suite.weth_codehash,
        }],
        balanceFloors: vec![BalanceFloorCheck {
            token: ir_target_weth,
            account: user_eoa,
            minPostBal: total_hcl_native_value,
        }],
        ..PostConditionBundle::default()
    };
    let mut verified_codehashes = BTreeMap::new();
    verified_codehashes.insert(suite.multicall3, suite.multicall3_codehash);
    verified_codehashes.insert(ir_target_weth, suite.weth_codehash);
    verified_codehashes.insert(suite.guard, suite.guard_codehash);

    let lowering_req = LoweringRequest {
        bundle_id,
        program_id: planned.plan.program_id,
        wave: 0,
        required_boundaries: Vec::new(),
        chain: compiled.contract_calls[0].chain,
        target: ExecutionTarget::Multicall3,
        sender: user_eoa,
        executor: suite.multicall3,
        target_address: suite.multicall3,
        native_value: total_hcl_native_value,
        nonce: user_nonce,
        max_fee_per_gas: fixed_gas_price,
        max_priority_fee_per_gas: fixed_gas_price,
        gas_limit: 500_000,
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
                address: ir_target_weth,
                expected_runtime_codehash: suite.weth_codehash,
                invoked_selectors: ir_invoked_selectors,
                proxy: SealedProxyExpectation::None,
            },
        ],
        mandate_hash: runtime.config().mandate.canonical_hash(),
        expires_at_unix_secs: expires_at,
        atomicity: AtomicityRequirement::AtomicSingleTx,
        calls: ir_lowering_calls,
        post_condition_guard: Some(build_post_condition_guard_spec(suite.guard, &guard_bundle)),
        makina: None,
    };

    let mut asset_prices = BTreeMap::new();
    asset_prices.insert(base_currency, AssetBasePrice::one());
    asset_prices.insert(
        AssetId::erc20(Chain::EthereumMainnet, suite.weth),
        AssetBasePrice::one(),
    );
    let mut allowed_recipients = BTreeSet::new();
    allowed_recipients.insert(suite.weth);
    allowed_recipients.insert(user_eoa);

    let sim_ctx = SimulationContextInput {
        plan_id: planned.plan.response.plan_id,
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
        base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
        mandate: build_authorised_proof_mandate(Chain::EthereumMainnet).expect("proof mandate"),
        base_currency: Some(base_currency),
        postcondition_enforcement: Some(PostConditionEnforcement::MandatoryForStateChanging),
        registry_enforcement: Some(RegistryEnforcement::RequireManifestForCertification),
        contract_checks: Vec::new(),
        tracked_balances: vec![
            TrackedBalanceQuery {
                account: user_eoa,
                token: suite.weth,
            },
            TrackedBalanceQuery {
                account: suite.multicall3,
                token: suite.weth,
            },
        ],
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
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
    };

    let fork_db = runtime
        .build_live_fork_db(pre_header)
        .expect("build ErpcForkDb");
    let sim_out = runtime
        .lower_and_simulate(LowerAndSimulateRequest {
            lowering_request: &lowering_req,
            lowering_policy: None,
            backend: fork_db,
            sim_context: sim_ctx,
            accounting: None,
            plan_output: Some(&mut planned.plan),
            expected_approval_digest: None,
            now_unix_secs: pre_header.timestamp + 1,
        })
        .expect("lower and simulate HCL protocol-module WETH wrap in revm 43");
    assert!(
        sim_out.simulation.report.success,
        "REVM simulation must certify guarded HCL module wrap; alerts={:?} revert={:?}",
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
        "lower_and_simulate must never self-approve"
    );

    // 4. Explicit approval -> real EOA broadcast via `hpm-exec::Broadcaster` -> live Anvil receipt.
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

    // The runtime broadcasts only under the harness's write permit, released once it settled.
    let permit = harness
        .write_permit()
        .await
        .expect("hold the harness's write permit while the runtime broadcasts");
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
            simulation: Some(&sim_out.simulation),
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await
        .expect("broadcast real signed HCL-module WETH wrap to live Anvil");
    assert_eq!(broadcast.transactions.len(), 1);
    let tx_hash = broadcast.transactions[0].tx_hash;

    let receipt = harness
        .wait_for_receipt(tx_hash, Duration::from_secs(15))
        .await
        .expect("wait for mined Anvil receipt");
    permit
        .release()
        .await
        .expect("every broadcast under the permit settled");
    assert!(
        receipt.status(),
        "real guarded HCL-module WETH wrap must succeed on Anvil (status == 1)"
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

    // 5. SIM-002: Assert 0-wei ETH parity, 0-wei WETH parity, and 0-gas parity!
    let post_header = harness.latest_header().await.expect("post header");
    let anvil_native_post = harness
        .erpc()
        .get_balance_pinned(&post_header, user_eoa)
        .await
        .expect("post ETH balance");
    let anvil_weth_post = harness
        .query_erc20_balance(&post_header, suite.weth, user_eoa)
        .await
        .expect("post WETH balance");
    let revm_native_post =
        apply_revm_signed_delta(&sim_out, pre_native_eth, user_eoa, base_currency)
            .expect("REVM predicted ETH delta");
    let revm_weth_post = apply_revm_signed_delta(
        &sim_out,
        pre_weth_bal,
        user_eoa,
        AssetId::erc20(Chain::EthereumMainnet, suite.weth),
    )
    .expect("REVM predicted WETH delta");
    let revm_gas = sim_out.simulation.report.gas_breakdown.tx_gas_used;

    assert_eq!(
        anvil_native_post, revm_native_post,
        "HCL module dogfooding 0-wei ETH parity between revm 43 and live Anvil"
    );
    assert_eq!(
        anvil_weth_post, revm_weth_post,
        "HCL module dogfooding 0-wei WETH parity between revm 43 and live Anvil"
    );
    assert_eq!(anvil_weth_post, ONE_ETH);
    assert_eq!(
        revm_gas, receipt.gas_used,
        "HCL module dogfooding 0-gas parity between revm 43 and live Anvil"
    );
    harness
        .finish()
        .await
        .expect("the node this proof started answered every call");
}

#[tokio::test]
#[ignore = "live network RPC fork"]
async fn live_mainnet_rpc_fork_real_eoa_weth_wrap_and_guard() {
    // No public default: the only Ethereum endpoints that run a whole fork proof are archive
    // providers that need a key, and publicnode answers forwarded receipt polls with HTTP 403
    // (design §11.2). CI filters this proof out when the variable is unset.
    let fork_url = std::env::var("HPM_MAINNET_FORK_URL")
        .ok()
        .filter(|v| !v.is_empty())
        .expect(
            "HPM_MAINNET_FORK_URL must name a non-empty archive-capable Ethereum RPC; there is no public default",
        );
    let report = run_live_rpc_fork_proof(Chain::EthereumMainnet, fork_url, POINT_ONE_ETH)
        .await
        .expect("live Mainnet fork WETH9 wrap + HpmPostConditionGuard proof");
    assert_eq!(
        report.anvil_post_eth, report.revm_post_eth,
        "live Mainnet fork 0-wei ETH parity"
    );
    assert_eq!(
        report.post_weth_balance, report.revm_post_weth,
        "live Mainnet fork 0-wei WETH REVM parity"
    );
    assert_eq!(report.post_weth_balance, POINT_ONE_ETH);
    assert_eq!(report.revm_gas_used, report.anvil_gas_used);
}

#[tokio::test]
#[ignore = "live network RPC fork"]
async fn live_base_rpc_fork_real_eoa_weth_wrap_and_guard() {
    let fork_url = hpm_fork_proofs::base_fork_url().expect("HPM_BASE_FORK_URL is valid UTF-8");
    let report = run_live_rpc_fork_proof(Chain::Base, fork_url, POINT_ONE_ETH)
        .await
        .expect("live Base fork WETH9 wrap + HpmPostConditionGuard proof");
    assert_eq!(
        report.anvil_post_eth, report.revm_post_eth,
        "live Base fork 0-wei ETH parity (incl. live Fjord L1 DA + Jovian operator fees)"
    );
    assert_eq!(
        report.post_weth_balance, report.revm_post_weth,
        "live Base fork 0-wei WETH REVM parity"
    );
    assert_eq!(report.post_weth_balance, POINT_ONE_ETH);
    assert_eq!(report.revm_gas_used, report.anvil_gas_used);
}
