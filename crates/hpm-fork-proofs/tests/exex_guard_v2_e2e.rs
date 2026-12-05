//! Phase-7 Wave P7-E Real-EOA Ephemeral Local Anvil Proof for `HpmPostConditionGuardV2` and
//! Full `SentinelEngine` -> UDS HMAC -> Isolated `GuardianDaemon` -> Anvil Mining (`ADR-003`,
//! `ADR-030`, `SPEC-14`, `INV-CLI-06`).
//!
//! Strictly enforces:
//! - ZERO account impersonation and ZERO balance, storage, code, or nonce cheats (`ADR-003`).
//! - Fresh random EOAs are funded strictly via real ECDSA-signed EIP-1559 transfers from Anvil's
//!   genesis account #0 through [`EphemeralAnvilHarness::create_funded_eoa`].
//! - All contract deployments (`HpmPostConditionGuardV2` via Arachnid's deterministic CREATE2
//!   factory `0x4e59b448...` and `WETH9`), precondition calls, and guardian emergency unwinds are
//!   real signed EIP-1559 transactions mined on a live ephemeral local `anvil` node (zero live
//!   external network RPC required).
//! - Live on-chain `HpmPostConditionGuardV2::assertPreconditions` (`0xf04f06a7`) proves BOTH:
//!   1. Stale/cancelled bait REVERT on real EVM when the pool reserve drain has NOT occurred.
//!   2. Live PASS on real EVM once the real signed drain transaction executes.
//! - Live end-to-end `SentinelEngine` (counterfactual `evm2` on `CanonicalStateReader::ErpcPinned`)
//!   -> `0600` + `SO_PEERCRED` UDS HMAC-SHA256 -> isolated `GuardianDaemon<ErpcForkDb>`
//!   (`EoaNativeArgOnly`, `redb` `Durability::Immediate` anti-replay, independent `evm2` re-sim,
//!   and `verify_executable_gate`) -> real signed EIP-1559 `WETH9::withdraw` mined on Anvil with
//!   0-wei post-state accounting parity!

#![expect(
    clippy::expect_used,
    clippy::too_many_lines,
    reason = "end-to-end Anvil fork proof tests assert loudly on live EVM setup, execution, and parity"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use alloy_consensus::TxEip1559;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
use alloy_sol_types::{SolCall, sol};
use hpm_domain::{AssetId, BlockRef, Chain, ExecutableId, IntentId, RunId, SimulationCertificate};
use hpm_exec::{
    BroadcastClock, CustodyExitArtifact, ExecutionJournal, ExecutionSigner, GuardianBroadcaster,
    GuardianBroadcasterConfig, GuardianCustodyPolicy, GuardianDaemon, GuardianDaemonConfig,
    GuardianHmacKey, LeaseStatus, RegisteredExitPlan, TxJournalState, executable_row,
    sign_eoa_tx_to_raw_rlp,
};
use hpm_execution_ir::guard_artifact::{
    CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH, DETERMINISTIC_DEPLOYMENT_PROXY,
    HPM_POST_CONDITION_GUARD_V2_ADDRESS, HPM_POST_CONDITION_GUARD_V2_CREATION_CODE,
    HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE, HPM_POST_CONDITION_GUARD_V2_SALT,
};
use hpm_execution_ir::model::{
    ApprovedExecutable, ArgPath, BoundKind, EnforcementMode, Envelope, EoaTx, FeeCeiling,
    PlanApproval, SealedExecutable, StepBound, YieldClass,
};
use hpm_exex_core::{
    CanonicalStateReader, GuardianCustodyTier, GuardianIntentStatus, OverlayPin, PeerUidAllowlist,
    SecureUdsListener, StateOverlayStack,
};
use hpm_exex_sentinel::{
    BidTierSpec, CandidateEvalContext, CandidateEvalOutcome, CandidateTxSummary,
    ChainFeeEnvironment, CounterfactualTxInput, FiredTrigger, FrontrunPreservation,
    GuardianDispatchTransport, GuardianDispatcherConfig, GuardianIntentDispatcher, HotExitCacheKey,
    HotExitCallStep, HotExitPlan, NativePriceQuote, OnnxInferenceBackend, PositionStateProbe,
    ProtectPolicySpec, SentinelEngine, SentinelStateStore, WatchlistRegistry,
    assemble_precondition_bundle, build_trigger_precondition_call, parse_protect_policies_hcl,
};
use hpm_fork_proofs::abi::{deposit_0Call, transferCall};
use hpm_fork_proofs::fixtures::{WETH9_CREATION_HEX, decode_hex_bytecode};
use hpm_fork_proofs::{
    AnvilLaunchConfig, EphemeralAnvilHarness, ProofRole, admit_account, zero_l1_fee_base_config,
};
use hpm_kernel::ConfirmationTier;
use hpm_lowering::{CallArg, assertCodehashChangedCall, assertPreconditionsCall};
use hpm_pool_state::PoolBitmaps;
use hpm_rpc::{RollupDaModel, SnapshotHeader};
use hpm_sim::{BaseUpgradeId, ChainSimulator, ErpcForkDb, SimulationBlockMode};
use tempfile::TempDir;
use tokio::sync::watch;
use zeroize::Zeroizing;

const ONE_ETH: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);
const TWO_ETH: U256 = U256::from_limbs([2_000_000_000_000_000_000, 0, 0, 0]);
const THREE_ETH: U256 = U256::from_limbs([3_000_000_000_000_000_000, 0, 0, 0]);
const FOUR_ETH: U256 = U256::from_limbs([4_000_000_000_000_000_000, 0, 0, 0]);
const FIVE_ETH: U256 = U256::from_limbs([5_000_000_000_000_000_000, 0, 0, 0]);
const SIX_ETH: U256 = U256::from_limbs([6_000_000_000_000_000_000, 0, 0, 0]);
const TEN_ETH: U256 = U256::from_limbs([10_000_000_000_000_000_000, 0, 0, 0]);
const FIFTEEN_ETH: U256 = U256::from_limbs([15_000_000_000_000_000_000, 0, 0, 0]);

/// Gas limit for deploying `HpmPostConditionGuardV2` (11.85 KiB runtime -> ~2.4M code deposit gas).
const GUARD_V2_DEPLOY_GAS_LIMIT: u64 = 4_000_000;

/// 32-byte test-only HMAC-SHA256 key shared across loopback UDS between Sentinel & Guardian.
const HMAC_SECRET: [u8; 32] = [0x9b; 32];

sol! {
    /// Canonical `WETH9.withdraw(uint256)` entrypoint (`0x2e1a7d4d`).
    function withdraw(uint256 wad) external;
}

/// Deploys `HpmPostConditionGuardV2` via a real signed EIP-1559 tx to Arachnid's deterministic
/// CREATE2 deployment proxy (`0x4e59b448...`) and asserts exact canonical address and codehash!
async fn deploy_guard_v2_create2(
    harness: &EphemeralAnvilHarness,
    deployer: &ExecutionSigner,
) -> Address {
    let calldata: Bytes = [
        HPM_POST_CONDITION_GUARD_V2_SALT.as_slice(),
        HPM_POST_CONDITION_GUARD_V2_CREATION_CODE,
    ]
    .concat()
    .into();
    let receipt = harness
        .send_signed_eip1559_tx(
            deployer,
            TxKind::Call(DETERMINISTIC_DEPLOYMENT_PROXY),
            U256::ZERO,
            calldata,
            GUARD_V2_DEPLOY_GAS_LIMIT,
        )
        .await
        .expect("deploy HpmPostConditionGuardV2 via CREATE2 proxy");
    assert!(
        receipt.status(),
        "CREATE2 deployment of HpmPostConditionGuardV2 must succeed"
    );

    let head = harness.latest_header().await.expect("latest header");
    let live_code = harness
        .erpc()
        .get_code_pinned_uncached(&head, HPM_POST_CONDITION_GUARD_V2_ADDRESS)
        .await
        .expect("read deployed GuardV2 code");
    assert_eq!(
        live_code.as_ref(),
        HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
        "deployed GuardV2 runtime bytecode must match canonical artifact byte-for-byte"
    );
    assert_eq!(
        keccak256(live_code.as_ref()),
        CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH,
        "deployed GuardV2 keccak256 must match CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH"
    );
    HPM_POST_CONDITION_GUARD_V2_ADDRESS
}

/// Deploys real compiled `WETH9` via a real signed `CREATE` transaction from `deployer`.
async fn deploy_weth9_signed(
    harness: &EphemeralAnvilHarness,
    deployer: &ExecutionSigner,
) -> (Address, B256) {
    let initcode = Bytes::from(decode_hex_bytecode(WETH9_CREATION_HEX).expect("decode WETH9 hex"));
    harness
        .deploy_contract_signed(deployer, "WETH9", initcode, 2_000_000)
        .await
        .expect("deploy WETH9 via signed CREATE")
}

fn build_eoa_drain_policy() -> ProtectPolicySpec {
    let hcl = r#"
policy "protect" "anvil_e2e_guard_v2_exit" {
  version = "1.0.0"
  risk_mandate = risk_mandate.guard
  custody {
    tier = "tier2_eoa_guardian"
  }
  scope {
    positions = [position.anvil_weth_pool]
    base_currency = asset.usdc
    exit_sink_asset = asset.usdc
    exit_recipient = "holder"
  }
  triggers {
    pool_reserve_drain {
      max_reserve_drain_bps = bps(2000)
    }
  }
  economics {
    max_exit_cost_bps = bps(800)
    reentry_slippage_bps = bps(25)
    forgone_yield_horizon_secs = 86400
    tier0_safety_mult_bps = 15000
    tier1_safety_mult_bps = 12000
    tier2_safety_mult_bps = 11000
  }
  action_ladder {
    tier0_unconfirmed_default_pct_bps = bps(5000)
    tier0_severe_full_exit_loss_bps = bps(2000)
    tier1_and_tier2_pct_bps = bps(10000)
  }
  anti_griefing {
    cooldown_secs = 0
    hysteresis_reenter_margin_bps = bps(200)
    max_protection_cost_bps_per_24h = bps(200)
    require_atomic_l1_bundle_cond = true
    require_guard_v2_precondition = true
  }
}
"#;
    parse_protect_policies_hcl(hcl)
        .expect("parse HCL protect policy")
        .into_iter()
        .next()
        .expect("single protect policy")
}

fn build_hot_exit_plan(
    position_key: B256,
    holder: Address,
    weth: Address,
    withdraw_calldata: Bytes,
    header: &SnapshotHeader,
) -> HotExitPlan {
    let mut touched_pools = PoolBitmaps::default().active_pools;
    touched_pools.insert(0);
    HotExitPlan {
        key: HotExitCacheKey::new(position_key, 10_000),
        chain: Chain::Base,
        holder,
        custody_tier: GuardianCustodyTier::Tier2EoaGuardian,
        pinned_block_number: header.block_number,
        pinned_block_hash: header.block_hash,
        snapshot_generation: 1,
        exit_sink_asset: weth,
        expected_gas_units: 120_000,
        estimated_slippage_base: U256::from(1_000_000u64),
        expected_net_output_base: U256::from(5_999_000_000u64),
        min_amount_out_base: U256::from(5_900_000_000u64),
        representative_tx_rlp: Bytes::from_static(&[0x02, 0xf8, 0x01]),
        touched_pool_ids: touched_pools,
        has_native_arg_bounds: true,
        precondition_call: None,
        steps: vec![HotExitCallStep {
            target: weth,
            selector: Some(withdrawCall::SELECTOR),
            calldata: withdraw_calldata,
            native_value: U256::ZERO,
            is_static: false,
        }],
        plan_digest: B256::ZERO,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "test helper builds a complete pre-registered EOA exit plan for live Anvil Guardian execution"
)]
fn build_registered_weth_withdraw_plan(
    policy_id: B256,
    exit_plan_digest: B256,
    holder: Address,
    holder_nonce: u64,
    weth: Address,
    withdraw_amount: U256,
    withdraw_calldata: Bytes,
    now_secs: u64,
    plan_block: BlockRef,
) -> RegisteredExitPlan {
    let deadline = now_secs.saturating_add(600);
    let exe_id = ExecutableId(B256::repeat_byte(0xf2));
    let intent_id = IntentId(B256::repeat_byte(0xe2));
    let bounds = vec![
        StepBound {
            bound: BoundKind::MinReceived {
                asset: AssetId::native(Chain::Base),
                amount: withdraw_amount,
                class: YieldClass::Market,
            },
            mode: EnforcementMode::NativeArg {
                call: 0,
                path: ArgPath::new("wad").expect("arg path"),
            },
        },
        StepBound {
            bound: BoundKind::Recipient { address: holder },
            mode: EnforcementMode::NativeArg {
                call: 0,
                path: ArgPath::new("msg.sender").expect("arg path"),
            },
        },
        StepBound {
            bound: BoundKind::Deadline { unix: deadline },
            mode: EnforcementMode::NativeArg {
                call: 0,
                path: ArgPath::new("deadline").expect("arg path"),
            },
        },
    ];
    let outer_executable = SealedExecutable {
        id: exe_id,
        step: 0,
        chain: Chain::Base,
        envelope: Envelope::Eoa(EoaTx {
            from: holder,
            nonce: holder_nonce,
            to: weth,
            value: U256::ZERO,
            data: withdraw_calldata,
        }),
        bounds,
        code_pins: Vec::new(),
        gas_ceiling: 200_000,
        deadline,
        verify: Vec::new(),
        intents: Vec::new(),
    };
    let approval = PlanApproval {
        intent_id,
        executables: vec![ApprovedExecutable {
            id: exe_id,
            gas_ceiling: 200_000,
        }],
        fee_ceilings: BTreeMap::from([(
            Chain::Base,
            FeeCeiling {
                max_fee_per_gas: 50_000_000_000,
                max_priority_fee_per_gas: 10_000_000_000,
            },
        )]),
        cancel_fee_ceilings: BTreeMap::from([(
            Chain::Base,
            FeeCeiling {
                max_fee_per_gas: 100_000_000_000,
                max_priority_fee_per_gas: 20_000_000_000,
            },
        )]),
        expires_at_unix: deadline,
        digest: RunId(B256::repeat_byte(0xc4)),
    };
    let base_simulation_certificate = SimulationCertificate {
        execution_id: exe_id.0,
        approval_digest: approval.digest.0,
        block_ref: plan_block,
        mandate_hash: B256::repeat_byte(0x4b),
        expires_at_unix_secs: deadline,
        simulation_outcome_digest: B256::repeat_byte(0x7c),
    };
    RegisteredExitPlan {
        policy_id,
        exit_plan_digest,
        holder,
        chain: Chain::Base,
        plan_block,
        outer_executable,
        approval,
        base_simulation_certificate,
        custody_artifact: CustodyExitArtifact::EoaNativeArg,
        default_gas_limit: 120_000,
        default_max_fee_per_gas: 5_000_000_000,
        default_max_priority_fee_per_gas: 1_000_000_000,
    }
}

// ============================================================================
// Proof 1: Real-EOA CREATE2 `HpmPostConditionGuardV2` Deploy + Live On-Chain
//          `assertPreconditions` REVERT (Stale/Cancelled Bait) & PASS (Real Drain)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_eoa_anvil_guard_v2_create2_deploy_and_live_assert_preconditions_pass_and_revert() {
    let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_base())
        .await
        .expect("spawn local Base Anvil");

    // Fund fresh random EOAs strictly via signed genesis transfers (ADR-003).
    let deployer = harness
        .create_funded_eoa(FIVE_ETH)
        .await
        .expect("fund deployer");
    admit_account(deployer.address(), ProofRole::Deployer).expect("admit deployer");

    let pool_eoa = harness
        .create_funded_eoa(FIFTEEN_ETH)
        .await
        .expect("fund pool EOA");
    admit_account(pool_eoa.address(), ProofRole::Holder).expect("admit pool EOA");

    let attacker_eoa = harness
        .create_funded_eoa(ONE_ETH)
        .await
        .expect("fund attacker EOA");
    admit_account(attacker_eoa.address(), ProofRole::Submitter).expect("admit attacker");

    let guard_caller = harness
        .create_funded_eoa(TWO_ETH)
        .await
        .expect("fund guard caller");
    admit_account(guard_caller.address(), ProofRole::Submitter).expect("admit caller");

    // 1. Deploy HpmPostConditionGuardV2 via Arachnid CREATE2 proxy & assert canonical codehash.
    let guard_v2 = deploy_guard_v2_create2(&harness, &deployer).await;
    assert_eq!(guard_v2, HPM_POST_CONDITION_GUARD_V2_ADDRESS);

    // 2. Deploy real compiled WETH9 and wrap 10 ETH into pool_eoa.
    let (weth, weth_codehash) = deploy_weth9_signed(&harness, &deployer).await;
    let deposit_data = Bytes::from(deposit_0Call {}.abi_encode());
    harness
        .send_ok(&pool_eoa, weth, deposit_data, TEN_ETH)
        .await
        .expect("pool wraps 10 WETH");

    let pre_head = harness.latest_header().await.expect("pre-drain header");
    let pre_weth_bal = harness
        .query_erc20_balance(&pre_head, weth, pool_eoa.address())
        .await
        .expect("query pre WETH balance");
    assert_eq!(pre_weth_bal, TEN_ETH, "pool must start with 10 WETH");

    // 3. Build exact HpmPostConditionGuardV2::assertPreconditions(PreconditionBundle) calldata
    //    via `hpm_exex_sentinel::build_trigger_precondition_call`!
    let fired = [FiredTrigger::PoolReserveDrain {
        pool: pool_eoa.address(),
        token: weth,
        pre_balance: TEN_ETH,
        post_balance: FOUR_ETH,
        observed_drain_bps: 6_000,
        threshold_bps: 2_000,
    }];
    let deadline = U256::from(pre_head.timestamp.saturating_add(300));
    let bundle =
        assemble_precondition_bundle(deadline, &fired).expect("assemble PreconditionBundle");
    let precondition_calldata = Bytes::from(assertPreconditionsCall { bundle }.abi_encode());

    let built_guard = build_trigger_precondition_call(Some(guard_v2), deadline, &fired)
        .expect("build GuardV2 assertPreconditions call");
    assert_eq!(built_guard.call.target, guard_v2);
    assert_eq!(built_guard.call.selector, Some([0xf0, 0x4f, 0x06, 0xa7]));
    assert_eq!(built_guard.total_checks, 1);
    let lowered_tail = match built_guard.call.args.first() {
        Some(CallArg::AbiEncodedDynamicTail { data, .. }) => Some(data.as_ref()),
        _ => None,
    }
    .expect("AbiEncodedDynamicTail");
    assert_eq!(
        lowered_tail,
        precondition_calldata.get(36..).expect("encoded tuple tail"),
        "build_trigger_precondition_call tail must match exact Solidity ABI encoding byte-for-byte"
    );

    // 4. STALE / BAIT-CANCELLED PATH: pool still holds 10 WETH (> maxBalance 4 WETH).
    //    Real signed EIP-1559 tx calling GuardV2::assertPreconditions MUST REVERT on live Anvil EVM!
    let bait_receipt = harness
        .send_signed_eip1559_tx(
            &guard_caller,
            TxKind::Call(guard_v2),
            U256::ZERO,
            precondition_calldata.clone(),
            500_000,
        )
        .await
        .expect("submit stale precondition tx");
    assert!(
        !bait_receipt.status(),
        "HpmPostConditionGuardV2::assertPreconditions MUST REVERT when bait drain did not land"
    );

    // 5. LIVE DRAIN PATH: pool transfers 6 WETH to attacker (balance drops 10 -> 4 WETH = 60% drain).
    let drain_calldata = Bytes::from(
        transferCall {
            to: attacker_eoa.address(),
            amount: SIX_ETH,
        }
        .abi_encode(),
    );
    harness
        .send_ok(&pool_eoa, weth, drain_calldata, U256::ZERO)
        .await
        .expect("real signed 6 WETH drain tx");

    let post_head = harness.latest_header().await.expect("post-drain header");
    let post_weth_bal = harness
        .query_erc20_balance(&post_head, weth, pool_eoa.address())
        .await
        .expect("query post WETH balance");
    assert_eq!(post_weth_bal, FOUR_ETH, "pool must now hold 4 WETH");

    // Re-submit the EXACT same GuardV2::assertPreconditions calldata -> MUST PASS on real EVM!
    let pass_receipt = harness
        .send_signed_eip1559_tx(
            &guard_caller,
            TxKind::Call(guard_v2),
            U256::ZERO,
            precondition_calldata,
            500_000,
        )
        .await
        .expect("submit live post-drain precondition tx");
    assert!(
        pass_receipt.status(),
        "HpmPostConditionGuardV2::assertPreconditions MUST PASS once drain lands on-chain"
    );

    // 6. Also verify GuardV2::assertCodehashChanged (0x3bc996c5) REVERT (unchanged) & PASS (changed)!
    let unchanged_call = Bytes::from(
        assertCodehashChangedCall {
            target: weth,
            expectedOldCodehash: weth_codehash,
        }
        .abi_encode(),
    );
    let unchanged_receipt = harness
        .send_signed_eip1559_tx(
            &guard_caller,
            TxKind::Call(guard_v2),
            U256::ZERO,
            unchanged_call,
            250_000,
        )
        .await
        .expect("submit unchanged codehash check");
    assert!(
        !unchanged_receipt.status(),
        "assertCodehashChanged MUST REVERT when contract codehash has not changed"
    );

    let changed_call = Bytes::from(
        assertCodehashChangedCall {
            target: weth,
            expectedOldCodehash: B256::repeat_byte(0xaa),
        }
        .abi_encode(),
    );
    let changed_receipt = harness
        .send_signed_eip1559_tx(
            &guard_caller,
            TxKind::Call(guard_v2),
            U256::ZERO,
            changed_call,
            250_000,
        )
        .await
        .expect("submit changed codehash check");
    assert!(
        changed_receipt.status(),
        "assertCodehashChanged MUST PASS when live codehash differs from expectedOldCodehash"
    );

    harness.finish().await.expect("harness finish cleanly");
}

// ============================================================================
// Proof 2: Full Live Loopback Chain on Ephemeral Anvil:
//          `SentinelEngine` (counterfactual `evm2` on `ErpcForkDb`) ->
//          `0600` + `SO_PEERCRED` UDS HMAC -> Isolated `GuardianDaemon<ErpcForkDb>` ->
//          Real Signed EIP-1559 `WETH9::withdraw` Broadcast & Mined on Anvil!
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_eoa_anvil_sentinel_uds_hmac_guardian_daemon_mines_exit_tx() {
    let dir = TempDir::new().expect("tempdir");
    let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");

    let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_base())
        .await
        .expect("spawn local Base Anvil");

    // 1. Fund fresh random EOAs strictly via signed genesis transfers (ADR-003).
    let deployer = harness
        .create_funded_eoa(FIVE_ETH)
        .await
        .expect("fund deployer");
    admit_account(deployer.address(), ProofRole::Deployer).expect("admit deployer");

    let pool_eoa = harness
        .create_funded_eoa(FIFTEEN_ETH)
        .await
        .expect("fund pool");
    admit_account(pool_eoa.address(), ProofRole::Submitter).expect("admit pool");

    let attacker_eoa = harness
        .create_funded_eoa(ONE_ETH)
        .await
        .expect("fund attacker");
    admit_account(attacker_eoa.address(), ProofRole::Recipient).expect("admit attacker");

    let holder_signer = harness
        .create_funded_eoa(FIVE_ETH)
        .await
        .expect("fund holder");
    let holder = holder_signer.address();
    admit_account(holder, ProofRole::Holder).expect("admit holder");

    // 2. Deploy GuardV2 (CREATE2) & real WETH9; wrap 10 WETH in pool & 3 WETH in holder.
    let _guard_v2 = deploy_guard_v2_create2(&harness, &deployer).await;
    let (weth, _weth_codehash) = deploy_weth9_signed(&harness, &deployer).await;

    let deposit_data = Bytes::from(deposit_0Call {}.abi_encode());
    harness
        .send_ok(&pool_eoa, weth, deposit_data.clone(), TEN_ETH)
        .await
        .expect("pool deposits 10 WETH");
    harness
        .send_ok(&holder_signer, weth, deposit_data, THREE_ETH)
        .await
        .expect("holder deposits 3 WETH");

    // Snapshot live Anvil head state, holder nonce, and pre-exit balances.
    let head = harness.latest_header().await.expect("live Anvil head");
    let holder_nonce = harness
        .erpc()
        .get_transaction_count_pinned(&head, holder)
        .await
        .expect("holder nonce");
    let pool_nonce = harness
        .erpc()
        .get_transaction_count_pinned(&head, pool_eoa.address())
        .await
        .expect("pool nonce");
    let pre_holder_native_balance = harness
        .erpc()
        .get_balance_pinned(&head, holder)
        .await
        .expect("holder pre ETH");
    let pre_holder_weth = harness
        .query_erc20_balance(&head, weth, holder)
        .await
        .expect("holder pre WETH");
    assert_eq!(pre_holder_weth, THREE_ETH);

    // 3. Sign a REAL pending EIP-1559 drain tx (pool -> attacker, 6 WETH) WITHOUT broadcasting it.
    //    SentinelEngine will execute this real raw EIP-2718 bytes counterfactually against Anvil!
    let drain_calldata = Bytes::from(
        transferCall {
            to: attacker_eoa.address(),
            amount: SIX_ETH,
        }
        .abi_encode(),
    );
    let fee_floor = head.base_fee_per_gas.saturating_mul(2).max(2_000_000_000);
    let threat_tx = TxEip1559 {
        chain_id: Chain::Base.chain_id().0,
        nonce: pool_nonce,
        gas_limit: 150_000,
        max_fee_per_gas: fee_floor,
        max_priority_fee_per_gas: 100_000_000,
        to: TxKind::Call(weth),
        value: U256::ZERO,
        access_list: AccessList::default(),
        input: drain_calldata.clone(),
    };
    let signed_threat = sign_eoa_tx_to_raw_rlp(&pool_eoa, &threat_tx).expect("sign threat tx");

    // 4. Construct isolated GuardianDaemon<ErpcForkDb> listening on 0600 + SO_PEERCRED UDS,
    //    holding holder's fresh EOA signer and configured to broadcast to `harness.rpc_url()`!
    let guardian_sock = dir.path().join("anvil-guardian.sock");
    let guardian_db = dir.path().join("anvil-guardian.redb");
    let guardian_listener =
        SecureUdsListener::bind(&guardian_sock, allowlist.clone()).expect("bind guardian uds");

    let guardian_erpc = Arc::new(harness.build_erpc_client().expect("guardian erpc client"));
    let guardian_fork_db =
        ErpcForkDb::new(guardian_erpc, head, BTreeMap::new()).expect("guardian ErpcForkDb");
    let mut hmac_bytes = HMAC_SECRET.to_vec();
    let guardian_hmac = GuardianHmacKey::from_zeroized_bytes(&mut hmac_bytes).expect("hmac key");

    let mut daemon = GuardianDaemon::new(
        GuardianDaemonConfig {
            base_l1_fee_override: Some(zero_l1_fee_base_config(head.block_number)),
            ..GuardianDaemonConfig::default()
        },
        guardian_hmac,
        ExecutionJournal::open(&guardian_db).expect("open guardian journal"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        guardian_fork_db,
        GuardianBroadcaster::new(GuardianBroadcasterConfig {
            sequencer_rpcs: BTreeMap::from([(Chain::Base, harness.rpc_url().clone())]),
            ..GuardianBroadcasterConfig::default()
        })
        .expect("guardian broadcaster"),
    )
    .expect("create guardian daemon")
    .with_signer(holder_signer)
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        head.timestamp,
    ))));

    // 5. Construct zero-custody SentinelEngine backed by CanonicalStateReader::ErpcPinned!
    let sentinel_erpc = Arc::new(harness.build_erpc_client().expect("sentinel erpc client"));
    let sentinel_fork_db =
        ErpcForkDb::new(sentinel_erpc, head, BTreeMap::new()).expect("sentinel ErpcForkDb");
    let sentinel_pin = OverlayPin::from_block_ref(
        head.to_block_ref(),
        head.base_fee_per_gas,
        head.prevrandao.unwrap_or(B256::ZERO),
        0,
    );
    let mut watchlist = WatchlistRegistry::new(Chain::Base);
    watchlist.watch_pool(pool_eoa.address());
    watchlist.watch_pool(weth);

    let dispatcher = GuardianIntentDispatcher::new(GuardianDispatcherConfig {
        socket_path: guardian_sock,
        hmac_secret: Zeroizing::new(HMAC_SECRET.to_vec()),
        allowed_peer_uids: Some(allowlist),
        request_timeout: Duration::from_secs(5),
        intent_ttl_secs: 10,
    })
    .expect("sentinel dispatcher");

    let mut sentinel = SentinelEngine::new(
        StateOverlayStack::new(
            sentinel_pin,
            CanonicalStateReader::ErpcPinned(sentinel_fork_db),
        ),
        SentinelStateStore::open(dir.path().join("anvil-sentinel.redb")).expect("sentinel store"),
        build_eoa_drain_policy(),
        watchlist,
        OnnxInferenceBackend::Disabled,
        GuardianDispatchTransport::AuthenticatedUds(dispatcher),
    )
    .expect("create sentinel engine");

    // Pre-register the exact WETH9::withdraw(2 ETH) exit plan in both Sentinel and Guardian!
    let position_key = B256::repeat_byte(0x71);
    let withdraw_calldata = Bytes::from(withdrawCall { wad: TWO_ETH }.abi_encode());
    let plan_digest = sentinel
        .upsert_hot_exit_plan(build_hot_exit_plan(
            position_key,
            holder,
            weth,
            withdraw_calldata.clone(),
            &head,
        ))
        .expect("upsert hot exit plan");

    let reg_plan = build_registered_weth_withdraw_plan(
        sentinel.policy_id(),
        plan_digest,
        holder,
        holder_nonce,
        weth,
        TWO_ETH,
        withdraw_calldata,
        head.timestamp,
        head.to_block_ref(),
    );
    let exe_id = reg_plan.outer_executable.id;
    daemon.register_exit_plan(reg_plan);

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let daemon_task = tokio::spawn(async move {
        daemon
            .run_until_shutdown(&guardian_listener, &mut shutdown_rx)
            .await
            .expect("guardian daemon clean shutdown");
    });

    // 6. Acquire the harness's WritePermit so the loopback gateway admits GuardianDaemon's
    //    real `eth_sendRawTransaction` broadcast to Anvil (ADR-003 §11.4).
    let permit = harness.write_permit().await.expect("acquire write permit");

    // Scale 1 wei WETH -> 1e-12 base units so 10 WETH = 10_000_000_000 base units (matching quote).
    let probes = [PositionStateProbe::PoolTokenBalance {
        pool: pool_eoa.address(),
        token: weth,
        fallback_storage_slot: None,
        position_share_bps: 10_000,
        unit_price_base_num: U256::from(1u64),
        unit_price_base_den: U256::from(1_000_000_000u64),
    }];
    let fee_env = ChainFeeEnvironment::BasePostDenim {
        l2_base_fee_wei: head.base_fee_per_gas,
        da_model: RollupDaModel::OpStack {
            l1_base_fee_wei: 0,
            blob_base_fee_wei: 0,
            base_fee_scalar: 0,
            blob_fee_scalar: 0,
            is_fjord: true,
            operator_fee_scalar: 0,
            operator_fee_constant: 0,
        },
        l1_block_info: None,
        upgrade: BaseUpgradeId::Denim,
        block_timestamp: head.timestamp,
    };
    let bid_tiers = [BidTierSpec {
        label: "p90",
        priority_fee_per_gas_wei: 100_000_000,
        p_incl_bps: 9_800,
    }];

    let eval_ctx = CandidateEvalContext {
        position_key,
        holder,
        confirmation_tier: ConfirmationTier::Tier0UnconfirmedMempool,
        now_unix_secs: head.timestamp,
        tx_summary: CandidateTxSummary {
            tx_hash: signed_threat.tx_hash,
            from: pool_eoa.address(),
            to: Some(weth),
            input: drain_calldata.as_ref(),
            gas_limit: 150_000,
            access_list_addresses: &[],
            access_list_slots: &[],
            target_code_len: 1_024,
            target_age_blocks: 100_000,
            is_eip7702_delegated: false,
        },
        raw_calldata: drain_calldata.as_ref(),
        target_code: &[],
        tx_input: CounterfactualTxInput::RawEip2718 {
            tx_hash: signed_threat.tx_hash,
            raw_eip2718: Bytes::copy_from_slice(signed_threat.raw_eip2718.as_ref()),
            sender_override: None,
        },
        chain_sim: ChainSimulator::for_header(
            head,
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
            zero_l1_fee_base_config(head.block_number),
        )
        .expect("base chain sim"),
        probes: &probes,
        fee_env: &fee_env,
        native_price: NativePriceQuote::per_eth(U256::from(1_000_000_000u64)),
        forgone_yield_base: U256::from(100_000u64),
        reentry_gas_limit: 150_000,
        base_p_material_bps: 10_000,
        bid_tiers: &bid_tiers,
        frontrun_preservation: FrontrunPreservation::DoesNotPreserve,
        standalone_credibility: None,
        guard_v2_address: None,
    };

    let eval_out = sentinel
        .evaluate_candidate_tx(&eval_ctx)
        .await
        .expect("Sentinel -> Guardian -> Anvil live dispatch");
    let (intent, ack) = match eval_out {
        CandidateEvalOutcome::DispatchedGuardianIntent { intent, ack, .. } => Some((intent, ack)),
        _ => None,
    }
    .expect("expected DispatchedGuardianIntent");
    assert_eq!(intent.intent_seq, 1);
    assert_eq!(ack.status, GuardianIntentStatus::Submitted, "{ack:?}");
    let mined_tx_hash = ack.tx_hash.expect("broadcast tx_hash").to_b256();

    // Release WritePermit (waits for the submitted guardian tx to settle on Anvil!).
    permit.release().await.expect("settle guardian tx on Anvil");

    // Shut down GuardianDaemon cleanly.
    let _ = shutdown_tx.send(true);
    daemon_task.await.expect("join guardian daemon");

    // 7. Verify the mined receipt and EXACT 0-wei post-tx state on live Anvil!
    let receipt = harness
        .wait_for_receipt(mined_tx_hash, Duration::from_secs(10))
        .await
        .expect("fetch mined guardian exit receipt");
    assert!(
        receipt.status(),
        "Guardian-signed WETH9::withdraw exit tx MUST succeed on real Anvil EVM"
    );
    assert_eq!(receipt.from, holder, "receipt sender must be fresh holder");
    assert_eq!(receipt.to, Some(weth), "receipt target must be WETH9");

    let post_head = harness.latest_header().await.expect("post-exit head");
    let post_holder_weth = harness
        .query_erc20_balance(&post_head, weth, holder)
        .await
        .expect("post holder WETH");
    let post_holder_native_balance = harness
        .erpc()
        .get_balance_pinned(&post_head, holder)
        .await
        .expect("post holder ETH");

    assert_eq!(
        post_holder_weth, ONE_ETH,
        "holder WETH must drop from 3 WETH to 1 WETH (exact 2 WETH withdrawn)"
    );
    let gas_cost = U256::from(receipt.gas_used)
        .checked_mul(U256::from(receipt.effective_gas_price))
        .expect("gas cost overflow");
    let expected_post_eth = pre_holder_native_balance
        .checked_add(TWO_ETH)
        .expect("eth add")
        .checked_sub(gas_cost)
        .expect("eth sub");
    assert_eq!(
        post_holder_native_balance, expected_post_eth,
        "0-wei native ETH accounting parity on real Anvil EVM"
    );

    // Confirm durable redb ExecutionJournal + active NonceLease persisted.
    let reopened = ExecutionJournal::open(&guardian_db).expect("reopen guardian journal");
    let (row_id, row_idx) = executable_row(exe_id);
    let entry = reopened
        .load_entry(row_id, row_idx)
        .expect("load journal entry")
        .expect("journal entry exists");
    assert_eq!(
        entry.state,
        TxJournalState::Broadcasted {
            tx_hash: mined_tx_hash
        }
    );
    let lease = reopened
        .load_nonce_lease(Chain::Base, holder, holder_nonce)
        .expect("load lease")
        .expect("nonce lease exists");
    assert_eq!(lease.status, LeaseStatus::Active);

    harness.finish().await.expect("harness finish cleanly");
}
