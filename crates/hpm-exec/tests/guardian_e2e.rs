//! End-to-end live loopback UDS, custody-tier enforcement, `redb` anti-replay restart,
//! independent local `evm2` re-simulation, and multi-chain HTTP builder/sequencer tests for the
//! isolated `hpm-exec` guardian daemon (`SPEC-14 §3.6–§3.8`, `ADR-029`, `ADR-030`, `INV-CLI-06`).

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "integration tests assert loudly on live UDS IPC, custody invariants, and JSON-RPC payloads"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Permissions};
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use alloy_consensus::TxEip1559;
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, TxKind, U256, address, keccak256};
use bytes::Bytes;
use hpm_domain::merkle::hash_sorted_pair;
use hpm_domain::{
    AccountCode, AssetId, BlockRef, Chain, DiagCode, ExecutableId, IntentId, MakinaDialect, RunId,
    SafePin, SafeVersion, SimulationCertificate,
};
use hpm_exec::{
    ArbitrumTipMode, BroadcastClock, Broadcaster, BundleCancelTarget, CustodyExitArtifact,
    ExecutionJournal, ExecutionSigner, GUARD_V2_POSTCONDITION_SELECTORS,
    GUARD_V2_PRECONDITION_SELECTORS, GuardianBroadcaster, GuardianBroadcasterConfig,
    GuardianCustodyPolicy, GuardianDaemon, GuardianDaemonConfig, GuardianError, GuardianHmacKey,
    GuardianReplayState, KeystorePassphraseSource, KeystoreSigner, L1BuilderMethod, LeaseStatus,
    LocalPrivateKeySigner, MakinaCaliberLeafArtifact, MakinaLeafGuardConfig, MakinaPositionSide,
    MultiPinReplayDb, PinnedReplayDb, RegisteredExitPlan, SafeModuleExitArtifact,
    SafeOwnerSignature, SafePinnedModuleConfig, SafePreSignedArtifact, SafePreSignedConfig,
    SecretPassphrase, TxJournalState, UnsignedProtectionPayload, compute_guardian_caliber_v2_leaf,
    compute_guardian_medici_v1_leaf, compute_plan_approval_digest,
    compute_registered_exit_plan_digest, compute_safe_eip712_tx_hash, compute_sealed_executable_id,
    decode_and_recover_eip1559_raw_rlp, encode_makina_caliber_calldata,
    encode_safe_exec_transaction_calldata, encode_safe_module_exit_calldata,
    encode_safe_multisend_calldata, executable_row, min_replacement_fee_bump,
    sign_eoa_tx_to_raw_rlp, verify_eoa_native_arg_only, verify_makina_caliber_leaf,
    verify_safe_pinned_module_path_b, verify_safe_presigned_path_a, write_encrypted_keystore,
};
use hpm_execution_ir::guard_artifact::{
    HPM_POST_CONDITION_GUARD_V2_ADDRESS, HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
};
use hpm_execution_ir::model::{
    ApprovedExecutable, ArgPath, BoundKind, EnforcementMode, Envelope, EoaTx, FeeCeiling,
    MultiSendCall, PlanApproval, SafeExecutable, SafeTx, SealedExecutable, SimOnlyReason,
    StepBound, YieldClass,
};
use hpm_execution_ir::{
    MakinaAccountingDispatch, MakinaCaliberDispatch, MakinaCaliberEntrypoint, SealedCodePin,
    SealedProxyExpectation,
};
use hpm_exex_core::{
    BundleConditioningMode, ExExCoreError, GUARDIAN_LANE_INTENT_ACK, GUARDIAN_LANE_INTENT_CANCEL,
    GUARDIAN_LANE_TRIGGER_INTENT, GuardianConfirmationTier, GuardianCustodyTier,
    GuardianIntentStatus, HPMX_FLAG_REQUEST, MAX_GUARDIAN_FRAME_BYTES,
    MAX_GUARDIAN_INTENT_TTL_SECS, OverlayPin, OverlayPinWire, PeerUidAllowlist,
    ProtectionIntentAck, ProtectionIntentCancel, ProtectionTriggerIntent, SecureUdsListener,
    read_hpmx_frame, sign_intent_cancel, sign_trigger_intent, write_hpmx_rkyv,
};
use hpm_pool_state::{AddressBytes, B256Bytes};
use hpm_registry::{
    ContractRegistry, EIP1967_BEACON_SLOT, EIP1967_IMPLEMENTATION_SLOT, eip7702_designator_bytes,
};
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, RollupDaModel};
use hpm_sim::{
    BASE_DENIM_TIMESTAMP, BaseL1FeeConfig, MAINNET_BPO2_TIMESTAMP, OfflineWitnessDb,
    OfflineWitnessSnapshot, WitnessMissPolicy,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use url::Url;

const TEST_HMAC_KEY: [u8; 32] = [0x5A; 32];
const BASE_NOW: u64 = BASE_DENIM_TIMESTAMP + 600;
const MAINNET_NOW: u64 = MAINNET_BPO2_TIMESTAMP + 600;
const POLICY_ID: B256 = B256::repeat_byte(0x11);
const SAFE_ADDR: Address = address!("0x3333333333333333333333333333333333333333");
const MODULE_ADDR: Address = address!("0x4444444444444444444444444444444444444444");
const MODULE_IMPL_ADDR: Address = address!("0x4545454545454545454545454545454545454545");
const TARGET_EXIT_CONTRACT: Address = address!("0x5555555555555555555555555555555555555555");
const CALIBER_ADDR: Address = address!("0x6666666666666666666666666666666666666666");
const TOKEN_ADDR: Address = address!("0x7777777777777777777777777777777777777777");
const TOKEN_OUT_ADDR: Address = address!("0x7878787878787878787878787878787878787878");
const SAFE_SENTINEL_MODULES: Address = address!("0x0000000000000000000000000000000000000001");

/// Simple runtime bytecode (`STOP`) that succeeds cleanly on any call in local `evm2` replay.
const STOP_RUNTIME_CODE: &[u8] = &[0x00];
/// Simple runtime bytecode (`PUSH1 0 PUSH1 0 REVERT`) that always reverts in local `evm2` replay.
const REVERT_RUNTIME_CODE: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0xfd];
/// Distinct proxy stub bytecode (`PUSH1 0x01 POP STOP`) for Safe Path B proxy codehash pinning.
const MODULE_PROXY_CODE: &[u8] = &[0x60, 0x01, 0x50, 0x00];
/// Distinct implementation bytecode (`PUSH1 0x02 POP STOP`) for Safe Path B impl codehash pinning.
const MODULE_IMPL_CODE: &[u8] = &[0x60, 0x02, 0x50, 0x00];

// ============================================================================
// Mock HTTP JSON-RPC Server (Ethereum PBS Builders & L2 Sequencer RPCs)
// ============================================================================

#[derive(Default)]
struct MockHttpState {
    requests: AsyncMutex<Vec<Value>>,
}

async fn spawn_mock_jsonrpc_server(state: Arc<MockHttpState>) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock rpc");
    let addr = listener.local_addr().expect("mock rpc local addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _peer)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut content_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    let Ok(n) = socket.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos.saturating_add(4));
                        let headers = String::from_utf8_lossy(&raw[..pos]);
                        for line in headers.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().ok();
                            }
                        }
                    }
                    if let (Some(h_end), Some(c_len)) = (header_end, content_len)
                        && raw.len() >= h_end.saturating_add(c_len)
                    {
                        break;
                    }
                }
                let body_bytes = header_end.map_or(&raw[..], |h_end| &raw[h_end..]);
                let parsed: Value =
                    serde_json::from_slice(body_bytes).unwrap_or_else(|_| json!({}));
                let method = parsed
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let id = parsed.get("id").cloned().unwrap_or_else(|| json!(1));

                let result_val = if method == "eth_sendRawTransaction" {
                    let tx_hex = parsed
                        .get("params")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_str)
                        .unwrap_or("0x");
                    let stripped = tx_hex.strip_prefix("0x").unwrap_or(tx_hex);
                    let bytes = hex::decode(stripped).unwrap_or_default();
                    let hash = keccak256(&bytes);
                    json!(format!("{hash:#x}"))
                } else if method == "eth_sendBundle" || method == "mev_sendBundle" {
                    json!({ "bundleHash": format!("{:#x}", B256::repeat_byte(0xBE)) })
                } else if method == "eth_cancelBundle" {
                    json!(true)
                } else {
                    json!(null)
                };

                st.requests.lock().await.push(parsed);

                let resp_body = serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result_val
                }))
                .expect("serialize mock jsonrpc response");
                let http_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = socket.write_all(http_resp.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Url::parse(&format!("http://{addr}/")).expect("valid mock rpc url")
}

// ============================================================================
// Deterministic Test Fixtures
// ============================================================================

fn test_hmac_key() -> GuardianHmacKey {
    let mut raw = TEST_HMAC_KEY.to_vec();
    GuardianHmacKey::from_zeroized_bytes(&mut raw).expect("valid 32B HMAC key")
}

const fn pin_for_chain(chain: Chain, now_unix_secs: u64) -> OverlayPin {
    OverlayPin {
        chain,
        canonical_block_number: 25_000_100,
        canonical_block_hash: B256::repeat_byte(0xAA),
        canonical_parent_hash: B256::repeat_byte(0x99),
        canonical_state_root: B256::repeat_byte(0xBB),
        preconf_index: None,
        effective_timestamp: now_unix_secs,
        effective_timestamp_ms: Some(now_unix_secs.saturating_mul(1_000)),
        effective_base_fee_wei: 1_000_000_000, // 1 gwei
        prevrandao: B256::repeat_byte(0xCC),
        reorg_epoch: 1,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture builder for ProtectionTriggerIntent"
)]
fn make_trigger_intent_with_digest(
    seq: u64,
    pin: OverlayPin,
    holder: Address,
    tier: GuardianCustodyTier,
    conditioning: BundleConditioningMode,
    expires_at: u64,
    c_bribe_max_wei: u128,
    exit_plan_digest: B256,
) -> ProtectionTriggerIntent {
    let mut intent = ProtectionTriggerIntent {
        intent_seq: seq,
        chain_id: pin.chain.chain_id().0,
        overlay_pin: OverlayPinWire::from(pin),
        policy_id: B256Bytes::from(POLICY_ID),
        holder: AddressBytes::from(holder),
        position_key: B256Bytes::from(B256::repeat_byte(0x33)),
        confirmation_tier: GuardianConfirmationTier::Tier2CanonicalBlock,
        custody_tier: tier,
        trigger_evidence_blake3: B256Bytes::from(B256::repeat_byte(0x44)),
        threat_tx_hash: None,
        exit_plan_digest: B256Bytes::from(exit_plan_digest),
        unwind_pct_bps: 10_000,
        c_bribe_max_wei,
        expires_at_unix_secs: expires_at,
        bundle_conditioning: conditioning,
        replacement_uuid: None,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_trigger_intent(&TEST_HMAC_KEY, &mut intent).expect("sign trigger intent");
    intent
}

/// Encodes canonical Uniswap V3 `exactInputSingle` (`0x414bf389`) static 8-word calldata carrying
/// exact on-chain `recipient`, `deadline`, and `amountOutMinimum` words (`C2-06`).
fn encode_exact_input_single_calldata(
    token_in: Address,
    token_out: Address,
    recipient: Address,
    deadline: u64,
    amount_in: U256,
    amount_out_min: U256,
) -> AlloyBytes {
    let mut out = Vec::with_capacity(4 + 8 * 32);
    out.extend_from_slice(&[0x41, 0x4b, 0xf3, 0x89]);
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(token_in.as_slice());
    out.extend_from_slice(&word);
    word = [0u8; 32];
    word[12..32].copy_from_slice(token_out.as_slice());
    out.extend_from_slice(&word);
    out.extend_from_slice(&U256::from(3_000u64).to_be_bytes::<32>());
    word = [0u8; 32];
    word[12..32].copy_from_slice(recipient.as_slice());
    out.extend_from_slice(&word);
    out.extend_from_slice(&U256::from(deadline).to_be_bytes::<32>());
    out.extend_from_slice(&amount_in.to_be_bytes::<32>());
    out.extend_from_slice(&amount_out_min.to_be_bytes::<32>());
    out.extend_from_slice(&U256::ZERO.to_be_bytes::<32>());
    AlloyBytes::from(out)
}

fn address_to_storage_word(addr: Address) -> U256 {
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(addr.as_slice());
    U256::from_be_bytes(word)
}

fn safe_modules_mapping_slot(cursor: Address) -> U256 {
    let mut preimage = [0u8; 64];
    preimage[12..32].copy_from_slice(cursor.as_slice());
    preimage[63] = 1u8; // Gnosis Safe ModuleManager `modules` mapping slot = 1
    U256::from_be_bytes(keccak256(preimage).0)
}

fn safe_guard_storage_slot() -> U256 {
    U256::from_be_bytes(keccak256(b"guard_manager.guard.address").0)
}

/// Seeds Gnosis Safe deployed code, `ModuleManager.modules` slot-1 sentinel linked list, and
/// `guard_manager.guard.address` storage slot into `snap` (`C2-08`).
fn seed_safe_live_state(
    snap: &mut OfflineWitnessSnapshot,
    safe_addr: Address,
    safe_code: &[u8],
    modules: &[Address],
    tx_guard: Address,
) {
    let _ = snap.insert_contract(safe_addr, safe_code, U256::ZERO, 1);
    snap.insert_storage(
        safe_addr,
        safe_guard_storage_slot(),
        address_to_storage_word(tx_guard),
    );
    let mut cursor = SAFE_SENTINEL_MODULES;
    for &module in modules {
        snap.insert_storage(
            safe_addr,
            safe_modules_mapping_slot(cursor),
            address_to_storage_word(module),
        );
        cursor = module;
    }
    snap.insert_storage(
        safe_addr,
        safe_modules_mapping_slot(cursor),
        address_to_storage_word(SAFE_SENTINEL_MODULES),
    );
}

fn make_witness_db(sender: Address, target: Address, target_code: &[u8]) -> OfflineWitnessDb {
    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(
        sender,
        U256::from(10_000_000_000_000_000_000_u128), // 10 ETH
        0,
    );
    snap.insert_contract(target, target_code, U256::ZERO, 1);
    OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup)
}

fn make_pinned_witness_db(
    pin: OverlayPin,
    sender: Address,
    target: Address,
    target_code: &[u8],
) -> PinnedReplayDb<OfflineWitnessDb> {
    PinnedReplayDb::new(pin, make_witness_db(sender, target, target_code))
}

fn sign_test_threat_tx(
    exec_signer: &ExecutionSigner,
    chain: Chain,
    nonce: u64,
    to: Address,
    data: AlloyBytes,
    gas_limit: u64,
) -> (Bytes, B256) {
    let tx = TxEip1559 {
        chain_id: chain.chain_id().0,
        nonce,
        gas_limit,
        max_fee_per_gas: 10_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(to),
        value: U256::ZERO,
        input: data,
        ..TxEip1559::default()
    };
    let signed = sign_eoa_tx_to_raw_rlp(exec_signer, &tx).expect("sign test threat tx");
    let raw = Bytes::copy_from_slice(&signed.raw_eip2718);
    let hash = signed.tx_hash;
    (raw, hash)
}

fn make_eoa_native_bounds(chain: Chain, holder: Address, deadline: u64) -> Vec<StepBound> {
    vec![
        StepBound {
            bound: BoundKind::MinReceived {
                asset: AssetId::erc20(chain, TOKEN_OUT_ADDR),
                amount: U256::from(1_000_000_u64),
                class: YieldClass::Market,
            },
            mode: EnforcementMode::NativeArg {
                call: 0,
                path: ArgPath::new("params.amountOutMinimum").expect("valid path"),
            },
        },
        StepBound {
            bound: BoundKind::Recipient { address: holder },
            mode: EnforcementMode::NativeArg {
                call: 0,
                path: ArgPath::new("params.recipient").expect("valid path"),
            },
        },
        StepBound {
            bound: BoundKind::Deadline { unix: deadline },
            mode: EnforcementMode::NativeArg {
                call: 0,
                path: ArgPath::new("params.deadline").expect("valid path"),
            },
        },
    ]
}

fn recompute_plan_commitments(plan: &mut RegisteredExitPlan) {
    plan.outer_executable.id =
        compute_sealed_executable_id(&plan.outer_executable, &plan.plan_block);
    let step_idx = usize::from(plan.outer_executable.step);
    plan.approval.executables[step_idx].id = plan.outer_executable.id;
    plan.approval.executables[step_idx].gas_ceiling = plan.outer_executable.gas_ceiling;
    plan.approval.digest = compute_plan_approval_digest(&plan.approval);
    plan.base_simulation_certificate.execution_id = plan.outer_executable.id.0;
    plan.base_simulation_certificate.approval_digest = plan.approval.digest.0;
    plan.exit_plan_digest = compute_registered_exit_plan_digest(plan);
}

fn make_registered_plan(
    chain: Chain,
    now_unix_secs: u64,
    holder: Address,
    sender: Address,
    target: Address,
    bounds: Vec<StepBound>,
    custody_artifact: CustodyExitArtifact,
) -> RegisteredExitPlan {
    let deadline = now_unix_secs.saturating_add(600);
    let intent_id = IntentId(B256::repeat_byte(0xD1));
    let plan_block = BlockRef {
        chain,
        number: 25_000_050,
        hash: B256::repeat_byte(0xA0),
        parent_hash: B256::repeat_byte(0x90),
        state_root: B256::repeat_byte(0xB0),
        timestamp: now_unix_secs.saturating_sub(20),
    };
    let outer_data = match &custody_artifact {
        CustodyExitArtifact::Unsigned | CustodyExitArtifact::EoaNativeArg => {
            encode_exact_input_single_calldata(
                TOKEN_ADDR,
                TOKEN_OUT_ADDR,
                holder,
                deadline,
                U256::from(2_000_000_u64),
                U256::from(1_000_000_u64),
            )
        }
        CustodyExitArtifact::MakinaLeaf(artifact) => {
            encode_makina_caliber_calldata(artifact).expect("encode makina caliber calldata")
        }
        CustodyExitArtifact::SafePreSigned(artifact) => {
            encode_safe_exec_transaction_calldata(artifact)
                .expect("encode safe execTransaction calldata")
        }
        CustodyExitArtifact::SafePinnedModule(artifact) => {
            encode_safe_module_exit_calldata(artifact)
        }
    };
    let outer_executable = SealedExecutable {
        id: ExecutableId(B256::ZERO),
        step: 0,
        chain,
        envelope: Envelope::Eoa(EoaTx {
            from: sender,
            nonce: 0,
            to: target,
            value: U256::ZERO,
            data: outer_data,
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
            id: ExecutableId(B256::ZERO),
            gas_ceiling: 200_000,
        }],
        fee_ceilings: BTreeMap::from([(
            chain,
            FeeCeiling {
                max_fee_per_gas: 50_000_000_000,
                max_priority_fee_per_gas: 10_000_000_000,
            },
        )]),
        cancel_fee_ceilings: BTreeMap::from([(
            chain,
            FeeCeiling {
                max_fee_per_gas: 100_000_000_000,
                max_priority_fee_per_gas: 20_000_000_000,
            },
        )]),
        expires_at_unix: deadline,
        digest: RunId(B256::ZERO),
    };
    let base_simulation_certificate = SimulationCertificate {
        execution_id: B256::ZERO,
        approval_digest: B256::ZERO,
        block_ref: plan_block,
        mandate_hash: B256::repeat_byte(0x3A),
        expires_at_unix_secs: deadline,
        simulation_outcome_digest: B256::repeat_byte(0x55),
    };
    let mut plan = RegisteredExitPlan {
        policy_id: POLICY_ID,
        exit_plan_digest: B256::ZERO,
        holder,
        chain,
        plan_block,
        outer_executable,
        approval,
        base_simulation_certificate,
        custody_artifact,
        default_gas_limit: 100_000,
        default_max_fee_per_gas: 10_000_000_000,
        default_max_priority_fee_per_gas: 2_000_000_000,
        hot_exit_commitment: None,
    };
    recompute_plan_commitments(&mut plan);
    plan
}

fn test_daemon_config(chain: Chain) -> GuardianDaemonConfig {
    let base_l1_fee_override =
        matches!(chain, Chain::Base | Chain::Optimism).then(|| BaseL1FeeConfig::zero(25_000_100));
    GuardianDaemonConfig {
        base_l1_fee_override,
        ..GuardianDaemonConfig::default()
    }
}

async fn send_trigger_over_uds(
    socket_path: &std::path::Path,
    intent: &ProtectionTriggerIntent,
) -> ProtectionIntentAck {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .expect("connect to guardian uds");
    write_hpmx_rkyv(
        &mut stream,
        GUARDIAN_LANE_TRIGGER_INTENT,
        HPMX_FLAG_REQUEST,
        intent,
        MAX_GUARDIAN_FRAME_BYTES,
    )
    .await
    .expect("write trigger intent frame");
    let reply = read_hpmx_frame(&mut stream, MAX_GUARDIAN_FRAME_BYTES)
        .await
        .expect("read guardian ack frame");
    assert_eq!(
        reply.header.lane_id, GUARDIAN_LANE_INTENT_ACK,
        "guardian trigger reply must arrive on GUARDIAN_LANE_INTENT_ACK"
    );
    reply
        .deserialize_payload::<ProtectionIntentAck>()
        .expect("decode guardian ack")
}

async fn send_cancel_over_uds(
    socket_path: &std::path::Path,
    cancel: &ProtectionIntentCancel,
) -> ProtectionIntentAck {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .expect("connect to guardian uds");
    write_hpmx_rkyv(
        &mut stream,
        GUARDIAN_LANE_INTENT_CANCEL,
        HPMX_FLAG_REQUEST,
        cancel,
        MAX_GUARDIAN_FRAME_BYTES,
    )
    .await
    .expect("write cancel intent frame");
    let reply = read_hpmx_frame(&mut stream, MAX_GUARDIAN_FRAME_BYTES)
        .await
        .expect("read guardian cancel ack");
    assert_eq!(
        reply.header.lane_id, GUARDIAN_LANE_INTENT_ACK,
        "guardian trigger reply must arrive on GUARDIAN_LANE_INTENT_ACK"
    );
    reply
        .deserialize_payload::<ProtectionIntentAck>()
        .expect("decode guardian cancel ack")
}

fn build_synthetic_registry_with_safe_module(
    chain: Chain,
    module_addr: Address,
    proxy_codehash: B256,
    impl_addr: Address,
    impl_codehash: B256,
) -> ContractRegistry {
    use sha2::{Digest as _, Sha256};

    let abi_json = "[]".to_owned();
    let abi_sha = hex::encode(Sha256::digest(abi_json.as_bytes()));
    let manifest_json = serde_json::to_string(&json!({
        "schema_version": "1.0.0",
        "hash_algorithm": "sha256",
        "codehash_algorithm": "keccak256",
        "verification_policy": "fail_closed",
        "verified_blocks": {
            chain.chain_id().0.to_string(): 25_000_000
        },
        "standards": [],
        "contracts": [
            {
                "id": "safe_sentinel_exit_module_test",
                "protocol": "hpm-safe-sentinel",
                "version": "1.0.0",
                "tier": 1,
                "archetype": "ExecutionBatcher",
                "chain_id": chain.chain_id().0,
                "chain_name": "base",
                "address": module_addr.to_checksum(None),
                "abi_path": "abis/test/SafeSentinelExitModule.json",
                "abi_sha256": abi_sha,
                "abi_entries": 0,
                "abi_source": "synthetic-test:exact_match",
                "codehash": format!("{proxy_codehash:#x}"),
                "proxy_kind": "Eip1967",
                "implementation": impl_addr.to_checksum(None),
                "implementation_codehash": format!("{impl_codehash:#x}"),
                "verified_at_block": 25_000_000,
                "verified_rpc": "local-witness",
                "source_repo": "hpm/test"
            }
        ]
    }))
    .expect("serialize synthetic manifest");
    let abis = BTreeMap::from([("abis/test/SafeSentinelExitModule.json".to_owned(), abi_json)]);
    ContractRegistry::from_in_memory(&manifest_json, &abis).expect("load synthetic registry")
}

// ============================================================================
// 1. Live UDS 0600 + SO_PEERCRED + HMAC + TTL + Durable Anti-Replay Restart
// ============================================================================

#[tokio::test]
async fn uds_0600_peercred_hmac_tamper_ttl_and_replay_across_redb_restart() {
    let dir = TempDir::new().expect("tempdir");

    // Verify GuardianHmacKey file permission checks (0600 passes, 0644 fails, symlink fails).
    let key_path = dir.path().join("hmac.key");
    fs::write(&key_path, hex::encode(TEST_HMAC_KEY)).expect("write hmac key");
    #[cfg(unix)]
    {
        fs::set_permissions(&key_path, Permissions::from_mode(0o644)).expect("chmod 0644");
        let perm_err = GuardianHmacKey::from_secret_file(&key_path).unwrap_err();
        assert_eq!(perm_err.diag_code(), DiagCode::E9130);

        fs::set_permissions(&key_path, Permissions::from_mode(0o600)).expect("chmod 0600");
        let loaded = GuardianHmacKey::from_secret_file(&key_path).expect("0600 hmac key loads");
        assert_eq!(format!("{loaded:?}"), "GuardianHmacKey(<REDACTED>)");
        assert_eq!(format!("{loaded}"), "<REDACTED>");
        assert_eq!(loaded.as_bytes(), &TEST_HMAC_KEY);

        let link_path = dir.path().join("hmac-symlink.key");
        symlink(&key_path, &link_path).expect("create symlink");
        let sym_err = GuardianHmacKey::from_secret_file(&link_path).unwrap_err();
        assert_eq!(sym_err.diag_code(), DiagCode::E9130);
    }

    // Verify unauthorized SO_PEERCRED UID rejection (E9130).
    let bad_uid_sock = dir.path().join("peercred-reject.sock");
    let deny_listener = SecureUdsListener::bind(
        &bad_uid_sock,
        PeerUidAllowlist::from_uids(vec![u32::MAX - 1]),
    )
    .expect("bind deny listener");
    #[cfg(unix)]
    {
        let mode = fs::symlink_metadata(&bad_uid_sock)
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "guardian UDS must enforce 0600 permissions");
    }
    let accept_task = tokio::spawn(async move { deny_listener.accept_verified().await });
    let _client = UnixStream::connect(&bad_uid_sock)
        .await
        .expect("connect to trigger SO_PEERCRED check");
    let peer_err = accept_task
        .await
        .expect("join accept")
        .expect_err("unauthorized UID must be rejected");
    assert!(matches!(peer_err, ExExCoreError::PeerUnauthorized { .. }));
    assert_eq!(peer_err.diag_code(), DiagCode::E9130);

    // Boot live loopback UDS guardian daemon (Tier 0) backed by durable redb.
    let db_path = dir.path().join("guardian-journal.redb");
    let sock_path = dir.path().join("sentinel-exec.sock");
    let holder = LocalPrivateKeySigner::random_ephemeral()
        .expect("holder key")
        .address();
    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(BASE_NOW)));

    let listener = SecureUdsListener::bind(
        &sock_path,
        PeerUidAllowlist::same_effective_uid().expect("same euid"),
    )
    .expect("bind guardian socket");

    let plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::Base, holder, BASE_NOW + 600),
        CustodyExitArtifact::Unsigned,
    );
    let plan_digest = plan.exit_plan_digest;

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        GuardianHmacKey::from_secret_file(&key_path).expect("load hmac key"),
        ExecutionJournal::open(&db_path).expect("open journal"),
        GuardianCustodyPolicy::UnsignedOnly { output_dir: None },
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("broadcaster"),
    )
    .expect("create daemon")
    .with_clock(clock.clone());
    daemon
        .register_exit_plan(plan.clone())
        .expect("register plan");

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(async move {
        daemon
            .run_until_shutdown(&listener, &mut shutdown_rx)
            .await
            .expect("daemon run clean");
        daemon
    });

    // (a) HMAC tamper rejected (E9130) without advancing sequence.
    let mut tampered = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        1_000_000_000_000_000,
        plan_digest,
    );
    tampered.ipc_auth_hmac[0] ^= 0xFF;
    let ack_tamper = send_trigger_over_uds(&sock_path, &tampered).await;
    assert_eq!(ack_tamper.status, GuardianIntentStatus::RejectedAuth);
    assert_eq!(ack_tamper.diag_code, Some(9130));

    // (b) Expired TTL (< now) rejected (E9130).
    let expired = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW - 1,
        1_000_000_000_000_000,
        plan_digest,
    );
    let ack_exp = send_trigger_over_uds(&sock_path, &expired).await;
    assert_eq!(ack_exp.status, GuardianIntentStatus::RejectedExpired);
    assert_eq!(ack_exp.diag_code, Some(9130));

    // (c) Oversized TTL (> now + 12s) rejected (E9130).
    let oversized_ttl = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + MAX_GUARDIAN_INTENT_TTL_SECS + 1,
        1_000_000_000_000_000,
        plan_digest,
    );
    let ack_ttl = send_trigger_over_uds(&sock_path, &oversized_ttl).await;
    assert_eq!(ack_ttl.status, GuardianIntentStatus::RejectedExpired);
    assert_eq!(ack_ttl.diag_code, Some(9130));

    // (d) Valid seq=1 accepted cleanly.
    let valid_seq1 = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + MAX_GUARDIAN_INTENT_TTL_SECS,
        1_000_000_000_000_000,
        plan_digest,
    );
    let ack_ok = send_trigger_over_uds(&sock_path, &valid_seq1).await;
    assert_eq!(ack_ok.status, GuardianIntentStatus::Accepted);
    assert_eq!(ack_ok.diag_code, None);

    // (e) In-memory replay of seq=1 rejected (E9130).
    let ack_replay = send_trigger_over_uds(&sock_path, &valid_seq1).await;
    assert_eq!(ack_replay.status, GuardianIntentStatus::RejectedReplay);
    assert_eq!(ack_replay.diag_code, Some(9130));

    // Shut down daemon completely & drop redb handle (simulating process restart!).
    let _ = shutdown_tx.send(true);
    let stopped = server.await.expect("join first daemon");
    assert_eq!(stopped.last_accepted_seq(), Some(1));
    drop(stopped);

    // (f) Restart a fresh daemon on the SAME redb file -> replay of seq=1 STILL rejected!
    let listener2 = SecureUdsListener::bind(
        &sock_path,
        PeerUidAllowlist::same_effective_uid().expect("same euid"),
    )
    .expect("rebind guardian socket");
    let mut daemon2 = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("reopen journal"),
        GuardianCustodyPolicy::UnsignedOnly { output_dir: None },
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("broadcaster"),
    )
    .expect("restart daemon")
    .with_clock(clock);
    assert_eq!(
        daemon2.last_accepted_seq(),
        Some(1),
        "restarted guardian must load persisted last_accepted_seq from redb"
    );
    daemon2.register_exit_plan(plan).expect("register plan");

    let (restart_stop_tx, mut restart_stop_rx) = watch::channel(false);
    let server2 = tokio::spawn(async move {
        daemon2
            .run_until_shutdown(&listener2, &mut restart_stop_rx)
            .await
            .expect("restarted daemon run clean");
    });

    let ack_post_restart_replay = send_trigger_over_uds(&sock_path, &valid_seq1).await;
    assert_eq!(
        ack_post_restart_replay.status,
        GuardianIntentStatus::RejectedReplay
    );
    assert_eq!(ack_post_restart_replay.diag_code, Some(9130));

    // seq=2 succeeds after restart.
    let valid_seq2 = make_trigger_intent_with_digest(
        2,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 8,
        1_000_000_000_000_000,
        plan_digest,
    );
    let ack_seq2 = send_trigger_over_uds(&sock_path, &valid_seq2).await;
    assert_eq!(ack_seq2.status, GuardianIntentStatus::Accepted);

    let _ = restart_stop_tx.send(true);
    server2.await.expect("join restarted daemon");
}

// ============================================================================
// 2. Tier 0 Unsigned Export & Independent Local evm2 Failure Gate
// ============================================================================

#[tokio::test]
async fn tier0_unsigned_export_and_independent_evm2_revert_rejection() {
    let dir = TempDir::new().expect("tempdir");
    let out_dir = dir.path().join("unsigned-exports");
    let holder = LocalPrivateKeySigner::random_ephemeral()
        .expect("holder key")
        .address();
    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(BASE_NOW)));

    // (a) Passing Tier 0 export with ZERO signer attached!
    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("t0-ok.redb")).expect("open journal"),
        GuardianCustodyPolicy::UnsignedOnly {
            output_dir: Some(out_dir.clone()),
        },
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("broadcaster"),
    )
    .expect("create tier0 daemon")
    .with_clock(clock.clone());
    let plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::Base, holder, BASE_NOW + 600),
        CustodyExitArtifact::Unsigned,
    );
    let plan_digest = plan.exit_plan_digest;
    let expected_exe = plan.outer_executable.clone();
    let expected_cert = plan.base_simulation_certificate.clone();
    daemon
        .register_exit_plan(plan.clone())
        .expect("register plan");

    let intent = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
        plan_digest,
    );
    let ack = daemon.handle_trigger_intent(&intent).await;
    assert_eq!(ack.status, GuardianIntentStatus::Accepted);
    let exported = daemon
        .last_unsigned_export()
        .expect("unsigned payload exported");
    let written = exported
        .written_path
        .as_ref()
        .expect("written json export path");
    assert!(written.exists());
    let disk_json = fs::read_to_string(written).expect("read exported json");
    let decoded: UnsignedProtectionPayload =
        serde_json::from_str(&disk_json).expect("decode UnsignedProtectionPayload");
    assert_eq!(decoded.executable, expected_exe);
    assert_eq!(decoded.simulation_certificate, expected_cert);
    assert!(decoded.gate_certificate.signed_tx_hash.is_none());

    // (b) Reverting contract in local pinned state fails closed in independent evm2 replay (E7001)!
    let mut rev_daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("t0-rev.redb")).expect("open journal"),
        GuardianCustodyPolicy::UnsignedOnly { output_dir: None },
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, REVERT_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("broadcaster"),
    )
    .expect("create reverting daemon")
    .with_clock(clock);
    rev_daemon
        .register_exit_plan(plan)
        .expect("register rev plan");
    let rev_ack = rev_daemon.handle_trigger_intent(&intent).await;
    assert_eq!(rev_ack.status, GuardianIntentStatus::RejectedGateFailed);
    assert_eq!(rev_ack.diag_code, Some(7001));
    assert!(rev_daemon.last_unsigned_export().is_none());
}

// ============================================================================
// 3. Tier 1 Makina Caliber Merkle Leaf + Paired Accounting + Encrypted Keystore
// ============================================================================

#[tokio::test]
async fn tier1_makina_caliber_leaf_and_paired_accounting_e2e() {
    let dir = TempDir::new().expect("tempdir");

    // Create encrypted Web3 V3 keystore & 0600 passphrase file (strictly keystore-only custody!).
    let ks_path = dir.path().join("guardian-tier1.keystore.json");
    let pass_path = dir.path().join("ks-pass.secret");
    fs::write(&pass_path, "super-secret-guardian-passphrase\n").expect("write pass file");
    #[cfg(unix)]
    fs::set_permissions(&pass_path, Permissions::from_mode(0o600)).expect("chmod pass file");
    let submitter_addr = write_encrypted_keystore(
        &ks_path,
        &SecretPassphrase::from_string("super-secret-guardian-passphrase".to_owned()),
    )
    .expect("write encrypted keystore");
    let signer = ExecutionSigner::KeystoreFile(
        KeystoreSigner::new(
            ks_path,
            submitter_addr,
            KeystorePassphraseSource::SecretFile(pass_path),
        )
        .expect("build keystore signer"),
    );

    // Construct real 2-leaf MakinaCoreV2 Merkle tree: primary ManagePosition + paired AccountForPosition.
    let position_id = U256::from(42_u64);
    let group_id = U256::from(7_u64);
    let primary_cmds = vec![B256::repeat_byte(0xA1)];
    let primary_state = vec![Bytes::from_static(&[0x01; 32])];
    let primary_bitmap: u128 = 1u128 << 127;

    let acct_cmds = vec![B256::repeat_byte(0xB2)];
    let acct_state = vec![Bytes::from_static(&[0x02; 32])];
    let acct_bitmap: u128 = 1u128 << 127;

    let primary_leaf = compute_guardian_caliber_v2_leaf(
        position_id,
        MakinaPositionSide::Asset,
        group_id,
        MakinaCaliberEntrypoint::ManagePosition {
            paired_accounting: None,
        }
        .instruction_type(),
        &[TOKEN_ADDR],
        &[TOKEN_ADDR],
        &primary_cmds,
        &primary_state,
        primary_bitmap,
    )
    .expect("primary leaf");
    let acct_leaf = compute_guardian_caliber_v2_leaf(
        position_id,
        MakinaPositionSide::Asset,
        group_id,
        MakinaCaliberEntrypoint::AccountForPosition.instruction_type(),
        &[TOKEN_ADDR],
        &[TOKEN_ADDR],
        &acct_cmds,
        &acct_state,
        acct_bitmap,
    )
    .expect("accounting leaf");
    let merkle_root = hash_sorted_pair(primary_leaf, acct_leaf);

    let makina_cfg = MakinaLeafGuardConfig {
        caliber_address: CALIBER_ADDR,
        active_merkle_root: merkle_root,
        dialect: MakinaDialect::MakinaCoreV2,
        expected_holder: CALIBER_ADDR,
        require_paired_accounting: true,
        allowed_position_ids: BTreeSet::from([position_id]),
    };

    let artifact = MakinaCaliberLeafArtifact {
        dialect: MakinaDialect::MakinaCoreV2,
        caliber_address: CALIBER_ADDR,
        commands: primary_cmds.clone(),
        state: primary_state.clone(),
        checked_bitmap: primary_bitmap,
        merkle_proof: vec![acct_leaf],
        dispatch: Some(MakinaCaliberDispatch {
            position_id,
            is_debt: false,
            group_id,
            affected_tokens: vec![TOKEN_ADDR],
            position_tokens: vec![TOKEN_ADDR],
            entrypoint: MakinaCaliberEntrypoint::ManagePosition {
                paired_accounting: Some(Box::new(MakinaAccountingDispatch {
                    group_id,
                    affected_tokens: vec![TOKEN_ADDR],
                    position_tokens: vec![TOKEN_ADDR],
                    commands: acct_cmds,
                    state: acct_state,
                    state_bitmap: acct_bitmap,
                    merkle_proof: vec![primary_leaf],
                })),
            },
        }),
    };

    // Negative checks: bad Merkle proof & missing paired accounting fail closed with E5015.
    let plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        CALIBER_ADDR,
        submitter_addr,
        CALIBER_ADDR,
        Vec::new(),
        CustodyExitArtifact::MakinaLeaf(artifact.clone()),
    );
    let mut bad_proof = artifact.clone();
    bad_proof.merkle_proof = vec![B256::repeat_byte(0xFF)];
    assert_eq!(
        verify_makina_caliber_leaf(&makina_cfg, &bad_proof, &plan.outer_executable)
            .unwrap_err()
            .diag_code(),
        DiagCode::E5015
    );
    let mut missing_acct = artifact;
    if let Some(d) = missing_acct.dispatch.as_mut() {
        d.entrypoint = MakinaCaliberEntrypoint::ManagePosition {
            paired_accounting: None,
        };
    }
    assert_eq!(
        verify_makina_caliber_leaf(&makina_cfg, &missing_acct, &plan.outer_executable)
            .unwrap_err()
            .diag_code(),
        DiagCode::E5015
    );

    // MediciV1 leaf sanity verification.
    let medici_leaf =
        compute_guardian_medici_v1_leaf(&primary_cmds, &primary_state, primary_bitmap)
            .expect("medici leaf");
    let medici_cfg = MakinaLeafGuardConfig {
        caliber_address: CALIBER_ADDR,
        active_merkle_root: medici_leaf,
        dialect: MakinaDialect::MediciV1,
        expected_holder: CALIBER_ADDR,
        require_paired_accounting: false,
        allowed_position_ids: BTreeSet::new(),
    };
    let medici_art = MakinaCaliberLeafArtifact {
        dialect: MakinaDialect::MediciV1,
        caliber_address: CALIBER_ADDR,
        commands: primary_cmds,
        state: primary_state,
        checked_bitmap: primary_bitmap,
        merkle_proof: Vec::new(),
        dispatch: None,
    };
    let medici_plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        CALIBER_ADDR,
        submitter_addr,
        CALIBER_ADDR,
        Vec::new(),
        CustodyExitArtifact::MakinaLeaf(medici_art.clone()),
    );
    assert_eq!(
        verify_makina_caliber_leaf(&medici_cfg, &medici_art, &medici_plan.outer_executable)
            .expect("valid medici leaf"),
        medici_leaf
    );

    // Full live UDS E2E Tier 1 execution through encrypted keystore + mock L2 RPC!
    let mock_rpc_state = Arc::new(MockHttpState::default());
    let rpc_url = spawn_mock_jsonrpc_server(Arc::clone(&mock_rpc_state)).await;
    let broadcaster = GuardianBroadcaster::new(GuardianBroadcasterConfig {
        sequencer_rpcs: BTreeMap::from([(Chain::Base, rpc_url)]),
        ..GuardianBroadcasterConfig::default()
    })
    .expect("broadcaster");

    let db_path = dir.path().join("tier1.redb");
    let sock_path = dir.path().join("tier1.sock");
    let listener = SecureUdsListener::bind(
        &sock_path,
        PeerUidAllowlist::same_effective_uid().expect("same euid"),
    )
    .expect("bind tier1 sock");

    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("open journal"),
        GuardianCustodyPolicy::MakinaCaliberLeaf(makina_cfg),
        make_pinned_witness_db(pin, submitter_addr, CALIBER_ADDR, STOP_RUNTIME_CODE),
        broadcaster,
    )
    .expect("create tier1 daemon")
    .with_signer(signer)
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        BASE_NOW,
    ))));
    let exe_id = plan.outer_executable.id;
    let plan_digest = plan.exit_plan_digest;
    daemon
        .register_exit_plan(plan)
        .expect("register tier1 plan");

    let (tx, mut rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        daemon
            .run_until_shutdown(&listener, &mut rx)
            .await
            .expect("tier1 daemon clean");
    });

    let intent = make_trigger_intent_with_digest(
        1,
        pin,
        CALIBER_ADDR,
        GuardianCustodyTier::Tier1MakinaLeaf,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
        plan_digest,
    );
    let ack = send_trigger_over_uds(&sock_path, &intent).await;
    assert_eq!(ack.status, GuardianIntentStatus::Submitted, "{ack:?}");
    let submitted_hash = ack.tx_hash.expect("tx hash").to_b256();

    let _ = tx.send(true);
    srv.await.expect("join tier1 daemon");

    let journal = ExecutionJournal::open(&db_path).expect("reopen tier1 journal");
    let (row_id, row_idx) = executable_row(exe_id);
    let entry = journal
        .load_entry(row_id, row_idx)
        .expect("load entry")
        .expect("journal entry exists");
    assert_eq!(
        entry.state,
        TxJournalState::Broadcasted {
            tx_hash: submitted_hash
        }
    );
}

// ============================================================================
// 4. Tier 2 Safe Path A Pre-Signed EIP-712 SafeTx (Zero Modules, E7106 Intact)
// ============================================================================

#[tokio::test]
async fn tier2_safe_presigned_path_a_passes_and_rejects_modules_or_forged_sigs() {
    let dir = TempDir::new().expect("tempdir");
    let submitter = LocalPrivateKeySigner::random_ephemeral().expect("submitter key");
    let mut owner_a = LocalPrivateKeySigner::random_ephemeral().expect("owner a");
    let mut owner_b = LocalPrivateKeySigner::random_ephemeral().expect("owner b");
    if owner_a.address() > owner_b.address() {
        core::mem::swap(&mut owner_a, &mut owner_b);
    }

    let safe_pin = SafePin {
        address: SAFE_ADDR,
        version: SafeVersion::V1_4_1,
        singleton: TARGET_EXIT_CONTRACT,
        singleton_codehash: B256::repeat_byte(0x51),
        proxy_codehash: B256::repeat_byte(0x52),
        owners: BTreeMap::from([
            (owner_a.address(), AccountCode::Empty),
            (owner_b.address(), AccountCode::Empty),
        ]),
        threshold: 2,
        tx_guard: Address::ZERO,
        modules: BTreeSet::new(),
        fallback_handler: Address::ZERO,
        nonce: U256::from(3_u64),
    };
    let deadline = BASE_NOW + 600;
    let inner_calls = vec![
        MultiSendCall {
            to: HPM_POST_CONDITION_GUARD_V2_ADDRESS,
            value: U256::ZERO,
            data: AlloyBytes::copy_from_slice(&GUARD_V2_PRECONDITION_SELECTORS[6]),
        },
        MultiSendCall {
            to: TARGET_EXIT_CONTRACT,
            value: U256::ZERO,
            data: AlloyBytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd]),
        },
        MultiSendCall {
            to: HPM_POST_CONDITION_GUARD_V2_ADDRESS,
            value: U256::ZERO,
            data: AlloyBytes::copy_from_slice(&GUARD_V2_POSTCONDITION_SELECTORS[0]),
        },
    ];
    let safe_tx = SafeTx::Batch {
        multisend: TARGET_EXIT_CONTRACT,
        data: encode_safe_multisend_calldata(&inner_calls),
    };
    let safe_tx_hash = compute_safe_eip712_tx_hash(Chain::Base, &safe_pin, &safe_tx);

    let sig_a = ExecutionSigner::LocalPrivateKey(owner_a)
        .sign_prehash(&safe_tx_hash)
        .expect("sign owner a");
    let sig_b = ExecutionSigner::LocalPrivateKey(owner_b)
        .sign_prehash(&safe_tx_hash)
        .expect("sign owner b");
    let first_owner = sig_a
        .recover_address_from_prehash(&safe_tx_hash)
        .expect("recover a");
    let second_owner = sig_b
        .recover_address_from_prehash(&safe_tx_hash)
        .expect("recover b");

    let safe_bounds = vec![
        StepBound {
            bound: BoundKind::Recipient { address: SAFE_ADDR },
            mode: EnforcementMode::NativeArg {
                call: 1,
                path: ArgPath::new("recipient").expect("valid path"),
            },
        },
        StepBound {
            bound: BoundKind::Deadline { unix: deadline },
            mode: EnforcementMode::NativeArg {
                call: 2,
                path: ArgPath::new("deadline").expect("valid path"),
            },
        },
    ];

    let artifact = SafePreSignedArtifact {
        safe_executable: SafeExecutable {
            safe: safe_pin,
            submitter: submitter.address(),
            tx: safe_tx,
            safe_tx_hash,
            inner: inner_calls,
        },
        owner_signatures: vec![
            SafeOwnerSignature {
                owner: first_owner,
                signature: sig_a,
            },
            SafeOwnerSignature {
                owner: second_owner,
                signature: sig_b,
            },
        ],
        deadline,
        bounds: safe_bounds,
    };

    let mut snap_a = OfflineWitnessSnapshot::new();
    snap_a.insert_eoa(
        submitter.address(),
        U256::from(10_000_000_000_000_000_000_u128),
        0,
    );
    seed_safe_live_state(
        &mut snap_a,
        SAFE_ADDR,
        STOP_RUNTIME_CODE,
        &[],
        Address::ZERO,
    );
    let _ = snap_a.insert_contract(
        HPM_POST_CONDITION_GUARD_V2_ADDRESS,
        HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
        U256::ZERO,
        1,
    );
    let live_db_a = OfflineWitnessDb::new(snap_a, WitnessMissPolicy::AllowEmptyAccountLookup);

    let cfg = SafePreSignedConfig::new(SAFE_ADDR);
    let plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        SAFE_ADDR,
        submitter.address(),
        SAFE_ADDR,
        Vec::new(),
        CustodyExitArtifact::SafePreSigned(Box::new(artifact.clone())),
    );

    // Negative checks:
    // (i) Enabled Safe module rejected fail-closed with E7106!
    let mut with_module = artifact.clone();
    with_module.safe_executable.safe.modules.insert(MODULE_ADDR);
    assert_eq!(
        verify_safe_presigned_path_a(
            &cfg,
            Chain::Base,
            &live_db_a,
            &with_module,
            &plan.outer_executable,
            BASE_NOW
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );
    // (ii) Enabled Safe tx_guard rejected fail-closed with E7106!
    let mut with_guard = artifact.clone();
    with_guard.safe_executable.safe.tx_guard = MODULE_ADDR;
    assert_eq!(
        verify_safe_presigned_path_a(
            &cfg,
            Chain::Base,
            &live_db_a,
            &with_guard,
            &plan.outer_executable,
            BASE_NOW
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );
    // (iii) Insufficient owner signatures rejected with E8106!
    let mut one_sig = artifact.clone();
    one_sig.owner_signatures.truncate(1);
    let one_sig_plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        SAFE_ADDR,
        submitter.address(),
        SAFE_ADDR,
        Vec::new(),
        CustodyExitArtifact::SafePreSigned(Box::new(one_sig.clone())),
    );
    assert_eq!(
        verify_safe_presigned_path_a(
            &cfg,
            Chain::Base,
            &live_db_a,
            &one_sig,
            &one_sig_plan.outer_executable,
            BASE_NOW
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E8106
    );
    // (iv) Foreign recipient rejected with E7106!
    let mut foreign_rcpt = artifact;
    foreign_rcpt.bounds[0].bound = BoundKind::Recipient {
        address: submitter.address(),
    };
    assert_eq!(
        verify_safe_presigned_path_a(
            &cfg,
            Chain::Base,
            &live_db_a,
            &foreign_rcpt,
            &plan.outer_executable,
            BASE_NOW
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // Positive live E2E Path A submission!
    let mock_rpc_state = Arc::new(MockHttpState::default());
    let rpc_url = spawn_mock_jsonrpc_server(Arc::clone(&mock_rpc_state)).await;
    let broadcaster = GuardianBroadcaster::new(GuardianBroadcasterConfig {
        sequencer_rpcs: BTreeMap::from([(Chain::Base, rpc_url)]),
        ..GuardianBroadcasterConfig::default()
    })
    .expect("broadcaster");

    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let plan_digest = plan.exit_plan_digest;
    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("path-a.redb")).expect("open journal"),
        GuardianCustodyPolicy::SafePreSignedPathA(cfg),
        PinnedReplayDb::new(pin, live_db_a),
        broadcaster,
    )
    .expect("create path A daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(submitter))
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        BASE_NOW,
    ))));
    daemon
        .register_exit_plan(plan)
        .expect("register path A plan");

    let intent = make_trigger_intent_with_digest(
        1,
        pin,
        SAFE_ADDR,
        GuardianCustodyTier::Tier2SafePresigned,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
        plan_digest,
    );
    let ack = daemon.handle_trigger_intent(&intent).await;
    assert_eq!(ack.status, GuardianIntentStatus::Submitted, "{ack:?}");
}

// ============================================================================
// 5. Tier 2 Safe Path B Pinned Module — ALL 4 ADR-030 Invariants (PASS vs E7106)
// ============================================================================

#[tokio::test]
async fn tier2_safe_pinned_module_path_b_enforces_all_four_adr030_invariants() {
    let dir = TempDir::new().expect("tempdir");
    let submitter = LocalPrivateKeySigner::random_ephemeral().expect("submitter key");

    let proxy_codehash = keccak256(MODULE_PROXY_CODE);
    let impl_codehash = keccak256(MODULE_IMPL_CODE);
    let exit_selector: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

    let registry = build_synthetic_registry_with_safe_module(
        Chain::Base,
        MODULE_ADDR,
        proxy_codehash,
        MODULE_IMPL_ADDR,
        impl_codehash,
    );

    let build_live_db = |module_code: &[u8], impl_code: &[u8], guard_code: &[u8]| {
        let mut snap = OfflineWitnessSnapshot::new();
        snap.insert_eoa(
            submitter.address(),
            U256::from(10_000_000_000_000_000_000_u128),
            0,
        );
        seed_safe_live_state(
            &mut snap,
            SAFE_ADDR,
            STOP_RUNTIME_CODE,
            &[MODULE_ADDR],
            Address::ZERO,
        );
        snap.insert_contract(MODULE_ADDR, module_code, U256::ZERO, 1);
        // Seed EIP-1967 implementation slot pointing to MODULE_IMPL_ADDR.
        let mut slot_bytes = [0u8; 32];
        slot_bytes[12..32].copy_from_slice(MODULE_IMPL_ADDR.as_slice());
        snap.insert_storage(
            MODULE_ADDR,
            U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
            U256::from_be_bytes(slot_bytes),
        );
        snap.insert_contract(MODULE_IMPL_ADDR, impl_code, U256::ZERO, 1);
        snap.insert_contract(
            HPM_POST_CONDITION_GUARD_V2_ADDRESS,
            guard_code,
            U256::ZERO,
            1,
        );
        OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup)
    };

    let live_db = build_live_db(
        MODULE_PROXY_CODE,
        MODULE_IMPL_CODE,
        HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
    );

    let mut cfg = SafePinnedModuleConfig::disabled(SAFE_ADDR, MODULE_ADDR, proxy_codehash);
    assert!(
        !cfg.enabled,
        "Safe Path B carve-out MUST be disabled by default"
    );
    cfg.allowed_module_impl_codehash = Some(impl_codehash);
    cfg.allowed_targets_and_selectors
        .insert((TARGET_EXIT_CONTRACT, exit_selector));

    let valid_safe_pin = SafePin {
        address: SAFE_ADDR,
        version: SafeVersion::V1_4_1,
        singleton: TARGET_EXIT_CONTRACT,
        singleton_codehash: B256::repeat_byte(0x51),
        proxy_codehash: B256::repeat_byte(0x52),
        owners: BTreeMap::from([(submitter.address(), AccountCode::Empty)]),
        threshold: 1,
        tx_guard: Address::ZERO,
        modules: BTreeSet::from([MODULE_ADDR]),
        fallback_handler: Address::ZERO,
        nonce: U256::from(1_u64),
    };
    let valid_artifact = SafeModuleExitArtifact {
        safe: valid_safe_pin,
        module_address: MODULE_ADDR,
        inner_calls: vec![
            MultiSendCall {
                to: HPM_POST_CONDITION_GUARD_V2_ADDRESS,
                value: U256::ZERO,
                data: AlloyBytes::copy_from_slice(&GUARD_V2_PRECONDITION_SELECTORS[0]),
            },
            MultiSendCall {
                to: TARGET_EXIT_CONTRACT,
                value: U256::ZERO,
                data: AlloyBytes::copy_from_slice(&exit_selector),
            },
            MultiSendCall {
                to: HPM_POST_CONDITION_GUARD_V2_ADDRESS,
                value: U256::ZERO,
                data: AlloyBytes::copy_from_slice(&GUARD_V2_POSTCONDITION_SELECTORS[0]),
            },
        ],
        bounds: vec![StepBound {
            bound: BoundKind::Recipient { address: SAFE_ADDR },
            mode: EnforcementMode::NativeArg {
                call: 1,
                path: ArgPath::new("recipient").expect("valid path"),
            },
        }],
    };
    let plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        SAFE_ADDR,
        submitter.address(),
        MODULE_ADDR,
        Vec::new(),
        CustodyExitArtifact::SafePinnedModule(valid_artifact.clone()),
    );

    // Invariant (i): Disabled by default -> E7106!
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg,
            Chain::Base,
            &registry,
            &live_db,
            &valid_artifact,
            &plan.outer_executable
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // Explicitly opt in -> valid configuration PASSES!
    cfg.enabled = true;
    verify_safe_pinned_module_path_b(
        &cfg,
        Chain::Base,
        &registry,
        &live_db,
        &valid_artifact,
        &plan.outer_executable,
    )
    .expect("valid Path B configuration passes all 4 ADR-030 invariants");

    // Invariant (ii-a): Unpinned module (not in ContractRegistry) -> E7106!
    let empty_registry = ContractRegistry::from_in_memory(
        &serde_json::to_string(&json!({
            "schema_version": "1.0.0",
            "hash_algorithm": "sha256",
            "codehash_algorithm": "keccak256",
            "verification_policy": "fail_closed",
            "verified_blocks": { "8453": 25_000_000 },
            "standards": [],
            "contracts": []
        }))
        .expect("empty manifest"),
        &BTreeMap::new(),
    )
    .expect("load empty registry");
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg,
            Chain::Base,
            &empty_registry,
            &live_db,
            &valid_artifact,
            &plan.outer_executable
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // Invariant (ii-b): Live module runtime codehash drifted -> E7106!
    let drifted_module_db = build_live_db(
        STOP_RUNTIME_CODE,
        MODULE_IMPL_CODE,
        HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
    );
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg,
            Chain::Base,
            &registry,
            &drifted_module_db,
            &valid_artifact,
            &plan.outer_executable
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // Invariant (ii-c): Live proxy implementation codehash drifted -> E7106!
    let drifted_impl_db = build_live_db(
        MODULE_PROXY_CODE,
        STOP_RUNTIME_CODE,
        HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
    );
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg,
            Chain::Base,
            &registry,
            &drifted_impl_db,
            &valid_artifact,
            &plan.outer_executable
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // Invariant (ii-d): Drifted GuardV2 live bytecode -> E7106!
    let drifted_guard_db = build_live_db(MODULE_PROXY_CODE, MODULE_IMPL_CODE, STOP_RUNTIME_CODE);
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg,
            Chain::Base,
            &registry,
            &drifted_guard_db,
            &valid_artifact,
            &plan.outer_executable
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // Invariant (iii-a): Unallowlisted (target, selector) -> E7106!
    let mut bad_sel = valid_artifact.clone();
    bad_sel.inner_calls[1].data = AlloyBytes::from_static(&[0xfe, 0xed, 0xfa, 0xce]);
    let bad_sel_plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        SAFE_ADDR,
        submitter.address(),
        MODULE_ADDR,
        Vec::new(),
        CustodyExitArtifact::SafePinnedModule(bad_sel.clone()),
    );
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg,
            Chain::Base,
            &registry,
            &live_db,
            &bad_sel,
            &bad_sel_plan.outer_executable
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // Invariant (iii-b): Foreign recipient != safe -> E7106!
    let mut bad_rcpt = valid_artifact.clone();
    bad_rcpt.bounds[0].bound = BoundKind::Recipient {
        address: submitter.address(),
    };
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg,
            Chain::Base,
            &registry,
            &live_db,
            &bad_rcpt,
            &plan.outer_executable
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // Invariant (iii-c): Missing GuardV2 precondition call -> E7106!
    let mut no_precond = valid_artifact.clone();
    no_precond.inner_calls[0].to = TARGET_EXIT_CONTRACT;
    let no_precond_plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        SAFE_ADDR,
        submitter.address(),
        MODULE_ADDR,
        Vec::new(),
        CustodyExitArtifact::SafePinnedModule(no_precond.clone()),
    );
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg,
            Chain::Base,
            &registry,
            &live_db,
            &no_precond,
            &no_precond_plan.outer_executable
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // Invariant (iv-a): Extra unauthorized Safe module -> E7106!
    let mut extra_module = valid_artifact.clone();
    extra_module
        .safe
        .modules
        .insert(address!("0x9999999999999999999999999999999999999999"));
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg,
            Chain::Base,
            &registry,
            &live_db,
            &extra_module,
            &plan.outer_executable
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // Invariant (iv-b): Unpinned Safe tx_guard -> E7106!
    let mut unpinned_guard = valid_artifact;
    unpinned_guard.safe.tx_guard = address!("0x8888888888888888888888888888888888888888");
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg,
            Chain::Base,
            &registry,
            &live_db,
            &unpinned_guard,
            &plan.outer_executable
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // End-to-end live daemon Path B PASS!
    let mock_rpc_state = Arc::new(MockHttpState::default());
    let rpc_url = spawn_mock_jsonrpc_server(Arc::clone(&mock_rpc_state)).await;
    let broadcaster = GuardianBroadcaster::new(GuardianBroadcasterConfig {
        sequencer_rpcs: BTreeMap::from([(Chain::Base, rpc_url)]),
        ..GuardianBroadcasterConfig::default()
    })
    .expect("broadcaster");

    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let plan_digest = plan.exit_plan_digest;
    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("path-b.redb")).expect("open journal"),
        GuardianCustodyPolicy::SafePinnedModulePathB(cfg),
        PinnedReplayDb::new(pin, live_db),
        broadcaster,
    )
    .expect("create path B daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(submitter))
    .with_registry(registry)
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        BASE_NOW,
    ))));
    daemon
        .register_exit_plan(plan)
        .expect("register path B plan");

    let intent = make_trigger_intent_with_digest(
        1,
        pin,
        SAFE_ADDR,
        GuardianCustodyTier::Tier2SafeModule,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
        plan_digest,
    );
    let ack = daemon.handle_trigger_intent(&intent).await;
    assert_eq!(ack.status, GuardianIntentStatus::Submitted, "{ack:?}");
}

// ============================================================================
// 6. Tier 2 EOA NativeArg PASS vs Non-NativeArg E7100 Fail-Closed (+ E7107)
// ============================================================================

#[tokio::test]
async fn tier2_eoa_native_arg_pass_vs_e7100_fail_closed_and_eip7702_e7107() {
    let dir = TempDir::new().expect("tempdir");
    let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("holder key");
    let holder = holder_signer.address();
    let deadline = BASE_NOW + 600;

    let good_plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::Base, holder, deadline),
        CustodyExitArtifact::EoaNativeArg,
    );
    let good_digest = good_plan.exit_plan_digest;
    verify_eoa_native_arg_only(&good_plan.outer_executable, holder, BASE_NOW)
        .expect("valid NativeArg EOA exit passes");

    // Non-NativeArg exit (e.g. ERC-4626 redeem lacking minAssetsOut -> SimulationGateOnly) -> E7100!
    let mut non_native_exe = good_plan.outer_executable.clone();
    non_native_exe.bounds[0].mode =
        EnforcementMode::SimulationGateOnly(SimOnlyReason::ProtocolRateOnEoa);
    assert_eq!(
        verify_eoa_native_arg_only(&non_native_exe, holder, BASE_NOW)
            .unwrap_err()
            .diag_code(),
        DiagCode::E7100
    );

    // Vacuous zero MinReceived -> E7100!
    let mut zero_min_exe = good_plan.outer_executable.clone();
    zero_min_exe.bounds[0].bound = BoundKind::MinReceived {
        asset: AssetId::erc20(Chain::Base, TOKEN_OUT_ADDR),
        amount: U256::ZERO,
        class: YieldClass::Market,
    };
    assert_eq!(
        verify_eoa_native_arg_only(&zero_min_exe, holder, BASE_NOW)
            .unwrap_err()
            .diag_code(),
        DiagCode::E7100
    );

    // Foreign recipient -> E7100!
    let mut foreign_rcpt_exe = good_plan.outer_executable.clone();
    foreign_rcpt_exe.bounds[1].bound = BoundKind::Recipient { address: SAFE_ADDR };
    assert_eq!(
        verify_eoa_native_arg_only(&foreign_rcpt_exe, holder, BASE_NOW)
            .unwrap_err()
            .diag_code(),
        DiagCode::E7100
    );

    // Missing MinReceived altogether -> E7100!
    let mut no_min_exe = good_plan.outer_executable.clone();
    no_min_exe.bounds.remove(0);
    assert_eq!(
        verify_eoa_native_arg_only(&no_min_exe, holder, BASE_NOW)
            .unwrap_err()
            .diag_code(),
        DiagCode::E7100
    );

    // Full daemon rejection of non-NativeArg returns diag_code 7100.
    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let mut fail_daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("eoa-fail.redb")).expect("open journal"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("broadcaster"),
    )
    .expect("create fail daemon")
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        BASE_NOW,
    ))));
    let mut bad_plan = good_plan.clone();
    bad_plan.outer_executable = non_native_exe;
    recompute_plan_commitments(&mut bad_plan);
    let bad_digest = bad_plan.exit_plan_digest;
    fail_daemon
        .register_exit_plan(bad_plan)
        .expect("register bad plan");
    let bad_intent = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
        bad_digest,
    );
    let fail_ack = fail_daemon.handle_trigger_intent(&bad_intent).await;
    assert_eq!(fail_ack.status, GuardianIntentStatus::RejectedGateFailed);
    assert_eq!(fail_ack.diag_code, Some(7100));

    let intent = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
        good_digest,
    );

    // Unpinned EIP-7702 delegation designator on sender EOA fails closed with E7107!
    let mut snap_7702 = OfflineWitnessSnapshot::new();
    let eip7702_bytes = eip7702_designator_bytes(MODULE_ADDR);
    snap_7702.insert_contract(
        holder,
        &eip7702_bytes,
        U256::from(10_000_000_000_000_000_000_u128),
        0,
    );
    snap_7702.insert_contract(TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE, U256::ZERO, 1);
    let mut eip7702_daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("eoa-7702.redb")).expect("open journal"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        PinnedReplayDb::new(
            pin,
            OfflineWitnessDb::new(snap_7702, WitnessMissPolicy::AllowEmptyAccountLookup),
        ),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("broadcaster"),
    )
    .expect("create 7702 daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(
        LocalPrivateKeySigner::random_ephemeral().expect("signer"),
    ))
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        BASE_NOW,
    ))));
    eip7702_daemon
        .register_exit_plan(good_plan.clone())
        .expect("register good plan");
    let ack_7702 = eip7702_daemon.handle_trigger_intent(&intent).await;
    assert_eq!(ack_7702.status, GuardianIntentStatus::RejectedGateFailed);
    assert_eq!(ack_7702.diag_code, Some(7107));

    // Full live E2E EOA NativeArg PASS!
    let mock_rpc_state = Arc::new(MockHttpState::default());
    let rpc_url = spawn_mock_jsonrpc_server(Arc::clone(&mock_rpc_state)).await;
    let broadcaster = GuardianBroadcaster::new(GuardianBroadcasterConfig {
        sequencer_rpcs: BTreeMap::from([(Chain::Base, rpc_url)]),
        ..GuardianBroadcasterConfig::default()
    })
    .expect("broadcaster");
    let mut ok_daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("eoa-ok.redb")).expect("open journal"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        broadcaster,
    )
    .expect("create ok eoa daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        BASE_NOW,
    ))));
    ok_daemon
        .register_exit_plan(good_plan)
        .expect("register good plan");
    let ok_ack = ok_daemon.handle_trigger_intent(&intent).await;
    assert_eq!(ok_ack.status, GuardianIntentStatus::Submitted, "{ok_ack:?}");
}

// ============================================================================
// 7. Ethereum Mainnet PBS `eth_sendBundle` (`canRevert: false`) & Cancel UUID
// ============================================================================

#[tokio::test]
async fn ethereum_l1_pbs_builder_send_bundle_and_replacement_uuid_cancel() {
    let dir = TempDir::new().expect("tempdir");
    let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("holder key");
    let holder = holder_signer.address();

    let builder_state = Arc::new(MockHttpState::default());
    let builder_url = spawn_mock_jsonrpc_server(Arc::clone(&builder_state)).await;

    let broadcaster = GuardianBroadcaster::new(GuardianBroadcasterConfig {
        ethereum_builders: vec![builder_url],
        ethereum_bundle_method: L1BuilderMethod::EthSendBundle,
        ..GuardianBroadcasterConfig::default()
    })
    .expect("builder broadcaster");

    // Verify `mev_sendBundle` payload builder sets `canRevert: false` on every body entry too.
    // Sign a real EIP-1559 threat tx so `C2-10` sequential `[threat, exit]` replay executes cleanly!
    let threat_signer = ExecutionSigner::LocalPrivateKey(
        LocalPrivateKeySigner::random_ephemeral().expect("threat key"),
    );
    let (threat_raw, threat_hash) = sign_test_threat_tx(
        &threat_signer,
        Chain::EthereumMainnet,
        0,
        TARGET_EXIT_CONTRACT,
        AlloyBytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd]),
        100_000,
    );
    let uuid = [0x11u8; 16];
    let mev_body = GuardianBroadcaster::build_l1_bundle_rpc_body(
        L1BuilderMethod::MevSendBundle,
        &[threat_raw.as_ref(), &[0x02, 0xf8, 0xcc]],
        25_000_101,
        Some(uuid),
    );
    assert_eq!(mev_body["method"], "mev_sendBundle");
    assert_eq!(mev_body["params"][0]["body"][0]["canRevert"], false);
    assert_eq!(mev_body["params"][0]["body"][1]["canRevert"], false);
    assert_eq!(
        mev_body["params"][0]["replacementUuid"],
        "11111111-1111-1111-1111-111111111111"
    );

    let db_path = dir.path().join("eth-l1.redb");
    let sock_path = dir.path().join("eth-l1.sock");
    let listener = SecureUdsListener::bind(
        &sock_path,
        PeerUidAllowlist::same_effective_uid().expect("same euid"),
    )
    .expect("bind l1 sock");

    let pin = pin_for_chain(Chain::EthereumMainnet, MAINNET_NOW);
    let mut l1_snap = OfflineWitnessSnapshot::new();
    l1_snap.insert_eoa(holder, U256::from(10_000_000_000_000_000_000_u128), 0);
    l1_snap.insert_eoa(
        threat_signer.address(),
        U256::from(10_000_000_000_000_000_000_u128),
        0,
    );
    let _ = l1_snap.insert_contract(TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE, U256::ZERO, 1);
    let l1_db = PinnedReplayDb::new(
        pin,
        OfflineWitnessDb::new(l1_snap, WitnessMissPolicy::AllowEmptyAccountLookup),
    );

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::EthereumMainnet),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("open l1 journal"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        l1_db,
        broadcaster,
    )
    .expect("create l1 daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        MAINNET_NOW,
    ))));
    daemon
        .register_threat_tx_bytes(threat_hash, Bytes::clone(&threat_raw))
        .expect("register threat bytes");
    let plan = make_registered_plan(
        Chain::EthereumMainnet,
        MAINNET_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::EthereumMainnet, holder, MAINNET_NOW + 600),
        CustodyExitArtifact::EoaNativeArg,
    );
    let exe_id = plan.outer_executable.id;
    let plan_digest = plan.exit_plan_digest;
    daemon.register_exit_plan(plan).expect("register l1 plan");

    let (tx, mut rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        daemon
            .run_until_shutdown(&listener, &mut rx)
            .await
            .expect("l1 daemon clean");
    });

    let mut intent = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L1AtomicBackrun,
        MAINNET_NOW + 10,
        500_000_000_000_000,
        plan_digest,
    );
    intent.threat_tx_hash = Some(B256Bytes::from(threat_hash));
    intent.replacement_uuid = Some(uuid);
    sign_trigger_intent(&TEST_HMAC_KEY, &mut intent).expect("re-sign l1 intent");

    let ack = send_trigger_over_uds(&sock_path, &intent).await;
    assert_eq!(ack.status, GuardianIntentStatus::Submitted, "{ack:?}");

    // Send reorg cancellation over UDS (lane 1) -> must call `eth_cancelBundle` with UUID!
    let mut cancel = ProtectionIntentCancel {
        intent_seq: 2,
        chain_id: Chain::EthereumMainnet.chain_id().0,
        reorg_epoch: 2,
        orphaned_block_hash: B256Bytes::from(pin.canonical_block_hash),
        replacement_uuids: vec![uuid],
        expires_at_unix_secs: MAINNET_NOW + 8,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_intent_cancel(&TEST_HMAC_KEY, &mut cancel).expect("sign cancel");
    let cancel_ack = send_cancel_over_uds(&sock_path, &cancel).await;
    assert_eq!(cancel_ack.status, GuardianIntentStatus::Cancelled);

    let _ = tx.send(true);
    srv.await.expect("join l1 daemon");

    let captured = builder_state.requests.lock().await;
    assert_eq!(captured.len(), 2, "expected sendBundle + cancelBundle");

    // Validate `eth_sendBundle` invariants!
    let send_req = &captured[0];
    assert_eq!(send_req["method"], "eth_sendBundle");
    let send_param = &send_req["params"][0];
    assert_eq!(send_param["canRevert"], false);
    assert_eq!(send_param["revertingTxHashes"], json!([]));
    assert_eq!(send_param["droppingTxHashes"], json!([]));
    assert_eq!(
        send_param["replacementUuid"],
        "11111111-1111-1111-1111-111111111111"
    );
    assert_eq!(send_param["blockNumber"], format!("0x{:x}", 25_000_101u64));
    let txs = send_param["txs"].as_array().expect("txs array");
    assert_eq!(
        txs.len(),
        2,
        "atomic backrun must contain [T_threat, T_exit]"
    );
    assert_eq!(txs[0], format!("0x{}", hex::encode(&threat_raw)));

    // Validate `eth_cancelBundle` carries exact `replacementUuid`!
    let cancel_req = &captured[1];
    assert_eq!(cancel_req["method"], "eth_cancelBundle");
    assert_eq!(
        cancel_req["params"][0]["replacementUuid"],
        "11111111-1111-1111-1111-111111111111"
    );

    // Verify durable ExecutionJournal persistence.
    let journal = ExecutionJournal::open(&db_path).expect("reopen l1 journal");
    let (row_id, row_idx) = executable_row(exe_id);
    let entry = journal
        .load_entry(row_id, row_idx)
        .expect("load entry")
        .expect("entry persisted");
    assert!(matches!(entry.state, TxJournalState::Broadcasted { .. }));
}

// ============================================================================
// 8. L2 Sequencer Rails (Base, Optimism, Arbitrum PGA & FCFS) + Journal Durability
// ============================================================================

#[tokio::test]
async fn l2_base_optimism_arbitrum_pga_and_fcfs_broadcast_and_journal_durability() {
    let cases = [
        (
            Chain::Base,
            ArbitrumTipMode::PriorityGasAuction,
            150_000_000_000_000_u128, // c_bribe_max_wei = 1.5 gwei * 100k gas
            1_500_000_000_u128,       // expected priority fee capped by c_bribe_max_wei
        ),
        (
            Chain::Optimism,
            ArbitrumTipMode::PriorityGasAuction,
            120_000_000_000_000_u128, // 1.2 gwei * 100k gas
            1_200_000_000_u128,
        ),
        (
            Chain::ArbitrumOne,
            ArbitrumTipMode::PriorityGasAuction,
            180_000_000_000_000_u128, // 1.8 gwei * 100k gas
            1_800_000_000_u128,
        ),
        (
            Chain::ArbitrumOne,
            ArbitrumTipMode::FcfsZeroTip,
            180_000_000_000_000_u128,
            0_u128, // FCFS fallback enforces zero priority tip!
        ),
    ];

    for (idx, (chain, arb_mode, c_bribe_max_wei, expected_priority_fee)) in
        cases.into_iter().enumerate()
    {
        let dir = TempDir::new().expect("tempdir");
        let signer = LocalPrivateKeySigner::random_ephemeral().expect("signer");
        let holder = signer.address();

        let rpc_state = Arc::new(MockHttpState::default());
        let rpc_url = spawn_mock_jsonrpc_server(Arc::clone(&rpc_state)).await;
        let broadcaster = GuardianBroadcaster::new(GuardianBroadcasterConfig {
            sequencer_rpcs: BTreeMap::from([(chain, rpc_url)]),
            arbitrum_tip_mode: arb_mode,
            ..GuardianBroadcasterConfig::default()
        })
        .expect("l2 broadcaster");

        let db_path = dir.path().join(format!("l2-case-{idx}.redb"));
        let mut daemon_cfg = test_daemon_config(chain);
        if chain == Chain::ArbitrumOne {
            daemon_cfg.arbitrum_da_model = Some(RollupDaModel::ArbitrumNitro {
                l1_base_fee_estimate_wei: 9_000_000,
                per_l1_calldata_byte_wei: 144_000_000,
                l2_base_fee_wei: 1_000_000_000,
                brotli_level: 1,
                collects_tips: arb_mode == ArbitrumTipMode::PriorityGasAuction,
            });
        }
        let pin = pin_for_chain(chain, BASE_NOW);
        let mut daemon = GuardianDaemon::new(
            daemon_cfg,
            test_hmac_key(),
            ExecutionJournal::open(&db_path).expect("open l2 journal"),
            GuardianCustodyPolicy::EoaNativeArgOnly,
            make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
            broadcaster,
        )
        .expect("create l2 daemon")
        .with_signer(ExecutionSigner::LocalPrivateKey(signer))
        .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
            BASE_NOW,
        ))));
        let plan = make_registered_plan(
            chain,
            BASE_NOW,
            holder,
            holder,
            TARGET_EXIT_CONTRACT,
            make_eoa_native_bounds(chain, holder, BASE_NOW + 600),
            CustodyExitArtifact::EoaNativeArg,
        );
        let exe_id = plan.outer_executable.id;
        let plan_digest = plan.exit_plan_digest;
        daemon.register_exit_plan(plan).expect("register l2 plan");

        let intent = make_trigger_intent_with_digest(
            1,
            pin,
            holder,
            GuardianCustodyTier::Tier2EoaGuardian,
            BundleConditioningMode::L2SequencerPga,
            BASE_NOW + 10,
            c_bribe_max_wei,
            plan_digest,
        );
        let ack = daemon.handle_trigger_intent(&intent).await;
        assert_eq!(ack.status, GuardianIntentStatus::Submitted, "{ack:?}");
        let tx_hash = ack.tx_hash.expect("tx hash").to_b256();
        drop(daemon);

        // Inspect submitted raw EIP-2718 bytes at the mock sequencer RPC!
        let reqs = rpc_state.requests.lock().await;
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0]["method"], "eth_sendRawTransaction");
        let raw_hex = reqs[0]["params"][0].as_str().expect("raw tx hex");
        let raw_bytes = hex::decode(raw_hex.strip_prefix("0x").unwrap_or(raw_hex)).expect("hex");
        let (decoded_tx, recovered_sender, computed_hash) =
            decode_and_recover_eip1559_raw_rlp(&raw_bytes).expect("decode eip1559");
        assert_eq!(recovered_sender, holder);
        assert_eq!(computed_hash, tx_hash);
        assert_eq!(decoded_tx.chain_id, chain.chain_id().0);
        assert_eq!(decoded_tx.max_priority_fee_per_gas, expected_priority_fee);

        // Reopen ExecutionJournal and verify durable Broadcasted state + Active NonceLease!
        let reopened = ExecutionJournal::open(&db_path).expect("reopen l2 journal");
        let (row_id, row_idx) = executable_row(exe_id);
        let entry = reopened
            .load_entry(row_id, row_idx)
            .expect("load entry")
            .expect("entry present");
        assert_eq!(entry.state, TxJournalState::Broadcasted { tx_hash });
        let lease = reopened
            .load_nonce_lease(chain, holder, 0)
            .expect("load lease")
            .expect("lease present");
        assert_eq!(lease.status, LeaseStatus::Active);
    }
}

// ============================================================================
// 9. Compiled `hpm-guardian` Binary CLI Surface & INV-CLI-06 Key Isolation
// ============================================================================

#[test]
fn hpm_guardian_binary_exposes_keystore_flags_and_rejects_raw_key_flag() {
    let bin = env!("CARGO_BIN_EXE_hpm-guardian");
    let help = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run hpm-guardian --help");
    assert!(help.status.success(), "help must exit 0");
    let stdout = String::from_utf8_lossy(&help.stdout);
    for required_flag in [
        "--socket",
        "--journal-db",
        "--hmac-key-file",
        "--exit-plans",
        "--replay-rpc-url",
        "--erpc-config",
        "--keystore",
        "--passphrase-env",
        "--passphrase-file",
        "--rpc-url",
        "--builder-url",
        "--safe-module-allowlist",
        "--safe-module-allowlist-file",
        "--tier",
    ] {
        assert!(
            stdout.contains(required_flag),
            "hpm-guardian --help missing expected flag {required_flag}:\n{stdout}"
        );
    }

    // INV-CLI-06: raw private key flag MUST NOT exist and MUST be rejected by clap!
    let disallowed_flag = format!("--{}", ["private", "key"].join("-"));
    let rejected = Command::new(bin)
        .args([
            disallowed_flag.as_str(),
            "0x1111111111111111111111111111111111111111111111111111111111111111",
        ])
        .output()
        .expect("run hpm-guardian with disallowed flag");
    assert!(
        !rejected.status.success(),
        "hpm-guardian must reject raw key CLI flag"
    );
}

// ============================================================================
// 10. Astra Slice-2 Security Remediation Regression Suite (`C2-01..C2-23`)
// ============================================================================

struct ConfigurableMockRpc {
    fail_send: AtomicBool,
    fail_cancel: AtomicBool,
    stall_send_notify: Option<Arc<Notify>>,
    requests: AsyncMutex<Vec<Value>>,
}

impl ConfigurableMockRpc {
    fn healthy() -> Arc<Self> {
        Arc::new(Self {
            fail_send: AtomicBool::new(false),
            fail_cancel: AtomicBool::new(false),
            stall_send_notify: None,
            requests: AsyncMutex::new(Vec::new()),
        })
    }

    fn failing_send() -> Arc<Self> {
        Arc::new(Self {
            fail_send: AtomicBool::new(true),
            fail_cancel: AtomicBool::new(false),
            stall_send_notify: None,
            requests: AsyncMutex::new(Vec::new()),
        })
    }

    fn failing_cancel() -> Arc<Self> {
        Arc::new(Self {
            fail_send: AtomicBool::new(false),
            fail_cancel: AtomicBool::new(true),
            stall_send_notify: None,
            requests: AsyncMutex::new(Vec::new()),
        })
    }

    fn stalling_send() -> (Arc<Self>, Arc<Notify>) {
        let notify = Arc::new(Notify::new());
        let state = Arc::new(Self {
            fail_send: AtomicBool::new(false),
            fail_cancel: AtomicBool::new(false),
            stall_send_notify: Some(Arc::clone(&notify)),
            requests: AsyncMutex::new(Vec::new()),
        });
        (state, notify)
    }
}

async fn spawn_configurable_mock_rpc(state: Arc<ConfigurableMockRpc>) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind configurable mock rpc");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _peer)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut content_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    let Ok(n) = socket.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos.saturating_add(4));
                        let headers = String::from_utf8_lossy(&raw[..pos]);
                        for line in headers.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().ok();
                            }
                        }
                    }
                    if let (Some(h_end), Some(c_len)) = (header_end, content_len)
                        && raw.len() >= h_end.saturating_add(c_len)
                    {
                        break;
                    }
                }
                let body_bytes = header_end.map_or(&raw[..], |h_end| &raw[h_end..]);
                let parsed: Value =
                    serde_json::from_slice(body_bytes).unwrap_or_else(|_| json!({}));
                let method = parsed
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let id = parsed.get("id").cloned().unwrap_or_else(|| json!(1));
                st.requests.lock().await.push(parsed.clone());

                let is_send = matches!(
                    method.as_str(),
                    "eth_sendBundle" | "mev_sendBundle" | "eth_sendRawTransaction"
                );
                let is_cancel = method == "eth_cancelBundle";

                if is_send && let Some(notify) = st.stall_send_notify.as_ref() {
                    notify.notified().await;
                }

                if (is_send && st.fail_send.load(Ordering::SeqCst))
                    || (is_cancel && st.fail_cancel.load(Ordering::SeqCst))
                {
                    let err_body = serde_json::to_string(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": "injected failure" }
                    }))
                    .expect("serialize error");
                    let http_resp = format!(
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        err_body.len(),
                        err_body
                    );
                    let _ = socket.write_all(http_resp.as_bytes()).await;
                    let _ = socket.shutdown().await;
                    return;
                }

                let result_val = if method == "eth_sendRawTransaction" {
                    let tx_hex = parsed
                        .get("params")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_str)
                        .unwrap_or("0x");
                    let stripped = tx_hex.strip_prefix("0x").unwrap_or(tx_hex);
                    let bytes = hex::decode(stripped).unwrap_or_default();
                    let hash = keccak256(&bytes);
                    json!(format!("{hash:#x}"))
                } else if method == "eth_sendBundle" || method == "mev_sendBundle" {
                    json!({ "bundleHash": format!("{:#x}", B256::repeat_byte(0xBE)) })
                } else if method == "eth_cancelBundle" {
                    json!(true)
                } else {
                    json!(null)
                };

                let resp_body = serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result_val
                }))
                .expect("serialize ok response");
                let http_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = socket.write_all(http_resp.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Url::parse(&format!("http://{addr}/")).expect("valid configurable mock url")
}

/// `C2-01` & `C2-21`: Compiled `hpm-guardian` binary fails closed on missing `--exit-plans`,
/// missing replay RPC backend, tampered plan digest, or enabled Safe Path B with empty allowlist.
#[test]
fn c2_01_and_c2_21_binary_startup_fails_closed_on_missing_plans_rpc_tampered_plan_or_empty_allowlist()
 {
    let bin = env!("CARGO_BIN_EXE_hpm-guardian");
    let dir = TempDir::new().expect("tempdir");
    let key_path = dir.path().join("hmac.key");
    fs::write(&key_path, hex::encode(TEST_HMAC_KEY)).expect("write hmac key");
    #[cfg(unix)]
    fs::set_permissions(&key_path, Permissions::from_mode(0o600)).expect("chmod 0600");

    let sock_path = dir.path().join("guardian.sock");
    let db_path = dir.path().join("journal.redb");
    let holder = address!("0x1212121212121212121212121212121212121212");

    let valid_plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::Base, holder, BASE_NOW + 600),
        CustodyExitArtifact::Unsigned,
    );
    let valid_plans_path = dir.path().join("valid-plans.json");
    fs::write(
        &valid_plans_path,
        serde_json::to_string_pretty(&vec![valid_plan.clone()]).expect("serialize valid plan"),
    )
    .expect("write valid plans");

    // 1. Missing `--exit-plans` fails closed in clap.
    let no_plans = Command::new(bin)
        .args([
            "--socket",
            sock_path.to_str().expect("sock"),
            "--journal-db",
            db_path.to_str().expect("db"),
            "--hmac-key-file",
            key_path.to_str().expect("key"),
        ])
        .output()
        .expect("run binary without --exit-plans");
    assert!(!no_plans.status.success());
    assert!(!sock_path.exists());

    // 2. Valid `--exit-plans` WITHOUT `--replay-rpc-url` / `--erpc-config` fails closed before bind.
    let no_rpc = Command::new(bin)
        .args([
            "--socket",
            sock_path.to_str().expect("sock"),
            "--journal-db",
            db_path.to_str().expect("db"),
            "--hmac-key-file",
            key_path.to_str().expect("key"),
            "--exit-plans",
            valid_plans_path.to_str().expect("plans"),
        ])
        .output()
        .expect("run binary without replay rpc");
    assert!(!no_rpc.status.success());
    assert!(!sock_path.exists());

    // 3. Tampered plan digest fails closed BEFORE binding UDS.
    let mut tampered = valid_plan;
    tampered.exit_plan_digest = B256::repeat_byte(0xFE);
    let tampered_path = dir.path().join("tampered-plan.json");
    fs::write(
        &tampered_path,
        serde_json::to_string_pretty(&tampered).expect("serialize tampered"),
    )
    .expect("write tampered");
    let tampered_out = Command::new(bin)
        .args([
            "--socket",
            sock_path.to_str().expect("sock"),
            "--journal-db",
            db_path.to_str().expect("db"),
            "--hmac-key-file",
            key_path.to_str().expect("key"),
            "--exit-plans",
            tampered_path.to_str().expect("tampered"),
            "--replay-rpc-url",
            "base=http://127.0.0.1:4000/main/evm/8453",
        ])
        .output()
        .expect("run binary with tampered plan");
    assert!(!tampered_out.status.success());
    assert!(!sock_path.exists());

    // 4. `C2-21`: Enabled Safe Path B without `--safe-module-allowlist` fails closed.
    let empty_allowlist = Command::new(bin)
        .args([
            "--socket",
            sock_path.to_str().expect("sock"),
            "--journal-db",
            db_path.to_str().expect("db"),
            "--hmac-key-file",
            key_path.to_str().expect("key"),
            "--exit-plans",
            valid_plans_path.to_str().expect("plans"),
            "--replay-rpc-url",
            "base=http://127.0.0.1:4000/main/evm/8453",
            "--tier",
            "tier2-safe-module",
            "--enable-safe-module-carveout",
            "--safe-address",
            &SAFE_ADDR.to_checksum(None),
            "--safe-module-address",
            &MODULE_ADDR.to_checksum(None),
            "--safe-module-codehash",
            &format!("{:#x}", B256::repeat_byte(0x11)),
        ])
        .output()
        .expect("run binary with empty safe module allowlist");
    assert!(!empty_allowlist.status.success());
    assert!(!sock_path.exists());
}

/// `C2-02`: Replay state binding rejects unpinned DBs and any `OverlayPin` mismatch on block number,
/// block hash, state root, preconf subblock index, or reorg epoch (including durable post-cancel
/// reorg epoch floor across restart).
#[tokio::test]
async fn c2_02_replay_state_binding_rejects_unpinned_and_mismatched_overlay_pins() {
    let dir = TempDir::new().expect("tempdir");
    let holder = LocalPrivateKeySigner::random_ephemeral()
        .expect("holder")
        .address();
    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(BASE_NOW)));
    let plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::Base, holder, BASE_NOW + 600),
        CustodyExitArtifact::Unsigned,
    );
    let digest = plan.exit_plan_digest;

    // (a) Unpinned OfflineWitnessDb fails closed!
    let mut unpinned_daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("unpinned.redb")).expect("open"),
        GuardianCustodyPolicy::UnsignedOnly { output_dir: None },
        make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("bc"),
    )
    .expect("daemon")
    .with_clock(clock.clone());
    unpinned_daemon
        .register_exit_plan(plan.clone())
        .expect("register");
    let unpinned_intent = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
        digest,
    );
    let ack = unpinned_daemon
        .handle_trigger_intent(&unpinned_intent)
        .await;
    assert_eq!(ack.status, GuardianIntentStatus::RejectedGateFailed);

    // (b) PinnedReplayDb rejects every single mismatched pin dimension!
    let db_path = dir.path().join("pinned.redb");
    let mut pinned_daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("open"),
        GuardianCustodyPolicy::UnsignedOnly { output_dir: None },
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("bc"),
    )
    .expect("daemon")
    .with_clock(clock.clone());
    pinned_daemon
        .register_exit_plan(plan.clone())
        .expect("register");

    let mut bad_pins = Vec::new();
    let mut p_num = pin;
    p_num.canonical_block_number = pin.canonical_block_number.saturating_add(1);
    bad_pins.push(p_num);
    let mut p_hash = pin;
    p_hash.canonical_block_hash = B256::repeat_byte(0xFE);
    bad_pins.push(p_hash);
    let mut p_root = pin;
    p_root.canonical_state_root = B256::repeat_byte(0xFD);
    bad_pins.push(p_root);
    let mut p_sub = pin;
    p_sub.preconf_index = Some(1);
    bad_pins.push(p_sub);
    let mut p_epoch = pin;
    p_epoch.reorg_epoch = 2;
    bad_pins.push(p_epoch);

    for (idx, bad_pin) in bad_pins.into_iter().enumerate() {
        let seq = u64::try_from(idx.saturating_add(1)).expect("seq fits u64");
        let intent = make_trigger_intent_with_digest(
            seq,
            bad_pin,
            holder,
            GuardianCustodyTier::Tier0UnsignedWebhook,
            BundleConditioningMode::L2SequencerPga,
            BASE_NOW + 10,
            500_000_000_000_000,
            digest,
        );
        let bad_ack = pinned_daemon.handle_trigger_intent(&intent).await;
        let expected_status = if idx == 1 || idx == 4 {
            GuardianIntentStatus::RejectedReorged
        } else {
            GuardianIntentStatus::RejectedGateFailed
        };
        assert_eq!(
            bad_ack.status, expected_status,
            "mismatched pin #{idx} must fail closed: {bad_ack:?}"
        );
    }

    // (c) Exact matching pin succeeds!
    let ok_intent = make_trigger_intent_with_digest(
        10,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
        digest,
    );
    let ok_ack = pinned_daemon.handle_trigger_intent(&ok_intent).await;
    assert_eq!(ok_ack.status, GuardianIntentStatus::Accepted, "{ok_ack:?}");

    // (d) Cancel advances durable reorg_epoch to 5 -> stale epoch 4 rejected even after restart!
    let mut cancel = ProtectionIntentCancel {
        intent_seq: 11,
        chain_id: Chain::Base.chain_id().0,
        reorg_epoch: 5,
        orphaned_block_hash: B256Bytes::from(pin.canonical_block_hash),
        replacement_uuids: Vec::new(),
        expires_at_unix_secs: BASE_NOW + 8,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_intent_cancel(&TEST_HMAC_KEY, &mut cancel).expect("sign cancel");
    let c_ack = pinned_daemon.handle_intent_cancel(&cancel).await;
    assert_eq!(c_ack.status, GuardianIntentStatus::Cancelled);
    drop(pinned_daemon);

    let mut stale_pin = pin;
    stale_pin.reorg_epoch = 4;
    let mut multi_db = MultiPinReplayDb::new();
    multi_db.insert(
        stale_pin,
        make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
    );
    let mut restarted = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("reopen"),
        GuardianCustodyPolicy::UnsignedOnly { output_dir: None },
        multi_db,
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("bc"),
    )
    .expect("restart")
    .with_clock(clock);
    restarted.register_exit_plan(plan).expect("register");
    let stale_intent = make_trigger_intent_with_digest(
        12,
        stale_pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
        digest,
    );
    let stale_ack = restarted.handle_trigger_intent(&stale_intent).await;
    assert!(
        matches!(
            stale_ack.status,
            GuardianIntentStatus::RejectedReorged | GuardianIntentStatus::RejectedGateFailed
        ),
        "stale pre-reorg epoch pin must be rejected across restart: {stale_ack:?}"
    );
}

/// `C2-03`: Per-chain anti-replay sequences interleave independently across Base & Ethereum and
/// persist per `chain_id` across a daemon restart.
#[tokio::test]
async fn c2_03_per_chain_anti_replay_sequences_interleave_across_restart() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("per-chain-seq.redb");
    let holder = LocalPrivateKeySigner::random_ephemeral()
        .expect("holder")
        .address();
    let now = BASE_NOW.max(MAINNET_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now)));

    let base_pin = pin_for_chain(Chain::Base, now);
    let eth_pin = pin_for_chain(Chain::EthereumMainnet, now);
    let base_plan = make_registered_plan(
        Chain::Base,
        now,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::Base, holder, now + 600),
        CustodyExitArtifact::Unsigned,
    );
    let eth_plan = make_registered_plan(
        Chain::EthereumMainnet,
        now,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::EthereumMainnet, holder, now + 600),
        CustodyExitArtifact::Unsigned,
    );
    let base_digest = base_plan.exit_plan_digest;
    let eth_digest = eth_plan.exit_plan_digest;

    let build_multi_db = || {
        let mut db = MultiPinReplayDb::new();
        db.insert(
            base_pin,
            make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        );
        db.insert(
            eth_pin,
            make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        );
        db
    };

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("open"),
        GuardianCustodyPolicy::UnsignedOnly { output_dir: None },
        build_multi_db(),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("bc"),
    )
    .expect("daemon")
    .with_clock(clock.clone());
    daemon
        .register_exit_plan(base_plan.clone())
        .expect("reg base");
    daemon
        .register_exit_plan(eth_plan.clone())
        .expect("reg eth");

    // Interleaved sequences: Base 1, Eth 1, Base 2, Eth 2 -> ALL Accepted!
    for (pin, digest, seq, cond) in [
        (
            base_pin,
            base_digest,
            1,
            BundleConditioningMode::L2SequencerPga,
        ),
        (
            eth_pin,
            eth_digest,
            1,
            BundleConditioningMode::L1PrivateStandaloneCredible,
        ),
        (
            base_pin,
            base_digest,
            2,
            BundleConditioningMode::L2SequencerPga,
        ),
        (
            eth_pin,
            eth_digest,
            2,
            BundleConditioningMode::L1PrivateStandaloneCredible,
        ),
    ] {
        let intent = make_trigger_intent_with_digest(
            seq,
            pin,
            holder,
            GuardianCustodyTier::Tier0UnsignedWebhook,
            cond,
            now + 10,
            500_000_000_000_000,
            digest,
        );
        let ack = daemon.handle_trigger_intent(&intent).await;
        assert_eq!(ack.status, GuardianIntentStatus::Accepted, "{ack:?}");
    }
    assert_eq!(daemon.last_accepted_seq_for_chain(8453), Some(2));
    assert_eq!(daemon.last_accepted_seq_for_chain(1), Some(2));
    drop(daemon);

    // Restart daemon on SAME redb: Base 2 & Eth 2 rejected as replay; Base 3 & Eth 3 accepted!
    let mut daemon2 = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("reopen"),
        GuardianCustodyPolicy::UnsignedOnly { output_dir: None },
        build_multi_db(),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("bc"),
    )
    .expect("restart")
    .with_clock(clock);
    assert_eq!(daemon2.last_accepted_seq_for_chain(8453), Some(2));
    assert_eq!(daemon2.last_accepted_seq_for_chain(1), Some(2));
    daemon2.register_exit_plan(base_plan).expect("reg base");
    daemon2.register_exit_plan(eth_plan).expect("reg eth");

    let replay_base = make_trigger_intent_with_digest(
        2,
        base_pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        now + 10,
        500_000_000_000_000,
        base_digest,
    );
    assert_eq!(
        daemon2.handle_trigger_intent(&replay_base).await.status,
        GuardianIntentStatus::RejectedReplay
    );
    let replay_eth = make_trigger_intent_with_digest(
        2,
        eth_pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L1PrivateStandaloneCredible,
        now + 10,
        500_000_000_000_000,
        eth_digest,
    );
    assert_eq!(
        daemon2.handle_trigger_intent(&replay_eth).await.status,
        GuardianIntentStatus::RejectedReplay
    );

    let base_3 = make_trigger_intent_with_digest(
        3,
        base_pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        now + 10,
        500_000_000_000_000,
        base_digest,
    );
    assert_eq!(
        daemon2.handle_trigger_intent(&base_3).await.status,
        GuardianIntentStatus::Accepted
    );
    let eth_3 = make_trigger_intent_with_digest(
        3,
        eth_pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L1PrivateStandaloneCredible,
        now + 10,
        500_000_000_000_000,
        eth_digest,
    );
    assert_eq!(
        daemon2.handle_trigger_intent(&eth_3).await.status,
        GuardianIntentStatus::Accepted
    );
}

/// `C2-04`: `register_exit_plan` authenticates every canonical commitment (`outer_executable.id`,
/// `approval.digest`, `base_simulation_certificate.approval_digest`, `exit_plan_digest`) and
/// rejects conflicting replacement under an already-registered `(policy_id, exit_plan_digest)`.
#[test]
fn c2_04_register_exit_plan_authenticates_digests_and_rejects_conflicting_replacement() {
    let dir = TempDir::new().expect("tempdir");
    let holder = address!("0x1313131313131313131313131313131313131313");
    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("c2-04.redb")).expect("open"),
        GuardianCustodyPolicy::UnsignedOnly { output_dir: None },
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("bc"),
    )
    .expect("daemon");

    let valid = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::Base, holder, BASE_NOW + 600),
        CustodyExitArtifact::Unsigned,
    );

    // 1. Tampered outer_executable.id rejected.
    let mut bad_exe_id = valid.clone();
    bad_exe_id.outer_executable.id = ExecutableId(B256::repeat_byte(0xAA));
    assert!(matches!(
        daemon.register_exit_plan(bad_exe_id),
        Err(GuardianError::IntentMismatch(_))
    ));

    // 2. Tampered approval.digest rejected.
    let mut bad_approval = valid.clone();
    bad_approval.approval.digest = RunId(B256::repeat_byte(0xBB));
    assert!(matches!(
        daemon.register_exit_plan(bad_approval),
        Err(GuardianError::IntentMismatch(_))
    ));

    // 3. Tampered base_simulation_certificate.approval_digest rejected.
    let mut bad_cert = valid.clone();
    bad_cert.base_simulation_certificate.approval_digest = B256::repeat_byte(0xCC);
    assert!(matches!(
        daemon.register_exit_plan(bad_cert),
        Err(GuardianError::IntentMismatch(_))
    ));

    // 4. Tampered exit_plan_digest rejected.
    let mut bad_digest = valid.clone();
    bad_digest.exit_plan_digest = B256::repeat_byte(0xDD);
    assert!(matches!(
        daemon.register_exit_plan(bad_digest),
        Err(GuardianError::IntentMismatch(_))
    ));

    // 5. Valid registration succeeds + idempotent identical re-registration succeeds.
    daemon
        .register_exit_plan(valid.clone())
        .expect("valid plan registers");
    daemon
        .register_exit_plan(valid)
        .expect("identical plan re-registration is idempotent");

    // 6. Conflicting replacement under SAME `(policy_id, exit_plan_digest)` (via HotExitPlanCommitment)
    //    with altered `default_gas_limit` MUST be rejected!
    let mut sentinel_plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::Base, holder, BASE_NOW + 600),
        CustodyExitArtifact::EoaNativeArg,
    );
    let eoa = match &sentinel_plan.outer_executable.envelope {
        Envelope::Eoa(tx) => Some(tx),
        Envelope::Safe(_) => None,
    }
    .expect("expected EOA envelope");
    let commitment = hpm_exec::HotExitPlanCommitment {
        position_key: B256::repeat_byte(0x33),
        unwind_pct_bps: 10_000,
        custody_tier: GuardianCustodyTier::Tier2EoaGuardian,
        pinned_block_number: sentinel_plan.plan_block.number,
        pinned_block_hash: sentinel_plan.plan_block.hash,
        snapshot_generation: 1,
        exit_sink_asset: TOKEN_OUT_ADDR,
        expected_gas_units: 100_000,
        estimated_slippage_base: U256::from(100u64),
        expected_net_output_base: U256::from(1_000_000u64),
        min_amount_out_base: U256::from(1_000_000u64),
        has_native_arg_bounds: true,
        precondition_call: None,
        steps: vec![hpm_exec::HotExitStepCommitment {
            target: eoa.to,
            is_static: false,
            native_value: eoa.value,
            calldata: Bytes::copy_from_slice(eoa.data.as_ref()),
        }],
    };
    sentinel_plan.exit_plan_digest = commitment.compute_digest(Chain::Base, holder);
    sentinel_plan.hot_exit_commitment = Some(commitment);
    daemon
        .register_exit_plan(sentinel_plan.clone())
        .expect("sentinel-committed plan registers");

    let mut conflicting = sentinel_plan;
    conflicting.default_gas_limit = 150_000;
    assert!(matches!(
        daemon.register_exit_plan(conflicting),
        Err(GuardianError::IntentMismatch(_))
    ));
}

/// `C2-05`: Makina Tier 1, Safe Path A, and Safe Path B reject outer executables whose actual
/// signed calldata or native ETH value does not match the verified custody artifact.
#[test]
fn c2_05_custody_tiers_reject_tampered_outer_calldata_and_value() {
    let submitter = LocalPrivateKeySigner::random_ephemeral().expect("submitter");
    let owner = LocalPrivateKeySigner::random_ephemeral().expect("owner");

    // (a) Makina Tier 1: tampered 4-byte calldata & non-zero value rejected (E5015).
    let cmds = vec![B256::repeat_byte(0xA1)];
    let state = vec![Bytes::from_static(&[0x01; 32])];
    let bitmap: u128 = 1u128 << 127;
    let medici_leaf = compute_guardian_medici_v1_leaf(&cmds, &state, bitmap).expect("leaf");
    let makina_cfg = MakinaLeafGuardConfig {
        caliber_address: CALIBER_ADDR,
        active_merkle_root: medici_leaf,
        dialect: MakinaDialect::MediciV1,
        expected_holder: CALIBER_ADDR,
        require_paired_accounting: false,
        allowed_position_ids: BTreeSet::new(),
    };
    let makina_art = MakinaCaliberLeafArtifact {
        dialect: MakinaDialect::MediciV1,
        caliber_address: CALIBER_ADDR,
        commands: cmds,
        state,
        checked_bitmap: bitmap,
        merkle_proof: Vec::new(),
        dispatch: None,
    };
    let makina_plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        CALIBER_ADDR,
        submitter.address(),
        CALIBER_ADDR,
        Vec::new(),
        CustodyExitArtifact::MakinaLeaf(makina_art.clone()),
    );
    let mut bad_makina_data = makina_plan.outer_executable.clone();
    if let Envelope::Eoa(ref mut tx) = bad_makina_data.envelope {
        tx.data = AlloyBytes::from_static(&[0x12, 0x34, 0x56, 0x78]);
    }
    assert_eq!(
        verify_makina_caliber_leaf(&makina_cfg, &makina_art, &bad_makina_data)
            .unwrap_err()
            .diag_code(),
        DiagCode::E5015
    );
    let mut bad_makina_val = makina_plan.outer_executable;
    if let Envelope::Eoa(ref mut tx) = bad_makina_val.envelope {
        tx.value = U256::from(1u64);
    }
    assert_eq!(
        verify_makina_caliber_leaf(&makina_cfg, &makina_art, &bad_makina_val)
            .unwrap_err()
            .diag_code(),
        DiagCode::E5015
    );

    // (b) Safe Path A: tampered 4-byte calldata & non-zero outer value rejected (E7106).
    let safe_pin = SafePin {
        address: SAFE_ADDR,
        version: SafeVersion::V1_4_1,
        singleton: TARGET_EXIT_CONTRACT,
        singleton_codehash: B256::repeat_byte(0x51),
        proxy_codehash: B256::repeat_byte(0x52),
        owners: BTreeMap::from([(owner.address(), AccountCode::Empty)]),
        threshold: 1,
        tx_guard: Address::ZERO,
        modules: BTreeSet::new(),
        fallback_handler: Address::ZERO,
        nonce: U256::from(1u64),
    };
    let inner_calls = vec![
        MultiSendCall {
            to: HPM_POST_CONDITION_GUARD_V2_ADDRESS,
            value: U256::ZERO,
            data: AlloyBytes::copy_from_slice(&GUARD_V2_PRECONDITION_SELECTORS[0]),
        },
        MultiSendCall {
            to: TARGET_EXIT_CONTRACT,
            value: U256::ZERO,
            data: AlloyBytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
        },
        MultiSendCall {
            to: HPM_POST_CONDITION_GUARD_V2_ADDRESS,
            value: U256::ZERO,
            data: AlloyBytes::copy_from_slice(&GUARD_V2_POSTCONDITION_SELECTORS[0]),
        },
    ];
    let safe_tx = SafeTx::Batch {
        multisend: TARGET_EXIT_CONTRACT,
        data: encode_safe_multisend_calldata(&inner_calls),
    };
    let safe_tx_hash = compute_safe_eip712_tx_hash(Chain::Base, &safe_pin, &safe_tx);
    let owner_addr = owner.address();
    let owner_sig = ExecutionSigner::LocalPrivateKey(owner)
        .sign_prehash(&safe_tx_hash)
        .expect("sign");
    let path_a_art = SafePreSignedArtifact {
        safe_executable: SafeExecutable {
            safe: safe_pin.clone(),
            submitter: submitter.address(),
            tx: safe_tx,
            safe_tx_hash,
            inner: inner_calls.clone(),
        },
        owner_signatures: vec![SafeOwnerSignature {
            owner: owner_addr,
            signature: owner_sig,
        }],
        deadline: BASE_NOW + 600,
        bounds: vec![StepBound {
            bound: BoundKind::Recipient { address: SAFE_ADDR },
            mode: EnforcementMode::NativeArg {
                call: 1,
                path: ArgPath::new("recipient").expect("path"),
            },
        }],
    };
    let mut snap = OfflineWitnessSnapshot::new();
    seed_safe_live_state(&mut snap, SAFE_ADDR, STOP_RUNTIME_CODE, &[], Address::ZERO);
    let _ = snap.insert_contract(
        HPM_POST_CONDITION_GUARD_V2_ADDRESS,
        HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
        U256::ZERO,
        1,
    );
    let live_db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
    let path_a_plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        SAFE_ADDR,
        submitter.address(),
        SAFE_ADDR,
        Vec::new(),
        CustodyExitArtifact::SafePreSigned(Box::new(path_a_art.clone())),
    );
    let cfg_a = SafePreSignedConfig::new(SAFE_ADDR);
    let mut bad_a_data = path_a_plan.outer_executable.clone();
    if let Envelope::Eoa(ref mut tx) = bad_a_data.envelope {
        tx.data = AlloyBytes::from_static(&[0x12, 0x34, 0x56, 0x78]);
    }
    assert_eq!(
        verify_safe_presigned_path_a(
            &cfg_a,
            Chain::Base,
            &live_db,
            &path_a_art,
            &bad_a_data,
            BASE_NOW
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );
    let mut bad_a_val = path_a_plan.outer_executable;
    if let Envelope::Eoa(ref mut tx) = bad_a_val.envelope {
        tx.value = U256::from(1u64);
    }
    assert_eq!(
        verify_safe_presigned_path_a(
            &cfg_a,
            Chain::Base,
            &live_db,
            &path_a_art,
            &bad_a_val,
            BASE_NOW
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // (c) Safe Path B: tampered 4-byte calldata & non-zero outer value rejected (E7106).
    let proxy_hash = keccak256(MODULE_PROXY_CODE);
    let impl_hash = keccak256(MODULE_IMPL_CODE);
    let registry = build_synthetic_registry_with_safe_module(
        Chain::Base,
        MODULE_ADDR,
        proxy_hash,
        MODULE_IMPL_ADDR,
        impl_hash,
    );
    let mut snap_b = OfflineWitnessSnapshot::new();
    seed_safe_live_state(
        &mut snap_b,
        SAFE_ADDR,
        STOP_RUNTIME_CODE,
        &[MODULE_ADDR],
        Address::ZERO,
    );
    let _ = snap_b.insert_contract(MODULE_ADDR, MODULE_PROXY_CODE, U256::ZERO, 1);
    snap_b.insert_storage(
        MODULE_ADDR,
        U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
        address_to_storage_word(MODULE_IMPL_ADDR),
    );
    let _ = snap_b.insert_contract(MODULE_IMPL_ADDR, MODULE_IMPL_CODE, U256::ZERO, 1);
    let _ = snap_b.insert_contract(
        HPM_POST_CONDITION_GUARD_V2_ADDRESS,
        HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
        U256::ZERO,
        1,
    );
    let live_db_b = OfflineWitnessDb::new(snap_b, WitnessMissPolicy::AllowEmptyAccountLookup);

    let mut safe_pin_b = safe_pin;
    safe_pin_b.modules.insert(MODULE_ADDR);
    let mut cfg_b = SafePinnedModuleConfig::disabled(SAFE_ADDR, MODULE_ADDR, proxy_hash);
    cfg_b.enabled = true;
    cfg_b.allowed_module_impl_codehash = Some(impl_hash);
    cfg_b
        .allowed_targets_and_selectors
        .insert((TARGET_EXIT_CONTRACT, [0xde, 0xad, 0xbe, 0xef]));
    let path_b_art = SafeModuleExitArtifact {
        safe: safe_pin_b,
        module_address: MODULE_ADDR,
        inner_calls,
        bounds: vec![StepBound {
            bound: BoundKind::Recipient { address: SAFE_ADDR },
            mode: EnforcementMode::NativeArg {
                call: 1,
                path: ArgPath::new("recipient").expect("path"),
            },
        }],
    };
    let path_b_plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        SAFE_ADDR,
        submitter.address(),
        MODULE_ADDR,
        Vec::new(),
        CustodyExitArtifact::SafePinnedModule(path_b_art.clone()),
    );
    let mut tampered_module_data = path_b_plan.outer_executable.clone();
    if let Envelope::Eoa(ref mut tx) = tampered_module_data.envelope {
        tx.data = AlloyBytes::from_static(&[0x12, 0x34, 0x56, 0x78]);
    }
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg_b,
            Chain::Base,
            &registry,
            &live_db_b,
            &path_b_art,
            &tampered_module_data
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );
    let mut tampered_module_val = path_b_plan.outer_executable;
    if let Envelope::Eoa(ref mut tx) = tampered_module_val.envelope {
        tx.value = U256::from(1u64);
    }
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg_b,
            Chain::Base,
            &registry,
            &live_db_b,
            &path_b_art,
            &tampered_module_val
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );
}

/// `C2-06`: EOA `NativeArg` verification decodes actual calldata words (`recipient`,
/// `min_amount_out`, `deadline`), rejects selector-only / lowered / wrong-recipient / missing-deadline
/// calldata, and supports `msg.sender` recipient matching `tx.from`.
#[test]
fn c2_06_eoa_native_arg_verifies_calldata_words_deadline_and_msg_sender_recipient() {
    let holder = address!("0x1414141414141414141414141414141414141414");
    let deadline = BASE_NOW + 600;
    let valid_plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::Base, holder, deadline),
        CustodyExitArtifact::EoaNativeArg,
    );

    // 1. Selector-only 4-byte calldata -> E7100.
    let mut selector_only = valid_plan.outer_executable.clone();
    if let Envelope::Eoa(ref mut tx) = selector_only.envelope {
        tx.data = AlloyBytes::from_static(&[0x41, 0x4b, 0xf3, 0x89]);
    }
    assert_eq!(
        verify_eoa_native_arg_only(&selector_only, holder, BASE_NOW)
            .unwrap_err()
            .diag_code(),
        DiagCode::E7100
    );

    // 2. Calldata encodes wrong recipient despite valid StepBound metadata -> E7100.
    let mut wrong_rcpt_data = valid_plan.outer_executable.clone();
    if let Envelope::Eoa(ref mut tx) = wrong_rcpt_data.envelope {
        tx.data = encode_exact_input_single_calldata(
            TOKEN_ADDR,
            TOKEN_OUT_ADDR,
            SAFE_ADDR, // attacker recipient in calldata!
            deadline,
            U256::from(2_000_000u64),
            U256::from(1_000_000u64),
        );
    }
    assert_eq!(
        verify_eoa_native_arg_only(&wrong_rcpt_data, holder, BASE_NOW)
            .unwrap_err()
            .diag_code(),
        DiagCode::E7100
    );

    // 3. Calldata encodes lowered min_out despite valid StepBound metadata -> E7100.
    let mut lowered_min = valid_plan.outer_executable.clone();
    if let Envelope::Eoa(ref mut tx) = lowered_min.envelope {
        tx.data = encode_exact_input_single_calldata(
            TOKEN_ADDR,
            TOKEN_OUT_ADDR,
            holder,
            deadline,
            U256::from(2_000_000u64),
            U256::from(999_999u64), // < 1_000_000!
        );
    }
    assert_eq!(
        verify_eoa_native_arg_only(&lowered_min, holder, BASE_NOW)
            .unwrap_err()
            .diag_code(),
        DiagCode::E7100
    );

    // 4. Missing Deadline bound altogether -> E7100.
    let mut no_deadline = valid_plan.outer_executable.clone();
    no_deadline
        .bounds
        .retain(|b| !matches!(b.bound, BoundKind::Deadline { .. }));
    assert_eq!(
        verify_eoa_native_arg_only(&no_deadline, holder, BASE_NOW)
            .unwrap_err()
            .diag_code(),
        DiagCode::E7100
    );

    // 5. Calldata encodes mismatched deadline -> E7100.
    let mut bad_deadline = valid_plan.outer_executable.clone();
    if let Envelope::Eoa(ref mut tx) = bad_deadline.envelope {
        tx.data = encode_exact_input_single_calldata(
            TOKEN_ADDR,
            TOKEN_OUT_ADDR,
            holder,
            deadline + 120,
            U256::from(2_000_000u64),
            U256::from(1_000_000u64),
        );
    }
    assert_eq!(
        verify_eoa_native_arg_only(&bad_deadline, holder, BASE_NOW)
            .unwrap_err()
            .diag_code(),
        DiagCode::E7100
    );

    // 6. Protocol paying `msg.sender` with explicit `[0]` minOut & `[1]` deadline PASSES!
    let mut custom_calldata = Vec::with_capacity(4 + 64);
    custom_calldata.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    custom_calldata.extend_from_slice(&U256::from(1_500_000u64).to_be_bytes::<32>());
    custom_calldata.extend_from_slice(&U256::from(deadline).to_be_bytes::<32>());
    let mut msg_sender_exe = valid_plan.outer_executable;
    if let Envelope::Eoa(ref mut tx) = msg_sender_exe.envelope {
        tx.data = AlloyBytes::from(custom_calldata);
    }
    msg_sender_exe.bounds = vec![
        StepBound {
            bound: BoundKind::MinReceived {
                asset: AssetId::erc20(Chain::Base, TOKEN_OUT_ADDR),
                amount: U256::from(1_000_000u64),
                class: YieldClass::Market,
            },
            mode: EnforcementMode::NativeArg {
                call: 0,
                path: ArgPath::new("args[0]").expect("path"),
            },
        },
        StepBound {
            bound: BoundKind::Recipient { address: holder },
            mode: EnforcementMode::NativeArg {
                call: 0,
                path: ArgPath::new("msg.sender").expect("path"),
            },
        },
        StepBound {
            bound: BoundKind::Deadline { unix: deadline },
            mode: EnforcementMode::NativeArg {
                call: 0,
                path: ArgPath::new("args[1]").expect("path"),
            },
        },
    ];
    verify_eoa_native_arg_only(&msg_sender_exe, holder, BASE_NOW)
        .expect("msg.sender recipient with verified calldata minOut and deadline must pass");
}

/// `C2-07`: Sealed `code_pins` (targets & proxy implementations) and EIP-7702 delegated sender's
/// resolved delegate runtime codehash are revalidated against the bound replay DB before certifying.
#[tokio::test]
async fn c2_07_sealed_code_pins_and_eip7702_delegate_runtime_codehash_revalidated() {
    let dir = TempDir::new().expect("tempdir");
    let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("holder");
    let holder = holder_signer.address();
    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(BASE_NOW)));

    // (a) Target SealedCodePin drift rejected with E3031!
    let mut pinned_plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::Base, holder, BASE_NOW + 600),
        CustodyExitArtifact::Unsigned,
    );
    pinned_plan.outer_executable.code_pins.push(SealedCodePin {
        address: TARGET_EXIT_CONTRACT,
        expected_runtime_codehash: keccak256(STOP_RUNTIME_CODE),
        proxy: SealedProxyExpectation::None,
        invoked_selectors: Vec::new(),
    });
    recompute_plan_commitments(&mut pinned_plan);
    let drifted_code = &[0x60, 0x05, 0x50, 0x00]; // PUSH1 5 POP STOP (different hash!)
    let mut drift_daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("c2-07-drift.redb")).expect("open"),
        GuardianCustodyPolicy::UnsignedOnly { output_dir: None },
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, drifted_code),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("bc"),
    )
    .expect("daemon")
    .with_clock(clock.clone());
    drift_daemon
        .register_exit_plan(pinned_plan.clone())
        .expect("register");
    let intent = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
        pinned_plan.exit_plan_digest,
    );
    let ack = drift_daemon.handle_trigger_intent(&intent).await;
    assert_eq!(ack.status, GuardianIntentStatus::RejectedGateFailed);
    assert_eq!(ack.diag_code, Some(3031));

    // (b) EIP-7702 delegated sender: unchanged 23-byte designator pointing to a SWAPPED delegate
    //     runtime codehash MUST be rejected fail-closed (E7107 / E3031)!
    let delegate_addr = MODULE_ADDR;
    let designator = eip7702_designator_bytes(delegate_addr);
    let mut eip7702_plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::Base, holder, BASE_NOW + 600),
        CustodyExitArtifact::EoaNativeArg,
    );
    eip7702_plan.outer_executable.code_pins.push(SealedCodePin {
        address: holder,
        expected_runtime_codehash: keccak256(designator),
        proxy: SealedProxyExpectation::None,
        invoked_selectors: Vec::new(),
    });
    eip7702_plan.outer_executable.code_pins.push(SealedCodePin {
        address: delegate_addr,
        expected_runtime_codehash: keccak256(MODULE_IMPL_CODE),
        proxy: SealedProxyExpectation::None,
        invoked_selectors: Vec::new(),
    });
    recompute_plan_commitments(&mut eip7702_plan);

    // Witness DB has the EXACT SAME 23-byte designator on `holder`, but `delegate_addr` runtime
    // bytecode has been swapped from `MODULE_IMPL_CODE` to `drifted_code`!
    let mut swapped_snap = OfflineWitnessSnapshot::new();
    let _ = swapped_snap.insert_contract(
        holder,
        &designator,
        U256::from(10_000_000_000_000_000_000u128),
        0,
    );
    let _ = swapped_snap.insert_contract(delegate_addr, drifted_code, U256::ZERO, 1);
    let _ = swapped_snap.insert_contract(TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE, U256::ZERO, 1);
    let mut swapped_daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("c2-07-7702.redb")).expect("open"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        PinnedReplayDb::new(
            pin,
            OfflineWitnessDb::new(swapped_snap, WitnessMissPolicy::AllowEmptyAccountLookup),
        ),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("bc"),
    )
    .expect("daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(clock);
    swapped_daemon
        .register_exit_plan(eip7702_plan.clone())
        .expect("register");
    let intent_7702 = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
        eip7702_plan.exit_plan_digest,
    );
    let ack_7702 = swapped_daemon.handle_trigger_intent(&intent_7702).await;
    assert_eq!(ack_7702.status, GuardianIntentStatus::RejectedGateFailed);
    assert!(
        ack_7702.diag_code == Some(7107) || ack_7702.diag_code == Some(3031),
        "expected E7107 or E3031 on swapped EIP-7702 delegate runtime, got {ack_7702:?}"
    );
}

/// `C2-08` & `C2-09`: Live Safe enabled-module set, live Safe `tx_guard`, and live deployed
/// `HpmPostConditionGuardV2` runtime codehash are verified directly from the bound replay state.
#[test]
fn c2_08_and_c2_09_live_safe_modules_tx_guard_and_guard_v2_deployment_verified_at_gate() {
    let submitter = LocalPrivateKeySigner::random_ephemeral().expect("submitter");
    let owner = LocalPrivateKeySigner::random_ephemeral().expect("owner");
    let attacker_mod = address!("0x9999999999999999999999999999999999999999");

    // Static SafePin looks completely clean (0 modules, 0 tx_guard)!
    let safe_pin = SafePin {
        address: SAFE_ADDR,
        version: SafeVersion::V1_4_1,
        singleton: TARGET_EXIT_CONTRACT,
        singleton_codehash: B256::repeat_byte(0x51),
        proxy_codehash: B256::repeat_byte(0x52),
        owners: BTreeMap::from([(owner.address(), AccountCode::Empty)]),
        threshold: 1,
        tx_guard: Address::ZERO,
        modules: BTreeSet::new(),
        fallback_handler: Address::ZERO,
        nonce: U256::from(1u64),
    };
    let inner_calls = vec![
        MultiSendCall {
            to: HPM_POST_CONDITION_GUARD_V2_ADDRESS,
            value: U256::ZERO,
            data: AlloyBytes::copy_from_slice(&GUARD_V2_PRECONDITION_SELECTORS[0]),
        },
        MultiSendCall {
            to: TARGET_EXIT_CONTRACT,
            value: U256::ZERO,
            data: AlloyBytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
        },
        MultiSendCall {
            to: HPM_POST_CONDITION_GUARD_V2_ADDRESS,
            value: U256::ZERO,
            data: AlloyBytes::copy_from_slice(&GUARD_V2_POSTCONDITION_SELECTORS[0]),
        },
    ];
    let safe_tx = SafeTx::Batch {
        multisend: TARGET_EXIT_CONTRACT,
        data: encode_safe_multisend_calldata(&inner_calls),
    };
    let safe_tx_hash = compute_safe_eip712_tx_hash(Chain::Base, &safe_pin, &safe_tx);
    let owner_addr = owner.address();
    let owner_sig = ExecutionSigner::LocalPrivateKey(owner)
        .sign_prehash(&safe_tx_hash)
        .expect("sign");
    let art_a = SafePreSignedArtifact {
        safe_executable: SafeExecutable {
            safe: safe_pin.clone(),
            submitter: submitter.address(),
            tx: safe_tx,
            safe_tx_hash,
            inner: inner_calls.clone(),
        },
        owner_signatures: vec![SafeOwnerSignature {
            owner: owner_addr,
            signature: owner_sig,
        }],
        deadline: BASE_NOW + 600,
        bounds: vec![StepBound {
            bound: BoundKind::Recipient { address: SAFE_ADDR },
            mode: EnforcementMode::NativeArg {
                call: 1,
                path: ArgPath::new("recipient").expect("path"),
            },
        }],
    };
    let plan_a = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        SAFE_ADDR,
        submitter.address(),
        SAFE_ADDR,
        Vec::new(),
        CustodyExitArtifact::SafePreSigned(Box::new(art_a.clone())),
    );
    let cfg_a = SafePreSignedConfig::new(SAFE_ADDR);

    // `C2-08` (Path A): Attacker module enabled in LIVE replay state after registration -> E7106!
    let mut snap_live_mod = OfflineWitnessSnapshot::new();
    seed_safe_live_state(
        &mut snap_live_mod,
        SAFE_ADDR,
        STOP_RUNTIME_CODE,
        &[attacker_mod],
        Address::ZERO,
    );
    let _ = snap_live_mod.insert_contract(
        HPM_POST_CONDITION_GUARD_V2_ADDRESS,
        HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
        U256::ZERO,
        1,
    );
    let db_live_mod =
        OfflineWitnessDb::new(snap_live_mod, WitnessMissPolicy::AllowEmptyAccountLookup);
    assert_eq!(
        verify_safe_presigned_path_a(
            &cfg_a,
            Chain::Base,
            &db_live_mod,
            &art_a,
            &plan_a.outer_executable,
            BASE_NOW
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // `C2-08` (Path A): Live Safe tx_guard enabled after registration -> E7106!
    let mut snap_live_guard = OfflineWitnessSnapshot::new();
    seed_safe_live_state(
        &mut snap_live_guard,
        SAFE_ADDR,
        STOP_RUNTIME_CODE,
        &[],
        attacker_mod,
    );
    let _ = snap_live_guard.insert_contract(
        HPM_POST_CONDITION_GUARD_V2_ADDRESS,
        HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
        U256::ZERO,
        1,
    );
    let db_live_guard =
        OfflineWitnessDb::new(snap_live_guard, WitnessMissPolicy::AllowEmptyAccountLookup);
    assert_eq!(
        verify_safe_presigned_path_a(
            &cfg_a,
            Chain::Base,
            &db_live_guard,
            &art_a,
            &plan_a.outer_executable,
            BASE_NOW
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // `C2-09` (Path A): HpmPostConditionGuardV2 has EMPTY code (undeployed) in replay state -> E7106!
    let mut snap_no_guard_v2 = OfflineWitnessSnapshot::new();
    seed_safe_live_state(
        &mut snap_no_guard_v2,
        SAFE_ADDR,
        STOP_RUNTIME_CODE,
        &[],
        Address::ZERO,
    );
    // Intentionally omit HPM_POST_CONDITION_GUARD_V2_ADDRESS so its code is empty!
    let db_no_guard_v2 =
        OfflineWitnessDb::new(snap_no_guard_v2, WitnessMissPolicy::AllowEmptyAccountLookup);
    assert_eq!(
        verify_safe_presigned_path_a(
            &cfg_a,
            Chain::Base,
            &db_no_guard_v2,
            &art_a,
            &plan_a.outer_executable,
            BASE_NOW
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // `C2-08` (Path B): Extra attacker module enabled in live replay state after registration -> E7106!
    let proxy_hash = keccak256(MODULE_PROXY_CODE);
    let impl_hash = keccak256(MODULE_IMPL_CODE);
    let registry = build_synthetic_registry_with_safe_module(
        Chain::Base,
        MODULE_ADDR,
        proxy_hash,
        MODULE_IMPL_ADDR,
        impl_hash,
    );
    let mut safe_pin_b = safe_pin;
    safe_pin_b.modules.insert(MODULE_ADDR);
    let mut cfg_b = SafePinnedModuleConfig::disabled(SAFE_ADDR, MODULE_ADDR, proxy_hash);
    cfg_b.enabled = true;
    cfg_b.allowed_module_impl_codehash = Some(impl_hash);
    cfg_b
        .allowed_targets_and_selectors
        .insert((TARGET_EXIT_CONTRACT, [0xde, 0xad, 0xbe, 0xef]));
    let art_b = SafeModuleExitArtifact {
        safe: safe_pin_b,
        module_address: MODULE_ADDR,
        inner_calls,
        bounds: vec![StepBound {
            bound: BoundKind::Recipient { address: SAFE_ADDR },
            mode: EnforcementMode::NativeArg {
                call: 1,
                path: ArgPath::new("recipient").expect("path"),
            },
        }],
    };
    let plan_b = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        SAFE_ADDR,
        submitter.address(),
        MODULE_ADDR,
        Vec::new(),
        CustodyExitArtifact::SafePinnedModule(art_b.clone()),
    );
    let mut snap_b_drift = OfflineWitnessSnapshot::new();
    seed_safe_live_state(
        &mut snap_b_drift,
        SAFE_ADDR,
        STOP_RUNTIME_CODE,
        &[MODULE_ADDR, attacker_mod],
        Address::ZERO,
    );
    let _ = snap_b_drift.insert_contract(MODULE_ADDR, MODULE_PROXY_CODE, U256::ZERO, 1);
    snap_b_drift.insert_storage(
        MODULE_ADDR,
        U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
        address_to_storage_word(MODULE_IMPL_ADDR),
    );
    let _ = snap_b_drift.insert_contract(MODULE_IMPL_ADDR, MODULE_IMPL_CODE, U256::ZERO, 1);
    let _ = snap_b_drift.insert_contract(
        HPM_POST_CONDITION_GUARD_V2_ADDRESS,
        HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
        U256::ZERO,
        1,
    );
    let db_b_drift =
        OfflineWitnessDb::new(snap_b_drift, WitnessMissPolicy::AllowEmptyAccountLookup);
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg_b,
            Chain::Base,
            &registry,
            &db_b_drift,
            &art_b,
            &plan_b.outer_executable
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );
}

/// `C2-10`: L1 bundles replay in exact requested order (`BackrunThreat`: `[threat, exit]`,
/// `FrontrunPreserving`: `[exit, threat]`) and resolve `threat_tx_raw` BEFORE reserving a nonce.
#[tokio::test]
async fn c2_10_l1_bundle_replay_order_backrun_frontrun_preserving_and_missing_threat_before_nonce()
{
    let dir = TempDir::new().expect("tempdir");
    let pin = pin_for_chain(Chain::EthereumMainnet, MAINNET_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(MAINNET_NOW)));

    let builder_state = Arc::new(MockHttpState::default());
    let builder_url = spawn_mock_jsonrpc_server(Arc::clone(&builder_state)).await;
    let make_bc = || {
        GuardianBroadcaster::new(GuardianBroadcasterConfig {
            ethereum_builders: vec![builder_url.clone()],
            ethereum_bundle_method: L1BuilderMethod::EthSendBundle,
            ..GuardianBroadcasterConfig::default()
        })
        .expect("bc")
    };

    // Contract A: threat selector 0xdead0001 writes slot[0]=1; exit succeeds ONLY IF slot[0]==1!
    let backrun_dep_code: &[u8] = &[
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0xde, 0xad, 0x00, 0x01, 0x14, 0x60, 0x1d, 0x57,
        0x60, 0x00, 0x54, 0x60, 0x01, 0x14, 0x60, 0x23, 0x57, 0x60, 0x00, 0x60, 0x00, 0xfd, 0x5b,
        0x60, 0x01, 0x60, 0x00, 0x55, 0x5b, 0x00,
    ];

    // (a) BackrunThreat `[threat, exit]` succeeds ONLY because threat runs before exit!
    let holder_a = LocalPrivateKeySigner::random_ephemeral().expect("holder a");
    let backrun_holder = holder_a.address();
    let threat_signer = ExecutionSigner::LocalPrivateKey(
        LocalPrivateKeySigner::random_ephemeral().expect("threat"),
    );
    let (threat_raw, threat_hash) = sign_test_threat_tx(
        &threat_signer,
        Chain::EthereumMainnet,
        0,
        TARGET_EXIT_CONTRACT,
        AlloyBytes::from_static(&[0xde, 0xad, 0x00, 0x01]),
        100_000,
    );
    let mut snap_a = OfflineWitnessSnapshot::new();
    snap_a.insert_eoa(
        backrun_holder,
        U256::from(10_000_000_000_000_000_000u128),
        0,
    );
    snap_a.insert_eoa(
        threat_signer.address(),
        U256::from(10_000_000_000_000_000_000u128),
        0,
    );
    let _ = snap_a.insert_contract(TARGET_EXIT_CONTRACT, backrun_dep_code, U256::ZERO, 1);

    let plan_a = make_registered_plan(
        Chain::EthereumMainnet,
        MAINNET_NOW,
        backrun_holder,
        backrun_holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::EthereumMainnet, backrun_holder, MAINNET_NOW + 600),
        CustodyExitArtifact::EoaNativeArg,
    );
    let mut daemon_a = GuardianDaemon::new(
        test_daemon_config(Chain::EthereumMainnet),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("c2-10-a.redb")).expect("open"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        PinnedReplayDb::new(
            pin,
            OfflineWitnessDb::new(snap_a, WitnessMissPolicy::AllowEmptyAccountLookup),
        ),
        make_bc(),
    )
    .expect("daemon a")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_a))
    .with_clock(clock.clone());
    daemon_a
        .register_threat_tx_bytes(threat_hash, Bytes::clone(&threat_raw))
        .expect("reg threat");
    daemon_a
        .register_exit_plan(plan_a.clone())
        .expect("reg plan");

    let mut backrun_intent = make_trigger_intent_with_digest(
        1,
        pin,
        backrun_holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L1AtomicBackrun,
        MAINNET_NOW + 10,
        500_000_000_000_000,
        plan_a.exit_plan_digest,
    );
    backrun_intent.threat_tx_hash = Some(B256Bytes::from(threat_hash));
    backrun_intent.replacement_uuid = Some([0x21u8; 16]);
    sign_trigger_intent(&TEST_HMAC_KEY, &mut backrun_intent).expect("re-sign");
    let ack_a = daemon_a.handle_trigger_intent(&backrun_intent).await;
    assert_eq!(
        ack_a.status,
        GuardianIntentStatus::Submitted,
        "BackrunThreat must execute threat before exit: {ack_a:?}"
    );

    // (b) FrontrunPreserving `[exit, threat]` where exit mutates slot[0]=1 causing threat to REVERT
    //     MUST reject BEFORE reserving any nonce lease!
    let frontrun_breaks_threat_code: &[u8] = &[
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0xde, 0xad, 0x00, 0x01, 0x14, 0x60, 0x15, 0x57,
        0x60, 0x01, 0x60, 0x00, 0x55, 0x00, 0x5b, 0x60, 0x00, 0x54, 0x15, 0x60, 0x22, 0x57, 0x60,
        0x00, 0x60, 0x00, 0xfd, 0x5b, 0x00,
    ];
    let holder_b = LocalPrivateKeySigner::random_ephemeral().expect("holder b");
    let frontrun_holder = holder_b.address();
    let mut snap_b = OfflineWitnessSnapshot::new();
    snap_b.insert_eoa(
        frontrun_holder,
        U256::from(10_000_000_000_000_000_000u128),
        0,
    );
    snap_b.insert_eoa(
        threat_signer.address(),
        U256::from(10_000_000_000_000_000_000u128),
        0,
    );
    let _ = snap_b.insert_contract(
        TARGET_EXIT_CONTRACT,
        frontrun_breaks_threat_code,
        U256::ZERO,
        1,
    );

    let db_b_path = dir.path().join("c2-10-b.redb");
    let plan_b = make_registered_plan(
        Chain::EthereumMainnet,
        MAINNET_NOW,
        frontrun_holder,
        frontrun_holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::EthereumMainnet, frontrun_holder, MAINNET_NOW + 600),
        CustodyExitArtifact::EoaNativeArg,
    );
    let mut daemon_b = GuardianDaemon::new(
        test_daemon_config(Chain::EthereumMainnet),
        test_hmac_key(),
        ExecutionJournal::open(&db_b_path).expect("open"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        PinnedReplayDb::new(
            pin,
            OfflineWitnessDb::new(snap_b, WitnessMissPolicy::AllowEmptyAccountLookup),
        ),
        make_bc(),
    )
    .expect("daemon b")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_b))
    .with_clock(clock.clone());
    daemon_b
        .register_threat_tx_bytes(threat_hash, Bytes::clone(&threat_raw))
        .expect("reg threat");
    daemon_b
        .register_exit_plan(plan_b.clone())
        .expect("reg plan");

    let mut frontrun_intent = make_trigger_intent_with_digest(
        1,
        pin,
        frontrun_holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L1AtomicFrontrunIfPreserving,
        MAINNET_NOW + 10,
        500_000_000_000_000,
        plan_b.exit_plan_digest,
    );
    frontrun_intent.threat_tx_hash = Some(B256Bytes::from(threat_hash));
    frontrun_intent.replacement_uuid = Some([0x22u8; 16]);
    sign_trigger_intent(&TEST_HMAC_KEY, &mut frontrun_intent).expect("re-sign");
    let ack_b = daemon_b.handle_trigger_intent(&frontrun_intent).await;
    assert_eq!(ack_b.status, GuardianIntentStatus::RejectedGateFailed);
    assert!(
        daemon_b
            .journal()
            .load_nonce_lease(Chain::EthereumMainnet, frontrun_holder, 0)
            .expect("load lease")
            .is_none(),
        "failed FrontrunPreserving replay MUST NOT reserve a nonce lease"
    );

    // (c) Missing threat_tx_raw for L1AtomicBackrun fails closed BEFORE reserving any nonce lease!
    let holder_c = LocalPrivateKeySigner::random_ephemeral().expect("holder c");
    let missing_threat_holder = holder_c.address();
    let plan_c = make_registered_plan(
        Chain::EthereumMainnet,
        MAINNET_NOW,
        missing_threat_holder,
        missing_threat_holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(
            Chain::EthereumMainnet,
            missing_threat_holder,
            MAINNET_NOW + 600,
        ),
        CustodyExitArtifact::EoaNativeArg,
    );
    let mut daemon_c = GuardianDaemon::new(
        test_daemon_config(Chain::EthereumMainnet),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("c2-10-c.redb")).expect("open"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        make_pinned_witness_db(
            pin,
            missing_threat_holder,
            TARGET_EXIT_CONTRACT,
            STOP_RUNTIME_CODE,
        ),
        make_bc(),
    )
    .expect("daemon c")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_c))
    .with_clock(clock);
    daemon_c
        .register_exit_plan(plan_c.clone())
        .expect("reg plan");
    // Intentionally do NOT call register_threat_tx_bytes!
    let mut missing_threat = make_trigger_intent_with_digest(
        1,
        pin,
        missing_threat_holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L1AtomicBackrun,
        MAINNET_NOW + 10,
        500_000_000_000_000,
        plan_c.exit_plan_digest,
    );
    missing_threat.threat_tx_hash = Some(B256Bytes::from(threat_hash));
    sign_trigger_intent(&TEST_HMAC_KEY, &mut missing_threat).expect("re-sign");
    let ack_c = daemon_c.handle_trigger_intent(&missing_threat).await;
    assert_eq!(ack_c.status, GuardianIntentStatus::RejectedGateFailed);
    assert!(
        daemon_c
            .journal()
            .load_nonce_lease(Chain::EthereumMainnet, missing_threat_holder, 0)
            .expect("load lease")
            .is_none(),
        "missing threat_tx_raw MUST fail BEFORE reserving a nonce lease"
    );
}

/// `C2-11`: Private PBS bundle journal rows refuse public RPC recovery (`Broadcaster::resume_pending_broadcast`)
/// and recover cleanly strictly over the private builder rail via `GuardianDaemon::resume_pending_pbs_bundle`.
#[tokio::test]
async fn c2_11_private_pbs_rail_blocks_public_recovery_and_supports_unbroadcasted_pbs_retry() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("c2-11.redb");
    let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("holder");
    let holder = holder_signer.address();
    let pin = pin_for_chain(Chain::EthereumMainnet, MAINNET_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(MAINNET_NOW)));

    // Start mock L1 builder failing on initial send so reservation stays ReservedPendingBroadcast.
    let builder_state = ConfigurableMockRpc::failing_send();
    let builder_url = spawn_configurable_mock_rpc(Arc::clone(&builder_state)).await;
    let broadcaster = GuardianBroadcaster::new(GuardianBroadcasterConfig {
        ethereum_builders: vec![builder_url.clone()],
        ethereum_bundle_method: L1BuilderMethod::EthSendBundle,
        ..GuardianBroadcasterConfig::default()
    })
    .expect("bc");

    let plan = make_registered_plan(
        Chain::EthereumMainnet,
        MAINNET_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::EthereumMainnet, holder, MAINNET_NOW + 600),
        CustodyExitArtifact::EoaNativeArg,
    );
    let exe_id = plan.outer_executable.id;

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::EthereumMainnet),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("open"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        broadcaster,
    )
    .expect("daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(clock.clone());
    daemon.register_exit_plan(plan.clone()).expect("reg");

    let mut intent = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L1PrivateStandaloneCredible,
        MAINNET_NOW + 10,
        500_000_000_000_000,
        plan.exit_plan_digest,
    );
    intent.replacement_uuid = Some([0x33u8; 16]);
    sign_trigger_intent(&TEST_HMAC_KEY, &mut intent).expect("re-sign");

    let first_ack = daemon.handle_trigger_intent(&intent).await;
    assert_eq!(first_ack.status, GuardianIntentStatus::RejectedGateFailed);

    let (row_id, row_idx) = executable_row(exe_id);
    let pending_entry = daemon
        .journal()
        .load_entry(row_id, row_idx)
        .expect("load")
        .expect("entry reserved");
    assert_eq!(
        pending_entry.state,
        TxJournalState::ReservedPendingBroadcast
    );
    assert!(pending_entry.submission_rail.is_private_pbs());

    // Now drop daemon temporarily and attempt PUBLIC recovery via `Broadcaster::resume_pending_broadcast`!
    // It MUST fail closed and send ZERO requests to the public RPC!
    drop(daemon);
    let public_rpc_state = Arc::new(MockHttpState::default());
    let public_rpc_url = spawn_mock_jsonrpc_server(Arc::clone(&public_rpc_state)).await;
    let erpc_cfg = ErpcConfig::from_endpoints(
        BTreeMap::from([(Chain::EthereumMainnet, public_rpc_url)]),
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::AllowLocalForkPath,
    )
    .expect("erpc cfg");
    let erpc = ErpcClient::new(erpc_cfg).expect("erpc client");
    let public_bc =
        Broadcaster::new(erpc, ExecutionJournal::open(&db_path).expect("open")).expect("bc");
    let pub_err = public_bc
        .resume_pending_broadcast(row_id, row_idx, None, None, MAINNET_NOW)
        .await
        .expect_err("public Broadcaster MUST refuse PrivatePbsBundle recovery");
    assert!(
        pub_err.to_string().contains("PrivatePbsBundle"),
        "expected PrivatePbsBundle refusal message, got: {pub_err}"
    );
    assert!(
        public_rpc_state.requests.lock().await.is_empty(),
        "private PBS bundle MUST NOT leak to public eth_sendRawTransaction"
    );
    drop(public_bc);

    // Flip builder to healthy and resume strictly via `GuardianDaemon::resume_pending_pbs_bundle`!
    builder_state.fail_send.store(false, Ordering::SeqCst);
    let daemon2 = GuardianDaemon::new(
        test_daemon_config(Chain::EthereumMainnet),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("reopen"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig {
            ethereum_builders: vec![builder_url],
            ethereum_bundle_method: L1BuilderMethod::EthSendBundle,
            ..GuardianBroadcasterConfig::default()
        })
        .expect("bc"),
    )
    .expect("daemon2")
    .with_clock(clock);
    let outcome = daemon2
        .resume_pending_pbs_bundle(exe_id)
        .await
        .expect("private PBS resume must succeed");
    let final_entry = daemon2
        .journal()
        .load_entry(row_id, row_idx)
        .expect("load")
        .expect("entry");
    assert_eq!(
        final_entry.state,
        TxJournalState::Broadcasted {
            tx_hash: outcome.tx_hash
        }
    );
}

/// `C2-12`: L1 `ActiveBundleRecord` (UUID + target builders) is durably persisted into `redb`
/// BEFORE contacting any builder HTTP endpoint, so even if the builder returns an ambiguous 502
/// or crashes mid-flight, a post-restart `ProtectionIntentCancel` still sends `eth_cancelBundle`.
#[tokio::test]
async fn c2_12_l1_cancellation_uuid_persisted_before_builder_http_response() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("c2-12.redb");
    let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("holder");
    let holder = holder_signer.address();
    let pin = pin_for_chain(Chain::EthereumMainnet, MAINNET_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(MAINNET_NOW)));
    let uuid = [0x44u8; 16];

    // Builder returns HTTP 502 (ambiguous failure) on `eth_sendBundle`.
    let builder_state = ConfigurableMockRpc::failing_send();
    let builder_url = spawn_configurable_mock_rpc(Arc::clone(&builder_state)).await;

    let plan = make_registered_plan(
        Chain::EthereumMainnet,
        MAINNET_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::EthereumMainnet, holder, MAINNET_NOW + 600),
        CustodyExitArtifact::EoaNativeArg,
    );
    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::EthereumMainnet),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("open"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig {
            ethereum_builders: vec![builder_url.clone()],
            ethereum_bundle_method: L1BuilderMethod::EthSendBundle,
            ..GuardianBroadcasterConfig::default()
        })
        .expect("bc"),
    )
    .expect("daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(clock.clone());
    daemon.register_exit_plan(plan.clone()).expect("reg");

    let mut intent = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L1PrivateStandaloneCredible,
        MAINNET_NOW + 10,
        500_000_000_000_000,
        plan.exit_plan_digest,
    );
    intent.replacement_uuid = Some(uuid);
    sign_trigger_intent(&TEST_HMAC_KEY, &mut intent).expect("re-sign");
    let send_ack = daemon.handle_trigger_intent(&intent).await;
    assert_eq!(send_ack.status, GuardianIntentStatus::RejectedGateFailed);
    drop(daemon);

    // Simulate process restart on the SAME redb file and send a block-indexed cancel with EMPTY
    // `replacement_uuids` — guardian MUST recover `uuid` from redb WAL and call `eth_cancelBundle`!
    let mut restarted = GuardianDaemon::new(
        test_daemon_config(Chain::EthereumMainnet),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("reopen"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig {
            ethereum_builders: vec![builder_url],
            ethereum_bundle_method: L1BuilderMethod::EthSendBundle,
            ..GuardianBroadcasterConfig::default()
        })
        .expect("bc"),
    )
    .expect("restart")
    .with_clock(clock);

    let mut cancel = ProtectionIntentCancel {
        intent_seq: 2,
        chain_id: Chain::EthereumMainnet.chain_id().0,
        reorg_epoch: 2,
        orphaned_block_hash: B256Bytes::from(pin.canonical_block_hash),
        replacement_uuids: Vec::new(), // must come strictly from pre-HTTP redb WAL!
        expires_at_unix_secs: MAINNET_NOW + 8,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_intent_cancel(&TEST_HMAC_KEY, &mut cancel).expect("sign cancel");
    let cancel_ack = restarted.handle_intent_cancel(&cancel).await;
    assert_eq!(
        cancel_ack.status,
        GuardianIntentStatus::Cancelled,
        "{cancel_ack:?}"
    );

    let reqs = builder_state.requests.lock().await;
    let cancel_reqs: Vec<&Value> = reqs
        .iter()
        .filter(|r| r["method"] == "eth_cancelBundle")
        .collect();
    assert_eq!(cancel_reqs.len(), 1);
    assert_eq!(
        cancel_reqs[0]["params"][0]["replacementUuid"],
        "44444444-4444-4444-4444-444444444444"
    );
}

/// `C2-13`: Partial L1 builder cancellation fails closed, retains ONLY the unacknowledged builder
/// in `redb`, prunes acknowledged builders on retry, and rejects empty builder lists.
#[tokio::test]
async fn c2_13_partial_builder_cancellation_retains_failing_builder_and_rejects_empty_builders() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("c2-13.redb");
    let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("holder");
    let holder = holder_signer.address();
    let pin = pin_for_chain(Chain::EthereumMainnet, MAINNET_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(MAINNET_NOW)));
    let uuid = [0x55u8; 16];

    // Builder A succeeds on both send & cancel; Builder B succeeds on send, FAILS on first cancel!
    let state_a = ConfigurableMockRpc::healthy();
    let state_b = ConfigurableMockRpc::failing_cancel();
    let url_a = spawn_configurable_mock_rpc(Arc::clone(&state_a)).await;
    let url_b = spawn_configurable_mock_rpc(Arc::clone(&state_b)).await;

    // Empty builders list MUST fail closed in `cancel_l1_bundle_targets`!
    let empty_bc =
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("empty bc");
    let empty_err = empty_bc
        .cancel_l1_bundle_targets(&[BundleCancelTarget {
            replacement_uuid: uuid,
            builders: Vec::new(),
        }])
        .await
        .expect_err("empty builder target list must fail closed");
    assert!(matches!(
        empty_err,
        GuardianError::BuilderBroadcastFailed { .. }
    ));

    let plan = make_registered_plan(
        Chain::EthereumMainnet,
        MAINNET_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::EthereumMainnet, holder, MAINNET_NOW + 600),
        CustodyExitArtifact::EoaNativeArg,
    );
    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::EthereumMainnet),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("open"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig {
            ethereum_builders: vec![url_a, url_b],
            ethereum_bundle_method: L1BuilderMethod::EthSendBundle,
            ..GuardianBroadcasterConfig::default()
        })
        .expect("bc"),
    )
    .expect("daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(clock);
    daemon.register_exit_plan(plan.clone()).expect("reg");

    let mut intent = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L1PrivateStandaloneCredible,
        MAINNET_NOW + 10,
        500_000_000_000_000,
        plan.exit_plan_digest,
    );
    intent.replacement_uuid = Some(uuid);
    sign_trigger_intent(&TEST_HMAC_KEY, &mut intent).expect("re-sign");
    let ack = daemon.handle_trigger_intent(&intent).await;
    assert_eq!(ack.status, GuardianIntentStatus::Submitted, "{ack:?}");

    // First cancel attempt: Builder A acks, Builder B rejects -> MUST NOT acknowledge Cancelled!
    let mut cancel1 = ProtectionIntentCancel {
        intent_seq: 2,
        chain_id: Chain::EthereumMainnet.chain_id().0,
        reorg_epoch: 2,
        orphaned_block_hash: B256Bytes::from(pin.canonical_block_hash),
        replacement_uuids: vec![uuid],
        expires_at_unix_secs: MAINNET_NOW + 8,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_intent_cancel(&TEST_HMAC_KEY, &mut cancel1).expect("sign cancel1");
    let cancel1_ack = daemon.handle_intent_cancel(&cancel1).await;
    assert_ne!(
        cancel1_ack.status,
        GuardianIntentStatus::Cancelled,
        "partial builder cancellation must fail closed: {cancel1_ack:?}"
    );

    // Flip Builder B to healthy and retry cancel (seq 3):
    // MUST succeed, and MUST ONLY re-contact Builder B (Builder A already pruned)!
    state_b.fail_cancel.store(false, Ordering::SeqCst);
    let mut cancel2 = ProtectionIntentCancel {
        intent_seq: 3,
        chain_id: Chain::EthereumMainnet.chain_id().0,
        reorg_epoch: 2,
        orphaned_block_hash: B256Bytes::from(pin.canonical_block_hash),
        replacement_uuids: vec![uuid],
        expires_at_unix_secs: MAINNET_NOW + 8,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_intent_cancel(&TEST_HMAC_KEY, &mut cancel2).expect("sign cancel2");
    let cancel2_ack = daemon.handle_intent_cancel(&cancel2).await;
    assert_eq!(
        cancel2_ack.status,
        GuardianIntentStatus::Cancelled,
        "{cancel2_ack:?}"
    );

    let cancels_a = state_a
        .requests
        .lock()
        .await
        .iter()
        .filter(|r| r["method"] == "eth_cancelBundle")
        .count();
    let cancels_b = state_b
        .requests
        .lock()
        .await
        .iter()
        .filter(|r| r["method"] == "eth_cancelBundle")
        .count();
    assert_eq!(
        cancels_a, 1,
        "acknowledged builder A must not be re-queried"
    );
    assert_eq!(
        cancels_b, 2,
        "failing builder B must be retried until acked"
    );
}

/// `C2-14`: L2 reorg cancellation signs & broadcasts a same-nonce zero-value self-transfer bumped
/// >= 12.5% bounded by `cancel_fee_ceiling`, marks journal `Replaced`, and fails closed if RPC fails.
#[tokio::test]
async fn c2_14_l2_reorg_cancellation_submits_same_nonce_replacement_and_marks_journal_replaced() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("c2-14.redb");
    let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("holder");
    let holder = holder_signer.address();
    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(BASE_NOW)));

    let rpc_state = ConfigurableMockRpc::healthy();
    let rpc_url = spawn_configurable_mock_rpc(Arc::clone(&rpc_state)).await;

    let plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::Base, holder, BASE_NOW + 600),
        CustodyExitArtifact::EoaNativeArg,
    );
    let exe_id = plan.outer_executable.id;

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("open"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig {
            sequencer_rpcs: BTreeMap::from([(Chain::Base, rpc_url)]),
            ..GuardianBroadcasterConfig::default()
        })
        .expect("bc"),
    )
    .expect("daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(clock);
    daemon.register_exit_plan(plan.clone()).expect("reg");

    // 1. Broadcast initial Base exit tx (nonce 0).
    let intent = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        200_000_000_000_000, // 2 gwei priority fee
        plan.exit_plan_digest,
    );
    let ack = daemon.handle_trigger_intent(&intent).await;
    assert_eq!(ack.status, GuardianIntentStatus::Submitted, "{ack:?}");
    let orig_tx_hash = ack.tx_hash.expect("orig hash").to_b256();

    // 2. If L2 RPC fails while submitting the replacement cancel tx, fail closed (NOT Cancelled)!
    rpc_state.fail_send.store(true, Ordering::SeqCst);
    let mut fail_cancel = ProtectionIntentCancel {
        intent_seq: 2,
        chain_id: Chain::Base.chain_id().0,
        reorg_epoch: 2,
        orphaned_block_hash: B256Bytes::from(pin.canonical_block_hash),
        replacement_uuids: Vec::new(),
        expires_at_unix_secs: BASE_NOW + 8,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_intent_cancel(&TEST_HMAC_KEY, &mut fail_cancel).expect("sign");
    let fail_ack = daemon.handle_intent_cancel(&fail_cancel).await;
    assert_ne!(
        fail_ack.status,
        GuardianIntentStatus::Cancelled,
        "L2 cancel must fail closed when replacement tx broadcast fails"
    );

    // 3. Flip L2 RPC healthy and retry cancel -> submits bumped same-nonce self-transfer & marks Replaced!
    rpc_state.fail_send.store(false, Ordering::SeqCst);
    let mut ok_cancel = ProtectionIntentCancel {
        intent_seq: 3,
        chain_id: Chain::Base.chain_id().0,
        reorg_epoch: 2,
        orphaned_block_hash: B256Bytes::from(pin.canonical_block_hash),
        replacement_uuids: Vec::new(),
        expires_at_unix_secs: BASE_NOW + 8,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_intent_cancel(&TEST_HMAC_KEY, &mut ok_cancel).expect("sign");
    let ok_cancel_ack = daemon.handle_intent_cancel(&ok_cancel).await;
    assert_eq!(
        ok_cancel_ack.status,
        GuardianIntentStatus::Cancelled,
        "{ok_cancel_ack:?}"
    );
    let cancel_tx_hash = ok_cancel_ack.tx_hash.expect("cancel tx hash").to_b256();
    drop(daemon);

    // Inspect original tx & replacement cancel tx sent to mock L2 RPC!
    let reqs = rpc_state.requests.lock().await;
    assert_eq!(
        reqs.len(),
        3,
        "orig send + failed cancel + succeeded cancel"
    );
    let decode_raw = |val: &Value| {
        let hex_str = val["params"][0].as_str().expect("hex");
        let raw = hex::decode(hex_str.strip_prefix("0x").unwrap_or(hex_str)).expect("decode hex");
        decode_and_recover_eip1559_raw_rlp(&raw).expect("decode eip1559")
    };
    let (orig_tx, orig_sender, _) = decode_raw(&reqs[0]);
    let (cancel_tx, cancel_sender, recovered_cancel_hash) = decode_raw(&reqs[2]);
    assert_eq!(orig_sender, holder);
    assert_eq!(cancel_sender, holder);
    assert_eq!(recovered_cancel_hash, cancel_tx_hash);
    assert_eq!(cancel_tx.nonce, orig_tx.nonce);
    assert_eq!(cancel_tx.to, TxKind::Call(holder));
    assert_eq!(cancel_tx.value, U256::ZERO);
    assert!(cancel_tx.input.is_empty());
    assert_eq!(cancel_tx.gas_limit, 21_000);
    assert!(
        cancel_tx.max_fee_per_gas
            >= min_replacement_fee_bump(orig_tx.max_fee_per_gas).expect("bump max_fee")
    );
    assert!(
        cancel_tx.max_priority_fee_per_gas
            >= min_replacement_fee_bump(orig_tx.max_priority_fee_per_gas).expect("bump tip")
    );

    // Verify durable journal state = Replaced & nonce lease = ReleasedReplaced!
    let journal = ExecutionJournal::open(&db_path).expect("reopen");
    let (row_id, row_idx) = executable_row(exe_id);
    let entry = journal
        .load_entry(row_id, row_idx)
        .expect("load")
        .expect("entry");
    assert_eq!(
        entry.state,
        TxJournalState::Replaced {
            original_tx_hash: orig_tx_hash,
            replacement_tx_hash: cancel_tx_hash,
            replacement_max_fee_per_gas: cancel_tx.max_fee_per_gas,
        }
    );
    let lease = journal
        .load_nonce_lease(Chain::Base, holder, 0)
        .expect("load lease")
        .expect("lease");
    assert_eq!(lease.status, LeaseStatus::ReleasedReplaced);
}

/// `C2-15`: Re-checking `self.clock.now_unix_secs()` after replay/signing and immediately before
/// broadcast prevents submitting an intent whose deadline elapsed while replaying.
#[tokio::test]
async fn c2_15_deadline_recheck_prevents_broadcasting_intent_expired_during_replay() {
    struct ClockAdvancingReplayDb {
        inner: PinnedReplayDb<OfflineWitnessDb>,
        clock_ticks: Arc<AtomicU64>,
        advance_by_secs: u64,
    }

    impl GuardianReplayState for ClockAdvancingReplayDb {
        type BoundDb<'a> = &'a OfflineWitnessDb;

        fn resolve_for_pin<'a>(
            &'a self,
            pin: &OverlayPin,
        ) -> Result<Self::BoundDb<'a>, GuardianError> {
            let bound = self.inner.resolve_for_pin(pin)?;
            self.clock_ticks
                .fetch_add(self.advance_by_secs, Ordering::SeqCst);
            Ok(bound)
        }
    }

    let dir = TempDir::new().expect("tempdir");
    let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("holder");
    let holder = holder_signer.address();
    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let clock_ticks = Arc::new(AtomicU64::new(BASE_NOW));
    let clock = BroadcastClock::Deterministic(Arc::clone(&clock_ticks));

    let rpc_state = Arc::new(MockHttpState::default());
    let rpc_url = spawn_mock_jsonrpc_server(Arc::clone(&rpc_state)).await;

    let plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::Base, holder, BASE_NOW + 600),
        CustodyExitArtifact::EoaNativeArg,
    );
    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("c2-15.redb")).expect("open"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        ClockAdvancingReplayDb {
            inner: make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
            clock_ticks,
            advance_by_secs: 20, // pushes clock strictly past intent expires_at (BASE_NOW + 5)!
        },
        GuardianBroadcaster::new(GuardianBroadcasterConfig {
            sequencer_rpcs: BTreeMap::from([(Chain::Base, rpc_url)]),
            ..GuardianBroadcasterConfig::default()
        })
        .expect("bc"),
    )
    .expect("daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(clock);
    daemon.register_exit_plan(plan.clone()).expect("reg");

    let intent = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 5,
        500_000_000_000_000,
        plan.exit_plan_digest,
    );
    let ack = daemon.handle_trigger_intent(&intent).await;
    assert_eq!(ack.status, GuardianIntentStatus::RejectedExpired, "{ack:?}");
    assert_eq!(ack.diag_code, Some(9130));
    assert!(
        rpc_state.requests.lock().await.is_empty(),
        "expired intent MUST NEVER reach HTTP broadcast"
    );
}

/// `C2-16`: Arbitrum replay uses genuine `ChainSimulator::ArbitrumOne` with Nitro DA posting gas
/// accounting (rejecting a sender who can cover L2 gas alone but not Nitro L1 calldata posting).
#[tokio::test]
async fn c2_16_arbitrum_replay_uses_nitro_simulator_and_enforces_posting_fee_balance() {
    let dir = TempDir::new().expect("tempdir");
    let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("holder");
    let holder = holder_signer.address();
    let pin = pin_for_chain(Chain::ArbitrumOne, BASE_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(BASE_NOW)));

    let rpc_state = Arc::new(MockHttpState::default());
    let rpc_url = spawn_mock_jsonrpc_server(Arc::clone(&rpc_state)).await;

    let mut arb_cfg = test_daemon_config(Chain::ArbitrumOne);
    arb_cfg.arbitrum_da_model = Some(RollupDaModel::ArbitrumNitro {
        l1_base_fee_estimate_wei: 100_000_000_000, // 100 gwei L1 base fee
        per_l1_calldata_byte_wei: 1_600_000_000_000, // 1600 gwei per compressed L1 byte
        l2_base_fee_wei: 1_000_000_000,            // 1 gwei L2 base fee
        brotli_level: 1,
        collects_tips: true,
    });

    let plan = make_registered_plan(
        Chain::ArbitrumOne,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::ArbitrumOne, holder, BASE_NOW + 600),
        CustodyExitArtifact::EoaNativeArg,
    );

    // Fund sender with ONLY enough for raw L2 gas (`100_000 * 10 gwei = 0.001 ETH`), which would
    // falsely pass on a mainnet simulator but MUST fail under genuine Arbitrum Nitro DA posting!
    let mut low_bal_snap = OfflineWitnessSnapshot::new();
    low_bal_snap.insert_eoa(holder, U256::from(1_000_000_000_000_000u128), 0);
    let _ = low_bal_snap.insert_contract(TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE, U256::ZERO, 1);

    let mut low_daemon = GuardianDaemon::new(
        arb_cfg,
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("c2-16-low.redb")).expect("open"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        PinnedReplayDb::new(
            pin,
            OfflineWitnessDb::new(low_bal_snap, WitnessMissPolicy::AllowEmptyAccountLookup),
        ),
        GuardianBroadcaster::new(GuardianBroadcasterConfig {
            sequencer_rpcs: BTreeMap::from([(Chain::ArbitrumOne, rpc_url)]),
            ..GuardianBroadcasterConfig::default()
        })
        .expect("bc"),
    )
    .expect("daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(clock);
    low_daemon.register_exit_plan(plan.clone()).expect("reg");

    let intent = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        150_000_000_000_000,
        plan.exit_plan_digest,
    );
    let ack = low_daemon.handle_trigger_intent(&intent).await;
    assert_eq!(
        ack.status,
        GuardianIntentStatus::RejectedGateFailed,
        "Arbitrum Nitro replay must fail when sender lacks Nitro L1 posting fee balance: {ack:?}"
    );
    assert!(rpc_state.requests.lock().await.is_empty());
}

/// `C2-18`: Safe Path A rejects `SafeTx::Rejection` nonce-burn transactions with `DiagCode::E7106`.
#[test]
fn c2_18_safe_path_a_rejects_safe_tx_rejection_nonce_burn() {
    let submitter = LocalPrivateKeySigner::random_ephemeral().expect("submitter");
    let owner = LocalPrivateKeySigner::random_ephemeral().expect("owner");
    let safe_pin = SafePin {
        address: SAFE_ADDR,
        version: SafeVersion::V1_4_1,
        singleton: TARGET_EXIT_CONTRACT,
        singleton_codehash: B256::repeat_byte(0x51),
        proxy_codehash: B256::repeat_byte(0x52),
        owners: BTreeMap::from([(owner.address(), AccountCode::Empty)]),
        threshold: 1,
        tx_guard: Address::ZERO,
        modules: BTreeSet::new(),
        fallback_handler: Address::ZERO,
        nonce: U256::from(1u64),
    };
    let safe_tx = SafeTx::Rejection;
    let safe_tx_hash = compute_safe_eip712_tx_hash(Chain::Base, &safe_pin, &safe_tx);
    let owner_addr = owner.address();
    let owner_sig = ExecutionSigner::LocalPrivateKey(owner)
        .sign_prehash(&safe_tx_hash)
        .expect("sign");

    let rejection_artifact = SafePreSignedArtifact {
        safe_executable: SafeExecutable {
            safe: safe_pin,
            submitter: submitter.address(),
            tx: safe_tx,
            safe_tx_hash,
            inner: Vec::new(),
        },
        owner_signatures: vec![SafeOwnerSignature {
            owner: owner_addr,
            signature: owner_sig,
        }],
        deadline: BASE_NOW + 600,
        bounds: Vec::new(),
    };

    assert_eq!(
        encode_safe_exec_transaction_calldata(&rejection_artifact)
            .unwrap_err()
            .diag_code(),
        DiagCode::E7106
    );

    let mut snap = OfflineWitnessSnapshot::new();
    seed_safe_live_state(&mut snap, SAFE_ADDR, STOP_RUNTIME_CODE, &[], Address::ZERO);
    let _ = snap.insert_contract(
        HPM_POST_CONDITION_GUARD_V2_ADDRESS,
        HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
        U256::ZERO,
        1,
    );
    let live_db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
    let dummy_outer = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        SAFE_ADDR,
        submitter.address(),
        SAFE_ADDR,
        Vec::new(),
        CustodyExitArtifact::Unsigned,
    )
    .outer_executable;
    assert_eq!(
        verify_safe_presigned_path_a(
            &SafePreSignedConfig::new(SAFE_ADDR),
            Chain::Base,
            &live_db,
            &rejection_artifact,
            &dummy_outer,
            BASE_NOW
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );
}

/// `C2-19`: Tier-0 unsigned `Envelope::Safe` export replays via Safe `DELEGATECALL` context
/// (`msg.sender == SAFE_ADDR` inside inner targets) using the real non-zero `submitter` nonce.
#[tokio::test]
async fn c2_19_tier0_unsigned_safe_export_replays_through_safe_with_real_submitter_nonce() {
    let dir = TempDir::new().expect("tempdir");
    let submitter = address!("0x1919191919191919191919191919191919191919");
    let multisend_addr = address!("0x2929292929292929292929292929292929292929");
    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(BASE_NOW)));

    // TARGET_EXIT_CONTRACT reverts unless `CALLER == SAFE_ADDR`!
    let mut caller_check_code = Vec::new();
    caller_check_code.push(0x33); // CALLER
    caller_check_code.push(0x73); // PUSH20 SAFE_ADDR
    caller_check_code.extend_from_slice(SAFE_ADDR.as_slice());
    caller_check_code.extend_from_slice(&[
        0x14, 0x60, 0x1f, 0x57, 0x60, 0x00, 0x60, 0x00, 0xfd, 0x5b, 0x00,
    ]);

    // Minimal MultiSend contract executing `CALL(gas, TARGET_EXIT_CONTRACT, 0, 0, 0, 0, 0)` and
    // reverting if inner CALL returns 0. Only succeeds when DELEGATECALLed by SAFE_ADDR!
    let mut multisend_code = Vec::new();
    multisend_code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00]);
    multisend_code.push(0x73); // PUSH20 TARGET_EXIT_CONTRACT
    multisend_code.extend_from_slice(TARGET_EXIT_CONTRACT.as_slice());
    multisend_code.extend_from_slice(&[
        0x5a, 0xf1, 0x60, 0x29, 0x57, 0x60, 0x00, 0x60, 0x00, 0xfd, 0x5b, 0x00,
    ]);

    let mut snap = OfflineWitnessSnapshot::new();
    // Submitter has NON-ZERO nonce = 7!
    snap.insert_eoa(submitter, U256::from(10_000_000_000_000_000_000u128), 7);
    seed_safe_live_state(&mut snap, SAFE_ADDR, STOP_RUNTIME_CODE, &[], Address::ZERO);
    let _ = snap.insert_contract(multisend_addr, &multisend_code, U256::ZERO, 1);
    let _ = snap.insert_contract(TARGET_EXIT_CONTRACT, &caller_check_code, U256::ZERO, 1);

    let safe_pin = SafePin {
        address: SAFE_ADDR,
        version: SafeVersion::V1_4_1,
        singleton: multisend_addr,
        singleton_codehash: B256::repeat_byte(0x51),
        proxy_codehash: B256::repeat_byte(0x52),
        owners: BTreeMap::from([(submitter, AccountCode::Empty)]),
        threshold: 1,
        tx_guard: Address::ZERO,
        modules: BTreeSet::new(),
        fallback_handler: Address::ZERO,
        nonce: U256::from(2u64),
    };
    let inner = vec![MultiSendCall {
        to: TARGET_EXIT_CONTRACT,
        value: U256::ZERO,
        data: AlloyBytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd]),
    }];
    let safe_tx = SafeTx::Batch {
        multisend: multisend_addr,
        data: encode_safe_multisend_calldata(&inner),
    };
    let safe_tx_hash = compute_safe_eip712_tx_hash(Chain::Base, &safe_pin, &safe_tx);

    let mut plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        SAFE_ADDR,
        submitter,
        SAFE_ADDR,
        Vec::new(),
        CustodyExitArtifact::Unsigned,
    );
    plan.outer_executable.envelope = Envelope::Safe(Box::new(SafeExecutable {
        safe: safe_pin,
        submitter,
        tx: safe_tx,
        safe_tx_hash,
        inner,
    }));
    recompute_plan_commitments(&mut plan);

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("c2-19.redb")).expect("open"),
        GuardianCustodyPolicy::UnsignedOnly { output_dir: None },
        PinnedReplayDb::new(
            pin,
            OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup),
        ),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("bc"),
    )
    .expect("daemon")
    .with_clock(clock);
    daemon
        .register_exit_plan(plan.clone())
        .expect("reg safe t0");

    let intent = make_trigger_intent_with_digest(
        1,
        pin,
        SAFE_ADDR,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
        plan.exit_plan_digest,
    );
    let ack = daemon.handle_trigger_intent(&intent).await;
    assert_eq!(
        ack.status,
        GuardianIntentStatus::Accepted,
        "Tier-0 Safe export must replay through Safe DELEGATECALL with submitter nonce 7: {ack:?}"
    );
}

/// `C2-20`: Makina Tier 1 policy enforces `MakinaLeafGuardConfig::expected_holder` against the
/// registered exit plan holder, failing closed with `DiagCode::E5015` on mismatch.
#[tokio::test]
async fn c2_20_makina_tier1_enforces_expected_holder() {
    let dir = TempDir::new().expect("tempdir");
    let submitter = LocalPrivateKeySigner::random_ephemeral().expect("submitter");
    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(BASE_NOW)));

    let cmds = vec![B256::repeat_byte(0xA1)];
    let state = vec![Bytes::from_static(&[0x01; 32])];
    let bitmap: u128 = 1u128 << 127;
    let leaf = compute_guardian_medici_v1_leaf(&cmds, &state, bitmap).expect("leaf");
    let makina_cfg = MakinaLeafGuardConfig {
        caliber_address: CALIBER_ADDR,
        active_merkle_root: leaf,
        dialect: MakinaDialect::MediciV1,
        expected_holder: CALIBER_ADDR,
        require_paired_accounting: false,
        allowed_position_ids: BTreeSet::new(),
    };
    let art = MakinaCaliberLeafArtifact {
        dialect: MakinaDialect::MediciV1,
        caliber_address: CALIBER_ADDR,
        commands: cmds,
        state,
        checked_bitmap: bitmap,
        merkle_proof: Vec::new(),
        dispatch: None,
    };
    // Plan declares `holder = SAFE_ADDR` != `makina_cfg.expected_holder (CALIBER_ADDR)`!
    let mismatched_holder_plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        SAFE_ADDR,
        submitter.address(),
        CALIBER_ADDR,
        Vec::new(),
        CustodyExitArtifact::MakinaLeaf(art),
    );

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("c2-20.redb")).expect("open"),
        GuardianCustodyPolicy::MakinaCaliberLeaf(makina_cfg),
        make_pinned_witness_db(pin, submitter.address(), CALIBER_ADDR, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("bc"),
    )
    .expect("daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(submitter))
    .with_clock(clock);
    daemon
        .register_exit_plan(mismatched_holder_plan.clone())
        .expect("reg");

    let intent = make_trigger_intent_with_digest(
        1,
        pin,
        SAFE_ADDR,
        GuardianCustodyTier::Tier1MakinaLeaf,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
        mismatched_holder_plan.exit_plan_digest,
    );
    let ack = daemon.handle_trigger_intent(&intent).await;
    assert_eq!(ack.status, GuardianIntentStatus::RejectedGateFailed);
    assert_eq!(ack.diag_code, Some(5015));
}

/// `C2-22`: Safe Path B verifies `Eip1967Beacon` module proxies by resolving `EIP1967_BEACON_SLOT`,
/// verifying `beacon_address` + `beacon_codehash`, calling `beacon.implementation()`, and checking
/// the live implementation codehash (rejecting any swapped beacon or implementation with `E7106`).
#[test]
fn c2_22_safe_path_b_beacon_proxy_resolves_beacon_slot_and_implementation_view() {
    use sha2::{Digest as _, Sha256};

    let submitter = address!("0x2222222222222222222222222222222222222222");
    let beacon_addr = address!("0x4646464646464646464646464646464646464646");
    let rogue_impl = address!("0x4747474747474747474747474747474747474747");

    // EVM bytecode returning ABI-encoded `addr` (32 bytes) on any call (`implementation()`).
    let build_beacon_code = |impl_addr: Address| {
        let mut code = Vec::with_capacity(29);
        code.push(0x73); // PUSH20 impl_addr
        code.extend_from_slice(impl_addr.as_slice());
        code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
        code
    };
    let good_beacon_code = build_beacon_code(MODULE_IMPL_ADDR);
    let rogue_beacon_code = build_beacon_code(rogue_impl);

    let proxy_hash = keccak256(MODULE_PROXY_CODE);
    let beacon_hash = keccak256(&good_beacon_code);
    let impl_hash = keccak256(MODULE_IMPL_CODE);

    let abi_json = "[]".to_owned();
    let abi_sha = hex::encode(Sha256::digest(abi_json.as_bytes()));
    let manifest_json = serde_json::to_string(&json!({
        "schema_version": "1.0.0",
        "hash_algorithm": "sha256",
        "codehash_algorithm": "keccak256",
        "verification_policy": "fail_closed",
        "verified_blocks": { "8453": 25_000_000 },
        "standards": [],
        "contracts": [
            {
                "id": "safe_beacon_module_test",
                "protocol": "hpm-safe-sentinel",
                "version": "1.0.0",
                "tier": 1,
                "archetype": "ExecutionBatcher",
                "chain_id": 8453,
                "chain_name": "base",
                "address": MODULE_ADDR.to_checksum(None),
                "abi_path": "abis/test/SafeBeaconModule.json",
                "abi_sha256": abi_sha,
                "abi_entries": 0,
                "abi_source": "synthetic-test:exact_match",
                "codehash": format!("{proxy_hash:#x}"),
                "proxy_kind": "Eip1967Beacon",
                "beacon_address": beacon_addr.to_checksum(None),
                "beacon_codehash": format!("{beacon_hash:#x}"),
                "implementation": MODULE_IMPL_ADDR.to_checksum(None),
                "implementation_codehash": format!("{impl_hash:#x}"),
                "verified_at_block": 25_000_000,
                "verified_rpc": "local-witness",
                "source_repo": "hpm/test"
            }
        ]
    }))
    .expect("serialize beacon manifest");
    let abis = BTreeMap::from([("abis/test/SafeBeaconModule.json".to_owned(), abi_json)]);
    let registry = ContractRegistry::from_in_memory(&manifest_json, &abis).expect("load registry");

    let exit_sel = [0xde, 0xad, 0xbe, 0xef];
    let mut cfg = SafePinnedModuleConfig::disabled(SAFE_ADDR, MODULE_ADDR, proxy_hash);
    cfg.enabled = true;
    cfg.allowed_module_impl_codehash = Some(impl_hash);
    cfg.allowed_targets_and_selectors
        .insert((TARGET_EXIT_CONTRACT, exit_sel));

    let artifact = SafeModuleExitArtifact {
        safe: SafePin {
            address: SAFE_ADDR,
            version: SafeVersion::V1_4_1,
            singleton: TARGET_EXIT_CONTRACT,
            singleton_codehash: B256::repeat_byte(0x51),
            proxy_codehash: B256::repeat_byte(0x52),
            owners: BTreeMap::from([(submitter, AccountCode::Empty)]),
            threshold: 1,
            tx_guard: Address::ZERO,
            modules: BTreeSet::from([MODULE_ADDR]),
            fallback_handler: Address::ZERO,
            nonce: U256::from(1u64),
        },
        module_address: MODULE_ADDR,
        inner_calls: vec![
            MultiSendCall {
                to: HPM_POST_CONDITION_GUARD_V2_ADDRESS,
                value: U256::ZERO,
                data: AlloyBytes::copy_from_slice(&GUARD_V2_PRECONDITION_SELECTORS[0]),
            },
            MultiSendCall {
                to: TARGET_EXIT_CONTRACT,
                value: U256::ZERO,
                data: AlloyBytes::copy_from_slice(&exit_sel),
            },
            MultiSendCall {
                to: HPM_POST_CONDITION_GUARD_V2_ADDRESS,
                value: U256::ZERO,
                data: AlloyBytes::copy_from_slice(&GUARD_V2_POSTCONDITION_SELECTORS[0]),
            },
        ],
        bounds: vec![StepBound {
            bound: BoundKind::Recipient { address: SAFE_ADDR },
            mode: EnforcementMode::NativeArg {
                call: 1,
                path: ArgPath::new("recipient").expect("path"),
            },
        }],
    };
    let plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        SAFE_ADDR,
        submitter,
        MODULE_ADDR,
        Vec::new(),
        CustodyExitArtifact::SafePinnedModule(artifact.clone()),
    );

    let build_beacon_db = |live_beacon_code: &[u8], live_impl_code: &[u8]| {
        let mut snap = OfflineWitnessSnapshot::new();
        seed_safe_live_state(
            &mut snap,
            SAFE_ADDR,
            STOP_RUNTIME_CODE,
            &[MODULE_ADDR],
            Address::ZERO,
        );
        let _ = snap.insert_contract(MODULE_ADDR, MODULE_PROXY_CODE, U256::ZERO, 1);
        snap.insert_storage(
            MODULE_ADDR,
            U256::from_be_bytes(EIP1967_BEACON_SLOT.0),
            address_to_storage_word(beacon_addr),
        );
        let _ = snap.insert_contract(beacon_addr, live_beacon_code, U256::ZERO, 1);
        let _ = snap.insert_contract(MODULE_IMPL_ADDR, live_impl_code, U256::ZERO, 1);
        let _ = snap.insert_contract(rogue_impl, MODULE_IMPL_CODE, U256::ZERO, 1);
        let _ = snap.insert_contract(
            HPM_POST_CONDITION_GUARD_V2_ADDRESS,
            HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
            U256::ZERO,
            1,
        );
        OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup)
    };

    // Valid beacon proxy -> PASSES!
    let good_db = build_beacon_db(&good_beacon_code, MODULE_IMPL_CODE);
    verify_safe_pinned_module_path_b(
        &cfg,
        Chain::Base,
        &registry,
        &good_db,
        &artifact,
        &plan.outer_executable,
    )
    .expect("valid EIP-1967 beacon Safe module passes");

    // Beacon swapped to return rogue implementation -> E7106!
    let rogue_beacon_db = build_beacon_db(&rogue_beacon_code, MODULE_IMPL_CODE);
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg,
            Chain::Base,
            &registry,
            &rogue_beacon_db,
            &artifact,
            &plan.outer_executable
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );

    // Implementation runtime bytecode swapped behind unchanged beacon -> E7106!
    let drifted_impl_db = build_beacon_db(&good_beacon_code, STOP_RUNTIME_CODE);
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg,
            Chain::Base,
            &registry,
            &drifted_impl_db,
            &artifact,
            &plan.outer_executable
        )
        .unwrap_err()
        .diag_code(),
        DiagCode::E7106
    );
}

/// `C2-23`: A stalled builder HTTP connection during a trigger does NOT block new UDS accepts,
/// concurrent `ProtectionIntentCancel` messages, or clean `shutdown_rx` termination.
#[tokio::test]
async fn c2_23_stalled_builder_does_not_block_accepts_concurrent_cancel_or_shutdown() {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("c2-23.sock");
    let db_path = dir.path().join("c2-23.redb");
    let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("holder");
    let holder = holder_signer.address();
    let pin = pin_for_chain(Chain::EthereumMainnet, MAINNET_NOW);
    let uuid = [0x77u8; 16];

    // Mock builder stalls `eth_sendBundle` indefinitely while replying immediately to `eth_cancelBundle`.
    let (builder_state, release_stall) = ConfigurableMockRpc::stalling_send();
    let builder_url = spawn_configurable_mock_rpc(Arc::clone(&builder_state)).await;

    let listener = SecureUdsListener::bind(
        &sock_path,
        PeerUidAllowlist::same_effective_uid().expect("euid"),
    )
    .expect("bind");

    let plan = make_registered_plan(
        Chain::EthereumMainnet,
        MAINNET_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::EthereumMainnet, holder, MAINNET_NOW + 600),
        CustodyExitArtifact::EoaNativeArg,
    );
    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::EthereumMainnet),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("open"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        make_pinned_witness_db(pin, holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig {
            ethereum_builders: vec![builder_url],
            ethereum_bundle_method: L1BuilderMethod::EthSendBundle,
            request_timeout_ms: 30_000,
            ..GuardianBroadcasterConfig::default()
        })
        .expect("bc"),
    )
    .expect("daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        MAINNET_NOW,
    ))));
    daemon.register_exit_plan(plan.clone()).expect("reg");

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(async move {
        daemon
            .run_until_shutdown(&listener, &mut shutdown_rx)
            .await
            .expect("daemon clean shutdown");
    });

    // Connection 1 sends Trigger (seq 1) -> enters stalled HTTP `eth_sendBundle`!
    let mut trigger_intent = make_trigger_intent_with_digest(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L1PrivateStandaloneCredible,
        MAINNET_NOW + 10,
        500_000_000_000_000,
        plan.exit_plan_digest,
    );
    trigger_intent.replacement_uuid = Some(uuid);
    sign_trigger_intent(&TEST_HMAC_KEY, &mut trigger_intent).expect("re-sign");
    let sock_for_trigger = sock_path.clone();
    let trigger_task = tokio::spawn(async move {
        let mut stream = UnixStream::connect(&sock_for_trigger)
            .await
            .expect("connect trigger");
        write_hpmx_rkyv(
            &mut stream,
            GUARDIAN_LANE_TRIGGER_INTENT,
            HPMX_FLAG_REQUEST,
            &trigger_intent,
            MAX_GUARDIAN_FRAME_BYTES,
        )
        .await
        .expect("write trigger");
        let _ = read_hpmx_frame(&mut stream, MAX_GUARDIAN_FRAME_BYTES).await;
    });

    // Wait briefly until the stalled `eth_sendBundle` request has reached the mock builder.
    for _ in 0..50 {
        if !builder_state.requests.lock().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !builder_state.requests.lock().await.is_empty(),
        "trigger must have reached stalled mock builder"
    );

    // Connection 2 sends `ProtectionIntentCancel` (seq 2) WHILE Trigger 1 is STILL STALLED!
    // MUST complete promptly (< 2s) and return `Cancelled`!
    let mut cancel = ProtectionIntentCancel {
        intent_seq: 2,
        chain_id: Chain::EthereumMainnet.chain_id().0,
        reorg_epoch: 2,
        orphaned_block_hash: B256Bytes::from(pin.canonical_block_hash),
        replacement_uuids: vec![uuid],
        expires_at_unix_secs: MAINNET_NOW + 8,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_intent_cancel(&TEST_HMAC_KEY, &mut cancel).expect("sign cancel");
    let cancel_ack = tokio::time::timeout(
        Duration::from_secs(2),
        send_cancel_over_uds(&sock_path, &cancel),
    )
    .await
    .expect("concurrent cancel must NOT be blocked by stalled builder");
    assert_eq!(cancel_ack.status, GuardianIntentStatus::Cancelled);

    // Signal shutdown WHILE Trigger 1 is STILL STALLED -> daemon MUST exit cleanly within < 2s!
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("shutdown must NOT be blocked by stalled builder")
        .expect("server join");

    release_stall.notify_waiters();
    let _ = trigger_task.await;
}

// ============================================================================
// Wave 3 Rank #7: Batched L2 Reorg Cancellation + Atomic Journal Commit (`C2-14`)
// ============================================================================

#[derive(Clone, Copy)]
enum L2BatchMockMode {
    Healthy,
    FailBatchPosition(usize),
    Http500OnSend,
    OutOfOrderResponses,
    DuplicateId(u64),
    MissingId(u64),
    RejectArraysHttp400,
    RejectArraysJsonRpc32600,
}

struct L2BatchMockState {
    mode: AsyncMutex<L2BatchMockMode>,
    probe_http_posts: AtomicUsize,
    send_http_posts: AtomicUsize,
    saw_send_batch_array: AtomicBool,
    saw_send_single_object: AtomicBool,
    submitted_tx_hashes: AsyncMutex<Vec<B256>>,
}

impl Default for L2BatchMockState {
    fn default() -> Self {
        Self {
            mode: AsyncMutex::new(L2BatchMockMode::Healthy),
            probe_http_posts: AtomicUsize::new(0),
            send_http_posts: AtomicUsize::new(0),
            saw_send_batch_array: AtomicBool::new(false),
            saw_send_single_object: AtomicBool::new(false),
            submitted_tx_hashes: AsyncMutex::new(Vec::new()),
        }
    }
}

async fn handle_l2_batch_mock_request(
    parsed: &Value,
    mode: L2BatchMockMode,
    st: &L2BatchMockState,
) -> (&'static str, String) {
    let is_send = parsed.as_array().map_or_else(
        || parsed.get("method").and_then(Value::as_str) == Some("eth_sendRawTransaction"),
        |arr| {
            arr.iter().any(|item| {
                item.get("method").and_then(Value::as_str) == Some("eth_sendRawTransaction")
            })
        },
    );
    let is_probe = parsed.as_array().is_some_and(|arr| {
        !arr.is_empty()
            && arr
                .iter()
                .all(|item| item.get("method").and_then(Value::as_str) == Some("eth_chainId"))
    });
    if is_probe {
        st.probe_http_posts.fetch_add(1, Ordering::SeqCst);
    }
    if is_send {
        st.send_http_posts.fetch_add(1, Ordering::SeqCst);
    }

    if is_send && matches!(mode, L2BatchMockMode::Http500OnSend) {
        return (
            "500 Internal Server Error",
            r#"{"error":"sequencer overloaded"}"#.to_owned(),
        );
    }

    if parsed.is_array() {
        if is_send {
            st.saw_send_batch_array.store(true, Ordering::SeqCst);
        }
        match mode {
            L2BatchMockMode::RejectArraysHttp400 => {
                return (
                    "400 Bad Request",
                    r#"{"error":"batch requests not supported"}"#.to_owned(),
                );
            }
            L2BatchMockMode::RejectArraysJsonRpc32600 => {
                return (
                    "200 OK",
                    json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32600, "message": "Invalid Request: batch disabled" }
                    })
                    .to_string(),
                );
            }
            _ => {}
        }
    } else if is_send {
        st.saw_send_single_object.store(true, Ordering::SeqCst);
    }

    let make_ok = |id: &Value, item: &Value| -> (Value, Option<B256>) {
        let method = item.get("method").and_then(Value::as_str).unwrap_or("");
        if method == "eth_chainId" {
            return (
                json!({ "jsonrpc": "2.0", "id": id, "result": "0x2105" }),
                None,
            );
        }
        let hex_str = item
            .get("params")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .unwrap_or("0x");
        let raw = hex::decode(hex_str.strip_prefix("0x").unwrap_or(hex_str)).unwrap_or_default();
        let hash = keccak256(&raw);
        (
            json!({ "jsonrpc": "2.0", "id": id, "result": format!("{hash:#x}") }),
            Some(hash),
        )
    };

    let resp_val = if let Some(arr) = parsed.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            let id = item.get("id").cloned().unwrap_or_else(|| json!(1));
            let id_u64 = id.as_u64().unwrap_or(0);
            if is_send
                && let L2BatchMockMode::MissingId(skip_id) = mode
                && id_u64 == skip_id
            {
                continue;
            }
            if is_send
                && let L2BatchMockMode::FailBatchPosition(fail_pos) = mode
                && idx == fail_pos
            {
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": "replacement tx rejected" }
                }));
                continue;
            }
            let (ok_val, maybe_hash) = make_ok(&id, item);
            if let Some(hash) = maybe_hash {
                st.submitted_tx_hashes.lock().await.push(hash);
            }
            out.push(ok_val.clone());
            if is_send
                && let L2BatchMockMode::DuplicateId(dup_id) = mode
                && id_u64 == dup_id
            {
                out.push(ok_val);
            }
        }
        if is_send && matches!(mode, L2BatchMockMode::OutOfOrderResponses) {
            out.reverse();
        }
        Value::Array(out)
    } else {
        let id = parsed.get("id").cloned().unwrap_or_else(|| json!(1));
        let (ok_val, maybe_hash) = make_ok(&id, parsed);
        if let Some(hash) = maybe_hash {
            st.submitted_tx_hashes.lock().await.push(hash);
        }
        ok_val
    };

    ("200 OK", resp_val.to_string())
}

async fn spawn_l2_batch_mock_rpc(state: Arc<L2BatchMockState>) -> Result<Url, String> {
    use tokio::io::AsyncBufReadExt;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind l2 batch mock: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("local addr: {e}"))?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut reader = tokio::io::BufReader::new(&mut stream);
                let mut line = String::new();
                let mut content_length: Option<usize> = None;
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse::<usize>().ok();
                    }
                    line.clear();
                }
                let Some(len) = content_length else {
                    return;
                };
                let mut body = vec![0u8; len];
                if reader.read_exact(&mut body).await.is_err() {
                    return;
                }
                let parsed: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
                let mode = *st.mode.lock().await;
                let (status_line, resp_body) =
                    handle_l2_batch_mock_request(&parsed, mode, &st).await;
                let http = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(http.as_bytes()).await;
            });
        }
    });
    Url::parse(&format!("http://{addr}/")).map_err(|e| e.to_string())
}

struct MultiNonceL2ReplayState {
    expected_pin: OverlayPin,
    holder: Address,
    nonce: Arc<AtomicU64>,
    inner: OfflineWitnessDb,
}

struct MultiNonceL2BoundDb<'a> {
    holder: Address,
    nonce: u64,
    inner: &'a OfflineWitnessDb,
}

impl hpm_sim::SimStateRead for MultiNonceL2BoundDb<'_> {
    fn basic_account(
        &self,
        address: Address,
    ) -> Result<Option<hpm_sim::SimAccountInfo>, hpm_sim::SimError> {
        let mut acct = self.inner.basic_account(address)?;
        if address == self.holder
            && let Some(info) = acct.as_mut()
        {
            info.nonce = self.nonce;
        }
        Ok(acct)
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<hpm_sim::SimBytecode, hpm_sim::SimError> {
        self.inner.code_by_hash(code_hash)
    }

    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, hpm_sim::SimError> {
        self.inner.storage_at(address, slot)
    }

    fn block_hash(&self, number: u64) -> Result<B256, hpm_sim::SimError> {
        self.inner.block_hash(number)
    }
}

impl GuardianReplayState for MultiNonceL2ReplayState {
    type BoundDb<'a> = MultiNonceL2BoundDb<'a>;

    fn resolve_for_pin<'a>(&'a self, pin: &OverlayPin) -> Result<Self::BoundDb<'a>, GuardianError> {
        if *pin != self.expected_pin {
            return Err(GuardianError::IntentMismatch("pin mismatch".to_owned()));
        }
        Ok(MultiNonceL2BoundDb {
            holder: self.holder,
            nonce: self.nonce.load(Ordering::SeqCst),
            inner: &self.inner,
        })
    }
}

fn make_l2_plan_with_nonce(holder: Address, nonce: u64) -> RegisteredExitPlan {
    let mut plan = make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::Base, holder, BASE_NOW + 600),
        CustodyExitArtifact::EoaNativeArg,
    );
    if let Envelope::Eoa(ref mut tx) = plan.outer_executable.envelope {
        tx.nonce = nonce;
    }
    let mut intent_bytes = [0xD1u8; 32];
    if let Some(tail) = intent_bytes.get_mut(24..32) {
        tail.copy_from_slice(&nonce.to_be_bytes());
    }
    plan.approval.intent_id = IntentId(B256::from(intent_bytes));
    recompute_plan_commitments(&mut plan);
    plan
}

#[tokio::test]
async fn l2_reorg_cancel_batch_partial_failure_commits_succeeded_atomically_and_preserves_c2_14() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("l2_partial_cancel.redb");
    let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("holder");
    let holder = holder_signer.address();
    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(BASE_NOW)));

    let rpc_state = Arc::new(L2BatchMockState::default());
    let rpc_url = spawn_l2_batch_mock_rpc(Arc::clone(&rpc_state))
        .await
        .expect("spawn l2 batch mock");

    let nonce_atom = Arc::new(AtomicU64::new(0));
    let replay = MultiNonceL2ReplayState {
        expected_pin: pin,
        holder,
        nonce: Arc::clone(&nonce_atom),
        inner: make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
    };

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("open"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        replay,
        GuardianBroadcaster::new(GuardianBroadcasterConfig {
            sequencer_rpcs: BTreeMap::from([(Chain::Base, rpc_url)]),
            ..GuardianBroadcasterConfig::default()
        })
        .expect("bc"),
    )
    .expect("daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(clock);

    // Submit 3 distinct active Base exits pinned to the same block (nonces 0, 1, 2).
    let mut exe_ids = Vec::new();
    for nonce in 0..3u64 {
        let plan = make_l2_plan_with_nonce(holder, nonce);
        let exe_id = plan.outer_executable.id;
        let digest = plan.exit_plan_digest;
        daemon.register_exit_plan(plan).expect("reg");
        nonce_atom.store(nonce, Ordering::SeqCst);
        let intent = make_trigger_intent_with_digest(
            nonce.saturating_add(1),
            pin,
            holder,
            GuardianCustodyTier::Tier2EoaGuardian,
            BundleConditioningMode::L2SequencerPga,
            BASE_NOW + 10,
            200_000_000_000_000,
            digest,
        );
        let ack = daemon.handle_trigger_intent(&intent).await;
        assert_eq!(ack.status, GuardianIntentStatus::Submitted, "{ack:?}");
        exe_ids.push(exe_id);
    }

    // Active L2 exits are ordered by key `(chain_id || block_hash || executable_id)`.
    let mut sorted_exe_ids = exe_ids.clone();
    sorted_exe_ids.sort_by_key(|id| id.0);
    let failed_exe_id = *sorted_exe_ids.get(1).expect("middle exe id");
    let ok_exe_0 = *sorted_exe_ids.first().expect("first exe id");
    let ok_exe_2 = *sorted_exe_ids.get(2).expect("third exe id");

    // Inject partial batch failure on batch position 1 (position 0 & 2 succeed, position 1 fails).
    rpc_state.probe_http_posts.store(0, Ordering::SeqCst);
    rpc_state.send_http_posts.store(0, Ordering::SeqCst);
    rpc_state
        .saw_send_batch_array
        .store(false, Ordering::SeqCst);
    *rpc_state.mode.lock().await = L2BatchMockMode::FailBatchPosition(1);

    let mut partial_cancel = ProtectionIntentCancel {
        intent_seq: 4,
        chain_id: Chain::Base.chain_id().0,
        reorg_epoch: 2,
        orphaned_block_hash: B256Bytes::from(pin.canonical_block_hash),
        replacement_uuids: Vec::new(),
        expires_at_unix_secs: BASE_NOW + 8,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_intent_cancel(&TEST_HMAC_KEY, &mut partial_cancel).expect("sign cancel");
    let partial_ack = daemon.handle_intent_cancel(&partial_cancel).await;
    assert_ne!(
        partial_ack.status,
        GuardianIntentStatus::Cancelled,
        "partial L2 cancel failure must fail closed: {partial_ack:?}"
    );
    assert!(
        partial_ack.detail.contains("2 replaced, 1 failed"),
        "partial cancel must report exact succeeded/failed counts: {}",
        partial_ack.detail
    );
    assert_eq!(
        rpc_state.probe_http_posts.load(Ordering::SeqCst),
        1,
        "cold guardian probes batch capability once via read-only eth_chainId"
    );
    assert_eq!(
        rpc_state.send_http_posts.load(Ordering::SeqCst),
        1,
        "all 3 cancels sent in 1 JSON-RPC batch HTTP POST with ZERO retry"
    );
    assert!(
        rpc_state.saw_send_batch_array.load(Ordering::SeqCst),
        "3 L2 cancels must use JSON-RPC batch array"
    );

    // Inspect durable journal: succeeded 0 & 2 are Replaced (ReleasedReplaced); failed 1 stays Broadcasted (Active)!
    for ok_id in [ok_exe_0, ok_exe_2] {
        let (row_id, row_idx) = executable_row(ok_id);
        let entry = daemon
            .journal()
            .load_entry(row_id, row_idx)
            .expect("load ok")
            .expect("exists");
        assert!(
            matches!(entry.state, TxJournalState::Replaced { .. }),
            "succeeded exit {ok_id} must be atomically marked Replaced: {:?}",
            entry.state
        );
        let lease = daemon
            .journal()
            .load_nonce_lease(Chain::Base, holder, entry.nonce)
            .expect("load lease")
            .expect("lease exists");
        assert_eq!(lease.status, LeaseStatus::ReleasedReplaced);
    }
    let (fail_row_id, fail_row_idx) = executable_row(failed_exe_id);
    let failed_entry = daemon
        .journal()
        .load_entry(fail_row_id, fail_row_idx)
        .expect("load failed")
        .expect("exists");
    assert!(
        matches!(failed_entry.state, TxJournalState::Broadcasted { .. }),
        "C2-14: failed replacement must NEVER transition to Replaced: {:?}",
        failed_entry.state
    );
    let failed_lease = daemon
        .journal()
        .load_nonce_lease(Chain::Base, holder, failed_entry.nonce)
        .expect("load failed lease")
        .expect("lease exists");
    assert_eq!(failed_lease.status, LeaseStatus::Active);

    // Flip sequencer healthy and retry cancel -> submits ONLY the 1 remaining exit (single JSON-RPC object)!
    rpc_state.probe_http_posts.store(0, Ordering::SeqCst);
    rpc_state.send_http_posts.store(0, Ordering::SeqCst);
    rpc_state
        .saw_send_batch_array
        .store(false, Ordering::SeqCst);
    rpc_state
        .saw_send_single_object
        .store(false, Ordering::SeqCst);
    *rpc_state.mode.lock().await = L2BatchMockMode::Healthy;

    let mut retry_cancel = ProtectionIntentCancel {
        intent_seq: 5,
        chain_id: Chain::Base.chain_id().0,
        reorg_epoch: 2,
        orphaned_block_hash: B256Bytes::from(pin.canonical_block_hash),
        replacement_uuids: Vec::new(),
        expires_at_unix_secs: BASE_NOW + 8,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_intent_cancel(&TEST_HMAC_KEY, &mut retry_cancel).expect("sign retry cancel");
    let retry_ack = daemon.handle_intent_cancel(&retry_cancel).await;
    assert_eq!(
        retry_ack.status,
        GuardianIntentStatus::Cancelled,
        "{retry_ack:?}"
    );
    assert_eq!(rpc_state.probe_http_posts.load(Ordering::SeqCst), 0);
    assert_eq!(rpc_state.send_http_posts.load(Ordering::SeqCst), 1);
    assert!(
        rpc_state.saw_send_single_object.load(Ordering::SeqCst),
        "remaining 1 exit retry must send standard single JSON-RPC object"
    );
    assert!(!rpc_state.saw_send_batch_array.load(Ordering::SeqCst));

    // Drop daemon and reopen journal from disk to confirm durable persistence across restart!
    drop(daemon);
    let journal_check = ExecutionJournal::open(&db_path).expect("reopen");
    let retried_entry = journal_check
        .load_entry(fail_row_id, fail_row_idx)
        .expect("load retried")
        .expect("exists");
    assert!(matches!(
        retried_entry.state,
        TxJournalState::Replaced { .. }
    ));
    let retried_lease = journal_check
        .load_nonce_lease(Chain::Base, holder, retried_entry.nonce)
        .expect("load retried lease")
        .expect("lease exists");
    assert_eq!(retried_lease.status, LeaseStatus::ReleasedReplaced);
}

#[tokio::test]
async fn l2_reorg_cancel_batch_ambiguous_http_500_never_resends_and_preserves_c2_14() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("l2_http500_cancel.redb");
    let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("holder");
    let holder = holder_signer.address();
    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(BASE_NOW)));

    let rpc_state = Arc::new(L2BatchMockState::default());
    let rpc_url = spawn_l2_batch_mock_rpc(Arc::clone(&rpc_state))
        .await
        .expect("spawn l2 batch mock");

    let nonce_atom = Arc::new(AtomicU64::new(0));
    let replay = MultiNonceL2ReplayState {
        expected_pin: pin,
        holder,
        nonce: Arc::clone(&nonce_atom),
        inner: make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
    };

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("open"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        replay,
        GuardianBroadcaster::new(GuardianBroadcasterConfig {
            sequencer_rpcs: BTreeMap::from([(Chain::Base, rpc_url)]),
            ..GuardianBroadcasterConfig::default()
        })
        .expect("bc"),
    )
    .expect("daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(clock);

    let mut exe_ids = Vec::new();
    for nonce in 0..3u64 {
        let plan = make_l2_plan_with_nonce(holder, nonce);
        let exe_id = plan.outer_executable.id;
        let digest = plan.exit_plan_digest;
        daemon.register_exit_plan(plan).expect("reg");
        nonce_atom.store(nonce, Ordering::SeqCst);
        let intent = make_trigger_intent_with_digest(
            nonce.saturating_add(1),
            pin,
            holder,
            GuardianCustodyTier::Tier2EoaGuardian,
            BundleConditioningMode::L2SequencerPga,
            BASE_NOW + 10,
            200_000_000_000_000,
            digest,
        );
        let ack = daemon.handle_trigger_intent(&intent).await;
        assert_eq!(ack.status, GuardianIntentStatus::Submitted, "{ack:?}");
        exe_ids.push(exe_id);
    }

    rpc_state.probe_http_posts.store(0, Ordering::SeqCst);
    rpc_state.send_http_posts.store(0, Ordering::SeqCst);
    *rpc_state.mode.lock().await = L2BatchMockMode::Http500OnSend;
    let mut fail_cancel = ProtectionIntentCancel {
        intent_seq: 4,
        chain_id: Chain::Base.chain_id().0,
        reorg_epoch: 2,
        orphaned_block_hash: B256Bytes::from(pin.canonical_block_hash),
        replacement_uuids: Vec::new(),
        expires_at_unix_secs: BASE_NOW + 8,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_intent_cancel(&TEST_HMAC_KEY, &mut fail_cancel).expect("sign");
    let fail_ack = daemon.handle_intent_cancel(&fail_cancel).await;
    assert_ne!(fail_ack.status, GuardianIntentStatus::Cancelled);
    assert_eq!(
        rpc_state.send_http_posts.load(Ordering::SeqCst),
        1,
        "ZERO auto-retry on ambiguous HTTP 500 during eth_sendRawTransaction"
    );

    for exe_id in &exe_ids {
        let (row_id, row_idx) = executable_row(*exe_id);
        let entry = daemon
            .journal()
            .load_entry(row_id, row_idx)
            .expect("load")
            .expect("exists");
        assert!(
            matches!(entry.state, TxJournalState::Broadcasted { .. }),
            "C2-14: HTTP 500 must leave ALL exits Broadcasted, got {:?}",
            entry.state
        );
    }

    // Subsequent explicit retry succeeds with 0 extra probes and 1 batch HTTP call!
    rpc_state.probe_http_posts.store(0, Ordering::SeqCst);
    rpc_state.send_http_posts.store(0, Ordering::SeqCst);
    *rpc_state.mode.lock().await = L2BatchMockMode::Healthy;
    let mut ok_cancel = ProtectionIntentCancel {
        intent_seq: 5,
        chain_id: Chain::Base.chain_id().0,
        reorg_epoch: 2,
        orphaned_block_hash: B256Bytes::from(pin.canonical_block_hash),
        replacement_uuids: Vec::new(),
        expires_at_unix_secs: BASE_NOW + 8,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_intent_cancel(&TEST_HMAC_KEY, &mut ok_cancel).expect("sign");
    let ok_ack = daemon.handle_intent_cancel(&ok_cancel).await;
    assert_eq!(ok_ack.status, GuardianIntentStatus::Cancelled, "{ok_ack:?}");
    assert_eq!(rpc_state.probe_http_posts.load(Ordering::SeqCst), 0);
    assert_eq!(rpc_state.send_http_posts.load(Ordering::SeqCst), 1);

    drop(daemon);
    let journal = ExecutionJournal::open(&db_path).expect("reopen");
    for exe_id in &exe_ids {
        let (row_id, row_idx) = executable_row(*exe_id);
        let entry = journal
            .load_entry(row_id, row_idx)
            .expect("load")
            .expect("exists");
        assert!(matches!(entry.state, TxJournalState::Replaced { .. }));
    }
}

#[tokio::test]
async fn submit_l2_raw_bytes_batch_handles_out_of_order_duplicate_and_missing_ids() {
    let rpc_state = Arc::new(L2BatchMockState::default());
    let rpc_url = spawn_l2_batch_mock_rpc(Arc::clone(&rpc_state))
        .await
        .expect("spawn l2 batch mock");
    let bc = GuardianBroadcaster::new(GuardianBroadcasterConfig {
        sequencer_rpcs: BTreeMap::from([(Chain::Base, rpc_url)]),
        ..GuardianBroadcasterConfig::default()
    })
    .expect("bc");

    let raw0 = [0x02u8, 0x01, 0x02, 0x03];
    let raw1 = [0x02u8, 0x04, 0x05, 0x06];
    let raw2 = [0x02u8, 0x07, 0x08, 0x09];
    let h0 = keccak256(raw0);
    let h1 = keccak256(raw1);
    let h2 = keccak256(raw2);
    let items: [(B256, &[u8]); 3] = [(h0, &raw0), (h1, &raw1), (h2, &raw2)];

    // 1. Out-of-order response IDs match exact 1:1 input order.
    *rpc_state.mode.lock().await = L2BatchMockMode::OutOfOrderResponses;
    let out_of_order = bc
        .submit_l2_raw_bytes_batch(Chain::Base, &items)
        .await
        .expect("batch transport ok");
    assert_eq!(out_of_order.len(), 3);
    assert_eq!(
        out_of_order
            .first()
            .expect("0")
            .as_ref()
            .expect("ok0")
            .tx_hash,
        h0
    );
    assert_eq!(
        out_of_order
            .get(1)
            .expect("1")
            .as_ref()
            .expect("ok1")
            .tx_hash,
        h1
    );
    assert_eq!(
        out_of_order
            .get(2)
            .expect("2")
            .as_ref()
            .expect("ok2")
            .tx_hash,
        h2
    );

    // 2. Duplicate response ID fails ONLY that ambiguous slot while keeping valid siblings.
    *rpc_state.mode.lock().await = L2BatchMockMode::DuplicateId(2);
    let dup = bc
        .submit_l2_raw_bytes_batch(Chain::Base, &items)
        .await
        .expect("dup batch returns per-tx results");
    assert!(dup.first().expect("0").is_ok());
    assert!(
        dup.get(1).expect("1").is_err(),
        "duplicate id 2 must fail closed"
    );
    assert!(dup.get(2).expect("2").is_ok());

    // 3. Missing response ID fails ONLY the missing slot while keeping valid siblings.
    *rpc_state.mode.lock().await = L2BatchMockMode::MissingId(3);
    let missing = bc
        .submit_l2_raw_bytes_batch(Chain::Base, &items)
        .await
        .expect("missing batch returns per-tx results");
    assert!(missing.first().expect("0").is_ok());
    assert!(missing.get(1).expect("1").is_ok());
    assert!(
        missing.get(2).expect("2").is_err(),
        "missing id 3 must fail closed"
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies HTTP 400 and JSON-RPC -32600 non-batch L2 gateways with cached singleton fallback across two reorg cancel waves"
)]
#[tokio::test]
async fn l2_reorg_cancel_non_batch_gateway_falls_back_to_singletons_without_retrying_txs() {
    struct TwoPinNonceReplay {
        pin1: OverlayPin,
        pin2: OverlayPin,
        holder: Address,
        nonce: Arc<AtomicU64>,
        inner: OfflineWitnessDb,
    }
    impl GuardianReplayState for TwoPinNonceReplay {
        type BoundDb<'a> = MultiNonceL2BoundDb<'a>;
        fn resolve_for_pin<'a>(
            &'a self,
            pin: &OverlayPin,
        ) -> Result<Self::BoundDb<'a>, GuardianError> {
            if *pin != self.pin1 && *pin != self.pin2 {
                return Err(GuardianError::IntentMismatch("pin mismatch".to_owned()));
            }
            Ok(MultiNonceL2BoundDb {
                holder: self.holder,
                nonce: self.nonce.load(Ordering::SeqCst),
                inner: &self.inner,
            })
        }
    }

    for (tag, reject_mode) in [
        ("http400", L2BatchMockMode::RejectArraysHttp400),
        ("rpc32600", L2BatchMockMode::RejectArraysJsonRpc32600),
    ] {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join(format!("l2_nonbatch_{tag}.redb"));
        let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("holder");
        let holder = holder_signer.address();
        let pin1 = pin_for_chain(Chain::Base, BASE_NOW);
        let mut pin2 = pin1;
        pin2.canonical_block_number = pin1.canonical_block_number.saturating_add(1);
        pin2.canonical_block_hash = B256::repeat_byte(0xAD);
        pin2.reorg_epoch = 2;

        let rpc_state = Arc::new(L2BatchMockState::default());
        *rpc_state.mode.lock().await = reject_mode;
        let rpc_url = spawn_l2_batch_mock_rpc(Arc::clone(&rpc_state))
            .await
            .expect("spawn non-batch mock");

        let nonce_atom = Arc::new(AtomicU64::new(0));
        let replay = TwoPinNonceReplay {
            pin1,
            pin2,
            holder,
            nonce: Arc::clone(&nonce_atom),
            inner: make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        };
        let mut daemon = GuardianDaemon::new(
            test_daemon_config(Chain::Base),
            test_hmac_key(),
            ExecutionJournal::open(&db_path).expect("open"),
            GuardianCustodyPolicy::EoaNativeArgOnly,
            replay,
            GuardianBroadcaster::new(GuardianBroadcasterConfig {
                sequencer_rpcs: BTreeMap::from([(Chain::Base, rpc_url)]),
                ..GuardianBroadcasterConfig::default()
            })
            .expect("bc"),
        )
        .expect("daemon")
        .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
        .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
            BASE_NOW,
        ))));

        // Wave 1: 3 active Base exits on pin1 -> cancel falls back to singletons after 1 probe!
        let mut wave1_ids = Vec::new();
        for nonce in 0..3u64 {
            let plan = make_l2_plan_with_nonce(holder, nonce);
            let exe_id = plan.outer_executable.id;
            let digest = plan.exit_plan_digest;
            daemon.register_exit_plan(plan).expect("reg");
            nonce_atom.store(nonce, Ordering::SeqCst);
            let intent = make_trigger_intent_with_digest(
                nonce.saturating_add(1),
                pin1,
                holder,
                GuardianCustodyTier::Tier2EoaGuardian,
                BundleConditioningMode::L2SequencerPga,
                BASE_NOW + 10,
                200_000_000_000_000,
                digest,
            );
            let ack = daemon.handle_trigger_intent(&intent).await;
            assert_eq!(ack.status, GuardianIntentStatus::Submitted, "{ack:?}");
            wave1_ids.push(exe_id);
        }

        rpc_state.probe_http_posts.store(0, Ordering::SeqCst);
        rpc_state.send_http_posts.store(0, Ordering::SeqCst);
        rpc_state
            .saw_send_batch_array
            .store(false, Ordering::SeqCst);
        rpc_state
            .saw_send_single_object
            .store(false, Ordering::SeqCst);

        let mut cancel1 = ProtectionIntentCancel {
            intent_seq: 4,
            chain_id: Chain::Base.chain_id().0,
            reorg_epoch: 2,
            orphaned_block_hash: B256Bytes::from(pin1.canonical_block_hash),
            replacement_uuids: Vec::new(),
            expires_at_unix_secs: BASE_NOW + 8,
            ipc_auth_hmac: [0u8; 32],
        };
        sign_intent_cancel(&TEST_HMAC_KEY, &mut cancel1).expect("sign cancel1");
        let ack1 = daemon.handle_intent_cancel(&cancel1).await;
        assert_eq!(
            ack1.status,
            GuardianIntentStatus::Cancelled,
            "{tag}: wave 1 cancel failed: {ack1:?}"
        );
        assert_eq!(
            rpc_state.probe_http_posts.load(Ordering::SeqCst),
            1,
            "{tag}: 1 read-only probe on first multi-cancel wave"
        );
        assert_eq!(
            rpc_state.send_http_posts.load(Ordering::SeqCst),
            3,
            "{tag}: 3 singleton replacement POSTs with ZERO retries"
        );
        assert!(
            !rpc_state.saw_send_batch_array.load(Ordering::SeqCst),
            "{tag}: eth_sendRawTransaction must NEVER be sent as array on non-batch gateway"
        );
        assert!(rpc_state.saw_send_single_object.load(Ordering::SeqCst));
        for exe_id in &wave1_ids {
            let (row_id, row_idx) = executable_row(*exe_id);
            let entry = daemon
                .journal()
                .load_entry(row_id, row_idx)
                .expect("load")
                .expect("exists");
            assert!(matches!(entry.state, TxJournalState::Replaced { .. }));
        }

        // Wave 2: 2 active Base exits on pin2 -> cached Unsupported -> 0 probes, 2 singletons!
        let mut wave2_ids = Vec::new();
        for nonce in 3..5u64 {
            let plan = make_l2_plan_with_nonce(holder, nonce);
            let exe_id = plan.outer_executable.id;
            let digest = plan.exit_plan_digest;
            daemon.register_exit_plan(plan).expect("reg");
            nonce_atom.store(nonce, Ordering::SeqCst);
            let intent = make_trigger_intent_with_digest(
                nonce.saturating_add(2),
                pin2,
                holder,
                GuardianCustodyTier::Tier2EoaGuardian,
                BundleConditioningMode::L2SequencerPga,
                BASE_NOW + 10,
                200_000_000_000_000,
                digest,
            );
            let ack = daemon.handle_trigger_intent(&intent).await;
            assert_eq!(ack.status, GuardianIntentStatus::Submitted, "{ack:?}");
            wave2_ids.push(exe_id);
        }

        rpc_state.probe_http_posts.store(0, Ordering::SeqCst);
        rpc_state.send_http_posts.store(0, Ordering::SeqCst);
        let mut cancel2 = ProtectionIntentCancel {
            intent_seq: 7,
            chain_id: Chain::Base.chain_id().0,
            reorg_epoch: 3,
            orphaned_block_hash: B256Bytes::from(pin2.canonical_block_hash),
            replacement_uuids: Vec::new(),
            expires_at_unix_secs: BASE_NOW + 8,
            ipc_auth_hmac: [0u8; 32],
        };
        sign_intent_cancel(&TEST_HMAC_KEY, &mut cancel2).expect("sign cancel2");
        let ack2 = daemon.handle_intent_cancel(&cancel2).await;
        assert_eq!(
            ack2.status,
            GuardianIntentStatus::Cancelled,
            "{tag}: wave 2 cancel failed: {ack2:?}"
        );
        assert_eq!(
            rpc_state.probe_http_posts.load(Ordering::SeqCst),
            0,
            "{tag}: cached Unsupported incurs 0 probe RTTs on subsequent cancel waves"
        );
        assert_eq!(rpc_state.send_http_posts.load(Ordering::SeqCst), 2);
        assert!(!rpc_state.saw_send_batch_array.load(Ordering::SeqCst));
        for exe_id in &wave2_ids {
            let (row_id, row_idx) = executable_row(*exe_id);
            let entry = daemon
                .journal()
                .load_entry(row_id, row_idx)
                .expect("load")
                .expect("exists");
            assert!(matches!(entry.state, TxJournalState::Replaced { .. }));
        }
    }
}

#[tokio::test]
async fn submit_l2_raw_bytes_batch_caches_supported_for_zero_probe_subsequent_batches() {
    let rpc_state = Arc::new(L2BatchMockState::default());
    let rpc_url = spawn_l2_batch_mock_rpc(Arc::clone(&rpc_state))
        .await
        .expect("spawn batch mock");
    let bc = GuardianBroadcaster::new(GuardianBroadcasterConfig {
        sequencer_rpcs: BTreeMap::from([(Chain::Base, rpc_url)]),
        ..GuardianBroadcasterConfig::default()
    })
    .expect("bc");

    let raw0 = [0x02u8, 0x11, 0x22, 0x33];
    let raw1 = [0x02u8, 0x44, 0x55, 0x66];
    let h0 = keccak256(raw0);
    let h1 = keccak256(raw1);
    let items: [(B256, &[u8]); 2] = [(h0, &raw0), (h1, &raw1)];

    // 1st call (cold): 1 read-only probe + 1 batch send.
    let r1 = bc
        .submit_l2_raw_bytes_batch(Chain::Base, &items)
        .await
        .expect("cold batch ok");
    assert_eq!(r1.len(), 2);
    assert!(r1.iter().all(Result::is_ok));
    assert_eq!(rpc_state.probe_http_posts.load(Ordering::SeqCst), 1);
    assert_eq!(rpc_state.send_http_posts.load(Ordering::SeqCst), 1);
    assert!(rpc_state.saw_send_batch_array.load(Ordering::SeqCst));

    // 2nd call (warm): 0 probes + 1 batch send!
    rpc_state.probe_http_posts.store(0, Ordering::SeqCst);
    rpc_state.send_http_posts.store(0, Ordering::SeqCst);
    rpc_state
        .saw_send_batch_array
        .store(false, Ordering::SeqCst);
    let r2 = bc
        .submit_l2_raw_bytes_batch(Chain::Base, &items)
        .await
        .expect("warm batch ok");
    assert_eq!(r2.len(), 2);
    assert!(r2.iter().all(Result::is_ok));
    assert_eq!(
        rpc_state.probe_http_posts.load(Ordering::SeqCst),
        0,
        "cached Supported must incur 0 extra probe RTTs"
    );
    assert_eq!(rpc_state.send_http_posts.load(Ordering::SeqCst), 1);
    assert!(rpc_state.saw_send_batch_array.load(Ordering::SeqCst));
}

/// Verifies `ErpcReplayStateProvider`'s bounded 4-entry LRU `(chain, block_hash)` `ErpcForkDb`
/// cache: reuses warm storage cache on same-block pins, evicts LRU past capacity 4, and still
/// rejects non-canonical / reorged / tampered pins fail-closed.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end loopback RPC test covering warm reuse, LRU promotion/eviction, reorg invalidation, and tampered pin rejection"
)]
async fn erpc_replay_state_provider_caches_warm_fork_db_evicts_lru_and_rejects_non_canonical_pins()
{
    use std::sync::atomic::AtomicUsize;

    use hpm_exec::ErpcReplayStateProvider;
    use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
    use hpm_sim::{SimError, SimStateRead};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let canonical_by_num: Arc<tokio::sync::Mutex<BTreeMap<u64, B256>>> =
        Arc::new(tokio::sync::Mutex::new(BTreeMap::new()));
    let storage_calls = Arc::new(AtomicUsize::new(0));
    let header_calls = Arc::new(AtomicUsize::new(0));

    let blk_hash = |num: u64| {
        let mut bytes = [0u8; 32];
        if let Some(tail) = bytes.get_mut(24..32) {
            tail.copy_from_slice(&num.to_be_bytes());
        }
        if let Some(first) = bytes.first_mut() {
            *first = 0xAB;
        }
        B256::from(bytes)
    };
    let parent_hash = B256::repeat_byte(0x22);
    let state_root = B256::repeat_byte(0x33);
    let prevrandao = B256::repeat_byte(0x44);

    {
        let mut map = canonical_by_num.lock().await;
        for num in 1_001_u64..=1_006 {
            map.insert(num, blk_hash(num));
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let canon_c = Arc::clone(&canonical_by_num);
    let stor_c = Arc::clone(&storage_calls);
    let hdr_c = Arc::clone(&header_calls);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let canon = Arc::clone(&canon_c);
            let stor = Arc::clone(&stor_c);
            let hdrs = Arc::clone(&hdr_c);
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                let mut content_length = None;
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse::<usize>().ok();
                    }
                    line.clear();
                }
                let Some(len) = content_length else {
                    return;
                };
                let mut body = vec![0u8; len];
                if reader.read_exact(&mut body).await.is_err() {
                    return;
                }
                let parsed: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
                let id = parsed.get("id").cloned().unwrap_or_else(|| json!(1));
                let method = parsed.get("method").and_then(Value::as_str).unwrap_or("");
                let params = parsed
                    .get("params")
                    .and_then(Value::as_array)
                    .map_or(&[][..], Vec::as_slice);

                let resp = match method {
                    "eth_getBlockByNumber" => {
                        hdrs.fetch_add(1, Ordering::SeqCst);
                        let num_hex = params.first().and_then(Value::as_str).unwrap_or("0x0");
                        let num =
                            u64::from_str_radix(num_hex.trim_start_matches("0x"), 16).unwrap_or(0);
                        let hash = canon
                            .lock()
                            .await
                            .get(&num)
                            .copied()
                            .unwrap_or(B256::repeat_byte(0xFF));
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "number": format!("0x{num:x}"),
                                "hash": format!("{hash:#x}"),
                                "parentHash": format!("{parent_hash:#x}"),
                                "nonce": "0x0000000000000000",
                                "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                                "logsBloom": format!("0x{}", "00".repeat(256)),
                                "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                                "stateRoot": format!("{state_root:#x}"),
                                "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                                "miner": "0x0000000000000000000000000000000000000000",
                                "difficulty": "0x0",
                                "extraData": "0x",
                                "size": "0x100",
                                "gasLimit": "0x1c9c380",
                                "gasUsed": "0x5208",
                                "timestamp": "0x692a0000",
                                "baseFeePerGas": "0x3b9aca00",
                                "mixHash": format!("{prevrandao:#x}"),
                                "transactions": [],
                                "uncles": []
                            }
                        })
                    }
                    "eth_getStorageAt" => {
                        stor.fetch_add(1, Ordering::SeqCst);
                        let slot_hex = params.get(1).and_then(Value::as_str).unwrap_or("0x0");
                        let slot =
                            u64::from_str_radix(slot_hex.trim_start_matches("0x"), 16).unwrap_or(0);
                        let word = U256::from(slot.saturating_add(77));
                        json!({ "jsonrpc": "2.0", "id": id, "result": format!("{word:#066x}") })
                    }
                    _ => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("unsupported {method}") }
                    }),
                };
                let payload = resp.to_string();
                let http = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(http.as_bytes()).await;
            });
        }
    });

    let url = Url::parse(&format!("http://127.0.0.1:{port}/")).expect("url");
    let mut eps = BTreeMap::new();
    eps.insert(Chain::Base, url);
    let cfg = ErpcConfig::from_endpoints(
        eps,
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::AllowLocalForkPath,
    )
    .expect("cfg");
    let provider = Arc::new(ErpcReplayStateProvider::new(Arc::new(
        ErpcClient::new(cfg).expect("client"),
    )));
    let target = address!("1111111111111111111111111111111111111111");

    let make_pin = |num: u64, hash: B256| OverlayPin {
        chain: Chain::Base,
        canonical_block_number: num,
        canonical_block_hash: hash,
        canonical_parent_hash: parent_hash,
        canonical_state_root: state_root,
        preconf_index: None,
        effective_timestamp: 0x692a_0000,
        effective_timestamp_ms: Some(0x692a_0000_u64 * 1_000),
        effective_base_fee_wei: 0x3b9a_ca00,
        prevrandao,
        reorg_epoch: 1,
    };

    let p1 = Arc::clone(&provider);
    let stor_check = Arc::clone(&storage_calls);
    let hdr_check = Arc::clone(&header_calls);
    let pin1 = make_pin(1_001, blk_hash(1_001));
    let pin2 = make_pin(1_002, blk_hash(1_002));
    let pin3 = make_pin(1_003, blk_hash(1_003));
    let pin4 = make_pin(1_004, blk_hash(1_004));
    let pin5 = make_pin(1_005, blk_hash(1_005));
    let bad_pin = make_pin(1_006, B256::repeat_byte(0xDD));
    let mut tampered_pin1 = pin1;
    tampered_pin1.canonical_state_root = B256::repeat_byte(0x99);

    tokio::task::spawn_blocking(move || {
        // 1. Burst of 5 triggers on pin1: 10 storage RPCs on trigger 1, 0 on triggers 2..5,
        //    while `verify_header_canonical` runs on ALL 5 calls!
        for _ in 0..5 {
            let db = p1.resolve_for_pin(&pin1).expect("resolve pin1");
            for slot in 0_u64..10 {
                assert_eq!(
                    db.storage_at(target, U256::from(slot)).expect("slot"),
                    U256::from(slot.saturating_add(77))
                );
            }
        }
        assert_eq!(p1.cached_block_count(), 1);
        assert_eq!(stor_check.load(Ordering::SeqCst), 10);
        assert_eq!(hdr_check.load(Ordering::SeqCst), 5);

        // 2. Tampered pin with same block_hash but wrong state_root MUST fail closed.
        assert!(matches!(
            p1.resolve_for_pin(&tampered_pin1),
            Err(GuardianError::Sim(SimError::ReorgDetected { .. }))
        ));

        // 3. Fill LRU cache to capacity 4 (pin1, pin2, pin3, pin4), touch pin1 (MRU), then
        //    resolve pin5 -> evicts pin2 (LRU) while retaining pin1!
        for pin in [pin2, pin3, pin4] {
            let db = p1.resolve_for_pin(&pin).expect("resolve pin");
            assert_eq!(
                db.storage_at(target, U256::ZERO).expect("s0"),
                U256::from(77)
            );
        }
        assert_eq!(p1.cached_block_count(), 4);
        let _ = p1.resolve_for_pin(&pin1).expect("promote pin1 to MRU");
        let db5 = p1.resolve_for_pin(&pin5).expect("resolve pin5 evicts pin2");
        assert_eq!(
            db5.storage_at(target, U256::ZERO).expect("s0"),
            U256::from(77)
        );
        assert_eq!(p1.cached_block_count(), 4);

        // pin1 is STILL cached (0 new storage RPCs); pin2 was evicted (1 new storage RPC).
        let stor_before = stor_check.load(Ordering::SeqCst);
        let db1_again = p1.resolve_for_pin(&pin1).expect("pin1 still warm");
        assert_eq!(
            db1_again.storage_at(target, U256::ZERO).expect("s0"),
            U256::from(77)
        );
        assert_eq!(
            stor_check.load(Ordering::SeqCst),
            stor_before,
            "LRU-promoted pin1 must still hit warm cache"
        );
        let db2_again = p1.resolve_for_pin(&pin2).expect("pin2 cold reload");
        assert_eq!(
            db2_again.storage_at(target, U256::ZERO).expect("s0"),
            U256::from(77)
        );
        assert_eq!(
            stor_check.load(Ordering::SeqCst),
            stor_before.saturating_add(1),
            "evicted LRU pin2 must reload cold from RPC"
        );

        // 4. Non-canonical pin on miss fails closed and NEVER enters cache.
        assert!(matches!(
            p1.resolve_for_pin(&bad_pin),
            Err(GuardianError::Sim(SimError::ReorgDetected { .. }))
        ));
        assert_eq!(p1.cached_block_count(), 4);
    })
    .await
    .expect("blocking join");

    // 5. Reorging an ALREADY-CACHED warm block (pin1) MUST fail closed AND evict it from cache!
    canonical_by_num
        .lock()
        .await
        .insert(1_001, B256::repeat_byte(0xEE));
    let p2 = Arc::clone(&provider);
    tokio::task::spawn_blocking(move || {
        assert!(matches!(
            p2.resolve_for_pin(&pin1),
            Err(GuardianError::Sim(SimError::ReorgDetected { .. }))
        ));
        assert_eq!(
            p2.cached_block_count(),
            3,
            "reorged warm entry must be evicted immediately"
        );
    })
    .await
    .expect("blocking join 2");
}

/// `NAT-004`: End-to-end verification of single-transaction atomic `(seq, nonce_lease,
/// active_bundle)` persistence, duplicate-nonce rejection with zero partial writes across
/// daemon restart, and sequential consecutive-block warm `Evm2ReplaySession` isolation.
#[tokio::test]
async fn nat_004_atomic_commit_duplicate_nonce_rejection_reopen_and_warm_block_isolation() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("nat-004-e2e.redb");

    let key_bytes = [0x6Bu8; 32];
    let mk_signer = || {
        let mut copy = key_bytes;
        ExecutionSigner::LocalPrivateKey(
            LocalPrivateKeySigner::from_zeroized_bytes(&mut copy).expect("signer"),
        )
    };
    let holder = mk_signer().address();
    let now = MAINNET_NOW;
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now)));

    let builder_state = ConfigurableMockRpc::healthy();
    let builder_url = spawn_configurable_mock_rpc(Arc::clone(&builder_state)).await;
    let bc_cfg = || GuardianBroadcasterConfig {
        ethereum_builders: vec![builder_url.clone()],
        ethereum_bundle_method: L1BuilderMethod::EthSendBundle,
        ..GuardianBroadcasterConfig::default()
    };

    let pin1 = pin_for_chain(Chain::EthereumMainnet, now);
    let mut pin2 = pin1;
    pin2.canonical_block_number = pin1.canonical_block_number.saturating_add(1);
    pin2.canonical_block_hash = B256::repeat_byte(0xAB);
    pin2.canonical_parent_hash = pin1.canonical_block_hash;
    pin2.canonical_state_root = B256::repeat_byte(0xBC);

    let mut plan_a = make_registered_plan(
        Chain::EthereumMainnet,
        now,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::EthereumMainnet, holder, now + 600),
        CustodyExitArtifact::EoaNativeArg,
    );
    let mut plan_dup_nonce = make_registered_plan(
        Chain::EthereumMainnet,
        now.saturating_add(1), // Distinct deadline -> distinct calldata & ExecutableId at same nonce=0!
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(Chain::EthereumMainnet, holder, now + 601),
        CustodyExitArtifact::EoaNativeArg,
    );
    plan_dup_nonce.approval.intent_id = IntentId(B256::repeat_byte(0xD2));
    recompute_plan_commitments(&mut plan_dup_nonce);
    assert_ne!(
        plan_a.outer_executable.id, plan_dup_nonce.outer_executable.id,
        "duplicate-nonce test requires distinct executable IDs sharing nonce=0"
    );

    let mut plan_next_block = plan_a.clone();
    plan_next_block.approval.intent_id = IntentId(B256::repeat_byte(0xD3));
    if let Envelope::Eoa(ref mut tx) = plan_next_block.outer_executable.envelope {
        tx.nonce = 1;
    }
    recompute_plan_commitments(&mut plan_next_block);
    recompute_plan_commitments(&mut plan_a);

    let mk_multi_db = || {
        let mut db = MultiPinReplayDb::new();
        db.insert(
            pin1,
            make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        );
        let mut snap2 = OfflineWitnessSnapshot::new();
        snap2.insert_eoa(holder, U256::from(10_000_000_000_000_000_000_u128), 1);
        snap2.insert_contract(TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE, U256::ZERO, 1);
        db.insert(
            pin2,
            OfflineWitnessDb::new(snap2, WitnessMissPolicy::AllowEmptyAccountLookup),
        );
        db
    };

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::EthereumMainnet),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("open"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        mk_multi_db(),
        GuardianBroadcaster::new(bc_cfg()).expect("bc"),
    )
    .expect("daemon")
    .with_signer(mk_signer())
    .with_clock(clock.clone());
    daemon.register_exit_plan(plan_a.clone()).expect("reg a");
    daemon
        .register_exit_plan(plan_dup_nonce.clone())
        .expect("reg dup");
    daemon
        .register_exit_plan(plan_next_block.clone())
        .expect("reg next");

    let uuid1 = [0x91u8; 16];
    let uuid_dup = [0x92u8; 16];
    let uuid_next = [0x93u8; 16];

    // 1. Submit Intent 1 (seq=1, nonce=0, pin1) -> Submitted!
    let mut intent1 = make_trigger_intent_with_digest(
        1,
        pin1,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L1PrivateStandaloneCredible,
        now + 10,
        500_000_000_000_000,
        plan_a.exit_plan_digest,
    );
    intent1.replacement_uuid = Some(uuid1);
    sign_trigger_intent(&TEST_HMAC_KEY, &mut intent1).expect("sign 1");
    let ack1 = daemon.handle_trigger_intent(&intent1).await;
    assert_eq!(ack1.status, GuardianIntentStatus::Submitted, "{ack1:?}");

    // 2. Submit duplicate-nonce Intent 2 (seq=2, nonce=0, uuid_dup) -> MUST be rejected with ZERO
    //    partial writes (seq remains 1, uuid_dup NOT persisted)!
    let mut intent_dup = make_trigger_intent_with_digest(
        2,
        pin1,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L1PrivateStandaloneCredible,
        now + 10,
        500_000_000_000_000,
        plan_dup_nonce.exit_plan_digest,
    );
    intent_dup.replacement_uuid = Some(uuid_dup);
    sign_trigger_intent(&TEST_HMAC_KEY, &mut intent_dup).expect("sign dup");
    let ack_dup = daemon.handle_trigger_intent(&intent_dup).await;
    assert_ne!(
        ack_dup.status,
        GuardianIntentStatus::Submitted,
        "duplicate nonce must fail closed: {ack_dup:?}"
    );
    assert_eq!(
        daemon.last_accepted_seq_for_chain(1),
        Some(1),
        "rolled-back duplicate nonce must not advance last_accepted_seq"
    );

    // 3. Submit consecutive-block Intent 3 (seq=2, nonce=1, pin2) -> reuses warm session cleanly
    //    across block #N -> #N+1 and succeeds!
    let mut intent_next = make_trigger_intent_with_digest(
        2,
        pin2,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L1PrivateStandaloneCredible,
        now + 10,
        500_000_000_000_000,
        plan_next_block.exit_plan_digest,
    );
    intent_next.replacement_uuid = Some(uuid_next);
    sign_trigger_intent(&TEST_HMAC_KEY, &mut intent_next).expect("sign next");
    let ack_next = daemon.handle_trigger_intent(&intent_next).await;
    assert_eq!(
        ack_next.status,
        GuardianIntentStatus::Submitted,
        "consecutive-block intent must succeed with warm session isolation: {ack_next:?}"
    );
    assert_eq!(daemon.last_accepted_seq_for_chain(1), Some(2));
    drop(daemon);

    // 4. Restart daemon from disk: seq=2 persisted, and block-indexed cancel on pin1 cancels ONLY
    //    uuid1 (NEVER uuid_dup which was atomically rolled back!).
    let mut restarted = GuardianDaemon::new(
        test_daemon_config(Chain::EthereumMainnet),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("reopen"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        mk_multi_db(),
        GuardianBroadcaster::new(bc_cfg()).expect("bc"),
    )
    .expect("restarted")
    .with_clock(clock);
    assert_eq!(restarted.last_accepted_seq_for_chain(1), Some(2));

    let mut cancel = ProtectionIntentCancel {
        intent_seq: 3,
        chain_id: Chain::EthereumMainnet.chain_id().0,
        reorg_epoch: 2,
        orphaned_block_hash: B256Bytes::from(pin1.canonical_block_hash),
        replacement_uuids: Vec::new(),
        expires_at_unix_secs: now + 8,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_intent_cancel(&TEST_HMAC_KEY, &mut cancel).expect("sign cancel");
    let cancel_ack = restarted.handle_intent_cancel(&cancel).await;
    assert_eq!(
        cancel_ack.status,
        GuardianIntentStatus::Cancelled,
        "{cancel_ack:?}"
    );

    let reqs = builder_state.requests.lock().await;
    let cancel_uuids: Vec<&str> = reqs
        .iter()
        .filter(|r| r["method"] == "eth_cancelBundle")
        .filter_map(|r| r["params"][0]["replacementUuid"].as_str())
        .collect();
    assert_eq!(
        cancel_uuids,
        vec!["91919191-9191-9191-9191-919191919191"],
        "only committed uuid1 may be cancelled; rolled-back uuid_dup must never exist"
    );
}
