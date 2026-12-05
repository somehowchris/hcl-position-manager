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
use std::sync::atomic::AtomicU64;

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256, address, keccak256};
use bytes::Bytes;
use hpm_domain::merkle::hash_sorted_pair;
use hpm_domain::{
    AccountCode, AssetId, BlockRef, Chain, DiagCode, ExecutableId, IntentId, MakinaDialect, RunId,
    SafePin, SafeVersion, SimulationCertificate,
};
use hpm_exec::{
    ArbitrumTipMode, BroadcastClock, CustodyExitArtifact, ExecutionJournal, ExecutionSigner,
    GUARD_V2_POSTCONDITION_SELECTORS, GUARD_V2_PRECONDITION_SELECTORS, GuardianBroadcaster,
    GuardianBroadcasterConfig, GuardianCustodyPolicy, GuardianDaemon, GuardianDaemonConfig,
    GuardianHmacKey, KeystorePassphraseSource, KeystoreSigner, L1BuilderMethod, LeaseStatus,
    LocalPrivateKeySigner, MakinaCaliberLeafArtifact, MakinaLeafGuardConfig, MakinaPositionSide,
    RegisteredExitPlan, SafeModuleExitArtifact, SafeOwnerSignature, SafePinnedModuleConfig,
    SafePreSignedArtifact, SafePreSignedConfig, SecretPassphrase, TxJournalState,
    UnsignedProtectionPayload, compute_guardian_caliber_v2_leaf, compute_guardian_medici_v1_leaf,
    compute_safe_eip712_tx_hash, decode_and_recover_eip1559_raw_rlp, executable_row,
    verify_eoa_native_arg_only, verify_makina_caliber_leaf, verify_safe_pinned_module_path_b,
    verify_safe_presigned_path_a, write_encrypted_keystore,
};
use hpm_execution_ir::guard_artifact::{
    HPM_POST_CONDITION_GUARD_V2_ADDRESS, HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
};
use hpm_execution_ir::model::{
    ApprovedExecutable, ArgPath, BoundKind, EnforcementMode, Envelope, EoaTx, FeeCeiling,
    MultiSendCall, PlanApproval, SafeExecutable, SafeTx, SealedExecutable, SimOnlyReason,
    StepBound, YieldClass,
};
use hpm_execution_ir::{MakinaAccountingDispatch, MakinaCaliberDispatch, MakinaCaliberEntrypoint};
use hpm_exex_core::{
    BundleConditioningMode, ExExCoreError, GUARDIAN_LANE_INTENT_ACK, GUARDIAN_LANE_INTENT_CANCEL,
    GUARDIAN_LANE_TRIGGER_INTENT, GuardianConfirmationTier, GuardianCustodyTier,
    GuardianIntentStatus, HPMX_FLAG_REQUEST, MAX_GUARDIAN_FRAME_BYTES,
    MAX_GUARDIAN_INTENT_TTL_SECS, OverlayPin, OverlayPinWire, PeerUidAllowlist,
    ProtectionIntentAck, ProtectionIntentCancel, ProtectionTriggerIntent, SecureUdsListener,
    read_hpmx_frame, sign_intent_cancel, sign_trigger_intent, write_hpmx_rkyv,
};
use hpm_pool_state::{AddressBytes, B256Bytes};
use hpm_registry::{ContractRegistry, EIP1967_IMPLEMENTATION_SLOT, eip7702_designator_bytes};
use hpm_rpc::RollupDaModel;
use hpm_sim::{
    BASE_DENIM_TIMESTAMP, BaseL1FeeConfig, MAINNET_BPO2_TIMESTAMP, OfflineWitnessDb,
    OfflineWitnessSnapshot, WitnessMissPolicy,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::{Mutex as AsyncMutex, watch};
use url::Url;

const TEST_HMAC_KEY: [u8; 32] = [0x5A; 32];
const BASE_NOW: u64 = BASE_DENIM_TIMESTAMP + 600;
const MAINNET_NOW: u64 = MAINNET_BPO2_TIMESTAMP + 600;
const POLICY_ID: B256 = B256::repeat_byte(0x11);
const EXIT_PLAN_DIGEST: B256 = B256::repeat_byte(0x22);
const SAFE_ADDR: Address = address!("0x3333333333333333333333333333333333333333");
const MODULE_ADDR: Address = address!("0x4444444444444444444444444444444444444444");
const MODULE_IMPL_ADDR: Address = address!("0x4545454545454545454545454545454545454545");
const TARGET_EXIT_CONTRACT: Address = address!("0x5555555555555555555555555555555555555555");
const CALIBER_ADDR: Address = address!("0x6666666666666666666666666666666666666666");
const TOKEN_ADDR: Address = address!("0x7777777777777777777777777777777777777777");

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

fn make_trigger_intent(
    seq: u64,
    pin: OverlayPin,
    holder: Address,
    tier: GuardianCustodyTier,
    conditioning: BundleConditioningMode,
    expires_at: u64,
    c_bribe_max_wei: u128,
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
        exit_plan_digest: B256Bytes::from(EXIT_PLAN_DIGEST),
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

fn make_eoa_native_bounds(holder: Address, deadline: u64) -> Vec<StepBound> {
    vec![
        StepBound {
            bound: BoundKind::MinReceived {
                asset: AssetId::erc20(Chain::Base, TOKEN_ADDR),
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
    let exe_id = ExecutableId(B256::repeat_byte(0xE1));
    let intent_id = IntentId(B256::repeat_byte(0xD1));
    let plan_block = BlockRef {
        chain,
        number: 25_000_050,
        hash: B256::repeat_byte(0xA0),
        parent_hash: B256::repeat_byte(0x90),
        state_root: B256::repeat_byte(0xB0),
        timestamp: now_unix_secs.saturating_sub(20),
    };
    let outer_executable = SealedExecutable {
        id: exe_id,
        step: 0,
        chain,
        envelope: Envelope::Eoa(EoaTx {
            from: sender,
            nonce: 0,
            to: target,
            value: U256::ZERO,
            data: AlloyBytes::from_static(&[0x12, 0x34, 0x56, 0x78]),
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
        digest: RunId(B256::repeat_byte(0xA9)),
    };
    let base_simulation_certificate = SimulationCertificate {
        execution_id: exe_id.0,
        approval_digest: approval.digest.0,
        block_ref: plan_block,
        mandate_hash: B256::repeat_byte(0x3A),
        expires_at_unix_secs: deadline,
        simulation_outcome_digest: B256::repeat_byte(0x55),
    };
    RegisteredExitPlan {
        policy_id: POLICY_ID,
        exit_plan_digest: EXIT_PLAN_DIGEST,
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
    }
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

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        GuardianHmacKey::from_secret_file(&key_path).expect("load hmac key"),
        ExecutionJournal::open(&db_path).expect("open journal"),
        GuardianCustodyPolicy::UnsignedOnly { output_dir: None },
        make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("broadcaster"),
    )
    .expect("create daemon")
    .with_clock(clock.clone());
    daemon.register_exit_plan(make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(holder, BASE_NOW + 600),
        CustodyExitArtifact::Unsigned,
    ));

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(async move {
        daemon
            .run_until_shutdown(&listener, &mut shutdown_rx)
            .await
            .expect("daemon run clean");
        daemon
    });

    // (a) HMAC tamper rejected (E9130) without advancing sequence.
    let mut tampered = make_trigger_intent(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        1_000_000_000_000_000,
    );
    tampered.ipc_auth_hmac[0] ^= 0xFF;
    let ack_tamper = send_trigger_over_uds(&sock_path, &tampered).await;
    assert_eq!(ack_tamper.status, GuardianIntentStatus::RejectedAuth);
    assert_eq!(ack_tamper.diag_code, Some(9130));

    // (b) Expired TTL (< now) rejected (E9130).
    let expired = make_trigger_intent(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW - 1,
        1_000_000_000_000_000,
    );
    let ack_exp = send_trigger_over_uds(&sock_path, &expired).await;
    assert_eq!(ack_exp.status, GuardianIntentStatus::RejectedExpired);
    assert_eq!(ack_exp.diag_code, Some(9130));

    // (c) Oversized TTL (> now + 12s) rejected (E9130).
    let oversized_ttl = make_trigger_intent(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + MAX_GUARDIAN_INTENT_TTL_SECS + 1,
        1_000_000_000_000_000,
    );
    let ack_ttl = send_trigger_over_uds(&sock_path, &oversized_ttl).await;
    assert_eq!(ack_ttl.status, GuardianIntentStatus::RejectedExpired);
    assert_eq!(ack_ttl.diag_code, Some(9130));

    // (d) Valid seq=1 accepted cleanly.
    let valid_seq1 = make_trigger_intent(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + MAX_GUARDIAN_INTENT_TTL_SECS,
        1_000_000_000_000_000,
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
        make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("broadcaster"),
    )
    .expect("restart daemon")
    .with_clock(clock);
    assert_eq!(
        daemon2.last_accepted_seq(),
        Some(1),
        "restarted guardian must load persisted last_accepted_seq from redb"
    );
    daemon2.register_exit_plan(make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(holder, BASE_NOW + 600),
        CustodyExitArtifact::Unsigned,
    ));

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
    let valid_seq2 = make_trigger_intent(
        2,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 8,
        1_000_000_000_000_000,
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
        make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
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
        make_eoa_native_bounds(holder, BASE_NOW + 600),
        CustodyExitArtifact::Unsigned,
    );
    let expected_exe = plan.outer_executable.clone();
    let expected_cert = plan.base_simulation_certificate.clone();
    daemon.register_exit_plan(plan);

    let intent = make_trigger_intent(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier0UnsignedWebhook,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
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
        make_witness_db(holder, TARGET_EXIT_CONTRACT, REVERT_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("broadcaster"),
    )
    .expect("create reverting daemon")
    .with_clock(clock);
    rev_daemon.register_exit_plan(make_registered_plan(
        Chain::Base,
        BASE_NOW,
        holder,
        holder,
        TARGET_EXIT_CONTRACT,
        make_eoa_native_bounds(holder, BASE_NOW + 600),
        CustodyExitArtifact::Unsigned,
    ));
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
    assert_eq!(
        verify_makina_caliber_leaf(&medici_cfg, &medici_art, &plan.outer_executable)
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

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("open journal"),
        GuardianCustodyPolicy::MakinaCaliberLeaf(makina_cfg),
        make_witness_db(submitter_addr, CALIBER_ADDR, STOP_RUNTIME_CODE),
        broadcaster,
    )
    .expect("create tier1 daemon")
    .with_signer(signer)
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        BASE_NOW,
    ))));
    let exe_id = plan.outer_executable.id;
    daemon.register_exit_plan(plan);

    let (tx, mut rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        daemon
            .run_until_shutdown(&listener, &mut rx)
            .await
            .expect("tier1 daemon clean");
    });

    let pin = pin_for_chain(Chain::Base, BASE_NOW);
    let intent = make_trigger_intent(
        1,
        pin,
        CALIBER_ADDR,
        GuardianCustodyTier::Tier1MakinaLeaf,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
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
    let safe_tx = SafeTx::Batch {
        multisend: TARGET_EXIT_CONTRACT,
        data: AlloyBytes::from_static(&[0x8d, 0x80, 0xff, 0x0a]),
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
    assert_eq!(
        verify_safe_presigned_path_a(
            &cfg,
            Chain::Base,
            &one_sig,
            &plan.outer_executable,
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

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("path-a.redb")).expect("open journal"),
        GuardianCustodyPolicy::SafePreSignedPathA(cfg),
        make_witness_db(submitter.address(), SAFE_ADDR, STOP_RUNTIME_CODE),
        broadcaster,
    )
    .expect("create path A daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(submitter))
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        BASE_NOW,
    ))));
    daemon.register_exit_plan(plan);

    let intent = make_trigger_intent(
        1,
        pin_for_chain(Chain::Base, BASE_NOW),
        SAFE_ADDR,
        GuardianCustodyTier::Tier2SafePresigned,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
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
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg,
            Chain::Base,
            &registry,
            &live_db,
            &bad_sel,
            &plan.outer_executable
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
    assert_eq!(
        verify_safe_pinned_module_path_b(
            &cfg,
            Chain::Base,
            &registry,
            &live_db,
            &no_precond,
            &plan.outer_executable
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

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("path-b.redb")).expect("open journal"),
        GuardianCustodyPolicy::SafePinnedModulePathB(cfg),
        live_db,
        broadcaster,
    )
    .expect("create path B daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(submitter))
    .with_registry(registry)
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        BASE_NOW,
    ))));
    daemon.register_exit_plan(plan);

    let intent = make_trigger_intent(
        1,
        pin_for_chain(Chain::Base, BASE_NOW),
        SAFE_ADDR,
        GuardianCustodyTier::Tier2SafeModule,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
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
        make_eoa_native_bounds(holder, deadline),
        CustodyExitArtifact::EoaNativeArg,
    );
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
        asset: AssetId::erc20(Chain::Base, TOKEN_ADDR),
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
    let mut fail_daemon = GuardianDaemon::new(
        test_daemon_config(Chain::Base),
        test_hmac_key(),
        ExecutionJournal::open(dir.path().join("eoa-fail.redb")).expect("open journal"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("broadcaster"),
    )
    .expect("create fail daemon")
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        BASE_NOW,
    ))));
    let mut bad_plan = good_plan.clone();
    bad_plan.outer_executable = non_native_exe;
    fail_daemon.register_exit_plan(bad_plan);
    let intent = make_trigger_intent(
        1,
        pin_for_chain(Chain::Base, BASE_NOW),
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L2SequencerPga,
        BASE_NOW + 10,
        500_000_000_000_000,
    );
    let fail_ack = fail_daemon.handle_trigger_intent(&intent).await;
    assert_eq!(fail_ack.status, GuardianIntentStatus::RejectedGateFailed);
    assert_eq!(fail_ack.diag_code, Some(7100));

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
        OfflineWitnessDb::new(snap_7702, WitnessMissPolicy::AllowEmptyAccountLookup),
        GuardianBroadcaster::new(GuardianBroadcasterConfig::default()).expect("broadcaster"),
    )
    .expect("create 7702 daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(
        LocalPrivateKeySigner::random_ephemeral().expect("signer"),
    ))
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        BASE_NOW,
    ))));
    eip7702_daemon.register_exit_plan(good_plan.clone());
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
        make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
        broadcaster,
    )
    .expect("create ok eoa daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(BroadcastClock::Deterministic(Arc::new(AtomicU64::new(
        BASE_NOW,
    ))));
    ok_daemon.register_exit_plan(good_plan);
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
    let threat_raw = Bytes::from_static(&[0x02, 0xf8, 0xaa, 0xbb]);
    let threat_hash = keccak256(threat_raw.as_ref());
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

    let mut daemon = GuardianDaemon::new(
        test_daemon_config(Chain::EthereumMainnet),
        test_hmac_key(),
        ExecutionJournal::open(&db_path).expect("open l1 journal"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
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
        make_eoa_native_bounds(holder, MAINNET_NOW + 600),
        CustodyExitArtifact::EoaNativeArg,
    );
    let exe_id = plan.outer_executable.id;
    daemon.register_exit_plan(plan);

    let (tx, mut rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        daemon
            .run_until_shutdown(&listener, &mut rx)
            .await
            .expect("l1 daemon clean");
    });

    let pin = pin_for_chain(Chain::EthereumMainnet, MAINNET_NOW);
    let mut intent = make_trigger_intent(
        1,
        pin,
        holder,
        GuardianCustodyTier::Tier2EoaGuardian,
        BundleConditioningMode::L1AtomicBackrun,
        MAINNET_NOW + 10,
        500_000_000_000_000,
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
        let mut daemon = GuardianDaemon::new(
            daemon_cfg,
            test_hmac_key(),
            ExecutionJournal::open(&db_path).expect("open l2 journal"),
            GuardianCustodyPolicy::EoaNativeArgOnly,
            make_witness_db(holder, TARGET_EXIT_CONTRACT, STOP_RUNTIME_CODE),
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
            make_eoa_native_bounds(holder, BASE_NOW + 600),
            CustodyExitArtifact::EoaNativeArg,
        );
        let exe_id = plan.outer_executable.id;
        daemon.register_exit_plan(plan);

        let intent = make_trigger_intent(
            1,
            pin_for_chain(chain, BASE_NOW),
            holder,
            GuardianCustodyTier::Tier2EoaGuardian,
            BundleConditioningMode::L2SequencerPga,
            BASE_NOW + 10,
            c_bribe_max_wei,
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
        "--keystore",
        "--passphrase-env",
        "--passphrase-file",
        "--rpc-url",
        "--builder-url",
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
