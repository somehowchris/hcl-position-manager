//! Full Cross-Boundary Phase-7 Live Loopback Chain E2E Proofs (`SPEC-14`, `SPEC-15`, `ADR-030`,
//! `INV-CLI-06`).
//!
//! Housed strictly inside `crates/hpm-exec/tests/` so `hpm-exex-indexer` and `hpm-exex-sentinel`
//! remain 100% custody-free (`xtask check-signer-isolation`).
//!
//! Proves the complete end-to-end live loopback pipeline across ALL THREE boundaries:
//! 1. **`ExExIndexerEngine` -> UDS `HPMX` (`0600` + `SO_PEERCRED`) -> `SentinelEngine` -> UDS HMAC
//!    -> isolated `GuardianDaemon` -> mock Base PGA Sequencer RPC:**
//!    - Reverse `lane_id = 2` `SentinelWatchlistSync` -> `lane_id = 0` `WatchlistAck`
//!    - Silent zero-log EIP-1967 proxy upgrade -> `lane_id = 0` `ProtocolRiskSignal` +
//!      `lane_id = 1` crash-atomic `PoolSnapshot` v8 (`.rkyv` BLAKE3 verified)
//!    - Stage-2 counterfactual `evm2 1.0.0` drain + `hpm-kernel::protection_math` +
//!      `HpmPostConditionGuardV2::assertPreconditions` (`0xf04f06a7`) check encoding
//!    - Authenticated HMAC-SHA256 `ProtectionTriggerIntent` over UDS -> isolated `GuardianDaemon`
//!      (`redb` monotonic `intent_seq` anti-replay + independent `evm2` re-simulation +
//!      `verify_executable_gate` + `EoaNativeArgOnly` custody policy + `ExecutionSigner` signing +
//!      durable `ExecutionJournal` + `NonceLease`) -> mock Base `eth_sendRawTransaction` +
//!      duplicate-intent `RejectedReplay` (`E9130`)!
//! 2. **Ethereum Mainnet PBS Bundle Dispatch + Live Reorg `ProtectionIntentCancel`:**
//!    - Live `SentinelEngine -> UDS HMAC -> GuardianDaemon -> mock L1 PBS eth_sendBundle`
//!      (`canRevert: false`, deterministic `replacementUuid`)
//!    - Live `ChainFeedEvent::CanonicalReorged` -> `SentinelEngine` suspends dispatch, rolls back
//!      orphaned Layer-4 griefing charges, transmits authenticated `ProtectionIntentCancel` on
//!      `GUARDIAN_LANE_INTENT_CANCEL` -> `GuardianDaemon` sends `eth_cancelBundle` with matching
//!      `replacementUuid` -> returns `GuardianIntentStatus::Cancelled` -> dispatch resumes strictly
//!      upon matching post-reorg `SnapshotPublished`!

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "cross-boundary E2E tests assert loudly on live UDS IPC, HMAC auth, evm2 replay, and RPC capture"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, U256, address, b256, bytes, keccak256};
use hpm_domain::{AssetId, BlockRef, Chain, ExecutableId, IntentId, RunId, SimulationCertificate};
use hpm_exec::{
    BroadcastClock, CustodyExitArtifact, ExecutionJournal, ExecutionSigner, GuardianBroadcaster,
    GuardianBroadcasterConfig, GuardianCustodyPolicy, GuardianDaemon, GuardianDaemonConfig,
    GuardianHmacKey, HotExitPlanCommitment, HotExitStepCommitment, L1BuilderMethod, LeaseStatus,
    LocalPrivateKeySigner, PinnedReplayDb, RegisteredExitPlan, TxJournalState,
    compute_plan_approval_digest, compute_sealed_executable_id, decode_and_recover_eip1559_raw_rlp,
    executable_row,
};
use hpm_execution_ir::model::{
    ApprovedExecutable, ArgPath, BoundKind, EnforcementMode, Envelope, EoaTx, FeeCeiling,
    PlanApproval, SealedExecutable, StepBound, YieldClass,
};
use hpm_exex_core::{
    BundleDiffView, CanonicalBlockFrame, CanonicalStateReader, ChainFeedEvent,
    DEFAULT_MAX_HPMX_FRAME_BYTES, GUARDIAN_LANE_INTENT_ACK, GUARDIAN_LANE_TRIGGER_INTENT,
    GuardianCustodyTier, GuardianIntentStatus, HPMX_FLAG_REQUEST, INDEXER_LANE_BULK,
    INDEXER_LANE_PRIORITY, INDEXER_LANE_WATCHLIST_SYNC, IndexerIpcEvent, MAX_GUARDIAN_FRAME_BYTES,
    OverlayPin, PeerUidAllowlist, PublishedSnapshotHeader, SecureUdsListener, StateOverlayStack,
    StorageSlotDiff, read_hpmx_frame, write_hpmx_rkyv,
};
use hpm_exex_indexer::{
    ExExIndexerConfig, ExExIndexerEngine, IndexerUdsServer, SlotLayoutKind, encode_univ2_slot8,
    verify_and_read_pool_snapshot,
};
use hpm_exex_sentinel::{
    BidTierSpec, CandidateEvalContext, CandidateEvalOutcome, CandidateTxSummary, ChainEventOutcome,
    ChainFeeEnvironment, CounterfactualTxInput, FrontrunPreservation, GuardianDispatchTransport,
    GuardianDispatcherConfig, GuardianIntentDispatcher, HotExitCacheKey, HotExitCallStep,
    HotExitPlan, IndexerEventOutcome, NativePriceQuote, OnnxInferenceBackend, PositionStateProbe,
    ProtectPolicySpec, SentinelEngine, SentinelStateStore, WatchlistRegistry,
    build_trigger_precondition_call, parse_protect_policies_hcl,
};
use hpm_kernel::ConfirmationTier;
use hpm_pool_state::{
    AddressBytes, B256Bytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId,
    PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader, TokenFlags, TokenId, TokenMeta,
    UniV2SoA,
};
use hpm_rpc::{RollupDaModel, SnapshotHeader};
use hpm_sim::{
    BASE_DENIM_TIMESTAMP, BaseL1FeeConfig, BaseUpgradeId, ChainSimulator, MAINNET_BPO2_TIMESTAMP,
    OfflineWitnessDb, OfflineWitnessSnapshot, ReplayTxRequest, SimulationBlockMode,
    WitnessMissPolicy,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::{Mutex as AsyncMutex, watch};
use url::Url;
use zeroize::Zeroizing;

const HMAC_SECRET: [u8; 32] = [0x6B; 32];
const CALLER_EOA: Address = address!("0x1000000000000000000000000000000000000001");
const POOL_ADDR: Address = address!("0x2000000000000000000000000000000000000002");
const TOKEN0_ADDR: Address = address!("0x3000000000000000000000000000000000000003");
const TOKEN1_ADDR: Address = address!("0x3100000000000000000000000000000000000031");
const PROXY_ADDR: Address = address!("0x5555555555555555555555555555555555555555");
const EXIT_TARGET_ADDR: Address = address!("0x6666666666666666666666666666666666666666");
const EIP1967_IMPL_SLOT: B256 =
    b256!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc");
const STOP_RUNTIME_CODE: &[u8] = &[0x00];

// ============================================================================
// Mock Loopback JSON-RPC Server (Base PGA Sequencer & Ethereum L1 PBS Builder)
// ============================================================================

#[derive(Default)]
struct MockRpcState {
    requests: AsyncMutex<Vec<Value>>,
}

async fn spawn_mock_rpc_server(state: Arc<MockRpcState>) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock rpc");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut content_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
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
                let body = header_end.map_or(&raw[..], |h| &raw[h..]);
                let parsed: Value = serde_json::from_slice(body).unwrap_or_else(|_| json!({}));
                let method = parsed
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let id = parsed.get("id").cloned().unwrap_or_else(|| json!(1));
                let result_val = match method.as_str() {
                    "eth_sendRawTransaction" => {
                        let tx_hex = parsed
                            .get("params")
                            .and_then(Value::as_array)
                            .and_then(|a| a.first())
                            .and_then(Value::as_str)
                            .unwrap_or("0x");
                        let raw_tx = hex::decode(tx_hex.strip_prefix("0x").unwrap_or(tx_hex))
                            .unwrap_or_default();
                        let h = keccak256(&raw_tx);
                        json!(format!("{h:#x}"))
                    }
                    "eth_sendBundle" | "mev_sendBundle" => {
                        json!({ "bundleHash": format!("{:#x}", B256::repeat_byte(0xbe)) })
                    }
                    "eth_cancelBundle" => json!(true),
                    _ => json!(null),
                };
                st.requests.lock().await.push(parsed);

                let resp_body = serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result_val
                }))
                .expect("serialize jsonrpc");
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = socket.write_all(http.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Url::parse(&format!("http://{addr}/")).expect("valid mock url")
}

// ============================================================================
// Fixture Builders
// ============================================================================

fn build_eoa_policy() -> ProtectPolicySpec {
    let hcl = r#"
policy "protect" "cross_boundary_eoa_shield" {
  version = "1.0.0"
  risk_mandate = risk_mandate.guard
  custody {
    tier = "tier2_eoa_guardian"
  }
  scope {
    positions = [position.main_vault]
    base_currency = asset.usdc
    exit_sink_asset = asset.usdc
    exit_recipient = "holder"
  }
  triggers {
    pool_reserve_drain {
      max_reserve_drain_bps = bps(1500)
    }
    protocol_pause_or_upgrade {
      on_proxy_impl_change = true
      on_codehash_drift = true
    }
  }
  economics {
    max_exit_cost_bps = bps(250)
    reentry_slippage_bps = bps(35)
    forgone_yield_horizon_secs = 86400
  }
  anti_griefing {
    cooldown_secs = 300
    hysteresis_reenter_margin_bps = bps(50)
    max_protection_cost_bps_per_24h = bps(300)
    require_atomic_l1_bundle_cond = true
    require_guard_v2_precondition = true
  }
}
"#;
    parse_protect_policies_hcl(hcl)
        .expect("valid HCL")
        .into_iter()
        .next()
        .expect("one policy")
}

fn build_baseline_pools(
    chain: Chain,
    block_number: u64,
    block_hash: B256,
    ts: u64,
) -> PoolSnapshot {
    let header = PoolSnapshotHeader::from_block_ref(BlockRef {
        chain,
        number: block_number,
        hash: block_hash,
        parent_hash: B256::ZERO,
        state_root: B256::repeat_byte(0xaa),
        timestamp: ts,
    });
    let tokens = vec![
        TokenMeta {
            address: AddressBytes::from(TOKEN0_ADDR),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 0,
        },
        TokenMeta {
            address: AddressBytes::from(TOKEN1_ADDR),
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 0,
        },
    ];
    let locators = vec![PoolLocator {
        protocol_tag: PoolKindTag::UniV2,
        flags: PoolFlags::new(
            PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
        ),
        row_index: 0,
    }];
    let csr = PoolGraphCsr::build(2, &[&[TokenId(0), TokenId(1)]], locators).expect("csr");
    let bitmaps = PoolBitmaps::from_csr(&csr);
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
    snap.uni_v2 = UniV2SoA {
        pool_ids: vec![PoolId(0)],
        addresses: vec![AddressBytes::from(POOL_ADDR)],
        reserve0: vec![1_000_000],
        reserve1: vec![2_000_000],
        fee_bps: vec![30],
        gas_overhead: vec![105_000],
        ..UniV2SoA::default()
    };
    snap.validate_invariants().expect("valid baseline");
    snap
}

fn build_drain_witness(header: SnapshotHeader, holder: Address) -> OfflineWitnessDb {
    // TOKEN0_ADDR: CALLDATASIZE == 4 -> drain slot 0 from 1_000_000_000_000 to 250_000_000_000!
    //              otherwise -> return SLOAD(0) (balanceOf view).
    let token_code: Vec<u8> = vec![
        0x36, 0x60, 0x04, 0x14, 0x60, 0x12, 0x57, // CALLDATASIZE == 4 -> pc 18
        0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3, // RETURN(SLOAD(0))
        0x5b, // pc 18
        0x64, 0x3a, 0x35, 0x29, 0x44, 0x00, // PUSH5 250_000_000_000
        0x60, 0x00, 0x55, // SSTORE(0)
        0x00, // STOP
    ];
    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    snap.insert_eoa(CALLER_EOA, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_eoa(holder, U256::from(10_000_000_000_000_000_000u128), 0);
    let _ = snap.insert_contract(TOKEN0_ADDR, &token_code, U256::ZERO, 1);
    snap.insert_storage(TOKEN0_ADDR, U256::ZERO, U256::from(1_000_000_000_000u64));
    let _ = snap.insert_contract(EXIT_TARGET_ADDR, STOP_RUNTIME_CODE, U256::ZERO, 1);
    snap.insert_eoa(POOL_ADDR, U256::ZERO, 1);
    OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup)
}

/// Encodes canonical Uniswap V3 `exactInputSingle` (`0x414bf389`) 8-word static tuple calldata
/// carrying real on-chain `recipient`, `deadline`, and `amountOutMinimum` words (`C2-06`).
fn encode_exact_input_single_calldata(
    token_in: Address,
    token_out: Address,
    recipient: Address,
    deadline: u64,
    amount_in: U256,
    amount_out_min: U256,
) -> Bytes {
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
    Bytes::from(out)
}

fn build_hot_exit_plan(
    chain: Chain,
    position_key: B256,
    holder: Address,
    header: SnapshotHeader,
    deadline: u64,
) -> HotExitPlan {
    // Exit routes through an independent healthy pool (PoolId(1)), NOT the drained pool (PoolId(0)).
    let mut touched_pools = PoolBitmaps::default().active_pools;
    touched_pools.insert(1);
    let calldata = encode_exact_input_single_calldata(
        TOKEN1_ADDR,
        TOKEN0_ADDR,
        holder,
        deadline,
        U256::from(2_000_000u64),
        U256::from(1_000_000u64),
    );
    HotExitPlan {
        key: HotExitCacheKey::new(position_key, 10_000),
        chain,
        holder,
        custody_tier: GuardianCustodyTier::Tier2EoaGuardian,
        pinned_block_number: header.block_number,
        pinned_block_hash: header.block_hash,
        snapshot_generation: 1,
        exit_sink_asset: TOKEN0_ADDR,
        expected_gas_units: 100_000,
        estimated_slippage_base: U256::from(1_500_000_000u64),
        expected_net_output_base: U256::from(498_500_000_000u64),
        min_amount_out_base: U256::from(495_000_000_000u64),
        representative_tx_rlp: Bytes::from_static(&[0x02, 0xf8, 0x01]),
        touched_pool_ids: touched_pools,
        has_native_arg_bounds: true,
        precondition_call: None,
        steps: vec![HotExitCallStep {
            target: EXIT_TARGET_ADDR,
            selector: Some([0x41, 0x4b, 0xf3, 0x89]),
            calldata,
            native_value: U256::ZERO,
            is_static: false,
        }],
        plan_digest: B256::ZERO,
    }
}

fn build_registered_eoa_plan(
    chain: Chain,
    policy_id: B256,
    exit_plan_digest: B256,
    holder: Address,
    deadline: u64,
    plan_block: BlockRef,
    hot_plan: &HotExitPlan,
) -> RegisteredExitPlan {
    let intent_id = IntentId(B256::repeat_byte(0xd1));
    let bounds = vec![
        StepBound {
            bound: BoundKind::MinReceived {
                asset: AssetId::erc20(chain, TOKEN0_ADDR),
                amount: U256::from(1_000_000u64),
                class: YieldClass::Market,
            },
            mode: EnforcementMode::NativeArg {
                call: 0,
                path: ArgPath::new("params.amountOutMinimum").expect("path"),
            },
        },
        StepBound {
            bound: BoundKind::Recipient { address: holder },
            mode: EnforcementMode::NativeArg {
                call: 0,
                path: ArgPath::new("params.recipient").expect("path"),
            },
        },
        StepBound {
            bound: BoundKind::Deadline { unix: deadline },
            mode: EnforcementMode::NativeArg {
                call: 0,
                path: ArgPath::new("params.deadline").expect("path"),
            },
        },
    ];
    let step0 = &hot_plan.steps[0];
    let mut outer_executable = SealedExecutable {
        id: ExecutableId(B256::ZERO),
        step: 0,
        chain,
        envelope: Envelope::Eoa(EoaTx {
            from: holder,
            nonce: 0,
            to: step0.target,
            value: step0.native_value,
            data: step0.calldata.clone(),
        }),
        bounds,
        code_pins: Vec::new(),
        gas_ceiling: 200_000,
        deadline,
        verify: Vec::new(),
        intents: Vec::new(),
    };
    outer_executable.id = compute_sealed_executable_id(&outer_executable, &plan_block);

    let mut approval = PlanApproval {
        intent_id,
        executables: vec![ApprovedExecutable {
            id: outer_executable.id,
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
    approval.digest = compute_plan_approval_digest(&approval);

    let base_simulation_certificate = SimulationCertificate {
        execution_id: outer_executable.id.0,
        approval_digest: approval.digest.0,
        block_ref: plan_block,
        mandate_hash: B256::repeat_byte(0x3a),
        expires_at_unix_secs: deadline,
        simulation_outcome_digest: B256::repeat_byte(0x55),
    };
    let hot_exit_commitment = HotExitPlanCommitment {
        position_key: hot_plan.key.position_key,
        unwind_pct_bps: hot_plan.key.unwind_pct_bps,
        custody_tier: hot_plan.custody_tier,
        pinned_block_number: hot_plan.pinned_block_number,
        pinned_block_hash: hot_plan.pinned_block_hash,
        snapshot_generation: hot_plan.snapshot_generation,
        exit_sink_asset: hot_plan.exit_sink_asset,
        expected_gas_units: hot_plan.expected_gas_units,
        estimated_slippage_base: hot_plan.estimated_slippage_base,
        expected_net_output_base: hot_plan.expected_net_output_base,
        min_amount_out_base: hot_plan.min_amount_out_base,
        has_native_arg_bounds: hot_plan.has_native_arg_bounds,
        precondition_call: None,
        steps: hot_plan
            .steps
            .iter()
            .map(|s| HotExitStepCommitment {
                target: s.target,
                is_static: s.is_static,
                native_value: s.native_value,
                calldata: bytes::Bytes::clone(&s.calldata.0),
            })
            .collect(),
    };
    RegisteredExitPlan {
        policy_id,
        exit_plan_digest,
        holder,
        chain,
        plan_block,
        outer_executable,
        approval,
        base_simulation_certificate,
        custody_artifact: CustodyExitArtifact::EoaNativeArg,
        default_gas_limit: 100_000,
        default_max_fee_per_gas: 10_000_000_000,
        default_max_priority_fee_per_gas: 2_000_000_000,
        hot_exit_commitment: Some(hot_exit_commitment),
    }
}

fn hmac_key() -> GuardianHmacKey {
    let mut raw = HMAC_SECRET.to_vec();
    GuardianHmacKey::from_zeroized_bytes(&mut raw).expect("valid 32B hmac key")
}

// ============================================================================
// Test 1: Full Base Chain — ExExIndexerEngine -> UDS HPMX -> SentinelEngine ->
// UDS HMAC -> Isolated GuardianDaemon -> Mock Base PGA Broadcast + Anti-Replay
// ============================================================================

#[tokio::test]
async fn full_cross_boundary_base_chain_indexer_uds_sentinel_hmac_guardian_pga_broadcast() {
    let dir = TempDir::new().expect("tempdir");
    let now_secs = BASE_DENIM_TIMESTAMP + 700;
    let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");

    let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("ephemeral holder key");
    let holder = holder_signer.address();

    // ------------------------------------------------------------------------
    // Stage 1: ExExIndexerEngine + live UDS HPMX Server (`indexer.sock`)
    // ------------------------------------------------------------------------
    let h100 = SnapshotHeader {
        chain: Chain::Base,
        block_number: 25_000_100,
        block_hash: B256::repeat_byte(0x10),
        parent_hash: B256::repeat_byte(0x09),
        state_root: B256::repeat_byte(0x20),
        timestamp: now_secs,
        base_fee_per_gas: 10_000_000,
        excess_blob_gas: None,
        prevrandao: Some(B256::repeat_byte(0x33)),
    };
    let h101 = SnapshotHeader {
        block_number: 25_000_101,
        block_hash: B256::repeat_byte(0x11),
        parent_hash: h100.block_hash,
        state_root: B256::repeat_byte(0x21),
        timestamp: now_secs + 1,
        ..h100
    };

    let mut idx_witness = OfflineWitnessSnapshot::pinned_to(h101);
    let pool_codehash =
        idx_witness.insert_contract(POOL_ADDR, &[0x60, 0x00, 0x60, 0x00, 0xf3], U256::ZERO, 1);
    idx_witness.insert_storage(
        POOL_ADDR,
        U256::from(8u64),
        encode_univ2_slot8(
            1_250_000,
            1_750_000,
            u32::try_from(now_secs + 1).unwrap_or(0),
        ),
    );
    let mut idx_cfg = ExExIndexerConfig::new(Chain::Base, dir.path().join("indexer"));
    idx_cfg.cross_verify_interval_blocks = 0;
    let mut indexer = ExExIndexerEngine::open(
        idx_cfg,
        build_baseline_pools(
            Chain::Base,
            h100.block_number,
            h100.block_hash,
            h100.timestamp,
        ),
        Some(CanonicalStateReader::InMemoryFixture(
            OfflineWitnessDb::new(idx_witness, WitnessMissPolicy::AllowEmptyAccountLookup),
        )),
    )
    .expect("open indexer");
    indexer
        .decoders_mut()
        .pin_binding(POOL_ADDR, pool_codehash, SlotLayoutKind::UniV2PackedSlot8);

    let indexer_sock = dir.path().join("exex-indexer.sock");
    let (indexer_uds, mut watchlist_rx) = IndexerUdsServer::bind(
        &indexer_sock,
        allowlist.clone(),
        Arc::clone(indexer.publisher()),
    )
    .expect("bind indexer uds");
    let indexer_uds = Arc::new(indexer_uds);
    let (idx_shutdown_tx, idx_shutdown_rx) = watch::channel(false);
    let idx_task = tokio::spawn({
        let srv = Arc::clone(&indexer_uds);
        async move {
            srv.serve(idx_shutdown_rx).await;
        }
    });

    // Connect Sentinel's UDS subscriber stream to ExExIndexerEngine
    let idx_stream = UnixStream::connect(&indexer_sock)
        .await
        .expect("connect to indexer uds");
    let (mut idx_read, mut idx_write) = idx_stream.into_split();
    for _ in 0..50 {
        if indexer.publisher().subscriber_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(indexer.publisher().subscriber_count(), 1);

    // ------------------------------------------------------------------------
    // Stage 2: Isolated GuardianDaemon + Mock Base Sequencer RPC
    // ------------------------------------------------------------------------
    let rpc_state = Arc::new(MockRpcState::default());
    let rpc_url = spawn_mock_rpc_server(Arc::clone(&rpc_state)).await;
    let guardian_sock = dir.path().join("sentinel-exec.sock");
    let guardian_db = dir.path().join("guardian-journal.redb");
    let guardian_listener =
        SecureUdsListener::bind(&guardian_sock, allowlist.clone()).expect("bind guardian uds");

    let sentinel_pin = OverlayPin::from_block_ref(
        h101.to_block_ref(),
        h101.base_fee_per_gas,
        B256::repeat_byte(0x33),
        0,
    );
    let guardian_clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now_secs + 1)));
    let mut daemon = GuardianDaemon::new(
        GuardianDaemonConfig {
            base_l1_fee_override: Some(BaseL1FeeConfig::zero(h101.block_number)),
            ..GuardianDaemonConfig::default()
        },
        hmac_key(),
        ExecutionJournal::open(&guardian_db).expect("open guardian journal"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        PinnedReplayDb::new(sentinel_pin, build_drain_witness(h101, holder)),
        GuardianBroadcaster::new(GuardianBroadcasterConfig {
            sequencer_rpcs: BTreeMap::from([(Chain::Base, rpc_url)]),
            ..GuardianBroadcasterConfig::default()
        })
        .expect("broadcaster"),
    )
    .expect("create guardian daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(guardian_clock);

    // ------------------------------------------------------------------------
    // Stage 3: Zero-Custody SentinelEngine wired to Guardian UDS
    // ------------------------------------------------------------------------
    let policy = build_eoa_policy();
    let position_key = B256::repeat_byte(0xab);
    let mut watchlist = WatchlistRegistry::new(Chain::Base);
    watchlist.watch_pool(POOL_ADDR);
    watchlist.watch_pool(TOKEN0_ADDR);
    watchlist.watch_protocol_or_proxy(PROXY_ADDR);

    let dispatcher = GuardianIntentDispatcher::new(GuardianDispatcherConfig {
        socket_path: guardian_sock.clone(),
        hmac_secret: Zeroizing::new(HMAC_SECRET.to_vec()),
        allowed_peer_uids: Some(allowlist.clone()),
        request_timeout: Duration::from_secs(2),
        intent_ttl_secs: 10,
    })
    .expect("guardian dispatcher");

    let mut sentinel = SentinelEngine::new(
        StateOverlayStack::new(
            sentinel_pin,
            CanonicalStateReader::InMemoryFixture(build_drain_witness(h101, holder)),
        ),
        SentinelStateStore::open(dir.path().join("sentinel.redb")).expect("sentinel store"),
        policy,
        watchlist,
        OnnxInferenceBackend::Disabled,
        GuardianDispatchTransport::AuthenticatedUds(dispatcher),
    )
    .expect("create sentinel engine");

    // ------------------------------------------------------------------------
    // Step A: Live Watchlist Sync (Sentinel -> lane 2 -> Indexer -> lane 0 Ack)
    // ------------------------------------------------------------------------
    let sync_msg = sentinel.build_watchlist_sync();
    write_hpmx_rkyv(
        &mut idx_write,
        INDEXER_LANE_WATCHLIST_SYNC,
        HPMX_FLAG_REQUEST,
        &sync_msg,
        DEFAULT_MAX_HPMX_FRAME_BYTES,
    )
    .await
    .expect("send watchlist sync");
    let recv_sync = tokio::time::timeout(Duration::from_secs(2), watchlist_rx.recv())
        .await
        .expect("watchlist sync timeout")
        .expect("watchlist sync");
    let ack = indexer
        .apply_watchlist_sync(&recv_sync)
        .expect("apply watchlist sync");
    indexer_uds.send_watchlist_ack(ack);

    // ------------------------------------------------------------------------
    // Step B: Indexer commits Block 25_000_101 (silent EIP-1967 proxy upgrade +
    // UniV2 reserve update) -> streams lane_id=0 RiskSignal + lane_id=1 Snapshot
    // ------------------------------------------------------------------------
    let diff_101 = BundleDiffView {
        first_block: h101.block_number,
        storage_diffs: vec![
            StorageSlotDiff {
                address: PROXY_ADDR,
                slot: U256::from_be_bytes(EIP1967_IMPL_SLOT.0),
                prev_value: U256::from(0x1111u64),
                next_value: U256::from(0x2222u64),
            },
            StorageSlotDiff {
                address: POOL_ADDR,
                slot: U256::from(8u64),
                prev_value: encode_univ2_slot8(
                    1_000_000,
                    2_000_000,
                    u32::try_from(now_secs).unwrap_or(0),
                ),
                next_value: encode_univ2_slot8(
                    1_250_000,
                    1_750_000,
                    u32::try_from(now_secs + 1).unwrap_or(0),
                ),
            },
        ],
        receipt_logs: Vec::new(), // 0 logs!
        ..BundleDiffView::default()
    };
    let idx_step = indexer
        .process_event(ChainFeedEvent::CanonicalCommitted {
            chain: Chain::Base,
            blocks: vec![CanonicalBlockFrame {
                header: h101.to_block_ref(),
                base_fee_per_gas: h101.base_fee_per_gas,
                excess_blob_gas: None,
                prevrandao: B256::repeat_byte(0x33),
                timestamp_ms: Some((now_secs + 1).saturating_mul(1_000)),
                transactions: Vec::new(),
            }],
            diff: Arc::new(diff_101),
        })
        .expect("indexer commit block 101");
    assert_eq!(idx_step.finished_height_to_emit, Some(h101.block_number));

    // Sentinel consumes the REAL HPMX wire frames from ExExIndexerEngine!
    let mut saw_ack = false;
    let mut saw_risk_fired = false;
    let mut saw_snapshot_synced = false;
    for _ in 0..16 {
        let frame = tokio::time::timeout(
            Duration::from_secs(2),
            read_hpmx_frame(&mut idx_read, DEFAULT_MAX_HPMX_FRAME_BYTES),
        )
        .await
        .expect("indexer frame timeout")
        .expect("valid indexer HPMX frame");
        let ev: IndexerIpcEvent = frame.deserialize_payload().expect("decode IndexerIpcEvent");
        match (frame.header.lane_id, &ev) {
            (INDEXER_LANE_PRIORITY, IndexerIpcEvent::WatchlistAck { .. }) => {
                let out = sentinel.on_indexer_event(ev).expect("apply ack");
                if matches!(
                    out,
                    IndexerEventOutcome::WatchlistAcknowledged {
                        fully_synced: true,
                        ..
                    }
                ) {
                    saw_ack = true;
                }
            }
            (INDEXER_LANE_PRIORITY, IndexerIpcEvent::ProtocolRiskSignal(_)) => {
                let out = sentinel.on_indexer_event(ev).expect("apply risk");
                if matches!(
                    out,
                    IndexerEventOutcome::RiskSignalEvaluated {
                        fired_trigger: Some(_)
                    }
                ) {
                    saw_risk_fired = true;
                }
            }
            (INDEXER_LANE_BULK, IndexerIpcEvent::SnapshotPublished(hdr)) => {
                // Verify crash-atomic PoolSnapshot v8 on disk via BLAKE3 + bytecheck!
                let aligned = verify_and_read_pool_snapshot(hdr).expect("verify .rkyv snapshot");
                let archived =
                    PoolSnapshot::access_archived(aligned.as_slice()).expect("archived snapshot");
                assert_eq!(archived.format_version, PoolSnapshot::FORMAT_VERSION);
                assert_eq!(archived.header.block_number, h101.block_number);

                let out = sentinel.on_indexer_event(ev).expect("apply snapshot");
                if matches!(
                    out,
                    IndexerEventOutcome::SnapshotSynced {
                        pin_matched: true,
                        dispatch_active: true,
                    }
                ) {
                    saw_snapshot_synced = true;
                }
            }
            _ => {
                let _ = sentinel.on_indexer_event(ev);
            }
        }
        if saw_ack && saw_risk_fired && saw_snapshot_synced {
            break;
        }
    }
    assert!(saw_ack, "Sentinel must receive WatchlistAck on lane 0");
    assert!(
        saw_risk_fired,
        "Sentinel must receive & fire on lane 0 silent proxy ProtocolRiskSignal"
    );
    assert!(
        saw_snapshot_synced,
        "Sentinel must verify & sync lane 1 PoolSnapshot v8"
    );

    // Precompute & register the synchronized block-101 hot exit plan in both Sentinel and Guardian!
    let deadline = (now_secs + 1).saturating_add(600);
    let hot_plan = build_hot_exit_plan(Chain::Base, position_key, holder, h101, deadline);
    let plan_digest = sentinel
        .upsert_hot_exit_plan(hot_plan.clone())
        .expect("upsert hot exit plan");

    // Register the EXACT (policy_id, plan_digest) inside the isolated GuardianDaemon!
    let reg_plan = build_registered_eoa_plan(
        Chain::Base,
        sentinel.policy_id(),
        plan_digest,
        holder,
        deadline,
        h101.to_block_ref(),
        &hot_plan,
    );
    let exe_id = reg_plan.outer_executable.id;
    daemon
        .register_exit_plan(reg_plan)
        .expect("register authenticated exit plan");

    let (g_shutdown_tx, mut g_shutdown_rx) = watch::channel(false);
    let guardian_task = tokio::spawn(async move {
        daemon
            .run_until_shutdown(&guardian_listener, &mut g_shutdown_rx)
            .await
            .expect("guardian daemon clean");
    });

    // ------------------------------------------------------------------------
    // Step C: Sentinel runs counterfactual evm2 + protection_math + UDS HMAC ->
    // Isolated GuardianDaemon -> Mock Base PGA Broadcast!
    // ------------------------------------------------------------------------
    let probes = [PositionStateProbe::PoolTokenBalance {
        pool: POOL_ADDR,
        token: TOKEN0_ADDR,
        fallback_storage_slot: Some(U256::ZERO),
        position_share_bps: 5_000,
        unit_price_base_num: U256::from(1u64),
        unit_price_base_den: U256::from(1u64),
    }];
    let fee_env = ChainFeeEnvironment::BasePostDenim {
        l2_base_fee_wei: 10_000_000,
        da_model: RollupDaModel::OpStack {
            l1_base_fee_wei: 10_000_000_000,
            blob_base_fee_wei: 1_000_000_000,
            base_fee_scalar: 1_368,
            blob_fee_scalar: 810_949,
            is_fjord: true,
            operator_fee_scalar: 100,
            operator_fee_constant: 100_000,
        },
        l1_block_info: None,
        upgrade: BaseUpgradeId::Denim,
        block_timestamp: now_secs + 1,
    };
    let tiers = [BidTierSpec {
        label: "p90",
        priority_fee_per_gas_wei: 100_000_000,
        p_incl_bps: 9_800,
    }];
    let tx_hash = B256::repeat_byte(0xd1);
    let eval_ctx = CandidateEvalContext {
        position_key,
        holder,
        confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
        now_unix_secs: now_secs + 1,
        tx_summary: CandidateTxSummary {
            tx_hash,
            from: CALLER_EOA,
            to: Some(TOKEN0_ADDR),
            input: &[0xde, 0xad, 0xbe, 0xef],
            gas_limit: 200_000,
            access_list_addresses: &[],
            access_list_slots: &[],
            target_code_len: 29,
            target_age_blocks: 100_000,
            is_eip7702_delegated: false,
        },
        raw_calldata: &[0xde, 0xad, 0xbe, 0xef],
        target_code: &[],
        tx_input: CounterfactualTxInput::Structured {
            tx_hash,
            request: Box::new(ReplayTxRequest::eip1559_call(
                CALLER_EOA,
                TOKEN0_ADDR,
                U256::ZERO,
                bytes!("deadbeef"),
                0,
                200_000,
                2_000_000_000,
                100_000_000,
            )),
        },
        chain_sim: ChainSimulator::for_header(
            h101,
            SimulationBlockMode::HistoricalReplay,
            Address::repeat_byte(0xfe),
            BaseL1FeeConfig::zero(h101.block_number),
        )
        .expect("base sim"),
        probes: &probes,
        fee_env: &fee_env,
        native_price: NativePriceQuote::per_eth(U256::from(3_000_000_000u64)),
        forgone_yield_base: U256::from(100_000_000u64),
        reentry_gas_limit: 300_000,
        base_p_material_bps: 10_000,
        bid_tiers: &tiers,
        frontrun_preservation: FrontrunPreservation::DoesNotPreserve,
        standalone_credibility: None,
        guard_v2_address: None,
    };

    // Also verify GuardV2 precondition encoding (0xf04f06a7) over the fired drain trigger!
    let synthetic_fired = [hpm_exex_sentinel::FiredTrigger::PoolReserveDrain {
        pool: POOL_ADDR,
        token: TOKEN0_ADDR,
        pre_balance: U256::from(1_000_000_000_000u64),
        post_balance: U256::from(250_000_000_000u64),
        observed_drain_bps: 7_500,
        threshold_bps: 1_500,
    }];
    let guard_v2 =
        build_trigger_precondition_call(None, U256::from(now_secs + 12), &synthetic_fired)
            .expect("GuardV2 precondition encoding");
    assert_eq!(guard_v2.call.selector, Some([0xf0, 0x4f, 0x06, 0xa7]));

    let eval_out = sentinel
        .evaluate_candidate_tx(&eval_ctx)
        .await
        .expect("end-to-end Sentinel -> Guardian dispatch");
    let (sent_intent, ack) = match eval_out {
        CandidateEvalOutcome::DispatchedGuardianIntent { intent, ack, .. } => Some((intent, ack)),
        _ => None,
    }
    .expect("expected DispatchedGuardianIntent");
    assert_eq!(sent_intent.intent_seq, 1);
    assert_eq!(ack.status, GuardianIntentStatus::Submitted, "{ack:?}");
    let broadcast_tx_hash = ack.tx_hash.expect("submitted tx_hash").to_b256();

    // Replay attack: re-sending the exact same HMAC-authenticated intent MUST be rejected (E9130)!
    let mut replay_stream = UnixStream::connect(&guardian_sock)
        .await
        .expect("connect replay stream");
    write_hpmx_rkyv(
        &mut replay_stream,
        GUARDIAN_LANE_TRIGGER_INTENT,
        HPMX_FLAG_REQUEST,
        sent_intent.as_ref(),
        MAX_GUARDIAN_FRAME_BYTES,
    )
    .await
    .expect("write replay");
    let replay_reply = read_hpmx_frame(&mut replay_stream, MAX_GUARDIAN_FRAME_BYTES)
        .await
        .expect("read replay reply");
    assert_eq!(replay_reply.header.lane_id, GUARDIAN_LANE_INTENT_ACK);
    let replay_ack: hpm_exex_core::ProtectionIntentAck = replay_reply
        .deserialize_payload()
        .expect("decode replay ack");
    assert_eq!(replay_ack.status, GuardianIntentStatus::RejectedReplay);
    assert_eq!(replay_ack.diag_code, Some(9130));

    // Shut down daemons cleanly (closing open client UDS streams first) and verify mock RPC + durable ExecutionJournal!
    drop(replay_stream);
    drop(idx_read);
    drop(idx_write);
    let _ = g_shutdown_tx.send(true);
    guardian_task.await.expect("join guardian");
    let _ = idx_shutdown_tx.send(true);
    idx_task.await.expect("join indexer uds");

    let rpc_reqs = rpc_state.requests.lock().await;
    assert_eq!(rpc_reqs.len(), 1);
    assert_eq!(rpc_reqs[0]["method"], "eth_sendRawTransaction");
    let raw_hex = rpc_reqs[0]["params"][0].as_str().expect("raw tx hex");
    let raw_bytes = hex::decode(raw_hex.strip_prefix("0x").unwrap_or(raw_hex)).expect("decode hex");
    let (decoded_tx, recovered_sender, computed_hash) =
        decode_and_recover_eip1559_raw_rlp(&raw_bytes).expect("recover signed tx");
    assert_eq!(recovered_sender, holder);
    assert_eq!(computed_hash, broadcast_tx_hash);
    assert_eq!(decoded_tx.chain_id, Chain::Base.chain_id().0);

    let reopened = ExecutionJournal::open(&guardian_db).expect("reopen journal");
    let (row_id, row_idx) = executable_row(exe_id);
    let entry = reopened
        .load_entry(row_id, row_idx)
        .expect("load entry")
        .expect("journal entry exists");
    assert_eq!(
        entry.state,
        TxJournalState::Broadcasted {
            tx_hash: broadcast_tx_hash
        }
    );
    let lease = reopened
        .load_nonce_lease(Chain::Base, holder, 0)
        .expect("load lease")
        .expect("active lease");
    assert_eq!(lease.status, LeaseStatus::Active);
}

// ============================================================================
// Test 2: Ethereum L1 PBS `eth_sendBundle` + Live Reorg `ProtectionIntentCancel`
// ============================================================================

#[tokio::test]
async fn full_cross_boundary_l1_pbs_bundle_and_reorg_protection_intent_cancel() {
    let dir = TempDir::new().expect("tempdir");
    let now_secs = MAINNET_BPO2_TIMESTAMP + 700;
    let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");

    let holder_signer = LocalPrivateKeySigner::random_ephemeral().expect("ephemeral l1 key");
    let holder = holder_signer.address();

    let h100 = SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number: 24_000_100,
        block_hash: B256::repeat_byte(0x41),
        parent_hash: B256::repeat_byte(0x40),
        state_root: B256::repeat_byte(0x51),
        timestamp: now_secs,
        base_fee_per_gas: 10_000_000_000,
        excess_blob_gas: Some(0),
        prevrandao: Some(B256::repeat_byte(0x61)),
    };
    let h99 = SnapshotHeader {
        block_number: 24_000_099,
        block_hash: B256::repeat_byte(0x40),
        parent_hash: B256::repeat_byte(0x3f),
        state_root: B256::repeat_byte(0x50),
        timestamp: now_secs.saturating_sub(12),
        ..h100
    };
    let h100_alt = SnapshotHeader {
        block_number: 24_000_100,
        block_hash: B256::repeat_byte(0x99),
        parent_hash: h99.block_hash,
        state_root: B256::repeat_byte(0x9a),
        timestamp: now_secs + 1,
        ..h100
    };

    // Mock L1 PBS Builder receiving eth_sendBundle + eth_cancelBundle
    let builder_state = Arc::new(MockRpcState::default());
    let builder_url = spawn_mock_rpc_server(Arc::clone(&builder_state)).await;

    let guardian_sock = dir.path().join("l1-guardian.sock");
    let guardian_db = dir.path().join("l1-guardian.redb");
    let guardian_listener =
        SecureUdsListener::bind(&guardian_sock, allowlist.clone()).expect("bind l1 guardian");
    let guardian_clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now_secs)));

    let l1_pin = OverlayPin::from_block_ref(
        h100.to_block_ref(),
        h100.base_fee_per_gas,
        B256::repeat_byte(0x61),
        0,
    );
    let mut daemon = GuardianDaemon::new(
        GuardianDaemonConfig::default(),
        hmac_key(),
        ExecutionJournal::open(&guardian_db).expect("open l1 journal"),
        GuardianCustodyPolicy::EoaNativeArgOnly,
        PinnedReplayDb::new(l1_pin, build_drain_witness(h100, holder)),
        GuardianBroadcaster::new(GuardianBroadcasterConfig {
            ethereum_builders: vec![builder_url],
            ethereum_bundle_method: L1BuilderMethod::EthSendBundle,
            ..GuardianBroadcasterConfig::default()
        })
        .expect("l1 broadcaster"),
    )
    .expect("create l1 daemon")
    .with_signer(ExecutionSigner::LocalPrivateKey(holder_signer))
    .with_clock(guardian_clock);

    let policy = build_eoa_policy();
    let position_key = B256::repeat_byte(0xcd);
    let mut watchlist = WatchlistRegistry::new(Chain::EthereumMainnet);
    watchlist.watch_pool(POOL_ADDR);
    watchlist.watch_pool(TOKEN0_ADDR);

    let dispatcher = GuardianIntentDispatcher::new(GuardianDispatcherConfig {
        socket_path: guardian_sock,
        hmac_secret: Zeroizing::new(HMAC_SECRET.to_vec()),
        allowed_peer_uids: Some(allowlist),
        request_timeout: Duration::from_secs(2),
        intent_ttl_secs: 10,
    })
    .expect("l1 dispatcher");

    let mut sentinel = SentinelEngine::new(
        StateOverlayStack::new(
            l1_pin,
            CanonicalStateReader::InMemoryFixture(build_drain_witness(h100, holder)),
        ),
        SentinelStateStore::open(dir.path().join("l1-sentinel.redb")).expect("l1 store"),
        policy,
        watchlist,
        OnnxInferenceBackend::Disabled,
        GuardianDispatchTransport::AuthenticatedUds(dispatcher),
    )
    .expect("l1 sentinel");

    let deadline = now_secs.saturating_add(600);
    let hot_l1_plan =
        build_hot_exit_plan(Chain::EthereumMainnet, position_key, holder, h100, deadline);
    let plan_digest = sentinel
        .upsert_hot_exit_plan(hot_l1_plan.clone())
        .expect("upsert l1 plan");
    daemon
        .register_exit_plan(build_registered_eoa_plan(
            Chain::EthereumMainnet,
            sentinel.policy_id(),
            plan_digest,
            holder,
            deadline,
            h100.to_block_ref(),
            &hot_l1_plan,
        ))
        .expect("register authenticated l1 plan");

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let srv_task = tokio::spawn(async move {
        daemon
            .run_until_shutdown(&guardian_listener, &mut shutdown_rx)
            .await
            .expect("l1 daemon exit clean");
    });

    // 1. Sentinel triggers L1 PBS standalone credible bundle -> Guardian submits eth_sendBundle!
    let probes = [PositionStateProbe::PoolTokenBalance {
        pool: POOL_ADDR,
        token: TOKEN0_ADDR,
        fallback_storage_slot: Some(U256::ZERO),
        position_share_bps: 5_000,
        unit_price_base_num: U256::from(1u64),
        unit_price_base_den: U256::from(1u64),
    }];
    let fee_env = ChainFeeEnvironment::EthereumMainnet {
        base_fee_wei: h100.base_fee_per_gas,
    };
    let tiers = [BidTierSpec {
        label: "p90",
        priority_fee_per_gas_wei: 1_000_000_000,
        p_incl_bps: 9_800,
    }];
    let tx_hash = B256::repeat_byte(0xdd);
    let eval_out = sentinel
        .evaluate_candidate_tx(&CandidateEvalContext {
            position_key,
            holder,
            confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
            now_unix_secs: now_secs,
            tx_summary: CandidateTxSummary {
                tx_hash,
                from: CALLER_EOA,
                to: Some(TOKEN0_ADDR),
                input: &[0xde, 0xad, 0xbe, 0xef],
                gas_limit: 200_000,
                access_list_addresses: &[],
                access_list_slots: &[],
                target_code_len: 29,
                target_age_blocks: 100_000,
                is_eip7702_delegated: false,
            },
            raw_calldata: &[0xde, 0xad, 0xbe, 0xef],
            target_code: &[],
            tx_input: CounterfactualTxInput::Structured {
                tx_hash,
                request: Box::new(ReplayTxRequest::eip1559_call(
                    CALLER_EOA,
                    TOKEN0_ADDR,
                    U256::ZERO,
                    bytes!("deadbeef"),
                    0,
                    200_000,
                    15_000_000_000,
                    1_000_000_000,
                )),
            },
            chain_sim: ChainSimulator::for_header(
                h100,
                SimulationBlockMode::HistoricalReplay,
                Address::repeat_byte(0xfe),
                BaseL1FeeConfig::LoadFromPredeploy,
            )
            .expect("mainnet sim"),
            probes: &probes,
            fee_env: &fee_env,
            native_price: NativePriceQuote::per_eth(U256::from(3_000_000_000u64)),
            forgone_yield_base: U256::from(100_000_000u64),
            reentry_gas_limit: 300_000,
            base_p_material_bps: 10_000,
            bid_tiers: &tiers,
            frontrun_preservation: FrontrunPreservation::DoesNotPreserve,
            standalone_credibility: None,
            guard_v2_address: None,
        })
        .await
        .expect("l1 dispatch");

    let (intent, ack) = match eval_out {
        CandidateEvalOutcome::DispatchedGuardianIntent { intent, ack, .. } => Some((intent, ack)),
        _ => None,
    }
    .expect("expected L1 DispatchedGuardianIntent");
    assert_eq!(ack.status, GuardianIntentStatus::Submitted);
    let sent_uuid = intent
        .replacement_uuid
        .expect("Ethereum L1 intent must carry deterministic replacementUuid");

    // 2. Canonical reorg hits h100 -> Sentinel automatically dispatches HMAC ProtectionIntentCancel
    //    over UDS -> Guardian calls `eth_cancelBundle` with the EXACT `replacementUuid`!
    let reorg_out = sentinel
        .on_chain_event(
            ChainFeedEvent::CanonicalReorged {
                chain: Chain::EthereumMainnet,
                reverted_blocks: vec![h100.to_block_ref()],
                committed_blocks: vec![CanonicalBlockFrame {
                    header: h100_alt.to_block_ref(),
                    base_fee_per_gas: h100_alt.base_fee_per_gas,
                    excess_blob_gas: Some(0),
                    prevrandao: B256::repeat_byte(0x61),
                    timestamp_ms: None,
                    transactions: Vec::new(),
                }],
                new_diff: Arc::new(BundleDiffView::default()),
            },
            Some(CanonicalStateReader::InMemoryFixture(build_drain_witness(
                h100_alt, holder,
            ))),
            None,
            now_secs + 1,
        )
        .await
        .expect("reorg cancel dispatch");

    let (rolled_back_charges, cancelled_intents, cancel_acks) = match reorg_out {
        ChainEventOutcome::CanonicalReorged {
            rolled_back_charges,
            cancelled_intents,
            cancel_acks,
            ..
        } => Some((rolled_back_charges, cancelled_intents, cancel_acks)),
        _ => None,
    }
    .expect("expected CanonicalReorged outcome");
    assert_eq!(
        rolled_back_charges, 1,
        "orphaned griefing charge rolled back"
    );
    assert_eq!(cancelled_intents.len(), 1);
    assert_eq!(cancelled_intents[0].replacement_uuids, vec![sent_uuid]);
    assert_eq!(cancel_acks.len(), 1);
    assert_eq!(cancel_acks[0].status, GuardianIntentStatus::Cancelled);
    assert!(
        sentinel.is_suspended_for_reorg_sync(),
        "dispatch MUST stay suspended until matching post-reorg SnapshotPublished"
    );

    // Resumes strictly once matching post-reorg SnapshotPublished arrives!
    let sync_out = sentinel
        .on_indexer_event(IndexerIpcEvent::SnapshotPublished(
            PublishedSnapshotHeader {
                chain_id: Chain::EthereumMainnet.chain_id().0,
                block_number: h100_alt.block_number,
                block_hash: B256Bytes(h100_alt.block_hash.0),
                parent_hash: B256Bytes(h100_alt.parent_hash.0),
                state_root: B256Bytes(h100_alt.state_root.0),
                timestamp: h100_alt.timestamp,
                generation: 2,
                format_version: PoolSnapshot::FORMAT_VERSION,
                pool_snapshot_blake3: B256Bytes([0xaa; 32]),
                rkyv_snapshot_path: "/run/hpm/snapshots/eth-2.rkyv".to_owned(),
                bridge_snapshot_path: None,
                protocol_snapshot_path: None,
            },
        ))
        .expect("resume on matching snapshot");
    assert_eq!(
        sync_out,
        IndexerEventOutcome::SnapshotSynced {
            pin_matched: true,
            dispatch_active: true,
        }
    );
    assert!(!sentinel.is_suspended_for_reorg_sync());

    let _ = shutdown_tx.send(true);
    srv_task.await.expect("join l1 daemon");

    // Verify mock L1 PBS builder captured BOTH `eth_sendBundle` (canRevert: false) AND `eth_cancelBundle`!
    let reqs = builder_state.requests.lock().await;
    assert_eq!(reqs.len(), 2, "expected [eth_sendBundle, eth_cancelBundle]");
    assert_eq!(reqs[0]["method"], "eth_sendBundle");
    assert_eq!(reqs[0]["params"][0]["canRevert"], false);
    assert_eq!(reqs[1]["method"], "eth_cancelBundle");
    assert_eq!(
        reqs[0]["params"][0]["replacementUuid"], reqs[1]["params"][0]["replacementUuid"],
        "cancelBundle MUST carry the exact replacementUuid from sendBundle"
    );
}
