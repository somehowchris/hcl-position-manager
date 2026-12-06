//! Live Unix-domain-socket E2E, security, fail-closed integrity, and latency tests
//! for `hpm-onnx-sidecar` (`SPEC-14` Subsystem B / `ADR-030`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::sync::watch;

use hpm_onnx_sidecar::{
    ArchivedSidecarErrorResponse, BPS_TOTAL, BYTE_VOCAB_SIZE, HPMX_FLAG_ERROR, HPMX_FLAG_REQUEST,
    HPMX_FLAG_RESPONSE, HPMX_WIRE_VERSION, HpmxHeader, InferenceRuntime, ONNX_LANE_TIER_A,
    SidecarClient, SidecarError, SidecarServer, SidecarServerConfig, TierAInferenceRequest,
    TierBInferenceRequest, crc32c, current_effective_uid, diag_code, dual_window_encode_into,
    load_and_verify_manifest, max_abs_bps_drift, read_hpmx_frame, write_hpmx_frame,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from("../.."))
}

fn manifest_path() -> PathBuf {
    repo_root().join("models/manifest.toml")
}

type ServerHandle = (
    watch::Sender<bool>,
    tokio::task::JoinHandle<Result<(), SidecarError>>,
);

fn spawn_test_server(
    config: SidecarServerConfig,
    runtime: Arc<InferenceRuntime>,
) -> Result<ServerHandle, SidecarError> {
    let server = SidecarServer::bind(config, runtime)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(async move { server.serve(shutdown_rx).await });
    Ok((shutdown_tx, handle))
}

#[test]
fn startup_manifest_and_golden_vector_verification_passes() -> Result<(), SidecarError> {
    let bundle = load_and_verify_manifest(&manifest_path(), &repo_root())?;
    let runtime = InferenceRuntime::from_verified_manifest(&bundle)?;
    let report = runtime.startup_report();

    assert_eq!(report.tier_a_vectors_verified, 4);
    assert_eq!(report.tier_b_vectors_verified, 5);
    assert!(report.max_tract_golden_drift_bps <= 15);
    assert_eq!(report.max_tract_golden_drift_bps, 0);

    #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
    {
        let parity = report.max_ort_tract_parity_drift_bps.unwrap_or(u16::MAX);
        assert!(parity <= 15, "ort vs tract parity drift {parity} > 15 bps");
        assert!(parity <= 2, "expected near-exact parity, got {parity} bps");
    }

    Ok(())
}

#[test]
fn corrupted_model_sha256_and_tampered_golden_refused_fail_closed_e9121()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path();
    let models_dir = base.join("models");
    let fixtures_dir = models_dir.join("fixtures");
    fs::create_dir_all(&fixtures_dir)?;

    let src_models = repo_root().join("models");
    fs::copy(
        src_models.join("manifest.toml"),
        models_dir.join("manifest.toml"),
    )?;
    for name in [
        "tier_a_sentinel_v1.onnx",
        "tier_b_sentinel_v1.onnx",
        "golden_vectors.json",
        "calibration_corpus.json",
    ] {
        fs::copy(
            src_models.join("fixtures").join(name),
            fixtures_dir.join(name),
        )?;
    }

    // Sanity check: unmodified copy passes
    let ok_bundle = load_and_verify_manifest(&models_dir.join("manifest.toml"), base)?;
    let _ = InferenceRuntime::from_verified_manifest(&ok_bundle)?;

    // 1. Corrupt 1 byte in Tier A `.onnx` -> E9121
    let pre_exec_file = fixtures_dir.join("tier_a_sentinel_v1.onnx");
    let orig_a = fs::read(&pre_exec_file)?;
    let mut tampered_a = orig_a.clone();
    if let Some(last) = tampered_a.last_mut() {
        *last ^= 0xFF;
    }
    fs::write(&pre_exec_file, &tampered_a)?;
    let err_a = load_and_verify_manifest(&models_dir.join("manifest.toml"), base)
        .err()
        .ok_or("expected Tier A SHA-256 refusal")?;
    assert_eq!(err_a.diag_code(), diag_code::E9121_ONNX_MANIFEST_MISMATCH);
    fs::write(&pre_exec_file, &orig_a)?;

    // 2. Corrupt 1 byte in Tier B `.onnx` -> E9121
    let deep_trace_file = fixtures_dir.join("tier_b_sentinel_v1.onnx");
    let orig_b = fs::read(&deep_trace_file)?;
    let mut tampered_b = orig_b.clone();
    if let Some(last) = tampered_b.last_mut() {
        *last ^= 0x01;
    }
    fs::write(&deep_trace_file, &tampered_b)?;
    let err_b = load_and_verify_manifest(&models_dir.join("manifest.toml"), base)
        .err()
        .ok_or("expected Tier B SHA-256 refusal")?;
    assert_eq!(err_b.diag_code(), diag_code::E9121_ONNX_MANIFEST_MISMATCH);
    fs::write(&deep_trace_file, &orig_b)?;

    // 3. Corrupt 1 byte in `golden_vectors.json` -> E9121
    let golden_file = fixtures_dir.join("golden_vectors.json");
    let orig_golden = fs::read(&golden_file)?;
    let mut tampered_golden = orig_golden.clone();
    tampered_golden.push(b' ');
    fs::write(&golden_file, &tampered_golden)?;
    let err_g = load_and_verify_manifest(&models_dir.join("manifest.toml"), base)
        .err()
        .ok_or("expected golden vectors SHA-256 refusal")?;
    assert_eq!(err_g.diag_code(), diag_code::E9121_ONNX_MANIFEST_MISMATCH);
    fs::write(&golden_file, &orig_golden)?;

    // 4. SHA-valid but drifted golden expectation -> runtime startup self-test fails closed E9121
    let mut drifted_bundle = load_and_verify_manifest(&models_dir.join("manifest.toml"), base)?;
    if let Some(first_vec) = drifted_bundle.golden_vectors.tier_a.first_mut() {
        first_vec.expected_class_probs_bps = [0, 10_000, 0, 0, 0, 0, 0, 0];
    }
    let err_drift = InferenceRuntime::from_verified_manifest(&drifted_bundle)
        .err()
        .ok_or("expected golden vector drift refusal")?;
    assert_eq!(
        err_drift.diag_code(),
        diag_code::E9121_ONNX_MANIFEST_MISMATCH
    );

    Ok(())
}

#[tokio::test]
async fn live_uds_tier_a_tier_b_round_trip_permissions_and_shutdown()
-> Result<(), Box<dyn std::error::Error>> {
    let bundle = load_and_verify_manifest(&manifest_path(), &repo_root())?;
    let runtime = Arc::new(InferenceRuntime::from_verified_manifest(&bundle)?);

    let tmp = tempfile::tempdir()?;
    let sock_path = tmp.path().join("onnx-sidecar.sock");
    let (shutdown_tx, handle) = spawn_test_server(
        SidecarServerConfig::same_uid(&sock_path),
        Arc::clone(&runtime),
    )?;

    // Verify 0600 socket permissions
    let mode = fs::metadata(&sock_path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "UDS socket must enforce 0600 permissions");

    let mut client = SidecarClient::connect(&sock_path).await?;

    // Verify health probe
    let health = client.health_check(0x1234_5678_9ABC_DEF0).await?;
    assert_eq!(health.nonce, 0x1234_5678_9ABC_DEF0);
    assert_eq!(health.tier_a_model_sha256, bundle.tier_a.onnx_sha256);
    assert_eq!(health.tier_b_model_sha256, bundle.tier_b.onnx_sha256);

    // Execute every Tier A golden vector over live UDS
    for gv in &bundle.golden_vectors.tier_a {
        let req = gv.to_request()?;
        let verdict = client.infer_tier_a(&req).await?;
        let sum: u32 = verdict.class_probs_bps.iter().map(|&p| u32::from(p)).sum();
        assert_eq!(sum, u32::from(BPS_TOTAL));
        assert!(verdict.uncertainty_bps <= BPS_TOTAL);
        assert_eq!(verdict.top_frame_indices, [0, 0, 0, 0]);
        assert_eq!(verdict.model_sha256, bundle.tier_a.onnx_sha256);
        let drift = max_abs_bps_drift(&verdict.class_probs_bps, &gv.expected_class_probs_bps);
        assert!(
            drift <= gv.max_tolerance_bps,
            "Tier A {} live UDS drift {drift} > {}",
            gv.name,
            gv.max_tolerance_bps
        );

        // Verify SENT-004: thin wrapper with empty calldata (0x) escalates flashloan_drain
        if gv.name.contains("thin_wrapper_empty_calldata") {
            let non_benign = BPS_TOTAL.saturating_sub(verdict.class_probs_bps[0]);
            assert!(
                non_benign >= 6_500,
                "thin wrapper must escalate above tier_a_escalate_bps (got {non_benign})"
            );
            assert!(verdict.class_probs_bps[1] >= 8_000);
        }
    }

    // Execute every Tier B golden vector over live UDS
    for gv in &bundle.golden_vectors.tier_b {
        let req = gv.to_request()?;
        let verdict = client.infer_tier_b(&req).await?;
        let sum: u32 = verdict.class_probs_bps.iter().map(|&p| u32::from(p)).sum();
        assert_eq!(sum, u32::from(BPS_TOTAL));
        assert!(verdict.uncertainty_bps <= BPS_TOTAL);
        assert_eq!(verdict.top_frame_indices, gv.expected_top_frame_indices);
        assert_eq!(verdict.model_sha256, bundle.tier_b.onnx_sha256);
        let drift = max_abs_bps_drift(&verdict.class_probs_bps, &gv.expected_class_probs_bps);
        assert!(
            drift <= gv.max_tolerance_bps,
            "Tier B {} live UDS drift {drift} > {}",
            gv.name,
            gv.max_tolerance_bps
        );

        // Verify SENT-004: deep wrapper flashloan drain points directly to frame depth 3
        if gv.name.contains("depth3_flashloan_drain") {
            assert_eq!(verdict.top_frame_indices[0], 3);
            assert!(verdict.class_probs_bps[1] >= 8_500);
        }
    }

    let health_after = client.health_check(42).await?;
    assert_eq!(
        health_after.tier_a_requests,
        u64::try_from(bundle.golden_vectors.tier_a.len())?
    );
    assert_eq!(
        health_after.tier_b_requests,
        u64::try_from(bundle.golden_vectors.tier_b.len())?
    );

    // Graceful shutdown cleans up socket file
    drop(client);
    let _ = shutdown_tx.send(true);
    handle.await??;
    assert!(
        !sock_path.exists(),
        "graceful shutdown must unlink stale socket path"
    );

    Ok(())
}

#[tokio::test]
async fn live_uds_tier_a_and_tier_b_latency_under_2ms() -> Result<(), Box<dyn std::error::Error>> {
    let bundle = load_and_verify_manifest(&manifest_path(), &repo_root())?;
    let runtime = Arc::new(InferenceRuntime::from_verified_manifest(&bundle)?);

    let tmp = tempfile::tempdir()?;
    let sock_path = tmp.path().join("latency.sock");
    let (shutdown_tx, handle) = spawn_test_server(
        SidecarServerConfig::same_uid(&sock_path),
        Arc::clone(&runtime),
    )?;

    let mut client = SidecarClient::connect(&sock_path).await?;
    let req_a = bundle
        .golden_vectors
        .tier_a
        .get(1)
        .ok_or("missing tier_a vector 1")?
        .to_request()?;
    let req_b = bundle
        .golden_vectors
        .tier_b
        .get(1)
        .ok_or("missing tier_b vector 1")?
        .to_request()?;

    // Warm up caches & allocators
    for _ in 0..8 {
        let _ = client.infer_tier_a(&req_a).await?;
        let _ = client.infer_tier_b(&req_b).await?;
    }

    let mut pre_exec_rtts = Vec::with_capacity(50);
    let mut deep_trace_rtts = Vec::with_capacity(50);
    for _ in 0..50 {
        let t0 = Instant::now();
        let va = client.infer_tier_a(&req_a).await?;
        let rtt_a = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        assert_eq!(
            va.class_probs_bps
                .iter()
                .map(|&p| u32::from(p))
                .sum::<u32>(),
            u32::from(BPS_TOTAL)
        );
        pre_exec_rtts.push(rtt_a);

        let t1 = Instant::now();
        let vb = client.infer_tier_b(&req_b).await?;
        let rtt_b = u64::try_from(t1.elapsed().as_micros()).unwrap_or(u64::MAX);
        assert_eq!(
            vb.class_probs_bps
                .iter()
                .map(|&p| u32::from(p))
                .sum::<u32>(),
            u32::from(BPS_TOTAL)
        );
        deep_trace_rtts.push(rtt_b);
    }

    pre_exec_rtts.sort_unstable();
    deep_trace_rtts.sort_unstable();
    let p50_a = *pre_exec_rtts.get(25).ok_or("missing p50")?;
    let p95_a = *pre_exec_rtts.get(47).ok_or("missing p95")?;
    let p99_a = *pre_exec_rtts.get(49).ok_or("missing p99")?;
    let p50_b = *deep_trace_rtts.get(25).ok_or("missing p50")?;
    let p95_b = *deep_trace_rtts.get(47).ok_or("missing p95")?;
    let p99_b = *deep_trace_rtts.get(49).ok_or("missing p99")?;

    eprintln!(
        "[bench] backend={:?} TierA_UDS_RTT(p50={p50_a}us p95={p95_a}us p99={p99_a}us) TierB_UDS_RTT(p50={p50_b}us p95={p95_b}us p99={p99_b}us)",
        runtime.startup_report().active_backend
    );

    // Enforce the strict 2 ms UDS RTT SLA in optimized builds; unoptimized debug
    // builds on shared CI runners execute pure-Rust `tract-onnx` several times slower.
    let latency_budget_us: u64 = if cfg!(debug_assertions) {
        20_000
    } else {
        2_000
    };
    assert!(
        p50_a < latency_budget_us && p95_a < latency_budget_us,
        "Tier A live UDS RTT exceeded {latency_budget_us} us budget: p50={p50_a} us, p95={p95_a} us"
    );
    assert!(
        p50_b < latency_budget_us && p95_b < latency_budget_us,
        "Tier B live UDS RTT exceeded {latency_budget_us} us budget: p50={p50_b} us, p95={p95_b} us"
    );

    drop(client);
    let _ = shutdown_tx.send(true);
    handle.await??;
    Ok(())
}

async fn assert_error_and_disconnect(
    raw: &mut UnixStream,
    expected_code: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    let err_frame = read_hpmx_frame(raw).await?;
    assert_eq!(err_frame.header.flags, HPMX_FLAG_RESPONSE | HPMX_FLAG_ERROR);
    let archived = rkyv::access::<ArchivedSidecarErrorResponse, rkyv::rancor::Error>(
        err_frame.payload.as_slice(),
    )?;
    assert_eq!(archived.code.to_native(), expected_code);
    assert!(matches!(
        read_hpmx_frame(raw).await,
        Err(SidecarError::PeerClosed | SidecarError::Io(_))
    ));
    Ok(())
}

#[tokio::test]
async fn live_uds_rejects_malformed_frames_crc32c_mismatch_and_invalid_tokens()
-> Result<(), Box<dyn std::error::Error>> {
    let bundle = load_and_verify_manifest(&manifest_path(), &repo_root())?;
    let runtime = Arc::new(InferenceRuntime::from_verified_manifest(&bundle)?);

    let tmp = tempfile::tempdir()?;
    let sock_path = tmp.path().join("malformed.sock");
    let (shutdown_tx, handle) = spawn_test_server(
        SidecarServerConfig::same_uid(&sock_path),
        Arc::clone(&runtime),
    )?;

    // 1. Bad magic bytes -> E9007 + disconnect
    {
        let mut raw = UnixStream::connect(&sock_path).await?;
        let mut header = HpmxHeader {
            wire_ver: HPMX_WIRE_VERSION,
            lane_id: ONNX_LANE_TIER_A,
            flags: HPMX_FLAG_REQUEST,
            payload_len: 8,
            crc32c: crc32c(&[0u8; 8]),
        }
        .encode();
        header[0] = b'B';
        raw.write_all(&header).await?;
        raw.write_all(&[0u8; 8]).await?;
        raw.flush().await?;
        assert_error_and_disconnect(&mut raw, diag_code::E9007_IPC_FRAMING_OR_BYTECHECK).await?;
    }

    // 2. CRC32C mismatch -> E9007 + disconnect
    {
        let mut raw = UnixStream::connect(&sock_path).await?;
        let req = TierAInferenceRequest::boxed_empty();
        let mut payload = req.to_rkyv_bytes()?;
        let good_crc = crc32c(payload.as_slice());
        if let Some(first) = payload.as_mut_slice().first_mut() {
            *first ^= 0xFF;
        }
        let header = HpmxHeader {
            wire_ver: HPMX_WIRE_VERSION,
            lane_id: ONNX_LANE_TIER_A,
            flags: HPMX_FLAG_REQUEST,
            payload_len: u32::try_from(payload.len())?,
            crc32c: good_crc,
        }
        .encode();
        raw.write_all(&header).await?;
        raw.write_all(payload.as_slice()).await?;
        raw.flush().await?;
        assert_error_and_disconnect(&mut raw, diag_code::E9007_IPC_FRAMING_OR_BYTECHECK).await?;
    }

    // 3. Valid CRC32C but truncated rkyv payload (bytecheck failure) -> E9007 + disconnect
    {
        let mut raw = UnixStream::connect(&sock_path).await?;
        write_hpmx_frame(&mut raw, ONNX_LANE_TIER_A, HPMX_FLAG_REQUEST, &[1, 2, 3, 4]).await?;
        assert_error_and_disconnect(&mut raw, diag_code::E9007_IPC_FRAMING_OR_BYTECHECK).await?;
    }

    // 4. Out-of-vocabulary token (>= 258) -> E9120 protocol error
    {
        let mut client = SidecarClient::connect(&sock_path).await?;
        let mut bad_req = TierAInferenceRequest::boxed_empty();
        bad_req.calldata_tokens[0] = BYTE_VOCAB_SIZE;
        let err = client
            .infer_tier_a(&bad_req)
            .await
            .err()
            .ok_or("expected out-of-vocab error")?;
        assert_eq!(err.diag_code(), diag_code::E9120_ONNX_PROTOCOL_ERROR);
    }

    // 5. Unknown lane_id -> E9120 protocol error
    {
        let mut raw = UnixStream::connect(&sock_path).await?;
        write_hpmx_frame(&mut raw, 99, HPMX_FLAG_REQUEST, &[0u8; 8]).await?;
        let err_frame = read_hpmx_frame(&mut raw).await?;
        assert_eq!(err_frame.header.flags, HPMX_FLAG_RESPONSE | HPMX_FLAG_ERROR);
        let archived = rkyv::access::<ArchivedSidecarErrorResponse, rkyv::rancor::Error>(
            err_frame.payload.as_slice(),
        )?;
        assert_eq!(
            archived.code.to_native(),
            diag_code::E9120_ONNX_PROTOCOL_ERROR
        );
    }

    // 6. Server remains healthy after adversarial inputs
    let mut healthy_client = SidecarClient::connect(&sock_path).await?;
    let ok_req = TierAInferenceRequest::boxed_empty();
    let verdict = healthy_client.infer_tier_a(&ok_req).await?;
    assert_eq!(
        verdict
            .class_probs_bps
            .iter()
            .map(|&p| u32::from(p))
            .sum::<u32>(),
        u32::from(BPS_TOTAL)
    );

    drop(healthy_client);
    let _ = shutdown_tx.send(true);
    handle.await??;
    Ok(())
}

#[tokio::test]
async fn live_uds_so_peercred_rejects_unauthorized_uid() -> Result<(), Box<dyn std::error::Error>> {
    let bundle = load_and_verify_manifest(&manifest_path(), &repo_root())?;
    let runtime = Arc::new(InferenceRuntime::from_verified_manifest(&bundle)?);

    let tmp = tempfile::tempdir()?;
    let sock_path = tmp.path().join("peercred.sock");
    let config = SidecarServerConfig {
        socket_path: sock_path.clone(),
        allowed_uids: vec![current_effective_uid().wrapping_add(1)],
        max_concurrent_conns: 8,
    };
    let (shutdown_tx, handle) = spawn_test_server(config, Arc::clone(&runtime))?;

    let mut client = SidecarClient::connect(&sock_path).await?;
    let res = client.health_check(7).await;
    assert!(
        res.is_err(),
        "SO_PEERCRED must reject connection from non-allowlisted UID"
    );

    drop(client);
    let _ = shutdown_tx.send(true);
    handle.await??;
    Ok(())
}

#[test]
fn deterministic_bps_normalization_and_extreme_inputs_never_fail() -> Result<(), SidecarError> {
    let bundle = load_and_verify_manifest(&manifest_path(), &repo_root())?;
    let runtime = InferenceRuntime::from_verified_manifest(&bundle)?;

    // Test 16 extreme Tier A cases (all-PAD, all-0xFF, middle-padded >2048B, i32::MIN/MAX metadata)
    for case in 0u8..16 {
        let mut req = TierAInferenceRequest::boxed_empty();
        let raw_cd: Vec<u8> = (0..1500usize)
            .map(|i| u8::try_from((i.wrapping_mul(usize::from(case) + 3)) & 0xFF).unwrap_or(0))
            .collect();
        let raw_tc: Vec<u8> = (0..3000usize)
            .map(|i| u8::try_from((i.wrapping_mul(usize::from(case) + 7)) & 0xFF).unwrap_or(0))
            .collect();
        dual_window_encode_into(&raw_cd, 768, &mut req.calldata_tokens);
        dual_window_encode_into(&raw_tc, 1536, &mut req.target_code_tokens);
        for (idx, slot) in req.tier_a_meta.iter_mut().enumerate() {
            *slot = match (case % 4, idx % 3) {
                (0, _) => 0,
                (1, 0) => i32::MAX,
                (1, 1) => i32::MIN,
                (2, _) => 10_000,
                _ => i32::from(case) * 37 - 100,
            };
        }

        let v1 = runtime.infer_tier_a(&req)?;
        let v2 = runtime.infer_tier_a(&req)?;
        let vt = runtime.infer_tier_a_tract(&req)?;

        assert_eq!(v1.class_probs_bps, v2.class_probs_bps);
        assert_eq!(v1.uncertainty_bps, v2.uncertainty_bps);
        assert_eq!(
            v1.class_probs_bps
                .iter()
                .map(|&p| u32::from(p))
                .sum::<u32>(),
            u32::from(BPS_TOTAL)
        );
        assert!(max_abs_bps_drift(&v1.class_probs_bps, &vt.class_probs_bps) <= 15);
    }

    // Test 16 extreme Tier B cases
    for case in 0u8..16 {
        let mut req = TierBInferenceRequest::boxed_empty();
        for (f_idx, slot) in req.frame_meta.iter_mut().enumerate() {
            if f_idx % 4 == usize::from(case % 4) {
                slot[0] = i32::try_from(f_idx % 8).unwrap_or(0);
                slot[6] = 1;
                slot[7] = 1;
                slot[8] = i32::from(case % 2);
                slot[10] = 1;
                slot[11] = i32::MIN; // signed selector bit-pattern stress test
            }
        }
        for (idx, slot) in req.state_diff_features.iter_mut().enumerate() {
            *slot = if case % 3 == 0 {
                i32::MAX
            } else if case % 3 == 1 {
                i32::MIN
            } else {
                i32::try_from(idx * 250).unwrap_or(0)
            };
        }

        let v1 = runtime.infer_tier_b(&req)?;
        let v2 = runtime.infer_tier_b(&req)?;
        let vt = runtime.infer_tier_b_tract(&req)?;

        assert_eq!(v1.class_probs_bps, v2.class_probs_bps);
        assert_eq!(v1.top_frame_indices, v2.top_frame_indices);
        assert_eq!(
            v1.class_probs_bps
                .iter()
                .map(|&p| u32::from(p))
                .sum::<u32>(),
            u32::from(BPS_TOTAL)
        );
        assert!(max_abs_bps_drift(&v1.class_probs_bps, &vt.class_probs_bps) <= 15);
    }

    Ok(())
}

#[tokio::test]
async fn d1_20_sidecar_reaps_completed_connections_and_preserves_files_and_live_listeners()
-> Result<(), Box<dyn std::error::Error>> {
    let bundle = load_and_verify_manifest(&manifest_path(), &repo_root())?;
    let runtime = Arc::new(InferenceRuntime::from_verified_manifest(&bundle)?);
    let tmp = tempfile::tempdir()?;

    // 1. Refuse binding over a pre-existing regular file and preserve its contents intact.
    let regular_file = tmp.path().join("important.dat");
    fs::write(&regular_file, b"keep-me-intact")?;
    let err = SidecarServer::bind(
        SidecarServerConfig::same_uid(&regular_file),
        Arc::clone(&runtime),
    );
    assert!(
        matches!(err, Err(SidecarError::Framing(_))),
        "binding over regular file must fail closed"
    );
    assert_eq!(fs::read(&regular_file)?, b"keep-me-intact");

    // 2. Refuse binding over a symlink.
    let symlink_path = tmp.path().join("link.sock");
    std::os::unix::fs::symlink(&regular_file, &symlink_path)?;
    let link_err = SidecarServer::bind(
        SidecarServerConfig::same_uid(&symlink_path),
        Arc::clone(&runtime),
    );
    assert!(
        matches!(link_err, Err(SidecarError::Framing(_))),
        "binding over symlink must fail closed"
    );
    assert_eq!(fs::read(&regular_file)?, b"keep-me-intact");

    // 3. Clean up a stale dead socket file (ECONNREFUSED) before binding.
    let stale_sock = tmp.path().join("stale.sock");
    {
        let dead = std::os::unix::net::UnixListener::bind(&stale_sock)?;
        drop(dead);
    }
    assert!(stale_sock.exists());

    // 4. Bind live server over stale socket, verify second bind refuses to replace live listener.
    let server = SidecarServer::bind(
        SidecarServerConfig::same_uid(&stale_sock),
        Arc::clone(&runtime),
    )?;
    let tracked = server.tracked_task_counter();

    let live_conflict = SidecarServer::bind(
        SidecarServerConfig::same_uid(&stale_sock),
        Arc::clone(&runtime),
    );
    assert!(
        matches!(
            live_conflict,
            Err(SidecarError::Io(ref io_err)) if io_err.kind() == std::io::ErrorKind::AddrInUse
        ),
        "binding over a live listener must fail with AddrInUse"
    );
    assert!(stale_sock.exists(), "live socket file must remain intact");

    // 5. Repeated connect/request/disconnect cycles while serving MUST reap JoinSet continuously!
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(async move { server.serve(shutdown_rx).await });

    for cycle in 1u64..=32u64 {
        let mut client = SidecarClient::connect(&stale_sock).await?;
        let resp = client.health_check(cycle).await?;
        assert_eq!(resp.nonce, cycle);
        drop(client);
    }

    // Allow the accept loop to reap the final disconnected handler task.
    for _ in 0..50 {
        if tracked.load(std::sync::atomic::Ordering::Acquire) == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(
        tracked.load(std::sync::atomic::Ordering::Acquire),
        0,
        "JoinSet must reap completed connection tasks continuously while serving"
    );

    let _ = shutdown_tx.send(true);
    handle.await??;
    assert!(
        !stale_sock.exists(),
        "inode-verified cleanup must remove own socket on shutdown"
    );

    // 6. Inode-verified Drop MUST NOT remove a replacement file/socket at the same path.
    let swap_sock = tmp.path().join("swap.sock");
    let first = SidecarServer::bind(
        SidecarServerConfig::same_uid(&swap_sock),
        Arc::clone(&runtime),
    )?;
    fs::remove_file(&swap_sock)?;
    let replacement = SidecarServer::bind(
        SidecarServerConfig::same_uid(&swap_sock),
        Arc::clone(&runtime),
    )?;
    drop(first);
    assert!(
        swap_sock.exists(),
        "dropping old server must NOT delete replacement socket with different inode"
    );
    drop(replacement);
    assert!(!swap_sock.exists());

    Ok(())
}
