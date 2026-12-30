//! Safe-Rust Unix domain socket server (`0600` permissions, Linux `SO_PEERCRED` UID enforcement),
//! `HPMX` request multiplexer, latency telemetry, and graceful shutdown (`SPEC-14 §4.1` & `§5.2`).

use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rkyv::rancor::Error as RkyvError;
use rkyv::ser::Serializer;
use rkyv::ser::writer::Buffer;
use rkyv::util::AlignedVec;
use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, watch};
use tracing::{debug, info, warn};

use crate::engine::InferenceRuntime;
use crate::error::SidecarError;
use crate::wire::{
    ArchivedSidecarErrorResponse, ArchivedSidecarHealthRequest, ArchivedSidecarHealthResponse,
    HPMX_FLAG_ERROR, HPMX_FLAG_NONE, HPMX_FLAG_REQUEST, HPMX_FLAG_RESPONSE, HPMX_HEADER_LEN,
    HpmxFrameReader, HpmxHeader, ONNX_LANE_HEALTH, ONNX_LANE_TIER_A, ONNX_LANE_TIER_A_BATCH,
    ONNX_LANE_TIER_B, ONNX_VERDICT_ARCHIVED_LEN, OnnxVerdict, SidecarErrorResponse,
    SidecarHealthRequest, SidecarHealthResponse, TIER_A_ARCHIVED_LEN, TIER_B_ARCHIVED_LEN,
    TierABatchInferenceRequest, TierABatchVerdictResponse, TierAInferenceRequest,
    TierBInferenceRequest, access_tier_a_batch_request_slice, access_tier_a_request_slice,
    access_tier_b_request_slice, decode_tier_a_batch_verdicts_slice, decode_verdict_slice,
    write_hpmx_frame_encoded_with_buf, write_hpmx_frame_with_buf,
};

const HEALTH_REQ_ARCHIVED_LEN: usize = size_of::<ArchivedSidecarHealthRequest>();
const HEALTH_RESP_ARCHIVED_LEN: usize = size_of::<ArchivedSidecarHealthResponse>();
const VERDICT_ARCHIVED_LEN: usize = ONNX_VERDICT_ARCHIVED_LEN;
const ERROR_INLINE_BUF_LEN: usize = 256;

enum ResponsePayload {
    Health([u8; HEALTH_RESP_ARCHIVED_LEN]),
    Verdict([u8; VERDICT_ARCHIVED_LEN]),
    ReusableBuf,
}

impl ResponsePayload {
    #[inline]
    fn as_slice<'a>(&'a self, reusable_buf: &'a [u8]) -> &'a [u8] {
        match self {
            Self::Health(buf) => buf.as_slice(),
            Self::Verdict(buf) => buf.as_slice(),
            Self::ReusableBuf => reusable_buf,
        }
    }
}

enum ErrorPayload<'a> {
    Inline(&'a [u8]),
    Aligned(AlignedVec<16>),
}

impl ErrorPayload<'_> {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline(slice) => slice,
            Self::Aligned(vec) => vec.as_slice(),
        }
    }
}

#[inline]
fn encode_health_request_into(
    req: SidecarHealthRequest,
    dst: &mut [u8; HEALTH_REQ_ARCHIVED_LEN],
) -> Result<&[u8], SidecarError> {
    let mut serializer = Serializer::new(Buffer::from(dst.as_mut_slice()), (), ());
    rkyv::api::serialize_using::<_, RkyvError>(&req, &mut serializer)
        .map_err(|err| SidecarError::Bytecheck(format!("serialize HealthRequest: {err}")))?;
    let written = serializer.into_writer().len();
    if written != dst.len() {
        return Err(SidecarError::Bytecheck(format!(
            "serialized HealthRequest length {written} != expected {}",
            dst.len()
        )));
    }
    Ok(dst.as_slice())
}

#[inline]
fn encode_health_response_stack(
    resp: &SidecarHealthResponse,
) -> Result<[u8; HEALTH_RESP_ARCHIVED_LEN], SidecarError> {
    let mut buf = [0u8; HEALTH_RESP_ARCHIVED_LEN];
    let mut serializer = Serializer::new(Buffer::from(buf.as_mut_slice()), (), ());
    rkyv::api::serialize_using::<_, RkyvError>(resp, &mut serializer)
        .map_err(|err| SidecarError::Bytecheck(format!("serialize HealthResponse: {err}")))?;
    let written = serializer.into_writer().len();
    if written != buf.len() {
        return Err(SidecarError::Bytecheck(format!(
            "serialized HealthResponse length {written} != expected {}",
            buf.len()
        )));
    }
    Ok(buf)
}

#[inline]
fn encode_verdict_stack(verdict: &OnnxVerdict) -> Result<[u8; VERDICT_ARCHIVED_LEN], SidecarError> {
    let mut buf = [0u8; VERDICT_ARCHIVED_LEN];
    let mut serializer = Serializer::new(Buffer::from(buf.as_mut_slice()), (), ());
    rkyv::api::serialize_using::<_, RkyvError>(verdict, &mut serializer)
        .map_err(|err| SidecarError::Bytecheck(format!("serialize OnnxVerdict: {err}")))?;
    let written = serializer.into_writer().len();
    if written != buf.len() {
        return Err(SidecarError::Bytecheck(format!(
            "serialized OnnxVerdict length {written} != expected {}",
            buf.len()
        )));
    }
    Ok(buf)
}

fn encode_error_response_zero_arena<'a>(
    body: &SidecarErrorResponse,
    inline_buf: &'a mut [u8; ERROR_INLINE_BUF_LEN],
) -> Result<ErrorPayload<'a>, SidecarError> {
    // Out-of-line `String` payloads (> 8 bytes) precede the root struct, padded up to
    // `align_of::<ArchivedSidecarErrorResponse>()`, so `+ 16` headroom guarantees zero overflow/realloc.
    let cap = size_of::<ArchivedSidecarErrorResponse>()
        .saturating_add(body.message.len())
        .saturating_add(16);
    if cap <= inline_buf.len() {
        let mut serializer = Serializer::new(Buffer::from(inline_buf.as_mut_slice()), (), ());
        rkyv::api::serialize_using::<_, RkyvError>(body, &mut serializer)
            .map_err(|err| SidecarError::Bytecheck(format!("serialize SidecarError: {err}")))?;
        let len = serializer.into_writer().len();
        let slice = inline_buf.get(..len).ok_or_else(|| {
            SidecarError::Bytecheck(
                "serialized SidecarError length exceeds inline buffer".to_owned(),
            )
        })?;
        return Ok(ErrorPayload::Inline(slice));
    }
    let mut serializer = Serializer::new(AlignedVec::<16>::with_capacity(cap), (), ());
    rkyv::api::serialize_using::<_, RkyvError>(body, &mut serializer)
        .map_err(|err| SidecarError::Bytecheck(format!("serialize SidecarError: {err}")))?;
    Ok(ErrorPayload::Aligned(serializer.into_writer()))
}

/// Default production Unix domain socket path (`SPEC-14 §4.1`).
pub const DEFAULT_SOCKET_PATH: &str = "/run/hpm/onnx-sidecar.sock";

/// Default maximum concurrent UDS client connections.
pub const DEFAULT_MAX_CONCURRENT_CONNS: usize = 64;

/// Configuration for [`SidecarServer`].
#[derive(Clone, Debug)]
pub struct SidecarServerConfig {
    /// Filesystem path for the local Unix domain socket.
    pub socket_path: PathBuf,
    /// Explicitly permitted Linux peer UIDs checked via `SO_PEERCRED`.
    /// Empty defaults to `[geteuid()]` (same-UID service isolation).
    pub allowed_uids: Vec<u32>,
    /// Maximum concurrent active UDS client connections.
    pub max_concurrent_conns: usize,
}

impl SidecarServerConfig {
    /// Builds a config for `socket_path` restricted strictly to the current effective UID.
    pub fn same_uid(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            allowed_uids: vec![current_effective_uid()],
            max_concurrent_conns: DEFAULT_MAX_CONCURRENT_CONNS,
        }
    }

    /// Returns the effective UID allowlist (falling back to `[geteuid()]` if empty).
    pub fn effective_allowed_uids(&self) -> Vec<u32> {
        if self.allowed_uids.is_empty() {
            vec![current_effective_uid()]
        } else {
            self.allowed_uids.clone()
        }
    }
}

/// Returns the current process effective UID in 100% safe Rust (no `/proc` required).
pub fn current_effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Bound Unix domain socket sidecar server ready to accept authenticated local peers.
#[derive(Debug)]
pub struct SidecarServer {
    listener: UnixListener,
    socket_path: PathBuf,
    socket_dev: u64,
    socket_ino: u64,
    allowed_uids: Arc<Vec<u32>>,
    max_concurrent_conns: usize,
    runtime: Arc<InferenceRuntime>,
    tracked_tasks: Arc<AtomicUsize>,
    accepted_connections: Arc<AtomicU64>,
}

impl SidecarServer {
    /// Binds `config.socket_path`, refuses symlinks, non-socket files, and active listeners,
    /// applies strict `0600` permissions, and prepares the server.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Framing`] if `socket_path` is a symlink, a non-socket file, or
    /// fails `0600` permission verification, or [`SidecarError::Io`] on filesystem/socket errors
    /// (including `AddrInUse` when a live listener already owns the socket).
    pub fn bind(
        config: SidecarServerConfig,
        runtime: Arc<InferenceRuntime>,
    ) -> Result<Self, SidecarError> {
        if let Some(parent) = config.socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        prepare_uds_bind_path(&config.socket_path)?;

        let listener = UnixListener::bind(&config.socket_path)?;
        fs::set_permissions(&config.socket_path, Permissions::from_mode(0o600))?;
        let bound_meta = fs::symlink_metadata(&config.socket_path)?;
        let bound_mode = bound_meta.permissions().mode() & 0o777;
        if bound_meta.file_type().is_symlink()
            || !bound_meta.file_type().is_socket()
            || bound_mode != 0o600
        {
            return Err(SidecarError::Framing(format!(
                "expected mode-0600 UDS socket at {}, observed mode 0{bound_mode:o}",
                config.socket_path.display()
            )));
        }
        let socket_dev = bound_meta.dev();
        let socket_ino = bound_meta.ino();

        let allowed_uids = Arc::new(config.effective_allowed_uids());
        let max_concurrent_conns = config.max_concurrent_conns.max(1);

        info!(
            socket = %config.socket_path.display(),
            allowed_uids = ?allowed_uids,
            backend = ?runtime.startup_report().active_backend,
            "hpm-onnx-sidecar UDS listener bound with mode 0600"
        );

        Ok(Self {
            listener,
            socket_path: config.socket_path,
            socket_dev,
            socket_ino,
            allowed_uids,
            max_concurrent_conns,
            runtime,
            tracked_tasks: Arc::new(AtomicUsize::new(0)),
            accepted_connections: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Returns the bound socket path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns a shared handle tracking the live number of unreaped connection handler tasks held
    /// in the server's `JoinSet` (strictly `O(active_connections)` while serving).
    pub fn tracked_task_counter(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.tracked_tasks)
    }

    /// Returns a shared counter tracking total verified UDS connections accepted by this server.
    pub fn accepted_connection_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.accepted_connections)
    }

    /// Removes the bound Unix socket file strictly when its filesystem inode `(dev, ino)` still
    /// matches the socket created by this server instance.
    pub fn cleanup_socket(&self) {
        cleanup_inode_verified_socket(&self.socket_path, self.socket_dev, self.socket_ino);
    }

    /// Serves incoming UDS connections until `shutdown_rx` observes `true` or closes,
    /// continuously reaping completed connection tasks and cleaning up the socket file gracefully.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Io`] on unrecoverable accept errors.
    pub async fn serve(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), SidecarError> {
        let sem = Arc::new(Semaphore::new(self.max_concurrent_conns));
        let mut active_tasks = tokio::task::JoinSet::new();

        loop {
            while let Some(res) = active_tasks.try_join_next() {
                if let Err(join_err) = res {
                    warn!(error = %join_err, "UDS connection task aborted");
                }
            }
            self.tracked_tasks
                .store(active_tasks.len(), Ordering::Release);

            if *shutdown_rx.borrow() {
                break;
            }

            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                Some(res) = active_tasks.join_next(), if !active_tasks.is_empty() => {
                    if let Err(join_err) = res {
                        warn!(error = %join_err, "UDS connection task aborted");
                    }
                    while let Some(extra) = active_tasks.try_join_next() {
                        if let Err(join_err) = extra {
                            warn!(error = %join_err, "UDS connection task aborted");
                        }
                    }
                    self.tracked_tasks
                        .store(active_tasks.len(), Ordering::Release);
                }
                accepted = self.listener.accept() => {
                    let (stream, _addr) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            warn!(error = %err, "UDS accept error");
                            continue;
                        }
                    };

                    // Enforce SO_PEERCRED UID verification before reading any frame bytes.
                    let cred = match stream.peer_cred() {
                        Ok(c) => c,
                        Err(err) => {
                            warn!(error = %err, "failed to read SO_PEERCRED; rejecting peer");
                            continue;
                        }
                    };
                    if !self.allowed_uids.contains(&cred.uid()) {
                        warn!(
                            peer_uid = cred.uid(),
                            peer_gid = cred.gid(),
                            peer_pid = ?cred.pid(),
                            "rejected unauthorized UDS peer UID via SO_PEERCRED"
                        );
                        continue;
                    }

                    let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                        warn!(
                            peer_uid = cred.uid(),
                            max_conns = self.max_concurrent_conns,
                            "max concurrent UDS connections reached; rejecting peer"
                        );
                        continue;
                    };

                    let runtime = Arc::clone(&self.runtime);
                    let conn_shutdown = shutdown_rx.clone();
                    self.accepted_connections.fetch_add(1, Ordering::Relaxed);
                    active_tasks.spawn(async move {
                        let _permit = permit;
                        handle_connection(stream, runtime, conn_shutdown).await;
                    });
                    self.tracked_tasks
                        .store(active_tasks.len(), Ordering::Release);
                }
            }
        }

        // Drain active connection handlers cleanly during shutdown.
        while let Some(res) = active_tasks.join_next().await {
            if let Err(join_err) = res {
                warn!(error = %join_err, "UDS connection task aborted during shutdown");
            }
        }
        self.tracked_tasks.store(0, Ordering::Release);

        self.cleanup_socket();
        info!(socket = %self.socket_path.display(), "hpm-onnx-sidecar shutdown complete");
        Ok(())
    }
}

impl Drop for SidecarServer {
    fn drop(&mut self) {
        self.cleanup_socket();
    }
}

fn prepare_uds_bind_path(path: &Path) -> Result<(), SidecarError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(SidecarError::Framing(format!(
                    "refusing to bind UDS over symlink {}",
                    path.display()
                )));
            }
            if !ft.is_socket() {
                return Err(SidecarError::Framing(format!(
                    "refusing to unlink non-socket path {} before UDS bind",
                    path.display()
                )));
            }
            match StdUnixStream::connect(path) {
                Ok(probe_stream) => {
                    drop(probe_stream);
                    Err(SidecarError::Io(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "refusing to replace live UDS listener at {}",
                            path.display()
                        ),
                    )))
                }
                Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path)?;
                    Ok(())
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    Err(SidecarError::Io(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "refusing to replace busy live UDS listener at {}",
                            path.display()
                        ),
                    )))
                }
                Err(err) => Err(SidecarError::Io(err)),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SidecarError::Io(err)),
    }
}

fn cleanup_inode_verified_socket(path: &Path, expected_dev: u64, expected_ino: u64) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_socket()
        && meta.dev() == expected_dev
        && meta.ino() == expected_ino
    {
        let _ = fs::remove_file(path);
    }
}

async fn handle_connection(
    mut stream: UnixStream,
    runtime: Arc<InferenceRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // Pre-size per-connection aligned read window to fit an entire Tier-B frame (`16 + 18,688 B`)
    // in a single `read()` syscall with zero per-frame allocations or copies.
    let mut frame_reader =
        HpmxFrameReader::with_read_window(HPMX_HEADER_LEN.saturating_add(TIER_B_ARCHIVED_LEN));
    let mut write_buf = Vec::<u8>::with_capacity(256);
    let mut resp_payload_buf = Vec::<u8>::new();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let header_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = frame_reader.read_next_unverified(&mut stream) => res,
        };

        let header = match header_res {
            Ok(h) => h,
            Err(SidecarError::PeerClosed) => break,
            Err(err) => {
                warn!(code = err.diag_code(), error = %err, "malformed HPMX frame; disconnecting peer");
                let _ = send_error_frame(&mut stream, &mut write_buf, ONNX_LANE_HEALTH, &err).await;
                let _ = stream.shutdown().await;
                break;
            }
        };

        let lane_id = header.lane_id;
        let flags = header.flags;

        if flags != HPMX_FLAG_NONE && flags != HPMX_FLAG_REQUEST {
            if let Err(err) = frame_reader.verify_current_crc(header) {
                warn!(code = err.diag_code(), error = %err, "malformed HPMX frame; disconnecting peer");
                let _ = send_error_frame(&mut stream, &mut write_buf, ONNX_LANE_HEALTH, &err).await;
                let _ = stream.shutdown().await;
                break;
            }
            let err = SidecarError::Protocol(format!(
                "invalid request flags 0x{flags:02x} (allowed: 0x{HPMX_FLAG_NONE:02x} | 0x{HPMX_FLAG_REQUEST:02x})"
            ));
            warn!(lane_id, code = err.diag_code(), error = %err, "rejecting request with unsupported flags");
            let _ = send_error_frame(&mut stream, &mut write_buf, lane_id, &err).await;
            continue;
        }

        let response_result =
            dispatch_connection_frame(&runtime, header, &mut frame_reader, &mut resp_payload_buf)
                .await;

        match response_result {
            Ok(resp_bytes) => {
                if let Err(io_err) = write_hpmx_frame_with_buf(
                    &mut stream,
                    &mut write_buf,
                    lane_id,
                    HPMX_FLAG_RESPONSE,
                    resp_bytes.as_slice(resp_payload_buf.as_slice()),
                )
                .await
                {
                    warn!(error = %io_err, "failed writing HPMX response frame");
                    break;
                }
            }
            Err(err) => {
                let disconnect = err.requires_disconnect();
                warn!(
                    lane_id,
                    code = err.diag_code(),
                    disconnect,
                    error = %err,
                    "request rejected"
                );
                let _ = send_error_frame(&mut stream, &mut write_buf, lane_id, &err).await;
                if disconnect {
                    let _ = stream.shutdown().await;
                    break;
                }
            }
        }
    }
}

/// Dispatches one validated-header frame: lightweight `/health` probes stay inline on Tokio,
/// while inference lanes offload both large-frame CRC32C verification and synchronous `tract`
/// execution onto Tokio's blocking pool with zero payload copies.
async fn dispatch_connection_frame(
    runtime: &Arc<InferenceRuntime>,
    header: HpmxHeader,
    frame_reader: &mut HpmxFrameReader,
    resp_payload_buf: &mut Vec<u8>,
) -> Result<ResponsePayload, SidecarError> {
    match header.lane_id {
        ONNX_LANE_HEALTH => frame_reader
            .verify_current_crc(header)
            .and_then(|()| dispatch_health(runtime, frame_reader.current_payload())),
        ONNX_LANE_TIER_A | ONNX_LANE_TIER_B | ONNX_LANE_TIER_A_BATCH => {
            let rt = Arc::clone(runtime);
            let mut owned_reader = std::mem::replace(frame_reader, HpmxFrameReader::empty());
            let mut owned_resp_buf = std::mem::take(resp_payload_buf);
            match tokio::task::spawn_blocking(move || {
                let res = owned_reader.verify_current_crc(header).and_then(|()| {
                    dispatch_inference(
                        &rt,
                        header.lane_id,
                        owned_reader.current_payload(),
                        &mut owned_resp_buf,
                    )
                });
                (owned_reader, owned_resp_buf, res)
            })
            .await
            {
                Ok((returned_reader, returned_resp_buf, res)) => {
                    *frame_reader = returned_reader;
                    *resp_payload_buf = returned_resp_buf;
                    res
                }
                Err(join_err) => Err(SidecarError::Engine(format!(
                    "inference blocking worker aborted: {join_err}"
                ))),
            }
        }
        unknown => frame_reader.verify_current_crc(header).and_then(|()| {
            Err(SidecarError::Protocol(format!(
                "unknown ONNX sidecar lane_id {unknown}"
            )))
        }),
    }
}

fn dispatch_inference(
    runtime: &InferenceRuntime,
    lane_id: u8,
    payload: &[u8],
    resp_payload_buf: &mut Vec<u8>,
) -> Result<ResponsePayload, SidecarError> {
    match lane_id {
        ONNX_LANE_TIER_A => dispatch_tier_a(runtime, payload),
        ONNX_LANE_TIER_B => dispatch_tier_b(runtime, payload),
        ONNX_LANE_TIER_A_BATCH => dispatch_tier_a_batch(runtime, payload, resp_payload_buf),
        unknown => Err(SidecarError::Protocol(format!(
            "unknown ONNX sidecar lane_id {unknown}"
        ))),
    }
}

fn dispatch_tier_a(
    runtime: &InferenceRuntime,
    payload: &[u8],
) -> Result<ResponsePayload, SidecarError> {
    let archived = access_tier_a_request_slice(payload)?;
    let verdict = runtime.infer_tier_a_archived(archived)?;
    debug!(
        inference_us = verdict.inference_us,
        uncertainty_bps = verdict.uncertainty_bps,
        probs = ?verdict.class_probs_bps,
        "served Tier A verdict"
    );
    encode_verdict_stack(&verdict).map(ResponsePayload::Verdict)
}

fn dispatch_tier_a_batch(
    runtime: &InferenceRuntime,
    payload: &[u8],
    resp_payload_buf: &mut Vec<u8>,
) -> Result<ResponsePayload, SidecarError> {
    let archived = access_tier_a_batch_request_slice(payload)?;
    let batch_resp = runtime.infer_tier_a_batch_archived(archived)?;
    debug!(
        batch_len = batch_resp.verdicts.len(),
        "served Tier A batched verdicts"
    );
    batch_resp.encode_rkyv_into_vec(resp_payload_buf)?;
    Ok(ResponsePayload::ReusableBuf)
}

fn dispatch_tier_b(
    runtime: &InferenceRuntime,
    payload: &[u8],
) -> Result<ResponsePayload, SidecarError> {
    let archived = access_tier_b_request_slice(payload)?;
    let verdict = runtime.infer_tier_b_archived(archived)?;
    debug!(
        inference_us = verdict.inference_us,
        uncertainty_bps = verdict.uncertainty_bps,
        top_frames = ?verdict.top_frame_indices,
        probs = ?verdict.class_probs_bps,
        "served Tier B verdict"
    );
    encode_verdict_stack(&verdict).map(ResponsePayload::Verdict)
}

fn dispatch_health(
    runtime: &InferenceRuntime,
    payload: &[u8],
) -> Result<ResponsePayload, SidecarError> {
    let archived = rkyv::access::<ArchivedSidecarHealthRequest, RkyvError>(payload)
        .map_err(|err| SidecarError::Bytecheck(format!("HealthRequest bytecheck failed: {err}")))?;
    let resp = SidecarHealthResponse {
        nonce: archived.nonce.to_native(),
        tier_a_model_sha256: runtime.tier_a_sha256(),
        tier_b_model_sha256: runtime.tier_b_sha256(),
        tier_a_requests: runtime.tier_a_requests(),
        tier_b_requests: runtime.tier_b_requests(),
        uptime_secs: runtime.uptime_secs(),
    };
    encode_health_response_stack(&resp).map(ResponsePayload::Health)
}

async fn send_error_frame(
    stream: &mut UnixStream,
    write_buf: &mut Vec<u8>,
    lane_id: u8,
    err: &SidecarError,
) -> Result<(), SidecarError> {
    let body = SidecarErrorResponse {
        code: err.diag_code(),
        message: err.to_string(),
    };
    let mut inline_buf = [0u8; ERROR_INLINE_BUF_LEN];
    let bytes = encode_error_response_zero_arena(&body, &mut inline_buf)?;
    write_hpmx_frame_with_buf(
        stream,
        write_buf,
        lane_id,
        HPMX_FLAG_RESPONSE | HPMX_FLAG_ERROR,
        bytes.as_slice(),
    )
    .await
}

/// Safe-Rust UDS client mirroring `hpm-exex-sentinel`'s `OnnxSidecarClient` wire contract.
#[derive(Debug)]
pub struct SidecarClient {
    stream: UnixStream,
    reader: HpmxFrameReader,
    write_buf: Vec<u8>,
}

impl SidecarClient {
    /// Connects to a running `hpm-onnx-sidecar` Unix domain socket.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Io`] if connecting to `socket_path` fails.
    pub async fn connect(socket_path: impl AsRef<Path>) -> Result<Self, SidecarError> {
        let stream = UnixStream::connect(socket_path).await?;
        Ok(Self {
            stream,
            reader: HpmxFrameReader::with_read_window(2_048),
            write_buf: Vec::<u8>::with_capacity(256),
        })
    }

    /// Sends a [`TierAInferenceRequest`] on `lane_id = 0` and validates the returned [`OnnxVerdict`].
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError`] on transport, framing, protocol, or verdict validation failures.
    pub async fn infer_tier_a(
        &mut self,
        req: &TierAInferenceRequest,
    ) -> Result<OnnxVerdict, SidecarError> {
        write_hpmx_frame_encoded_with_buf(
            &mut self.stream,
            &mut self.write_buf,
            ONNX_LANE_TIER_A,
            HPMX_FLAG_REQUEST,
            TIER_A_ARCHIVED_LEN,
            |buf| {
                req.extend_rkyv_into(buf);
                Ok(())
            },
        )
        .await?;
        let header = self.reader.read_next(&mut self.stream).await?;
        check_error_response(header, self.reader.current_payload())?;
        if header.lane_id != ONNX_LANE_TIER_A {
            return Err(SidecarError::Protocol(format!(
                "expected Tier A response lane {ONNX_LANE_TIER_A}, got {}",
                header.lane_id
            )));
        }
        decode_verdict_slice(self.reader.current_payload())
    }

    /// Sends a batched [`TierABatchInferenceRequest`] (`1..=32` requests) on `lane_id = 3` and
    /// validates the returned [`TierABatchVerdictResponse`].
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError`] on transport, framing, protocol, or verdict validation failures.
    pub async fn infer_tier_a_batch(
        &mut self,
        req: &TierABatchInferenceRequest,
    ) -> Result<TierABatchVerdictResponse, SidecarError> {
        let expected_len = req.requests.len();
        if let Some(payload_len) = req.rkyv_encoded_len() {
            write_hpmx_frame_encoded_with_buf(
                &mut self.stream,
                &mut self.write_buf,
                ONNX_LANE_TIER_A_BATCH,
                HPMX_FLAG_REQUEST,
                payload_len,
                |buf| req.extend_rkyv_into(buf),
            )
            .await?;
        } else {
            let payload = req.to_rkyv_bytes()?;
            write_hpmx_frame_with_buf(
                &mut self.stream,
                &mut self.write_buf,
                ONNX_LANE_TIER_A_BATCH,
                HPMX_FLAG_REQUEST,
                payload.as_slice(),
            )
            .await?;
        }
        let header = self.reader.read_next(&mut self.stream).await?;
        check_error_response(header, self.reader.current_payload())?;
        if header.lane_id != ONNX_LANE_TIER_A_BATCH {
            return Err(SidecarError::Protocol(format!(
                "expected Tier A batch response lane {ONNX_LANE_TIER_A_BATCH}, got {}",
                header.lane_id
            )));
        }
        let batch = decode_tier_a_batch_verdicts_slice(self.reader.current_payload())?;
        if batch.verdicts.len() != expected_len {
            return Err(SidecarError::Protocol(format!(
                "expected {expected_len} Tier A batch verdicts, got {}",
                batch.verdicts.len()
            )));
        }
        Ok(batch)
    }

    /// Sends a [`TierBInferenceRequest`] on `lane_id = 1` and validates the returned [`OnnxVerdict`].
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError`] on transport, framing, protocol, or verdict validation failures.
    pub async fn infer_tier_b(
        &mut self,
        req: &TierBInferenceRequest,
    ) -> Result<OnnxVerdict, SidecarError> {
        write_hpmx_frame_encoded_with_buf(
            &mut self.stream,
            &mut self.write_buf,
            ONNX_LANE_TIER_B,
            HPMX_FLAG_REQUEST,
            TIER_B_ARCHIVED_LEN,
            |buf| {
                req.extend_rkyv_into(buf);
                Ok(())
            },
        )
        .await?;
        let header = self.reader.read_next(&mut self.stream).await?;
        check_error_response(header, self.reader.current_payload())?;
        if header.lane_id != ONNX_LANE_TIER_B {
            return Err(SidecarError::Protocol(format!(
                "expected Tier B response lane {ONNX_LANE_TIER_B}, got {}",
                header.lane_id
            )));
        }
        decode_verdict_slice(self.reader.current_payload())
    }

    /// Sends a [`SidecarHealthRequest`] on `lane_id = 2` and verifies the echoed nonce.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError`] on transport, framing, or nonce mismatch.
    pub async fn health_check(
        &mut self,
        nonce: u64,
    ) -> Result<SidecarHealthResponse, SidecarError> {
        let req = SidecarHealthRequest { nonce };
        let mut req_buf = [0u8; HEALTH_REQ_ARCHIVED_LEN];
        let payload = encode_health_request_into(req, &mut req_buf)?;
        write_hpmx_frame_with_buf(
            &mut self.stream,
            &mut self.write_buf,
            ONNX_LANE_HEALTH,
            HPMX_FLAG_REQUEST,
            payload,
        )
        .await?;
        let header = self.reader.read_next(&mut self.stream).await?;
        check_error_response(header, self.reader.current_payload())?;
        let archived =
            rkyv::access::<ArchivedSidecarHealthResponse, RkyvError>(self.reader.current_payload())
                .map_err(|err| {
                    SidecarError::Bytecheck(format!("HealthResponse bytecheck failed: {err}"))
                })?;
        let decoded: SidecarHealthResponse =
            rkyv::deserialize::<SidecarHealthResponse, RkyvError>(archived).map_err(|err| {
                SidecarError::Bytecheck(format!("HealthResponse deserialize failed: {err}"))
            })?;
        if decoded.nonce != nonce {
            return Err(SidecarError::Protocol(format!(
                "health nonce mismatch: expected {nonce}, got {}",
                decoded.nonce
            )));
        }
        Ok(decoded)
    }
}

fn check_error_response(header: HpmxHeader, payload: &[u8]) -> Result<(), SidecarError> {
    if (header.flags & HPMX_FLAG_ERROR) != 0 {
        let archived =
            rkyv::access::<ArchivedSidecarErrorResponse, RkyvError>(payload).map_err(|err| {
                SidecarError::Bytecheck(format!("ErrorResponse bytecheck failed: {err}"))
            })?;
        let code = archived.code.to_native();
        let msg = archived.message.as_str().to_owned();
        return Err(match code {
            crate::error::diag_code::E9007_IPC_FRAMING_OR_BYTECHECK => SidecarError::Framing(msg),
            crate::error::diag_code::E9121_ONNX_MANIFEST_MISMATCH => {
                SidecarError::ManifestMismatch(msg)
            }
            crate::error::diag_code::E9122_ONNX_INVALID_VERDICT => {
                SidecarError::InvalidVerdict(msg)
            }
            _ => SidecarError::Protocol(msg),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_health_and_verdict_encoders_match_rkyv_reference_byte_for_byte()
    -> Result<(), SidecarError> {
        for nonce in [0u64, 1, 0x0102_0304_0506_0708, u64::MAX] {
            let req = SidecarHealthRequest { nonce };
            let expected = rkyv::to_bytes::<RkyvError>(&req)
                .map_err(|err| SidecarError::Bytecheck(err.to_string()))?;
            let mut dirty = [0xFFu8; HEALTH_REQ_ARCHIVED_LEN];
            let encoded = encode_health_request_into(req, &mut dirty)?;
            assert_eq!(encoded, expected.as_slice());

            let resp = SidecarHealthResponse {
                nonce,
                tier_a_model_sha256: [0x11; 32],
                tier_b_model_sha256: [0x22; 32],
                tier_a_requests: nonce.wrapping_add(1),
                tier_b_requests: nonce.wrapping_mul(3),
                uptime_secs: nonce.rotate_left(7),
            };
            let expected_resp = rkyv::to_bytes::<RkyvError>(&resp)
                .map_err(|err| SidecarError::Bytecheck(err.to_string()))?;
            let encoded_resp = encode_health_response_stack(&resp)?;
            assert_eq!(encoded_resp.as_slice(), expected_resp.as_slice());
        }

        for idx in 0u8..8 {
            let mut probs = [0u16; 8];
            if let Some(slot) = probs.get_mut(usize::from(idx)) {
                *slot = 10_000;
            }
            let verdict = OnnxVerdict {
                class_probs_bps: probs,
                uncertainty_bps: u16::from(idx).saturating_mul(123),
                top_frame_indices: [idx, idx.wrapping_add(1), idx.wrapping_add(2), 31],
                model_sha256: [0xA0 ^ idx; 32],
                inference_us: u32::from(idx).saturating_mul(1_000).saturating_add(7),
            };
            let expected = verdict.to_rkyv_bytes()?;
            let encoded = encode_verdict_stack(&verdict)?;
            assert_eq!(encoded.as_slice(), expected.as_slice());
            let aligned = rkyv::util::Align(encoded);
            let decoded = decode_verdict_slice(aligned.0.as_slice())?;
            assert_eq!(decoded, verdict);
        }
        Ok(())
    }

    #[test]
    fn zero_arena_error_encoder_matches_reference_across_inline_boundary_and_heap_fallback()
    -> Result<(), SidecarError> {
        let boundary_inline = "x".repeat(
            ERROR_INLINE_BUF_LEN
                .saturating_sub(size_of::<ArchivedSidecarErrorResponse>())
                .saturating_sub(16),
        );
        let just_over_inline = format!("{boundary_inline}!");
        let large_msg = "sidecar-protocol-error-".repeat(40);
        let cases = [
            (9007u16, ""),
            (9120, "bad"),
            (9120, "12345678"),
            (9121, "123456789"),
            (9122, "utf8-✓-🚀-error"),
            (9120, boundary_inline.as_str()),
            (9120, just_over_inline.as_str()),
            (9122, large_msg.as_str()),
        ];

        for (code, msg) in cases {
            let body = SidecarErrorResponse {
                code,
                message: msg.to_owned(),
            };
            let expected = body.to_rkyv_bytes()?;
            let mut inline_buf = [0xFFu8; ERROR_INLINE_BUF_LEN];
            let encoded = encode_error_response_zero_arena(&body, &mut inline_buf)?;
            assert_eq!(encoded.as_slice(), expected.as_slice());

            let expected_inline = size_of::<ArchivedSidecarErrorResponse>()
                .saturating_add(msg.len())
                .saturating_add(16)
                <= ERROR_INLINE_BUF_LEN;
            assert_eq!(
                matches!(encoded, ErrorPayload::Inline { .. }),
                expected_inline
            );
        }
        Ok(())
    }
}
