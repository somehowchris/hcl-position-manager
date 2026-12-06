//! CLI entrypoint for `hpm-onnx-sidecar` (`SPEC-14` Subsystem B / `ADR-030`).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use tokio::sync::watch;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use hpm_onnx_sidecar::{
    DEFAULT_MAX_CONCURRENT_CONNS, DEFAULT_SOCKET_PATH, InferenceRuntime, SidecarServer,
    SidecarServerConfig, load_and_verify_manifest,
};

/// OS-isolated ONNX inference sidecar daemon for HPM Reth `ExEx` Sentinel (`SPEC-14`).
#[derive(Debug, Parser)]
#[command(name = "hpm-onnx-sidecar", version, about)]
struct CliArgs {
    /// Path to `models/manifest.toml`.
    #[arg(
        long,
        env = "HPM_ONNX_MANIFEST",
        default_value = "models/manifest.toml"
    )]
    manifest: PathBuf,

    /// Base directory for resolving relative artifact paths in `manifest.toml`.
    #[arg(long, env = "HPM_ONNX_BASE_DIR", default_value = ".")]
    base_dir: PathBuf,

    /// Local Unix domain socket path (`0600`, `SO_PEERCRED` verified).
    #[arg(long, env = "HPM_ONNX_SOCKET", default_value = DEFAULT_SOCKET_PATH)]
    socket: PathBuf,

    /// Permitted peer UID(s) enforced via Linux `SO_PEERCRED` (defaults to current EUID).
    #[arg(
        long = "allow-uid",
        env = "HPM_ONNX_ALLOWED_UIDS",
        value_delimiter = ','
    )]
    allowed_uids: Vec<u32>,

    /// Maximum concurrent local UDS client connections.
    #[arg(
        long,
        env = "HPM_ONNX_MAX_CONNS",
        default_value_t = DEFAULT_MAX_CONCURRENT_CONNS
    )]
    max_conns: usize,

    /// Verify SHA-256 pins + golden vectors + dual-engine parity and exit without binding a socket.
    #[arg(long)]
    verify_only: bool,

    /// Emit structured JSON logs.
    #[arg(long, env = "HPM_ONNX_JSON_LOGS")]
    json_logs: bool,
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let args = CliArgs::parse();
    let log_format = if args.json_logs {
        LogFormat::Json
    } else {
        LogFormat::Text
    };
    init_tracing(log_format);

    let bundle = match load_and_verify_manifest(&args.manifest, &args.base_dir) {
        Ok(b) => b,
        Err(err) => {
            error!(code = err.diag_code(), error = %err, "fail-closed startup manifest check failed");
            return ExitCode::from(2);
        }
    };

    let runtime = match InferenceRuntime::from_verified_manifest(&bundle) {
        Ok(rt) => Arc::new(rt),
        Err(err) => {
            error!(code = err.diag_code(), error = %err, "fail-closed startup golden/parity check failed");
            return ExitCode::from(3);
        }
    };

    let report = runtime.startup_report();
    info!(
        backend = ?report.active_backend,
        tier_a_sha256 = %hex::encode(report.tier_a_sha256),
        tier_b_sha256 = %hex::encode(report.tier_b_sha256),
        tier_a_vectors = report.tier_a_vectors_verified,
        tier_b_vectors = report.tier_b_vectors_verified,
        max_tract_golden_drift_bps = report.max_tract_golden_drift_bps,
        max_ort_tract_parity_drift_bps = ?report.max_ort_tract_parity_drift_bps,
        "startup SHA-256 + golden-vector + parity verification PASSED"
    );

    if args.verify_only {
        return ExitCode::SUCCESS;
    }

    let config = SidecarServerConfig {
        socket_path: args.socket,
        allowed_uids: args.allowed_uids,
        max_concurrent_conns: args.max_conns,
    };
    let server = match SidecarServer::bind(config, runtime) {
        Ok(s) => s,
        Err(err) => {
            error!(code = err.diag_code(), error = %err, "failed to bind UDS listener");
            return ExitCode::from(4);
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        info!("shutdown signal received; draining active connections");
        let _ = shutdown_tx.send(true);
    });

    if let Err(err) = server.serve(shutdown_rx).await {
        error!(code = err.diag_code(), error = %err, "UDS server exited with error");
        return ExitCode::from(5);
    }

    ExitCode::SUCCESS
}

#[derive(Clone, Copy, Debug)]
enum LogFormat {
    Text,
    Json,
}

fn init_tracing(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match format {
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .init();
        }
        LogFormat::Text => {
            tracing_subscriber::fmt().with_env_filter(filter).init();
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = async {
                if let Some(ref mut s) = sigterm {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
