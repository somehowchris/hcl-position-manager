//! Comprehensive end-to-end integration tests for the `hpm` CLI binary (`SPEC-09`).
//!
//! Strictly obeys:
//! - Zero `dyn`, zero `unsafe`, zero `unwrap`/`expect`/`panic!`, zero unchecked slice indexing
//! - Zero hardcoded held-out benchmark wallet addresses (`ADR-010`)
//! - Strict `INV-CLI-04` (banned non-RPC vendor fail-closed), `INV-CLI-06` (zero secret flags),
//!   and `INV-CLI-07` (explicit `approval_digest` required; never self-approves)

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use alloy_primitives::{Address, B256, U256, address};
use hpm_api::{ApiConfig, ApiState};
use hpm_bridge::{
    BridgeProtocol, CCTP_V2_MESSAGE_TRANSMITTER, CCTP_V2_TOKEN_MESSENGER, CreateSagaRequest,
    CrossChainSagaStore,
};
use hpm_domain::{AssetId, AsyncExecutionStrategy, BoundaryId, Chain};
use hpm_runtime::{HpmRuntime, RuntimeConfig};
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

type TestResult<T = ()> = Result<T, String>;

macro_rules! ensure {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err(format!($($arg)+));
        }
    };
}

macro_rules! ensure_eq {
    ($left:expr, $right:expr) => {
        if $left != $right {
            return Err(format!("assertion failed: {:?} != {:?}", $left, $right));
        }
    };
    ($left:expr, $right:expr, $($arg:tt)+) => {
        if $left != $right {
            return Err(format!("{}: {:?} != {:?}", format!($($arg)+), $left, $right));
        }
    };
}

fn hpm_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hpm"))
}

fn workspace_root() -> TestResult<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| String::from("failed resolving workspace root from CARGO_MANIFEST_DIR"))?;
    Ok(root.to_path_buf())
}

fn run_hpm(args: &[&str], workdir: &Path) -> TestResult<Output> {
    let root = workspace_root()?;
    let root_str = root.to_string_lossy();
    let mut cmd = Command::new(hpm_bin());
    cmd.current_dir(workdir)
        .env("NO_COLOR", "1")
        .env("HPM_WORKSPACE_ROOT", root_str.as_ref())
        .args(args);
    cmd.output()
        .map_err(|e| format!("failed spawning hpm binary: {e}"))
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn parse_stdout_json(out: &Output) -> TestResult<Value> {
    let raw = stdout_str(out);
    serde_json::from_str(&raw).map_err(|e| {
        format!(
            "failed parsing stdout JSON: {e}\nstdout:\n{raw}\nstderr:\n{}",
            stderr_str(out)
        )
    })
}

fn assert_exit(out: &Output, expected: i32, ctx: &str) -> TestResult {
    let actual = out.status.code().unwrap_or(-1);
    if actual != expected {
        return Err(format!(
            "{ctx}: expected exit code {expected}, got {actual}\nstdout:\n{}\nstderr:\n{}",
            stdout_str(out),
            stderr_str(out)
        ));
    }
    Ok(())
}

/// Stable part of the `INV-CLI-07` refusal printed when `--approve-digest` is stale or wrong.
const DIGEST_MISMATCH: &str = "does not match fresh SimulationCertificate.approval_digest";

/// Safety screen gate verdict of an `execute --keystore` run that `FC-01` / `FC-10` will refuse.
const KEYSTORE_REFUSED_VERDICT: &str = "Gate Verdict      : ⬣ BLOCKED — FC-01/FC-10";

/// Safety screen text telling the operator how to approve the digest.
const APPROVAL_INSTRUCTIONS: [&str; 4] = [
    "READY",
    "TIER-2 CAUTION",
    "--approve-digest",
    "interactively",
];

/// Checks the human safety screen (stdout) of a refused `execute --keystore` run: it must show the
/// `FC-01` / `FC-10` refusal and no approval instructions, so it cannot tell the operator to
/// approve a run that then exits 2.
fn ensure_keystore_refusal_screen(out: &Output, ctx: &str) -> TestResult {
    let screen = stdout_str(out);
    ensure!(
        screen.contains(KEYSTORE_REFUSED_VERDICT),
        "{ctx}: expected the FC-01/FC-10 refusal on the safety screen:\n{screen}"
    );
    if let Some(found) = APPROVAL_INSTRUCTIONS.iter().find(|t| screen.contains(**t)) {
        return Err(format!(
            "{ctx}: refused keystore safety screen must not show approval instructions, found `{found}`:\n{screen}"
        ));
    }
    Ok(())
}

fn unix_now_secs() -> TestResult<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| format!("system clock before UNIX epoch: {e}"))
}

/// Longest a test waits for the wall clock to pass a given UNIX second. A healthy clock gets there
/// in at most one second; only a clock stepped backwards (NTP, VM migration) takes longer.
const WALL_CLOCK_WAIT_BOUND: Duration = Duration::from_secs(10);

/// Blocks until the wall clock reads a UNIX second strictly after `after_secs`, failing instead of
/// stalling if that takes longer than [`WALL_CLOCK_WAIT_BOUND`] on the monotonic clock.
///
/// Offline-witness simulation stamps its header with the current UNIX second, and the
/// `approval_digest` binds `expires_at = header.timestamp + 600`. Two simulations therefore yield
/// the same digest only when they read the clock in the same second.
fn wait_until_unix_secs_after(after_secs: u64) -> TestResult {
    let deadline = Instant::now() + WALL_CLOCK_WAIT_BOUND;
    loop {
        let now = unix_now_secs()?;
        if now > after_secs {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "wall clock still reads UNIX second {now} (waiting to pass {after_secs}) after {WALL_CLOCK_WAIT_BOUND:?} of monotonic time; was the system clock stepped backwards?"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn cli_protocols_verify_reports_all_35_modules_and_130_plus_bindings() -> TestResult {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;

    let out_json = run_hpm(&["protocols", "--verify", "--json"], tmp.path())?;
    assert_exit(&out_json, 0, "hpm protocols --verify --json")?;
    let val = parse_stdout_json(&out_json)?;

    ensure_eq!(val.get("verified").and_then(Value::as_bool), Some(true));
    let modules_count = val
        .get("modules_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    ensure!(
        modules_count >= 37,
        "expected >=37 ADR-025/v2 protocol modules (35 v1 + >=2 providers), got {modules_count}"
    );
    let proto_count = val
        .get("protocols_declared_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    ensure!(
        proto_count >= 58,
        "expected >=58 declared protocols, got {proto_count}"
    );
    let bindings_count = val
        .get("contracts_verified")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    ensure!(
        bindings_count >= 130,
        "expected >=130 verified bindings, got {bindings_count}"
    );

    let out_human = run_hpm(&["protocols", "--verify"], tmp.path())?;
    assert_exit(&out_human, 0, "hpm protocols --verify (human)")?;
    let human = stdout_str(&out_human);
    ensure!(
        human.contains("ADR-025 Protocol Module Registry"),
        "missing registry header:\n{human}"
    );
    ensure!(
        human.contains("SHA-256 + HCL COMPILE VERIFIED"),
        "missing verification badge:\n{human}"
    );
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end SPEC-09 lifecycle test spanning init -> check -> plan -> simulate -> diff -> execute security gates"
)]
fn cli_init_check_plan_simulate_diff_and_execute_lifecycle() -> TestResult {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let project_dir = tmp.path().join("demo-ws");
    let data_dir = tmp.path().join("data");
    let project_str = project_dir.to_string_lossy().into_owned();
    let data_str = data_dir.to_string_lossy().into_owned();

    // 1. `hpm init`
    let init_out = run_hpm(
        &[
            "--data-dir",
            &data_str,
            "init",
            &project_str,
            "--chain",
            "base",
            "--json",
        ],
        tmp.path(),
    )?;
    assert_exit(&init_out, 0, "hpm init")?;
    let init_val = parse_stdout_json(&init_out)?;
    ensure_eq!(init_val.get("chain").and_then(Value::as_str), Some("base"));

    let strategy_path = project_dir.join("strategies/main.hcl");
    ensure!(
        strategy_path.exists(),
        "expected scaffolded strategy at {}",
        strategy_path.display()
    );
    let strategy_str = strategy_path.to_string_lossy().into_owned();
    let config_str = project_dir.join("hpm.toml").to_string_lossy().into_owned();

    // 2. `hpm check` (valid)
    let check_out = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "check",
            &strategy_str,
            "--json",
        ],
        &project_dir,
    )?;
    assert_exit(&check_out, 0, "hpm check valid")?;
    let check_val = parse_stdout_json(&check_out)?;
    ensure_eq!(check_val.get("ok").and_then(Value::as_bool), Some(true));
    ensure_eq!(
        check_val.get("error_count").and_then(Value::as_u64),
        Some(0)
    );

    // 2b. `hpm check` (invalid syntax -> exit code 1 + miette diagnostics)
    let bad_hcl = tmp.path().join("broken.hcl");
    fs::write(
        &bad_hcl,
        "workspace { schema_version = \"1.0.0\" default_owner = \"not-an-address\" }\nposition \"bad\" {\n",
    )
    .map_err(|e| format!("write broken.hcl: {e}"))?;
    let bad_hcl_str = bad_hcl.to_string_lossy().into_owned();
    let bad_check = run_hpm(&["check", &bad_hcl_str], tmp.path())?;
    assert_exit(&bad_check, 1, "hpm check broken.hcl")?;
    let bad_stderr = stderr_str(&bad_check);
    ensure!(
        bad_stderr.contains("error [exit 1]"),
        "expected exit 1 diagnostic message, got:\n{bad_stderr}"
    );

    // 3. `hpm plan` (JSON + ASCII Flow DAG human view)
    let plan_json_out = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "plan",
            &strategy_str,
            "--json",
        ],
        &project_dir,
    )?;
    assert_exit(&plan_json_out, 0, "hpm plan --json")?;
    let plan_val = parse_stdout_json(&plan_json_out)?;
    ensure_eq!(
        plan_val
            .get("plan")
            .and_then(|p| p.get("can_approve"))
            .and_then(Value::as_bool),
        Some(false),
        "plan stage MUST NEVER set can_approve=true"
    );

    let plan_human_out = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "plan",
            &strategy_str,
        ],
        &project_dir,
    )?;
    assert_exit(&plan_human_out, 0, "hpm plan human")?;
    let plan_human = stdout_str(&plan_human_out);
    ensure!(
        plan_human.contains("HPM FLOW EXECUTION DAG"),
        "missing ASCII Flow DAG header:\n{plan_human}"
    );
    ensure!(
        plan_human.contains("FLOW GRAPH TOPOLOGY"),
        "missing flow topology section:\n{plan_human}"
    );
    ensure!(
        plan_human.contains("WAVE 0"),
        "missing wave section:\n{plan_human}"
    );

    // 4. `hpm simulate` (JSON + 6-Zone Pre-Execution Safety Screen)
    let sim_json_out = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "simulate",
            &strategy_str,
            "--json",
        ],
        &project_dir,
    )?;
    assert_exit(&sim_json_out, 0, "hpm simulate --json")?;
    let sim_val = parse_stdout_json(&sim_json_out)?;
    ensure_eq!(
        sim_val.get("certified").and_then(Value::as_bool),
        Some(true),
        "expected local REVM 42 certification on starter strategy"
    );
    let approval_digest = sim_val
        .get("approval_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| String::from("missing approval_digest in simulate JSON"))?;
    ensure_eq!(
        approval_digest.len(),
        66,
        "approval_digest must be 0x + 64 hex chars: {approval_digest}"
    );
    ensure!(
        sim_val
            .get("postcondition_commitment")
            .is_some_and(|v| !v.is_null()),
        "expected mandatory HpmPostConditionGuard commitment"
    );

    let sim_human_out = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "simulate",
            &strategy_str,
        ],
        &project_dir,
    )?;
    assert_exit(&sim_human_out, 0, "hpm simulate human")?;
    let safety_screen = stdout_str(&sim_human_out);
    for expected_marker in [
        "HPM PRE-EXECUTION SAFETY GATE",
        "1. NET ASSET FLOWS (IN / OUT)",
        "2. DUAL VALUATION & EXECUTION FRICTION",
        "3. HAZARD ALERTS & SCAM/DRAIN INVARIANT GUARD",
        "4. GAS + BASE L1 DA & OPERATOR FEE BREAKDOWN",
        "5. POST-CONDITION GUARD PINS & STATE DIFF SUMMARY",
        "6. CRYPTOGRAPHIC APPROVAL GATE",
        "Approval Digest",
        "CERTIFIED",
    ] {
        ensure!(
            safety_screen.contains(expected_marker),
            "missing safety screen section `{expected_marker}`:\n{safety_screen}"
        );
    }

    // 5. `hpm diff`
    let diff_out = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "diff",
            &strategy_str,
            "--json",
        ],
        &project_dir,
    )?;
    assert_exit(&diff_out, 0, "hpm diff --json")?;
    let diff_val = parse_stdout_json(&diff_out)?;
    ensure_eq!(
        diff_val.get("observation_source").and_then(Value::as_str),
        Some("offline_baseline")
    );
    let to_create = diff_val
        .get("to_create")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    ensure!(to_create >= 1, "expected >=1 position to create in diff");

    // 6. `hpm execute` security gates (`INV-CLI-06` & `INV-CLI-07`)
    // 6a. Reject nonexistent `--private-key`, `--mnemonic`, `--passphrase` flags (exit 7)
    let bad_pk = run_hpm(
        &[
            "execute",
            &strategy_str,
            "--private-key",
            "0x0123456789abcdef",
        ],
        &project_dir,
    )?;
    assert_exit(&bad_pk, 7, "INV-CLI-06 reject --private-key")?;

    let bad_mn = run_hpm(
        &["execute", &strategy_str, "--mnemonic", "test test test"],
        &project_dir,
    )?;
    assert_exit(&bad_mn, 7, "INV-CLI-06 reject --mnemonic")?;

    let bad_passphrase_flag = run_hpm(
        &["execute", &strategy_str, "--passphrase", "secret"],
        &project_dir,
    )?;
    assert_exit(&bad_passphrase_flag, 7, "INV-CLI-06 reject --passphrase")?;

    // 6b. Missing --keystore / --unsigned-out -> exit 7
    let missing_mode = run_hpm(
        &["--non-interactive", "execute", &strategy_str],
        &project_dir,
    )?;
    assert_exit(&missing_mode, 7, "execute missing signer/unsigned-out")?;

    // 6c. Missing --approve-digest under --non-interactive -> exit 2 (NEVER self-approves!)
    let unsigned_out_path = tmp.path().join("unsigned-bundle.json");
    let unsigned_out_str = unsigned_out_path.to_string_lossy().into_owned();
    let no_digest = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "--non-interactive",
            "execute",
            &strategy_str,
            "--unsigned-out",
            &unsigned_out_str,
        ],
        &project_dir,
    )?;
    assert_exit(&no_digest, 2, "INV-CLI-07 reject missing --approve-digest")?;
    ensure!(
        !unsigned_out_path.exists(),
        "unsigned bundle must not be written when approval_digest is missing"
    );

    // 6d. Mismatched --approve-digest -> exit 2
    let wrong_digest = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "--non-interactive",
            "execute",
            &strategy_str,
            "--unsigned-out",
            &unsigned_out_str,
            "--approve-digest",
            "0x0000000000000000000000000000000000000000000000000000000000000000",
        ],
        &project_dir,
    )?;
    assert_exit(
        &wrong_digest,
        2,
        "INV-CLI-07 reject mismatched --approve-digest",
    )?;

    // 6e. Matching --approve-digest + --unsigned-out -> exit 0 & valid UnsignedEip1559Envelope JSON!
    // Without `--rpc-url` the witness header is stamped with the current UNIX second and the
    // `approval_digest` binds `expires_at = header.timestamp + 600`, so a digest from `simulate`
    // matches the re-simulation inside `execute` only if both read the clock in the same second.
    // Pin the header with a loopback RPC fixture instead: it serves one `latest` header for its
    // whole lifetime and reports no deployed code, so both runs still fall back to the offline
    // witness (blocked from `--keystore`) but share one header and therefore one digest. The pause
    // puts `execute` in a later second than `simulate`, which is exactly the timing that made the
    // clock-stamped variant of this step fail; with the fixture it must not matter.
    let rpc = FixedHeaderRpc::start()?;
    let fresh_sim = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "simulate",
            &strategy_str,
            "--rpc-url",
            &rpc.url,
            "--json",
        ],
        &project_dir,
    )?;
    assert_exit(&fresh_sim, 0, "fresh simulate against fixed-header RPC")?;
    let fresh_val = parse_stdout_json(&fresh_sim)?;
    ensure_eq!(
        fresh_val.get("certified").and_then(Value::as_bool),
        Some(true),
        "expected certification against the fixed-header RPC fixture"
    );
    ensure_eq!(
        fresh_val.get("simulation_mode").and_then(Value::as_str),
        Some("offline_witness")
    );
    ensure_eq!(
        fresh_val
            .pointer("/report/block_ref/timestamp")
            .and_then(Value::as_u64),
        Some(rpc.header_timestamp),
        "simulate must pin the fixture header, not the wall clock"
    );
    let fresh_digest = fresh_val
        .get("approval_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| String::from("missing fresh approval_digest"))?;
    thread::sleep(Duration::from_millis(1_050));
    let exec_ok = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "--non-interactive",
            "execute",
            &strategy_str,
            "--rpc-url",
            &rpc.url,
            "--unsigned-out",
            &unsigned_out_str,
            "--approve-digest",
            fresh_digest,
            "--json",
        ],
        &project_dir,
    )?;
    assert_exit(
        &exec_ok,
        0,
        "execute --unsigned-out with the simulate digest over a second boundary",
    )?;
    let exec_val = parse_stdout_json(&exec_ok)?;
    ensure_eq!(
        exec_val.get("mode").and_then(Value::as_str),
        Some("unsigned_export")
    );
    ensure_eq!(
        exec_val.get("simulation_mode").and_then(Value::as_str),
        Some("offline_witness")
    );
    ensure_eq!(
        exec_val.get("guard_status").and_then(Value::as_str),
        Some("offline_witness_only")
    );
    ensure_eq!(
        exec_val.get("approval_digest").and_then(Value::as_str),
        Some(fresh_digest)
    );
    let exported_raw =
        fs::read_to_string(&unsigned_out_path).map_err(|e| format!("read unsigned-out: {e}"))?;
    let exported_json: Value =
        serde_json::from_str(&exported_raw).map_err(|e| format!("parse unsigned-out JSON: {e}"))?;
    ensure_eq!(
        exported_json.get("simulation_mode").and_then(Value::as_str),
        Some("offline_witness")
    );
    ensure_eq!(
        exported_json.get("guard_status").and_then(Value::as_str),
        Some("offline_witness_only")
    );
    ensure_eq!(
        exported_json
            .pointer("/certificate/expires_at_unix_secs")
            .and_then(Value::as_u64),
        Some(rpc.header_timestamp.saturating_add(600)),
        "exported certificate must expire 600 s after the fixture header"
    );
    let env_count = exported_json
        .get("envelopes")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    ensure!(env_count >= 1, "expected >=1 unsigned EIP-1559 envelope");

    Ok(())
}

#[test]
fn cli_status_inspects_empty_and_seeded_saga_store() -> TestResult {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let data_dir = tmp.path().join("status-data");
    let data_str = data_dir.to_string_lossy().into_owned();

    // 1. Empty store
    let out_empty = run_hpm(&["--data-dir", &data_str, "status", "--json"], tmp.path())?;
    assert_exit(&out_empty, 0, "hpm status empty")?;
    let empty_val = parse_stdout_json(&out_empty)?;
    ensure_eq!(
        empty_val.get("saga_invariants_ok").and_then(Value::as_bool),
        Some(true)
    );
    ensure_eq!(
        empty_val
            .get("active_sagas")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );

    // 2. Seed a durable CrossChainSagaStore entry and query it with `--saga`
    let saga_id = B256::repeat_byte(0x42);
    let usdc_base = AssetId::erc20(
        Chain::Base,
        address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
    );
    {
        let store = CrossChainSagaStore::open(data_dir.join("sagas.redb"))
            .map_err(|e| format!("open saga store: {e}"))?;
        let req = CreateSagaRequest {
            saga_id,
            boundary_id: BoundaryId(1),
            protocol: BridgeProtocol::CctpV2,
            strategy: AsyncExecutionStrategy::SequentialSourceFirst,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: address!("0x1111111111111111111111111111111111111111"),
            recipient: address!("0x1111111111111111111111111111111111111111"),
            expected_src_emitter: CCTP_V2_TOKEN_MESSENGER,
            expected_dst_asset: usdc_base,
            expected_dst_emitter: CCTP_V2_MESSAGE_TRANSMITTER,
            expected_source_bridge_id: None,
            amount_in: U256::from(5_000_000_000u64),
            min_amount_out: U256::from(4_995_000_000u64),
            fill_deadline_unix_secs: 1_760_003_600,
            sla_timeout_unix_secs: 1_760_007_200,
            now_unix_secs: 1_760_000_000,
        };
        let _record = store
            .create_saga(req)
            .map_err(|e| format!("create_saga: {e}"))?;
    }

    let saga_hex = format!("{saga_id:#x}");
    let out_queried = run_hpm(
        &[
            "--data-dir",
            &data_str,
            "status",
            "--saga",
            &saga_hex,
            "--json",
        ],
        tmp.path(),
    )?;
    assert_exit(&out_queried, 0, "hpm status --saga")?;
    let q_val = parse_stdout_json(&out_queried)?;
    ensure_eq!(
        q_val.get("saga_invariants_ok").and_then(Value::as_bool),
        Some(true)
    );
    ensure!(
        q_val.get("queried_saga").is_some_and(|v| !v.is_null()),
        "expected queried_saga to be populated"
    );
    ensure_eq!(
        q_val
            .get("active_sagas")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );

    Ok(())
}

#[test]
fn cli_index_status_and_banned_vendor_rejection() -> TestResult {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let data_dir = tmp.path().join("idx-data");
    let data_str = data_dir.to_string_lossy().into_owned();

    // 1. `hpm index --status`
    let st = run_hpm(
        &[
            "--data-dir",
            &data_str,
            "index",
            "--chain",
            "base",
            "--status",
            "--json",
        ],
        tmp.path(),
    )?;
    assert_exit(&st, 0, "hpm index --status")?;
    let val = parse_stdout_json(&st)?;
    ensure_eq!(val.get("mode").and_then(Value::as_str), Some("status"));
    ensure_eq!(val.get("hydrated_pools").and_then(Value::as_u64), Some(0));

    // 2. Reject banned third-party non-RPC vendors (`INV-CLI-04`) across index, analyze, serve
    for banned_url in [
        "https://etherscan.example/api",
        "https://defillama.example/prices",
        "https://thegraph.example/subgraphs/name/aave",
        "https://tenderly.example/api/v1",
    ] {
        let out_idx = run_hpm(
            &[
                "--data-dir",
                &data_str,
                "index",
                "--chain",
                "mainnet",
                "--rpc-url",
                banned_url,
            ],
            tmp.path(),
        )?;
        assert_exit(
            &out_idx,
            5,
            &format!("INV-CLI-04 index reject {banned_url}"),
        )?;

        let out_an = run_hpm(
            &[
                "--data-dir",
                &data_str,
                "analyze",
                "--address",
                "0x1111111111111111111111111111111111111111",
                "--chain",
                "mainnet",
                "--from",
                "2025-11-01T00:00:00Z",
                "--to",
                "2025-11-03T00:00:00Z",
                "--rpc-url",
                banned_url,
            ],
            tmp.path(),
        )?;
        assert_exit(
            &out_an,
            5,
            &format!("INV-CLI-04 analyze reject {banned_url}"),
        )?;

        let out_srv = run_hpm(&["serve", "--rpc-mainnet", banned_url], tmp.path())?;
        assert_exit(
            &out_srv,
            5,
            &format!("INV-CLI-04 serve reject {banned_url}"),
        )?;
    }

    Ok(())
}

#[test]
fn cli_tty_passphrase_non_interactive_fails_closed_and_reader_strips_crlf() -> TestResult {
    let err = hpm_cli::tty::read_keystore_passphrase_tty(
        "Passphrase: ",
        hpm_cli::tty::InteractivePolicy::NonInteractive,
    );
    ensure!(
        err.is_err(),
        "non-interactive TTY passphrase prompt must fail closed"
    );

    let mut cursor = std::io::Cursor::new(b"hunter2-zeroized\r\n");
    let secret = hpm_cli::tty::read_zeroizing_line(&mut cursor)
        .map_err(|e| format!("read_zeroizing_line failed: {e}"))?;
    ensure_eq!(secret.as_str(), "hunter2-zeroized");
    Ok(())
}

/// Loopback fixture responses for contract code, balances and logs.
#[derive(Clone, Copy, Debug)]
enum MockRpcCode {
    /// A non-empty stub (`0x6000`): every address looks deployed, but no code matches a canonical
    /// codehash.
    Stub,
    /// Only the native balance changes. No token transfers or protocol holdings.
    NativeOnly,
    /// No code anywhere (`0x`): `simulate`/`execute` fall back to the bundled offline-witness
    /// Multicall3, WETH9 and guard bytecode while keeping the RPC's header.
    Empty,
}

impl MockRpcCode {
    const fn hex(self) -> &'static str {
        match self {
            Self::Stub | Self::NativeOnly => "0x6000",
            Self::Empty => "0x",
        }
    }
}

/// Loopback JSON-RPC fixture for `simulate`/`execute --rpc-url` that serves ONE `latest` header for
/// its whole lifetime, stamped with the wall-clock second at [`FixedHeaderRpc::start`] (so the
/// certificate is fresh for 600 s), and reports no deployed code ([`MockRpcCode::Empty`]). The CLI
/// then simulates on the bundled offline witness (`simulation_mode = offline_witness`) but takes the
/// header, and so the `approval_digest`, from the fixture: every run against one fixture yields the
/// same digest, whatever the wall clock reads in between.
struct FixedHeaderRpc {
    url: String,
    header_timestamp: u64,
    shutdown: Option<oneshot::Sender<()>>,
    /// Dropped after [`Drop::drop`] has told the server to stop.
    _runtime: tokio::runtime::Runtime,
}

impl FixedHeaderRpc {
    /// Block number of the served header (the mock serves `latest` as its head block).
    const HEAD_BLOCK: u64 = 100_000;

    /// Starts the fixture on its own single-worker runtime, so a synchronous test can keep calling
    /// the blocking [`run_hpm`] while the server answers.
    fn start() -> TestResult<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|e| format!("build fixed-header RPC runtime: {e}"))?;
        let header_timestamp = unix_now_secs()?;
        // The mock stamps block `n` with `base_timestamp + 2 * n`.
        let base_timestamp = header_timestamp.saturating_sub(Self::HEAD_BLOCK.saturating_mul(2));
        let (port, shutdown) = runtime.block_on(spawn_mock_rpc_server(
            base_timestamp,
            Self::HEAD_BLOCK,
            address!("0x1111111111111111111111111111111111111111"),
            MockRpcCode::Empty,
        ))?;
        Ok(Self {
            url: format!("http://127.0.0.1:{port}"),
            header_timestamp,
            shutdown: Some(shutdown),
            _runtime: runtime,
        })
    }
}

impl Drop for FixedHeaderRpc {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }
}

/// Spawns a deterministic mock loopback Ethereum JSON-RPC server answering `eth_getBlockByNumber`,
/// `eth_getBlockByHash`, `eth_getBalance`, `eth_call`, `eth_getLogs`, and `eth_getCode` for
/// testing `hpm analyze`, `simulate` and `execute` end-to-end with zero external network traffic.
async fn spawn_mock_rpc_server(
    base_timestamp: u64,
    head_block: u64,
    synthetic_wallet: Address,
    code: MockRpcCode,
) -> TestResult<(u16, oneshot::Sender<()>)> {
    spawn_loopback_rpc(move |req, _| {
        build_mock_rpc_response(req, base_timestamp, head_block, synthetic_wallet, code)
    })
    .await
}

/// Pass each JSON-RPC call (including batch members) and its cache-bypass flag to `respond`.
async fn spawn_loopback_rpc(
    respond: impl Fn(&Value, bool) -> Value + Send + Sync + 'static,
) -> TestResult<(u16, oneshot::Sender<()>)> {
    let respond = Arc::new(respond);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind mock rpc: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("mock rpc local_addr: {e}"))?
        .port();
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let respond = Arc::clone(&respond);
                    tokio::spawn(async move {
                        let Some((body, skip_cache)) = read_http_request(&mut stream).await else {
                            return;
                        };
                        let resp_body = handle_mock_rpc_payload(&body, |req| respond(req, skip_cache));
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
    });

    Ok((port, tx))
}

/// Reads one HTTP/1.1 request and returns its body and whether it bypasses the eRPC cache.
/// A single `read` may return only part of a request on a loaded host, so keep reading until
/// the headers and `Content-Length` body bytes have arrived. Without `Content-Length`, use
/// the bytes already received after the headers.
async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<(Vec<u8>, bool)> {
    const MAX_REQUEST_BYTES: usize = 1 << 20;
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let body_start = header_end.saturating_add(4);
            let headers = String::from_utf8_lossy(buf.get(..header_end)?);
            let header = |key: &str| {
                headers
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.trim().eq_ignore_ascii_case(key))
                    .map(|(_, value)| value.trim())
            };
            let skip_cache = header("x-erpc-skip-cache-read") == Some("true");
            let content_length =
                header("content-length").and_then(|value| value.parse::<usize>().ok());
            let Some(len) = content_length else {
                return Some((buf.get(body_start..)?.to_vec(), skip_cache));
            };
            let body_end = body_start.saturating_add(len);
            if buf.len() >= body_end {
                return Some((buf.get(body_start..body_end)?.to_vec(), skip_cache));
            }
        }
        if buf.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(chunk.get(..n)?);
    }
}

fn handle_mock_rpc_payload(body: &[u8], respond: impl Fn(&Value) -> Value) -> String {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return String::from(
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32700,"message":"parse error"}}"#,
        );
    };
    if let Some(arr) = val.as_array() {
        let items: Vec<Value> = arr.iter().map(respond).collect();
        return serde_json::to_string(&items).unwrap_or_else(|_| String::from("[]"));
    }
    let single = respond(&val);
    serde_json::to_string(&single).unwrap_or_else(|_| String::from("{}"))
}

fn build_mock_rpc_response(
    req: &Value,
    base_timestamp: u64,
    head_block: u64,
    synthetic_wallet: Address,
    code: MockRpcCode,
) -> Value {
    let id = req
        .get("id")
        .cloned()
        .unwrap_or_else(|| Value::Number(serde_json::Number::from(1u64)));
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").and_then(Value::as_array);

    let result = match method {
        "eth_chainId" => Value::String(String::from("0x2105")),
        "eth_blockNumber" => Value::String(format!("0x{head_block:x}")),
        "eth_getBlockByNumber" => {
            let tag = params
                .and_then(|p| p.first())
                .and_then(Value::as_str)
                .unwrap_or("latest");
            let num = if tag == "latest" || tag == "finalized" || tag == "safe" {
                head_block
            } else {
                u64::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap_or(head_block)
            };
            let clamped = num.min(head_block);
            let ts = base_timestamp.saturating_add(clamped.saturating_mul(2));
            let hash = format!("0x{:064x}", clamped.saturating_add(1));
            let parent = format!("0x{clamped:064x}");
            let zero32 = format!("0x{:064x}", 0u64);
            let zero_bloom = format!("0x{}", "00".repeat(256));
            serde_json::json!({
                "number": format!("0x{clamped:x}"),
                "hash": hash,
                "parentHash": parent,
                "nonce": "0x0000000000000000",
                "sha3Uncles": zero32,
                "logsBloom": zero_bloom,
                "transactionsRoot": zero32,
                "stateRoot": format!("0x{:064x}", 0x55u64),
                "receiptsRoot": zero32,
                "miner": "0x0000000000000000000000000000000000000000",
                "difficulty": "0x0",
                "totalDifficulty": "0x0",
                "extraData": "0x",
                "size": "0x100",
                "gasLimit": "0x1c9c380",
                "gasUsed": "0x5208",
                "timestamp": format!("0x{ts:x}"),
                "baseFeePerGas": "0x989680",
                "blobGasUsed": "0x0",
                "excessBlobGas": "0x0",
                "mixHash": format!("0x{:064x}", 0x42u64),
                "transactions": [],
                "uncles": []
            })
        }
        "eth_getBalance" if matches!(code, MockRpcCode::NativeOnly) => {
            Value::String(format!("{:#x}", native_checkpoint_balance(req)))
        }
        "eth_getBalance" => {
            // 2.5 ETH balance in wei
            Value::String(String::from("0x22b1c8c1227a0000"))
        }
        "eth_getTransactionCount" => Value::String(String::from("0x0")),
        "eth_getCode" => Value::String(String::from(code.hex())),
        "eth_getLogs" if matches!(code, MockRpcCode::NativeOnly) => Value::Array(Vec::new()),
        "eth_getLogs" => {
            // Return one synthetic ERC-20 Transfer into `synthetic_wallet` at `head_block - 10`
            let log_block = head_block.saturating_sub(10);
            let usdc_base = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
            let transfer_topic =
                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
            let from_topic = "0x0000000000000000000000002222222222222222222222222222222222222222";
            let to_topic = format!("0x000000000000000000000000{synthetic_wallet:x}");
            // 1,000.000000 USDC = 1_000_000_000 = 0x3b9aca00
            let data_word = format!("0x{:064x}", 1_000_000_000u64);
            serde_json::json!([
                {
                    "address": usdc_base,
                    "topics": [transfer_topic, from_topic, to_topic],
                    "data": data_word,
                    "blockNumber": format!("0x{log_block:x}"),
                    "blockHash": format!("0x{:064x}", log_block.saturating_add(1)),
                    "transactionHash": format!("0x{:064x}", 0x777u64),
                    "transactionIndex": "0x0",
                    "logIndex": "0x0",
                    "removed": false
                }
            ])
        }
        "eth_call" => Value::String(mock_eth_call(req, code)),
        _ => Value::Null,
    };

    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

// The mock hashes are block number + 1. Starting at block 10,000 and stepping
// one day (43,200 blocks), lose 25% on day one and overflow return bps on day two.
fn native_checkpoint_balance(req: &Value) -> U256 {
    match req
        .pointer("/params/1/blockHash")
        .and_then(Value::as_str)
        .and_then(|hash| u64::from_str_radix(hash.trim_start_matches("0x"), 16).ok())
    {
        Some(10_001) => U256::from(4_000_000_000_000_000_000u64),
        Some(53_201) => U256::from(3_000_000_000_000_000_000u64),
        Some(96_401) => U256::MAX,
        _ => U256::ZERO,
    }
}

/// Standard fixtures return one constant word per subcall. For a native-only
/// wallet, zero-fill multi-word protocol observations as well as token balances.
fn mock_eth_call(req: &Value, mode: MockRpcCode) -> String {
    use alloy_sol_types::SolCall as _;
    use hpm_rpc::multicall::{MULTICALL3_ADDRESS, Result3, aggregate3Call, getEthBalanceCall};

    let input = req
        .pointer("/params/0/data")
        .or_else(|| req.pointer("/params/0/input"))
        .and_then(Value::as_str)
        .unwrap_or("0x");
    let raw = hex::decode(input.trim_start_matches("0x")).unwrap_or_default();
    let Ok(batch) = aggregate3Call::abi_decode(&raw) else {
        return format!("0x{:064x}", 1_000_000_000u64);
    };
    let native = matches!(mode, MockRpcCode::NativeOnly).then(|| native_checkpoint_balance(req));
    let results = batch
        .calls
        .iter()
        .map(|call| {
            let data = match native {
                Some(balance)
                    if call.target == MULTICALL3_ADDRESS
                        && call.callData.starts_with(&getEthBalanceCall::SELECTOR) =>
                {
                    balance.to_be_bytes::<32>().to_vec()
                }
                Some(_) => vec![0; 32 * 12],
                None => U256::from(100_000_000u64).to_be_bytes::<32>().to_vec(),
            };
            Result3 {
                success: true,
                returnData: data.into(),
            }
        })
        .collect::<Vec<_>>();
    format!(
        "0x{}",
        hex::encode(aggregate3Call::abi_encode_returns(&results))
    )
}

async fn diff_with_mock_head(replacement_hash: Option<B256>) -> TestResult<Output> {
    const HEAD: u64 = 100_000;
    let (tx, reads) = std::sync::mpsc::channel();
    let (port, shutdown) = spawn_loopback_rpc(move |req, skip_cache| {
        let mut response = build_mock_rpc_response(
            req,
            1_760_000_000,
            HEAD,
            Address::repeat_byte(0x11),
            MockRpcCode::Stub,
        );
        if req.get("method").and_then(Value::as_str) == Some("eth_getBlockByNumber") {
            let tag = req
                .pointer("/params/0")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let _ = tx.send((tag.to_owned(), skip_cache));
            // Every numbered lookup sees the replacement, even if discovery tries to re-pin.
            if tag != "latest"
                && let Some(hash) = replacement_hash
                && let Some(value) = response.pointer_mut("/result/hash")
            {
                *value = serde_json::json!(hash);
            }
        }
        response
    })
    .await?;
    let out = tokio::task::spawn_blocking(move || {
        let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
        let strategy = workspace_root()?.join("examples/04-weth-wrap-minimal.hcl");
        run_hpm(
            &[
                "--data-dir",
                "data",
                "diff",
                &strategy.to_string_lossy(),
                "--rpc-url",
                &format!("http://127.0.0.1:{port}"),
                "--json",
            ],
            tmp.path(),
        )
    })
    .await
    .map_err(|e| format!("join diff: {e}"))??;
    let _ = shutdown.send(());
    let selectors: Vec<_> = reads.try_iter().collect();
    ensure_eq!(
        selectors,
        [
            (String::from("latest"), false),
            (format!("0x{HEAD:x}"), true)
        ],
        "expected one snapshot and one uncached canonical check"
    );
    Ok(out)
}

#[tokio::test]
async fn cli_diff_reuses_latest_header_for_discovery() -> TestResult {
    let out = diff_with_mock_head(None).await?;
    assert_exit(&out, 0, "diff against stable head")?;
    let report = parse_stdout_json(&out)?;
    ensure_eq!(
        report.get("observation_source").and_then(Value::as_str),
        Some("live_rpc")
    );
    // The fixture returns 100_000_000 for both native and wrapped balances.
    for (path, expected) in [
        ("/diffs/0/position_id", "eth_wallet"),
        ("/diffs/0/change", "destroy"),
        ("/diffs/0/observed_amount", "0x5f5e100"),
        ("/diffs/1/position_id", "weth_position_inner_wrapped"),
        ("/diffs/1/change", "increase"),
        ("/diffs/1/observed_amount", "0x5f5e100"),
    ] {
        ensure_eq!(
            report.pointer(path).and_then(Value::as_str),
            Some(expected),
            "{path}"
        );
    }
    ensure_eq!(report.get("diagnostics"), Some(&serde_json::json!([])));
    Ok(())
}

#[tokio::test]
async fn cli_diff_rejects_replaced_head() -> TestResult {
    let out = diff_with_mock_head(Some(B256::repeat_byte(0xab))).await?;
    assert_exit(&out, 5, "diff against replaced head")?;
    ensure!(
        out.stdout.is_empty(),
        "unexpected diff on reorg: {}",
        stdout_str(&out)
    );
    ensure!(
        stderr_str(&out).contains("reorg detected"),
        "{}",
        stderr_str(&out)
    );
    Ok(())
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end analyze CLI test verifying mock loopback RPC reconstruction, canonical pricing mode, and CSV/JSON/summary exports"
)]
async fn cli_analyze_against_mock_loopback_rpc_exports_csv_and_json() -> TestResult {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let data_dir = tmp.path().join("analyze-data");
    let export_dir = tmp.path().join("reconcile-out");
    let data_str = data_dir.to_string_lossy().into_owned();
    let export_str = export_dir.to_string_lossy().into_owned();

    // Strictly synthetic non-held-out test address (`ADR-010`)
    let synthetic_wallet = address!("0x1111111111111111111111111111111111111111");
    let base_ts: u64 = 1_760_000_000;
    let head_block: u64 = 100_000;
    let (port, shutdown) =
        spawn_mock_rpc_server(base_ts, head_block, synthetic_wallet, MockRpcCode::Stub).await?;

    // Block 10_000 -> ts = base_ts + 20_000; Block 99_900 -> ts = base_ts + 199_800 (~2 days)
    let from_ts = base_ts.saturating_add(20_000).to_string();
    let to_ts = base_ts.saturating_add(199_800).to_string();
    let rpc_url = format!("http://127.0.0.1:{port}");
    let wallet_hex = format!("{synthetic_wallet:#x}");
    let workdir = tmp.path().to_path_buf();

    let future_to_ts = base_ts.saturating_add(300_000).to_string();
    let rpc_url_2 = rpc_url.clone();
    let wallet_hex_2 = wallet_hex.clone();
    let from_ts_2 = from_ts.clone();
    let workdir_2 = workdir.clone();

    let out = tokio::task::spawn_blocking(move || {
        run_hpm(
            &[
                "--data-dir",
                &data_str,
                "analyze",
                "--address",
                &wallet_hex,
                "--chain",
                "base",
                "--from",
                &from_ts,
                "--to",
                &to_ts,
                "--interval",
                "daily",
                "--cost-basis",
                "fifo",
                "--rpc-url",
                &rpc_url,
                "--reconcile-export",
                &export_str,
                "--json",
            ],
            &workdir,
        )
    })
    .await
    .map_err(|e| format!("join blocking analyze: {e}"))??;

    // Verify future `--to` fails closed (exit 7) instead of silently clamping to chain head (`M8`)
    let future_out = tokio::task::spawn_blocking(move || {
        run_hpm(
            &[
                "analyze",
                "--address",
                &wallet_hex_2,
                "--chain",
                "base",
                "--from",
                &from_ts_2,
                "--to",
                &future_to_ts,
                "--interval",
                "daily",
                "--rpc-url",
                &rpc_url_2,
            ],
            &workdir_2,
        )
    })
    .await
    .map_err(|e| format!("join blocking future analyze: {e}"))??;
    assert_exit(&future_out, 7, "M8 reject future --to timestamp")?;

    let _ = shutdown.send(());
    assert_exit(&out, 0, "hpm analyze against mock loopback RPC")?;

    let val = parse_stdout_json(&out)?;
    ensure_eq!(val.get("chain").and_then(Value::as_str), Some("base"));
    ensure_eq!(
        val.get("pricing_mode").and_then(Value::as_str),
        Some("canonical_block_aave_v3_oracle")
    );
    let checkpoints = val
        .get("checkpoints_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    ensure!(
        checkpoints >= 2,
        "expected >=2 checkpoints over 2-day window, got {checkpoints}"
    );
    let rpc_res = val
        .get("rpc_timestamp_resolutions")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    ensure!(rpc_res >= 1, "expected RPC binary-search block resolutions");

    // Verify CSV + JSON + summary reconciliation files were created on disk and parse cleanly
    let exports = val
        .get("reconcile_exports")
        .ok_or_else(|| String::from("missing reconcile_exports in analyze JSON"))?;
    let csv_path = exports
        .get("csv_path")
        .and_then(Value::as_str)
        .ok_or_else(|| String::from("missing csv_path"))?;
    let json_path = exports
        .get("json_path")
        .and_then(Value::as_str)
        .ok_or_else(|| String::from("missing json_path"))?;
    let summary_path = exports
        .get("summary_path")
        .and_then(Value::as_str)
        .ok_or_else(|| String::from("missing summary_path"))?;

    let csv_content = fs::read_to_string(csv_path).map_err(|e| format!("read csv: {e}"))?;
    let csv_header = csv_content.lines().next().unwrap_or("");
    ensure!(
        csv_header.ends_with(",lot_accounting_complete,lot_accounting_warnings"),
        "expected lot accounting columns in RFC 4180 CSV header:\n{csv_header}"
    );
    ensure!(
        csv_content.lines().count() >= 2,
        "expected RFC 4180 CSV header + rows:\n{csv_content}"
    );
    let json_content = fs::read_to_string(json_path).map_err(|e| format!("read json: {e}"))?;
    let parsed_export: Value =
        serde_json::from_str(&json_content).map_err(|e| format!("parse json export: {e}"))?;
    ensure!(
        parsed_export.get("lot_ledger").is_some(),
        "expected lot_ledger in reconciliation JSON export"
    );
    let summary_content =
        fs::read_to_string(summary_path).map_err(|e| format!("read summary: {e}"))?;
    let parsed_summary: Value =
        serde_json::from_str(&summary_content).map_err(|e| format!("parse summary json: {e}"))?;
    ensure_eq!(
        parsed_summary.get("pricing_mode").and_then(Value::as_str),
        Some("canonical_block_aave_v3_oracle")
    );

    Ok(())
}

const ANALYZE_FORMATS: [&str; 4] = ["human", "compact", "json", "ndjson"];

// Give each process an empty cache so the RPC/cache counts in its report are comparable.
fn run_mock_analyze(
    workdir: &Path,
    wallet: Address,
    port: u16,
    cache: &str,
    format: &str,
    end: &str,
    extra: &[&str],
) -> TestResult<Output> {
    let address = format!("{wallet:#x}");
    let url = format!("http://127.0.0.1:{port}");
    let mut args = vec![
        "--data-dir",
        cache,
        "--format",
        format,
        "analyze",
        "--address",
        &address,
        "--chain",
        "base",
        "--from",
        "1760020000",
        "--to",
        end,
        "--rpc-url",
        &url,
    ];
    args.extend_from_slice(extra);
    run_hpm(&args, workdir)
}

#[tokio::test]
async fn cli_analyze_summary_matches_full_output_and_preserves_machine_series() -> TestResult {
    let dir = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let wallet = Address::repeat_byte(0x11);
    let (port, shutdown) =
        spawn_mock_rpc_server(1_760_000_000, 100_000, wallet, MockRpcCode::Stub).await?;
    let outputs = tokio::task::spawn_blocking(move || {
        let run = |name: &str, format: &str, extra: &[&str]| -> TestResult<Output> {
            let out =
                run_mock_analyze(dir.path(), wallet, port, name, format, "1760200000", extra)?;
            assert_exit(&out, 0, name)?;
            Ok(out)
        };
        let json = run("json", "json", &[])?;
        let ndjson = run("ndjson", "ndjson", &[])?;
        for format in ANALYZE_FORMATS {
            let forced = run(&format!("forced-{format}"), format, &["--json"])?;
            let expected = if format == "ndjson" { &ndjson } else { &json };
            ensure!(
                forced.stdout == expected.stdout,
                "--format {format} --json changed the machine output"
            );
        }
        Ok::<_, String>((
            run("full", "human", &["--reconcile-export", "history.csv"])?,
            run("human", "human", &[])?,
            run("compact", "compact", &[])?,
            json,
            ndjson,
        ))
    })
    .await
    .map_err(|e| format!("join analyze: {e}"))??;
    let _ = shutdown.send(());
    let (full, human, compact, json, ndjson) = outputs;

    // Only the artifact section should disappear, including when lot warnings are present.
    let full_text = stdout_str(&full);
    let (prefix, artifacts) = full_text
        .split_once("├─ RECONCILIATION ARTIFACTS")
        .ok_or_else(|| String::from("missing full reconciliation section"))?;
    ensure!(
        prefix.contains("INCOMPLETE LOT ACCOUNTING"),
        "fixture must exercise lot warnings"
    );
    let (_, footer) = artifacts
        .rsplit_once('╰')
        .ok_or_else(|| String::from("missing report footer"))?;
    let expected = format!("{prefix}╰{footer}");
    ensure_eq!(stdout_str(&human), expected);
    ensure_eq!(stdout_str(&compact), expected);

    let machine = parse_stdout_json(&json)?;
    ensure_eq!(parse_stdout_json(&ndjson)?, machine);
    ensure!(
        stdout_str(&json).lines().count() > 1,
        "expected pretty JSON"
    );
    ensure_eq!(stdout_str(&ndjson).lines().count(), 1);
    let series = machine
        .pointer("/analytics/series")
        .and_then(Value::as_array)
        .ok_or_else(|| String::from("missing analytics series"))?;
    ensure!(
        series
            .iter()
            .any(|row| row.get("position_id").is_some_and(Value::is_string)),
        "machine output lost position detail"
    );
    Ok(())
}

#[tokio::test]
async fn cli_analyze_priced_summary_matches_reconciliation() -> TestResult {
    let dir = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let wallet = Address::repeat_byte(0x11);
    let (port, shutdown) =
        spawn_mock_rpc_server(1_760_000_000, 100_000, wallet, MockRpcCode::NativeOnly).await?;
    let result = tokio::task::spawn_blocking(move || {
        // Half-day checkpoints insert a real zero between 4 ETH and 3 ETH.
        // Unlike a missing price, zero breaks the return link on recovery.
        for (interval, rows, twr, display, drawdown) in [
            ("daily", 2, Some(-2500), "−2500 bps", 2500),
            ("blocks:21600", 3, None, "n/a", 10_000),
        ] {
            let run = |format: &str, extra: &[&str]| {
                let mut flags = vec!["--base-currency", "ETH", "--interval", interval];
                flags.extend_from_slice(extra);
                let cache = format!("{format}-{rows}");
                run_mock_analyze(
                    dir.path(),
                    wallet,
                    port,
                    &cache,
                    format,
                    "1760106400",
                    &flags,
                )
            };
            let path = format!("history-{rows}.json");
            let human = run("human", &[])?;
            let compact = run("compact", &["--reconcile-export", &path])?;
            let expected = format!(
                "│  Start NAV : {:<28} │ End NAV      : 3.00 ETH\n\
                 │  Net Flow  : {:<28} │ Total PnL    : −1.00 ETH\n\
                 │  Cum. TWR  : {display:<28} │ Cum. MWR     : −2500 bps · Max DD: {drawdown} bps",
                "4.00 ETH", "0.000000 ETH"
            );
            for output in [&human, &compact] {
                assert_exit(output, 0, interval)?;
                let text = stdout_str(output);
                ensure!(
                    text.contains(&expected),
                    "unexpected {interval} summary:\n{text}"
                );
            }
            let raw = fs::read(dir.path().join(path)).map_err(|e| format!("read export: {e}"))?;
            let export: hpm_domain::HistoricalAnalyticsExport =
                serde_json::from_slice(&raw).map_err(|e| format!("parse export: {e}"))?;
            ensure_eq!(export.series.len(), rows);
            if rows == 3 {
                ensure_eq!(
                    export
                        .series
                        .get(1)
                        .and_then(|row| row.onchain_mark_base_raw.as_deref()),
                    Some("0")
                );
            }
            ensure_eq!(
                export.summary.total_pnl_base_raw.as_deref(),
                Some("-1000000000000000000")
            );
            ensure_eq!(export.summary.cumulative_twr_bps, twr);
            ensure_eq!(export.summary.cumulative_mwr_bps, Some(-2500));
            ensure_eq!(export.summary.max_drawdown_bps, drawdown);
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("join analyze: {e}"))?;
    let _ = shutdown.send(());
    result
}

#[tokio::test]
async fn cli_analyze_failures_match_reconciliation() -> TestResult {
    let dir = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let wallet = Address::repeat_byte(0x11);
    let (port, shutdown) =
        spawn_mock_rpc_server(1_760_000_000, 100_000, wallet, MockRpcCode::NativeOnly).await?;
    let result = tokio::task::spawn_blocking(move || {
        let run = |name: &str, format: &str, end: &str, extra: &[&str]| {
            let mut flags = vec!["--base-currency", "ETH"];
            flags.extend_from_slice(extra);
            run_mock_analyze(dir.path(), wallet, port, name, format, end, &flags)
        };

        let full = run(
            "full",
            "human",
            "1760192800",
            &["--reconcile-export", "failed.json"],
        )?;
        assert_exit(&full, 5, "reconciliation overflow")?;
        ensure!(full.stdout.is_empty(), "overflow emitted a partial report");
        let diagnostic = stderr_str(&full);
        ensure!(
            diagnostic.contains("accounting error: kernel math error: arithmetic overflow"),
            "wrong failure: {diagnostic}"
        );
        for format in ANALYZE_FORMATS {
            let output = run(&format!("overflow-{format}"), format, "1760192800", &[])?;
            assert_exit(&output, 5, format)?;
            ensure!(
                output.stdout.is_empty(),
                "{format} overflow emitted a partial report"
            );
            ensure_eq!(
                stderr_str(&output).lines().last(),
                diagnostic.lines().last()
            );
        }
        ensure!(
            !dir.path().join("failed.json").exists(),
            "overflow wrote an export"
        );

        fs::create_dir(dir.path().join("blocked.csv"))
            .map_err(|e| format!("block CSV path: {e}"))?;
        for format in ANALYZE_FORMATS {
            for (mode, flags) in [
                ("plain", &["--reconcile-export", "blocked.csv"][..]),
                (
                    "forced",
                    &["--reconcile-export", "blocked.csv", "--json"][..],
                ),
            ] {
                let name = format!("blocked-{format}-{mode}");
                let blocked = run(&name, format, "1760106400", flags)?;
                assert_exit(&blocked, 7, &name)?;
                ensure!(
                    blocked.stdout.is_empty()
                        && stderr_str(&blocked).contains("write reconcile CSV"),
                    "{name} hid the CSV write failure or printed a success report"
                );
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("join analyze: {e}"))?;
    let _ = shutdown.send(());
    result
}

#[test]
fn cli_analyze_rejects_specific_id_and_oversized_window_in_o1() -> TestResult {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;

    // 1. `--cost-basis specific-id` fails closed immediately (exit 7)
    let spec_id = run_hpm(
        &[
            "analyze",
            "--address",
            "0x1111111111111111111111111111111111111111",
            "--chain",
            "base",
            "--from",
            "2026-11-01",
            "--to",
            "2026-11-02",
            "--cost-basis",
            "specific-id",
        ],
        tmp.path(),
    )?;
    assert_exit(&spec_id, 7, "reject --cost-basis specific-id fail-closed")?;

    // 2. Oversized 6-year window rejected in O(1) BEFORE any RPC call
    let huge_window = run_hpm(
        &[
            "analyze",
            "--address",
            "0x1111111111111111111111111111111111111111",
            "--chain",
            "base",
            "--from",
            "2020-01-01",
            "--to",
            "2026-01-01",
            "--interval",
            "daily",
        ],
        tmp.path(),
    )?;
    ensure!(
        huge_window.status.code() != Some(0),
        "expected oversized 6-year window to fail closed in O(1)"
    );

    Ok(())
}

#[test]
fn cli_serve_busy_address_does_not_announce_or_open_stores() -> TestResult {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .to_string();
    let out = run_hpm(
        &[
            "--data-dir",
            "state",
            "--erpc-url",
            "http://127.0.0.1:4000",
            "serve",
            "--bind",
            &addr,
        ],
        tmp.path(),
    )?;
    assert_exit(&out, 7, "serve on occupied address")?;
    ensure!(
        stderr_str(&out).contains("serve hpm-api HTTP/SSE/WS listener"),
        "unexpected startup error: {}",
        stderr_str(&out)
    );
    ensure!(out.stdout.is_empty(), "server claimed to be listening");
    ensure!(
        !tmp.path().join("state").exists(),
        "failed bind opened durable stores"
    );
    Ok(())
}

#[tokio::test]
async fn cli_serve_wiring_boots_hpm_api_endpoints() -> TestResult {
    let root = workspace_root()?;
    let regs = hpm_cli::workspace::WorkspaceRegistries::load(Some(&root))
        .map_err(|e| format!("load registries: {e}"))?;
    let managed = hpm_cli::rpc_bridge::connect_multi_chain_rpc(
        Some("http://127.0.0.1:8545"),
        Some("http://127.0.0.1:8546"),
        hpm_rpc::DEFAULT_ERPC_BASE_URL,
    )
    .await
    .map_err(|e| format!("connect_multi_chain_rpc: {e}"))?;

    let rt_cfg = RuntimeConfig::strict_defaults(hpm_api::default_base_usdc())
        .map_err(|e| format!("RuntimeConfig: {e}"))?;
    let runtime = HpmRuntime::new(rt_cfg, Arc::clone(&regs.contracts)).with_erpc(managed.client());
    let api_cfg = ApiConfig::default();
    let expected_session_token = String::from(api_cfg.session_token.as_str());
    let state = ApiState::new(api_cfg, runtime, regs.protocols);

    let (addr, shutdown) = hpm_api::spawn_ephemeral_server(state)
        .await
        .map_err(|e| format!("spawn_ephemeral_server: {e}"))?;

    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|e| format!("reqwest client: {e}"))?;

    let health_resp = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .map_err(|e| format!("GET /healthz: {e}"))?;
    ensure_eq!(health_resp.status().as_u16(), 200);

    let proto_resp = client
        .get(format!("http://{addr}/v1/protocols"))
        .send()
        .await
        .map_err(|e| format!("GET /v1/protocols: {e}"))?;
    ensure_eq!(proto_resp.status().as_u16(), 200);
    let proto_json: Value = proto_resp
        .json()
        .await
        .map_err(|e| format!("parse /v1/protocols: {e}"))?;
    let module_count = proto_json
        .get("module_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    ensure!(
        module_count >= 37,
        "expected >=37 ADR-025/v2 protocol modules (35 v1 + >=2 providers), got {module_count}"
    );

    // Verify `X-HPM-Session` enforcement on protected routes (`#428 Major 1` / `#434 §2`)
    let unauth_review = client
        .get(format!("http://{addr}/v1/review/latest"))
        .send()
        .await
        .map_err(|e| format!("GET /v1/review/latest unauth: {e}"))?;
    ensure_eq!(unauth_review.status().as_u16(), 401);

    let auth_review = client
        .get(format!("http://{addr}/v1/review/latest"))
        .header("X-HPM-Session", expected_session_token.as_str())
        .send()
        .await
        .map_err(|e| format!("GET /v1/review/latest auth: {e}"))?;
    ensure_eq!(auth_review.status().as_u16(), 200);

    let _ = shutdown.send(());
    drop(managed);
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end #418 security regression suite covering offline provenance, keystore fail-closed, empty/cross-chain/non-WETH calls, and --backend strictness"
)]
fn cli_audit_418_offline_provenance_keystore_block_calls_and_backend() -> TestResult {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let project_dir = tmp.path().join("audit-ws");
    let data_dir = tmp.path().join("audit-data");
    let project_str = project_dir.to_string_lossy().into_owned();
    let data_str = data_dir.to_string_lossy().into_owned();

    let init_out = run_hpm(
        &[
            "--data-dir",
            &data_str,
            "init",
            &project_str,
            "--chain",
            "base",
            "--json",
        ],
        tmp.path(),
    )?;
    assert_exit(&init_out, 0, "init audit workspace")?;

    let strategy_path = project_dir.join("strategies/main.hcl");
    let strategy_str = strategy_path.to_string_lossy().into_owned();
    let config_str = project_dir.join("hpm.toml").to_string_lossy().into_owned();

    // 1. Blocker 1: `simulate --json` and human output explicitly surface offline witness provenance
    let sim_json = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "simulate",
            &strategy_str,
            "--json",
        ],
        &project_dir,
    )?;
    assert_exit(&sim_json, 0, "simulate --json provenance")?;
    let sim_val = parse_stdout_json(&sim_json)?;
    ensure_eq!(
        sim_val.get("simulation_mode").and_then(Value::as_str),
        Some("offline_witness")
    );
    ensure_eq!(
        sim_val.get("guard_status").and_then(Value::as_str),
        Some("offline_witness_only")
    );
    ensure!(
        sim_val
            .get("guard_address")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with("0x") && s.len() == 42),
        "expected 0x guard_address in simulate JSON: {sim_val}"
    );

    let sim_human = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "simulate",
            &strategy_str,
        ],
        &project_dir,
    )?;
    assert_exit(&sim_human, 0, "simulate human provenance")?;
    let human_txt = stdout_str(&sim_human);
    ensure!(
        human_txt.contains("Mode: offline_witness (live broadcast blocked)"),
        "expected offline_witness banner in human safety screen:\n{human_txt}"
    );
    ensure!(
        human_txt.contains("Guard Status: offline_witness_only"),
        "expected offline_witness_only guard status in human safety screen:\n{human_txt}"
    );

    // 2. Blocker 1: `execute --keystore` MUST fail closed (exit 2, FC-01/FC-10) on offline witness
    //    even when given the matching `--approve-digest`! The provenance gate runs before the
    //    digest check, so this holds even if the clock ticks between `simulate` and `execute`
    //    (see `cli_execute_keystore_offline_witness_refusal_precedes_stale_approval_digest`).
    let dummy_ks = tmp.path().join("dummy-keystore.json");
    fs::write(&dummy_ks, "{}").map_err(|e| format!("write dummy keystore: {e}"))?;
    let dummy_ks_str = dummy_ks.to_string_lossy().into_owned();
    let fresh_sim = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "simulate",
            &strategy_str,
            "--json",
        ],
        &project_dir,
    )?;
    assert_exit(&fresh_sim, 0, "fresh simulate before keystore block test")?;
    let fresh_val = parse_stdout_json(&fresh_sim)?;
    let fresh_digest = fresh_val
        .get("approval_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| String::from("missing approval_digest"))?;
    let exec_ks = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "--non-interactive",
            "execute",
            &strategy_str,
            "--keystore",
            &dummy_ks_str,
            "--approve-digest",
            fresh_digest,
        ],
        &project_dir,
    )?;
    assert_exit(
        &exec_ks,
        2,
        "FC-01/FC-10 block --keystore on offline witness",
    )?;
    let err_txt = stderr_str(&exec_ks);
    ensure!(
        err_txt.contains("FC-01/FC-10")
            && err_txt.contains("offline-witness")
            && !err_txt.contains("INV-CLI-07"),
        "expected FC-01/FC-10 offline-witness rejection on execute --keystore:\n{err_txt}"
    );
    ensure_keystore_refusal_screen(&exec_ks, "execute --keystore on offline witness")?;

    // 3. Major 3: explicit `--backend weiroll` fails with exit 7 instead of silently using Multicall3;
    //    `--backend multicall3` succeeds.
    let bad_backend = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "simulate",
            &strategy_str,
            "--backend",
            "weiroll",
        ],
        &project_dir,
    )?;
    assert_exit(&bad_backend, 7, "reject unsupported --backend weiroll")?;

    let ok_backend = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "simulate",
            &strategy_str,
            "--backend",
            "multicall3",
            "--json",
        ],
        &project_dir,
    )?;
    assert_exit(&ok_backend, 0, "accept explicit --backend multicall3")?;

    let raw_backend = run_hpm(
        &[
            "--config",
            &config_str,
            "--data-dir",
            &data_str,
            "simulate",
            &strategy_str,
            "--backend",
            "raw_calldata",
            "--finalists",
            "5",
            "--json",
        ],
        &project_dir,
    )?;
    assert_exit(&raw_backend, 0, "simulate concrete RawCalldata bundle")?;
    let raw = parse_stdout_json(&raw_backend)?;
    ensure!(
        raw.get("certified").and_then(Value::as_bool) == Some(true)
            && raw.pointer("/report/success").and_then(Value::as_bool) == Some(true),
        "RawCalldata must simulate and certify the typed calls: {raw}"
    );

    // 4. Blocker 2a: position-only HCL strategy with ZERO `call` blocks passes `check` (exit 0)
    //    and FAILS CLOSED on `simulate` (exit 2, INV-CLI-07 — never fabricates WETH9 deposit!).
    let base_hcl = fs::read_to_string(&strategy_path).map_err(|e| format!("read main.hcl: {e}"))?;
    let empty_calls_hcl = base_hcl.replace(
        r#"use "wrap_eth" {
  template = "weth.wrap_and_transfer_base"
  params = {
    amount    = 10000000000000000
    recipient = address("0x1111111111111111111111111111111111111111")
  }
}"#,
        "",
    );
    ensure!(
        empty_calls_hcl != base_hcl,
        "failed stripping wrap_eth block from starter strategy"
    );
    let empty_calls_path = tmp.path().join("position-only.hcl");
    fs::write(&empty_calls_path, &empty_calls_hcl)
        .map_err(|e| format!("write position-only.hcl: {e}"))?;
    let empty_calls_str = empty_calls_path.to_string_lossy().into_owned();

    let empty_check = run_hpm(&["check", &empty_calls_str, "--json"], &project_dir)?;
    assert_exit(&empty_check, 0, "check position-only strategy")?;

    let empty_sim = run_hpm(&["simulate", &empty_calls_str], &project_dir)?;
    assert_exit(
        &empty_sim,
        2,
        "INV-CLI-07 reject zero-call strategy in simulate",
    )?;
    ensure!(
        stderr_str(&empty_sim).contains("INV-CLI-07"),
        "expected INV-CLI-07 error message on empty calls:\n{}",
        stderr_str(&empty_sim)
    );

    // 5. Blocker 2b: mixed mainnet + base `call` blocks FAIL CLOSED in `simulate` (exit 2)
    let mixed_chain_hcl = format!(
        "{base_hcl}\nuse \"wrap_mainnet_cross\" {{\n  template = \"weth.wrap_mainnet\"\n  params = {{\n    amount = 10000000000000000\n  }}\n}}\n"
    );
    let mixed_path = tmp.path().join("mixed-chain.hcl");
    fs::write(&mixed_path, &mixed_chain_hcl).map_err(|e| format!("write mixed-chain.hcl: {e}"))?;
    let mixed_str = mixed_path.to_string_lossy().into_owned();
    let mixed_sim = run_hpm(&["simulate", &mixed_str], &project_dir)?;
    assert_exit(&mixed_sim, 2, "reject cross-chain call mixing in simulate")?;
    ensure!(
        stderr_str(&mixed_sim).contains("cross-chain"),
        "expected cross-chain rejection message:\n{}",
        stderr_str(&mixed_sim)
    );

    // 6. Blocker 2c: non-WETH target simulated offline WITHOUT `--rpc-url` FAILS CLOSED (exit 7)
    //    instead of substituting WETH9 runtime bytecode onto an arbitrary address!
    let non_weth_hcl = format!(
        "{empty_calls_hcl}\nuse \"non_weth_target\" {{\n  template = \"weth.wrap_and_transfer_at\"\n  params = {{\n    chain        = \"base\"\n    weth_address = \"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913\"\n    amount       = 10000000000000000\n    recipient    = address(\"0x1111111111111111111111111111111111111111\")\n  }}\n}}\n"
    );
    let non_weth_path = tmp.path().join("non-weth-offline.hcl");
    fs::write(&non_weth_path, &non_weth_hcl)
        .map_err(|e| format!("write non-weth-offline.hcl: {e}"))?;
    let non_weth_str = non_weth_path.to_string_lossy().into_owned();
    let non_weth_sim = run_hpm(&["simulate", &non_weth_str], &project_dir)?;
    assert_exit(
        &non_weth_sim,
        7,
        "reject non-WETH offline witness substitution",
    )?;
    ensure!(
        stderr_str(&non_weth_sim).contains("pass `--rpc-url <URL>`"),
        "expected explicit --rpc-url guidance for non-WETH offline target:\n{}",
        stderr_str(&non_weth_sim)
    );

    Ok(())
}

/// Regression for the offline `execute --keystore` CI flake: `simulate` and the re-simulation
/// inside `execute` read the wall clock in different seconds, so the offline `approval_digest`
/// differed and the time-dependent `INV-CLI-07` digest check fired before the `FC-01/FC-10`
/// offline-witness refusal. This forces that second boundary deterministically and requires the
/// provenance refusal to win over a stale, a wrong, and a missing digest, while `--unsigned-out`
/// with the same stale digest still fails `INV-CLI-07`.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end gate-order regression: init -> simulate -> forced second boundary -> INV-CLI-07 control -> three FC-01/FC-10 keystore variants"
)]
fn cli_execute_keystore_offline_witness_refusal_precedes_stale_approval_digest() -> TestResult {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let project_dir = tmp.path().join("stale-ws");
    let data_dir = tmp.path().join("stale-data");
    let project_str = project_dir.to_string_lossy().into_owned();
    let data_str = data_dir.to_string_lossy().into_owned();

    let init_out = run_hpm(
        &[
            "--data-dir",
            &data_str,
            "init",
            &project_str,
            "--chain",
            "base",
            "--json",
        ],
        tmp.path(),
    )?;
    assert_exit(&init_out, 0, "init stale-digest workspace")?;
    let strategy_str = project_dir
        .join("strategies/main.hcl")
        .to_string_lossy()
        .into_owned();
    let config_str = project_dir.join("hpm.toml").to_string_lossy().into_owned();
    let base_args = [
        "--config",
        config_str.as_str(),
        "--data-dir",
        data_str.as_str(),
        "--non-interactive",
    ];

    let sim = run_hpm(
        &[
            &base_args[..4],
            &["simulate", strategy_str.as_str(), "--json"],
        ]
        .concat(),
        &project_dir,
    )?;
    assert_exit(&sim, 0, "simulate for stale digest")?;
    let sim_val = parse_stdout_json(&sim)?;
    ensure_eq!(
        sim_val.get("simulation_mode").and_then(Value::as_str),
        Some("offline_witness")
    );
    let stale_digest = sim_val
        .get("approval_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| String::from("missing approval_digest"))?
        .to_owned();
    let stamped_secs = sim_val
        .pointer("/report/block_ref/timestamp")
        .and_then(Value::as_u64)
        .ok_or_else(|| String::from("missing report.block_ref.timestamp"))?;

    // Force the previously racing condition: every `execute` below re-simulates in a later second
    // than the one `simulate` stamped into its header (bounded by a monotonic deadline).
    wait_until_unix_secs_after(stamped_secs)?;

    // Control: the digest really is stale, and `INV-CLI-07` still rejects it for `--unsigned-out`.
    let unsigned_out_path = tmp.path().join("stale-unsigned.json");
    let unsigned_out_str = unsigned_out_path.to_string_lossy().into_owned();
    let stale_unsigned = run_hpm(
        &[
            &base_args[..],
            &[
                "execute",
                strategy_str.as_str(),
                "--unsigned-out",
                unsigned_out_str.as_str(),
                "--approve-digest",
                stale_digest.as_str(),
            ],
        ]
        .concat(),
        &project_dir,
    )?;
    assert_exit(&stale_unsigned, 2, "INV-CLI-07 reject stale digest")?;
    let unsigned_err = stderr_str(&stale_unsigned);
    ensure!(
        unsigned_err.contains("INV-CLI-07") && unsigned_err.contains(DIGEST_MISMATCH),
        "expected INV-CLI-07 stale-digest mismatch on --unsigned-out:\n{unsigned_err}"
    );
    ensure!(
        !unsigned_out_path.exists(),
        "unsigned bundle must not be written for a stale approval_digest"
    );
    ensure!(
        stdout_str(&stale_unsigned).contains("READY — pass `--approve-digest"),
        "the --unsigned-out safety screen keeps its approval instructions:\n{}",
        stdout_str(&stale_unsigned)
    );

    // Subject: `--keystore` on an offline witness is refused for provenance, whatever the digest.
    let dummy_ks = tmp.path().join("dummy-keystore.json");
    fs::write(&dummy_ks, "{}").map_err(|e| format!("write dummy keystore: {e}"))?;
    let dummy_ks_str = dummy_ks.to_string_lossy().into_owned();
    let zero_digest = format!("0x{}", "0".repeat(64));
    for (label, digest) in [
        ("stale", Some(stale_digest.as_str())),
        ("zero", Some(zero_digest.as_str())),
        ("missing", None),
    ] {
        let mut args = [
            &base_args[..],
            &[
                "execute",
                strategy_str.as_str(),
                "--keystore",
                dummy_ks_str.as_str(),
            ],
        ]
        .concat();
        if let Some(d) = digest {
            args.extend(["--approve-digest", d]);
        }
        let out = run_hpm(&args, &project_dir)?;
        assert_exit(&out, 2, &format!("FC-01/FC-10 keystore ({label} digest)"))?;
        let err_txt = stderr_str(&out);
        ensure!(
            err_txt.contains("FC-01/FC-10")
                && err_txt.contains("offline-witness")
                && !err_txt.contains("INV-CLI-07"),
            "expected FC-01/FC-10 offline-witness refusal ahead of INV-CLI-07 for a {label} digest:\n{err_txt}"
        );
        ensure_keystore_refusal_screen(&out, &format!("keystore ({label} digest)"))?;
    }
    Ok(())
}

#[tokio::test]
async fn cli_audit_418_explicit_guard_address_mismatch_fails_closed_against_rpc() -> TestResult {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let project_dir = tmp.path().join("guard-ws");
    let data_dir = tmp.path().join("guard-data");
    let project_str = project_dir.to_string_lossy().into_owned();
    let data_str = data_dir.to_string_lossy().into_owned();

    let synthetic_wallet = address!("0x1111111111111111111111111111111111111111");
    let (port, shutdown) =
        spawn_mock_rpc_server(1_760_000_000, 100_000, synthetic_wallet, MockRpcCode::Stub).await?;
    let rpc_url = format!("http://127.0.0.1:{port}");
    let workdir = tmp.path().to_path_buf();

    let out = tokio::task::spawn_blocking(move || -> TestResult<Output> {
        let init_out = run_hpm(
            &[
                "--data-dir",
                &data_str,
                "init",
                &project_str,
                "--chain",
                "base",
                "--json",
            ],
            &workdir,
        )?;
        assert_exit(&init_out, 0, "init guard test workspace")?;
        let strategy_str = project_dir
            .join("strategies/main.hcl")
            .to_string_lossy()
            .into_owned();
        let config_str = project_dir.join("hpm.toml").to_string_lossy().into_owned();
        run_hpm(
            &[
                "--config",
                &config_str,
                "--data-dir",
                &data_str,
                "simulate",
                &strategy_str,
                "--rpc-url",
                &rpc_url,
                "--guard-address",
                "0x0000000000000000000000000000000000009001",
            ],
            &project_dir,
        )
    })
    .await
    .map_err(|e| format!("join guard test: {e}"))??;

    let _ = shutdown.send(());
    assert_exit(
        &out,
        2,
        "FC-10 reject explicit --guard-address with non-canonical onchain bytecode",
    )?;
    ensure!(
        stderr_str(&out).contains("CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH"),
        "expected canonical guard codehash mismatch error:\n{}",
        stderr_str(&out)
    );
    Ok(())
}

fn json_output_u128(doc: &Value, name: &str) -> TestResult<u128> {
    let val = doc
        .pointer(&format!("/outputs/{name}/value"))
        .ok_or_else(|| format!("missing /outputs/{name}/value in JSON:\n{doc}"))?;
    match val {
        Value::String(s) => s
            .parse::<u128>()
            .map_err(|e| format!("invalid u128 string '{s}' for output '{name}': {e}")),
        Value::Number(n) => n
            .as_u64()
            .map(u128::from)
            .ok_or_else(|| format!("non-unsigned number '{n}' for output '{name}'")),
        other => Err(format!(
            "output '{name}' expected integer/string, found {other}"
        )),
    }
}

fn run_example_json(
    subcmd: &str,
    data_str: &str,
    file_str: &str,
    vars: &[&str],
    root: &Path,
) -> TestResult<Value> {
    let mut args = vec!["--data-dir", data_str, subcmd];
    if subcmd == "check" {
        args.push("--strict");
    }
    args.push("--json");
    args.push(file_str);
    for v in vars {
        args.push("--var");
        args.push(v);
    }
    let out = run_hpm(&args, root)?;
    assert_exit(&out, 0, &format!("{subcmd} {file_str} {vars:?}"))?;
    parse_stdout_json(&out)
}

fn json_output_qty_raw(doc: &Value, name: &str) -> TestResult<u128> {
    let raw = doc
        .pointer(&format!("/outputs/{name}/value/raw"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing /outputs/{name}/value/raw in JSON:\n{doc}"))?;
    raw.parse::<u128>()
        .map_err(|e| format!("invalid raw u128 '{raw}' for output '{name}': {e}"))
}

fn json_output_bool(doc: &Value, name: &str) -> TestResult<bool> {
    doc.pointer(&format!("/outputs/{name}/value"))
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("missing bool /outputs/{name}/value in JSON:\n{doc}"))
}

const MAX_CLI_TEST_WORKERS: usize = 12;

fn run_parallel_cli_tasks<T, F>(tmp_root: &Path, tasks: &[T], run_one: F) -> TestResult
where
    T: Sync,
    F: Fn(&str, &T) -> TestResult + Sync,
{
    use std::num::NonZeroUsize;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let worker_count = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_CLI_TEST_WORKERS)
        .min(tasks.len().max(1));
    let next_idx = AtomicUsize::new(0);
    let run_ref = &run_one;
    let results: Vec<TestResult> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for worker_id in 0..worker_count {
            let next = &next_idx;
            let data_dir = tmp_root.join(format!("data-{worker_id}"));
            handles.push(scope.spawn(move || -> TestResult {
                let data_str = data_dir.to_string_lossy().into_owned();
                loop {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some(task) = tasks.get(idx) else {
                        break;
                    };
                    run_ref(&data_str, task)?;
                }
                Ok(())
            }));
        }
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err("parallel CLI test worker panicked".to_owned()))
            })
            .collect()
    });
    for res in results {
        res?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ExampleCliTask {
    CheckJson,
    CheckHuman,
    PlanJson,
    PlanHuman,
}

fn run_example_cli_task(
    root: &Path,
    data_str: &str,
    file_str: &str,
    kind: ExampleCliTask,
) -> TestResult {
    match kind {
        ExampleCliTask::CheckJson => {
            // 1. `hpm check --strict --json`
            let check_json_out = run_hpm(
                &[
                    "--data-dir",
                    data_str,
                    "check",
                    "--strict",
                    "--json",
                    file_str,
                ],
                root,
            )?;
            assert_exit(
                &check_json_out,
                0,
                &format!("check --strict --json {file_str}"),
            )?;
            let check_doc = parse_stdout_json(&check_json_out)?;
            ensure_eq!(check_doc.get("ok").and_then(Value::as_bool), Some(true));
            ensure_eq!(
                check_doc.get("error_count").and_then(Value::as_u64),
                Some(0)
            );
            ensure_eq!(
                check_doc.get("warning_count").and_then(Value::as_u64),
                Some(0)
            );
            let outputs_obj = check_doc
                .get("outputs")
                .and_then(Value::as_object)
                .ok_or_else(|| format!("missing outputs object for {file_str}"))?;
            ensure!(
                !outputs_obj.is_empty(),
                "expected non-empty evaluated outputs for {file_str}"
            );
        }
        ExampleCliTask::CheckHuman => {
            // 2. `hpm check --strict` (human output renders evaluated outputs table)
            let check_human_out = run_hpm(
                &["--data-dir", data_str, "check", "--strict", file_str],
                root,
            )?;
            assert_exit(&check_human_out, 0, &format!("check --strict {file_str}"))?;
            ensure!(
                stdout_str(&check_human_out).contains("EVALUATED OUTPUTS"),
                "expected EVALUATED OUTPUTS section in human check output for {file_str}"
            );
        }
        ExampleCliTask::PlanJson => {
            // 3. `hpm plan --json`
            let plan_json_out =
                run_hpm(&["--data-dir", data_str, "plan", "--json", file_str], root)?;
            assert_exit(&plan_json_out, 0, &format!("plan --json {file_str}"))?;
            let plan_doc = parse_stdout_json(&plan_json_out)?;
            ensure!(
                plan_doc.pointer("/plan/plan_id").is_some(),
                "missing /plan/plan_id for {file_str}"
            );
            let plan_outputs = plan_doc
                .get("outputs")
                .and_then(Value::as_object)
                .ok_or_else(|| format!("missing plan outputs object for {file_str}"))?;
            ensure!(
                !plan_outputs.is_empty(),
                "expected non-empty evaluated outputs in plan --json for {file_str}"
            );
        }
        ExampleCliTask::PlanHuman => {
            // 4. `hpm plan` (human DAG + evaluated outputs)
            let plan_human_out = run_hpm(&["--data-dir", data_str, "plan", file_str], root)?;
            assert_exit(&plan_human_out, 0, &format!("plan {file_str}"))?;
            let plan_stdout = stdout_str(&plan_human_out);
            ensure!(
                plan_stdout.contains("HPM FLOW EXECUTION DAG")
                    && plan_stdout.contains("EVALUATED OUTPUTS"),
                "expected DAG + EVALUATED OUTPUTS in human plan output for {file_str}"
            );
        }
    }
    Ok(())
}

// Write only the published archive. Opening IndexerStore would also create the
// two redb files, which makes an unnecessary open observable without timing it.
fn write_plan_snapshot(data_dir: &Path, pools: u32) -> TestResult {
    use hpm_domain::BlockRef;
    use hpm_pool_state::{
        CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag, PoolLocator,
        PoolSnapshot, PoolSnapshotHeader, TokenFlags, TokenId, TokenMeta,
    };

    let tokens = [0x11, 0x22]
        .map(|byte| TokenMeta {
            address: Address::repeat_byte(byte).into(),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        })
        .to_vec();
    let pairs =
        vec![&[TokenId(0), TokenId(1)][..]; usize::try_from(pools).map_err(|e| e.to_string())?];
    let locators = (0..pools)
        .map(|row_index| PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: PoolFlags::new(PoolFlags::ACTIVE),
            row_index,
        })
        .collect();
    let csr = PoolGraphCsr::build(2, &pairs, locators).map_err(|e| e.to_string())?;
    let bitmaps = PoolBitmaps::from_csr(&csr);
    let header = PoolSnapshotHeader::from_block_ref(BlockRef {
        chain: Chain::Base,
        number: 50_000_000,
        hash: B256::repeat_byte(0xAA),
        parent_hash: B256::repeat_byte(0x99),
        state_root: B256::repeat_byte(0x88),
        timestamp: 1_795_000_000,
    });
    let mut snapshot = PoolSnapshot::new(header, tokens, csr, bitmaps);
    for id in 0..pools {
        let address = Address::from_word(B256::from(U256::from(id) + U256::from(1000)));
        snapshot.uni_v2.pool_ids.push(PoolId(id));
        snapshot.uni_v2.addresses.push(address.into());
        snapshot.uni_v2.reserve0.push(1_000_000);
        snapshot.uni_v2.reserve1.push(2_000_000);
        snapshot.uni_v2.fee_bps.push(30);
        snapshot.uni_v2.gas_overhead.push(95_000);
    }
    snapshot.validate_invariants().map_err(|e| e.to_string())?;
    let dir = data_dir.join("indexer/snapshots");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    snapshot
        .write_rkyv_file(&dir.join("latest-chain-8453.rkyv"))
        .map_err(|e| e.to_string())
}

const WRAP_EXAMPLE: &str = "examples/04-weth-wrap-minimal.hcl";

// A malformed eRPC URL stops routed plans before network access. Unlike
// --rpc-url, it cannot itself trigger live validation of a compiled swap.
fn offline_plan(data: &Path, file: &str, flags: &[&str]) -> TestResult<Output> {
    let dir = data.to_string_lossy();
    let mut args = vec![
        "--data-dir",
        &dir,
        "--erpc-url=invalid",
        "plan",
        "--json",
        file,
    ];
    args.extend_from_slice(flags);
    run_hpm(&args, &workspace_root()?)
}

fn assert_plan_error(output: &Output, code: i32, expected: &str) -> TestResult {
    assert_exit(output, code, expected)?;
    let stderr = stderr_str(output);
    ensure!(
        stderr.contains(expected),
        "expected {expected:?} in {stderr:?}"
    );
    Ok(())
}

#[test]
fn cli_plan_without_swaps_leaves_small_and_large_stores_unopened() -> TestResult {
    let tmp = TempDir::new().map_err(|e| e.to_string())?;
    let plan = || offline_plan(tmp.path(), WRAP_EXAMPLE, &[]);
    let empty = plan()?;
    assert_exit(&empty, 0, "wrap with no index")?;
    for pools in [1, 100_000] {
        write_plan_snapshot(tmp.path(), pools)?;
        let indexed = plan()?;
        assert_exit(&indexed, 0, "wrap with local snapshot")?;
        ensure!(
            indexed.stdout == empty.stdout,
            "plan changed with {pools} pools"
        );
    }
    // The source contains swaps, but manual mode compiles them out.
    let gated = offline_plan(
        tmp.path(),
        "examples/02-aerodrome-cl-autocompound.hcl",
        &["--var", "trigger_mode=manual", "--rpc-url", "invalid"],
    )?;
    assert_exit(&gated, 0, "gated swaps")?;
    for file in ["index.redb", "history_cache.redb"] {
        ensure!(
            !tmp.path().join("indexer").join(file).exists(),
            "unexpected {file}"
        );
    }
    Ok(())
}

#[test]
fn cli_plan_opens_snapshots_for_compiled_and_explicit_swaps() -> TestResult {
    let tmp = TempDir::new().map_err(|e| e.to_string())?;
    let explicit = |token| {
        offline_plan(
            tmp.path(),
            WRAP_EXAMPLE,
            &[
                "--swap-in",
                token,
                "--swap-out",
                "0x2222222222222222222222222222222222222222",
                "--swap-amount",
                "1",
            ],
        )
    };
    // Missing snapshots still take precedence over invalid swap arguments.
    assert_plan_error(&explicit("bad")?, 7, "no active PoolSnapshot")?;
    write_plan_snapshot(tmp.path(), 1)?;
    assert_plan_error(&explicit("bad")?, 7, "invalid --swap-in address")?;
    let routed = explicit("0x1111111111111111111111111111111111111111")?;
    assert_plan_error(&routed, 5, "invalid RPC URL syntax")?;
    let compiled = offline_plan(tmp.path(), "examples/03-base-stablecoin-portfolio.hcl", &[])?;
    assert_plan_error(&compiled, 5, "invalid RPC URL syntax")
}

#[test]
fn cli_plan_preserves_store_lookup_for_partial_swap_flags_and_comparison() -> TestResult {
    for flags in [
        &["--swap-in", "bad"][..],
        &["--swap-out", "bad"],
        &["--swap-amount", "bad"],
        &["--compare-1inch"],
    ] {
        let tmp = TempDir::new().map_err(|e| e.to_string())?;
        let indexer = tmp.path().join("indexer");
        fs::create_dir_all(indexer.join("snapshots")).map_err(|e| e.to_string())?;
        let output = offline_plan(tmp.path(), WRAP_EXAMPLE, flags)?;
        if flags.contains(&"--compare-1inch") {
            assert_plan_error(&output, 7, "--compare-1inch requires --swap-in")?;
        } else {
            assert_exit(&output, 0, "partial route flags")?;
        }
        ensure!(
            indexer.join("index.redb").is_file(),
            "store skipped for {flags:?}"
        );
    }
    Ok(())
}

#[test]
fn cli_examples_suite_check_strict_and_plan_all_pass() -> TestResult {
    let root = workspace_root()?;
    let examples_dir = root.join("examples");
    let mut hcl_files: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(&examples_dir).map_err(|e| format!("read examples/: {e}"))? {
        let path = entry.map_err(|e| format!("read dir entry: {e}"))?.path();
        if path.extension().and_then(|s| s.to_str()) == Some("hcl") {
            hcl_files.push(path);
        }
    }
    hcl_files.sort();
    ensure!(
        hcl_files.len() >= 3,
        "expected at least 3 example .hcl strategies in examples/, found {}",
        hcl_files.len()
    );

    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let mut tasks: Vec<(String, ExampleCliTask)> = Vec::with_capacity(hcl_files.len() * 4);
    for file in &hcl_files {
        let file_str = file.to_string_lossy().into_owned();
        for kind in [
            ExampleCliTask::CheckJson,
            ExampleCliTask::CheckHuman,
            ExampleCliTask::PlanJson,
            ExampleCliTask::PlanHuman,
        ] {
            tasks.push((file_str.clone(), kind));
        }
    }

    run_parallel_cli_tasks(tmp.path(), &tasks, |data_str, (file_str, kind)| {
        run_example_cli_task(&root, data_str, file_str, *kind)
    })
}

#[test]
fn cli_example_02_aerodrome_autocompound_reassesses_gas_swap_and_trigger_modes() -> TestResult {
    let root = workspace_root()?;
    let ex2_str = root
        .join("examples/02-aerodrome-cl-autocompound.hcl")
        .to_string_lossy()
        .into_owned();
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let data_str = tmp.path().join("data").to_string_lossy().into_owned();

    // Baseline: gas = $0.15, swap_fee = 10 bps, trigger_mode = threshold_optimal
    let base_doc = run_example_json("check", &data_str, &ex2_str, &[], &root)?;
    let base_n = json_output_u128(&base_doc, "optimal_compounds_per_year")?;
    let base_apy = json_output_u128(&base_doc, "optimal_net_apy_bps")?;
    let base_min_reward = json_output_qty_raw(&base_doc, "min_harvest_reward")?;
    ensure!(base_n > 1, "expected optimal cadence > 1, got {base_n}");
    ensure!(
        json_output_bool(&base_doc, "should_harvest_now")?,
        "expected default 120 USDC accrued reward to trigger harvest"
    );

    // Higher gas ($0.45): optimal frequency strictly decreases and breakeven threshold rises
    let high_gas_doc =
        run_example_json("check", &data_str, &ex2_str, &["gas_cost_usdc=0.45"], &root)?;
    let high_gas_n = json_output_u128(&high_gas_doc, "optimal_compounds_per_year")?;
    let high_gas_apy = json_output_u128(&high_gas_doc, "optimal_net_apy_bps")?;
    let high_gas_min_reward = json_output_qty_raw(&high_gas_doc, "min_harvest_reward")?;
    ensure!(
        high_gas_n < base_n,
        "higher gas must strictly reduce optimal_compounds_per_year ({high_gas_n} vs {base_n})"
    );
    ensure!(
        high_gas_min_reward > base_min_reward,
        "higher gas must raise min_harvest_reward ({high_gas_min_reward} vs {base_min_reward})"
    );
    ensure!(
        high_gas_apy < base_apy,
        "higher gas must lower optimal_net_apy_bps ({high_gas_apy} vs {base_apy})"
    );

    // Higher swap fee (80 bps): optimal net APY strictly decreases
    let high_swap_doc =
        run_example_json("check", &data_str, &ex2_str, &["swap_fee_bps=80"], &root)?;
    let high_swap_apy = json_output_u128(&high_swap_doc, "optimal_net_apy_bps")?;
    ensure!(
        high_swap_apy < base_apy,
        "higher swap fee must strictly reduce optimal_net_apy_bps ({high_swap_apy} vs {base_apy})"
    );

    // Piggyback (`on_execution`): uses marginal_gas_usdc ($0.04) -> lower threshold & higher cadence
    let piggy_doc = run_example_json(
        "check",
        &data_str,
        &ex2_str,
        &["trigger_mode=on_execution", "marginal_gas_usdc=0.04"],
        &root,
    )?;
    ensure_eq!(
        json_output_qty_raw(&piggy_doc, "effective_gas_usdc")?,
        40_000,
        "on_execution must use marginal_gas_usdc = 0.04 USDC (40_000 raw units)"
    );
    let piggy_min_reward = json_output_qty_raw(&piggy_doc, "min_harvest_reward")?;
    let piggy_n = json_output_u128(&piggy_doc, "optimal_compounds_per_year")?;
    ensure!(
        piggy_min_reward < base_min_reward,
        "on_execution marginal gas must lower min_harvest_reward ({piggy_min_reward} vs {base_min_reward})"
    );
    ensure!(
        piggy_n > base_n,
        "on_execution marginal gas must raise optimal_compounds_per_year ({piggy_n} vs {base_n})"
    );

    // Manual mode (`trigger_mode=manual`): suppresses gated harvest actions via `when`
    let manual_doc =
        run_example_json("plan", &data_str, &ex2_str, &["trigger_mode=manual"], &root)?;
    ensure!(
        !json_output_bool(&manual_doc, "should_harvest_now")?,
        "manual trigger_mode must set should_harvest_now = false"
    );
    let manual_nodes = manual_doc
        .pointer("/plan/dag/nodes")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    ensure_eq!(
        manual_nodes,
        0,
        "manual mode must omit all gated harvest/swap/compound action nodes"
    );

    Ok(())
}

#[test]
fn cli_example_03_base_stablecoin_portfolio_preserves_exact_10_50_20_20_conservation() -> TestResult
{
    let root = workspace_root()?;
    let ex3 = root.join("examples/03-base-stablecoin-portfolio.hcl");
    let ex3_str = ex3.to_string_lossy().into_owned();
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let data_str = tmp.path().join("data").to_string_lossy().into_owned();

    // Test both round and prime/indivisible USDC amounts to prove ZERO dust loss!
    let capital_cases: &[(&str, u128)] = &[
        ("100000", 100_000_000_000),
        ("10000.03", 10_000_030_000),
        ("33333.33", 33_333_330_000),
        ("99999.999999", 99_999_999_999),
        ("12345.678901", 12_345_678_901),
    ];

    for &(input_str, expected_total) in capital_cases {
        let binding = format!("total_capital_usdc={input_str}");
        let out = run_hpm(
            &[
                "--data-dir",
                &data_str,
                "check",
                "--strict",
                "--json",
                &ex3_str,
                "--var",
                &binding,
            ],
            &root,
        )?;
        assert_exit(
            &out,
            0,
            &format!("example 03 conservation check ({input_str})"),
        )?;
        let doc = parse_stdout_json(&out)?;
        let total = json_output_qty_raw(&doc, "total_capital_usdc")?;
        let aero = json_output_qty_raw(&doc, "aero_cl_alloc_usdc")?;
        let morpho = json_output_qty_raw(&doc, "morpho_alloc_usdc")?;
        let moonwell = json_output_qty_raw(&doc, "moonwell_alloc_usdc")?;
        let aave = json_output_qty_raw(&doc, "aave_alloc_usdc")?;
        let sum = json_output_qty_raw(&doc, "allocation_sum_usdc")?;

        ensure_eq!(total, expected_total, "total_capital_usdc raw mismatch");
        ensure_eq!(aero, expected_total * 1_000 / 10_000, "10% aero mismatch");
        ensure_eq!(
            morpho,
            expected_total * 5_000 / 10_000,
            "50% morpho mismatch"
        );
        ensure_eq!(
            moonwell,
            expected_total * 2_000 / 10_000,
            "20% moonwell mismatch"
        );
        let base_aave = expected_total * 2_000 / 10_000;
        ensure!(
            aave >= base_aave && aave <= base_aave + 3,
            "aave sleeve must be 20% + 0..=3 wei remainder: got {aave} vs base {base_aave}"
        );
        ensure_eq!(
            aero + morpho + moonwell + aave,
            expected_total,
            "exact 10% + 50% + 20% + 20% integer conservation violated for {input_str}"
        );
        ensure_eq!(sum, expected_total, "allocation_sum_usdc mismatch");
    }

    Ok(())
}

fn json_sweep_alloc_raw(doc: &Value, leg: &str) -> TestResult<u128> {
    doc.pointer(&format!("/outputs/sweep_allocations/value/{leg}/raw"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u128>().ok())
        .ok_or_else(|| format!("missing sweep allocation raw u128 for leg '{leg}'"))
}

#[test]
fn cli_example_03_compound_sweep_underweight_rebalance_and_sub_dust_deferral() -> TestResult {
    let root = workspace_root()?;
    let ex3_str = root
        .join("examples/03-base-stablecoin-portfolio.hcl")
        .to_string_lossy()
        .into_owned();
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let data_str = tmp.path().join("data").to_string_lossy().into_owned();

    // 1. Default $180 harvest under `underweight_rebalance`: routes into top underweight leg
    //    (morpho_vault), skips 3 sleeves, and strictly reduces portfolio drift with zero sells!
    let default_doc = run_example_json("check", &data_str, &ex3_str, &[], &root)?;
    ensure!(
        json_output_bool(&default_doc, "sweep_execute")?,
        "expected 180 USDC sweep to execute (>= 60 USDC min leg)"
    );
    ensure_eq!(
        json_output_qty_raw(&default_doc, "sweep_min_economic_leg")?,
        60_000_000_u128
    );
    ensure_eq!(json_output_u128(&default_doc, "sweep_selected_count")?, 1);
    ensure_eq!(
        json_output_u128(&default_doc, "sweep_skipped_dust_count")?,
        3
    );
    ensure_eq!(
        json_output_qty_raw(&default_doc, "sweep_total_allocated")?,
        180_000_000_u128
    );
    ensure_eq!(
        json_output_qty_raw(&default_doc, "sweep_unallocated_dust")?,
        0_u128
    );
    ensure!(
        json_output_u128(&default_doc, "sweep_drift_after_bps")?
            < json_output_u128(&default_doc, "sweep_drift_before_bps")?,
        "underweight_rebalance must strictly reduce drift"
    );
    ensure_eq!(
        json_sweep_alloc_raw(&default_doc, "morpho_vault")?,
        180_000_000_u128
    );

    // 2. Larger $3,500 harvest: tops up morpho_vault AND spills into underweight aave_v3_usdc
    let multi_doc = run_example_json(
        "check",
        &data_str,
        &ex3_str,
        &["reward_pool_usdc=3500"],
        &root,
    )?;
    ensure_eq!(json_output_u128(&multi_doc, "sweep_selected_count")?, 2);
    ensure_eq!(json_output_u128(&multi_doc, "sweep_skipped_dust_count")?, 2);
    ensure!(
        json_output_u128(&multi_doc, "sweep_drift_after_bps")?
            < json_output_u128(&multi_doc, "sweep_drift_before_bps")?,
        "2-leg underweight_rebalance must strictly reduce drift"
    );
    let morpho_alloc = json_sweep_alloc_raw(&multi_doc, "morpho_vault")?;
    let aave_alloc = json_sweep_alloc_raw(&multi_doc, "aave_v3_usdc")?;
    ensure!(
        morpho_alloc > 0 && aave_alloc > 0,
        "expected positive allocations to both underweight vaults ({morpho_alloc}, {aave_alloc})"
    );
    ensure_eq!(morpho_alloc + aave_alloc, 3_500_000_000_u128);

    // 3. Sub-dust $25 harvest (< $60 min leg): defers AND omits all gated sweep/harvest DAG nodes
    let dust_doc = run_example_json("plan", &data_str, &ex3_str, &["reward_pool_usdc=25"], &root)?;
    ensure!(
        !json_output_bool(&dust_doc, "sweep_execute")?,
        "sub-dust 25 USDC pool must set sweep_execute = false"
    );
    ensure_eq!(json_output_u128(&dust_doc, "sweep_selected_count")?, 0);
    ensure_eq!(json_output_u128(&dust_doc, "sweep_skipped_dust_count")?, 4);
    ensure_eq!(
        json_output_qty_raw(&dust_doc, "sweep_unallocated_dust")?,
        25_000_000_u128
    );
    let dust_dag_json = serde_json::to_string(&dust_doc.pointer("/plan/dag"))
        .map_err(|e| format!("serialize dag: {e}"))?;
    ensure!(
        !dust_dag_json.contains("sweep_into_") && !dust_dag_json.contains("harvest_aero_rewards"),
        "sub-dust sweep must omit all gated sweep/harvest nodes from Flow DAG"
    );

    // 4. `highest_apy` mode routes $500 harvest into highest-yielding eligible sleeve (`aerodrome_cl`)
    let apy_doc = run_example_json(
        "check",
        &data_str,
        &ex3_str,
        &["compound_mode=highest_apy", "reward_pool_usdc=500"],
        &root,
    )?;
    ensure!(
        json_output_bool(&apy_doc, "sweep_execute")?,
        "expected highest_apy sweep to execute"
    );
    ensure_eq!(
        json_sweep_alloc_raw(&apy_doc, "aerodrome_cl")?,
        500_000_000_u128
    );

    Ok(())
}

fn find_sim_token_delta<'a>(
    sim_doc: &'a Value,
    account_lower: &str,
    asset_lower: &str,
) -> TestResult<&'a str> {
    let deltas = sim_doc
        .pointer("/report/token_deltas")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            format!("missing /report/token_deltas array in simulate JSON:\n{sim_doc}")
        })?;
    for entry in deltas {
        let acct = entry.get("account").and_then(Value::as_str).unwrap_or("");
        let asset = entry.get("asset").and_then(Value::as_str).unwrap_or("");
        if acct.eq_ignore_ascii_case(account_lower) && asset.eq_ignore_ascii_case(asset_lower) {
            return entry
                .get("delta_raw_signed")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing delta_raw_signed on token delta entry:\n{entry}"));
        }
    }
    Err(format!(
        "token delta not found for account={account_lower} asset={asset_lower} in:\n{sim_doc}"
    ))
}

fn json_output_str<'a>(doc: &'a Value, name: &str) -> TestResult<&'a str> {
    doc.pointer(&format!("/outputs/{name}/value"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string /outputs/{name}/value in JSON:\n{doc}"))
}

fn write_example_06_with_owner(
    src: &str,
    dir: &Path,
    filename: &str,
    new_owner: &str,
) -> TestResult<String> {
    let needle = "owner           = \"0x1111111111111111111111111111111111111111\"";
    ensure!(
        src.contains(needle),
        "expected default workspace.owner declaration in example 06"
    );
    let patched = src.replacen(needle, &format!("owner           = \"{new_owner}\""), 1);
    let out_path = dir.join(filename);
    fs::write(&out_path, patched).map_err(|e| format!("write {}: {e}", out_path.display()))?;
    Ok(out_path.to_string_lossy().into_owned())
}

fn assert_example_06_revm_certified(
    data_str: &str,
    ex6_str: &str,
    root: &Path,
    expected_owner: &str,
) -> TestResult {
    let check_doc = run_example_json("check", data_str, ex6_str, &[], root)?;
    ensure_eq!(
        check_doc
            .get("contract_calls_count")
            .and_then(Value::as_u64),
        Some(2),
        "example 06 ({expected_owner}) must emit 2 concrete WETH9 calls"
    );
    ensure!(
        json_output_bool(&check_doc, "recipient_non_sink")?,
        "recipient_non_sink for {expected_owner}"
    );
    ensure!(
        json_output_bool(&check_doc, "recipient_valid")?,
        "recipient_valid for {expected_owner}"
    );
    ensure!(
        json_output_bool(&check_doc, "reserve_valid")?,
        "reserve_valid for {expected_owner}"
    );
    ensure!(
        json_output_bool(&check_doc, "should_wrap")?,
        "should_wrap for {expected_owner}"
    );
    ensure!(
        json_output_str(&check_doc, "recipient")?.eq_ignore_ascii_case(expected_owner),
        "recipient output must resolve to workspace.owner {expected_owner}"
    );
    ensure_eq!(
        json_output_qty_raw(&check_doc, "wrap_eth")?,
        490_000_000_000_000_000_u128
    );

    let sim_out = run_hpm(
        &["--data-dir", data_str, "simulate", "--json", ex6_str],
        root,
    )?;
    assert_exit(
        &sim_out,
        0,
        &format!("example 06 ({expected_owner}) simulate --json"),
    )?;
    let sim_doc = parse_stdout_json(&sim_out)?;
    ensure_eq!(
        sim_doc.get("certified").and_then(Value::as_bool),
        Some(true),
        "example 06 ({expected_owner}) must certify"
    );
    ensure_eq!(
        sim_doc.pointer("/report/success").and_then(Value::as_bool),
        Some(true),
        "example 06 ({expected_owner}) REVM execution must succeed"
    );
    let risk_alerts_len = sim_doc
        .pointer("/report/risk_alerts")
        .and_then(Value::as_array)
        .map_or(usize::MAX, Vec::len);
    ensure_eq!(
        risk_alerts_len,
        0_usize,
        "example 06 ({expected_owner}) must emit zero risk alerts"
    );
    let approval_deltas_len = sim_doc
        .pointer("/report/approval_deltas")
        .and_then(Value::as_array)
        .map_or(usize::MAX, Vec::len);
    ensure_eq!(
        approval_deltas_len,
        0_usize,
        "example 06 ({expected_owner}) must emit zero approval deltas"
    );
    let weth_base_asset = "8453:0x4200000000000000000000000000000000000006";
    ensure_eq!(
        find_sim_token_delta(&sim_doc, expected_owner, weth_base_asset)?,
        "490000000000000000",
        "owner {expected_owner} must receive exact +0.49 WETH"
    );
    ensure_eq!(
        find_sim_token_delta(
            &sim_doc,
            "0xca11bde05977b3631167028862be2a173976ca11",
            weth_base_asset,
        )?,
        "0",
        "Multicall3 must retain 0 stranded WETH"
    );
    Ok(())
}

fn assert_example_06_gated_off(
    data_str: &str,
    ex6_str: &str,
    root: &Path,
    label: &str,
    vars: &[&str],
    guard_flags: &[&str],
) -> TestResult {
    let check_doc = run_example_json("check", data_str, ex6_str, vars, root)?;
    ensure_eq!(
        check_doc
            .get("contract_calls_count")
            .and_then(Value::as_u64),
        Some(0),
        "{label}: gated-off check must emit 0 concrete contract calls"
    );
    for guard_flag in guard_flags {
        ensure!(
            !json_output_bool(&check_doc, guard_flag)?,
            "{label}: expected {guard_flag} = false"
        );
    }
    ensure!(
        !json_output_bool(&check_doc, "should_wrap")?,
        "{label}: expected should_wrap = false"
    );
    ensure_eq!(
        json_output_qty_raw(&check_doc, "wrap_eth")?,
        0_u128,
        "{label}: expected wrap_eth = 0"
    );
    ensure_eq!(
        json_output_qty_raw(&check_doc, "retained_gas_eth")?,
        500_000_000_000_000_000_u128,
        "{label}: expected 100% ETH retained when wrap is disabled"
    );

    let plan_doc = run_example_json("plan", data_str, ex6_str, vars, root)?;
    ensure!(
        !json_output_bool(&plan_doc, "should_wrap")?,
        "{label}: plan must keep should_wrap = false"
    );
    let node_count = plan_doc
        .pointer("/plan/dag/nodes")
        .and_then(Value::as_array)
        .map_or(usize::MAX, Vec::len);
    ensure_eq!(
        node_count,
        0_usize,
        "{label}: gated-off plan must contain 0 DAG nodes"
    );

    let mut sim_args = vec!["--data-dir", data_str, "simulate", "--json", ex6_str];
    for binding in vars {
        sim_args.push("--var");
        sim_args.push(binding);
    }
    let sim_out = run_hpm(&sim_args, root)?;
    ensure!(
        !sim_out.status.success(),
        "{label}: hpm simulate must refuse to certify (non-zero exit), got 0\nstdout:\n{}",
        stdout_str(&sim_out)
    );
    assert_exit(&sim_out, 2, &format!("{label}: simulate refusal exit 2"))?;
    Ok(())
}

fn assert_example_06_bad_eip55_rejected(
    data_str: &str,
    ex6_str: &str,
    root: &Path,
    label: &str,
    var_binding: &str,
) -> TestResult {
    let bad_check = run_hpm(
        &[
            "--data-dir",
            data_str,
            "check",
            "--strict",
            "--json",
            ex6_str,
            "--var",
            var_binding,
        ],
        root,
    )?;
    assert_exit(&bad_check, 1, &format!("{label}: check EIP-55 rejection"))?;
    let bad_doc = parse_stdout_json(&bad_check)?;
    ensure_eq!(bad_doc.get("ok").and_then(Value::as_bool), Some(false));
    ensure_eq!(
        bad_doc.get("contract_calls_count").and_then(Value::as_u64),
        Some(0),
        "{label}: rejected address must emit 0 calls"
    );
    let has_e3013 = bad_doc
        .pointer("/diagnostics/diagnostics")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|d| d.get("code").and_then(Value::as_str) == Some("E3013"))
        });
    ensure!(has_e3013, "{label}: expected E3013 EIP-55 diagnostic");

    let bad_sim = run_hpm(
        &[
            "--data-dir",
            data_str,
            "simulate",
            "--json",
            ex6_str,
            "--var",
            var_binding,
        ],
        root,
    )?;
    ensure!(
        !bad_sim.status.success(),
        "{label}: simulate must refuse to certify non-EIP-55 address"
    );
    assert_exit(&bad_sim, 1, &format!("{label}: simulate EIP-55 refusal"))?;
    Ok(())
}

enum Example06Scenario {
    RevmCertified {
        hcl_path: String,
        expected_owner: &'static str,
    },
    GatedOff {
        hcl_path: String,
        label: &'static str,
        vars: &'static [&'static str],
        guard_flags: &'static [&'static str],
    },
    BadEip55 {
        hcl_path: String,
        label: &'static str,
        var_binding: &'static str,
    },
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "declarative scenario table covering all 12 example-06 REVM certification and adversarial guard cases"
)]
fn cli_example_06_base_weth_concrete_revm_call_and_adversarial_guards() -> TestResult {
    let root = workspace_root()?;
    let ex6_path = root.join("examples/06-base-weth-concrete-revm-call.hcl");
    let ex6_str = ex6_path.to_string_lossy().into_owned();
    let ex6_src = fs::read_to_string(&ex6_path).map_err(|e| format!("read ex6: {e}"))?;
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;

    let ex6_owner_2222 = write_example_06_with_owner(
        &ex6_src,
        tmp.path(),
        "06-owner-2222.hcl",
        "0x2222222222222222222222222222222222222222",
    )?;
    let ex6_owner_dead = write_example_06_with_owner(
        &ex6_src,
        tmp.path(),
        "06-owner-dead.hcl",
        "0x000000000000000000000000000000000000dEaD",
    )?;

    // All 12 independent scenarios fan out across isolated per-worker `data-{worker_id}` dirs.
    let scenarios = vec![
        // 1. Default config: REVM 43 certifies with +0.49 WETH to owner, 0 WETH in Multicall3,
        //    0 risk alerts, and 0 approval deltas.
        Example06Scenario::RevmCertified {
            hcl_path: ex6_str.clone(),
            expected_owner: "0x1111111111111111111111111111111111111111",
        },
        // 2. Valid EIP-55 adversarial overrides MUST gate off both calls (`should_wrap = false`, 0 calls)
        //    and cause `hpm simulate` to refuse certification (exit 2).
        Example06Scenario::GatedOff {
            hcl_path: ex6_str.clone(),
            label: "multicall3_eip55",
            vars: &["recipient=0xcA11bde05977b3631167028862bE2a173976CA11"],
            guard_flags: &["recipient_valid"],
        },
        Example06Scenario::GatedOff {
            hcl_path: ex6_str.clone(),
            label: "zero_address",
            vars: &["recipient=0x0000000000000000000000000000000000000000"],
            guard_flags: &["recipient_valid"],
        },
        Example06Scenario::GatedOff {
            hcl_path: ex6_str.clone(),
            label: "weth9_contract",
            vars: &["recipient=0x4200000000000000000000000000000000000006"],
            guard_flags: &["recipient_valid"],
        },
        Example06Scenario::GatedOff {
            hcl_path: ex6_str.clone(),
            label: "dead_address",
            vars: &["recipient=0x000000000000000000000000000000000000dEaD"],
            guard_flags: &["recipient_valid"],
        },
        Example06Scenario::GatedOff {
            hcl_path: ex6_str.clone(),
            label: "non_owner_eoa",
            vars: &["recipient=0x2222222222222222222222222222222222222222"],
            guard_flags: &["recipient_valid"],
        },
        Example06Scenario::GatedOff {
            hcl_path: ex6_str.clone(),
            label: "zero_gas_reserve",
            vars: &["gas_reserve_eth=0"],
            guard_flags: &["reserve_valid"],
        },
        // 3. Lowercase & uppercase Multicall3 fail EIP-55 address validation at compile time (E3013,
        //    0 calls) and refuse certification (non-zero exit 1) in `hpm simulate`.
        Example06Scenario::BadEip55 {
            hcl_path: ex6_str.clone(),
            label: "multicall3_lowercase",
            var_binding: "recipient=0xca11bde05977b3631167028862be2a173976ca11",
        },
        Example06Scenario::BadEip55 {
            hcl_path: ex6_str,
            label: "multicall3_uppercase",
            var_binding: "recipient=0xCA11BDE05977B3631167028862BE2A173976CA11",
        },
        // 4a. Owner = 0x2222...2222 (no --var): `input.recipient` defaults to `workspace.owner`.
        Example06Scenario::RevmCertified {
            hcl_path: ex6_owner_2222.clone(),
            expected_owner: "0x2222222222222222222222222222222222222222",
        },
        // 4b. Owner = 0x2222...2222 + stale `--var recipient=0x1111...1111`: rejected as non-owner.
        Example06Scenario::GatedOff {
            hcl_path: ex6_owner_2222,
            label: "owner_2222_stale_recipient_1111",
            vars: &["recipient=0x1111111111111111111111111111111111111111"],
            guard_flags: &["recipient_valid"],
        },
        // 4c. Owner = forbidden sink `0x0000...dEaD` (no --var): sink check fails closed.
        Example06Scenario::GatedOff {
            hcl_path: ex6_owner_dead,
            label: "owner_dead_sink",
            vars: &[],
            guard_flags: &["recipient_non_sink", "recipient_valid"],
        },
    ];

    run_parallel_cli_tasks(
        tmp.path(),
        &scenarios,
        |data_str, scenario| match scenario {
            Example06Scenario::RevmCertified {
                hcl_path,
                expected_owner,
            } => assert_example_06_revm_certified(data_str, hcl_path, &root, expected_owner),
            Example06Scenario::GatedOff {
                hcl_path,
                label,
                vars,
                guard_flags,
            } => assert_example_06_gated_off(data_str, hcl_path, &root, label, vars, guard_flags),
            Example06Scenario::BadEip55 {
                hcl_path,
                label,
                var_binding,
            } => {
                assert_example_06_bad_eip55_rejected(data_str, hcl_path, &root, label, var_binding)
            }
        },
    )
}
