//! Interactive `hpm` CLI library (`SPEC-09`, `clap 4.5` + `miette 7.6`).
//!
//! Strictly enforces:
//! - Zero first-party `dyn`, zero `unsafe`, zero non-test `unwrap`/`expect`/`panic!`/`as` casts
//! - Zero `println!`/`eprintln!`/`dbg!` (buffered `std::io::Write` to `stdout`/`stderr`)
//! - Strict `INV-CLI-04` RPC-only data plane (15 banned non-RPC third-party vendors rejected)
//! - Strict `INV-CLI-05` opt-in `--compare-1inch` always locally REVM 43 simulated
//! - Strict `INV-CLI-06` zero `--private-key` / `--mnemonic` / `--passphrase` CLI flags; non-echoing
//!   `rustix::termios` + `Zeroizing<String>` passphrase custody
//! - Strict `INV-CLI-07` explicit `approval_digest` confirmation (never self-approves)
//! - Strict `ADR-010` zero hardcoded held-out benchmark wallet addresses anywhere in `bins/**`

#![deny(clippy::arithmetic_side_effects)]

pub mod commands;
pub mod error;
pub mod lowering_bridge;
pub mod output;
pub mod render_dag;
pub mod render_safety;
pub mod rpc_bridge;
pub mod tty;
pub mod workspace;

use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use hpm_rpc::{DEFAULT_READ_RETRY_WINDOW, wait_out_outages};
use tokio::runtime::Builder;

use crate::commands::{
    analyze::AnalyzeArgs, check::CheckArgs, diff::DiffArgs, execute::ExecuteArgs, index::IndexArgs,
    init::InitArgs, plan::PlanArgs, protocols::ProtocolsArgs, serve::ServeArgs,
    simulate::SimulateArgs, status::StatusArgs,
};
use crate::error::CliError;
use crate::output::{CliTheme, ColorMode, OutputFormat, TerminalStyle, write_stderr_line};
use crate::tty::InteractivePolicy;

/// HCL Position Manager (`hpm`) — Declarative Multi-Chain `DeFi` Position Workstation (`SPEC-09`).
#[derive(Debug, Parser)]
#[command(
    name = "hpm",
    version,
    about = "HCL Position Manager — Terraform-style multi-chain DeFi compiler, local REVM 43 simulator, and RPC-only historical analytics CLI",
    propagate_version = true
)]
pub struct Cli {
    /// Project manifest path (`hpm.toml`).
    #[arg(
        short = 'c',
        long,
        env = "HPM_CONFIG",
        default_value = "./hpm.toml",
        global = true
    )]
    pub config: PathBuf,
    /// Optional workspace root containing `contracts/manifest.toml` and `protocols/manifest.toml`.
    #[arg(long, env = "HPM_WORKSPACE_ROOT", global = true)]
    pub workspace_root: Option<PathBuf>,
    /// Local `erpc` gateway base URL (strictly RPC-only).
    #[arg(
        long,
        env = "HPM_ERPC_URL",
        default_value = hpm_rpc::DEFAULT_ERPC_BASE_URL,
        global = true
    )]
    pub erpc_url: String,
    /// Local durable `redb` data directory for pool snapshots, execution journal, and bridge sagas.
    #[arg(long, env = "HPM_DATA_DIR", default_value = "./.hpm", global = true)]
    pub data_dir: PathBuf,
    /// Portfolio accounting denominator currency (`USDC`, `ETH`, `WETH`, `cbBTC`, or `0x...`).
    #[arg(long, env = "HPM_BASE_CURRENCY", default_value = "USDC", global = true)]
    pub base_currency: String,
    /// Output format (`human`, `json`, `ndjson`, or `compact`; `compact` currently renders the terse human summary).
    #[arg(
        long,
        env = "HPM_FORMAT",
        value_enum,
        default_value_t = OutputFormat::Human,
        global = true
    )]
    pub format: OutputFormat,
    /// ANSI color mode (`auto`, `always`, `never`; always honors `NO_COLOR`).
    #[arg(long, value_enum, default_value_t = ColorMode::Auto, global = true)]
    pub color: ColorMode,
    /// Glacier Ledger CLI ANSI theme (`glacier-dark`, `glacier-light`, `high-contrast`, `cvd-plus`; applied when color is active).
    #[arg(
        long,
        env = "HPM_CLI_THEME",
        value_enum,
        default_value_t = CliTheme::GlacierDark,
        global = true
    )]
    pub theme: CliTheme,
    /// BCP-47 locale tag reserved for human output formatting (currently canonical `en-US` formatting).
    #[arg(long, env = "HPM_LOCALE", default_value = "en-US", global = true)]
    pub locale: String,
    /// Disable interactive TTY prompts; fail closed if explicit confirmation/input is missing.
    #[arg(
        long,
        env = "HPM_NON_INTERACTIVE",
        value_parser = clap::builder::BoolishValueParser::new(),
        global = true
    )]
    pub non_interactive: bool,
    /// Enable structured verbose tracing logs to `stderr` (keeps `stdout` clean for JSON).
    #[arg(short = 'v', long, global = true)]
    pub verbose: bool,
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TracingVerbosity {
    Standard,
    Verbose,
}

/// Shared execution context passed to `execute::run` to stay cleanly below Clippy's argument cap.
#[derive(Clone, Copy, Debug)]
pub struct ExecuteContext<'a> {
    /// Optional workspace root containing `contracts/` and `protocols/`.
    pub workspace_root: Option<&'a std::path::Path>,
    /// Local durable `redb` data directory.
    pub data_dir: &'a std::path::Path,
    /// Effective RPC-only `erpc` base URL.
    pub erpc_base_url: &'a str,
    /// Portfolio base currency string.
    pub base_currency_raw: &'a str,
    /// Interactive vs non-interactive TTY policy.
    pub interactive: InteractivePolicy,
    /// Global output format.
    pub global_format: OutputFormat,
    /// Resolved terminal style.
    pub style: TerminalStyle,
}

/// Complete `SPEC-09` interactive CLI command surface.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed SPEC-09 CLI subcommand ontology"
)]
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scaffold a clean `hpm.toml` and verified `ADR-025` `.hcl` starter strategy.
    Init(InitArgs),
    /// Static Stage-1 HCL verification & `miette` source-annotated diagnostics.
    Check(CheckArgs),
    /// List & cryptographically verify all 35 `ADR-025` `.hcl` protocol modules / 58 protocols / 130 bindings.
    Protocols(ProtocolsArgs),
    /// Strictly RPC-only pool state hydration & `IndexerStore` status.
    Index(IndexArgs),
    /// Compile, optimize 5-pass Flow DAG, route via convex solver, and render ASCII Flow DAG.
    Plan(PlanArgs),
    /// Lower concrete bytes + run local REVM 43 certification + 6-Zone Pre-Execution Safety Screen.
    Simulate(SimulateArgs),
    /// Terraform-style desired HCL vs live observed onchain position diff.
    Diff(DiffArgs),
    /// Approval-gated execution (`--unsigned-out` or encrypted `--keystore`; ZERO `--private-key`!).
    Execute(ExecuteArgs),
    /// Inspect durable `ExecutionJournal` and `CrossChainSagaStore` state.
    Status(StatusArgs),
    /// Run the `hpm-api` Axum + utoipa `OpenAPI` 3.1 HTTP/SSE/WebSocket backend server.
    Serve(ServeArgs),
    /// 100% general RPC-only historical wallet reconstruction, TWR/MWR/PnL, lots, CSV+JSON export.
    Analyze(AnalyzeArgs),
}

struct PreparedDispatch {
    workspace_root: Option<PathBuf>,
    data_dir: PathBuf,
    base_currency: String,
    effective_erpc: String,
    interactive: InteractivePolicy,
    format: OutputFormat,
    style: TerminalStyle,
    command: Command,
}

fn prepare_dispatch(cli: Cli) -> Result<PreparedDispatch, CliError> {
    let verbosity = if cli.verbose {
        TracingVerbosity::Verbose
    } else {
        TracingVerbosity::Standard
    };
    init_tracing(verbosity);

    let interactive = if cli.non_interactive {
        InteractivePolicy::NonInteractive
    } else {
        InteractivePolicy::Interactive
    };

    let style = TerminalStyle::resolve(cli.color, cli.theme);
    let project_cfg = workspace::load_project_config(&cli.config)?;
    let effective_erpc = if cli.erpc_url == hpm_rpc::DEFAULT_ERPC_BASE_URL
        && project_cfg.erpc_url != hpm_rpc::DEFAULT_ERPC_BASE_URL
    {
        project_cfg.erpc_url
    } else {
        cli.erpc_url
    };

    Ok(PreparedDispatch {
        workspace_root: cli.workspace_root,
        data_dir: cli.data_dir,
        base_currency: cli.base_currency,
        effective_erpc,
        interactive,
        format: cli.format,
        style,
        command: cli.command,
    })
}

fn try_dispatch_sync_command(prepared: &PreparedDispatch) -> Option<Result<(), CliError>> {
    match prepared.command {
        Command::Init(ref args) => Some(commands::init::run(
            args,
            prepared.workspace_root.as_deref(),
            &prepared.effective_erpc,
            &prepared.base_currency,
            prepared.format,
            prepared.style,
        )),
        Command::Check(ref args) => Some(commands::check::run(
            args,
            prepared.workspace_root.as_deref(),
            prepared.format,
            prepared.style,
        )),
        Command::Protocols(ref args) => Some(commands::protocols::run(
            args,
            prepared.workspace_root.as_deref(),
            prepared.format,
            prepared.style,
        )),
        Command::Status(ref args) => Some(commands::status::run(
            args,
            &prepared.data_dir,
            prepared.format,
            prepared.style,
        )),
        Command::Index(_)
        | Command::Plan(_)
        | Command::Simulate(_)
        | Command::Diff(_)
        | Command::Execute(_)
        | Command::Serve(_)
        | Command::Analyze(_) => None,
    }
}

async fn dispatch_async_prepared(prepared: PreparedDispatch) -> Result<(), CliError> {
    if let Some(sync_res) = try_dispatch_sync_command(&prepared) {
        return sync_res;
    }

    match prepared.command {
        Command::Index(ref args) => {
            commands::index::run(
                args,
                prepared.workspace_root.as_deref(),
                &prepared.data_dir,
                &prepared.effective_erpc,
                prepared.format,
                prepared.style,
            )
            .await
        }
        Command::Plan(ref args) => {
            Box::pin(commands::plan::run(
                args,
                prepared.workspace_root.as_deref(),
                &prepared.data_dir,
                &prepared.effective_erpc,
                &prepared.base_currency,
                prepared.format,
                prepared.style,
            ))
            .await
        }
        Command::Simulate(ref args) => {
            commands::simulate::run(
                args,
                prepared.workspace_root.as_deref(),
                &prepared.effective_erpc,
                &prepared.base_currency,
                prepared.format,
                prepared.style,
            )
            .await
        }
        Command::Diff(ref args) => {
            commands::diff::run(
                args,
                prepared.workspace_root.as_deref(),
                &prepared.effective_erpc,
                prepared.format,
                prepared.style,
            )
            .await
        }
        Command::Execute(ref args) => {
            let ctx = ExecuteContext {
                workspace_root: prepared.workspace_root.as_deref(),
                data_dir: &prepared.data_dir,
                erpc_base_url: &prepared.effective_erpc,
                base_currency_raw: &prepared.base_currency,
                interactive: prepared.interactive,
                global_format: prepared.format,
                style: prepared.style,
            };
            Box::pin(commands::execute::run(args, ctx)).await
        }
        Command::Serve(ref args) => {
            commands::serve::run(
                args,
                prepared.workspace_root.as_deref(),
                &prepared.data_dir,
                &prepared.effective_erpc,
                &prepared.base_currency,
                prepared.style,
            )
            .await
        }
        Command::Analyze(ref args) => {
            let analysis = commands::analyze::run(
                args,
                prepared.workspace_root.as_deref(),
                &prepared.data_dir,
                &prepared.effective_erpc,
                &prepared.base_currency,
                prepared.format,
                prepared.style,
            );
            wait_out_outages(DEFAULT_READ_RETRY_WINDOW, Box::pin(analysis)).await
        }
        Command::Init(_) | Command::Check(_) | Command::Protocols(_) | Command::Status(_) => Ok(()),
    }
}

/// Executes a parsed [`Cli`] command asynchronously and returns a concrete [`CliError`] on failure.
///
/// # Errors
///
/// Returns [`CliError`] mapped to `SPEC-09 §3.1` exit codes `1..=7`.
pub async fn dispatch(cli: Cli) -> Result<(), CliError> {
    let prepared = prepare_dispatch(cli)?;
    Box::pin(dispatch_async_prepared(prepared)).await
}

fn cli_runtime_builder(command: &Command, worker_threads_env: Option<&OsStr>) -> Builder {
    // Index status returns before connecting. Diff and simulate require an explicit
    // --rpc-url for live reads, and simulate rejects routed swaps without one.
    // Live fork reads can block while a loopback relay needs a separate worker.
    let offline = matches!(
        command,
        Command::Index(IndexArgs { status: true, .. })
            | Command::Diff(DiffArgs { rpc_url: None, .. })
            | Command::Simulate(SimulateArgs { rpc_url: None, .. })
    );
    if offline && worker_threads_env.is_none() {
        Builder::new_current_thread()
    } else {
        // Leave any explicit worker count and its validation to Tokio.
        Builder::new_multi_thread()
    }
}

/// Executes a parsed [`Cli`] command synchronously when possible.
///
/// `Init`, `Check`, `Protocols`, and `Status` run without Tokio. By default, `index --status`
/// and offline `diff` and `simulate` run on the calling thread. Other async commands and
/// explicit `TOKIO_WORKER_THREADS` settings use Tokio's multi-thread runtime.
///
/// # Errors
///
/// Returns [`CliError`] mapped to `SPEC-09 §3.1` exit codes `1..=7`.
pub fn dispatch_sync(cli: Cli) -> Result<(), CliError> {
    let prepared = prepare_dispatch(cli)?;
    if let Some(sync_res) = try_dispatch_sync_command(&prepared) {
        return sync_res;
    }
    let worker_threads = std::env::var_os("TOKIO_WORKER_THREADS");
    let runtime = cli_runtime_builder(&prepared.command, worker_threads.as_deref())
        .enable_all()
        .build()
        .map_err(|err| CliError::io("initialize async runtime", err))?;
    runtime.block_on(Box::pin(dispatch_async_prepared(prepared)))
}

fn parse_cli_or_exit() -> Result<Cli, ExitCode> {
    match Cli::try_parse() {
        Ok(parsed) => Ok(parsed),
        Err(clap_err) => {
            let is_help_or_version = matches!(
                clap_err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            );
            let _ = if is_help_or_version {
                output::write_stdout_raw(&format!("{clap_err}"))
            } else {
                write_stderr_line(&format!("{clap_err}"))
            };
            Err(if is_help_or_version {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(error::EXIT_USAGE_ERROR)
            })
        }
    }
}

fn finish_cli_result(res: Result<(), CliError>) -> ExitCode {
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = write_stderr_line(&format!("error [exit {}]: {err}", err.exit_code_u8()));
            err.exit_code()
        }
    }
}

/// Synchronous entrypoint invoked by `src/main.rs` returning a canonical `SPEC-09 §3.1` [`ExitCode`].
///
/// Parses CLI arguments and executes synchronous subcommands (`--help`, `--version`, `init`,
/// `check`, `protocols`, `status`) directly without spawning a Tokio thread pool.
pub fn run_cli_sync() -> ExitCode {
    let cli = match parse_cli_or_exit() {
        Ok(parsed) => parsed,
        Err(code) => return code,
    };
    finish_cli_result(dispatch_sync(cli))
}

/// Async entrypoint preserved for library callers returning a canonical `SPEC-09 §3.1` [`ExitCode`].
pub async fn run_cli() -> ExitCode {
    let cli = match parse_cli_or_exit() {
        Ok(parsed) => parsed,
        Err(code) => return code,
    };
    finish_cli_result(Box::pin(dispatch(cli)).await)
}

fn init_tracing(verbosity: TracingVerbosity) {
    let filter = match verbosity {
        TracingVerbosity::Verbose => tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("hpm=debug,info")),
        TracingVerbosity::Standard => tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
    };
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

#[cfg(test)]
mod tests {
    use tokio::runtime::RuntimeFlavor::{CurrentThread, MultiThread};

    use super::*;

    #[test]
    fn only_local_commands_default_to_the_current_thread() {
        for (args, default) in [
            ("hpm index --status", CurrentThread),
            (
                "hpm index --status --rpc-url http://localhost",
                CurrentThread,
            ),
            ("hpm diff file.hcl", CurrentThread),
            ("hpm simulate file.hcl", CurrentThread),
            ("hpm index", MultiThread),
            ("hpm diff file.hcl --rpc-url http://localhost", MultiThread),
            (
                "hpm simulate file.hcl --rpc-url http://localhost",
                MultiThread,
            ),
            ("hpm plan file.hcl", MultiThread),
            ("hpm execute file.hcl --unsigned-out out", MultiThread),
            ("hpm serve", MultiThread),
            ("hpm analyze --address 0x0 --from 1 --to 2", MultiThread),
        ] {
            let cli = Cli::try_parse_from(args.split_whitespace()).expect("valid command");
            for (setting, expected) in [(None, default), (Some(OsStr::new("1")), MultiThread)] {
                // Bound the test's pool size. This has no effect on a current-thread runtime.
                let rt = cli_runtime_builder(&cli.command, setting)
                    .worker_threads(1)
                    .build()
                    .expect("build CLI runtime");
                assert_eq!(
                    rt.handle().runtime_flavor(),
                    expected,
                    "{args:?} {setting:?}"
                );
            }
        }
    }
}
