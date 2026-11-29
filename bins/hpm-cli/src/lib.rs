//! Interactive `hpm` CLI library (`SPEC-09`, `clap 4.5` + `miette 7.6`).
//!
//! Strictly enforces:
//! - Zero first-party `dyn`, zero `unsafe`, zero non-test `unwrap`/`expect`/`panic!`/`as` casts
//! - Zero `println!`/`eprintln!`/`dbg!` (buffered `std::io::Write` to `stdout`/`stderr`)
//! - Strict `INV-CLI-04` RPC-only data plane (15 banned non-RPC third-party vendors rejected)
//! - Strict `INV-CLI-05` opt-in `--compare-1inch` always locally REVM 42 simulated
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

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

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
    about = "HCL Position Manager — Terraform-style multi-chain DeFi compiler, local REVM 42 simulator, and RPC-only historical analytics CLI",
    propagate_version = true
)]
pub struct Cli {
    /// Project manifest path (`hpm.toml`; fallback: `HPM_CONFIG`).
    #[arg(short = 'c', long, default_value = "./hpm.toml", global = true)]
    pub config: PathBuf,
    /// Optional workspace root containing `contracts/manifest.toml` and `protocols/manifest.toml`
    /// (fallback: `HPM_WORKSPACE_ROOT`).
    #[arg(long, global = true)]
    pub workspace_root: Option<PathBuf>,
    /// Local `erpc` gateway base URL (strictly RPC-only; fallback: `HPM_ERPC_URL`).
    #[arg(long, default_value = hpm_rpc::DEFAULT_ERPC_BASE_URL, global = true)]
    pub erpc_url: String,
    /// Local durable `redb` data directory for pool snapshots, execution journal, and bridge sagas
    /// (fallback: `HPM_DATA_DIR`).
    #[arg(long, default_value = "./.hpm", global = true)]
    pub data_dir: PathBuf,
    /// Portfolio accounting denominator currency (`USDC`, `ETH`, `WETH`, `cbBTC`, or `0x...`;
    /// fallback: `HPM_BASE_CURRENCY`).
    #[arg(long, default_value = "USDC", global = true)]
    pub base_currency: String,
    /// Output format (`human`, `json`, `ndjson`, `compact`; fallback: `HPM_FORMAT`).
    #[arg(long, value_enum, default_value_t = OutputFormat::Human, global = true)]
    pub format: OutputFormat,
    /// ANSI color mode (`auto`, `always`, `never`; always honors `NO_COLOR`).
    #[arg(long, value_enum, default_value_t = ColorMode::Auto, global = true)]
    pub color: ColorMode,
    /// Glacier Ledger CLI theme (`glacier-dark`, `glacier-light`, `high-contrast`, `cvd-plus`;
    /// fallback: `HPM_CLI_THEME`).
    #[arg(long, value_enum, default_value_t = CliTheme::GlacierDark, global = true)]
    pub theme: CliTheme,
    /// BCP-47 locale tag for human formatting (`en-US`, `de-CH`, `fr-CH`; fallback: `HPM_LOCALE`).
    #[arg(long, default_value = "en-US", global = true)]
    pub locale: String,
    /// Disable interactive TTY prompts; fail closed if explicit confirmation/input is missing
    /// (fallback: `HPM_NON_INTERACTIVE=1`).
    #[arg(long, global = true)]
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
    /// Lower concrete bytes + run local REVM 42 certification + 6-Zone Pre-Execution Safety Screen.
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

/// Executes a parsed [`Cli`] command asynchronously and returns a concrete [`CliError`] on failure.
///
/// # Errors
///
/// Returns [`CliError`] mapped to `SPEC-09 §3.1` exit codes `1..=7`.
#[expect(
    clippy::too_many_lines,
    reason = "central top-level CLI dispatcher resolving env fallbacks and routing all 11 SPEC-09 subcommands"
)]
pub async fn dispatch(cli: Cli) -> Result<(), CliError> {
    let verbosity = if cli.verbose {
        TracingVerbosity::Verbose
    } else {
        TracingVerbosity::Standard
    };
    init_tracing(verbosity);

    let env_non_interactive = std::env::var("HPM_NON_INTERACTIVE")
        .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"));
    let interactive = if cli.non_interactive || env_non_interactive {
        InteractivePolicy::NonInteractive
    } else {
        InteractivePolicy::Interactive
    };

    let config_path = if cli.config.as_path() == std::path::Path::new("./hpm.toml") {
        std::env::var("HPM_CONFIG").map_or_else(|_| cli.config, PathBuf::from)
    } else {
        cli.config
    };
    let workspace_root = cli
        .workspace_root
        .or_else(|| std::env::var("HPM_WORKSPACE_ROOT").ok().map(PathBuf::from));
    let data_dir = if cli.data_dir.as_path() == std::path::Path::new("./.hpm") {
        std::env::var("HPM_DATA_DIR").map_or_else(|_| cli.data_dir, PathBuf::from)
    } else {
        cli.data_dir
    };
    let base_currency = if cli.base_currency == "USDC" {
        std::env::var("HPM_BASE_CURRENCY").unwrap_or(cli.base_currency)
    } else {
        cli.base_currency
    };
    let erpc_override = if cli.erpc_url == hpm_rpc::DEFAULT_ERPC_BASE_URL {
        std::env::var("HPM_ERPC_URL").unwrap_or(cli.erpc_url)
    } else {
        cli.erpc_url
    };

    let style = TerminalStyle::resolve(cli.color, cli.theme);
    let project_cfg = workspace::load_project_config(&config_path)?;
    let effective_erpc = if erpc_override == hpm_rpc::DEFAULT_ERPC_BASE_URL
        && project_cfg.erpc_url != hpm_rpc::DEFAULT_ERPC_BASE_URL
    {
        project_cfg.erpc_url.as_str()
    } else {
        erpc_override.as_str()
    };

    match cli.command {
        Command::Init(ref args) => commands::init::run(
            args,
            workspace_root.as_deref(),
            effective_erpc,
            cli.format,
            style,
        ),
        Command::Check(ref args) => {
            commands::check::run(args, workspace_root.as_deref(), cli.format, style)
        }
        Command::Protocols(ref args) => {
            commands::protocols::run(args, workspace_root.as_deref(), cli.format, style)
        }
        Command::Index(ref args) => {
            commands::index::run(
                args,
                workspace_root.as_deref(),
                &data_dir,
                effective_erpc,
                cli.format,
                style,
            )
            .await
        }
        Command::Plan(ref args) => {
            commands::plan::run(
                args,
                workspace_root.as_deref(),
                &data_dir,
                effective_erpc,
                &base_currency,
                cli.format,
                style,
            )
            .await
        }
        Command::Simulate(ref args) => {
            commands::simulate::run(
                args,
                workspace_root.as_deref(),
                effective_erpc,
                &base_currency,
                cli.format,
                style,
            )
            .await
        }
        Command::Diff(ref args) => {
            commands::diff::run(
                args,
                workspace_root.as_deref(),
                effective_erpc,
                cli.format,
                style,
            )
            .await
        }
        Command::Execute(ref args) => {
            let ctx = ExecuteContext {
                workspace_root: workspace_root.as_deref(),
                data_dir: &data_dir,
                erpc_base_url: effective_erpc,
                base_currency_raw: &base_currency,
                interactive,
                global_format: cli.format,
                style,
            };
            commands::execute::run(args, ctx).await
        }
        Command::Status(ref args) => commands::status::run(args, &data_dir, cli.format, style),
        Command::Serve(ref args) => {
            commands::serve::run(
                args,
                workspace_root.as_deref(),
                &data_dir,
                effective_erpc,
                &base_currency,
                style,
            )
            .await
        }
        Command::Analyze(ref args) => {
            commands::analyze::run(
                args,
                workspace_root.as_deref(),
                &data_dir,
                effective_erpc,
                &base_currency,
                cli.format,
                style,
            )
            .await
        }
    }
}

/// Entrypoint invoked by `src/main.rs` returning a canonical `SPEC-09 §3.1` [`ExitCode`].
pub async fn run_cli() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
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
            return if is_help_or_version {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(error::EXIT_USAGE_ERROR)
            };
        }
    };

    match dispatch(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = write_stderr_line(&format!("error [exit {}]: {err}", err.exit_code_u8()));
            err.exit_code()
        }
    }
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
