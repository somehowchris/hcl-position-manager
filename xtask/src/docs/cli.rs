//! Generates CLI reference MDX (`apps/docs/docs/pages/reference/cli/*.mdx`), machine-readable
//! `/data/commands.json` via `clap::CommandFactory`, and deterministic `NO_COLOR=1` offline golden
//! terminal snapshots (`apps/docs/docs/snippets/golden/*.txt`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use alloy_primitives::bytes::Bytes;
use alloy_primitives::{B256, U256, address};
use clap::{Arg, ArgAction, Command, CommandFactory as _};
use hpm_cli::Cli;
use hpm_cli::error::{EXIT_CODES, EXIT_POLICY_OR_RISK_BLOCK};
use hpm_cli::lowering_bridge::{GuardVerificationStatus, SimulationMode};
use hpm_cli::output::{CliTheme, ColorMode, TerminalStyle, glyphs};
use hpm_cli::render_dag::render_plan_dag;
use hpm_cli::render_safety::{
    RequestedExecution, SafetyScreenGate, SafetyScreenProvenance, render_safety_screen,
};
use hpm_cli::rpc_bridge::BANNED_NON_RPC_HOSTS;
use hpm_cli::workspace::{HpmProjectConfig, ResolvedBaseCurrency, WorkspaceRegistries};
use hpm_domain::{
    AssetId, AsyncExecutionStrategy, BlockRef, Chain, DualValuation, ExecutionTarget, FileId,
    FrictionBreakdown, GasBreakdown, InefficiencyStatus, PlanId, ProgramId, SCHEMA_VERSION,
    SimulationCertificate, SimulationReport, SourceFile, StateDiffSummary, ValuationCompleteness,
    ValuationOutcome,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, SealedTxEnvelope};
use hpm_flow::{FlowDagArena, FlowPlanner, FlowPlannerConfig};
use hpm_hcl::{CompileMode, CompileOptions, RenderTheme, compile_str, render_envelope};
use serde_json::{Value, json};

use super::{GeneratedFiles, SearchIndexing, insert_unique, mdx_escape_cell, page_frontmatter};

/// Maps a CLI subcommand name to a non-colliding docs slug (`index` would otherwise overwrite
/// `reference/cli/index.mdx`, which holds the CLI overview page).
pub(super) fn subcommand_slug(name: &str) -> &str {
    if name == "index" { "index-cmd" } else { name }
}

pub(super) fn generate(
    workspace_root: &Path,
    files: &mut GeneratedFiles,
) -> Result<Vec<String>, String> {
    let root_cmd = Cli::command();
    let global_args: Vec<Value> = root_cmd
        .get_arguments()
        .filter(|a| !a.is_hide_set() && a.get_id() != "help" && a.get_id() != "version")
        .map(serialize_arg)
        .collect();

    let mut subcommand_names = Vec::new();
    let mut subcommand_specs = Vec::new();

    for sub in root_cmd.get_subcommands() {
        let name = sub.get_name();
        if name == "help" {
            continue;
        }
        subcommand_names.push(name.to_owned());
        subcommand_specs.push(serialize_command(sub));
        emit_subcommand_mdx(sub, files)?;
    }

    let exit_codes_json: Vec<Value> = EXIT_CODES
        .iter()
        .map(|ec| {
            json!({
                "code": ec.code,
                "name": ec.name,
                "description": ec.description,
            })
        })
        .collect();

    let default_cfg = HpmProjectConfig::default();
    let commands_doc = json!({
        "schema_version": SCHEMA_VERSION,
        "binary": root_cmd.get_name(),
        "about": root_cmd.get_about().map_or_default(ToString::to_string),
        "global_args": global_args,
        "exit_codes": exit_codes_json,
        "default_hpm_toml": default_cfg,
        "banned_non_rpc_hosts": BANNED_NON_RPC_HOSTS,
        "subcommands": subcommand_specs,
    });

    let mut commands_json = serde_json::to_string_pretty(&commands_doc)
        .map_err(|e| format!("failed encoding commands.json: {e}"))?;
    commands_json.push('\n');
    files.insert(
        String::from("docs/public/data/commands.json"),
        commands_json,
    );

    emit_cli_index_mdx(&root_cmd, &subcommand_names, &default_cfg, files)?;
    emit_golden_snippets(workspace_root, files)?;

    Ok(subcommand_names)
}

fn serialize_arg(arg: &Arg) -> Value {
    let long = arg.get_long().map(|l| format!("--{l}"));
    let short = arg.get_short().map(|s| format!("-{s}"));
    let env = arg.get_env().map(|e| e.to_string_lossy().into_owned());
    let defaults: Vec<String> = arg
        .get_default_values()
        .iter()
        .map(|v| v.to_string_lossy().into_owned())
        .collect();
    let possible: Vec<String> = arg
        .get_possible_values()
        .into_iter()
        .filter(|v| !v.is_hide_set())
        .map(|v| v.get_name().to_owned())
        .collect();

    json!({
        "id": arg.get_id().as_str(),
        "positional": arg.is_positional(),
        "short": short,
        "long": long,
        "required": arg.is_required_set(),
        "global": arg.is_global_set(),
        "env": env,
        "defaults": defaults,
        "possible_values": possible,
        "help": arg.get_help().map_or_default(ToString::to_string),
    })
}

fn serialize_command(cmd: &Command) -> Value {
    let args: Vec<Value> = cmd
        .get_arguments()
        .filter(|a| {
            !a.is_hide_set()
                && !a.is_global_set()
                && a.get_id() != "help"
                && a.get_id() != "version"
        })
        .map(serialize_arg)
        .collect();
    let subcommands: Vec<Value> = cmd
        .get_subcommands()
        .filter(|s| s.get_name() != "help")
        .map(serialize_command)
        .collect();

    json!({
        "name": cmd.get_name(),
        "about": cmd.get_about().map_or_default(ToString::to_string),
        "args": args,
        "subcommands": subcommands,
    })
}

/// Reader-facing summary of one `hpm` subcommand.
///
/// Clap's `about` stays the terse `--help` text and feeds `/data/commands.json` unchanged. These
/// plain-language lines feed the reference pages and the overview table instead.
struct CommandDoc {
    name: &'static str,
    /// One sentence used as page lead and, with backticks stripped, as frontmatter description.
    /// Inline code is allowed; colons and `#` are not.
    summary: &'static str,
    /// Optional Markdown paragraph shown after the summary on the command page.
    extra: &'static str,
    /// Optional Markdown shown after the options table on the command page.
    footer: &'static str,
    /// Short purpose cell for the overview table.
    purpose: &'static str,
    /// Equivalent HTTP API endpoint(s), as a Markdown table cell.
    api: &'static str,
    /// Equivalent Glacier Ledger web UI route, as a Markdown table cell.
    ui: &'static str,
}

const COMMAND_DOCS: &[CommandDoc] = &[
    CommandDoc {
        name: "init",
        summary: "Create an `hpm.toml` project file and a starter strategy in a directory.",
        extra: "",
        footer: "",
        purpose: "Scaffold a project and starter strategy",
        api: "—",
        ui: "`/score`",
    },
    CommandDoc {
        name: "check",
        summary: "Compile and type-check a strategy file, then report diagnostics with source spans.",
        extra: "",
        footer: "",
        purpose: "Compile and type-check a strategy",
        api: "`POST /v1/compile`",
        ui: "`/score`",
    },
    CommandDoc {
        name: "protocols",
        summary: "List the protocol modules registered in the workspace and optionally verify them.",
        extra: "",
        footer: "",
        purpose: "List and verify protocol modules",
        api: "`GET /v1/protocols`",
        ui: "`/score`",
    },
    CommandDoc {
        name: "index",
        summary: "Load pool state over RPC into the local index, or show the index status.",
        extra: "",
        footer: "",
        purpose: "Load pool state over RPC",
        api: "`GET /healthz`, `GET /readyz`",
        ui: "`/fleet`",
    },
    CommandDoc {
        name: "plan",
        summary: "Compile a strategy into an optimized flow graph, route it with a convex solver, and draw it in the terminal.",
        extra: "",
        footer: "`--compare-1inch` fails unless all of these are in place:\n\n\
                 - `--swap-in`, `--swap-out`, and `--swap-amount`\n\
                 - a non-zero `--guard-address`, which is verified onchain\n\
                 - a pool snapshot from `hpm index`\n\n\
                 Without `--compare-1inch`, the three swap flags run local routing, which also needs that snapshot.",
        purpose: "Optimize and route a strategy",
        api: "`POST /v1/plan`",
        ui: "`/rails`",
    },
    CommandDoc {
        name: "simulate",
        summary: "Lower a strategy to transactions, simulate them on a local fork (REVM), and show the pre-execution safety screen.",
        extra: "A successful run issues a simulation certificate. \
                Pass its approval digest to `hpm execute --approve-digest`.",
        footer: "",
        purpose: "Simulate on a local fork (REVM)",
        api: "`POST /v1/simulate`",
        ui: "`/` (Review Desk)",
    },
    CommandDoc {
        name: "diff",
        summary: "Compare the positions a strategy declares with the live onchain positions, Terraform-style.",
        extra: "",
        footer: "",
        purpose: "Compare a strategy with live positions",
        api: "`GET /v1/positions`",
        ui: "`/positions`",
    },
    CommandDoc {
        name: "execute",
        summary: "Execute an approved strategy with an encrypted keystore, or export unsigned transactions.",
        extra: "There is no `--private-key` flag.",
        footer: "",
        purpose: "Execute or export after approval",
        api: "`POST /v1/execute`",
        ui: "`/` (Sign Rail)",
    },
    CommandDoc {
        name: "status",
        summary: "Inspect the local execution journal and cross-chain saga state.",
        extra: "",
        footer: "",
        purpose: "Inspect the journal and sagas",
        api: "`GET /v1/events`, `/v1/ws`",
        ui: "`/rails`",
    },
    CommandDoc {
        name: "serve",
        summary: "Run the HTTP, SSE, and WebSocket API server behind the Glacier Ledger web UI.",
        extra: "",
        footer: "",
        purpose: "Run the API server for the web UI",
        api: "All `/v1/*` routes",
        ui: "All routes",
    },
    CommandDoc {
        name: "analyze",
        summary: "Reconstruct any wallet's history over RPC and report returns, PnL, and tax lots.",
        extra: "",
        footer: "",
        purpose: "Analyze wallet history over RPC",
        api: "`POST /v1/analyze`",
        ui: "`/analytics/history`",
    },
];

/// Reader-facing override for one clap argument's help text.
///
/// Arguments without an entry fall back to their clap help, which is already short for most.
struct ArgDoc {
    /// Subcommand name, [`GLOBAL`] for a root-level global flag, or [`ANY`] for every
    /// subcommand that defines the argument.
    command: &'static str,
    /// Clap argument id.
    id: &'static str,
    /// Short table description (Markdown, one code span per value).
    short: &'static str,
    /// Accepted values for free-form arguments, appended to the table cell as one code span per
    /// value. Each must appear backticked in the clap help.
    values: &'static [&'static str],
    /// One full sentence rendered in the list under the table (Markdown, empty for none).
    note: &'static str,
}

impl ArgDoc {
    const fn new(command: &'static str, id: &'static str, short: &'static str) -> Self {
        Self {
            command,
            id,
            short,
            values: &[],
            note: "",
        }
    }

    const fn values(self, values: &'static [&'static str]) -> Self {
        Self { values, ..self }
    }

    const fn note(self, note: &'static str) -> Self {
        Self { note, ..self }
    }
}

const GLOBAL: &str = "";
const ANY: &str = "*";
const CHAINS: &[&str] = &["mainnet", "base"];
const INDEX_CHAINS: &[&str] = &["mainnet", "base", "optimism", "arbitrum"];
const BACKENDS: &[&str] = &["weiroll", "makina", "multicall3", "raw_calldata"];
const ASYNC_MODES: &[&str] = &["parallel_pre_async", "sequential_source_first"];
const GUARD: &str = "Address of a deployed `HpmPostConditionGuard`";

const ARG_DOCS: &[ArgDoc] = &[
    ArgDoc::new(GLOBAL, "config", "Project manifest path"),
    ArgDoc::new(
        GLOBAL,
        "workspace_root",
        "Directory holding the `contracts/` and `protocols/` manifests",
    ),
    ArgDoc::new(GLOBAL, "erpc_url", "Base URL of the local eRPC gateway"),
    ArgDoc::new(GLOBAL, "data_dir", "Local data directory for snapshots, journal, and sagas"),
    ArgDoc::new(GLOBAL, "base_currency", "Accounting base currency")
        .values(&["USDC", "ETH", "WETH", "cbBTC"])
        .note("A `0x`-prefixed token address is also accepted."),
    ArgDoc::new(GLOBAL, "format", "Output format")
        .note("`compact` currently renders the terse human summary."),
    ArgDoc::new(GLOBAL, "color", "ANSI color mode").note("`NO_COLOR` is always honored."),
    ArgDoc::new(GLOBAL, "theme", "Terminal color theme"),
    ArgDoc::new(
        GLOBAL,
        "locale",
        "BCP-47 locale tag; human output currently uses `en-US`",
    ),
    ArgDoc::new(
        GLOBAL,
        "non_interactive",
        "Disable prompts and fail closed on missing input",
    )
    .note("The env var accepts boolean-like values such as `1`, `true`, `yes`, or `on`."),
    ArgDoc::new(GLOBAL, "verbose", "Write verbose tracing logs to `stderr`"),
    ArgDoc::new(ANY, "vars", "Input variable binding as `KEY=VALUE`"),
    ArgDoc::new("init", "dir", "Directory to scaffold")
        .note("Receives `hpm.toml` and `strategies/main.hcl`."),
    ArgDoc::new("init", "chain", "Primary chain for the starter strategy").values(CHAINS),
    ArgDoc::new("init", "backend", "Default execution backend").values(BACKENDS),
    ArgDoc::new("init", "async_mode", "Default cross-chain async mode").values(ASYNC_MODES),
    ArgDoc::new("init", "force", "Overwrite an existing `hpm.toml` and starter strategy"),
    ArgDoc::new("check", "strict", "Treat warnings as errors (exit code `1`)"),
    ArgDoc::new("protocols", "verify", "Verify digests and compile every module").note(
        "Checks SHA-256 digests and that the module graph is acyclic, then compiles every `.hcl` module.",
    ),
    ArgDoc::new("index", "chain", "Target chain").values(INDEX_CHAINS),
    ArgDoc::new("index", "rpc_url", "Explicit RPC URL"),
    ArgDoc::new("index", "status", "Show local snapshot status without RPC calls"),
    ArgDoc::new("plan", "backend", "Execution backend override").values(BACKENDS),
    ArgDoc::new("plan", "async_mode", "Cross-chain async strategy override").values(ASYNC_MODES),
    ArgDoc::new("plan", "compare_1inch", "Compare with a 1inch v6 swap quote").note(
        "`hpm` contacts 1inch over HTTPS only when this flag is set, \
         and always simulates the quote on a local fork (REVM).",
    ),
    ArgDoc::new("plan", "one_inch_url", "Custom 1inch endpoint for `--compare-1inch`"),
    ArgDoc::new("plan", "one_inch_api_key_file", "File holding a 1inch API bearer token")
        .note("Use a file with mode `0400`; the token is never passed as a CLI argument."),
    ArgDoc::new(
        "plan",
        "swap_in",
        "Input token address for local routing and `--compare-1inch`",
    ),
    ArgDoc::new(
        "plan",
        "swap_out",
        "Output token address for local routing and `--compare-1inch`",
    ),
    ArgDoc::new(
        "plan",
        "swap_amount",
        "Exact raw integer input amount for routing and `--compare-1inch`",
    ),
    ArgDoc::new("plan", "rpc_url", "RPC URL for live verification of `--compare-1inch`"),
    ArgDoc::new("plan", "guard_address", GUARD),
    ArgDoc::new("simulate", "file", "Path to the `.hcl` strategy file to simulate"),
    ArgDoc::new("simulate", "backend", "Execution backend override").values(BACKENDS),
    ArgDoc::new("simulate", "sender", "Sender address override"),
    ArgDoc::new("simulate", "guard_address", GUARD).note("Used for live fork verification."),
    ArgDoc::new("simulate", "rpc_url", "RPC URL for a live fork simulation")
        .note("Without it, the simulation uses a deterministic local witness."),
    ArgDoc::new("diff", "rpc_url", "RPC URL for reading live balances"),
    ArgDoc::new("diff", "owner", "Wallet owner address override"),
    ArgDoc::new("execute", "file", "Path to the `.hcl` strategy file to execute")
        .note("The strategy is lowered, simulated, and verified before it is executed or exported."),
    ArgDoc::new("execute", "keystore", "Encrypted JSON keystore to sign with").note(
        "Web3 V3 or EIP-2335 format; prompts for the passphrase without echo \
         unless `--passphrase-file` is set.",
    ),
    ArgDoc::new("execute", "passphrase_file", "File holding the keystore passphrase").note(
        "Use a `0400` mounted file, such as a Kubernetes tmpfs secret, \
         never a CLI argument or env var.",
    ),
    ArgDoc::new(
        "execute",
        "unsigned_out",
        "Export unsigned transactions here instead of signing",
    )
    .note(
        "Writes verified unsigned EIP-1559 envelopes for offline, hardware wallet, WalletConnect, \
         or EIP-1193 signing.",
    ),
    ArgDoc::new(
        "execute",
        "approve_digest",
        "32-byte `0x...` approval digest to confirm",
    )
    .note("Must match `approval_digest` from the fresh local simulation; `hpm` never self-approves."),
    ArgDoc::new("execute", "backend", "Execution backend override").values(BACKENDS),
    ArgDoc::new("execute", "sender", "Sender address override"),
    ArgDoc::new("execute", "guard_address", GUARD)
        .note("Required with `--rpc-url` for a live `--keystore` broadcast."),
    ArgDoc::new("execute", "rpc_url", "RPC URL for live simulation and broadcast"),
    ArgDoc::new("status", "saga", "Show one cross-chain saga by its 32-byte hex ID"),
    ArgDoc::new("status", "execution_id", "Show journal entries for one 32-byte execution ID"),
    ArgDoc::new("serve", "bind", "Socket address to bind")
        .note("Use `0.0.0.0:8787` inside Kubernetes."),
    ArgDoc::new("serve", "rpc_mainnet", "Ethereum Mainnet JSON-RPC endpoint"),
    ArgDoc::new("serve", "rpc_base", "Base Mainnet JSON-RPC endpoint"),
    ArgDoc::new("serve", "cors_origins", "Additional allowed CORS origin")
        .note("Localhost origins are permitted by default."),
    ArgDoc::new("analyze", "address", "Any EVM wallet address to analyze"),
    ArgDoc::new("analyze", "chain", "Target EVM chain").values(CHAINS),
    ArgDoc::new("analyze", "from", "Window start timestamp")
        .note("Use `YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SSZ`, or Unix seconds."),
    ArgDoc::new(
        "analyze",
        "to",
        "Window end timestamp, in the same format as `--from`",
    ),
    ArgDoc::new("analyze", "interval", "Checkpoint sampling cadence")
        .values(&["hourly", "daily", "weekly", "6h", "blocks:<N>"]),
    ArgDoc::new("analyze", "cost_basis", "Cost-basis lot relief method")
        .values(&["fifo", "weighted_average"])
        .note("`specific_id` is rejected because RPC replay cannot supply per-disposal lot selections."),
    ArgDoc::new("analyze", "reconcile_export", "Output path for reconciliation exports")
        .note("Pass a directory, or a `.csv` or `.json` file path."),
    ArgDoc::new("analyze", "rpc_url", "Explicit RPC URL"),
    ArgDoc::new("analyze", "log_chunk_size", "Log scan chunk size in blocks"),
];

/// Plain-language meaning of one exit code; codes without an entry use `EXIT_CODES` verbatim.
struct ExitCodeDoc {
    /// `ExitCodeSpec::name` this entry describes.
    name: &'static str,
    /// Short table cell (Markdown).
    meaning: &'static str,
}

const EXIT_CODE_DOCS: &[ExitCodeDoc] = &[
    ExitCodeDoc {
        name: "EXIT_COMPILE_ERROR",
        meaning: "[HCL compile error](/reference/hcl/diagnostics) (`E0xxx`–`E4xxx`)",
    },
    ExitCodeDoc {
        name: "EXIT_POLICY_OR_RISK_BLOCK",
        meaning: "Blocked by policy (`E5xxx`), a hazard, a routing or lowering error, or the approval digest",
    },
    ExitCodeDoc {
        name: "EXIT_SIMULATION_REVERT",
        meaning: "Simulation reverted or a post-condition failed",
    },
    ExitCodeDoc {
        name: "EXIT_USER_ABORTED",
        meaning: "Operator declined at the safety screen or an async boundary",
    },
    ExitCodeDoc {
        name: "EXIT_EXECUTION_PARTIAL",
        meaning: "Cross-chain run paused at an async boundary (resumable via `hpm status`)",
    },
];

fn command_doc(name: &str) -> Option<&'static CommandDoc> {
    COMMAND_DOCS.iter().find(|d| d.name == name)
}

/// The override for `command`'s argument `id`: an exact entry first, else an [`ANY`] entry.
fn arg_doc(command: &str, id: &str) -> Option<&'static ArgDoc> {
    ARG_DOCS
        .iter()
        .find(|d| d.command == command && d.id == id)
        .or_else(|| {
            ARG_DOCS
                .iter()
                .find(|d| d.command == ANY && command != GLOBAL && d.id == id)
        })
}

/// Visible, documented arguments of `cmd` (skips `help`, `version`, hidden, and inherited globals).
fn documented_args(cmd: &Command, scope: ArgScope) -> Vec<&Arg> {
    cmd.get_arguments()
        .filter(|a| {
            !a.is_hide_set()
                && a.get_id() != "help"
                && a.get_id() != "version"
                && (scope == ArgScope::Root || !a.is_global_set())
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArgScope {
    Root,
    Subcommand,
}

fn value_name(arg: &Arg) -> String {
    arg.get_value_names().and_then(<[_]>::first).map_or_else(
        || arg.get_id().as_str().to_ascii_uppercase(),
        |v| v.as_str().to_owned(),
    )
}

/// The argument's name as a reader types it, without its value placeholder (`--backend`, `<FILE>`).
fn arg_name(arg: &Arg) -> String {
    if arg.is_positional() {
        let vn = value_name(arg);
        return if arg.is_required_set() {
            format!("<{vn}>")
        } else {
            format!("[{vn}]")
        };
    }
    arg.get_long().map_or_else(
        || arg.get_short().map_or_default(|s| format!("-{s}")),
        |l| format!("--{l}"),
    )
}

/// The argument's table label: both forms for options with a short alias (`-c, --config`).
fn arg_label(arg: &Arg) -> String {
    match (arg.is_positional(), arg.get_short(), arg.get_long()) {
        (false, Some(s), Some(l)) => format!("-{s}, --{l}"),
        _ => arg_name(arg),
    }
}

/// Wraps `raw` in a Markdown code span for a GFM table cell.
///
/// Only `|` needs escaping there (GFM unescapes `\|` even inside code). MDX keeps code spans
/// literal, so `<`, `{`, and entities must stay raw or they render as `&lt;` text.
fn code_cell(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(2));
    out.push('`');
    for ch in raw.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '\n' | '\r' => out.push(' '),
            other => out.push(other),
        }
    }
    out.push('`');
    out
}

/// The default values of `arg` as one code span each, or `None` when it has no default.
fn default_values(arg: &Arg) -> Option<String> {
    let defaults = arg.get_default_values();
    (!defaults.is_empty()).then(|| {
        defaults
            .iter()
            .map(|v| code_cell(&v.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(", ")
    })
}

/// The description for `arg`: its short text, then its accepted values after a colon (one code
/// span per value, so no literal grows past a phone line), then "repeatable" for options that
/// may be passed more than once.
fn description_cell(command: &str, arg: &Arg) -> String {
    let mut cell = arg_doc(command, arg.get_id().as_str()).map_or_else(
        || mdx_escape_cell(&arg.get_help().map_or_default(ToString::to_string)),
        |d| d.short.to_owned(),
    );
    let values = accepted_values(command, arg);
    if !values.is_empty() {
        let spans: Vec<String> = values.iter().map(|v| code_cell(v)).collect();
        let _ = write!(cell, ": {}", spans.join(", "));
    }
    if matches!(arg.get_action(), ArgAction::Append) && !cell.contains("repeatable") {
        cell.push_str("; repeatable");
    }
    cell
}

/// Accepted values for `arg`: curated ones for free-form strings, else clap's possible values.
/// Switches (`--json`) take no value, so their implicit `true`/`false` are never listed.
fn accepted_values(command: &str, arg: &Arg) -> Vec<String> {
    if let Some(d) = arg_doc(command, arg.get_id().as_str())
        && !d.values.is_empty()
    {
        return d.values.iter().map(|v| (*v).to_owned()).collect();
    }
    if !arg.get_action().takes_values() {
        return Vec::new();
    }
    arg.get_possible_values()
        .into_iter()
        .filter(|v| !v.is_hide_set())
        .map(|v| v.get_name().to_owned())
        .collect()
}

/// The table cell for `arg`: "Required. " for a required argument, then its description, then
/// "(default …)" when it has defaults. Folding these into the description keeps every argument
/// table at two columns.
fn table_description(command: &str, arg: &Arg) -> String {
    let mut cell = String::new();
    if arg.is_required_set() {
        cell.push_str("Required. ");
    }
    cell.push_str(&description_cell(command, arg));
    if let Some(defaults) = default_values(arg) {
        let _ = write!(cell, " (default {defaults})");
    }
    cell
}

/// The curated note for `arg`, or `""` when it has none.
fn arg_note(command: &str, arg: &Arg) -> &'static str {
    arg_doc(command, arg.get_id().as_str()).map_or("", |d| d.note)
}

/// One single-sentence list item with the note for `arg`, if it has one.
fn detail_line(command: &str, arg: &Arg) -> Option<String> {
    let note = arg_note(command, arg);
    (!note.is_empty()).then(|| format!("- `{}`: {note}", arg_name(arg)))
}

/// Appends the detail list under a table, followed by a blank line.
fn push_details(out: &mut String, details: &[String]) {
    if !details.is_empty() {
        out.push('\n');
        for line in details {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push('\n');
}

/// Renders a `## {heading}` table for a subcommand's `args` plus its detail list.
///
/// The table always has two columns: defaults and "Required." live in the description cell.
fn push_arg_table(out: &mut String, command: &str, args: &[&Arg], heading: &str, key: &str) {
    let _ = write!(
        out,
        "## {heading}\n\n| {key} | Description |\n| :--- | :--- |\n"
    );
    for arg in args {
        let label = code_cell(&arg_label(arg));
        let _ = writeln!(out, "| {label} | {} |", table_description(command, arg));
    }
    let details: Vec<String> = args
        .iter()
        .filter_map(|a| detail_line(command, a))
        .collect();
    push_details(out, &details);
}

/// Describes a subcommand's only positional argument in one paragraph instead of a table:
/// "`[DIR]`: Directory to scaffold (default `.`). Receives ...".
fn push_single_positional(out: &mut String, command: &str, arg: &Arg) {
    let description = description_cell(command, arg);
    let _ = write!(
        out,
        "{}: {}",
        code_cell(&arg_label(arg)),
        description.trim_end_matches('.')
    );
    if let Some(defaults) = default_values(arg) {
        let _ = write!(out, " (default {defaults})");
    }
    out.push('.');
    let note = arg_note(command, arg);
    if !note.is_empty() {
        let _ = write!(out, " {note}");
    }
    out.push_str("\n\n");
}

fn push_global_flags(out: &mut String, root_cmd: &Command) {
    out.push_str(
        "## Global flags\n\n\
         Global flags work with every command. Most can also be set through an environment variable.\n\n\
         | Flag | Env var | Description |\n\
         | :--- | :--- | :--- |\n",
    );
    let global_args = documented_args(root_cmd, ArgScope::Root);
    for arg in &global_args {
        let env_str = arg
            .get_env()
            .map_or_else(String::new, |e| code_cell(&e.to_string_lossy()));
        let _ = writeln!(
            out,
            "| {} | {env_str} | {} |",
            code_cell(&arg_label(arg)),
            table_description(GLOBAL, arg)
        );
    }
    let details: Vec<String> = global_args
        .iter()
        .filter_map(|a| detail_line(GLOBAL, a))
        .collect();
    push_details(out, &details);
}

fn push_exit_codes_and_glyphs(out: &mut String) {
    out.push_str("## Exit codes\n\n| Code | Name | Meaning |\n| :--- | :--- | :--- |\n");
    for ec in EXIT_CODES {
        let meaning = EXIT_CODE_DOCS
            .iter()
            .find(|d| d.name == ec.name)
            .map_or_else(
                || mdx_escape_cell(ec.description.trim_end_matches('.')),
                |d| d.meaning.to_owned(),
            );
        let _ = writeln!(out, "| `{}` | `{}` | {meaning} |", ec.code, ec.name);
    }
    let block = EXIT_POLICY_OR_RISK_BLOCK;
    let _ = writeln!(
        out,
        "\nUnder `--non-interactive` or without a TTY, a missing `--approve-digest` exits with code {block}. \
         A digest that does not match the fresh simulation also exits with code {block}.",
    );

    out.push_str(
        "\n## Terminal glyphs\n\n\
         Human output marks status with these glyphs.\n\n\
         | Glyph | Meaning |\n\
         | :---: | :--- |\n",
    );
    for (glyph, meaning) in [
        (glyphs::PASS, "Succeeded or verified"),
        (glyphs::WARN, "Caution or warning"),
        (glyphs::FAIL, "Reverted or failed"),
        (glyphs::HAZARD, "Hazard (`DO NOT SIGN`)"),
        (glyphs::IDLE, "Idle or not started"),
        (glyphs::QUEUED, "Queued or pending"),
        (glyphs::LIVE, "Active or live"),
        (glyphs::PAUSED, "Paused, awaiting approval"),
        (glyphs::INCOMPLETE, "Incomplete or unpriced"),
        (glyphs::SKIPPED, "Skipped or no-op"),
        (glyphs::BRIDGE_SOLID, "Bridge checkpoint (filled)"),
        (glyphs::BRIDGE_OPEN, "Bridge checkpoint (pending)"),
    ] {
        let _ = writeln!(out, "| {} | {meaning} |", text_glyph(glyph));
    }
}

/// Renders `glyph` as plain body text, forcing text presentation (U+FE0E) for media-control
/// symbols such as `⏸` that many platforms otherwise draw as a color emoji.
fn text_glyph(glyph: &str) -> String {
    let emoji_default = glyph.chars().any(|c| matches!(c, '\u{23E9}'..='\u{23FA}'));
    if emoji_default && !glyph.contains('\u{FE0E}') {
        format!("{glyph}\u{FE0E}")
    } else {
        glyph.to_owned()
    }
}

fn emit_cli_index_mdx(
    root_cmd: &Command,
    subcommands: &[String],
    default_cfg: &HpmProjectConfig,
    files: &mut GeneratedFiles,
) -> Result<(), String> {
    let toml_example = toml::to_string_pretty(default_cfg)
        .map_err(|e| format!("failed encoding default hpm.toml: {e}"))?;

    let mut out = String::with_capacity(12_288);
    out.push_str(&page_frontmatter(
        "CLI Reference",
        Some(
            "Every hpm command, global flag, environment variable, exit code, and hpm.toml default.",
        ),
        SearchIndexing::Indexed,
    ));
    out.push_str(
        "import { StaticAssetLink } from '../../../../src/components/RustdocLink'\n\n\
         # CLI Reference\n\n\
         This page lists every `hpm` command, global flag, environment variable, and exit code.\n\n\
         Machine-readable command tree: <StaticAssetLink path=\"/data/commands.json\">`/data/commands.json`</StaticAssetLink>\n\n\
         ## Commands\n\n\
         | Command | Purpose | HTTP API | Web UI route |\n\
         | :--- | :--- | :--- | :--- |\n",
    );

    for name in subcommands {
        let slug = subcommand_slug(name);
        let link = format!("[`hpm {name}`](/reference/cli/{slug})");
        if let Some(doc) = command_doc(name) {
            let _ = writeln!(
                out,
                "| {link} | {} | {} | {} |",
                doc.purpose, doc.api, doc.ui
            );
        } else {
            let about = root_cmd
                .find_subcommand(name)
                .and_then(Command::get_about)
                .map_or_default(ToString::to_string);
            let _ = writeln!(out, "| {link} | {} | — | — |", mdx_escape_cell(&about));
        }
    }

    out.push_str(
        "\nNo command takes a private key, mnemonic, or passphrase as a flag. \
         [`hpm execute`](/reference/cli/execute) signs with an encrypted keystore or exports unsigned transactions.\n\n",
    );
    push_global_flags(&mut out, root_cmd);
    push_exit_codes_and_glyphs(&mut out);

    out.push_str("\n## Default configuration\n\nDefault values for `hpm.toml`:\n\n```toml\n");
    out.push_str(&toml_example);
    out.push_str(
        "```\n\n\
         ## Blocked data vendors\n\n\
         `hpm` reads chain state only over RPC. \
         It rejects any RPC URL that contains one of these host patterns and exits with code 5 before opening a socket.\n\n",
    );
    let _ = writeln!(out, "{}.", BANNED_NON_RPC_HOSTS.join(", "));
    out.push_str("\nGenerated from the `hpm` CLI definition.\n");

    insert_unique(
        files,
        String::from("docs/pages/reference/cli/index.mdx"),
        out,
    )?;
    Ok(())
}

fn usage_line(cmd: &Command) -> String {
    let mut usage = format!("hpm {} [OPTIONS]", cmd.get_name());
    for arg in documented_args(cmd, ArgScope::Subcommand)
        .into_iter()
        .filter(|a| !a.is_positional() && a.is_required_set())
    {
        let _ = write!(usage, " {} <{}>", arg_name(arg), value_name(arg));
    }
    for arg in cmd.get_positionals().filter(|a| !a.is_hide_set()) {
        let _ = write!(usage, " {}", arg_name(arg));
    }
    if cmd.get_subcommands().any(|s| s.get_name() != "help") {
        usage.push_str(" <COMMAND>");
    }
    usage
}

fn emit_subcommand_mdx(cmd: &Command, files: &mut GeneratedFiles) -> Result<(), String> {
    let name = cmd.get_name();
    let slug = subcommand_slug(name);
    let doc = command_doc(name);
    let summary = doc.map_or_else(
        || cmd.get_about().map_or_default(ToString::to_string),
        |d| d.summary.to_owned(),
    );
    let description = summary.replace(['`', '#'], "").replace(':', " -");

    let mut out = page_frontmatter(
        &format!("hpm {name}"),
        Some(&description),
        SearchIndexing::Indexed,
    );
    let _ = write!(
        out,
        "# hpm {name}\n\n\
         {}\n\n",
        mdx_escape_cell(&summary),
    );
    if let Some(d) = doc
        && !d.extra.is_empty()
    {
        let _ = write!(out, "{}\n\n", d.extra);
    }
    let _ = write!(out, "```bash\n{}\n```\n\n", usage_line(cmd));

    let local_args = documented_args(cmd, ArgScope::Subcommand);
    let (positionals, options): (Vec<&Arg>, Vec<&Arg>) =
        local_args.into_iter().partition(|a| a.is_positional());
    match positionals.as_slice() {
        [] => {}
        [only] => push_single_positional(&mut out, name, only),
        many => push_arg_table(&mut out, name, many, "Arguments", "Argument"),
    }
    if !options.is_empty() {
        push_arg_table(&mut out, name, &options, "Options", "Option");
    }
    if let Some(d) = doc
        && !d.footer.is_empty()
    {
        let _ = write!(out, "{}\n\n", d.footer);
    }

    let nested: Vec<&Command> = cmd
        .get_subcommands()
        .filter(|s| s.get_name() != "help")
        .collect();
    if !nested.is_empty() {
        out.push_str("## Subcommands\n\n| Subcommand | Description |\n| :--- | :--- |\n");
        for sub in nested {
            let sub_about = sub.get_about().map_or_default(ToString::to_string);
            let _ = writeln!(
                out,
                "| `hpm {name} {}` | {} |",
                sub.get_name(),
                mdx_escape_cell(&sub_about)
            );
        }
        out.push('\n');
    }

    out.push_str(
        "Global flags, environment variables, and exit codes are listed in the [CLI reference](/reference/cli).\n\n\
         Generated from the `hpm` CLI definition.\n",
    );

    insert_unique(files, format!("docs/pages/reference/cli/{slug}.mdx"), out)
}

#[expect(
    clippy::too_many_lines,
    reason = "emits deterministic offline Flow DAG, 6-Zone Safety Screen, and miette diagnostic snapshots"
)]
fn emit_golden_snippets(workspace_root: &Path, files: &mut GeneratedFiles) -> Result<(), String> {
    let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);
    let regs = WorkspaceRegistries::load(Some(workspace_root))
        .map_err(|e| format!("failed loading workspace registries for golden snippets: {e}"))?;

    // 1. Golden Flow DAG from examples/03-base-stablecoin-portfolio.hcl (100% offline, deterministic).
    let ex03_path = workspace_root.join("examples/03-base-stablecoin-portfolio.hcl");
    let ex03_src = fs::read_to_string(&ex03_path)
        .map_err(|e| format!("failed reading {}: {e}", ex03_path.display()))?;
    let mut opts = regs.protocols.build_compile_options(CompileMode::Plan);
    opts.input_bindings
        .insert(String::from("total_capital_usdc"), String::from("100000"));
    let outcome = compile_str(
        "examples/03-base-stablecoin-portfolio.hcl",
        ex03_src,
        Some(&regs.contracts),
        &opts,
    );
    let Some(program) = outcome.program else {
        return Err(String::from(
            "examples/03-base-stablecoin-portfolio.hcl failed to compile",
        ));
    };

    let base_usdc = AssetId::erc20(
        Chain::Base,
        address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
    );
    let default_sender = address!("0x1111111111111111111111111111111111111111");
    let arena = FlowDagArena::from_program_ir(
        &program.ir,
        ExecutionTarget::Weiroll,
        default_sender,
        default_sender,
    )
    .map_err(|e| format!("failed building FlowDagArena for golden DAG: {e}"))?;
    let planner = FlowPlanner::new(FlowPlannerConfig::new(base_usdc));
    let plan_out = planner
        .plan(arena, Vec::new())
        .map_err(|e| format!("failed planning examples/03 for golden DAG: {e}"))?;
    let dag_text = render_plan_dag(&plan_out.response, None, style);
    files.insert(
        String::from("docs/snippets/golden/plan-03-dag.txt"),
        dag_text,
    );

    // 2. Golden 6-Zone Pre-Execution Safety Screen (deterministic offline render from real Rust renderer).
    let block_ref = BlockRef {
        chain: Chain::Base,
        number: 63_456_538,
        hash: B256::repeat_byte(0x2a),
        parent_hash: B256::repeat_byte(0x29),
        state_root: B256::repeat_byte(0x2b),
        timestamp: 1_764_400_000,
    };
    let mandate_hash = B256::repeat_byte(0x33);
    let expires_at = 1_764_400_300u64;
    let multicall3 = address!("0xcA11bde05977b3631167028862bE2a173976CA11");
    let bundle = LoweredBundle {
        bundle_id: 0,
        program_id: ProgramId(B256::repeat_byte(0xc7)),
        wave: 0,
        chain: Chain::Base,
        target: ExecutionTarget::Multicall3,
        sender: default_sender,
        executor: multicall3,
        target_address: multicall3,
        native_value: U256::ZERO,
        nonce: 7,
        max_fee_per_gas: 12_000_000,
        max_priority_fee_per_gas: 2_000_000,
        gas_limit: 260_000,
        block_ref,
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash,
        expires_at_unix_secs: expires_at,
        transactions: vec![SealedTxEnvelope {
            to: multicall3,
            value: U256::ZERO,
            nonce: 7,
            data: Bytes::from_static(&[0x82, 0xad, 0x56, 0xcb]),
        }],
        required_boundaries: Vec::new(),
        sealed_code_pins: Vec::new(),
        postcondition_commitment: None,
        payload: LoweredPayload::Multicall3 { calls: Vec::new() },
    };
    let exec_id = bundle.compute_execution_id().0;
    let outcome_digest = B256::repeat_byte(0x55);
    let approval_digest = SimulationCertificate::compute_authenticated_digest_parts(
        exec_id,
        &block_ref,
        mandate_hash,
        expires_at,
        outcome_digest,
    );
    let dual = DualValuation {
        base_currency: base_usdc,
        mark_outcome: ValuationOutcome::Valued,
        unwind_outcome: ValuationOutcome::Valued,
        onchain_mark_base: Some(String::from("42804010000")),
        swap_realizable_base: Some(String::from("42630500000")),
        joint_realizable_base: Some(String::from("42692150000")),
        inefficiency_gap_base: Some(String::from("173510000")),
        inefficiency_gap_bps: Some(41),
        friction_breakdown: FrictionBreakdown {
            slippage_base: String::from("134200000"),
            protocol_exit_fees_base: String::from("34490000"),
            gas_cost_base: String::from("4820000"),
            unexplained_leak_base: String::from("0"),
        },
        status: InefficiencyStatus::Nominal,
        completeness: ValuationCompleteness::Complete,
    };
    let report = SimulationReport {
        schema_version: String::from(SCHEMA_VERSION),
        plan_id: PlanId(B256::repeat_byte(0xfe)),
        bundle_id: 0,
        block_ref,
        success: true,
        revert_reason: None,
        token_deltas: Vec::new(),
        approval_deltas: Vec::new(),
        dual_valuation: dual.clone(),
        gas_breakdown: GasBreakdown {
            chain: Chain::Base,
            tx_gas_used: 218_400,
            gas_limit: 260_000,
            base_fee_wei: String::from("10000000"),
            priority_fee_wei: String::from("2000000"),
            effective_gas_price_wei: String::from("12000000"),
            execution_fee_wei: String::from("2620800000000"),
            l1_data_fee_wei: String::from("14200000000000"),
            operator_fee_wei: String::from("420000000000"),
            total_native_fee_wei: String::from("17240800000000"),
            total_fee_base_raw: String::from("4820000"),
        },
        decoded_events: Vec::new(),
        state_diff_summary: StateDiffSummary {
            touched_accounts: 4,
            storage_writes: 6,
            emitted_logs: 3,
        },
        risk_alerts: Vec::new(),
        approval_digest,
        certificate: Some(SimulationCertificate {
            execution_id: exec_id,
            approval_digest,
            block_ref,
            mandate_hash,
            expires_at_unix_secs: expires_at,
            simulation_outcome_digest: outcome_digest,
        }),
    };
    let resolved_base = ResolvedBaseCurrency {
        asset_id: base_usdc,
        symbol: "USDC",
        decimals: 6,
    };
    let screen = render_safety_screen(
        &bundle,
        &report,
        &dual,
        resolved_base,
        AsyncExecutionStrategy::ParallelPreAsync,
        SafetyScreenGate {
            provenance: SafetyScreenProvenance {
                simulation_mode: SimulationMode::OfflineWitness,
                guard_status: GuardVerificationStatus::VerifiedOnchain,
            },
            requested: RequestedExecution::SimulateOnly,
        },
        style,
    );
    files.insert(
        String::from("docs/snippets/golden/safety-6zone.txt"),
        screen,
    );

    // 3. Golden miette diagnostic span (E3023: ERC-721 CLMM NFT passed into ERC-20 Pendle SY).
    let bad_hcl = r#"workspace "e3023_demo" {
  schema_version = "1.0.0"
  base_currency  = asset.usdc_base
  owner          = "0x1111111111111111111111111111111111111111"
}

asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

asset "aero_nft" {
  chain            = "base"
  address          = "0x827922686190790b37229fd06084350E74485b72"
  decimals         = 0
  symbol           = "AERO-POS"
  receipt_standard = "erc721_nft"
}

position "clmm_lp" {
  chain            = "base"
  protocol         = "aerodrome_slipstream"
  receipt_standard = "erc721_nft"
  receipt_asset    = asset.aero_nft
}

position "pendle_wrap" {
  parent           = position.clmm_lp
  chain            = "base"
  protocol         = "pendle_v4"
  receipt_standard = "erc20_fungible"
  receipt_asset    = asset.usdc_base
}
"#;
    let source_file = SourceFile::new(FileId(0), "invalid_e3023.hcl", bad_hcl)
        .map_err(|e| format!("failed creating SourceFile for golden diagnostic: {e}"))?;
    let bad_outcome = compile_str(
        "invalid_e3023.hcl",
        bad_hcl,
        None,
        &CompileOptions::default(),
    );
    let rendered_diag = render_envelope(
        &bad_outcome.diagnostics,
        &source_file,
        RenderTheme::UnicodeNoColor,
    );
    files.insert(
        String::from("docs/snippets/golden/miette-diagnostic.txt"),
        rendered_diag,
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Internal governance id prefixes that must never reach public reference pages.
    const GOVERNANCE_PREFIXES: [&str; 4] = ["INV-", "ADR-", "SPEC-", "FC-"];

    fn governance_ids(text: &str) -> Vec<String> {
        let mut found = Vec::new();
        for prefix in GOVERNANCE_PREFIXES {
            for (idx, _) in text.match_indices(prefix) {
                let standalone = text
                    .get(..idx)
                    .and_then(|before| before.chars().next_back())
                    .is_none_or(|c| !c.is_ascii_alphanumeric());
                let rest = text.get(idx.saturating_add(prefix.len())..).unwrap_or("");
                let numbered = rest
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit() || c.is_ascii_uppercase());
                if standalone && numbered {
                    found.push(text.get(idx..).unwrap_or("").chars().take(12).collect());
                }
            }
        }
        found
    }

    fn render_cli_pages() -> GeneratedFiles {
        let root = Cli::command();
        let mut files = GeneratedFiles::new();
        let mut names = Vec::new();
        for sub in root.get_subcommands().filter(|s| s.get_name() != "help") {
            names.push(sub.get_name().to_owned());
            emit_subcommand_mdx(sub, &mut files).expect("subcommand page renders");
        }
        emit_cli_index_mdx(&root, &names, &HpmProjectConfig::default(), &mut files)
            .expect("CLI overview renders");
        files
    }

    #[test]
    fn every_subcommand_has_a_command_doc_and_no_doc_is_stale() {
        let root = Cli::command();
        let names: Vec<&str> = root
            .get_subcommands()
            .map(Command::get_name)
            .filter(|n| *n != "help")
            .collect();
        for name in &names {
            assert!(
                command_doc(name).is_some(),
                "add a CommandDoc entry for `hpm {name}`"
            );
        }
        for doc in COMMAND_DOCS {
            assert!(
                names.contains(&doc.name),
                "stale CommandDoc for removed subcommand `hpm {}`",
                doc.name
            );
            assert!(
                doc.summary.len() <= 160 && !doc.summary.contains([':', '#']),
                "CommandDoc summary for `hpm {}` must be one line of at most 160 chars \
                 without `:` or `#`",
                doc.name
            );
        }
    }

    #[test]
    fn every_arg_doc_targets_a_live_argument_with_its_values() {
        let root = Cli::command();
        for doc in ARG_DOCS {
            let cmds: Vec<&Command> = match doc.command {
                GLOBAL => vec![&root],
                ANY => root.get_subcommands().collect(),
                name => root.find_subcommand(name).into_iter().collect(),
            };
            assert!(
                !cmds.is_empty(),
                "ArgDoc names unknown command `{}`",
                doc.command
            );
            let args: Vec<&Arg> = cmds
                .iter()
                .filter_map(|cmd| cmd.get_arguments().find(|a| a.get_id() == doc.id))
                .collect();
            assert!(
                !args.is_empty(),
                "stale ArgDoc `{}`/`{}` matches no clap argument",
                doc.command,
                doc.id
            );
            for arg in args {
                let help = arg.get_help().map_or_default(ToString::to_string);
                for value in doc.values {
                    assert!(
                        help.contains(&format!("`{value}`")),
                        "ArgDoc `{}`/`{}` lists value `{value}` missing from the clap help",
                        doc.command,
                        doc.id
                    );
                }
            }
            assert!(
                doc.note.is_empty()
                    || (doc
                        .note
                        .starts_with(|c: char| c.is_ascii_uppercase() || c == '`')
                        && doc.note.ends_with('.')),
                "ArgDoc `{}`/`{}` note must be one full sentence",
                doc.command,
                doc.id
            );
        }
    }

    #[test]
    fn every_exit_code_doc_names_a_live_exit_code() {
        for doc in EXIT_CODE_DOCS {
            assert!(
                EXIT_CODES.iter().any(|ec| ec.name == doc.name),
                "stale ExitCodeDoc `{}`",
                doc.name
            );
        }
    }

    /// Text outside inline code spans.
    fn prose(line: &str) -> String {
        line.split('`')
            .enumerate()
            .filter(|(idx, _)| idx % 2 == 0)
            .map(|(_, part)| part)
            .collect()
    }

    #[test]
    fn cli_detail_lists_are_short_with_one_sentence_per_item() {
        for (path, content) in &render_cli_pages() {
            let mut run = 0_usize;
            for line in content.lines() {
                if line.starts_with("- ") {
                    run = run.saturating_add(1);
                    assert!(run <= 6, "{path}: list has more than 6 items at: {line}");
                    assert!(
                        !prose(line).trim_end_matches('.').contains(". "),
                        "{path}: list item has more than one sentence: {line}"
                    );
                } else {
                    run = 0;
                }
            }
        }
    }

    #[test]
    fn cli_pages_list_every_flag_env_var_exit_code_and_vendor() {
        let files = render_cli_pages();
        let root = Cli::command();
        let index = files
            .get("docs/pages/reference/cli/index.mdx")
            .expect("CLI overview generated");
        for arg in documented_args(&root, ArgScope::Root) {
            let label = code_cell(&arg_label(arg));
            assert!(
                index.contains(&label),
                "overview misses global flag {label}"
            );
            if let Some(env) = arg.get_env() {
                let env = code_cell(&env.to_string_lossy());
                assert!(index.contains(&env), "overview misses env var {env}");
            }
        }
        for ec in EXIT_CODES {
            assert!(
                index.contains(&format!("| `{}` | `{}` |", ec.code, ec.name)),
                "overview misses exit code {}",
                ec.code
            );
        }
        assert!(
            index.contains(&format!("{}.", BANNED_NON_RPC_HOSTS.join(", "))),
            "overview misses the blocked vendor list"
        );
        for sub in root.get_subcommands().filter(|s| s.get_name() != "help") {
            let path = format!(
                "docs/pages/reference/cli/{}.mdx",
                subcommand_slug(sub.get_name())
            );
            let page = files.get(&path).expect("subcommand page generated");
            for arg in documented_args(sub, ArgScope::Subcommand) {
                let label = code_cell(&arg_label(arg));
                assert!(page.contains(&label), "{path} misses {label}");
            }
        }
    }

    #[test]
    fn cli_pages_are_plain() {
        for (path, content) in &render_cli_pages() {
            let ids = governance_ids(content);
            assert!(ids.is_empty(), "{path} leaks governance ids: {ids:?}");
            for line in content.lines() {
                if let Some(desc) = line.strip_prefix("description: ") {
                    assert!(desc.chars().count() <= 160, "{path}: description too long");
                }
                if line.starts_with('#') {
                    assert!(
                        !line.contains(['`', '(']),
                        "{path}: heading has code or parentheses: {line}"
                    );
                }
                for (idx, span) in line.split('`').enumerate() {
                    assert!(
                        idx % 2 == 0 || !span.contains("&lt;") && !span.contains("\\{"),
                        "{path}: HTML entity or MDX escape inside a code span renders literally: {line}"
                    );
                }
            }
        }
    }

    #[test]
    fn accepted_values_render_one_code_span_each() {
        let root = Cli::command();
        let format = root
            .get_arguments()
            .find(|a| a.get_id() == "format")
            .expect("global --format flag");
        assert_eq!(
            description_cell(GLOBAL, format),
            "Output format: `human`, `json`, `ndjson`, `compact`",
            "values follow the short text, one code span per value"
        );
        assert_eq!(
            table_description(GLOBAL, format),
            "Output format: `human`, `json`, `ndjson`, `compact` (default `human`)",
            "the default follows the description"
        );
        assert!(
            detail_line(GLOBAL, format).is_some_and(|l| !l.contains("Accepts")),
            "the detail list carries only the note, never the values again"
        );
    }

    #[test]
    fn option_tables_fold_defaults_into_the_description() {
        let files = render_cli_pages();
        for (path, content) in &files {
            assert!(
                !content.contains("| Default |"),
                "{path}: defaults belong in the description cell"
            );
        }
        let plan = files
            .get("docs/pages/reference/cli/plan.mdx")
            .expect("plan page generated");
        assert!(
            plan.contains("| Option | Description |") && !plan.contains("## Arguments"),
            "plan options are a two-column table and its one positional is a paragraph"
        );
        assert!(
            plan.contains("`<FILE>`: Path to the `.hcl` strategy file to plan."),
            "single positional is described under the usage block"
        );
        let init = files
            .get("docs/pages/reference/cli/init.mdx")
            .expect("init page generated");
        assert!(
            init.contains(
                "| `--backend` | Default execution backend: `weiroll`, `makina`, `multicall3`, `raw_calldata` (default `weiroll`) |"
            ),
            "the default follows the accepted values"
        );
    }

    #[test]
    fn pages_open_with_their_title_as_h1() {
        for (path, content) in &render_cli_pages() {
            let title = content
                .lines()
                .find_map(|l| l.strip_prefix("title: "))
                .expect("frontmatter title");
            assert!(
                content.contains(&format!("\n# {title}\n")),
                "{path}: h1 must match the title `{title}`"
            );
        }
    }

    #[test]
    fn media_control_glyphs_get_text_presentation() {
        assert_eq!(text_glyph("⏸"), "⏸\u{FE0E}", "pause forced to text");
        assert_eq!(text_glyph("●"), "●", "plain glyph untouched");
    }

    #[test]
    fn code_cell_escapes_only_pipes() {
        assert_eq!(
            code_cell("Uint256 | Quantity<AssetId>"),
            "`Uint256 \\| Quantity<AssetId>`",
            "pipes escaped for GFM tables, angle brackets kept literal"
        );
    }
}
