//! Generates CLI reference MDX (`apps/docs/docs/pages/reference/cli/*.mdx`), machine-readable
//! `/data/commands.json` via `clap::CommandFactory`, and deterministic `NO_COLOR=1` offline golden
//! terminal snapshots (`apps/docs/docs/snippets/golden/*.txt`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use alloy_primitives::bytes::Bytes;
use alloy_primitives::{B256, U256, address};
use clap::builder::StyledStr;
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
use hpm_cli::workspace::{
    HpmProjectConfig, HpmRiskConfig, ResolvedBaseCurrency, WorkspaceRegistries,
};
use hpm_domain::{
    AssetId, AsyncExecutionStrategy, BlockRef, Chain, DualValuation, ExecutionTarget, FileId,
    FrictionBreakdown, GasBreakdown, InefficiencyStatus, PlanId, ProgramId, SCHEMA_VERSION,
    SimulationCertificate, SimulationReport, SourceFile, StateDiffSummary, ValuationCompleteness,
    ValuationOutcome,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, SealedTxEnvelope};
use hpm_flow::{FlowDagArena, FlowPlanner, FlowPlannerConfig};
use hpm_hcl::{CompileMode, CompileOptions, RenderTheme, compile_str, render_envelope};

use super::{GeneratedFiles, SearchIndexing, insert_unique, mdx_escape_cell, page_frontmatter};

/// Maps a CLI subcommand name to a non-colliding docs slug (`index` would otherwise overwrite
/// `reference/cli/index.mdx`, which holds the CLI overview page).
pub(super) fn subcommand_slug(name: &str) -> &str {
    if name == "index" { "index-cmd" } else { name }
}

pub(super) fn generate(
    workspace_root: &Path,
    regs: &WorkspaceRegistries,
    files: &mut GeneratedFiles,
) -> Result<Vec<String>, String> {
    let root_cmd = Cli::command();
    let default_cfg = HpmProjectConfig::default();

    let mut subcommand_names = Vec::with_capacity(COMMAND_DOCS.len());
    for sub in root_cmd.get_subcommands() {
        let name = sub.get_name();
        if name == "help" {
            continue;
        }
        subcommand_names.push(name.to_owned());
        emit_subcommand_mdx(sub, files)?;
    }

    emit_commands_json(&root_cmd, &default_cfg, files)?;
    emit_cli_index_mdx(&root_cmd, &subcommand_names, &default_cfg, files)?;
    emit_golden_snippets(workspace_root, regs, files)?;

    Ok(subcommand_names)
}

#[inline]
fn push_indent(out: &mut String, spaces: usize) {
    const SPACES: &str = "                                ";
    let mut rem = spaces;
    while rem > 0 {
        let take = rem.min(SPACES.len());
        if let Some(chunk) = SPACES.get(..take) {
            out.push_str(chunk);
        }
        rem = rem.saturating_sub(take);
    }
}

#[inline]
fn push_json_str(out: &mut String, s: &str) -> Result<(), String> {
    if !s.bytes().any(|b| b < 0x20 || b == b'"' || b == b'\\') {
        out.push('"');
        out.push_str(s);
        out.push('"');
        return Ok(());
    }
    let escaped =
        serde_json::to_string(s).map_err(|e| format!("failed encoding commands.json: {e}"))?;
    out.push_str(&escaped);
    Ok(())
}

#[inline]
fn push_json_styled(
    out: &mut String,
    styled: Option<&StyledStr>,
    scratch: &mut String,
) -> Result<(), String> {
    let Some(s) = styled else {
        out.push_str("\"\"");
        return Ok(());
    };
    scratch.clear();
    let _ = write!(scratch, "{s}");
    push_json_str(out, scratch)
}

#[inline]
fn push_json_opt_str(out: &mut String, opt: Option<&str>) -> Result<(), String> {
    if let Some(s) = opt {
        push_json_str(out, s)
    } else {
        out.push_str("null");
        Ok(())
    }
}

fn push_json_str_iter<'a>(
    out: &mut String,
    items: impl Iterator<Item = Cow<'a, str>>,
    close_indent: usize,
) -> Result<(), String> {
    let mut iter = items.peekable();
    if iter.peek().is_none() {
        out.push_str("[]");
        return Ok(());
    }
    let item_indent = close_indent.saturating_add(2);
    out.push_str("[\n");
    for (idx, item) in iter.enumerate() {
        if idx > 0 {
            out.push_str(",\n");
        }
        push_indent(out, item_indent);
        push_json_str(out, item.as_ref())?;
    }
    out.push('\n');
    push_indent(out, close_indent);
    out.push(']');
    Ok(())
}

fn push_json_default_cfg(out: &mut String, cfg: &HpmProjectConfig) -> Result<(), String> {
    let HpmProjectConfig {
        schema_version,
        erpc_url,
        chains,
        base_currency,
        default_backend,
        async_strategy,
        risk:
            HpmRiskConfig {
                max_slippage_bps,
                inefficiency_warn_bps,
                max_net_loss_block_bps,
                require_verified_codehash,
            },
    } = cfg;
    out.push_str("{\n    \"async_strategy\": ");
    push_json_str(out, async_strategy)?;
    out.push_str(",\n    \"base_currency\": ");
    push_json_str(out, base_currency)?;
    out.push_str(",\n    \"chains\": ");
    push_json_str_iter(out, chains.iter().map(|c| Cow::Borrowed(c.as_str())), 4)?;
    out.push_str(",\n    \"default_backend\": ");
    push_json_str(out, default_backend)?;
    out.push_str(",\n    \"erpc_url\": ");
    push_json_str(out, erpc_url)?;
    let _ = write!(
        out,
        ",\n    \"risk\": {{\n      \"inefficiency_warn_bps\": {inefficiency_warn_bps},\n      \"max_net_loss_block_bps\": {max_net_loss_block_bps},\n      \"max_slippage_bps\": {max_slippage_bps},\n      \"require_verified_codehash\": {require_verified_codehash}\n    }},\n    \"schema_version\": "
    );
    push_json_str(out, schema_version)?;
    out.push_str("\n  }");
    Ok(())
}

fn push_json_arg(
    out: &mut String,
    arg: &Arg,
    indent: usize,
    scratch: &mut String,
) -> Result<(), String> {
    let field_indent = indent.saturating_add(2);
    push_indent(out, indent);
    out.push_str("{\n");

    push_indent(out, field_indent);
    out.push_str("\"defaults\": ");
    push_json_str_iter(
        out,
        arg.get_default_values().iter().map(|v| v.to_string_lossy()),
        field_indent,
    )?;

    out.push_str(",\n");
    push_indent(out, field_indent);
    out.push_str("\"env\": ");
    let env_cow = arg.get_env().map(std::ffi::OsStr::to_string_lossy);
    push_json_opt_str(out, env_cow.as_deref())?;

    out.push_str(",\n");
    push_indent(out, field_indent);
    out.push_str(if arg.is_global_set() {
        "\"global\": true,\n"
    } else {
        "\"global\": false,\n"
    });

    push_indent(out, field_indent);
    out.push_str("\"help\": ");
    push_json_styled(out, arg.get_help(), scratch)?;

    out.push_str(",\n");
    push_indent(out, field_indent);
    out.push_str("\"id\": ");
    push_json_str(out, arg.get_id().as_str())?;

    out.push_str(",\n");
    push_indent(out, field_indent);
    out.push_str("\"long\": ");
    if let Some(l) = arg.get_long() {
        scratch.clear();
        scratch.push_str("--");
        scratch.push_str(l);
        push_json_str(out, scratch)?;
    } else {
        out.push_str("null");
    }

    out.push_str(",\n");
    push_indent(out, field_indent);
    out.push_str(if arg.is_positional() {
        "\"positional\": true,\n"
    } else {
        "\"positional\": false,\n"
    });

    push_indent(out, field_indent);
    out.push_str("\"possible_values\": ");
    let possible_vals = arg.get_possible_values();
    push_json_str_iter(
        out,
        possible_vals
            .iter()
            .filter(|v| !v.is_hide_set())
            .map(|v| Cow::Borrowed(v.get_name())),
        field_indent,
    )?;

    out.push_str(",\n");
    push_indent(out, field_indent);
    out.push_str(if arg.is_required_set() {
        "\"required\": true,\n"
    } else {
        "\"required\": false,\n"
    });

    push_indent(out, field_indent);
    out.push_str("\"short\": ");
    if let Some(s) = arg.get_short() {
        scratch.clear();
        scratch.push('-');
        scratch.push(s);
        push_json_str(out, scratch)?;
    } else {
        out.push_str("null");
    }

    out.push('\n');
    push_indent(out, indent);
    out.push('}');
    Ok(())
}

fn push_json_command(
    out: &mut String,
    cmd: &Command,
    indent: usize,
    scratch: &mut String,
) -> Result<(), String> {
    let field_indent = indent.saturating_add(2);
    let child_indent = indent.saturating_add(4);
    push_indent(out, indent);
    out.push_str("{\n");

    push_indent(out, field_indent);
    out.push_str("\"about\": ");
    push_json_styled(out, cmd.get_about(), scratch)?;

    out.push_str(",\n");
    push_indent(out, field_indent);
    out.push_str("\"args\": ");
    let mut args = cmd
        .get_arguments()
        .filter(|a| {
            !a.is_hide_set()
                && !a.is_global_set()
                && a.get_id() != "help"
                && a.get_id() != "version"
        })
        .peekable();
    if args.peek().is_none() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (idx, arg) in args.enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            push_json_arg(out, arg, child_indent, scratch)?;
        }
        out.push('\n');
        push_indent(out, field_indent);
        out.push(']');
    }

    out.push_str(",\n");
    push_indent(out, field_indent);
    out.push_str("\"name\": ");
    push_json_str(out, cmd.get_name())?;

    out.push_str(",\n");
    push_indent(out, field_indent);
    out.push_str("\"subcommands\": ");
    let mut subs = cmd
        .get_subcommands()
        .filter(|s| s.get_name() != "help")
        .peekable();
    if subs.peek().is_none() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (idx, sub) in subs.enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            push_json_command(out, sub, child_indent, scratch)?;
        }
        out.push('\n');
        push_indent(out, field_indent);
        out.push(']');
    }

    out.push('\n');
    push_indent(out, indent);
    out.push('}');
    Ok(())
}

fn emit_commands_json(
    root_cmd: &Command,
    default_cfg: &HpmProjectConfig,
    files: &mut GeneratedFiles,
) -> Result<(), String> {
    let mut out = String::with_capacity(48_000);
    let mut scratch = String::with_capacity(256);
    out.push_str("{\n  \"about\": ");
    push_json_styled(&mut out, root_cmd.get_about(), &mut scratch)?;

    out.push_str(",\n  \"banned_non_rpc_hosts\": ");
    push_json_str_iter(
        &mut out,
        BANNED_NON_RPC_HOSTS.iter().map(|h| Cow::Borrowed(*h)),
        2,
    )?;

    out.push_str(",\n  \"binary\": ");
    push_json_str(&mut out, root_cmd.get_name())?;

    out.push_str(",\n  \"default_hpm_toml\": ");
    push_json_default_cfg(&mut out, default_cfg)?;

    out.push_str(",\n  \"exit_codes\": ");
    if EXIT_CODES.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (idx, ec) in EXIT_CODES.iter().enumerate() {
            out.push_str(if idx > 0 { ",\n" } else { "" });
            let _ = write!(
                out,
                "    {{\n      \"code\": {},\n      \"description\": ",
                ec.code
            );
            push_json_str(&mut out, ec.description)?;
            out.push_str(",\n      \"name\": ");
            push_json_str(&mut out, ec.name)?;
            out.push_str("\n    }");
        }
        out.push_str("\n  ]");
    }

    out.push_str(",\n  \"global_args\": ");
    let mut global_args = root_cmd
        .get_arguments()
        .filter(|a| !a.is_hide_set() && a.get_id() != "help" && a.get_id() != "version")
        .peekable();
    if global_args.peek().is_none() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (idx, arg) in global_args.enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            push_json_arg(&mut out, arg, 4, &mut scratch)?;
        }
        out.push_str("\n  ]");
    }

    out.push_str(",\n  \"schema_version\": ");
    push_json_str(&mut out, SCHEMA_VERSION)?;

    out.push_str(",\n  \"subcommands\": ");
    let mut subs = root_cmd
        .get_subcommands()
        .filter(|s| s.get_name() != "help")
        .peekable();
    if subs.peek().is_none() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (idx, sub) in subs.enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            push_json_command(&mut out, sub, 4, &mut scratch)?;
        }
        out.push_str("\n  ]");
    }

    out.push_str("\n}\n");
    files.insert(String::from("docs/public/data/commands.json"), out);
    Ok(())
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

#[inline]
fn push_mdx_escaped(out: &mut String, raw: &str) {
    if !raw
        .bytes()
        .any(|b| matches!(b, b'|' | b'\n' | b'\r' | b'<' | b'>' | b'{' | b'}'))
    {
        out.push_str(raw);
        return;
    }
    out.push_str(&mdx_escape_cell(raw));
}

#[inline]
fn push_value_name(out: &mut String, arg: &Arg) {
    if let Some(v) = arg.get_value_names().and_then(<[_]>::first) {
        out.push_str(v.as_str());
    } else {
        for b in arg.get_id().as_str().bytes() {
            out.push(char::from(b.to_ascii_uppercase()));
        }
    }
}

/// Appends the argument's name as a reader types it, without its value placeholder
/// (`--backend`, `<FILE>`).
#[inline]
fn push_arg_name(out: &mut String, arg: &Arg) {
    if arg.is_positional() {
        let (open, close) = if arg.is_required_set() {
            ('<', '>')
        } else {
            ('[', ']')
        };
        out.push(open);
        push_value_name(out, arg);
        out.push(close);
        return;
    }
    if let Some(l) = arg.get_long() {
        out.push_str("--");
        out.push_str(l);
    } else if let Some(s) = arg.get_short() {
        out.push('-');
        out.push(s);
    }
}

/// Appends the argument's table label: both forms for options with a short alias (`-c, --config`).
#[inline]
fn push_arg_label(out: &mut String, arg: &Arg) {
    if let (false, Some(s), Some(l)) = (arg.is_positional(), arg.get_short(), arg.get_long()) {
        out.push('-');
        out.push(s);
        out.push_str(", --");
        out.push_str(l);
    } else {
        push_arg_name(out, arg);
    }
}

/// Wraps `raw` in a Markdown code span for a GFM table cell.
///
/// Only `|` needs escaping there (GFM unescapes `\|` even inside code). MDX keeps code spans
/// literal, so `<`, `{`, and entities must stay raw or they render as `&lt;` text.
#[inline]
fn push_code_cell(out: &mut String, raw: &str) {
    out.push('`');
    if raw.bytes().any(|b| matches!(b, b'|' | b'\n' | b'\r')) {
        for ch in raw.chars() {
            match ch {
                '|' => out.push_str("\\|"),
                '\n' | '\r' => out.push(' '),
                other => out.push(other),
            }
        }
    } else {
        out.push_str(raw);
    }
    out.push('`');
}

#[inline]
fn push_arg_label_cell(out: &mut String, arg: &Arg, scratch: &mut String) {
    scratch.clear();
    push_arg_label(scratch, arg);
    push_code_cell(out, scratch);
}

#[inline]
fn push_default_values_clause(out: &mut String, arg: &Arg) {
    let defaults = arg.get_default_values();
    if defaults.is_empty() {
        return;
    }
    out.push_str(" (default ");
    for (idx, v) in defaults.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        match v.to_str() {
            Some(s) => push_code_cell(out, s),
            None => push_code_cell(out, &v.to_string_lossy()),
        }
    }
    out.push(')');
}

/// Appends the description for `arg`: its short text, then its accepted values after a colon (one
/// code span per value, so no literal grows past a phone line), then "repeatable" for options
/// that may be passed more than once.
fn push_description_cell(out: &mut String, arg: &Arg, doc: Option<&ArgDoc>, scratch: &mut String) {
    let desc_start = out.len();
    if let Some(d) = doc {
        out.push_str(d.short);
    } else if let Some(help) = arg.get_help() {
        scratch.clear();
        let _ = write!(scratch, "{help}");
        push_mdx_escaped(out, scratch);
    }
    if let Some(d) = doc
        && !d.values.is_empty()
    {
        out.push_str(": ");
        for (idx, v) in d.values.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            push_code_cell(out, v);
        }
    } else if arg.get_action().takes_values() {
        let mut possible = arg
            .get_possible_values()
            .into_iter()
            .filter(|v| !v.is_hide_set())
            .peekable();
        if possible.peek().is_some() {
            out.push_str(": ");
            for (idx, v) in possible.enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                push_code_cell(out, v.get_name());
            }
        }
    }
    if matches!(arg.get_action(), ArgAction::Append)
        && out
            .get(desc_start..)
            .is_none_or(|s| !s.contains("repeatable"))
    {
        out.push_str("; repeatable");
    }
}

/// Appends the table cell for `arg`: "Required. " for a required argument, then its description,
/// then "(default …)" when it has defaults. Folding these into the description keeps every
/// argument table at two columns.
fn push_table_description(out: &mut String, arg: &Arg, doc: Option<&ArgDoc>, scratch: &mut String) {
    if arg.is_required_set() {
        out.push_str("Required. ");
    }
    push_description_cell(out, arg, doc, scratch);
    push_default_values_clause(out, arg);
}

/// Appends the detail list under a table, followed by a blank line.
fn push_arg_details(out: &mut String, details: &[(&Arg, &'static str)]) {
    if !details.is_empty() {
        out.push('\n');
        for &(arg, note) in details {
            out.push_str("- `");
            push_arg_name(out, arg);
            out.push_str("`: ");
            out.push_str(note);
            out.push('\n');
        }
    }
    out.push('\n');
}

/// Renders a `## {heading}` table for a subcommand's `args` plus its detail list.
///
/// The table always has two columns: defaults and "Required." live in the description cell.
fn push_arg_table(
    out: &mut String,
    command: &str,
    args: &[&Arg],
    heading: &str,
    key: &str,
    scratch: &mut String,
) {
    out.push_str("## ");
    out.push_str(heading);
    out.push_str("\n\n| ");
    out.push_str(key);
    out.push_str(" | Description |\n| :--- | :--- |\n");
    let mut details: Vec<(&Arg, &'static str)> = Vec::new();
    for &arg in args {
        let doc = arg_doc(command, arg.get_id().as_str());
        out.push_str("| ");
        push_arg_label_cell(out, arg, scratch);
        out.push_str(" | ");
        push_table_description(out, arg, doc, scratch);
        out.push_str(" |\n");
        if let Some(d) = doc
            && !d.note.is_empty()
        {
            details.push((arg, d.note));
        }
    }
    push_arg_details(out, &details);
}

/// Describes a subcommand's only positional argument in one paragraph instead of a table:
/// "`[DIR]`: Directory to scaffold (default `.`). Receives ...".
fn push_single_positional(out: &mut String, command: &str, arg: &Arg, scratch: &mut String) {
    let doc = arg_doc(command, arg.get_id().as_str());
    push_arg_label_cell(out, arg, scratch);
    out.push_str(": ");
    let desc_start = out.len();
    push_description_cell(out, arg, doc, scratch);
    while out.len() > desc_start && out.ends_with('.') {
        out.pop();
    }
    push_default_values_clause(out, arg);
    out.push('.');
    if let Some(d) = doc
        && !d.note.is_empty()
    {
        out.push(' ');
        out.push_str(d.note);
    }
    out.push_str("\n\n");
}

fn push_global_flags(out: &mut String, root_cmd: &Command, scratch: &mut String) {
    out.push_str(
        "## Global flags\n\n\
         Global flags work with every command. Most can also be set through an environment variable.\n\n\
         | Flag | Env var | Description |\n\
         | :--- | :--- | :--- |\n",
    );
    let mut details: Vec<(&Arg, &'static str)> = Vec::new();
    for arg in root_cmd
        .get_arguments()
        .filter(|a| !a.is_hide_set() && a.get_id() != "help" && a.get_id() != "version")
    {
        let doc = arg_doc(GLOBAL, arg.get_id().as_str());
        out.push_str("| ");
        push_arg_label_cell(out, arg, scratch);
        out.push_str(" | ");
        if let Some(e) = arg.get_env() {
            match e.to_str() {
                Some(s) => push_code_cell(out, s),
                None => push_code_cell(out, &e.to_string_lossy()),
            }
        }
        out.push_str(" | ");
        push_table_description(out, arg, doc, scratch);
        out.push_str(" |\n");
        if let Some(d) = doc
            && !d.note.is_empty()
        {
            details.push((arg, d.note));
        }
    }
    push_arg_details(out, &details);
}

fn push_exit_codes_and_glyphs(out: &mut String) {
    out.push_str("## Exit codes\n\n| Code | Name | Meaning |\n| :--- | :--- | :--- |\n");
    for ec in EXIT_CODES {
        let _ = write!(out, "| `{}` | `{}` | ", ec.code, ec.name);
        if let Some(d) = EXIT_CODE_DOCS.iter().find(|d| d.name == ec.name) {
            out.push_str(d.meaning);
        } else {
            push_mdx_escaped(out, ec.description.trim_end_matches('.'));
        }
        out.push_str(" |\n");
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
        out.push_str("| ");
        push_text_glyph(out, glyph);
        out.push_str(" | ");
        out.push_str(meaning);
        out.push_str(" |\n");
    }
}

/// Appends `glyph` as plain body text, forcing text presentation (U+FE0E) for media-control
/// symbols such as `⏸` that many platforms otherwise draw as a color emoji.
fn push_text_glyph(out: &mut String, glyph: &str) {
    out.push_str(glyph);
    let emoji_default = glyph
        .chars()
        .any(|c| (0x23E9_u32..=0x23FA_u32).contains(&u32::from(c)));
    if emoji_default
        && let Some(vs) = char::from_u32(0xFE0E)
        && !glyph.contains(vs)
    {
        out.push(vs);
    }
}

fn is_plain_toml_str(s: &str) -> bool {
    !s.bytes()
        .any(|b| b < 0x20 || b == 0x7F || b == b'"' || b == b'\\')
}

fn push_default_hpm_toml(out: &mut String, cfg: &HpmProjectConfig) -> Result<(), String> {
    let HpmProjectConfig {
        schema_version,
        erpc_url,
        chains,
        base_currency,
        default_backend,
        async_strategy,
        risk:
            HpmRiskConfig {
                max_slippage_bps,
                inefficiency_warn_bps,
                max_net_loss_block_bps,
                require_verified_codehash,
            },
    } = cfg;
    let all_plain = is_plain_toml_str(schema_version)
        && is_plain_toml_str(erpc_url)
        && is_plain_toml_str(base_currency)
        && is_plain_toml_str(default_backend)
        && is_plain_toml_str(async_strategy)
        && chains.iter().all(|c| is_plain_toml_str(c));
    if !all_plain {
        let toml_example = toml::to_string_pretty(cfg)
            .map_err(|e| format!("failed encoding default hpm.toml: {e}"))?;
        out.push_str(&toml_example);
        return Ok(());
    }
    let _ = writeln!(out, "schema_version = \"{schema_version}\"");
    let _ = writeln!(out, "erpc_url = \"{erpc_url}\"");
    if chains.is_empty() {
        out.push_str("chains = []\n");
    } else {
        out.push_str("chains = [\n");
        for chain in chains {
            let _ = writeln!(out, "    \"{chain}\",");
        }
        out.push_str("]\n");
    }
    let _ = writeln!(out, "base_currency = \"{base_currency}\"");
    let _ = writeln!(out, "default_backend = \"{default_backend}\"");
    let _ = writeln!(out, "async_strategy = \"{async_strategy}\"");
    let _ = writeln!(out, "\n[risk]");
    let _ = writeln!(out, "max_slippage_bps = {max_slippage_bps}");
    let _ = writeln!(out, "inefficiency_warn_bps = {inefficiency_warn_bps}");
    let _ = writeln!(out, "max_net_loss_block_bps = {max_net_loss_block_bps}");
    let _ = writeln!(
        out,
        "require_verified_codehash = {require_verified_codehash}"
    );
    Ok(())
}

fn emit_cli_index_mdx(
    root_cmd: &Command,
    subcommands: &[String],
    default_cfg: &HpmProjectConfig,
    files: &mut GeneratedFiles,
) -> Result<(), String> {
    let mut out = String::with_capacity(12_288);
    let mut scratch = String::with_capacity(256);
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
        out.push_str("| [`hpm ");
        out.push_str(name);
        out.push_str("`](/reference/cli/");
        out.push_str(slug);
        out.push_str(") | ");
        if let Some(doc) = command_doc(name) {
            out.push_str(doc.purpose);
            out.push_str(" | ");
            out.push_str(doc.api);
            out.push_str(" | ");
            out.push_str(doc.ui);
            out.push_str(" |\n");
        } else {
            if let Some(about) = root_cmd.find_subcommand(name).and_then(Command::get_about) {
                scratch.clear();
                let _ = write!(scratch, "{about}");
                push_mdx_escaped(&mut out, &scratch);
            }
            out.push_str(" | — | — |\n");
        }
    }

    out.push_str(
        "\nNo command takes a private key, mnemonic, or passphrase as a flag. \
         [`hpm execute`](/reference/cli/execute) signs with an encrypted keystore or exports unsigned transactions.\n\n",
    );
    push_global_flags(&mut out, root_cmd, &mut scratch);
    push_exit_codes_and_glyphs(&mut out);

    out.push_str("\n## Default configuration\n\nDefault values for `hpm.toml`:\n\n```toml\n");
    push_default_hpm_toml(&mut out, default_cfg)?;
    out.push_str(
        "```\n\n\
         ## Blocked data vendors\n\n\
         `hpm` reads chain state only over RPC. \
         It rejects any RPC URL that contains one of these host patterns and exits with code 5 before opening a socket.\n\n",
    );
    for (idx, host) in BANNED_NON_RPC_HOSTS.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(host);
    }
    out.push_str(".\n\nGenerated from the `hpm` CLI definition.\n");

    insert_unique(
        files,
        String::from("docs/pages/reference/cli/index.mdx"),
        out,
    )?;
    Ok(())
}

fn push_usage_line(out: &mut String, cmd: &Command, local_args: &[&Arg]) {
    out.push_str("hpm ");
    out.push_str(cmd.get_name());
    out.push_str(" [OPTIONS]");
    for &arg in local_args {
        if !arg.is_positional() && arg.is_required_set() {
            out.push(' ');
            push_arg_name(out, arg);
            out.push_str(" <");
            push_value_name(out, arg);
            out.push('>');
        }
    }
    for arg in cmd.get_positionals().filter(|a| !a.is_hide_set()) {
        out.push(' ');
        push_arg_name(out, arg);
    }
    if cmd.get_subcommands().any(|s| s.get_name() != "help") {
        out.push_str(" <COMMAND>");
    }
}

fn emit_subcommand_mdx(cmd: &Command, files: &mut GeneratedFiles) -> Result<(), String> {
    let name = cmd.get_name();
    let slug = subcommand_slug(name);
    let doc = command_doc(name);
    let mut scratch = String::with_capacity(256);
    let summary: Cow<'_, str> = doc.map_or_else(
        || {
            cmd.get_about()
                .map_or(Cow::Borrowed(""), |about| Cow::Owned(about.to_string()))
        },
        |d| Cow::Borrowed(d.summary),
    );

    scratch.clear();
    for ch in summary.chars() {
        match ch {
            '`' | '#' => {}
            ':' => scratch.push_str(" -"),
            other => scratch.push(other),
        }
    }

    let mut out = String::with_capacity(4096);
    out.push_str(&page_frontmatter(
        &format!("hpm {name}"),
        Some(&scratch),
        SearchIndexing::Indexed,
    ));
    out.push_str("# hpm ");
    out.push_str(name);
    out.push_str("\n\n");
    push_mdx_escaped(&mut out, &summary);
    out.push_str("\n\n");
    if let Some(d) = doc
        && !d.extra.is_empty()
    {
        out.push_str(d.extra);
        out.push_str("\n\n");
    }

    let local_args = documented_args(cmd, ArgScope::Subcommand);
    out.push_str("```bash\n");
    push_usage_line(&mut out, cmd, &local_args);
    out.push_str("\n```\n\n");

    let mut positionals: Vec<&Arg> = Vec::new();
    let mut options: Vec<&Arg> = Vec::with_capacity(local_args.len());
    for arg in local_args {
        if arg.is_positional() {
            positionals.push(arg);
        } else {
            options.push(arg);
        }
    }
    match positionals.as_slice() {
        [] => {}
        [only] => push_single_positional(&mut out, name, only, &mut scratch),
        many => push_arg_table(&mut out, name, many, "Arguments", "Argument", &mut scratch),
    }
    if !options.is_empty() {
        push_arg_table(&mut out, name, &options, "Options", "Option", &mut scratch);
    }
    if let Some(d) = doc
        && !d.footer.is_empty()
    {
        out.push_str(d.footer);
        out.push_str("\n\n");
    }

    let mut nested = cmd
        .get_subcommands()
        .filter(|s| s.get_name() != "help")
        .peekable();
    if nested.peek().is_some() {
        out.push_str("## Subcommands\n\n| Subcommand | Description |\n| :--- | :--- |\n");
        for sub in nested {
            out.push_str("| `hpm ");
            out.push_str(name);
            out.push(' ');
            out.push_str(sub.get_name());
            out.push_str("` | ");
            if let Some(about) = sub.get_about() {
                scratch.clear();
                let _ = write!(scratch, "{about}");
                push_mdx_escaped(&mut out, &scratch);
            }
            out.push_str(" |\n");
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
fn emit_golden_snippets(
    workspace_root: &Path,
    regs: &WorkspaceRegistries,
    files: &mut GeneratedFiles,
) -> Result<(), String> {
    let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);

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

    fn arg_label(arg: &Arg) -> String {
        let mut out = String::new();
        push_arg_label(&mut out, arg);
        out
    }

    fn code_cell(raw: &str) -> String {
        let mut out = String::new();
        push_code_cell(&mut out, raw);
        out
    }

    fn description_cell(command: &str, arg: &Arg) -> String {
        let mut out = String::new();
        let mut scratch = String::new();
        push_description_cell(
            &mut out,
            arg,
            arg_doc(command, arg.get_id().as_str()),
            &mut scratch,
        );
        out
    }

    fn table_description(command: &str, arg: &Arg) -> String {
        let mut out = String::new();
        let mut scratch = String::new();
        push_table_description(
            &mut out,
            arg,
            arg_doc(command, arg.get_id().as_str()),
            &mut scratch,
        );
        out
    }

    fn detail_line(command: &str, arg: &Arg) -> Option<String> {
        let note = arg_doc(command, arg.get_id().as_str()).map_or("", |d| d.note);
        if note.is_empty() {
            return None;
        }
        let mut out = String::from("- `");
        push_arg_name(&mut out, arg);
        out.push_str("`: ");
        out.push_str(note);
        Some(out)
    }

    fn text_glyph(glyph: &str) -> String {
        let mut out = String::new();
        push_text_glyph(&mut out, glyph);
        out
    }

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

    #[test]
    fn direct_commands_json_and_default_toml_match_serde_reference() {
        use serde_json::{Value, json};

        fn ref_arg(arg: &Arg) -> Value {
            json!({
                "id": arg.get_id().as_str(),
                "positional": arg.is_positional(),
                "short": arg.get_short().map(|s| format!("-{s}")),
                "long": arg.get_long().map(|l| format!("--{l}")),
                "required": arg.is_required_set(),
                "global": arg.is_global_set(),
                "env": arg.get_env().map(|e| e.to_string_lossy().into_owned()),
                "defaults": arg
                    .get_default_values()
                    .iter()
                    .map(|v| v.to_string_lossy().into_owned())
                    .collect::<Vec<_>>(),
                "possible_values": arg
                    .get_possible_values()
                    .into_iter()
                    .filter(|v| !v.is_hide_set())
                    .map(|v| v.get_name().to_owned())
                    .collect::<Vec<_>>(),
                "help": arg.get_help().map_or_default(ToString::to_string),
            })
        }

        fn ref_cmd(cmd: &Command) -> Value {
            json!({
                "name": cmd.get_name(),
                "about": cmd.get_about().map_or_default(ToString::to_string),
                "args": cmd
                    .get_arguments()
                    .filter(|a| {
                        !a.is_hide_set()
                            && !a.is_global_set()
                            && a.get_id() != "help"
                            && a.get_id() != "version"
                    })
                    .map(ref_arg)
                    .collect::<Vec<_>>(),
                "subcommands": cmd
                    .get_subcommands()
                    .filter(|s| s.get_name() != "help")
                    .map(ref_cmd)
                    .collect::<Vec<_>>(),
            })
        }

        let root = Cli::command();
        let cfg = HpmProjectConfig::default();
        let mut files = GeneratedFiles::new();
        emit_commands_json(&root, &cfg, &mut files).expect("direct commands.json");
        let direct = files
            .get("docs/public/data/commands.json")
            .expect("commands.json emitted");

        let ref_doc = json!({
            "schema_version": SCHEMA_VERSION,
            "binary": root.get_name(),
            "about": root.get_about().map_or_default(ToString::to_string),
            "global_args": root
                .get_arguments()
                .filter(|a| !a.is_hide_set() && a.get_id() != "help" && a.get_id() != "version")
                .map(ref_arg)
                .collect::<Vec<_>>(),
            "exit_codes": EXIT_CODES
                .iter()
                .map(|ec| json!({"code": ec.code, "name": ec.name, "description": ec.description}))
                .collect::<Vec<_>>(),
            "default_hpm_toml": &cfg,
            "banned_non_rpc_hosts": BANNED_NON_RPC_HOSTS,
            "subcommands": root
                .get_subcommands()
                .filter(|s| s.get_name() != "help")
                .map(ref_cmd)
                .collect::<Vec<_>>(),
        });
        let mut expected = serde_json::to_string_pretty(&ref_doc).expect("ref json");
        expected.push('\n');
        assert_eq!(direct, &expected);

        let mut toml_direct = String::new();
        push_default_hpm_toml(&mut toml_direct, &cfg).expect("direct toml");
        assert_eq!(toml_direct, toml::to_string_pretty(&cfg).expect("ref toml"));

        let mut escaped_cfg = cfg;
        escaped_cfg.erpc_url = String::from("http://host/\"quoted\"\nline");
        let mut toml_fallback = String::new();
        push_default_hpm_toml(&mut toml_fallback, &escaped_cfg).expect("fallback toml");
        assert_eq!(
            toml_fallback,
            toml::to_string_pretty(&escaped_cfg).expect("ref fallback toml")
        );

        let mut json_escaped = String::new();
        push_json_default_cfg(&mut json_escaped, &escaped_cfg).expect("escaped cfg json");
        let parsed: Value = serde_json::from_str(&json_escaped).expect("valid escaped cfg json");
        assert_eq!(
            parsed,
            serde_json::to_value(&escaped_cfg).expect("ref value")
        );
    }
}
