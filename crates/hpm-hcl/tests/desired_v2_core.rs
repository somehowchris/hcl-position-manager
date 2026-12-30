//! Schema 2.0.0 grammar core (design §2.3, §3.1; tasks 14.1 to 14.3):
//! - block kinds resolved by their parent, and the block tree of strategies and provider modules
//!   (`E1001`, `E1200`, `E1201`, `E1209`, `E1211`), including a property test over trees generated
//!   from the grammar tables;
//! - index traversal in the stage-0 evaluator and the multi-segment namespace refusal (`E1210`);
//! - `compile_any` schema dispatch (`E1203`, `E1212`), and every schema 1.x example compiling as
//!   before.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use alloy_primitives::U256;
use hpm_domain::{DiagCode, DiagnosticEnvelope, FileId, SourceFile};
use hpm_hcl::{
    ActionKind, AstArena, BlockId, BlockKind, BlockNode, CompileMode, CompileOptions,
    CompileOutcomeAny, CompiledFile, ConstValue, ExprKind, FileKind, ModuleResolutionPolicy,
    ParseOutput, check_block_tree, compile_any, compile_any_str, compile_str, parse_source,
};
use hpm_registry::ContractRegistry;
use proptest::prelude::{ProptestConfig, Strategy};
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;
use sha2::{Digest, Sha256};

const MAX_TEST_WORKERS: usize = 14;

fn test_worker_count(items: usize) -> usize {
    std::thread::available_parallelism()
        .map_or(1, usize::from)
        .clamp(1, MAX_TEST_WORKERS)
        .min(items.max(1))
}

// ============================================================================
// Helpers
// ============================================================================

fn source(text: &str) -> Result<SourceFile, String> {
    SourceFile::new(FileId(0), "test.hcl", text).map_err(|err| err.to_string())
}

fn parse(text: &str) -> Result<ParseOutput, String> {
    source(text).map(|file| parse_source(&file))
}

/// Parse diagnostics plus the block-tree check of `file`.
fn tree_diagnostics(text: &str, file: FileKind) -> Result<DiagnosticEnvelope, String> {
    let parsed = parse(text)?;
    let mut diagnostics = parsed.diagnostics;
    check_block_tree(&parsed.arena, file, &mut diagnostics);
    Ok(diagnostics)
}

fn codes(diagnostics: &DiagnosticEnvelope) -> Vec<DiagCode> {
    diagnostics.diagnostics.iter().map(|d| d.code).collect()
}

fn count(diagnostics: &DiagnosticEnvelope, code: DiagCode) -> usize {
    diagnostics
        .diagnostics
        .iter()
        .filter(|d| d.code == code)
        .count()
}

/// The source text a diagnostic of `code` points at, one entry per diagnostic.
fn spanned<'a>(text: &'a str, diagnostics: &DiagnosticEnvelope, code: DiagCode) -> Vec<&'a str> {
    diagnostics
        .diagnostics
        .iter()
        .filter(|d| d.code == code)
        .filter_map(|d| d.primary_span)
        .filter_map(|span| {
            let start = usize::try_from(span.start).ok()?;
            let end = usize::try_from(span.end).ok()?;
            text.get(start..end)
        })
        .collect()
}

fn find_block<'a>(
    arena: &'a AstArena,
    ids: &[BlockId],
    keyword: &str,
) -> Result<&'a BlockNode, String> {
    ids.iter()
        .filter_map(|&id| arena.get_block(id))
        .find(|block| arena.resolve(block.ident) == Some(keyword))
        .ok_or_else(|| format!("no `{keyword}` block"))
}

fn top_block<'a>(arena: &'a AstArena, keyword: &str) -> Result<&'a BlockNode, String> {
    find_block(arena, &arena.top_blocks, keyword)
}

fn child<'a>(
    arena: &'a AstArena,
    parent: &BlockNode,
    keyword: &str,
) -> Result<&'a BlockNode, String> {
    find_block(arena, arena.child_blocks(parent.blocks), keyword)
}

const V2_HEADER: &str = r#"
workspace "w" {
  schema_version = "2.0.0"
}
"#;

fn v2(body: &str) -> String {
    format!("{V2_HEADER}{body}")
}

/// A synthetic provider module with one block of every provider kind.
const PROVIDER: &str = r#"
protocol "vault" {
  archetype = "erc4626_vault"
  chains    = ["base"]
}

contract "router_base" {
  registry_ref = "base/router"
}

interface "erc20" {
  abi = "standards/ERC20"
}

deployment "router" {
  base = contract.router_base
}

object "machine" "alpha" {
  vault = contract.router_base
}

resource "position" {
  identity = "bound"
  id_type  = "uint256"
  chains   = ["base"]

  schema {
    asset = { type = "asset", role = "identity" }
  }

  observe {
    read "balance" {
      call   = erc20::balanceOf(self.account)
      target = self.asset
      pin    = observed()
    }
    vars {
      held = read.balance
    }
    discover {
      ids = []
    }
    present = vars.held > 0
    state {
      amount = vars.held
    }
    drift "amount" {
      due = true
    }
  }

  import {
    owned = true
    refuse "dust" {
      when   = read.balance < 10
      reason = "dust"
    }
  }

  action "create" {
    reversibility = reversible()
    quote "preview" {
      call = erc20::balanceOf(self.account)
    }
    vars {
      amount = plan.amount
    }
    precondition "funded" {
      holds  = true
      reason = "funded"
    }
    call "deposit" {
      call = erc20::transfer(self.account, vars.amount)
      bound "deadline" {
        at = plan.deadline
        by = arg("deadline")
      }
    }
    binds {
      id = erc721_minted(contract.router_base)
    }
    verify "balance" {
      call     = erc20::balanceOf(self.account)
      at_least = 1
      reason   = "deposited"
    }
  }

  action "update" "amount" {
    reversibility = reversible()
    settle "claim" {
      gate "unlocked" {
        not_before = pending.included_at
        reason     = "queued"
      }
      call "claim" {
        call = erc20::transfer(self.account, 1)
      }
    }
  }

  action "harvest" {
    reversibility = permanent()
    gate "weekly" {
      not_before = 0
      reason     = "epoch"
    }
    yields_discovered "rewards" {
      # design §3.3's `erc20::Transfer` does not parse as HCL, so the event is a string here
      event    = "erc20::Transfer"
      emitters = {}
      filter   = {}
      asset    = log.emitter
      amount   = log.value
    }
    estimate {
      yields = []
    }
  }

  valuation {
    holdings = []
  }
}

venue "batched" {
  chains     = ["base"]
  pool_kinds = ["clmm"]
  eligibility {
    pool_registered = erc20::balanceOf(pool.address)
  }
  twap {
    call = erc20::balanceOf(pool.address)
    pin  = observed()
  }
  batch {
    target = contract.router_base
    command "swap" {
      id = 1
    }
  }
}

venue "direct" {
  chains     = ["base"]
  pool_kinds = ["clmm"]
  eligibility {
    pool_registered = erc20::balanceOf(pool.address)
  }
  per_leg {
    target = deployment.router
    call   = erc20::transfer(pool.address, 1)
    bound "min_received" {
      by = arg("amount")
    }
  }
}
"#;

// ============================================================================
// 14.1 Block kinds, schemas and the block tree
// ============================================================================

#[test]
fn provider_blocks_resolve_by_their_parent() {
    let parsed = parse(PROVIDER).expect("parse");
    assert!(
        !parsed.diagnostics.has_errors(),
        "provider parses: {:?}",
        codes(&parsed.diagnostics)
    );
    let arena = &parsed.arena;
    let resource = top_block(arena, "resource").expect("top_block");
    assert_eq!(resource.kind, BlockKind::Resource, "resource");
    let observe = child(arena, resource, "observe").expect("child");
    let expect_kinds = |parent: &BlockNode, cases: &[(&str, BlockKind)]| {
        for &(keyword, kind) in cases {
            assert_eq!(
                child(arena, parent, keyword).expect("child").kind,
                kind,
                "`{keyword}`"
            );
        }
    };
    expect_kinds(
        observe,
        &[
            ("read", BlockKind::ReadV2),
            ("vars", BlockKind::Vars),
            ("discover", BlockKind::Discover),
            ("state", BlockKind::State),
            ("drift", BlockKind::Drift),
        ],
    );
    let create = child(arena, resource, "action").expect("child");
    assert_eq!(create.kind, BlockKind::Transition, "action");
    expect_kinds(
        create,
        &[
            ("quote", BlockKind::Quote),
            ("vars", BlockKind::Vars),
            ("precondition", BlockKind::Precondition),
            ("call", BlockKind::Call),
            ("binds", BlockKind::Binds),
            ("verify", BlockKind::Verify),
        ],
    );
    let call = child(arena, create, "call").expect("child");
    assert_eq!(
        child(arena, call, "bound").expect("child").kind,
        BlockKind::Bound,
        "bound"
    );
    let venue = top_block(arena, "venue").expect("top_block");
    let batch = child(arena, venue, "batch").expect("child");
    assert_eq!(batch.kind, BlockKind::Batch, "batch");
    assert_eq!(
        child(arena, batch, "command").expect("child").kind,
        BlockKind::Command,
        "command"
    );
}

#[test]
fn schema_1_blocks_keep_their_kinds() {
    let text = r#"
read "r" {
  chain = "base"
}

call "c" {
  chain = "base"
}

template "t" {
  call "inner" {
    chain = "base"
  }
}

risk_mandate "m" {
  health {
    target_bps = 1
  }
}
"#;
    let parsed = parse(text).expect("parse");
    let arena = &parsed.arena;
    assert_eq!(
        top_block(arena, "read").expect("top_block").kind,
        BlockKind::Read,
        "read"
    );
    assert_eq!(
        top_block(arena, "call").expect("top_block").kind,
        BlockKind::Action(ActionKind::Call),
        "a top-level call stays a schema 1.x action"
    );
    let template = top_block(arena, "template").expect("top_block");
    assert_eq!(
        child(arena, template, "call").expect("child").kind,
        BlockKind::Action(ActionKind::Call),
        "a template body holds schema 1.x actions"
    );
    let mandate = top_block(arena, "risk_mandate").expect("top_block");
    assert_eq!(
        child(arena, mandate, "health").expect("child").kind,
        BlockKind::Health,
        "health"
    );
}

#[test]
fn a_well_formed_provider_module_has_a_clean_block_tree() {
    let diagnostics = tree_diagnostics(PROVIDER, FileKind::Provider).expect("tree_diagnostics");
    assert!(
        diagnostics.diagnostics.is_empty(),
        "unexpected: {:?}",
        diagnostics.diagnostics
    );
}

#[test]
fn a_provider_module_rejects_template_use_and_module_with_e1211() {
    let text = r#"
module "dep" {
  source = "protocols/x/protocol.hcl"
}

template "t" {
}

use "u" {
  template = "t"
}

asset "usdc" {
  chain = "base"
}

zz_unknown "x" {
}

resource "r" {
}
"#;
    let diagnostics = tree_diagnostics(text, FileKind::Provider).expect("tree_diagnostics");
    assert_eq!(
        spanned(text, &diagnostics, DiagCode::E1211),
        ["module", "template", "use", "asset"],
        "E1211 at each strategy block"
    );
    assert_eq!(
        spanned(text, &diagnostics, DiagCode::E1001),
        ["zz_unknown"],
        "unknown top-level block"
    );
    assert_eq!(
        diagnostics.diagnostics.len(),
        5,
        "{:?}",
        codes(&diagnostics)
    );
}

#[test]
fn label_counts_follow_the_label_table_with_e1209() {
    let provider = r#"
resource {
}

object "machine" {
}

object "machine" "alpha" {
}

resource "r" {
  observe "x" {
    drift {
      due = true
    }
  }
  action "update" {
    reversibility = reversible()
  }
  action "create" "extra" {
    reversibility = reversible()
  }
  action "update" "term" {
    reversibility = reversible()
  }
  action "destroy" {
    reversibility = reversible()
  }
}
"#;
    let diagnostics = tree_diagnostics(provider, FileKind::Provider).expect("tree_diagnostics");
    assert_eq!(
        spanned(provider, &diagnostics, DiagCode::E1209),
        [
            "resource",
            "\"machine\"",
            "\"x\"",
            "drift",
            "\"update\"",
            "\"extra\""
        ],
        "E1209 points at the extra label, or at the last label or keyword when one is missing"
    );
    assert_eq!(codes(&diagnostics), [DiagCode::E1209; 6], "only E1209");

    let strategy = v2(r#"
account {
  kind = "eoa"
}

policy "compound" {
  version = "1.0.0"
}

position "p" {
  type = vault.position
  compound "x" {
    trigger {
      mode = "threshold_optimal"
    }
  }
}
"#);
    let diagnostics = tree_diagnostics(&strategy, FileKind::Strategy).expect("tree_diagnostics");
    assert_eq!(
        spanned(&strategy, &diagnostics, DiagCode::E1209),
        ["account", "\"compound\"", "\"x\""],
        "strategy labels"
    );
}

#[test]
fn unknown_nested_blocks_are_e1001_at_every_level() {
    let strategy = v2(r#"
position "p" {
  type = vault.position
  rewards {
  }
  compound {
    extra {
    }
  }
}

policy "compound" "main" {
  trigger {
    mode = "threshold_optimal"
  }
}

risk_mandate "m" {
  health {
    target_bps = 1
  }
  outflow_cap {
    period_secs = 1
  }
  limits {
  }
}
"#);
    let diagnostics = tree_diagnostics(&strategy, FileKind::Strategy).expect("tree_diagnostics");
    assert_eq!(
        spanned(&strategy, &diagnostics, DiagCode::E1001),
        ["rewards", "extra", "limits"],
        "unknown nested blocks inside position, compound and risk_mandate"
    );
    assert_eq!(codes(&diagnostics), [DiagCode::E1001; 3], "only E1001");

    let provider = r#"
resource "r" {
  observe {
    read "x" {
      call = erc20::balanceOf(self.account)
      cache {
      }
    }
    present = true
  }
}
"#;
    let diagnostics = tree_diagnostics(provider, FileKind::Provider).expect("tree_diagnostics");
    assert_eq!(
        spanned(provider, &diagnostics, DiagCode::E1001),
        ["cache"],
        "unknown nested block inside a provider read"
    );
    let message = diagnostics.diagnostics.first().map(|d| d.message.as_str());
    assert_eq!(
        message,
        Some("unknown block `cache` inside `read`"),
        "message names both blocks"
    );
}

#[test]
fn a_strategy_holds_only_desired_state_blocks() {
    let text = v2(r#"
swap "s" {
}

call "c" {
}

use "u" {
}

template "t" {
}

input "i" {
}

var "v" {
}

output "o" {
}

contract "c" {
}

read "r" {
}

portfolio "p" {
}

protocol "x" {
}

discovery {
}

resource "r" {
}

interface "i" {
}

zz_unknown "z" {
}
"#);
    let diagnostics = tree_diagnostics(&text, FileKind::Strategy).expect("tree_diagnostics");
    assert_eq!(
        spanned(&text, &diagnostics, DiagCode::E1200),
        ["swap", "call", "use", "template"],
        "INV-DS-01: verbs, call, use and template"
    );
    assert_eq!(
        spanned(&text, &diagnostics, DiagCode::E1201),
        [
            "input",
            "var",
            "output",
            "contract",
            "read",
            "portfolio",
            "protocol",
            "discovery"
        ],
        "DD-22: every other schema 1.x block, `discovery` (nested in a `protocol`) included"
    );
    assert_eq!(
        spanned(&text, &diagnostics, DiagCode::E1211),
        ["resource", "interface"],
        "provider blocks in a strategy"
    );
    assert_eq!(
        spanned(&text, &diagnostics, DiagCode::E1001),
        ["zz_unknown"],
        "only a word that names no block kind is unknown"
    );
    assert_eq!(
        diagnostics.diagnostics.len(),
        15,
        "{:?}",
        codes(&diagnostics)
    );
}

#[test]
fn a_nested_only_keyword_at_the_top_is_e1201_in_a_strategy_and_e1001_in_a_provider() {
    let body = "health {\n}\n\ncompound {\n}\n\naction \"create\" {\n}\n";
    let text = v2(body);
    let diagnostics = tree_diagnostics(&text, FileKind::Strategy).expect("tree_diagnostics");
    assert_eq!(
        spanned(&text, &diagnostics, DiagCode::E1201),
        ["health", "compound", "action"],
        "a known block in the wrong place (DD-22)"
    );
    assert_eq!(
        diagnostics.diagnostics.len(),
        3,
        "{:?}",
        codes(&diagnostics)
    );

    let diagnostics = tree_diagnostics(body, FileKind::Provider).expect("tree_diagnostics");
    assert_eq!(
        spanned(body, &diagnostics, DiagCode::E1001),
        ["health", "compound", "action"],
        "a provider module keeps `E1001` for a block it does not know at the top"
    );
}

#[test]
fn stray_top_level_attributes_are_e1001() {
    let diagnostics =
        tree_diagnostics("stray = 1\n", FileKind::Provider).expect("tree_diagnostics");
    assert_eq!(codes(&diagnostics), [DiagCode::E1001], "stray attribute");
}

// ============================================================================
// Property: trees generated from the grammar tables
// ============================================================================

/// Labels a block of `kind` takes, restated from design §3.2 and §3.3 (independent of the
/// compiler's table). `choice` picks the action kind of a transition.
fn labels_for(kind: BlockKind, choice: u8) -> Vec<String> {
    let one = |label: &str| vec![format!("\"{label}\"")];
    match kind {
        BlockKind::Policy => vec!["\"compound\"".to_owned(), "\"main\"".to_owned()],
        BlockKind::Object => vec!["\"machine\"".to_owned(), "\"alpha\"".to_owned()],
        BlockKind::Transition => {
            let kinds = [
                "create", "increase", "decrease", "update", "harvest", "destroy",
            ];
            let pick = kinds
                .get(usize::from(choice) % kinds.len())
                .copied()
                .unwrap_or("create");
            if pick == "update" {
                vec!["\"update\"".to_owned(), "\"term\"".to_owned()]
            } else {
                one(pick)
            }
        }
        BlockKind::Locals
        | BlockKind::Health
        | BlockKind::Facet
        | BlockKind::Discovery
        | BlockKind::Params
        | BlockKind::Compound
        | BlockKind::Trigger
        | BlockKind::Distribute
        | BlockKind::OutflowCap
        | BlockKind::Schema
        | BlockKind::Observe
        | BlockKind::State
        | BlockKind::Discover
        | BlockKind::Import
        | BlockKind::Vars
        | BlockKind::Binds
        | BlockKind::Estimate
        | BlockKind::Valuation
        | BlockKind::Eligibility
        | BlockKind::Twap
        | BlockKind::Batch
        | BlockKind::PerLeg => Vec::new(),
        _ => one("name"),
    }
}

#[derive(Clone, Debug)]
struct Node {
    kind: BlockKind,
    labels: Vec<String>,
    children: Vec<Self>,
}

/// Builds a tree below `kind` from `choices`: each step reads how many children a block gets and
/// which nested kind each one is.
fn grow(kind: BlockKind, choices: &mut impl Iterator<Item = u8>, depth: u8) -> Node {
    let first = choices.next().unwrap_or(0);
    let labels = labels_for(kind, first);
    let nested = kind.nested_kinds();
    let mut children = Vec::new();
    if depth < 4 && !nested.is_empty() {
        let fan_out = choices.next().unwrap_or(0) % 3;
        for _ in 0..fan_out {
            let pick = usize::from(choices.next().unwrap_or(0)) % nested.len();
            if let Some(&child_kind) = nested.get(pick) {
                children.push(grow(child_kind, choices, depth.saturating_add(1)));
            }
        }
    }
    Node {
        kind,
        labels,
        children,
    }
}

fn render(node: &Node, out: &mut String) {
    let keyword = node.kind.keyword().unwrap_or("zz_unknown");
    out.push_str(keyword);
    for label in &node.labels {
        out.push(' ');
        out.push_str(label);
    }
    out.push_str(" {\n");
    for child in &node.children {
        render(child, out);
    }
    out.push_str("}\n");
}

/// Whether the parsed block below `block` has the generated tree's kinds at every level.
fn same_kinds(arena: &AstArena, block: &BlockNode, node: &Node) -> bool {
    let children: Vec<&BlockNode> = arena
        .child_blocks(block.blocks)
        .iter()
        .filter_map(|&id| arena.get_block(id))
        .collect();
    block.kind == node.kind
        && children.len() == node.children.len()
        && children
            .iter()
            .zip(&node.children)
            .all(|(parsed, generated)| same_kinds(arena, parsed, generated))
}

/// The top-level blocks of each file kind, restated from design §3.1 and DD-22.
const STRATEGY_TOP: [BlockKind; 9] = [
    BlockKind::Workspace,
    BlockKind::Account,
    BlockKind::Module,
    BlockKind::Asset,
    BlockKind::RiskMandate,
    BlockKind::Recipient,
    BlockKind::Locals,
    BlockKind::Position,
    BlockKind::Policy,
];

const PROVIDER_TOP: [BlockKind; 7] = [
    BlockKind::Protocol,
    BlockKind::Contract,
    BlockKind::Interface,
    BlockKind::Deployment,
    BlockKind::Object,
    BlockKind::Resource,
    BlockKind::Venue,
];

fn generate(file: FileKind, choices: &[u8]) -> Vec<Node> {
    let tops: &[BlockKind] = match file {
        FileKind::Strategy => &STRATEGY_TOP,
        FileKind::Provider => &PROVIDER_TOP,
    };
    let mut stream = choices.iter().copied();
    let count = stream
        .next()
        .map_or(1, |n| usize::from(n % 4).saturating_add(1));
    (0..count)
        .map(|_| {
            let pick = usize::from(stream.next().unwrap_or(0)) % tops.len();
            let top = tops.get(pick).copied().unwrap_or(BlockKind::Resource);
            grow(top, &mut stream, 0)
        })
        .collect()
}

fn render_all(nodes: &[Node]) -> String {
    let mut out = String::new();
    for node in nodes {
        render(node, &mut out);
    }
    out
}

/// The `n`-th block of `nodes` in pre-order.
fn nth_block<'a>(nodes: &'a mut [Node], n: &mut usize) -> Option<&'a mut Node> {
    for node in nodes {
        if *n == 0 {
            return Some(node);
        }
        *n = n.saturating_sub(1);
        if let Some(found) = nth_block(&mut node.children, n) {
            return Some(found);
        }
    }
    None
}

fn block_count(nodes: &[Node]) -> usize {
    nodes
        .iter()
        .map(|node| block_count(&node.children).saturating_add(1))
        .sum()
}

fn check_generated_tree_case(choices: &[u8], file: FileKind) -> Result<(), String> {
    let mut nodes = generate(file, choices);
    let text = render_all(&nodes);
    let parsed = parse(&text)?;
    if !parsed.diagnostics.diagnostics.is_empty() {
        return Err(format!("parse: {text}"));
    }
    let tops: Vec<&BlockNode> = parsed
        .arena
        .top_blocks
        .iter()
        .filter_map(|&id| parsed.arena.get_block(id))
        .collect();
    if tops.len() != nodes.len() {
        return Err(format!("tops len {} != {}", tops.len(), nodes.len()));
    }
    for (block, node) in tops.iter().zip(&nodes) {
        if !same_kinds(&parsed.arena, block, node) {
            return Err(format!("kinds differ: {text}"));
        }
    }
    let diagnostics = tree_diagnostics(&text, file)?;
    if !diagnostics.diagnostics.is_empty() {
        return Err(format!("{:?}\n{text}", diagnostics.diagnostics));
    }

    let mut injected_nodes = nodes.clone();
    let mut at = usize::from(choices.last().copied().unwrap_or(0)) % block_count(&nodes);
    if let Some(parent) = nth_block(&mut injected_nodes, &mut at) {
        parent.children.push(Node {
            kind: BlockKind::Unknown(hpm_domain::Sym(0)),
            labels: Vec::new(),
            children: Vec::new(),
        });
    }
    let injected = render_all(&injected_nodes);
    let diagnostics = tree_diagnostics(&injected, file)?;
    let got_codes = codes(&diagnostics);
    if got_codes != [DiagCode::E1001] {
        return Err(format!("expected [E1001], got {got_codes:?}\n{injected}"));
    }

    if let Some(first) = nodes.first_mut()
        && first.labels.pop().is_some()
    {
        let unlabelled = render_all(&nodes);
        let diagnostics = tree_diagnostics(&unlabelled, file)?;
        let got_codes = codes(&diagnostics);
        if got_codes != [DiagCode::E1209] {
            return Err(format!("expected [E1209], got {got_codes:?}\n{unlabelled}"));
        }
    }
    Ok(())
}

/// A tree built from the grammar tables parses back to the same kinds at every level and
/// passes the block-tree check; an unknown block added anywhere is exactly one `E1001`, and a
/// missing label on a labelled top-level block exactly one `E1209`.
#[test]
fn generated_trees_resolve_and_check_cleanly() {
    let cases = 256u32;
    let strategy = (
        proptest::collection::vec(proptest::num::u8::ANY, 1..96),
        proptest::bool::ANY,
    );
    let mut runner = TestRunner::new(ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    });
    let mut trees = Vec::with_capacity(usize::try_from(cases).unwrap_or(0));
    let mut values = Vec::with_capacity(usize::try_from(cases).unwrap_or(0));
    for _ in 0..cases {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("proptest strategy must generate input");
        values.push(tree.current());
        trees.push(tree);
    }

    let workers = test_worker_count(values.len()).min(4);
    let next_idx = AtomicUsize::new(0);
    let failures: Vec<(usize, String)> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(s.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((choices, provider)) = values.get(idx) else {
                        break;
                    };
                    let file = if *provider {
                        FileKind::Provider
                    } else {
                        FileKind::Strategy
                    };
                    if let Err(err) = check_generated_tree_case(choices, file) {
                        local.push((idx, err));
                    }
                }
                local
            }));
        }
        let mut merged = Vec::new();
        for handle in handles {
            merged.extend(handle.join().expect("proptest worker panicked"));
        }
        merged
    });

    let mut shrunk_failure: Option<String> = None;
    if let Some((case_idx, mut err)) = failures.into_iter().min_by_key(|(idx, _)| *idx) {
        if let Some(tree) = trees.get_mut(case_idx) {
            let mut best = tree.current();
            let max_shrink = runner.config().max_shrink_iters();
            let mut iters = 0u32;
            if tree.simplify() {
                while iters < max_shrink {
                    iters = iters.saturating_add(1);
                    let cand = tree.current();
                    let file = if cand.1 {
                        FileKind::Provider
                    } else {
                        FileKind::Strategy
                    };
                    match check_generated_tree_case(&cand.0, file) {
                        Err(shrunk) => {
                            best = cand;
                            err = shrunk;
                            if !tree.simplify() {
                                break;
                            }
                        }
                        Ok(()) => {
                            if !tree.complicate() {
                                break;
                            }
                        }
                    }
                }
            }
            shrunk_failure = Some(format!(
                "proptest case #{case_idx} failed on {best:?}: {err}"
            ));
        } else {
            shrunk_failure = Some(format!("proptest case #{case_idx} failed: {err}"));
        }
    }
    assert!(
        shrunk_failure.is_none(),
        "{}",
        shrunk_failure.unwrap_or_default()
    );
}

// ============================================================================
// 14.2 Index traversal and namespace calls
// ============================================================================

const INDEXED: &str = r#"
workspace "w" {
  schema_version = "1.0.0"
}

input "amount" {
  type = "uint256"
}

locals {
  weights = { a = 1, b = 2 }
  list    = [10, 20, 30]
  nested  = { inner = [1, 2, 3] }
  rows    = [{ k = "x" }, { k = "y" }]
}
"#;

/// The constant outputs of [`INDEXED`] followed by `outputs`, or the error codes it fails with.
/// Check mode leaves `var.amount` unbound, so it is not a compile-time constant.
fn compile_outputs(outputs: &str) -> Result<BTreeMap<String, ConstValue>, Vec<DiagCode>> {
    let text = format!("{INDEXED}{outputs}");
    let options = CompileOptions {
        mode: CompileMode::Check,
        ..CompileOptions::default()
    };
    let outcome = compile_str("test.hcl", text, None, &options);
    let errors: Vec<DiagCode> = outcome
        .diagnostics
        .diagnostics
        .iter()
        .filter(|d| d.severity == hpm_domain::Severity::Error)
        .map(|d| d.code)
        .collect();
    let program = outcome.program.ok_or(errors)?;
    Ok(program
        .outputs
        .into_iter()
        .filter_map(|(name, output)| output.const_value.map(|value| (name, value)))
        .collect())
}

fn uint(n: u64) -> ConstValue {
    ConstValue::Uint256(U256::from(n))
}

#[test]
fn index_traversal_evaluates_map_keys_and_list_positions() {
    let outputs = compile_outputs(
        r#"
output "by_key" {
  value = local.weights["b"]
}

output "by_position" {
  value = local.list[2]
}

output "chained" {
  value = local.nested["inner"][1]
}

output "then_field" {
  value = local.rows[1].k
}

output "computed_index" {
  value = local.list[1 + 1]
}

output "parenthesised" {
  value = (local.list)[0]
}

output "in_a_loop" {
  value = [for row in local.rows : row["k"]]
}
"#,
    )
    .expect("compiles");
    let get = |name: &str| outputs.get(name).cloned();
    assert_eq!(get("by_key"), Some(uint(2)), "x[\"k\"]");
    assert_eq!(get("by_position"), Some(uint(30)), "x[0]");
    assert_eq!(get("chained"), Some(uint(2)), "x[\"k\"][i]");
    assert_eq!(
        get("then_field"),
        Some(ConstValue::String("y".to_owned())),
        "x[i].field"
    );
    assert_eq!(get("computed_index"), Some(uint(30)), "x[1 + 1]");
    assert_eq!(get("parenthesised"), Some(uint(10)), "(x)[0]");
    assert_eq!(
        get("in_a_loop"),
        Some(ConstValue::List(vec![
            ConstValue::String("x".to_owned()),
            ConstValue::String("y".to_owned()),
        ])),
        "a loop variable indexed by a key"
    );
}

#[test]
fn bad_indexes_are_typed_errors() {
    let cases = [
        ("local.list[3]", DiagCode::E3004),
        ("local.weights[\"z\"]", DiagCode::E2002),
        ("local.weights[0]", DiagCode::E3004),
        ("local.list[\"a\"]", DiagCode::E3004),
        ("local.list[true]", DiagCode::E3004),
        ("local.list[0][0]", DiagCode::E3004),
        ("var.amount[0]", DiagCode::E3004),
        ("(var.amount)[0]", DiagCode::E3004),
        ("local.list[var.amount]", DiagCode::E3004),
        ("local.list[*]", DiagCode::E3004),
        ("local.rows[*].k", DiagCode::E3004),
        ("local.rows.*.k", DiagCode::E3004),
        ("local.list[-1]", DiagCode::E3004),
        ("local.list[1.0]", DiagCode::E0104),
        ("local.list[1e0]", DiagCode::E0104),
    ];
    for (expr, code) in cases {
        let outputs = format!("output \"o\" {{\n  value = {expr}\n}}\n");
        let refused = compile_outputs(&outputs).err();
        assert_eq!(refused, Some(vec![code]), "`{expr}`");
    }

    let text = format!("{INDEXED}output \"o\" {{\n  value = local.list[-1]\n}}\n");
    let diagnostics = compile_str("test.hcl", text, None, &CompileOptions::default()).diagnostics;
    assert!(
        diagnostics
            .diagnostics
            .iter()
            .any(|d| d.message.contains("index -1 is negative")),
        "a negative index is named as such: {:?}",
        diagnostics.diagnostics
    );
}

/// An integral float is a float literal all the same (`E0104`, zero floats in HCL math); a
/// comment after an integer does not make it one.
#[test]
fn integral_floats_are_e0104() {
    for literal in ["1.0", "1e0", "2E1", "bps(50.0)"] {
        let outputs = format!("output \"o\" {{\n  value = {literal}\n}}\n");
        assert_eq!(
            compile_outputs(&outputs).err(),
            Some(vec![DiagCode::E0104]),
            "`{literal}`"
        );
    }
    let commented = "output \"o\" {\n  value = 1 # e.g. 1.0 or 1e0\n}\n";
    assert_eq!(
        compile_outputs(commented).map(|outputs| outputs.get("o").cloned()),
        Ok(Some(uint(1))),
        "an integer with a comment"
    );
}

#[test]
fn a_call_with_two_namespace_segments_is_e1210() {
    let text = r#"
read "r" {
  chain = "base"
  call  = aero::voter::allocate(1)
}

read "s" {
  chain = "base"
  call  = a::b::c::f()
}

read "ok" {
  chain = "base"
  call  = erc20::balanceOf(1)
}
"#;
    let parsed = parse(text).expect("parse");
    assert_eq!(
        spanned(text, &parsed.diagnostics, DiagCode::E1210),
        ["aero::voter::allocate(1)", "a::b::c::f()"],
        "E1210 spans the whole call"
    );
    assert_eq!(
        count(&parsed.diagnostics, DiagCode::E1210),
        2,
        "only the two"
    );
    let arena = &parsed.arena;
    let namespace = |name: &str| {
        let block = arena
            .top_blocks
            .iter()
            .filter_map(|&id| arena.get_block(id))
            .find(|b| {
                arena
                    .labels(b.labels)
                    .first()
                    .and_then(|l| arena.resolve(l.value))
                    == Some(name)
            })?;
        let expr = arena.get_expr(arena.find_attr(block, "call")?.value)?;
        let ExprKind::FuncCall { ns, .. } = expr.kind else {
            return None;
        };
        arena.resolve(ns?).map(str::to_owned)
    };
    assert_eq!(
        namespace("r").as_deref(),
        Some("aero::voter"),
        "never truncated"
    );
    assert_eq!(namespace("ok").as_deref(), Some("erc20"), "one segment");
}

#[test]
fn a_refused_namespace_is_reported_once() {
    let text = r#"
locals {
  x = a::b::f(1)
}

read "r" {
  chain = "base"
  call  = a::b::balanceOf(1)
}
"#;
    let diagnostics = compile_v1(text);
    assert_eq!(
        codes(&diagnostics),
        [DiagCode::E1210, DiagCode::E1210],
        "no later pass reports the refused call again: {:?}",
        diagnostics.diagnostics
    );
}

#[test]
fn a_string_literal_span_covers_its_quotes() {
    // `xtask protocols pin` splices pins between a literal's quotes (task 14.2, rev 4).
    let text = "module \"m\" {\n  sha256 = \"sha256:abc\"\n}\n";
    let parsed = parse(text).expect("parse");
    let block = top_block(&parsed.arena, "module").expect("top_block");
    let attr = parsed.arena.find_attr(block, "sha256").expect("sha256");
    let span = parsed.arena.get_expr(attr.value).expect("expr").span;
    let start = usize::try_from(span.start).expect("start");
    let end = usize::try_from(span.end).expect("end");
    assert_eq!(text.get(start..end), Some("\"sha256:abc\""), "quoted span");
}

// ============================================================================
// 14.3 compile_any dispatch
// ============================================================================

fn compile(text: &str) -> CompileOutcomeAny {
    compile_any_str("test.hcl", text, None, &CompileOptions::default())
}

fn compile_v1(text: &str) -> DiagnosticEnvelope {
    compile_str("test.hcl", text, None, &CompileOptions::default()).diagnostics
}

#[test]
fn schema_2_selects_the_desired_state_pass_list() {
    let text = v2(r#"
account "holder" {
  kind    = "eoa"
  address = "0x1111111111111111111111111111111111111111"
}

recipient "treasury" {
  chain   = "base"
  address = "0x1111111111111111111111111111111111111111"
}

module "vault" {
  source  = "protocols/vault/provider.hcl"
  version = "1.0.0"
  sha256  = "sha256:00"
}

asset "usdc" {
  chain = "base"
}

risk_mandate "guard" {
  chains = ["base"]
  health {
    target_bps = 1
  }
  outflow_cap {
    period_secs = 1
  }
}

locals {
  n = 1
}

position "p" {
  type  = vault.position
  chain = "base"
  compound {
    policy = policy.main
  }
}

policy "compound" "main" {
  version = "1.0.0"
  trigger {
    mode = "threshold_optimal"
  }
  distribute {
    share = 10000
    to    = "source"
  }
}
"#);
    let outcome = compile(&text);
    assert!(
        outcome.file.is_none(),
        "reserved policy/recipient/compound/outflow_cap blocks refuse compilation"
    );
    let reserved_spans = spanned(&text, &outcome.diagnostics, DiagCode::E1212);
    assert_eq!(
        reserved_spans,
        ["recipient", "outflow_cap", "compound", "policy"],
        "every reserved v2 block emits E1212: {:?}",
        outcome.diagnostics.diagnostics
    );

    let via_v1_entry = compile_str("test.hcl", text, None, &CompileOptions::default());
    assert!(
        via_v1_entry.program.is_none(),
        "compile_source has no v2 program"
    );
    assert_eq!(
        via_v1_entry.diagnostics, outcome.diagnostics,
        "both entry points route a schema 2.0.0 file the same way"
    );
}

#[test]
fn desired_state_blocks_in_a_schema_1_file_are_e1203() {
    let text = r#"
workspace "w" {
  schema_version = "1.4.0"
}

account "holder" {
  kind = "eoa"
}

recipient "r" {
  chain = "base"
}

policy "compound" "main" {
}

position "p" {
  type = vault.position
}

risk_mandate "m" {
  chains = ["base"]
  outflow_cap {
    period_secs = 1
  }
}

resource "r" {
}
"#;
    for diagnostics in [compile(text).diagnostics, compile_v1(text)] {
        assert_eq!(
            spanned(text, &diagnostics, DiagCode::E1203),
            ["account", "recipient", "policy", "type", "outflow_cap"],
            "E1203 at each desired-state construct, a mandate's `outflow_cap` included"
        );
        assert_eq!(
            (
                count(&diagnostics, DiagCode::E1002),
                count(&diagnostics, DiagCode::E1003)
            ),
            (0, 0),
            "a `position` with `type` is refused once, not also checked as a schema 1.x position: {:?}",
            diagnostics.diagnostics
        );
        assert_eq!(
            spanned(text, &diagnostics, DiagCode::E1211),
            ["resource"],
            "a provider block in a strategy"
        );
    }
}

#[test]
fn desired_state_blocks_expanded_from_a_template_are_e1203() {
    let text = r#"
template "t" {
  account "holder" {
    kind = "eoa"
  }
  venue "v" {
  }
}

use "u" {
  template = "t"
}
"#;
    let diagnostics = compile_v1(text);
    assert_eq!(
        count(&diagnostics, DiagCode::E1203),
        1,
        "the expanded `account`: {:?}",
        codes(&diagnostics)
    );
    assert_eq!(
        count(&diagnostics, DiagCode::E1211),
        1,
        "the expanded `venue`: {:?}",
        codes(&diagnostics)
    );
}

/// Only a `1.x` version is schema 1.x, and only the string literal `"2.0.0"` in the file's first
/// top-level workspace selects schema 2.0.0 (design §2.3). Every other version the schema 1.x
/// compiler evaluates (another version, or `"2.0.0"` from an expression, a template string, a
/// heredoc or a template-expanded workspace) is `E1203` with no program, through either entry
/// point.
#[test]
fn a_version_neither_1_x_nor_the_literal_2_0_0_is_e1203() {
    let workspace =
        |version: &str| format!("workspace \"w\" {{\n  schema_version = {version}\n}}\n");
    let refused = [
        workspace("\"2.1.0\""),
        workspace("\"3.0.0\""),
        workspace("\"${\"2.0.0\"}\""),
        workspace("true ? \"2.0.0\" : \"1.0.0\""),
        workspace("<<EOT\n2.0.0\nEOT\n"),
        "template \"t\" {\n  workspace \"w\" {\n    schema_version = \"2.0.0\"\n  }\n}\n\nuse \"u\" {\n  template = \"t\"\n}\n"
            .to_owned(),
    ];
    for text in &refused {
        let outcome = compile(text);
        assert!(outcome.file.is_none(), "{text}");
        assert_eq!(
            codes(&outcome.diagnostics),
            [DiagCode::E1203],
            "{text}: {:?}",
            outcome.diagnostics.diagnostics
        );
        let via_v1_entry = compile_str("test.hcl", text.as_str(), None, &CompileOptions::default());
        assert!(via_v1_entry.program.is_none(), "{text}");
        assert_eq!(
            via_v1_entry.diagnostics, outcome.diagnostics,
            "{text}: both entry points"
        );
    }
    assert_eq!(
        spanned(
            &refused[1],
            &compile(&refused[1]).diagnostics,
            DiagCode::E1203
        ),
        ["\"3.0.0\""],
        "E1203 points at the version"
    );

    for text in [
        workspace("\"1.4.0\""),
        workspace("true ? \"1.0.0\" : \"2.0.0\""),
    ] {
        let outcome = compile(&text);
        assert!(
            matches!(outcome.file, Some(CompiledFile::V1(_))),
            "{text}: {:?}",
            outcome.diagnostics.diagnostics
        );
    }
}

#[test]
fn a_file_without_a_schema_version_is_schema_1() {
    let text = "account \"holder\" {\n  kind = \"eoa\"\n}\n";
    let diagnostics = compile(text).diagnostics;
    assert_eq!(
        count(&diagnostics, DiagCode::E1203),
        1,
        "{:?}",
        codes(&diagnostics)
    );
    assert_eq!(
        count(&diagnostics, DiagCode::E1212),
        0,
        "not the v2 pass list"
    );
}

#[test]
fn the_first_workspace_declares_the_schema() {
    let alias = "portfolio \"p\" {\n  schema_version = \"2.0.0\"\n}\n";
    let diagnostics = compile(alias).diagnostics;
    assert_eq!(
        count(&diagnostics, DiagCode::E5050),
        1,
        "the alias selects the desired-state pass list (missing risk_mandate -> E5050)"
    );
    assert_eq!(
        spanned(alias, &diagnostics, DiagCode::E1201),
        ["portfolio"],
        "which refuses the alias (DD-22)"
    );

    let second = "workspace \"a\" {\n  schema_version = \"1.0.0\"\n}\n\nworkspace \"b\" {\n  schema_version = \"2.0.0\"\n}\n";
    assert_eq!(
        count(&compile(second).diagnostics, DiagCode::E5050),
        0,
        "a later workspace does not switch the compiler"
    );
}

#[test]
fn a_schema_1_position_in_a_schema_2_file_is_e1203() {
    let text = v2(r#"
position "legacy" {
  protocol      = "aave_v3"
  receipt_asset = asset.ausdc
}
"#);
    let diagnostics = compile(&text).diagnostics;
    assert_eq!(
        spanned(&text, &diagnostics, DiagCode::E1203),
        ["position"],
        "a position without `type`"
    );
}

#[test]
fn provider_blocks_imported_into_a_schema_1_strategy_are_e1211() {
    let module = "resource \"r\" {\n}\n\ninterface \"i\" {\n  abi = \"standards/ERC20\"\n}\n";
    let digest = hex::encode(Sha256::digest(module.as_bytes()));
    let text = format!(
        "module \"p\" {{\n  source  = \"protocols/p/provider.hcl\"\n  version = \"1.0.0\"\n  sha256  = \"sha256:{digest}\"\n}}\n"
    );
    let mut modules = BTreeMap::new();
    modules.insert("protocols/p/provider.hcl".to_owned(), module.to_owned());
    let options = CompileOptions {
        module_resolution: ModuleResolutionPolicy::RegistryOnly,
        modules,
        ..CompileOptions::default()
    };
    let outcome = compile_any(&source(&text).expect("source"), None, &options);
    assert_eq!(
        count(&outcome.diagnostics, DiagCode::E1211),
        2,
        "the schema 1.x compiler never ignores a provider block: {:?}",
        outcome.diagnostics.diagnostics
    );
}

/// Line and column of every diagnostic of a schema 2.0.0 file with one error of each kind: the
/// checks collect independent errors in one pass, in canonical order.
#[test]
fn golden_diagnostics_of_a_mixed_strategy() {
    let text = r#"workspace "w" {
  schema_version = "2.0.0"
}

account {
  kind = "eoa"
}

position "legacy" {
  protocol = "aave_v3"
}

position "p" {
  type = vault.position
  rewards {
  }
}

deposit "d" {
}

resource "r" {
}
"#;
    let file = source(text).expect("source");
    let outcome = compile_any(&file, None, &CompileOptions::default());
    assert!(
        outcome.file.is_none(),
        "a schema 2.0.0 file never compiles yet"
    );
    let seen: Vec<(DiagCode, u32, u32)> = outcome
        .diagnostics
        .diagnostics
        .iter()
        .map(|d| {
            let at = d.primary_span.map_or(0, |span| span.start);
            let lc = file.line_col(at);
            (d.code, lc.line, lc.col)
        })
        .collect();
    assert_eq!(
        seen,
        [
            (DiagCode::E1003, 1, 1),
            (DiagCode::E5050, 1, 1),
            (DiagCode::E1209, 5, 1),
            (DiagCode::E1203, 9, 1),
            (DiagCode::E2100, 14, 10),
            (DiagCode::E1001, 15, 3),
            (DiagCode::E1200, 19, 1),
            (DiagCode::E1211, 22, 1),
        ],
        "golden"
    );
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn collect_hcl(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_hcl(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "hcl") {
            out.push(path);
        }
    }
    Ok(())
}

/// The CLI's check-mode options: every `protocols/**/*.hcl` module mounted in memory.
fn repo_options(root: &Path) -> Result<CompileOptions, String> {
    let mut files = Vec::new();
    collect_hcl(&root.join("protocols"), &mut files)?;
    let modules = files
        .iter()
        .map(|path| {
            let rel = path
                .strip_prefix(root)
                .map_err(|err| err.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(path)
                .map_err(|err| format!("{}: {err}", path.display()))?;
            Ok((rel, text))
        })
        .collect::<Result<_, String>>()?;
    Ok(CompileOptions {
        mode: CompileMode::Check,
        module_resolution: ModuleResolutionPolicy::RegistryOnly,
        contracts_dir: Some(root.join("contracts")),
        modules,
        ..CompileOptions::default()
    })
}

fn shared_repo_context() -> &'static Result<(ContractRegistry, CompileOptions), String> {
    static CTX: OnceLock<Result<(ContractRegistry, CompileOptions), String>> = OnceLock::new();
    CTX.get_or_init(|| {
        let root = repo_root();
        std::thread::scope(|s| {
            let reg_handle = s.spawn(|| {
                ContractRegistry::load_from_dir(&root.join("contracts"))
                    .map_err(|err| format!("registry: {err}"))
            });
            let opts = repo_options(&root)?;
            let reg = reg_handle
                .join()
                .map_err(|_| "registry load thread panicked".to_owned())??;
            Ok((reg, opts))
        })
    })
}

/// The program ids of examples 01 to 03, compiled at the base of this PR (`bd2691a`, before
/// schema dispatch) with [`repo_options`] and a repo-relative path. A schema 1.x example compiles
/// through [`compile_any`] to the very program it compiled to before.
const EXAMPLE_PROGRAM_IDS: [(&str, &str); 3] = [
    (
        "examples/01-aave-v3-lending.hcl",
        "0xc7a8de9e40f9ed1f4027f103561f50d2e6ff1a7c41191ef92b59224b2211a839",
    ),
    (
        "examples/02-aerodrome-cl-autocompound.hcl",
        "0x1a1d3d54ef599155c9bd8393a23ef06a11f7e0e8307f33915154dac2fa39ee73",
    ),
    (
        "examples/03-base-stablecoin-portfolio.hcl",
        "0x783d0f7ad5eff2b0debb314ffa7d30f770536ed9dcee7829a413d4fab18034f3",
    ),
];

#[test]
fn every_schema_1_example_compiles_through_compile_any_as_before() {
    let root = repo_root();
    // Overlap reading & line-indexing all 14 example files with loading ContractRegistry + repo_options.
    let ((registry, options), sources) = std::thread::scope(|s| {
        let ctx_handle = s.spawn(shared_repo_context);
        let mut paths: Vec<(String, PathBuf, u64)> = std::fs::read_dir(root.join("examples"))
            .expect("examples")
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "hcl"))
            .filter_map(|path| {
                let name = path.file_name()?.to_str()?;
                let size = std::fs::metadata(&path).map_or(0, |m| m.len());
                Some((format!("examples/{name}"), path, size))
            })
            .collect();
        // Schedule largest examples first (LPT) so the heaviest file starts immediately at index 0.
        paths.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        let loaded: Vec<(String, SourceFile)> = paths
            .into_iter()
            .map(|(rel, path, _)| {
                let text = std::fs::read_to_string(&path).expect("read example");
                let file = SourceFile::new(FileId(0), rel.as_str(), text).expect("index");
                (rel, file)
            })
            .collect();
        let ctx = ctx_handle
            .join()
            .expect("shared_repo_context panicked")
            .as_ref()
            .expect("shared_repo_context load failed");
        (ctx, loaded)
    });

    let compile_one =
        |(rel, file): &(String, SourceFile)| -> Result<(String, Option<String>), String> {
            let outcome = compile_any(file, Some(registry), options);
            if outcome.diagnostics.has_errors() {
                return Err(format!("{rel}: {:?}", outcome.diagnostics.diagnostics));
            }
            let program_id = match outcome.file {
                Some(CompiledFile::V1(program)) => Some(program.program_id.to_string()),
                Some(CompiledFile::V2(_)) | None => None,
            };
            Ok((rel.clone(), program_id))
        };

    // Run the heaviest example (index 0) directly on the calling thread while workers drain 1..N.
    let next_idx = AtomicUsize::new(1);
    let results: Vec<Result<(String, Option<String>), String>> = std::thread::scope(|s| {
        let extra_workers = test_worker_count(sources.len().saturating_sub(1)).min(8);
        let mut handles = Vec::with_capacity(extra_workers);
        for _ in 0..extra_workers {
            let next = &next_idx;
            let srcs = &sources;
            handles.push(s.spawn(move || {
                let mut local = Vec::new();
                loop {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = srcs.get(idx) else {
                        break;
                    };
                    local.push(compile_one(item));
                }
                local
            }));
        }
        let mut merged = Vec::with_capacity(sources.len());
        if let Some(heaviest) = sources.first() {
            merged.push(compile_one(heaviest));
        }
        for handle in handles {
            merged.extend(handle.join().expect("example compile worker panicked"));
        }
        merged
    });

    assert_eq!(results.len(), sources.len());
    let mut pinned = 0_usize;
    for res in results {
        let (rel, program_id) = res.expect("example compilation failed");
        assert!(program_id.is_some(), "{rel} is schema 1.x");
        if let Some((_, expected)) = EXAMPLE_PROGRAM_IDS.iter().find(|(name, _)| *name == rel) {
            assert_eq!(
                program_id.as_deref(),
                Some(*expected),
                "{rel} compiles to the program it compiled to before schema dispatch"
            );
            pinned = pinned.saturating_add(1);
        }
    }
    assert_eq!(pinned, EXAMPLE_PROGRAM_IDS.len(), "examples 01 to 03 exist");
}

// ============================================================================
// Conformance: the design's own HCL
// ============================================================================

/// The text of design.md, active or archived (`openspec archive` moves the change under
/// `archive/<date>-declarative-desired-state/`).
fn design_md() -> Result<String, String> {
    let changes = repo_root().join("openspec/changes");
    let active = changes.join("declarative-desired-state/design.md");
    let path = if active.is_file() {
        active
    } else {
        std::fs::read_dir(changes.join("archive"))
            .map_err(|err| format!("no active or archived change: {err}"))?
            .flatten()
            .map(|entry| entry.path())
            .find(|dir| {
                dir.file_name().is_some_and(|name| {
                    name.to_string_lossy()
                        .ends_with("-declarative-desired-state")
                })
            })
            .map(|dir| dir.join("design.md"))
            .ok_or("design.md is neither active nor archived")?
    };
    std::fs::read_to_string(&path).map_err(|err| format!("{}: {err}", path.display()))
}

/// Every ```` ```hcl ```` fence of `markdown`, with the 1-based line of its opening fence.
fn hcl_fences(markdown: &str) -> Vec<(usize, String)> {
    let mut fences = Vec::new();
    let mut open: Option<(usize, String)> = None;
    for (index, line) in markdown.lines().enumerate() {
        if line.starts_with("```hcl") {
            open = Some((index.saturating_add(1), String::new()));
        } else if line == "```" {
            fences.extend(open.take());
        } else if let Some((_, body)) = open.as_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    fences
}

/// The design writes `event = ns::EventName`, which is not HCL (PR-14 DEFECTS 1); until that
/// syntax is decided, such a line is read as the string `"ns::EventName"`.
fn events_as_strings(body: &str) -> String {
    body.lines()
        .map(|line| {
            let trimmed = line.trim_start();
            let value = trimmed
                .strip_prefix("event")
                .and_then(|rest| rest.trim_start().strip_prefix('='))
                .and_then(|rest| rest.split('#').next())
                .map(str::trim)
                .filter(|value| value.contains("::") && !value.contains('('));
            value.map_or_else(
                || line.to_owned(),
                |value| {
                    let indent = " ".repeat(line.len().saturating_sub(trimmed.len()));
                    format!("{indent}event = \"{value}\"")
                },
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The block trees the design writes pass the block-tree check: its strategy as a schema 2.0.0
/// strategy (which the pass list then refuses with `E1212` only), the other fences as provider
/// modules. This pins the nesting tables to the design text; the generated-tree property cannot,
/// since it grows its trees from those tables.
#[test]
fn the_design_fences_have_clean_block_trees() {
    let design = design_md().expect("design.md");
    let fences = hcl_fences(&design);
    assert!(
        fences.len() >= 5,
        "design.md holds a strategy and four provider fences, found {}",
        fences.len()
    );
    let workers = test_worker_count(fences.len()).min(3);
    let next_idx = AtomicUsize::new(0);
    let strategies: usize = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(s.spawn(|| -> Result<usize, String> {
                let mut local_strategies = 0_usize;
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((line, body)) = fences.get(idx) else {
                        break;
                    };
                    let body = events_as_strings(body);
                    let is_full_strategy = body.contains("schema_version");
                    let is_strategy_fragment = body.trim_start().starts_with("position ")
                        || body.trim_start().starts_with("policy ");
                    let file = if is_full_strategy || is_strategy_fragment {
                        FileKind::Strategy
                    } else {
                        FileKind::Provider
                    };
                    let diagnostics = tree_diagnostics(&body, file)?;
                    if !diagnostics.diagnostics.is_empty() {
                        return Err(format!(
                            "design.md:{line} as {file:?}: {:?}",
                            diagnostics.diagnostics
                        ));
                    }
                    if is_full_strategy {
                        local_strategies = local_strategies.saturating_add(1);
                        // The markdown fence uses a placeholder `sha256:…` ellipsis and has no mounted
                        // provider registry, so full compilation reports only module-resolution diagnostics
                        // rather than any syntax, block-tree, account, or mandate error.
                        let found = codes(&compile(&body).diagnostics);
                        if found.is_empty()
                            || !found.iter().all(|c| {
                                matches!(c, DiagCode::E8001 | DiagCode::E3004 | DiagCode::E2100)
                            })
                        {
                            return Err(format!(
                                "design.md:{line}: unexpected diagnostics: {found:?}"
                            ));
                        }
                    }
                }
                Ok(local_strategies)
            }));
        }
        let mut total = 0_usize;
        for handle in handles {
            total = total.saturating_add(
                handle
                    .join()
                    .expect("design fence worker panicked")
                    .expect("design fence check failed"),
            );
        }
        total
    });
    assert!(strategies >= 1, "design.md holds a strategy fence");
}

#[test]
fn rev5_compound_block_resolves_only_under_position_and_is_e1203_in_v1() {
    let v2_bad = v2(r#"
policy "compound" "main" {
  scope {
    positions = [position.p]
  }
  compound {
    policy = policy.main
  }
}
"#);
    let diagnostics = tree_diagnostics(&v2_bad, FileKind::Strategy).expect("tree_diagnostics");
    assert_eq!(
        spanned(&v2_bad, &diagnostics, DiagCode::E1001),
        ["scope", "compound"],
        "revision-4 scope and misplaced compound inside policy are E1001"
    );

    let v1_with_compound = r#"
workspace "w" {
  schema_version = "1.4.0"
}

position "p" {
  chain = "base"
  compound {
    trigger {
      mode = "threshold_optimal"
    }
  }
}

template "t" {
  position "tp" {
    chain = "base"
    compound {
      policy = policy.main
    }
  }
}
"#;
    let outcome = compile(v1_with_compound);
    assert_eq!(
        spanned(v1_with_compound, &outcome.diagnostics, DiagCode::E1203),
        ["compound", "compound"],
        "compound nested in a schema-1.x position or template body is E1203"
    );
}

#[test]
fn example_01_aave_supply_compiles_with_real_provider_and_checks_manifest_version() {
    use std::collections::BTreeSet;

    use alloy_primitives::address;
    use hpm_domain::{AssetId, Chain, ResourceAddress};
    use hpm_execution_ir::model::{AttrName, AttrValue};

    let root = repo_root();
    let (registry, options) = shared_repo_context()
        .as_ref()
        .expect("shared_repo_context load failed");
    let fixture_path = root.join("crates/hpm-hcl/tests/fixtures/v2/01-aave-supply.hcl");
    let text = std::fs::read_to_string(&fixture_path).expect("read 01-aave-supply.hcl");
    let bad_version = text.replace("  version = \"2.0.0\"", "  version = \"1.0.0\"");
    let (outcome, bad_outcome) = std::thread::scope(|s| {
        let bad_handle = s.spawn(|| {
            let bad_file =
                SourceFile::new(FileId(0), "01-aave-supply.hcl", bad_version).expect("source");
            compile_any(&bad_file, Some(registry), options)
        });
        let file = SourceFile::new(FileId(0), "01-aave-supply.hcl", text.as_str()).expect("source");
        let ok_outcome = compile_any(&file, Some(registry), options);
        let bad_outcome = bad_handle.join().expect("bad version compile panicked");
        (ok_outcome, bad_outcome)
    });
    assert!(
        !outcome.diagnostics.has_errors(),
        "01-aave-supply.hcl must compile cleanly: {:?}",
        outcome.diagnostics.diagnostics
    );
    let strategy = match outcome.file {
        Some(CompiledFile::V2(strategy)) => strategy,
        other => {
            assert!(other.is_some(), "expected CompiledFile::V2");
            return;
        }
    };
    let mandate = strategy.mandate().expect("exactly one risk_mandate");
    assert_eq!(mandate.chains(), &BTreeSet::from([Chain::Base]));
    assert_eq!(mandate.protocols(), &BTreeSet::from(["aave_v3".to_owned()]));
    assert!(strategy.desired.mandates.contains_key("guard"));
    assert_eq!(strategy.desired.resources.len(), 1);
    let addr = ResourceAddress::new("usdc_supply", None).expect("addr");
    let res = strategy
        .desired
        .resources
        .get(&addr)
        .expect("usdc_supply resource");
    let usdc = AssetId::erc20(
        Chain::Base,
        address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
    );
    assert_eq!(res.chain, Chain::Base);
    assert_eq!(res.type_ref.module_source, "protocols/aave_v3/provider.hcl");
    assert_eq!(res.type_ref.resource, "supply");
    let asset_attr = AttrName::new("asset").expect("attr");
    let amount_attr = AttrName::new("amount").expect("attr");
    assert_eq!(res.attrs.get(&asset_attr), Some(&AttrValue::Asset(usdc)));
    assert_eq!(
        res.attrs.get(&amount_attr),
        Some(&AttrValue::Quantity(U256::from(25_000_000_000_u64)))
    );
    assert_eq!(res.quantity_decimals.get(&amount_attr).copied(), Some(6));
    assert!(
        strategy.providers.resource(&res.type_ref).is_some(),
        "aave_v3.supply compiled into ProviderLibrary"
    );

    // Mismatched module version triggers E2106.
    assert_eq!(
        count(&bad_outcome.diagnostics, DiagCode::E2106),
        1,
        "manifest version mismatch must emit E2106: {:?}",
        bad_outcome.diagnostics.diagnostics
    );
}
