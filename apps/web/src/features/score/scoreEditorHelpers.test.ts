import assert from "node:assert/strict";
import test from "node:test";
import { EditorState } from "@codemirror/state";
import type { ProtocolModuleEntry } from "@/lib/api/types";
import {
  buildProtocolModuleSearchIndex,
  filterProtocolModules,
  findFocusLine,
  updatedFocusLine,
} from "./scoreEditorHelpers";

function referenceFindFocusLine(source: string, stepId: string): number | null {
  const id = stepId.trim();
  if (!id || /^n-\d+$/.test(id)) return null;
  const escaped = id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const declaration = new RegExp(`^\\s*(?:action|use|position)\\s+"${escaped}"\\s*\\{`);
  const matches = source
    .split("\n")
    .flatMap((line, index) => (declaration.test(line) ? [index + 1] : []));
  return matches.length === 1 ? (matches[0] ?? null) : null;
}

function referenceFilterModules(
  modules: readonly ProtocolModuleEntry[],
  catalogSearch: string,
  catalogKind: "all" | ProtocolModuleEntry["kind"],
): readonly ProtocolModuleEntry[] {
  const q = catalogSearch.trim().toLowerCase();
  return modules.filter((m) => {
    if (catalogKind !== "all" && m.kind !== catalogKind) return false;
    if (!q) return true;
    return (
      m.id.toLowerCase().includes(q) ||
      m.path.toLowerCase().includes(q) ||
      m.protocols.some((p) => p.toLowerCase().includes(q))
    );
  });
}

test("findFocusLine matches reference regex implementation across adversarial HCL cases", () => {
  const hcl = [
    `"top_quoted" {`,
    `# action "commented" {`,
    `position "eth_root" {`,
    `  chain = "base"`,
    `}`,
    `\t\u00a0use\t "wrap_eth"\r{`,
    `  template = "weth.wrap_base"`,
    `}`,
    `  action "dup_step" {`,
    `  }`,
    `  action "dup_step" {`,
    `  }`,
    `action "re.[meta]+(x)$^" {`,
    `  # action "re.[meta]+(x)$^" {`,
    `}`,
    `action "same_line" { action "same_line" {`,
    `}`,
    `action "n-" {`,
    `}`,
    `action "n-12a" {`,
    `}`,
    `action "n-42" {`,
    `}`,
    `action "N-42" {`,
    `}`,
    `action "with\rcr" {`,
    `}`,
    `position "first_line_only" {`,
    `}`,
    `use "no_brace"`,
    `{`,
    `action "trailing_ws"   \t\r{`,
    `}`,
    `action"missing_space" {`,
    `}`,
    `actions "wrong_kw" {`,
    `}`,
  ].join("\n");

  const stepIds = [
    "",
    "   ",
    "top_quoted",
    "commented",
    "eth_root",
    "  eth_root  ",
    "wrap_eth",
    "dup_step",
    "re.[meta]+(x)$^",
    "same_line",
    "n-",
    "n-12a",
    "n-42",
    "n-0",
    "N-42",
    "with\rcr",
    "with\nnl",
    "first_line_only",
    "no_brace",
    "trailing_ws",
    "missing_space",
    "wrong_kw",
    "nonexistent",
  ];

  for (const stepId of stepIds) {
    assert.equal(
      findFocusLine(hcl, stepId),
      referenceFindFocusLine(hcl, stepId),
      `mismatch for stepId=${JSON.stringify(stepId)}`,
    );
  }

  // Line 1 match (matchedLineStart === 0) and empty source
  assert.equal(findFocusLine(`use "a" {`, "a"), 1);
  assert.equal(findFocusLine(`"a" {`, "a"), null);
  assert.equal(findFocusLine("", "a"), null);
});

test("buildProtocolModuleSearchIndex and filterProtocolModules match reference across kinds and adversarial queries", () => {
  const modules: readonly ProtocolModuleEntry[] = [
    {
      id: "Aave_V3_Supply",
      kind: "protocol",
      path: "protocols/aave_v3/protocol.hcl",
      version: "1.0.0",
      sha256: "a".repeat(64),
      dependsOn: [],
      protocols: ["AaveV3", "WETH"],
    },
    {
      id: "Pendle_V4_PT",
      kind: "archetype",
      path: "protocols/pendle/archetype.hcl",
      version: "1.2.0",
      sha256: "b".repeat(64),
      dependsOn: [],
      protocols: ["PendleV4"],
    },
    {
      id: "Mainnet_Catalog",
      kind: "catalog",
      path: "catalogs/mainnet/tokens.hcl",
      version: "2.0.0",
      sha256: "c".repeat(64),
      dependsOn: [],
      protocols: [],
    },
    {
      id: "Across_Provider",
      kind: "provider",
      path: "providers/across_v3/bridge.hcl",
      version: "1.0.0",
      sha256: "d".repeat(64),
      dependsOn: [],
      protocols: ["AcrossV3", "Bridge"],
    },
  ];

  const index = buildProtocolModuleSearchIndex(modules);
  const kinds: readonly ("all" | ProtocolModuleEntry["kind"])[] = [
    "all",
    "protocol",
    "archetype",
    "catalog",
    "provider",
  ];
  const queries = [
    "",
    "   ",
    "aave",
    "AAVE",
    "weth",
    "pendle/archetype",
    "bridge",
    "across_v3",
    "nonexistent",
    // Boundary/adversarial queries containing NUL byte so haystack separator cannot false-match
    "supply\0protocols",
    "aave_v3\0weth",
    "\0",
  ];

  for (const kind of kinds) {
    for (const q of queries) {
      assert.deepEqual(
        filterProtocolModules(index, q, kind),
        referenceFilterModules(modules, q, kind),
        `mismatch for kind=${kind} q=${JSON.stringify(q)}`,
      );
    }
  }
});

test("Score retains the reviewed step only when line matching cannot change", () => {
  const state = EditorState.create({
    doc: ['# 🧊', 'action "run" {', '  target = "run"', '}', '# old'].join("\n"),
  });
  const name = state.doc.line(2);
  const last = state.doc.line(5);
  const edits = [
    [{ from: state.doc.length, insert: "!" }, 2],
    [{ from: name.from, insert: "  " }, 2],
    [{ from: name.to, insert: ' name = "run"' }, 2],
    [{ from: name.from, insert: "#" }, null],
    [{ from: name.to - 1, to: name.to }, null],
    [{ from: last.from, to: last.to, insert: 'use "run" {' }, null],
    [{ from: 0, insert: "\n" }, undefined],
    [{ from: name.from - 1, to: name.from }, undefined],
    [{ from: 0, to: state.doc.length, insert: 'a\nb\nc\nd\nposition "run" {' }, undefined],
    [[{ from: 0, insert: "#" }, { from: last.to, insert: "!" }], 2],
    [[{ from: 0, insert: "#" }, { from: name.from, insert: "#" }], null],
  ] as const;
  for (const [changes, expected] of edits) {
    const tr = state.update({ changes });
    assert.equal(updatedFocusLine(tr, "run", 2), expected);
    for (const id of ["run", "n-3", " missing ", "🧊"]) {
      const previous = findFocusLine(state.doc.toString(), id);
      const updated = updatedFocusLine(tr, id, previous);
      if (updated !== undefined) assert.equal(updated, findFocusLine(tr.state.doc.toString(), id));
    }
  }
  const duplicate = state.update({ changes: { from: last.from, to: last.to, insert: 'use "run" {' } });
  const removed = duplicate.state.update({ changes: { from: name.from, insert: "#" } });
  assert.equal(updatedFocusLine(removed, "run", null), undefined);
  assert.equal(findFocusLine(removed.state.doc.toString(), "run"), 5);
});
