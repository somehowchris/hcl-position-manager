# hpm-wasm

Sans-IO WebAssembly HCL language intelligence engine and live solved Flow DAG analyzer for the browser editor.

## Architecture

`hpm-wasm` compiles the first-party `hpm-hcl` Stage-1 compiler, `hpm-hcl::intel` language intelligence engine, `hpm-registry` SHA-256 contract verifier, and `hpm-flow` 5-pass DAG optimizer directly to `wasm32-unknown-unknown` with zero filesystem I/O, zero network calls, zero `unsafe`, and zero `dyn` trait objects.

## Exported WebAssembly JSON Entrypoints

- `init_catalog(catalog_json)` loads and cryptographically verifies the in-memory contract manifest, ABIs, and protocol HCL module catalog.
- `analyze(req_json)` compiles HCL source, emits `FileId(0)`-mapped UTF-16 diagnostics with structured quick-fixes, runs the 5-pass `FlowPlanner` to produce a solved live dependency graph (falling back to structural AST extraction on syntax errors), and resolves the active graph node under the caret.
- `complete(req_json)` returns low-latency context-aware completions for blocks, attributes, enum values, catalog modules, templates, parameters, local declarations, ABI methods, and Stage-0 builtins.
- `hover(req_json)` returns structured hover cards for assets, positions, modules, templates, contracts, ABI selectors, builtins, and exact integer wei scaling.
- `definition(req_json)` resolves go-to-definition targets for local declarations and external protocol module templates.
