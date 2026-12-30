# hpm-wasm

Sans-IO WebAssembly HCL language intelligence engine and live solved Flow DAG analyzer for the browser editor.

## Architecture

`hpm-wasm` compiles the first-party `hpm-hcl` Stage-1 compiler, `hpm-hcl::intel` language intelligence engine, `hpm-registry` SHA-256 contract verifier, and `hpm-flow` 5-pass DAG optimizer directly to `wasm32-unknown-unknown` with zero filesystem I/O, zero network calls, zero `unsafe`, and zero `dyn` trait objects.

## Exported WebAssembly JSON Entrypoints

- `init_catalog(catalog_payload)` / `init_catalog_bytes(catalog_bytes)` load and validate the in-memory contract manifest, lazily SHA-256-verified ABIs, and protocol HCL module catalog (accepting both zero-escape `HPMCAT1` framed UTF-8 and JSON `CatalogBundle`, with zero UTF-16 transcoding on the `Uint8Array` path).
- `analyze(req_json)` compiles HCL source, emits `FileId(0)`-mapped UTF-16 diagnostics with structured quick-fixes, runs the 5-pass `FlowPlanner` to produce a solved live dependency graph (falling back to structural AST extraction on syntax errors), and resolves the active graph node under the caret.
- `analyze_incremental(source, cursor_utf16, client_doc_version, version?, path?, input_bindings_json?)` returns a compact `~75 B` cursor-only delta (`{"unchanged":true,"version":...,"doc_version":v,"active_node_id":...}`) on exact `DOC_CACHE` hits and falls back to full analysis tagged with `"unchanged":false,"doc_version":v` on edits or cache misses.
- `active_node_at_cursor(client_doc_version, version, cursor_utf16)` resolves `active_node_id` directly from `DOC_CACHE` with zero source-string copy across WASM linear memory.
- `query_cached(kind, client_doc_version, cursor_utf16)` returns the same JSON as `complete`, `hover`, or `definition` for the current nonzero document version. The worker verifies exact source equality before calling it. On a miss (`undefined`) or when loading older assets it uses the full JSON request below.
- `complete(req_json)` returns low-latency context-aware completions for blocks, attributes, enum values, catalog modules, templates, parameters, local declarations, ABI methods, and Stage-0 builtins.
- `hover(req_json)` returns structured hover cards for assets, positions, modules, templates, contracts, ABI selectors, builtins, and exact integer wei scaling.
- `definition(req_json)` resolves go-to-definition targets for local declarations and external protocol module templates.
