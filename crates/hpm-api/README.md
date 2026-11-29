# `hpm-api`

Axum `0.8` + `utoipa 5` `OpenAPI` 3.1 HTTP/SSE/`WebSocket` backend server backing the Glacier Ledger Web Workbench and programmatic operators.

## Core Invariants
- Strictly zero key custody (`INV-CLI-06`): global recursive guard rejects private keys, mnemonics, and passphrases on all JSON `POST` routes with RFC 9457 Problem Details; `/v1/execute` emits unsigned EIP-1559 payloads only.
- `X-HPM-Session` authentication on all mutating `/v1/*` routes and `/v1/review/latest`, W3C `traceparent` tracing, and atomic Prometheus `/metrics`.

## Quick Example

```rust
use hpm_api::{API_SCHEMA_VERSION, build_openapi};

assert_eq!(API_SCHEMA_VERSION, "1.0.0");
let doc = build_openapi();
assert!(!doc.paths.paths.is_empty());
```
