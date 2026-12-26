# `hpm-exex-core`

Shared Reth `ExEx` feed frames, three-layer Copy-on-Write (`CoW`) state overlays, `HPMX` Unix-domain-socket framing, and zero-custody guardian and ONNX wire schemas (`SPEC-14`, `SPEC-15`, `ADR-030`).

## Core Invariants
- Zero first-party `dyn`, zero `Any`, zero `unsafe` (`#![forbid(unsafe_code)]`), zero floating-point types in monetary/gas/probability paths, and zero key-custody reachability (`hpm-exec` and `alloy-signer-local` are strictly excluded).
- Three-layer `CoW` `StateOverlayStack` (`L0` canonical `CanonicalStateReader` <- `L1` preconfirmation `CoWStateDelta` <- `L2` pending mempool `CoWStateDelta`) enforcing `TMPO19-13`/`19` absent-account semantics, `TMPO19-24` cache invalidation across `OverlayPin` transitions, and `TMPO19-29` `code_by_hash` loading.
- Byte-for-byte `HPMX` Castagnoli CRC32C (`0x82F6_3B78`) + `rkyv 0.8.18` `bytecheck` Unix-domain-socket framing (`0600` permissions + Linux `SO_PEERCRED` peer UID verification) shared verbatim across `hpm-exex-indexer`, `hpm-exex-sentinel`, `hpm-exec` guardian, and `integrations/hpm-onnx-sidecar`.
- RFC-2104 HMAC-SHA256 session authentication with constant-time verification (`subtle::ConstantTimeEq`), monotonic `intent_seq` anti-replay enforcement, and bounded `expires_at <= now + 12s` guardian intent TTLs (`E9130`).
