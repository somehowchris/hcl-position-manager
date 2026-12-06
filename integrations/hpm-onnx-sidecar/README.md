# `hpm-onnx-sidecar` — Isolated Out-of-Process ONNX Inference Sidecar (`SPEC-14` / `ADR-030`)

Standalone Cargo workspace (`integrations/hpm-onnx-sidecar/Cargo.toml` + `Cargo.lock`), completely isolated from root `Cargo.toml` so ONNX runtimes never enter root `crates/hpm-*` and never share heap or crash domains with Reth.

## Architecture & Security Posture

- **Zero `unsafe` in first-party sidecar code (`#![forbid(unsafe_code)]`)** and zero private-key/custody dependencies (`INV-CLI-06`).
- **Dual-Engine Startup Attestation (`SPEC-14 §4.3`):**
  - Pure-Rust `tract-onnx 0.23.11` is always enabled as the deterministic offline/startup verifier and default serving backend (zero build-time downloads, 100% air-gapped compatible).
  - Optional `ort-backend` (`ort 2.0.0-rc.15` prebuilt ONNX Runtime 1.31) and `ort-dynamic` (`ORT_DYLIB_PATH` dynamic `libonnxruntime.so`) enable ONNX Runtime INT8 primary inference with mandatory cross-engine parity verification against `tract-onnx` (`<= 15 bps` drift across all golden vectors).
  - Fail-closed `E9121` exit on any SHA-256 mismatch (`models/manifest.toml`), schema violation, golden-vector drift, or engine parity divergence.
- **OS Sandboxing (`deploy/`):** Linux cgroups v2 (`512 MiB` RAM hard cap, `2` CPUs), `PrivateNetwork=yes` + `RestrictAddressFamilies=AF_UNIX`, seccomp-bpf allowing `socket(AF_UNIX)` only (zero `AF_INET`/`AF_INET6` egress), and Kubernetes/Calico zero-egress `NetworkPolicy`.

## `HPMX` Wire Contract (Shared Byte-for-Byte With `crates/hpm-exex-core`)

16-byte header + `rkyv 0.8.18` (`bytecheck`, little-endian) payload over `/run/hpm/onnx-sidecar.sock` (`0600`, Linux `SO_PEERCRED` UID verified):

```text
[magic: *b"HPMX" (4B)]
[wire_ver: u16 LE = 1]
[lane_id: u8]          # 0 = Tier A, 1 = Tier B, 2 = Health
[flags: u8]            # 0x00 = None, 0x01 = Request, 0x02 = Response, 0x04 = Error (OR'd w/ Response)
[payload_len: u32 LE]  # 1..=262_144 (256 KiB)
[crc32c: u32 LE]       # Pure-Rust Castagnoli CRC32C (poly 0x82F6_3B78) over rkyv_payload
[rkyv_payload: payload_len B]
```

- **Lane `0` (Tier A):** `TierAInferenceRequest` (`6,272` B: `[u16; 1024]`, `[u16; 2048]`, `[i32; 32]`) -> `OnnxVerdict` (`60` B)
- **Lane `1` (Tier B):** `TierBInferenceRequest` (`18,688` B: `[[u16; 256]; 32]`, `[[i32; 16]; 32]`, `[i32; 64]`) -> `OnnxVerdict` (`60` B)
- **Lane `2` (Health):** `SidecarHealthRequest { nonce: u64 }` -> `SidecarHealthResponse`
- **Verdict Invariants:** `sum(class_probs_bps) == 10_000` (exact Hamilton quantization), `uncertainty_bps <= 10_000`, `top_frame_indices: [u8; 4]`, `model_sha256: [u8; 32]`, `inference_us: u32`.

## Verification Commands

```bash
# Default pure-Rust tract-onnx verification (100% offline/air-gapped)
cd integrations/hpm-onnx-sidecar
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked

# Optional dual-engine ONNX Runtime + tract-onnx startup parity & E2E verification
cargo clippy --all-targets --features ort-backend -- -D warnings
cargo test --locked --features ort-backend

# Reproduce deterministic fixture ONNX models, golden vectors, and manifest
python3 scripts/generate_fixture_models.py
```
