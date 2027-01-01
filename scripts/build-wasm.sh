#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/apps/web/public/wasm"
TARGET_BASE="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"
WASM_TARGET="${TARGET_BASE}/wasm32-unknown-unknown/wasm-release/hpm_wasm.wasm"

mkdir -p "${OUT_DIR}"

echo "[build-wasm] Building hpm-wasm (wasm32-unknown-unknown, profile=wasm-release, cdylib LTO)..."
# Use `cargo rustc --crate-type cdylib` rather than `cargo build`: `hpm-wasm/Cargo.toml` declares
# `["cdylib", "rlib"]` for native x86_64 tests, and Cargo disables fat LTO when emitting an `rlib`.
cargo rustc --locked \
  -p hpm-wasm \
  --target wasm32-unknown-unknown \
  --profile wasm-release \
  --crate-type cdylib \
  --manifest-path "${ROOT_DIR}/Cargo.toml"

if ! command -v wasm-bindgen >/dev/null 2>&1; then
  echo "[build-wasm] ERROR: wasm-bindgen CLI not found. Install matching version:" >&2
  echo "  cargo install --locked -f wasm-bindgen-cli --version 0.2.130" >&2
  exit 1
fi

echo "[build-wasm] Running wasm-bindgen (--target web --no-typescript)..."
wasm-bindgen \
  --target web \
  --no-typescript \
  --remove-name-section \
  --remove-producers-section \
  --out-dir "${OUT_DIR}" \
  --out-name hpm_wasm \
  "${WASM_TARGET}"

# Ensure no stray wasm-bindgen .gitignore blocks tracking or static serving.
rm -f "${OUT_DIR}/.gitignore"

if command -v wasm-opt >/dev/null 2>&1; then
  PRE_OPT_BYTES="$(wc -c < "${OUT_DIR}/hpm_wasm_bg.wasm")"
  echo "[build-wasm] Running wasm-opt -Oz size optimization pass..."
  wasm-opt -Oz \
    --enable-bulk-memory \
    --enable-sign-ext \
    --enable-mutable-globals \
    --enable-nontrapping-float-to-int \
    "${OUT_DIR}/hpm_wasm_bg.wasm" \
    -o "${OUT_DIR}/hpm_wasm_bg.wasm.opt"
  mv "${OUT_DIR}/hpm_wasm_bg.wasm.opt" "${OUT_DIR}/hpm_wasm_bg.wasm"
  POST_OPT_BYTES="$(wc -c < "${OUT_DIR}/hpm_wasm_bg.wasm")"
  echo "[build-wasm] wasm-opt -Oz: ${PRE_OPT_BYTES} B -> ${POST_OPT_BYTES} B"
else
  echo "[build-wasm] NOTE: wasm-opt not found in PATH; skipping optional -Oz binaryen pass."
fi

echo "[build-wasm] Verifying hpm_wasm.js against web security guards..."
if grep -En '(dangerouslySetInnerHTML|\beval\s*\(|new\s+Function\s*\(|api\.llama\.fi|coins\.llama\.fi|api\.thegraph\.com|gateway\.thegraph\.com|api\.dune\.com|api\.etherscan\.io|api\.tenderly\.co|alchemy\.com/nft)' "${OUT_DIR}/hpm_wasm.js"; then
  echo "[build-wasm] ERROR: hpm_wasm.js triggered web security guard pattern!" >&2
  exit 1
fi

echo "[build-wasm] Emitting deterministic gzip-9 pre-compressed WASM & HPMCAT1 catalog..."
python3 - "${ROOT_DIR}" "${OUT_DIR}/hpm_wasm_bg.wasm" "${OUT_DIR}/hpm_wasm_bg.wasm.gz" "${OUT_DIR}/hpm-catalog.gz.bin" <<'PY'
import gzip
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
wasm_path = pathlib.Path(sys.argv[2])
wasm_gz_path = pathlib.Path(sys.argv[3])
cat_out_path = pathlib.Path(sys.argv[4])

# 1. Deterministic gzip-9 pre-compressed WASM binary for DecompressionStream + instantiateStreaming.
wasm_raw = wasm_path.read_bytes()
with wasm_gz_path.open("wb") as fh:
    with gzip.GzipFile(filename="", mode="wb", fileobj=fh, compresslevel=9, mtime=0) as gz:
        gz.write(wasm_raw)

# 2. Deterministic zero-escape HPMCAT1 UTF-8 framed catalog bundle (verbatim manifest, ABIs, modules).
manifest_path = root / "contracts" / "manifest.json"
manifest_raw = manifest_path.read_text(encoding="utf-8")
manifest = json.loads(manifest_raw)

abi_paths = set()
for entry in manifest.get("standards", []):
    abi_paths.add(entry["abi_path"])
for entry in manifest.get("contracts", []):
    abi_paths.add(entry["abi_path"])

abis = {}
for rel in sorted(abi_paths):
    abis[rel] = (root / "contracts" / rel).read_text(encoding="utf-8")

modules = {}
protocols_dir = root / "protocols"
for hcl_file in sorted(protocols_dir.rglob("*.hcl")):
    rel = hcl_file.relative_to(root).as_posix()
    modules[rel] = hcl_file.read_text(encoding="utf-8")

parts = ["HPMCAT1\n"]
manifest_bytes = manifest_raw.encode("utf-8")
parts.append(f"M {len(manifest_bytes)}\n")
parts.append(manifest_raw)
parts.append("\n")

for rel, text in sorted(abis.items()):
    kb = rel.encode("utf-8")
    vb = text.encode("utf-8")
    parts.append(f"A {len(kb)} {len(vb)}\n")
    parts.append(rel)
    parts.append(text)
    parts.append("\n")

for rel, text in sorted(modules.items()):
    kb = rel.encode("utf-8")
    vb = text.encode("utf-8")
    parts.append(f"P {len(kb)} {len(vb)}\n")
    parts.append(rel)
    parts.append(text)
    parts.append("\n")

payload = "".join(parts).encode("utf-8")

with cat_out_path.open("wb") as fh:
    with gzip.GzipFile(filename="", mode="wb", fileobj=fh, compresslevel=9, mtime=0) as gz:
        gz.write(payload)

print(
    f"[build-wasm] Catalog packed (HPMCAT1): {len(abis)} unique ABIs, {len(modules)} HCL modules, "
    f"raw={len(payload)} B, gzip={cat_out_path.stat().st_size} B"
)
PY

WASM_RAW_BYTES="$(wc -c < "${OUT_DIR}/hpm_wasm_bg.wasm")"
WASM_GZ_BYTES="$(wc -c < "${OUT_DIR}/hpm_wasm_bg.wasm.gz")"
CAT_GZ_BYTES="$(wc -c < "${OUT_DIR}/hpm-catalog.gz.bin")"
JS_RAW_BYTES="$(wc -c < "${OUT_DIR}/hpm_wasm.js")"

echo "[build-wasm] Emitted static assets in ${OUT_DIR}:"
echo "  hpm_wasm.js           : ${JS_RAW_BYTES} B"
echo "  hpm_wasm_bg.wasm      : ${WASM_RAW_BYTES} B"
echo "  hpm_wasm_bg.wasm.gz   : ${WASM_GZ_BYTES} B (gzip-9)"
echo "  hpm-catalog.gz.bin    : ${CAT_GZ_BYTES} B (gzip-9 HPMCAT1)"
