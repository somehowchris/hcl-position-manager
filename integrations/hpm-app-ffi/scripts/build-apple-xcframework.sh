#!/usr/bin/env bash
# Reproducible Apple XCFramework build script for integrations/hpm-app-ffi (ADR-031).
#
# Builds static Rust libraries (--lib --no-default-features, excluding bindgen CLI deps) for:
#   - Universal macOS: aarch64-apple-darwin + x86_64-apple-darwin (lipo)
#   - iOS / iPadOS arm64: aarch64-apple-ios
#   - iOS Simulator: aarch64-apple-ios-sim (plus optional x86_64-apple-ios via --include-x86-sim)
# Generates fresh Swift bindings via bundled uniffi-bindgen and bundles HpmAppFfi.xcframework.
#
# Note (ADR-031): watchOS intentionally links ZERO Rust code; watchOS consumes
# bounded WatchSnapshotV1 (<= 16,384 bytes) over WatchConnectivity / App Group.
#
# Usage:
#   build-apple-xcframework.sh [--profile release|debug]
#                              [--out-dir <DIR>]
#                              [--swift-out-dir <DIR>]
#                              [--include-x86-sim]
#                              [--skip-bindgen]
#                              [--dry-run]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CRATE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANIFEST_PATH="${CRATE_DIR}/Cargo.toml"
CONFIG_PATH="${CRATE_DIR}/uniffi.toml"

PROFILE="release"
OUT_DIR="${CRATE_DIR}/target/xcframework"
SWIFT_OUT_DIR="${CRATE_DIR}/generated/swift"
FRAMEWORK_NAME="HpmAppFfi"
FFI_MODULE_NAME="hpm_app_ffiFFI"
LIB_NAME="libhpm_app_ffi.a"
INCLUDE_X86_SIM=0
SKIP_BINDGEN=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: build-apple-xcframework.sh [options]

Options:
  --profile <release|debug>    Cargo build profile (default: release)
  --out-dir <DIR>              Output directory for HpmAppFfi.xcframework (default: target/xcframework)
  --swift-out-dir <DIR>        Output directory for generated Swift bindings (default: generated/swift)
  --include-x86-sim            Also build x86_64-apple-ios and lipo with aarch64-apple-ios-sim
  --skip-bindgen               Reuse existing generated/swift headers & Swift wrapper
  --dry-run                    Validate arguments & print deterministic build commands without executing
  -h, --help                   Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      [[ $# -ge 2 ]] || { echo "ERROR: --profile requires a value" >&2; exit 2; }
      PROFILE="$2"; shift 2 ;;
    --out-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --out-dir requires a value" >&2; exit 2; }
      OUT_DIR="$2"; shift 2 ;;
    --swift-out-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --swift-out-dir requires a value" >&2; exit 2; }
      SWIFT_OUT_DIR="$2"; shift 2 ;;
    --include-x86-sim)
      INCLUDE_X86_SIM=1; shift ;;
    --skip-bindgen)
      SKIP_BINDGEN=1; shift ;;
    --dry-run)
      DRY_RUN=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "${PROFILE}" in
  release|debug) ;;
  *) echo "ERROR: --profile must be release or debug (got '${PROFILE}')" >&2; exit 2 ;;
esac

CARGO_PROFILE_ARGS=()
if [[ "${PROFILE}" == "release" ]]; then
  CARGO_PROFILE_ARGS=(--release)
fi

TARGETS=(
  "aarch64-apple-darwin"
  "x86_64-apple-darwin"
  "aarch64-apple-ios"
  "aarch64-apple-ios-sim"
)
if [[ "${INCLUDE_X86_SIM}" -eq 1 ]]; then
  TARGETS+=("x86_64-apple-ios")
fi

run_cmd() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '[dry-run]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

require_tool() {
  local tool="$1"
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "ERROR: Required tool '${tool}' not found in PATH." >&2
    exit 1
  fi
}

if [[ "${DRY_RUN}" -eq 0 ]]; then
  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "ERROR: Building Apple XCFrameworks requires macOS (Darwin) with Xcode command-line tools. Re-run with --dry-run on non-macOS hosts." >&2
    exit 1
  fi
  require_tool cargo
  require_tool rustup
  require_tool lipo
  require_tool xcodebuild
  require_tool shasum
fi

echo "==> Building ${FRAMEWORK_NAME}.xcframework (profile=${PROFILE}, dry_run=${DRY_RUN})"
echo "    Manifest:      ${MANIFEST_PATH}"
echo "    UniFFI config: ${CONFIG_PATH}"
echo "    Output dir:    ${OUT_DIR}"
echo "    Swift dir:     ${SWIFT_OUT_DIR}"
echo "    Targets:       ${TARGETS[*]}"

# 1. Verify custody isolation before compiling Apple artifacts (INV-CLI-06).
BANNED_REGEX='^(hpm-exec|alloy-signer-local|eth-keystore|secp256k1|alloy-signer-ledger|alloy-signer-trezor|alloy-signer-aws|alloy-signer-gcp|coins-bip32|coins-bip39|yubihsm|ethers|op-revm|rhai|alloy)$'
if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[dry-run] cargo tree --manifest-path ${MANIFEST_PATH} --all-features --target all -e all --locked (assert zero matches for INV-CLI-06 banned regex)"
else
  hits="$(cargo tree --manifest-path "${MANIFEST_PATH}" --all-features --target all -e all --locked --prefix none --format '{p}' \
    | awk '{print $1}' | sort -u | grep -E "${BANNED_REGEX}" || true)"
  if [[ -n "${hits}" ]]; then
    echo "ERROR: INV-CLI-06 violation — forbidden crate(s) detected: ${hits}" >&2
    exit 1
  fi
fi

# 2. Ensure required Rust targets are installed and compile staticlibs without CLI deps
#    in a single multi-target Cargo invocation (all Apple targets share identical flags/env,
#    so host proc-macros and build scripts compile once instead of once per target).
run_cmd rustup target add "${TARGETS[@]}"
CARGO_TARGET_ARGS=()
for target in "${TARGETS[@]}"; do
  CARGO_TARGET_ARGS+=(--target "${target}")
done
run_cmd cargo build \
  --manifest-path "${MANIFEST_PATH}" \
  --locked \
  --lib \
  --no-default-features \
  "${CARGO_TARGET_ARGS[@]}" \
  ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"}

# 3. Generate Swift bindings + C header + modulemap from compiled library.
BINDGEN_LIB="${CRATE_DIR}/target/aarch64-apple-darwin/${PROFILE}/${LIB_NAME}"
if [[ "${SKIP_BINDGEN}" -eq 0 ]]; then
  run_cmd mkdir -p "${SWIFT_OUT_DIR}"
  run_cmd cargo run \
    --manifest-path "${MANIFEST_PATH}" \
    --locked \
    --bin uniffi-bindgen -- \
    generate \
    --library "${BINDGEN_LIB}" \
    --config "${CONFIG_PATH}" \
    --language swift \
    --out-dir "${SWIFT_OUT_DIR}" \
    --no-format
fi

# 4. Stage universal slices via lipo and clean header directories.
STAGE_DIR="${OUT_DIR}/staging"
MACOS_UNIVERSAL_DIR="${STAGE_DIR}/macos-universal"
IOS_SIM_DIR="${STAGE_DIR}/ios-simulator"
HEADERS_DIR="${STAGE_DIR}/headers"
XCFRAMEWORK_PATH="${OUT_DIR}/${FRAMEWORK_NAME}.xcframework"

run_cmd rm -rf "${STAGE_DIR}" "${XCFRAMEWORK_PATH}"
run_cmd mkdir -p "${MACOS_UNIVERSAL_DIR}" "${IOS_SIM_DIR}" "${HEADERS_DIR}"

run_cmd lipo -create \
  "${CRATE_DIR}/target/aarch64-apple-darwin/${PROFILE}/${LIB_NAME}" \
  "${CRATE_DIR}/target/x86_64-apple-darwin/${PROFILE}/${LIB_NAME}" \
  -output "${MACOS_UNIVERSAL_DIR}/${LIB_NAME}"

if [[ "${INCLUDE_X86_SIM}" -eq 1 ]]; then
  run_cmd lipo -create \
    "${CRATE_DIR}/target/aarch64-apple-ios-sim/${PROFILE}/${LIB_NAME}" \
    "${CRATE_DIR}/target/x86_64-apple-ios/${PROFILE}/${LIB_NAME}" \
    -output "${IOS_SIM_DIR}/${LIB_NAME}"
else
  run_cmd cp \
    "${CRATE_DIR}/target/aarch64-apple-ios-sim/${PROFILE}/${LIB_NAME}" \
    "${IOS_SIM_DIR}/${LIB_NAME}"
fi

run_cmd cp "${SWIFT_OUT_DIR}/${FFI_MODULE_NAME}.h" "${HEADERS_DIR}/${FFI_MODULE_NAME}.h"
run_cmd cp "${SWIFT_OUT_DIR}/${FFI_MODULE_NAME}.modulemap" "${HEADERS_DIR}/module.modulemap"

# 5. Assemble HpmAppFfi.xcframework across macOS universal, iOS arm64, and iOS Simulator.
run_cmd xcodebuild -create-xcframework \
  -library "${MACOS_UNIVERSAL_DIR}/${LIB_NAME}" -headers "${HEADERS_DIR}" \
  -library "${CRATE_DIR}/target/aarch64-apple-ios/${PROFILE}/${LIB_NAME}" -headers "${HEADERS_DIR}" \
  -library "${IOS_SIM_DIR}/${LIB_NAME}" -headers "${HEADERS_DIR}" \
  -output "${XCFRAMEWORK_PATH}"

# 6. Emit deterministic SHA-256 manifest for CI reproducibility.
if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[dry-run] (cd ${OUT_DIR} && find ${FRAMEWORK_NAME}.xcframework -type f | LC_ALL=C sort | while IFS= read -r f; do shasum -a 256 \"\${f}\"; done > SHA256SUMS)"
else
  (
    cd "${OUT_DIR}"
    find "${FRAMEWORK_NAME}.xcframework" -type f | LC_ALL=C sort | while IFS= read -r f; do
      shasum -a 256 "${f}"
    done > SHA256SUMS
  )
fi

echo "OK: ${FRAMEWORK_NAME}.xcframework plan complete (${XCFRAMEWORK_PATH})."
