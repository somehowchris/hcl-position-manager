#!/usr/bin/env bash
# Reproducible Android AAR + JNI .so build script for integrations/hpm-app-ffi (ADR-031).
#
# Uses cargo-ndk to cross-compile libhpm_app_ffi.so (--lib --no-default-features, excluding
# bindgen CLI deps) for Android ABIs (default: arm64-v8a, x86_64), generates Kotlin UniFFI
# bindings via bundled uniffi-bindgen, and packages hpm-app-ffi.aar.
#
# Usage:
#   build-android-aar.sh [--profile release|debug]
#                        [--abis arm64-v8a,x86_64]
#                        [--min-sdk 28]
#                        [--out-dir <DIR>]
#                        [--kotlin-out-dir <DIR>]
#                        [--skip-bindgen]
#                        [--dry-run]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CRATE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANIFEST_PATH="${CRATE_DIR}/Cargo.toml"
CONFIG_PATH="${CRATE_DIR}/uniffi.toml"

PROFILE="release"
ABIS_CSV="arm64-v8a,x86_64"
MIN_SDK="28"
OUT_DIR="${CRATE_DIR}/target/android"
KOTLIN_OUT_DIR="${CRATE_DIR}/generated/kotlin"
AAR_NAME="hpm-app-ffi.aar"
ANDROID_PACKAGE="dev.hpm.glacier.ffi"
SKIP_BINDGEN=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: build-android-aar.sh [options]

Options:
  --profile <release|debug>    Cargo build profile (default: release)
  --abis <CSV>                 Comma-separated Android ABIs (default: arm64-v8a,x86_64)
  --min-sdk <API>              Minimum Android NDK platform level (default: 28)
  --out-dir <DIR>              Output directory for hpm-app-ffi.aar & jniLibs (default: target/android)
  --kotlin-out-dir <DIR>       Output directory for generated Kotlin bindings (default: generated/kotlin)
  --skip-bindgen               Reuse existing generated/kotlin UniFFI wrapper
  --dry-run                    Validate arguments & print deterministic build commands without executing
  -h, --help                   Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      [[ $# -ge 2 ]] || { echo "ERROR: --profile requires a value" >&2; exit 2; }
      PROFILE="$2"; shift 2 ;;
    --abis)
      [[ $# -ge 2 ]] || { echo "ERROR: --abis requires a value" >&2; exit 2; }
      ABIS_CSV="$2"; shift 2 ;;
    --min-sdk)
      [[ $# -ge 2 ]] || { echo "ERROR: --min-sdk requires a value" >&2; exit 2; }
      MIN_SDK="$2"; shift 2 ;;
    --out-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --out-dir requires a value" >&2; exit 2; }
      OUT_DIR="$2"; shift 2 ;;
    --kotlin-out-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --kotlin-out-dir requires a value" >&2; exit 2; }
      KOTLIN_OUT_DIR="$2"; shift 2 ;;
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

if ! [[ "${MIN_SDK}" =~ ^[0-9]+$ ]] || [[ "${MIN_SDK}" -lt 24 ]]; then
  echo "ERROR: --min-sdk must be an integer >= 24 (got '${MIN_SDK}')" >&2
  exit 2
fi

IFS=',' read -r -a ABIS <<< "${ABIS_CSV}"
if [[ "${#ABIS[@]}" -eq 0 ]]; then
  echo "ERROR: --abis must list at least one Android ABI" >&2
  exit 2
fi

abi_to_rust_target() {
  case "$1" in
    arm64-v8a) echo "aarch64-linux-android" ;;
    x86_64) echo "x86_64-linux-android" ;;
    armeabi-v7a) echo "armv7-linux-androideabi" ;;
    x86) echo "i686-linux-android" ;;
    *)
      echo "ERROR: Unsupported Android ABI '$1' (supported: arm64-v8a, x86_64, armeabi-v7a, x86)" >&2
      exit 2 ;;
  esac
}

RUST_TARGETS=()
NDK_TARGET_ARGS=()
for abi in "${ABIS[@]}"; do
  RUST_TARGETS+=("$(abi_to_rust_target "${abi}")")
  NDK_TARGET_ARGS+=(-t "${abi}")
done

CARGO_PROFILE_ARGS=()
if [[ "${PROFILE}" == "release" ]]; then
  CARGO_PROFILE_ARGS=(--release)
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
  require_tool cargo
  require_tool rustup
  require_tool python3
  if ! cargo ndk --version >/dev/null 2>&1; then
    echo "ERROR: cargo-ndk is required (install via 'cargo install cargo-ndk --locked'). Re-run with --dry-run to inspect the build plan." >&2
    exit 1
  fi
  if [[ -z "${ANDROID_NDK_HOME:-}" && -z "${ANDROID_NDK_ROOT:-}" ]]; then
    echo "ERROR: ANDROID_NDK_HOME (or ANDROID_NDK_ROOT) must point to an installed Android NDK." >&2
    exit 1
  fi
fi

echo "==> Building ${AAR_NAME} (profile=${PROFILE}, abis=${ABIS_CSV}, min_sdk=${MIN_SDK}, dry_run=${DRY_RUN})"
echo "    Manifest:      ${MANIFEST_PATH}"
echo "    UniFFI config: ${CONFIG_PATH}"
echo "    Output dir:    ${OUT_DIR}"
echo "    Kotlin dir:    ${KOTLIN_OUT_DIR}"
echo "    Rust targets:  ${RUST_TARGETS[*]}"

# 1. Verify custody isolation before compiling Android artifacts (INV-CLI-06).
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

# 2. Install Rust Android targets and cross-compile cdylib (.so) with cargo-ndk.
STAGE_DIR="${OUT_DIR}/aar-staging"
JNI_DIR="${STAGE_DIR}/jni"
AAR_PATH="${OUT_DIR}/${AAR_NAME}"

run_cmd rm -rf "${STAGE_DIR}" "${AAR_PATH}"
run_cmd mkdir -p "${JNI_DIR}" "${OUT_DIR}/jniLibs"

for target in "${RUST_TARGETS[@]}"; do
  run_cmd rustup target add "${target}"
done

run_cmd cargo ndk \
  "${NDK_TARGET_ARGS[@]}" \
  --platform "${MIN_SDK}" \
  -o "${JNI_DIR}" \
  build \
  --manifest-path "${MANIFEST_PATH}" \
  --locked \
  --lib \
  --no-default-features \
  "${CARGO_PROFILE_ARGS[@]}"

# Mirror jniLibs alongside the AAR for direct Gradle project consumption.
run_cmd cp -R "${JNI_DIR}/." "${OUT_DIR}/jniLibs/"

# 3. Generate Kotlin UniFFI bindings from the primary compiled .so library.
PRIMARY_ABI="${ABIS[0]}"
BINDGEN_SO="${JNI_DIR}/${PRIMARY_ABI}/libhpm_app_ffi.so"
if [[ "${SKIP_BINDGEN}" -eq 0 ]]; then
  run_cmd mkdir -p "${KOTLIN_OUT_DIR}"
  run_cmd cargo run \
    --manifest-path "${MANIFEST_PATH}" \
    --locked \
    --bin uniffi-bindgen -- \
    generate \
    --library "${BINDGEN_SO}" \
    --config "${CONFIG_PATH}" \
    --language kotlin \
    --out-dir "${KOTLIN_OUT_DIR}" \
    --no-format
fi

# 4. Write AAR metadata files (AndroidManifest.xml, proguard.txt, R.txt, empty classes.jar)
#    and assemble deterministic ZIP archive (.aar).
if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[dry-run] write ${STAGE_DIR}/AndroidManifest.xml (package=${ANDROID_PACKAGE}, minSdk=${MIN_SDK})"
  echo "[dry-run] write ${STAGE_DIR}/proguard.txt (keep ${ANDROID_PACKAGE}.** and com.sun.jna.**)"
  echo "[dry-run] write ${STAGE_DIR}/R.txt and empty ${STAGE_DIR}/classes.jar"
  echo "[dry-run] package deterministic ${AAR_PATH} and emit ${OUT_DIR}/SHA256SUMS"
else
  cat > "${STAGE_DIR}/AndroidManifest.xml" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="${ANDROID_PACKAGE}">
    <uses-sdk android:minSdkVersion="${MIN_SDK}" />
</manifest>
EOF

  cat > "${STAGE_DIR}/proguard.txt" <<EOF
-keep class ${ANDROID_PACKAGE}.** { *; }
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { public *; }
EOF

  : > "${STAGE_DIR}/R.txt"

  python3 - "${STAGE_DIR}" "${AAR_PATH}" "${OUT_DIR}/SHA256SUMS" <<'PY'
import hashlib
import os
import sys
import zipfile

stage_dir, aar_path, sums_path = sys.argv[1], sys.argv[2], sys.argv[3]
classes_jar = os.path.join(stage_dir, "classes.jar")
with zipfile.ZipFile(classes_jar, "w", compression=zipfile.ZIP_DEFLATED) as jar:
    info = zipfile.ZipInfo("META-INF/MANIFEST.MF", date_time=(1980, 1, 1, 0, 0, 0))
    jar.writestr(info, "Manifest-Version: 1.0\nCreated-By: hpm-app-ffi\n")

entries = []
for root, _, files in os.walk(stage_dir):
    for name in files:
        full = os.path.join(root, name)
        rel = os.path.relpath(full, stage_dir).replace(os.sep, "/")
        entries.append((rel, full))
entries.sort(key=lambda item: item[0])

with zipfile.ZipFile(aar_path, "w", compression=zipfile.ZIP_DEFLATED) as aar:
    for rel, full in entries:
        info = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
        with open(full, "rb") as fh:
            aar.writestr(info, fh.read())

digest = hashlib.sha256()
with open(aar_path, "rb") as fh:
    for chunk in iter(lambda: fh.read(65536), b""):
        digest.update(chunk)
with open(sums_path, "w", encoding="utf-8") as fh:
    fh.write(f"{digest.hexdigest()}  {os.path.basename(aar_path)}\n")
PY
fi

echo "OK: ${AAR_NAME} plan complete (${AAR_PATH})."
