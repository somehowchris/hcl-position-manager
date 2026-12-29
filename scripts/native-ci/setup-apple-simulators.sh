#!/usr/bin/env bash
# Deterministic iOS + watchOS companion simulator bootstrap & status-bar freeze
# for macOS CI runners (macos-15).
#
# Usage:
#   setup-apple-simulators.sh [--ios-device "iPhone 16 Pro"]
#                             [--watch-device "Apple Watch Series 10 (46mm)"]
#                             [--appearance light|dark]
#                             [--content-size L]
#                             [--increase-contrast disabled|enabled]
#                             [--reduce-motion 1|0]
#                             [--no-pair-watch]
#                             [--select-only | --ios-only | --watch-only]
#                             [--state-dir /tmp/hpm-apple-sim]
#                             [--shutdown] [--dry-run]
set -euo pipefail

IOS_DEVICE_PREFERRED="${HPM_IOS_DEVICE:-iPhone 16 Pro}"
WATCH_DEVICE_PREFERRED="${HPM_WATCH_DEVICE:-Apple Watch Series 10 (46mm)}"
APPEARANCE="${HPM_APPLE_APPEARANCE:-light}"
CONTENT_SIZE="${HPM_APPLE_CONTENT_SIZE:-L}"
INCREASE_CONTRAST="${HPM_APPLE_INCREASE_CONTRAST:-disabled}"
REDUCE_MOTION="${HPM_APPLE_REDUCE_MOTION:-1}"
PAIR_WATCH=1
PHASE="all"
DRY_RUN=0
SHUTDOWN_ONLY=0
STATE_DIR="${HPM_APPLE_SIM_STATE_DIR:-/tmp/hpm-apple-sim}"

usage() {
  cat <<'EOF'
Usage: setup-apple-simulators.sh [options]

Options:
  --ios-device <NAME>          Preferred iOS Simulator device name (default: "iPhone 16 Pro")
  --watch-device <NAME>        Preferred watchOS Simulator device name (default: "Apple Watch Series 10 (46mm)")
  --appearance <light|dark>    Deterministic UI appearance (default: light)
  --content-size <CAT>         Dynamic Type category: XS|S|M|L|XL|XXL|XXXL|AX1..AX5 (default: L)
  --increase-contrast <MODE>   enabled|disabled (default: disabled)
  --reduce-motion <0|1>        Deterministic Reduce Motion toggle (default: 1)
  --no-pair-watch              Skip watchOS companion simulator pairing
  --select-only                Select & pair UDIDs and export env/state without booting any simulator
  --ios-only                   Boot and configure only the iOS Simulator (leaves watchOS shutdown)
  --watch-only                 Boot and configure only the watchOS companion Simulator
  --state-dir <DIR>            Directory for simulator state metadata (default: /tmp/hpm-apple-sim)
  --shutdown                   Shut down simulators recorded in state-dir
  --dry-run                    Validate arguments & print deterministic simctl plan without booting
  -h, --help                   Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ios-device)
      [[ $# -ge 2 ]] || { echo "ERROR: --ios-device requires a value" >&2; exit 2; }
      IOS_DEVICE_PREFERRED="$2"; shift 2 ;;
    --watch-device)
      [[ $# -ge 2 ]] || { echo "ERROR: --watch-device requires a value" >&2; exit 2; }
      WATCH_DEVICE_PREFERRED="$2"; shift 2 ;;
    --appearance)
      [[ $# -ge 2 ]] || { echo "ERROR: --appearance requires a value" >&2; exit 2; }
      APPEARANCE="$2"; shift 2 ;;
    --content-size)
      [[ $# -ge 2 ]] || { echo "ERROR: --content-size requires a value" >&2; exit 2; }
      CONTENT_SIZE="$2"; shift 2 ;;
    --increase-contrast)
      [[ $# -ge 2 ]] || { echo "ERROR: --increase-contrast requires a value" >&2; exit 2; }
      INCREASE_CONTRAST="$2"; shift 2 ;;
    --reduce-motion)
      [[ $# -ge 2 ]] || { echo "ERROR: --reduce-motion requires a value" >&2; exit 2; }
      REDUCE_MOTION="$2"; shift 2 ;;
    --no-pair-watch) PAIR_WATCH=0; shift ;;
    --select-only) PHASE="select-only"; shift ;;
    --ios-only) PHASE="ios-only"; shift ;;
    --watch-only) PHASE="watch-only"; shift ;;
    --state-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --state-dir requires a value" >&2; exit 2; }
      STATE_DIR="$2"; shift 2 ;;
    --shutdown) SHUTDOWN_ONLY=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "${APPEARANCE}" in
  light|dark) ;;
  *) echo "ERROR: --appearance must be light or dark (got '${APPEARANCE}')" >&2; exit 2 ;;
esac

case "${INCREASE_CONTRAST}" in
  enabled|disabled) ;;
  *) echo "ERROR: --increase-contrast must be enabled or disabled (got '${INCREASE_CONTRAST}')" >&2; exit 2 ;;
esac

case "${REDUCE_MOTION}" in
  0|1) ;;
  *) echo "ERROR: --reduce-motion must be 0 or 1 (got '${REDUCE_MOTION}')" >&2; exit 2 ;;
esac

map_content_size() {
  case "$1" in
    XS) echo "extra-small" ;;
    S) echo "small" ;;
    M) echo "medium" ;;
    L) echo "large" ;;
    XL) echo "extra-large" ;;
    XXL) echo "extra-extra-large" ;;
    XXXL) echo "extra-extra-extra-large" ;;
    AX1) echo "accessibility-medium" ;;
    AX2) echo "accessibility-large" ;;
    AX3) echo "accessibility-extra-large" ;;
    AX4) echo "accessibility-extra-extra-large" ;;
    AX5) echo "accessibility-extra-extra-extra-large" ;;
    extra-small|small|medium|large|extra-large|extra-extra-large|extra-extra-extra-large|accessibility-*)
      echo "$1" ;;
    *)
      echo "ERROR: Unsupported --content-size '${1}'" >&2
      exit 2 ;;
  esac
}

SIMCTL_CONTENT_SIZE="$(map_content_size "${CONTENT_SIZE}")"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  cat <<EOF
[dry-run] Apple Simulator deterministic configuration plan:
  host_os: $(uname -s)
  phase: ${PHASE}
  ios_device_preferred: ${IOS_DEVICE_PREFERRED}
  watch_device_preferred: ${WATCH_DEVICE_PREFERRED}
  pair_watch: ${PAIR_WATCH}
  appearance: ${APPEARANCE}
  content_size: ${CONTENT_SIZE} (simctl=${SIMCTL_CONTENT_SIZE})
  increase_contrast: ${INCREASE_CONTRAST}
  reduce_motion: ${REDUCE_MOTION}
  status_bar_override: --time 9:41 --dataNetwork wifi --wifiMode active --wifiBars 3 --cellularMode active --cellularBars 4 --operatorName "" --batteryState charged --batteryLevel 100
  state_dir: ${STATE_DIR}
EOF
  exit 0
fi

if [[ "${SHUTDOWN_ONLY}" -eq 1 ]]; then
  if [[ -f "${STATE_DIR}/apple-simulators.env" ]]; then
    # shellcheck disable=SC1091
    source "${STATE_DIR}/apple-simulators.env"
    if command -v xcrun >/dev/null 2>&1; then
      [[ -n "${HPM_WATCH_SIM_UDID:-}" ]] && xcrun simctl shutdown "${HPM_WATCH_SIM_UDID}" 2>/dev/null || true
      [[ -n "${HPM_IOS_SIM_UDID:-}" ]] && xcrun simctl shutdown "${HPM_IOS_SIM_UDID}" 2>/dev/null || true
    fi
  fi
  rm -rf "${STATE_DIR}"
  echo "Apple simulator shutdown complete."
  exit 0
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: setup-apple-simulators.sh requires macOS (Darwin); got $(uname -s)." >&2
  exit 1
fi

if ! command -v xcrun >/dev/null 2>&1 || ! xcrun simctl help >/dev/null 2>&1; then
  echo "ERROR: xcrun simctl is unavailable on this macOS runner." >&2
  exit 1
fi

mkdir -p "${STATE_DIR}"

export_env_var() {
  local key="$1"
  local val="$2"
  export "${key}=${val}"
  printf 'export %s=%q\n' "${key}" "${val}" >> "${STATE_DIR}/apple-simulators.env"
  if [[ -n "${GITHUB_ENV:-}" ]]; then
    printf '%s=%s\n' "${key}" "${val}" >> "${GITHUB_ENV}"
  fi
}

REUSED_STATE=0
if [[ "${PHASE}" == "ios-only" || "${PHASE}" == "watch-only" ]] && [[ -f "${STATE_DIR}/apple-simulators.env" ]]; then
  # shellcheck disable=SC1091
  source "${STATE_DIR}/apple-simulators.env"
  IOS_UDID="${HPM_IOS_SIM_UDID:-}"
  IOS_NAME="${HPM_IOS_SIM_NAME:-}"
  IOS_RUNTIME="${HPM_IOS_SIM_RUNTIME:-}"
  WATCH_UDID="${HPM_WATCH_SIM_UDID:-}"
  WATCH_NAME="${HPM_WATCH_SIM_NAME:-}"
  WATCH_RUNTIME="${HPM_WATCH_SIM_RUNTIME:-}"
  WATCH_PAIRED="${HPM_WATCH_SIM_PAIRED:-false}"
  if [[ -n "${IOS_UDID}" ]]; then
    REUSED_STATE=1
  fi
fi

if [[ "${REUSED_STATE}" -eq 0 ]]; then
  : > "${STATE_DIR}/apple-simulators.env"

  # Pick best available iOS & watchOS simulator UDIDs deterministically using python3 stdlib.
  DEVICES_JSON="${STATE_DIR}/simctl-devices.json"
  xcrun simctl list devices available -j > "${DEVICES_JSON}"

  SELECTION="$(python3 - "${DEVICES_JSON}" "${IOS_DEVICE_PREFERRED}" "${WATCH_DEVICE_PREFERRED}" <<'PYEOF'
import json, sys

devices_path, ios_pref, watch_pref = sys.argv[1], sys.argv[2], sys.argv[3]
with open(devices_path, encoding="utf-8") as fh:
    data = json.load(fh)
devices_by_runtime = data.get("devices", {})

def pick(runtime_prefix: str, preferred_name: str, fallback_substring: str):
    matching_runtimes = sorted(
        (rt for rt in devices_by_runtime if runtime_prefix in rt),
        reverse=True,
    )
    # 1. Exact preferred device name on newest runtime
    for rt in matching_runtimes:
        for dev in devices_by_runtime.get(rt, []):
            if dev.get("isAvailable", True) and dev.get("name") == preferred_name:
                return dev["udid"], dev["name"], rt
    # 2. Fallback to newest runtime with matching family (iPhone / Apple Watch)
    for rt in matching_runtimes:
        candidates = [
            dev for dev in devices_by_runtime.get(rt, [])
            if dev.get("isAvailable", True) and fallback_substring in dev.get("name", "")
        ]
        if candidates:
            # Prefer Pro / larger stable models deterministically
            candidates.sort(key=lambda d: d.get("name", ""), reverse=True)
            chosen = candidates[0]
            return chosen["udid"], chosen["name"], rt
    return "", "", ""

ios_udid, ios_name, ios_rt = pick("SimRuntime.iOS-", ios_pref, "iPhone")
watch_udid, watch_name, watch_rt = pick("SimRuntime.watchOS-", watch_pref, "Apple Watch")
# Emit 6 fields + trailing sentinel line so command substitution preserves empty watchOS fields.
for field in (ios_udid, ios_name, ios_rt, watch_udid, watch_name, watch_rt, "_"):
    print(str(field).replace("\r", " ").replace("\n", " "))
PYEOF
)"

  {
    IFS= read -r IOS_UDID
    IFS= read -r IOS_NAME
    IFS= read -r IOS_RUNTIME
    IFS= read -r WATCH_UDID
    IFS= read -r WATCH_NAME
    IFS= read -r WATCH_RUNTIME
  } <<< "${SELECTION}"

  if [[ -z "${IOS_UDID}" ]]; then
    echo "ERROR: No available iOS Simulator runtime/device found on this macOS runner." >&2
    exit 1
  fi

  echo "Selected iOS Simulator: ${IOS_NAME} (${IOS_UDID}, ${IOS_RUNTIME})"

  WATCH_PAIRED=false
  if [[ "${PAIR_WATCH}" -eq 1 ]] && [[ -n "${WATCH_UDID}" ]]; then
    echo "Selected watchOS Simulator: ${WATCH_NAME} (${WATCH_UDID}, ${WATCH_RUNTIME})"
    if xcrun simctl pair "${WATCH_UDID}" "${IOS_UDID}" 2>/dev/null; then
      WATCH_PAIRED=true
    else
      # Already paired or active pair exists — check pairs list
      if xcrun simctl list pairs -j | python3 -c '
import json, sys
data = json.load(sys.stdin)
watch_id, ios_id = sys.argv[1], sys.argv[2]
for pair in data.get("pairs", {}).values():
    if pair.get("watch", {}).get("udid") == watch_id and pair.get("phone", {}).get("udid") == ios_id:
        sys.exit(0)
sys.exit(1)
' "${WATCH_UDID}" "${IOS_UDID}"; then
        WATCH_PAIRED=true
      else
        echo "WARN: Could not pair watchOS simulator ${WATCH_UDID} with ${IOS_UDID}; booting standalone watch simulator." >&2
      fi
    fi
  else
    echo "NOTICE: watchOS simulator runtime unavailable or pairing disabled; continuing with iOS simulator only."
  fi

  export_env_var "HPM_IOS_SIM_UDID" "${IOS_UDID}"
  export_env_var "HPM_IOS_SIM_NAME" "${IOS_NAME}"
  export_env_var "HPM_IOS_SIM_RUNTIME" "${IOS_RUNTIME}"
  export_env_var "HPM_WATCH_SIM_UDID" "${WATCH_UDID}"
  export_env_var "HPM_WATCH_SIM_NAME" "${WATCH_NAME}"
  export_env_var "HPM_WATCH_SIM_RUNTIME" "${WATCH_RUNTIME}"
  export_env_var "HPM_WATCH_SIM_PAIRED" "${WATCH_PAIRED}"
  export_env_var "HPM_APPLE_APPEARANCE" "${APPEARANCE}"
  export_env_var "HPM_APPLE_CONTENT_SIZE" "${CONTENT_SIZE}"
  HPM_CONTRAST_MODE="standard"
  [[ "${INCREASE_CONTRAST}" == "enabled" ]] && HPM_CONTRAST_MODE="more"
  HPM_DYN_TYPE="default"
  case "${CONTENT_SIZE}" in
    XS|extra-small) HPM_DYN_TYPE="xSmall" ;;
    L|large) HPM_DYN_TYPE="default" ;;
    AX1|AX2|AX3|AX4|AX5) HPM_DYN_TYPE="${CONTENT_SIZE}" ;;
    *) HPM_DYN_TYPE="${CONTENT_SIZE}" ;;
  esac
  # ADR-031 §5 & SPEC-16 §7.1 shared hpm-app-core::test_hooks::TestHarnessConfig env contract
  export_env_var "HPM_TEST_FROZEN_CLOCK_MS" "1768470060000"
  export_env_var "HPM_TEST_DISABLE_MOTION" "${REDUCE_MOTION}"
  export_env_var "HPM_TEST_THEME" "${APPEARANCE}"
  export_env_var "HPM_TEST_CONTRAST" "${HPM_CONTRAST_MODE}"
  export_env_var "HPM_TEST_CVD" "off"
  export_env_var "HPM_TEST_LOCALE" "en-US"
  export_env_var "HPM_TEST_DYNAMIC_TYPE" "${HPM_DYN_TYPE}"
  export_env_var "HPM_TEST_FIXTURE_MODE" "1"

  python3 - "${STATE_DIR}/apple-simulators.json" "${IOS_UDID}" "${IOS_NAME}" "${IOS_RUNTIME}" "${WATCH_UDID}" "${WATCH_NAME}" "${WATCH_RUNTIME}" "${WATCH_PAIRED}" "${APPEARANCE}" "${CONTENT_SIZE}" <<'PYEOF'
import json, sys
out, ios_u, ios_n, ios_rt, w_u, w_n, w_rt, paired, app, cs = sys.argv[1:]
payload = {
    "ios": {"udid": ios_u, "name": ios_n, "runtime": ios_rt},
    "watchos": {"udid": w_u, "name": w_n, "runtime": w_rt, "paired": paired == "true"},
    "appearance": app,
    "content_size": cs,
    "status_bar_time": "9:41",
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
PYEOF
fi

if [[ "${PHASE}" == "select-only" ]]; then
  echo "Apple simulator selection complete (zero simulators booted): iOS=${IOS_NAME} (${IOS_UDID}), watchOS=${WATCH_NAME:-none} (paired=${WATCH_PAIRED})."
  exit 0
fi

BOOT_IOS=0
BOOT_WATCH=0
if [[ "${PHASE}" == "all" || "${PHASE}" == "ios-only" ]]; then
  BOOT_IOS=1
fi
if [[ "${PHASE}" == "all" || "${PHASE}" == "watch-only" ]] && [[ "${PAIR_WATCH}" -eq 1 ]] && [[ -n "${WATCH_UDID}" ]]; then
  BOOT_WATCH=1
fi

# Kick off requested boots before blocking on bootstatus so dual boots overlap when PHASE=all.
if [[ "${BOOT_IOS}" -eq 1 ]]; then
  xcrun simctl boot "${IOS_UDID}" 2>/dev/null || true
fi
if [[ "${BOOT_WATCH}" -eq 1 ]]; then
  xcrun simctl boot "${WATCH_UDID}" 2>/dev/null || true
fi

if [[ "${BOOT_IOS}" -eq 1 ]]; then
  xcrun simctl bootstatus "${IOS_UDID}" -b

  # Freeze iOS status bar for pixel-stable visual snapshots (Apple canonical 9:41, 100% battery, full signal)
  xcrun simctl status_bar "${IOS_UDID}" override \
    --time "9:41" \
    --dataNetwork wifi \
    --wifiMode active \
    --wifiBars 3 \
    --cellularMode active \
    --cellularBars 4 \
    --operatorName "" \
    --batteryState charged \
    --batteryLevel 100

  # Deterministic appearance, contrast, Dynamic Type, Reduce Motion, and keyboard banners
  xcrun simctl ui "${IOS_UDID}" appearance "${APPEARANCE}" || true
  xcrun simctl ui "${IOS_UDID}" increase_contrast "${INCREASE_CONTRAST}" || true
  xcrun simctl ui "${IOS_UDID}" content_size "${SIMCTL_CONTENT_SIZE}" || true
  xcrun simctl spawn "${IOS_UDID}" defaults write com.apple.Accessibility ReduceMotionEnabled -int "${REDUCE_MOTION}" || true
  xcrun simctl spawn "${IOS_UDID}" defaults write com.apple.Preferences KeyboardAutocorrection -bool NO || true
  xcrun simctl spawn "${IOS_UDID}" defaults write com.apple.Preferences KeyboardPrediction -bool NO || true
  xcrun simctl spawn "${IOS_UDID}" defaults write com.apple.Preferences DidShowContinuousPathIntroduction -bool YES || true
fi

if [[ "${BOOT_WATCH}" -eq 1 ]]; then
  xcrun simctl bootstatus "${WATCH_UDID}" -b || true
  xcrun simctl status_bar "${WATCH_UDID}" override \
    --time "9:41" \
    --batteryState charged \
    --batteryLevel 100 2>/dev/null || true
fi

echo "Apple simulator bootstrap complete (phase=${PHASE}): iOS=${IOS_NAME} (${IOS_UDID}), watchOS=${WATCH_NAME:-none} (paired=${WATCH_PAIRED})."
