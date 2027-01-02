#!/usr/bin/env bash
# Deterministic Android SDK / AVD / headless emulator + SystemUI Demo Mode +
# zero animation-scale setup for Linux CI runners.
#
# Gracefully probes SDK/KVM availability when `apps/android/` is not yet present
# (`--require-emulator 0`, default), and boots/configures a deterministic Pixel AVD
# automatically once Android native app targets exist (or `--require-emulator 1`).
#
# Usage:
#   setup-android-emulator.sh [--api-level 35] [--avd-name hpm_ci_pixel_api35]
#                             [--device-profile pixel_8] [--theme light|dark]
#                             [--font-scale 1.0] [--require-emulator 0|1]
#                             [--configure-device-only] [--stop] [--dry-run]
set -euo pipefail

API_LEVEL="${HPM_ANDROID_API_LEVEL:-35}"
AVD_NAME="${HPM_ANDROID_AVD_NAME:-hpm_ci_pixel_api35}"
DEVICE_PROFILE="${HPM_ANDROID_DEVICE_PROFILE:-pixel_8}"
THEME="${HPM_ANDROID_THEME:-light}"
FONT_SCALE="${HPM_ANDROID_FONT_SCALE:-1.0}"
REQUIRE_EMULATOR="${HPM_ANDROID_REQUIRE_EMULATOR:-0}"
CONFIGURE_ONLY=0
STOP_ONLY=0
DRY_RUN=0
BOOT_TIMEOUT_SECS="${HPM_ANDROID_BOOT_TIMEOUT:-240}"
STATE_DIR="${HPM_ANDROID_STATE_DIR:-/tmp/hpm-android-emu}"

usage() {
  cat <<'EOF'
Usage: setup-android-emulator.sh [options]

Options:
  --api-level <N>           Android API level for AVD image (default: 35)
  --avd-name <NAME>         AVD name (default: hpm_ci_pixel_api35)
  --device-profile <ID>     AVD device profile (default: pixel_8)
  --theme <light|dark>      Deterministic UI night mode (default: light)
  --font-scale <FLOAT>      Deterministic system font scale (default: 1.0)
  --require-emulator <0|1>  Fail if KVM/emulator cannot boot (default: 0)
  --configure-device-only   Apply demo-mode & animation-scale=0 to already connected adb device
  --stop                    Stop CI-launched emulator and remove state directory
  --state-dir <DIR>         Directory for emulator PID & metadata (default: /tmp/hpm-android-emu)
  --dry-run                 Probe SDK/KVM and print planned setup without launching emulator
  -h, --help                Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --api-level)
      [[ $# -ge 2 ]] || { echo "ERROR: --api-level requires a value" >&2; exit 2; }
      API_LEVEL="$2"; shift 2 ;;
    --avd-name)
      [[ $# -ge 2 ]] || { echo "ERROR: --avd-name requires a value" >&2; exit 2; }
      AVD_NAME="$2"; shift 2 ;;
    --device-profile)
      [[ $# -ge 2 ]] || { echo "ERROR: --device-profile requires a value" >&2; exit 2; }
      DEVICE_PROFILE="$2"; shift 2 ;;
    --theme)
      [[ $# -ge 2 ]] || { echo "ERROR: --theme requires a value" >&2; exit 2; }
      THEME="$2"; shift 2 ;;
    --font-scale)
      [[ $# -ge 2 ]] || { echo "ERROR: --font-scale requires a value" >&2; exit 2; }
      FONT_SCALE="$2"; shift 2 ;;
    --require-emulator)
      [[ $# -ge 2 ]] || { echo "ERROR: --require-emulator requires a value" >&2; exit 2; }
      REQUIRE_EMULATOR="$2"; shift 2 ;;
    --configure-device-only) CONFIGURE_ONLY=1; shift ;;
    --stop) STOP_ONLY=1; shift ;;
    --state-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --state-dir requires a value" >&2; exit 2; }
      STATE_DIR="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "${THEME}" in
  light|dark) ;;
  *) echo "ERROR: --theme must be light or dark (got '${THEME}')" >&2; exit 2 ;;
esac

if ! [[ "${FONT_SCALE}" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
  echo "ERROR: --font-scale must be a non-negative number (got '${FONT_SCALE}')" >&2
  exit 2
fi

SDK_ROOT=""
detect_sdk_root() {
  local candidate
  SDK_ROOT=""
  for candidate in \
    "${ANDROID_HOME:-}" \
    "${ANDROID_SDK_ROOT:-}" \
    "/usr/local/lib/android/sdk" \
    "${HOME}/Android/Sdk"; do
    if [[ -n "${candidate}" ]] && [[ -d "${candidate}" ]]; then
      SDK_ROOT="${candidate}"
      return 0
    fi
  done
  return 1
}

detect_sdk_root || true
if [[ -n "${SDK_ROOT}" ]]; then
  export ANDROID_HOME="${SDK_ROOT}"
  export ANDROID_SDK_ROOT="${SDK_ROOT}"
  export PATH="${SDK_ROOT}/platform-tools:${SDK_ROOT}/emulator:${SDK_ROOT}/cmdline-tools/latest/bin:${PATH}"
fi

HAS_ADB=false
HAS_EMULATOR=false
HAS_SDKMANAGER=false
HAS_AVDMANAGER=false
HAS_KVM=false
command -v adb >/dev/null 2>&1 && HAS_ADB=true
command -v emulator >/dev/null 2>&1 && HAS_EMULATOR=true
command -v sdkmanager >/dev/null 2>&1 && HAS_SDKMANAGER=true
command -v avdmanager >/dev/null 2>&1 && HAS_AVDMANAGER=true
[[ -e /dev/kvm ]] && [[ -r /dev/kvm ]] && [[ -w /dev/kvm ]] && HAS_KVM=true

ENV_FILE_BUF=""
GITHUB_ENV_BUF=""

export_env_var() {
  local key="$1"
  local val="$2"
  local line=""
  export "${key}=${val}"
  printf -v line 'export %s=%q\n' "${key}" "${val}"
  ENV_FILE_BUF+="${line}"
  if [[ -n "${GITHUB_ENV:-}" ]]; then
    GITHUB_ENV_BUF+="${key}=${val}"$'\n'
  fi
}

flush_env_files() {
  [[ -d "${STATE_DIR}" ]] || mkdir -p "${STATE_DIR}"
  if [[ -n "${ENV_FILE_BUF}" ]]; then
    printf '%s' "${ENV_FILE_BUF}" >> "${STATE_DIR}/android-emulator.env"
    ENV_FILE_BUF=""
  fi
  if [[ -n "${GITHUB_ENV:-}" && -n "${GITHUB_ENV_BUF}" ]]; then
    printf '%s' "${GITHUB_ENV_BUF}" >> "${GITHUB_ENV}"
    GITHUB_ENV_BUF=""
  fi
}

is_printable_ascii() {
  local LC_ALL=C
  [[ "$1" =~ ^[[:print:]]*$ ]]
}

json_escape_printable_ascii() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  JSON_ESC_OUT="${s}"
}

write_state_json() {
  local emu_ready="$1"
  local serial="$2"
  local note="$3"
  [[ -d "${STATE_DIR}" ]] || mkdir -p "${STATE_DIR}"
  if [[ "${API_LEVEL}" =~ ^[0-9]+$ ]] \
    && is_printable_ascii "${SDK_ROOT}" \
    && is_printable_ascii "${AVD_NAME}" \
    && is_printable_ascii "${THEME}" \
    && is_printable_ascii "${FONT_SCALE}" \
    && is_printable_ascii "${serial}" \
    && is_printable_ascii "${note}"; then
    local api_int=$(( 10#${API_LEVEL} ))
    local j_sdk j_avd j_theme j_font j_serial j_note
    local b_adb=false b_emu=false b_kvm=false b_ready=false
    [[ "${HAS_ADB}" == "true" ]] && b_adb=true
    [[ "${HAS_EMULATOR}" == "true" ]] && b_emu=true
    [[ "${HAS_KVM}" == "true" ]] && b_kvm=true
    [[ "${emu_ready}" == "true" ]] && b_ready=true
    json_escape_printable_ascii "${SDK_ROOT}"; j_sdk="${JSON_ESC_OUT}"
    json_escape_printable_ascii "${AVD_NAME}"; j_avd="${JSON_ESC_OUT}"
    json_escape_printable_ascii "${THEME}"; j_theme="${JSON_ESC_OUT}"
    json_escape_printable_ascii "${FONT_SCALE}"; j_font="${JSON_ESC_OUT}"
    json_escape_printable_ascii "${serial}"; j_serial="${JSON_ESC_OUT}"
    json_escape_printable_ascii "${note}"; j_note="${JSON_ESC_OUT}"
    printf '{\n  "sdk_root": "%s",\n  "api_level": %d,\n  "avd_name": "%s",\n  "theme": "%s",\n  "font_scale": "%s",\n  "capabilities": {\n    "adb": %s,\n    "emulator": %s,\n    "kvm": %s\n  },\n  "emulator_ready": %s,\n  "serial": "%s",\n  "note": "%s"\n}\n' \
      "${j_sdk}" "${api_int}" "${j_avd}" "${j_theme}" "${j_font}" \
      "${b_adb}" "${b_emu}" "${b_kvm}" "${b_ready}" "${j_serial}" "${j_note}" \
      > "${STATE_DIR}/android-emulator.json"
    return 0
  fi
  python3 - "${STATE_DIR}/android-emulator.json" "${SDK_ROOT}" "${API_LEVEL}" "${AVD_NAME}" \
    "${THEME}" "${FONT_SCALE}" "${HAS_ADB}" "${HAS_EMULATOR}" "${HAS_KVM}" "${emu_ready}" "${serial}" "${note}" <<'PYEOF'
import json, sys
(out, sdk_root, api_level, avd_name, theme, font_scale,
 has_adb, has_emu, has_kvm, emu_ready, serial, note) = sys.argv[1:]
payload = {
    "sdk_root": sdk_root,
    "api_level": int(api_level),
    "avd_name": avd_name,
    "theme": theme,
    "font_scale": font_scale,
    "capabilities": {
        "adb": has_adb == "true",
        "emulator": has_emu == "true",
        "kvm": has_kvm == "true",
    },
    "emulator_ready": emu_ready == "true",
    "serial": serial,
    "note": note,
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
PYEOF
}

apply_deterministic_device_settings() {
  local serial="$1"
  local night_flag="no"
  [[ "${THEME}" == "dark" ]] && night_flag="yes"

  echo "Applying deterministic Android settings on ${serial} (theme=${THEME}, font_scale=${FONT_SCALE}, demo_clock=09:41)..."
  # Batch all 16 deterministic settings/broadcast/uimode commands into a single `adb shell`
  # invocation (1 host/adbd/device shell fork instead of 16) while preserving exact command order,
  # fail-fast semantics (`sh -e`), and `|| true` tolerance on optional uimode/keyguard commands.
  adb -s "${serial}" shell sh -es -- "${night_flag}" "${FONT_SCALE}" <<'ADBEOF'
# 1. Disable all window/transition/animator animations (zero motion flakiness)
settings put global window_animation_scale 0
settings put global transition_animation_scale 0
settings put global animator_duration_scale 0

# 2. Keep display awake and suppress soft IME overlay on hardware keyboard
settings put global stay_on_while_plugged_in 3
settings put secure show_ime_with_hard_keyboard 0

# 3. Deterministic dark/light theme and font scale
cmd uimode night "$1" || true
settings put system font_scale "$2"

# 4. SystemUI Demo Mode (frozen 09:41 clock, 100% battery, full Wi-Fi/mobile, zero notifications)
settings put global sysui_demo_allowed 1
am broadcast -a com.android.systemui.demo -e command enter
am broadcast -a com.android.systemui.demo -e command clock -e hhmm 0941
am broadcast -a com.android.systemui.demo -e command battery -e level 100 -e plugged false
am broadcast -a com.android.systemui.demo -e command network \
  -e wifi show -e level 4 -e mobile show -e datatype none -e level 4
am broadcast -a com.android.systemui.demo -e command notifications -e visible false
am broadcast -a com.android.systemui.demo -e command status \
  -e volume hide -e bluetooth disconnected -e location hide -e alarm hide

# Dismiss keyguard if still shown
wm dismiss-keyguard || true
input keyevent 82 || true
ADBEOF
}

if [[ "${STOP_ONLY}" -eq 1 ]]; then
  if [[ -f "${STATE_DIR}/emulator.pid" ]]; then
    PID=""
    IFS= read -r PID < "${STATE_DIR}/emulator.pid" 2>/dev/null || true
    if [[ "${HAS_ADB}" == "true" ]]; then
      adb emu kill 2>/dev/null || true
    fi
    if [[ -n "${PID}" ]] && kill -0 "${PID}" 2>/dev/null; then
      kill "${PID}" 2>/dev/null || true
    fi
  fi
  rm -rf "${STATE_DIR}"
  echo "Android emulator teardown complete."
  exit 0
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
  cat <<EOF
[dry-run] Android emulator deterministic setup plan:
  sdk_root: ${SDK_ROOT:-none}
  api_level: ${API_LEVEL}
  avd_name: ${AVD_NAME}
  device_profile: ${DEVICE_PROFILE}
  theme: ${THEME}
  font_scale: ${FONT_SCALE}
  require_emulator: ${REQUIRE_EMULATOR}
  capabilities: adb=${HAS_ADB} emulator=${HAS_EMULATOR} sdkmanager=${HAS_SDKMANAGER} avdmanager=${HAS_AVDMANAGER} kvm=${HAS_KVM}
  demo_mode: clock=0941 battery=100 wifi=4 notifications=hidden animation_scales=0
EOF
  exit 0
fi

mkdir -p "${STATE_DIR}"
: > "${STATE_DIR}/android-emulator.env"

if [[ "${CONFIGURE_ONLY}" -eq 1 ]]; then
  if [[ "${HAS_ADB}" != "true" ]]; then
    echo "ERROR: adb is not installed; cannot configure connected device." >&2
    exit 1
  fi
  SERIAL="$(adb devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
  if [[ -z "${SERIAL}" ]]; then
    echo "ERROR: No connected adb device in 'device' state." >&2
    exit 1
  fi
  apply_deterministic_device_settings "${SERIAL}"
  export_env_var "HPM_ANDROID_SERIAL" "${SERIAL}"
  export_env_var "HPM_ANDROID_EMU_READY" "true"
  export_env_var "HPM_ANDROID_SDK_ROOT" "${SDK_ROOT}"
  flush_env_files
  write_state_json "true" "${SERIAL}" "configured-existing-device"
  exit 0
fi

# Check whether we can actually boot a hardware-accelerated Android emulator on this runner.
if [[ "${HAS_ADB}" != "true" ]] || [[ "${HAS_EMULATOR}" != "true" ]] || [[ "${HAS_KVM}" != "true" ]]; then
  MSG="Android emulator unavailable on this runner (adb=${HAS_ADB}, emulator=${HAS_EMULATOR}, kvm=${HAS_KVM})"
  export_env_var "HPM_ANDROID_SERIAL" ""
  export_env_var "HPM_ANDROID_EMU_READY" "false"
  export_env_var "HPM_ANDROID_SDK_ROOT" "${SDK_ROOT}"
  # ADR-031 §5 & SPEC-16 §7.1 shared hpm-app-core::test_hooks::TestHarnessConfig env contract
  export_env_var "HPM_TEST_FROZEN_CLOCK_MS" "1768470060000"
  export_env_var "HPM_TEST_DISABLE_MOTION" "1"
  export_env_var "HPM_TEST_THEME" "${THEME}"
  export_env_var "HPM_TEST_CONTRAST" "standard"
  export_env_var "HPM_TEST_CVD" "off"
  export_env_var "HPM_TEST_LOCALE" "en-US"
  export_env_var "HPM_TEST_DYNAMIC_TYPE" "default"
  export_env_var "HPM_TEST_FIXTURE_MODE" "1"
  flush_env_files
  write_state_json "false" "" "${MSG}"
  if [[ "${REQUIRE_EMULATOR}" == "1" ]]; then
    echo "ERROR: ${MSG} and --require-emulator=1 was set." >&2
    exit 1
  fi
  echo "NOTICE: ${MSG}; continuing in harness synthetic/probe mode until apps/android/ + KVM runner are active."
  exit 0
fi

ARCH="$(uname -m)"
ABI="x86_64"
[[ "${ARCH}" == "aarch64" ]] || [[ "${ARCH}" == "arm64" ]] && ABI="arm64-v8a"
SYSTEM_IMAGE="system-images;android-${API_LEVEL};google_apis;${ABI}"

# Ensure system image & AVD exist
if ! emulator -list-avds | grep -Fxq "${AVD_NAME}"; then
  if [[ "${HAS_SDKMANAGER}" != "true" ]] || [[ "${HAS_AVDMANAGER}" != "true" ]]; then
    MSG="sdkmanager/avdmanager unavailable to provision AVD ${AVD_NAME}"
    write_state_json "false" "" "${MSG}"
    if [[ "${REQUIRE_EMULATOR}" == "1" ]]; then
      echo "ERROR: ${MSG}" >&2
      exit 1
    fi
    echo "NOTICE: ${MSG}; falling back to harness synthetic/probe mode."
    export_env_var "HPM_ANDROID_EMU_READY" "false"
    flush_env_files
    exit 0
  fi
  yes | sdkmanager --licenses >/dev/null 2>&1 || true
  sdkmanager --install "platform-tools" "platforms;android-${API_LEVEL}" "${SYSTEM_IMAGE}"
  echo "no" | avdmanager create avd --force \
    --name "${AVD_NAME}" \
    --package "${SYSTEM_IMAGE}" \
    --device "${DEVICE_PROFILE}"
fi

echo "Booting headless Android AVD '${AVD_NAME}' (API ${API_LEVEL}, ${ABI})..."
emulator -avd "${AVD_NAME}" \
  -no-window \
  -no-audio \
  -no-boot-anim \
  -no-snapshot-save \
  -gpu swiftshader_indirect \
  -camera-back none \
  -camera-front none \
  >"${STATE_DIR}/emulator.log" 2>&1 &
EMU_PID=$!
echo "${EMU_PID}" > "${STATE_DIR}/emulator.pid"

adb wait-for-device
SERIAL="$(adb devices | awk 'NR>1 && $2=="device" {print $1; exit}')"

BOOT_START_SECS="${SECONDS}"
BOOT_ATTEMPT=0
BOOTED=0
while (( SECONDS - BOOT_START_SECS < BOOT_TIMEOUT_SECS )); do
  if ! kill -0 "${EMU_PID}" 2>/dev/null; then
    echo "ERROR: Android emulator exited unexpectedly. Tail of log:" >&2
    tail -n 40 "${STATE_DIR}/emulator.log" >&2 || true
    exit 1
  fi
  STATUS="$(adb -s "${SERIAL}" shell getprop sys.boot_completed 2>/dev/null || true)"
  STATUS="${STATUS//$'\r'/}"
  if [[ "${STATUS}" == "1" ]]; then
    BOOTED=1
    break
  fi
  BOOT_ATTEMPT=$((BOOT_ATTEMPT + 1))
  if (( BOOT_ATTEMPT <= 5 )); then
    sleep 0.1
  elif (( BOOT_ATTEMPT <= 10 )); then
    sleep 0.25
  elif (( BOOT_ATTEMPT <= 18 )); then
    sleep 0.5
  elif (( BOOT_ATTEMPT <= 28 )); then
    sleep 1
  else
    sleep 2
  fi
done

if [[ "${BOOTED}" -ne 1 ]]; then
  echo "ERROR: Timed out after ${BOOT_TIMEOUT_SECS}s waiting for Android AVD '${AVD_NAME}' to boot." >&2
  exit 1
fi

apply_deterministic_device_settings "${SERIAL}"

export_env_var "HPM_ANDROID_SERIAL" "${SERIAL}"
export_env_var "HPM_ANDROID_EMU_READY" "true"
export_env_var "HPM_ANDROID_SDK_ROOT" "${SDK_ROOT}"
# ADR-031 §5 & SPEC-16 §7.1 shared hpm-app-core::test_hooks::TestHarnessConfig env contract
export_env_var "HPM_TEST_FROZEN_CLOCK_MS" "1768470060000"
export_env_var "HPM_TEST_DISABLE_MOTION" "1"
export_env_var "HPM_TEST_THEME" "${THEME}"
export_env_var "HPM_TEST_CONTRAST" "standard"
export_env_var "HPM_TEST_CVD" "off"
export_env_var "HPM_TEST_LOCALE" "en-US"
export_env_var "HPM_TEST_DYNAMIC_TYPE" "default"
export_env_var "HPM_TEST_FIXTURE_MODE" "1"
flush_env_files
write_state_json "true" "${SERIAL}" "booted-and-configured"

echo "Android emulator ready: serial=${SERIAL} avd=${AVD_NAME} api=${API_LEVEL}"
