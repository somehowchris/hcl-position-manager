#!/usr/bin/env bash
# Headless virtual display (Xvfb / optional headless Wayland) + D-Bus + AT-SPI2
# accessibility bus bootstrap for deterministic Linux native GUI testing in CI.
#
# Usage:
#   setup-linux-display.sh [--start|--stop|--check|--dry-run]
#                          [--display :99] [--resolution 1440x900x24]
#                          [--dpi 96] [--wayland] [--state-dir /tmp/hpm-linux-display]
set -euo pipefail

MODE="start"
DISPLAY_NUM="${HPM_DISPLAY:-:99}"
RESOLUTION="${HPM_DISPLAY_RESOLUTION:-1440x900x24}"
DPI="${HPM_DISPLAY_DPI:-96}"
PREFER_WAYLAND=0
STATE_DIR="${HPM_DISPLAY_STATE_DIR:-/tmp/hpm-linux-display}"

usage() {
  cat <<'EOF'
Usage: setup-linux-display.sh [options]

Options:
  --start                Start virtual display, D-Bus session, and AT-SPI2 bus (default)
  --stop                 Stop processes started by this script and remove state files
  --check                Probe display/accessibility tooling and emit JSON status
  --dry-run              Print planned setup actions without spawning daemons
  --display <DISP>       X11 display identifier (default: :99)
  --resolution <WxHxD>   Virtual framebuffer geometry (default: 1440x900x24)
  --dpi <N>              Deterministic screen DPI (default: 96)
  --wayland              Attempt headless Wayland compositor before falling back to Xvfb
  --state-dir <DIR>      Directory for PID and env files (default: /tmp/hpm-linux-display)
  -h, --help             Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --start) MODE="start"; shift ;;
    --stop) MODE="stop"; shift ;;
    --check) MODE="check"; shift ;;
    --dry-run) MODE="dry-run"; shift ;;
    --display)
      [[ $# -ge 2 ]] || { echo "ERROR: --display requires a value" >&2; exit 2; }
      DISPLAY_NUM="$2"; shift 2 ;;
    --resolution)
      [[ $# -ge 2 ]] || { echo "ERROR: --resolution requires a value" >&2; exit 2; }
      RESOLUTION="$2"; shift 2 ;;
    --dpi)
      [[ $# -ge 2 ]] || { echo "ERROR: --dpi requires a value" >&2; exit 2; }
      DPI="$2"; shift 2 ;;
    --wayland) PREFER_WAYLAND=1; shift ;;
    --state-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --state-dir requires a value" >&2; exit 2; }
      STATE_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

has_cmd() {
  command -v "$1" >/dev/null 2>&1
}

find_at_spi_launcher() {
  local candidate
  for candidate in \
    /usr/libexec/at-spi-bus-launcher \
    /usr/lib/at-spi2-core/at-spi-bus-launcher \
    /usr/lib/x86_64-linux-gnu/at-spi2-core/at-spi-bus-launcher \
    /usr/lib/aarch64-linux-gnu/at-spi2-core/at-spi-bus-launcher; do
    if [[ -x "${candidate}" ]]; then
      printf '%s\n' "${candidate}"
      return 0
    fi
  done
  if has_cmd at-spi-bus-launcher; then
    command -v at-spi-bus-launcher
    return 0
  fi
  return 1
}

export_env_var() {
  local key="$1"
  local val="$2"
  export "${key}=${val}"
  printf 'export %s=%q\n' "${key}" "${val}" >> "${STATE_DIR}/display.env"
  if [[ -n "${GITHUB_ENV:-}" ]]; then
    printf '%s=%s\n' "${key}" "${val}" >> "${GITHUB_ENV}"
  fi
}

probe_capabilities() {
  local xvfb_ok=false xdpyinfo_ok=false dbus_ok=false atspi_ok=false
  local grim_ok=false import_ok=false openbox_ok=false weston_ok=false cua_ok=false
  local atspi_path=""
  has_cmd Xvfb && xvfb_ok=true
  has_cmd xdpyinfo && xdpyinfo_ok=true
  has_cmd dbus-daemon && dbus_ok=true
  if atspi_path="$(find_at_spi_launcher 2>/dev/null || true)" && [[ -n "${atspi_path}" ]]; then
    atspi_ok=true
  fi
  has_cmd grim && grim_ok=true
  has_cmd import && import_ok=true
  has_cmd openbox && openbox_ok=true
  has_cmd weston && weston_ok=true
  has_cmd cua-driver && cua_ok=true

  cat <<EOF
{
  "os": "$(uname -s)",
  "arch": "$(uname -m)",
  "display_target": "${DISPLAY_NUM}",
  "resolution": "${RESOLUTION}",
  "dpi": ${DPI},
  "prefer_wayland": $([[ "${PREFER_WAYLAND}" -eq 1 ]] && echo "true" || echo "false"),
  "capabilities": {
    "xvfb": ${xvfb_ok},
    "xdpyinfo": ${xdpyinfo_ok},
    "dbus_daemon": ${dbus_ok},
    "at_spi_bus_launcher": ${atspi_ok},
    "grim": ${grim_ok},
    "imagemagick_import": ${import_ok},
    "openbox": ${openbox_ok},
    "weston": ${weston_ok},
    "cua_driver": ${cua_ok}
  }
}
EOF
}

stop_services() {
  if [[ ! -d "${STATE_DIR}" ]]; then
    echo "No Linux display state directory found at ${STATE_DIR}; nothing to stop."
    return 0
  fi
  local pid_file pid
  for pid_file in "${STATE_DIR}"/*.pid; do
    [[ -f "${pid_file}" ]] || continue
    pid="$(cat "${pid_file}" 2>/dev/null || true)"
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
      sleep 0.2
      if kill -0 "${pid}" 2>/dev/null; then
        kill -9 "${pid}" 2>/dev/null || true
      fi
      echo "Stopped $(basename "${pid_file}" .pid) (pid ${pid})"
    fi
  done
  rm -rf "${STATE_DIR}"
}

if [[ "${MODE}" == "check" ]]; then
  probe_capabilities
  exit 0
fi

if [[ "${MODE}" == "stop" ]]; then
  stop_services
  exit 0
fi

if [[ "${MODE}" == "dry-run" ]]; then
  echo "[dry-run] Linux headless display setup plan:"
  echo "  display=${DISPLAY_NUM} resolution=${RESOLUTION} dpi=${DPI} prefer_wayland=${PREFER_WAYLAND}"
  echo "  state_dir=${STATE_DIR}"
  echo "  deterministic_env: LC_ALL=C.UTF-8 TZ=UTC GDK_SCALE=1 GDK_DPI_SCALE=1 QT_SCALE_FACTOR=1 NO_AT_BRIDGE=0 ACCESSIBILITY_ENABLED=1 HPM_REDUCE_MOTION=1"
  probe_capabilities
  exit 0
fi

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "ERROR: setup-linux-display.sh --start must run on Linux (got $(uname -s))." >&2
  exit 1
fi

mkdir -p "${STATE_DIR}"
: > "${STATE_DIR}/display.env"

# Deterministic locale, clock, scaling, GPUI/Vulkan software rendering, and accessibility defaults
export_env_var "LC_ALL" "C.UTF-8"
export_env_var "LANG" "C.UTF-8"
export_env_var "TZ" "UTC"
export_env_var "GDK_SCALE" "1"
export_env_var "GDK_DPI_SCALE" "1"
export_env_var "QT_SCALE_FACTOR" "1"
export_env_var "QT_AUTO_SCREEN_SCALE_FACTOR" "0"
export_env_var "GTK_THEME" "Adwaita"
export_env_var "NO_AT_BRIDGE" "0"
export_env_var "GTK_MODULES" "gail:atk-bridge"
export_env_var "ACCESSIBILITY_ENABLED" "1"
export_env_var "QT_LINUX_ACCESSIBILITY_ALWAYS_ON" "1"
export_env_var "HPM_REDUCE_MOTION" "1"
export_env_var "HPM_DETERMINISTIC_CLOCK" "2026-01-15T09:41:00Z"
# ADR-031 §5 & SPEC-16 §7.1 shared hpm-app-core::test_hooks::TestHarnessConfig env contract
export_env_var "HPM_TEST_FROZEN_CLOCK_MS" "1768470060000"
export_env_var "HPM_TEST_DISABLE_MOTION" "1"
export_env_var "HPM_TEST_THEME" "light"
export_env_var "HPM_TEST_CONTRAST" "standard"
export_env_var "HPM_TEST_CVD" "off"
export_env_var "HPM_TEST_LOCALE" "en-US"
export_env_var "HPM_TEST_DYNAMIC_TYPE" "default"
export_env_var "HPM_TEST_FIXTURE_MODE" "1"

# Prefer Mesa Lavapipe software Vulkan ICD on headless CI runners without hardware GPU (GPUI / wgpu)
if [[ -z "${VK_ICD_FILENAMES:-}" ]] && [[ ! -d /dev/dri ]]; then
  for icd in \
    /usr/share/vulkan/icd.d/lvp_icd.x86_64.json \
    /usr/share/vulkan/icd.d/lvp_icd.aarch64.json; do
    if [[ -f "${icd}" ]]; then
      export_env_var "VK_ICD_FILENAMES" "${icd}"
      export_env_var "LIBGL_ALWAYS_SOFTWARE" "1"
      break
    fi
  done
fi

BACKEND="none"

# 1. Optional headless Wayland compositor
if [[ "${PREFER_WAYLAND}" -eq 1 ]] && has_cmd weston; then
  XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-${STATE_DIR}/xdg-runtime}"
  mkdir -p "${XDG_RUNTIME_DIR}"
  chmod 0700 "${XDG_RUNTIME_DIR}"
  export_env_var "XDG_RUNTIME_DIR" "${XDG_RUNTIME_DIR}"
  WESTON_SOCKET="wayland-hpm-ci"
  weston --backend=headless --socket="${WESTON_SOCKET}" \
    --width="${RESOLUTION%%x*}" --height="$(printf '%s' "${RESOLUTION}" | cut -dx -f2)" \
    --idle-time=0 >"${STATE_DIR}/weston.log" 2>&1 &
  echo $! > "${STATE_DIR}/weston.pid"
  for _ in $(seq 1 30); do
    if [[ -S "${XDG_RUNTIME_DIR}/${WESTON_SOCKET}" ]]; then
      export_env_var "WAYLAND_DISPLAY" "${WESTON_SOCKET}"
      BACKEND="wayland-headless"
      break
    fi
    sleep 0.1
  done
  if [[ "${BACKEND}" != "wayland-headless" ]]; then
    echo "WARN: headless weston did not become ready; falling back to Xvfb." >&2
  fi
fi

# 2. Xvfb virtual framebuffer (primary reliable headless backend on ubuntu-latest)
if [[ "${BACKEND}" == "none" ]]; then
  if has_cmd Xvfb; then
    DISPLAY_SOCKET_NUM="${DISPLAY_NUM#:}"
    DISPLAY_SOCKET_NUM="${DISPLAY_SOCKET_NUM%%.*}"
    Xvfb "${DISPLAY_NUM}" -screen 0 "${RESOLUTION}" -dpi "${DPI}" -ac -nolisten tcp \
      >"${STATE_DIR}/xvfb.log" 2>&1 &
    XVFB_PID=$!
    echo "${XVFB_PID}" > "${STATE_DIR}/xvfb.pid"

    READY=0
    for _ in $(seq 1 50); do
      if ! kill -0 "${XVFB_PID}" 2>/dev/null; then
        echo "ERROR: Xvfb exited prematurely. Log:" >&2
        cat "${STATE_DIR}/xvfb.log" >&2 || true
        exit 1
      fi
      if [[ -S "/tmp/.X11-unix/X${DISPLAY_SOCKET_NUM}" ]]; then
        if ! has_cmd xdpyinfo || DISPLAY="${DISPLAY_NUM}" xdpyinfo >/dev/null 2>&1; then
          READY=1
          break
        fi
      fi
      sleep 0.1
    done

    if [[ "${READY}" -ne 1 ]]; then
      echo "ERROR: Timed out waiting for Xvfb on ${DISPLAY_NUM}." >&2
      cat "${STATE_DIR}/xvfb.log" >&2 || true
      exit 1
    fi

    export_env_var "DISPLAY" "${DISPLAY_NUM}"
    BACKEND="xvfb"

    # Optional lightweight window manager for proper focus & geometry on X11
    if has_cmd openbox; then
      DISPLAY="${DISPLAY_NUM}" openbox >"${STATE_DIR}/openbox.log" 2>&1 &
      echo $! > "${STATE_DIR}/openbox.pid"
      sleep 0.2
    fi
  else
    echo "NOTICE: Xvfb is not installed; continuing with synthetic-only headless mode." >&2
    BACKEND="synthetic-only"
  fi
fi

# 3. D-Bus session bus + AT-SPI2 accessibility registry
if [[ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ]] && has_cmd dbus-daemon; then
  DBUS_SOCK="${STATE_DIR}/dbus-session.sock"
  DBUS_ADDR="unix:path=${DBUS_SOCK}"
  dbus-daemon --session --address="${DBUS_ADDR}" --nofork --nopidfile \
    >"${STATE_DIR}/dbus.log" 2>&1 &
  echo $! > "${STATE_DIR}/dbus.pid"
  for _ in $(seq 1 30); do
    [[ -S "${DBUS_SOCK}" ]] && break
    sleep 0.1
  done
  if [[ -S "${DBUS_SOCK}" ]]; then
    export_env_var "DBUS_SESSION_BUS_ADDRESS" "${DBUS_ADDR}"
  fi
fi

ATSPI_READY=false
if [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]]; then
  if ATSPI_BIN="$(find_at_spi_launcher 2>/dev/null || true)" && [[ -n "${ATSPI_BIN}" ]]; then
    "${ATSPI_BIN}" --launch-immediately >"${STATE_DIR}/at-spi.log" 2>&1 &
    echo $! > "${STATE_DIR}/at-spi.pid"
    sleep 0.3
    ATSPI_READY=true
  fi
fi

export_env_var "HPM_LINUX_DISPLAY_BACKEND" "${BACKEND}"
export_env_var "HPM_LINUX_ATSPI_READY" "${ATSPI_READY}"

echo "Linux display setup complete: backend=${BACKEND} display=${DISPLAY:-none} at_spi=${ATSPI_READY} state_dir=${STATE_DIR}"
