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

ATSPI_LAUNCHER_PATH=""
find_at_spi_launcher() {
  local candidate
  ATSPI_LAUNCHER_PATH=""
  for candidate in \
    /usr/libexec/at-spi-bus-launcher \
    /usr/lib/at-spi2-core/at-spi-bus-launcher \
    /usr/lib/x86_64-linux-gnu/at-spi2-core/at-spi-bus-launcher \
    /usr/lib/aarch64-linux-gnu/at-spi2-core/at-spi-bus-launcher; do
    if [[ -x "${candidate}" ]]; then
      ATSPI_LAUNCHER_PATH="${candidate}"
      return 0
    fi
  done
  if has_cmd at-spi-bus-launcher; then
    ATSPI_LAUNCHER_PATH="$(command -v at-spi-bus-launcher)"
    return 0
  fi
  return 1
}

DISPLAY_ENV_BUF=""
GITHUB_ENV_BUF=""

export_env_var() {
  local key="$1"
  local val="$2"
  local line=""
  export "${key}=${val}"
  printf -v line 'export %s=%q\n' "${key}" "${val}"
  DISPLAY_ENV_BUF+="${line}"
  if [[ -n "${GITHUB_ENV:-}" ]]; then
    GITHUB_ENV_BUF+="${key}=${val}"$'\n'
  fi
}

flush_env_files() {
  if [[ -n "${DISPLAY_ENV_BUF}" ]]; then
    printf '%s' "${DISPLAY_ENV_BUF}" >> "${STATE_DIR}/display.env"
    DISPLAY_ENV_BUF=""
  fi
  if [[ -n "${GITHUB_ENV:-}" && -n "${GITHUB_ENV_BUF}" ]]; then
    printf '%s' "${GITHUB_ENV_BUF}" >> "${GITHUB_ENV}"
    GITHUB_ENV_BUF=""
  fi
}

poll_backoff_sleep() {
  local attempt="$1"
  if (( attempt < 5 )); then
    sleep 0.002
  elif (( attempt < 15 )); then
    sleep 0.005
  elif (( attempt < 30 )); then
    sleep 0.01
  else
    sleep 0.02
  fi
}

probe_capabilities() {
  local xvfb_ok=false xdpyinfo_ok=false dbus_ok=false atspi_ok=false
  local grim_ok=false import_ok=false openbox_ok=false weston_ok=false cua_ok=false
  local prefer_wayland_json=false
  local host_os="" host_arch=""
  (( PREFER_WAYLAND == 1 )) && prefer_wayland_json=true
  read -r host_os host_arch < <(uname -sm)
  has_cmd Xvfb && xvfb_ok=true
  has_cmd xdpyinfo && xdpyinfo_ok=true
  has_cmd dbus-daemon && dbus_ok=true
  if find_at_spi_launcher && [[ -n "${ATSPI_LAUNCHER_PATH}" ]]; then
    atspi_ok=true
  fi
  has_cmd grim && grim_ok=true
  has_cmd import && import_ok=true
  has_cmd openbox && openbox_ok=true
  has_cmd weston && weston_ok=true
  has_cmd cua-driver && cua_ok=true

  cat <<EOF
{
  "os": "${host_os}",
  "arch": "${host_arch}",
  "display_target": "${DISPLAY_NUM}",
  "resolution": "${RESOLUTION}",
  "dpi": ${DPI},
  "prefer_wayland": ${prefer_wayland_json},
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

is_pid_alive() {
  local pid="$1"
  kill -0 "${pid}" 2>/dev/null || return 1
  if [[ -r "/proc/${pid}/stat" ]]; then
    local stat_line="" state=""
    if IFS= read -r stat_line < "/proc/${pid}/stat" 2>/dev/null; then
      state="${stat_line##*) }"
      state="${state%% *}"
      [[ "${state}" != "Z" ]] || return 1
    else
      kill -0 "${pid}" 2>/dev/null || return 1
    fi
  fi
  return 0
}

stop_services() {
  if [[ ! -d "${STATE_DIR}" ]]; then
    echo "No Linux display state directory found at ${STATE_DIR}; nothing to stop."
    return 0
  fi
  local pid_file pid name
  local -a live_names=()
  local -a live_pids=()
  for pid_file in "${STATE_DIR}"/*.pid; do
    [[ -f "${pid_file}" ]] || continue
    pid=""
    IFS= read -r pid < "${pid_file}" 2>/dev/null || true
    if [[ -n "${pid}" ]] && is_pid_alive "${pid}"; then
      name="${pid_file##*/}"
      live_names+=("${name%.pid}")
      live_pids+=("${pid}")
    fi
  done

  if [[ "${#live_pids[@]}" -gt 0 ]]; then
    # Broadcast SIGTERM to all live daemons concurrently instead of sleeping serially per PID.
    for pid in "${live_pids[@]}"; do
      kill -TERM "${pid}" 2>/dev/null || true
    done

    # Poll survivors with adaptive backoff (2ms -> 5ms -> 10ms) up to the 200 ms grace window,
    # exiting as soon as all stop.
    local attempt remaining
    for ((attempt = 0; attempt < 29; attempt++)); do
      remaining=0
      for pid in "${live_pids[@]}"; do
        if is_pid_alive "${pid}"; then
          remaining=1
          break
        fi
      done
      [[ "${remaining}" -eq 0 ]] && break
      if (( attempt < 5 )); then
        sleep 0.002
      elif (( attempt < 15 )); then
        sleep 0.005
      else
        sleep 0.01
      fi
    done

    # Escalate to SIGKILL only for stubborn survivors still alive after the grace window.
    for pid in "${live_pids[@]}"; do
      if is_pid_alive "${pid}"; then
        kill -KILL "${pid}" 2>/dev/null || true
      fi
    done

    local idx
    for idx in "${!live_names[@]}"; do
      echo "Stopped ${live_names[${idx}]} (pid ${live_pids[${idx}]})"
    done
  fi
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
flush_env_files

BACKEND="none"
OPENBOX_PID=""

# Launch D-Bus session bus concurrently with the virtual display server since
# dbus-daemon has no dependency on DISPLAY / WAYLAND_DISPLAY.
DBUS_LAUNCHED=0
DBUS_PID=""
DBUS_SOCK="${STATE_DIR}/dbus-session.sock"
DBUS_ADDR="unix:path=${DBUS_SOCK}"
if [[ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ]] && has_cmd dbus-daemon; then
  dbus-daemon --session --address="${DBUS_ADDR}" --nofork --nopidfile \
    >"${STATE_DIR}/dbus.log" 2>&1 &
  DBUS_PID=$!
  echo "${DBUS_PID}" > "${STATE_DIR}/dbus.pid"
  DBUS_LAUNCHED=1
fi

cleanup_early_dbus() {
  if [[ "${DBUS_LAUNCHED}" -eq 1 ]] && [[ -n "${DBUS_PID}" ]] && kill -0 "${DBUS_PID}" 2>/dev/null; then
    kill -TERM "${DBUS_PID}" 2>/dev/null || true
  fi
}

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
  for ((attempt = 0; attempt < 170; attempt++)); do
    if [[ -S "${XDG_RUNTIME_DIR}/${WESTON_SOCKET}" ]]; then
      export_env_var "WAYLAND_DISPLAY" "${WESTON_SOCKET}"
      BACKEND="wayland-headless"
      break
    fi
    poll_backoff_sleep "${attempt}"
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
    for ((attempt = 0; attempt < 270; attempt++)); do
      if ! kill -0 "${XVFB_PID}" 2>/dev/null; then
        echo "ERROR: Xvfb exited prematurely. Log:" >&2
        cat "${STATE_DIR}/xvfb.log" >&2 || true
        cleanup_early_dbus
        exit 1
      fi
      if [[ -S "/tmp/.X11-unix/X${DISPLAY_SOCKET_NUM}" ]]; then
        if ! has_cmd xdpyinfo || DISPLAY="${DISPLAY_NUM}" xdpyinfo >/dev/null 2>&1; then
          READY=1
          break
        fi
      fi
      poll_backoff_sleep "${attempt}"
    done

    if [[ "${READY}" -ne 1 ]]; then
      echo "ERROR: Timed out waiting for Xvfb on ${DISPLAY_NUM}." >&2
      cat "${STATE_DIR}/xvfb.log" >&2 || true
      cleanup_early_dbus
      exit 1
    fi

    export_env_var "DISPLAY" "${DISPLAY_NUM}"
    BACKEND="xvfb"

    # Launch optional lightweight window manager concurrently with D-Bus / AT-SPI2 readiness
    # instead of blocking serially for 200 ms before starting AT-SPI2.
    if has_cmd openbox; then
      DISPLAY="${DISPLAY_NUM}" openbox >"${STATE_DIR}/openbox.log" 2>&1 &
      OPENBOX_PID=$!
      echo "${OPENBOX_PID}" > "${STATE_DIR}/openbox.pid"
    fi
  else
    echo "NOTICE: Xvfb is not installed; continuing with synthetic-only headless mode." >&2
    BACKEND="synthetic-only"
  fi
fi

# 3. Wait for concurrent D-Bus session bus readiness, then launch AT-SPI2 accessibility registry
if [[ "${DBUS_LAUNCHED}" -eq 1 ]]; then
  for ((attempt = 0; attempt < 170; attempt++)); do
    [[ -S "${DBUS_SOCK}" ]] && break
    poll_backoff_sleep "${attempt}"
  done
  if [[ -S "${DBUS_SOCK}" ]]; then
    export_env_var "DBUS_SESSION_BUS_ADDRESS" "${DBUS_ADDR}"
  fi
fi

ATSPI_READY=false
if [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]]; then
  if find_at_spi_launcher && [[ -n "${ATSPI_LAUNCHER_PATH}" ]]; then
    "${ATSPI_LAUNCHER_PATH}" --launch-immediately >"${STATE_DIR}/at-spi.log" 2>&1 &
    ATSPI_PID=$!
    echo "${ATSPI_PID}" > "${STATE_DIR}/at-spi.pid"
    if has_cmd dbus-send; then
      # Poll org.a11y.Bus.GetAddress up to the ~300 ms budget instead of sleeping blindly.
      for ((attempt = 0; attempt < 24; attempt++)); do
        if dbus-send --session --dest=org.a11y.Bus --print-reply \
          /org/a11y/bus org.a11y.Bus.GetAddress >/dev/null 2>&1; then
          break
        fi
        if ! is_pid_alive "${ATSPI_PID}"; then
          dbus-send --session --dest=org.a11y.Bus --print-reply \
            /org/a11y/bus org.a11y.Bus.GetAddress >/dev/null 2>&1 || true
          break
        fi
        if (( attempt < 6 )); then
          sleep 0.005
        elif (( attempt < 15 )); then
          sleep 0.01
        else
          sleep 0.02
        fi
      done
    else
      sleep 0.3
    fi
    ATSPI_READY=true
  fi
fi

if [[ -n "${OPENBOX_PID}" ]]; then
  if has_cmd xprop; then
    for ((attempt = 0; attempt < 20; attempt++)); do
      wm_check="$(xprop -display "${DISPLAY_NUM}" -root _NET_SUPPORTING_WM_CHECK 2>/dev/null || true)"
      [[ "${wm_check}" == *"window id #"* ]] && break
      is_pid_alive "${OPENBOX_PID}" || break
      if (( attempt < 6 )); then
        sleep 0.005
      elif (( attempt < 14 )); then
        sleep 0.01
      else
        sleep 0.02
      fi
    done
  else
    sleep 0.2
  fi
fi

export_env_var "HPM_LINUX_DISPLAY_BACKEND" "${BACKEND}"
export_env_var "HPM_LINUX_ATSPI_READY" "${ATSPI_READY}"
flush_env_files

echo "Linux display setup complete: backend=${BACKEND} display=${DISPLAY:-none} at_spi=${ATSPI_READY} state_dir=${STATE_DIR}"
