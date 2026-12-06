#!/usr/bin/env bash
# Launches Chromium with dynamic display detection, stale SingletonLock cleanup,
# mandatory XDG_RUNTIME_DIR="" (Wayland bypass for X11/WSLg), optional --proxy mode,
# and startup VPN Status Dashboard (http://127.0.0.1:9099).
set -euo pipefail

export HOME="${HOME:-/home/coder}"
PROFILE_DIR="${CHROMIUM_PROFILE_DIR:-${HOME}/.chromium-profile}"
XDG_DIR="${HOME}/.xdg"
DISPLAY_DETECT_BIN="${DISPLAY_DETECT_BIN:-/usr/local/lib/dev-infra/display-detect.sh}"
CHROMIUM_BIN="${CHROMIUM_BIN:-/usr/bin/chromium}"
START_URL="${CHROMIUM_START_URL:-http://127.0.0.1:9099}"
USE_LOCAL_PROXY=0

PASSTHROUGH_ARGS=()
for arg in "$@"; do
    if [[ "$arg" == "--proxy" ]]; then
        USE_LOCAL_PROXY=1
    else
        PASSTHROUGH_ARGS+=("$arg")
    fi
done

mkdir -p "$PROFILE_DIR" "$XDG_DIR"
chmod 700 "$XDG_DIR"

DETECTED_DISPLAY="$("$DISPLAY_DETECT_BIN")"
export DISPLAY="$DETECTED_DISPLAY"

if [[ "$DISPLAY" == ":99" ]]; then
    for _ in $(seq 1 15); do
        if DISPLAY=":99" timeout 1 xdpyinfo >/dev/null 2>&1; then
            break
        fi
        sleep 0.5
    done
fi

is_chromium_running() {
    local uid
    uid="$(id -u)"
    pgrep -u "$uid" -x chromium >/dev/null 2>&1 \
        || pgrep -u "$uid" -x chrome >/dev/null 2>&1 \
        || pgrep -u "$uid" -f "/(chromium|chrome)([[:space:]]|$)" >/dev/null 2>&1
}

if ! is_chromium_running; then
    rm -f "${PROFILE_DIR}/SingletonLock" \
          "${PROFILE_DIR}/SingletonSocket" \
          "${PROFILE_DIR}/SingletonCookie"
fi

# Chesterton's Fence: NEVER pass --disable-software-rasterizer under WSLg or Linux X11
ARGS=(
    --no-sandbox
    --no-first-run
    --no-default-browser-check
    --password-store=basic
    --disable-features=dbus,DnsOverHttps
    --force-webrtc-ip-handling-policy=disable_non_proxied_udp
    --ozone-platform=x11
    "--user-data-dir=${PROFILE_DIR}"
    --window-position=0,0
    --disable-background-timer-throttling
    --disable-backgrounding-occluded-windows
    --disable-renderer-backgrounding
)

# Use RAM-backed /dev/shm when sufficient (>=256 MB, e.g. shm_size: 2g in Compose);
# only fall back to /tmp (--disable-dev-shm-usage) when /dev/shm is small or unavailable.
SHM_MB="${DEV_INFRA_SHM_MB:-}"
if [[ -z "$SHM_MB" ]] && [[ -d /dev/shm ]]; then
    SHM_MB="$(df -Pm /dev/shm 2>/dev/null | awk 'NR==2 {print $2}' || true)"
fi
if ! [[ "$SHM_MB" =~ ^[0-9]+$ ]] || (( SHM_MB < 256 )); then
    ARGS+=(--disable-dev-shm-usage)
fi

if [[ "$DISPLAY" == ":99" ]]; then
    # Headless Xvfb/noVNC: maximize inside virtual screen and avoid uncapped frame-rate
    # spin that outpaces x11vnc software encoding and increases input latency.
    ARGS+=(--start-maximized)
else
    # WSLg / Native X11: fixed initial geometry + bypass WSLg software-compositor throttling.
    ARGS+=(
        --window-size=1280,800
        --disable-frame-rate-limit
        --disable-gpu-vsync
    )
fi

if [[ "${CHROMIUM_DISABLE_QUIC:-1}" == "1" ]]; then
    ARGS+=(--disable-quic)
fi

# On headless (:99) or native Linux Desktop X11 VMs without /dev/dri passthrough, disable
# hardware GPU so Chromium renders reliably via software compositor instead of stalling on DRI3/GLX.
DISABLE_GPU="${CHROMIUM_DISABLE_GPU:-0}"
if [[ ( "${DEV_INFRA_X11_NATIVE:-0}" == "1" || "$DISPLAY" == ":99" ) ]] && [[ ! -d "${DEV_INFRA_DRI_DIR:-/dev/dri}" ]]; then
    DISABLE_GPU="1"
fi

if [[ "$DISABLE_GPU" == "1" ]]; then
    ARGS+=(--disable-gpu)
fi

if [[ "$USE_LOCAL_PROXY" -eq 1 ]]; then
    ARGS+=("--proxy-server=http://127.0.0.1:2080")
fi

if [[ ${#PASSTHROUGH_ARGS[@]} -gt 0 ]]; then
    ARGS+=("${PASSTHROUGH_ARGS[@]}")
else
    ARGS+=("$START_URL")
fi

echo "[start-chromium] Launching Chromium on DISPLAY=${DISPLAY} (native_x11=${DEV_INFRA_X11_NATIVE:-0}, disable_gpu=${DISABLE_GPU})" >&2

# CRITICAL: Blank XDG_RUNTIME_DIR right before exec so Chromium uses X11 instead of Wayland;
# GSETTINGS_BACKEND=memory avoids benign dconf-WARNING spam when D-Bus session bus is disabled.
GSETTINGS_BACKEND=memory XDG_RUNTIME_DIR="" exec "$CHROMIUM_BIN" "${ARGS[@]}"
