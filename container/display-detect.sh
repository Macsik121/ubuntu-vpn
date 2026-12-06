#!/usr/bin/env bash
# Detects active X11 display: returns live host/WSLg display (e.g. ":0", ":1")
# when its X11 Unix socket responds to xdpyinfo, otherwise falls back to virtual Xvfb ":99".
set -euo pipefail

if [[ -z "${X11_SOCKET_PATH:-}" && "${DISPLAY:-}" == ":99" ]]; then
    echo ":99"
    exit 0
fi

if [[ -n "${X11_SOCKET_PATH:-}" ]]; then
    CANDIDATE_DISP=":0"
    CANDIDATE_SOCK="$X11_SOCKET_PATH"
else
    RAW_DISP="${DISPLAY:-:0}"
    DISP_NUM="$(printf '%s' "$RAW_DISP" | sed -nE 's/^[^:]*:([0-9]+)(\.[0-9]+)?$/\1/p')"
    if [[ -n "$DISP_NUM" && "$DISP_NUM" != "99" ]]; then
        CANDIDATE_DISP=":${DISP_NUM}"
        CANDIDATE_SOCK="/tmp/.X11-unix/X${DISP_NUM}"
    else
        CANDIDATE_DISP=":0"
        CANDIDATE_SOCK="/tmp/.X11-unix/X0"
    fi
fi

if [[ -S "$CANDIDATE_SOCK" ]] && DISPLAY="$CANDIDATE_DISP" timeout 2 xdpyinfo >/dev/null 2>&1; then
    echo "$CANDIDATE_DISP"
else
    echo ":99"
fi
