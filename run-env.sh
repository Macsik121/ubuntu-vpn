#!/usr/bin/env bash
# Preflight, port-conflict diagnostics & launch script for Linux Desktop / Remote Linux Server (D1, D2, D9, Patch v2.1).
# Usage:
#   ./run-env.sh                      # starts headless/noVNC profile and opens bash
#   ./run-env.sh --check-ports        # inspect port availability/owners & host VPN status
#   ./run-env.sh --auto-port          # auto-increment conflicting host ports (+1)
#   ./run-env.sh --detach             # starts container without attaching shell
#   ./run-env.sh --env-file .env.dev2 # multi-instance launch
set -euo pipefail

ENV_FILE=".env"
MODE="headless"
PROFILE=""
DETACH=0
NO_BUILD=0
LOCAL_BUILD=0
CHECK_PORTS=0
AUTO_PORT=0
ALLOW_LAN=0

usage() {
    cat <<EOF
Usage: ./run-env.sh [OPTIONS]

Options:
  --mode <headless|x11|wslg> Compose display profile (default: headless; use 'x11' for native Ubuntu/Linux desktop window)
  --profile <lite|full>    Image profile: 'lite' (fast VPN + Chromium) or 'full' (IDE + AI stack; default from .env or full)
  --env-file <path>        Path to .env file (default: .env)
  --check-ports            Inspect host port availability / owners & host VPN status, then exit
  --auto-port              Automatically increment (+1) conflicting host ports until free
  --allow-lan              Explicitly permit non-loopback BIND_HOST (e.g. 0.0.0.0); blocked by default
  --detach, -d             Start container without attaching interactive shell
  --local-build            Force local BuildKit build (--build) instead of pulling pre-built GHCR image first
  --no-build               Start existing/cached local image without pulling or building (--no-build)
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)        MODE="${2:-}"; shift 2 ;;
        --profile)     PROFILE="${2:-}"; shift 2 ;;
        --env-file)    ENV_FILE="${2:-}"; shift 2 ;;
        --check-ports) CHECK_PORTS=1; shift ;;
        --auto-port)   AUTO_PORT=1; shift ;;
        --allow-lan)   ALLOW_LAN=1; shift ;;
        -d|--detach)   DETACH=1; shift ;;
        --local-build) LOCAL_BUILD=1; shift ;;
        --no-build)    NO_BUILD=1; shift ;;
        -h|--help)     usage; exit 0 ;;
        *)             echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

case "$MODE" in
    headless|x11|wslg) ;;
    *) echo "ERROR: --mode must be 'headless', 'x11', or 'wslg'." >&2; exit 1 ;;
esac

# 1. Preflight: Docker & Compose v2
command -v docker >/dev/null 2>&1 || { echo "ERROR: docker CLI not found." >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "ERROR: Docker daemon is not reachable." >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "ERROR: Docker Compose v2 is required." >&2; exit 1; }

# 2. Preflight: .env & mandatory strong passwords (D9)
if [[ ! -f "$ENV_FILE" ]]; then
    echo "ERROR: ${ENV_FILE} not found. Run: cp .env.example ${ENV_FILE}" >&2
    exit 1
fi

get_env_val() {
    local key="$1"
    grep -E "^${key}=" "$ENV_FILE" | tail -n 1 | cut -d'=' -f2- | tr -d '\r' | sed -E 's/^["'\'']|["'\'']$//g' || true
}

is_weak() {
    local val="${1:-}"
    [[ -z "$val" || ${#val} -lt 6 ]] && return 0
    case "${val,,}" in
        change_me*|devpassword123|password|123456|12345678|admin) return 0 ;;
    esac
    return 1
}

PROJECT_NAME="$(get_env_val COMPOSE_PROJECT_NAME)"; PROJECT_NAME="${PROJECT_NAME:-devbox-main}"
BIND_HOST="$(get_env_val BIND_HOST)"; BIND_HOST="${BIND_HOST:-127.0.0.1}"
ALLOW_LAN_ENV="$(get_env_val ALLOW_LAN_BIND)"
if [[ "${ALLOW_LAN_BIND:-0}" == "1" || "$ALLOW_LAN_ENV" == "1" ]]; then
    ALLOW_LAN=1
fi
TEST_BIND_ADDR="$BIND_HOST"
[[ "$TEST_BIND_ADDR" == "0.0.0.0" || "$TEST_BIND_ADDR" == "::" ]] && TEST_BIND_ADDR="127.0.0.1"
CODE_PORT="$(get_env_val CODE_SERVER_PORT)"; CODE_PORT="${CODE_PORT:-8080}"
NOVNC_PORT="$(get_env_val NOVNC_PORT)"; NOVNC_PORT="${NOVNC_PORT:-6901}"
OMNI_PORT="$(get_env_val OMNIROUTE_PORT)"; OMNI_PORT="${OMNI_PORT:-20128}"
WORKSPACE_DIR="$(get_env_val WORKSPACE_DIR)"; WORKSPACE_DIR="${WORKSPACE_DIR:-./workspace}"
IMAGE_REPO="$(get_env_val DEV_INFRA_IMAGE)"; IMAGE_REPO="${IMAGE_REPO:-ghcr.io/macsik121/developer-infra}"
if [[ -z "$PROFILE" ]]; then
    PROFILE="$(get_env_val DEV_INFRA_PROFILE)"
    PROFILE="${PROFILE:-full}"
fi
PROFILE="${PROFILE,,}"
case "$PROFILE" in
    lite|full) ;;
    *) echo "ERROR: --profile / DEV_INFRA_PROFILE must be 'lite' or 'full'." >&2; exit 1 ;;
esac

case "${BIND_HOST,,}" in
    127.0.0.1|localhost|::1) ;;
    *)
        if [[ "$ALLOW_LAN" -ne 1 ]]; then
            echo "ERROR: Refusing non-loopback BIND_HOST='${BIND_HOST}' (noVNC is unencrypted HTTP/WebSocket with 8-char VNC auth)." >&2
            echo "       Keep BIND_HOST=127.0.0.1 in ${ENV_FILE}, or explicitly pass --allow-lan (or set ALLOW_LAN_BIND=1)." >&2
            exit 1
        fi
        echo "[SECURITY WARNING] Non-loopback BIND_HOST='${BIND_HOST}' enabled via --allow-lan / ALLOW_LAN_BIND=1." >&2
        echo "                   Front exposed ports with TLS / SSH tunnel / WireGuard; do not expose raw noVNC on untrusted networks." >&2
        ;;
esac

if [[ "$CHECK_PORTS" -eq 0 ]]; then
    if [[ "$PROFILE" != "lite" ]]; then
        CODE_PW="$(get_env_val CODE_SERVER_PASSWORD)"
        if is_weak "$CODE_PW"; then
            echo "ERROR: Set a strong CODE_SERVER_PASSWORD (>=6 chars, no CHANGE_ME) in ${ENV_FILE}." >&2
            exit 1
        fi
    fi
    VNC_PW="$(get_env_val VNC_PASSWORD)"
    if is_weak "$VNC_PW"; then
        echo "ERROR: Set a strong VNC_PASSWORD (>=6 chars, no CHANGE_ME) in ${ENV_FILE}." >&2
        exit 1
    fi
fi

# 3. Host VPN / TUN detection (non-blocking advisory)
if command -v ip >/dev/null 2>&1; then
    HOST_TUN="$(ip route show default 2>/dev/null | grep -Eo 'dev[[:space:]]+(tun[0-9a-zA-Z_-]*|wg[0-9a-zA-Z_-]*|sing[0-9a-zA-Z_-]*|utun[0-9a-zA-Z_-]*)' | head -n 1 || true)"
    if [[ -n "$HOST_TUN" ]]; then
        echo "[run-env] Notice: Active host VPN/TUN detected (${HOST_TUN})."
        echo "          Container uses its own isolated sing-box TUN (MTU 1280 + TCP pre-probe)."
        echo "          Tip: if upstream blocks double-VPN, switch via ./vpn-ctl.sh proxy or ./vpn-ctl.sh direct."
    fi
fi

# 4. Port preflight & developer-infra ownership lookup
MANAGED_CONTAINERS="$(docker ps --filter 'label=dev.infra.managed=true' --format '{{.Names}}|{{.Label "dev.infra.project"}}|{{.Ports}}' 2>/dev/null || true)"

test_port_free() {
    local addr="$1"
    local port="$2"
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_STREAM); s.bind((sys.argv[1],int(sys.argv[2]))); s.close()' "$addr" "$port" 2>/dev/null
        return $?
    fi
    if command -v ss >/dev/null 2>&1; then
        ! ss -H -tln "sport = :${port}" 2>/dev/null | grep -q .
        return $?
    fi
    return 0
}

describe_port_owner() {
    local port="$1"
    local line name proj ports
    while IFS='|' read -r name proj ports; do
        [[ -n "$name" ]] || continue
        if [[ "$ports" == *":${port}->"* ]]; then
            if [[ "$proj" == "$PROJECT_NAME" ]]; then
                echo "OWN|own developer-infra container (${name})"
                return 0
            fi
            echo "OTHER|developer-infra instance '${proj}' (${name})"
            return 0
        fi
    done <<< "$MANAGED_CONTAINERS"

    if command -v ss >/dev/null 2>&1; then
        local proc_info
        proc_info="$(ss -H -tlnp "sport = :${port}" 2>/dev/null | head -n 1 || true)"
        if [[ -n "$proc_info" ]]; then
            echo "OTHER|host listener (${proc_info})"
            return 0
        fi
    fi
    echo "OTHER|port busy or restricted on ${BIND_HOST}:${port}"
}

CHOSEN_PORTS=" "
HAS_CONFLICT=0

resolve_port() {
    local svc="$1"
    local key="$2"
    local desired="$3"
    local result_var="$4"

    if test_port_free "$TEST_BIND_ADDR" "$desired" && [[ "$CHOSEN_PORTS" != *" ${desired} "* ]]; then
        CHOSEN_PORTS="${CHOSEN_PORTS}${desired} "
        printf -v "$result_var" '%s' "$desired"
        [[ "$CHECK_PORTS" -eq 1 ]] && printf '  [FREE]     %-12s %s:%s\n' "$svc" "$BIND_HOST" "$desired"
        return 0
    fi

    local owner_raw owner_kind owner_desc
    owner_raw="$(describe_port_owner "$desired")"
    owner_kind="${owner_raw%%|*}"
    owner_desc="${owner_raw#*|}"

    if [[ "$owner_kind" == "OWN" ]] && [[ "$CHOSEN_PORTS" != *" ${desired} "* ]]; then
        CHOSEN_PORTS="${CHOSEN_PORTS}${desired} "
        printf -v "$result_var" '%s' "$desired"
        [[ "$CHECK_PORTS" -eq 1 ]] && printf '  [OWN]      %-12s %s:%s -> %s\n' "$svc" "$BIND_HOST" "$desired" "$owner_desc"
        return 0
    fi

    if [[ "$AUTO_PORT" -eq 1 ]] && [[ "$CHECK_PORTS" -eq 0 ]]; then
        local cand
        for (( cand = desired + 1; cand <= desired + 100; cand++ )); do
            (( cand > 65535 )) && break
            [[ "$CHOSEN_PORTS" == *" ${cand} "* ]] && continue
            if test_port_free "$TEST_BIND_ADDR" "$cand"; then
                CHOSEN_PORTS="${CHOSEN_PORTS}${cand} "
                printf -v "$result_var" '%s' "$cand"
                export "${key}=${cand}"
                echo "[run-env] Port conflict on ${BIND_HOST}:${desired} (${owner_desc}) -> auto-shifted ${key} to ${cand}"
                return 0
            fi
        done
    fi

    HAS_CONFLICT=1
    printf -v "$result_var" '%s' "$desired"
    printf '  [CONFLICT] %-12s %s:%s -> %s\n' "$svc" "$BIND_HOST" "$desired" "$owner_desc"
}

if [[ "$PROFILE" == "lite" ]]; then
    resolve_port "noVNC"       "NOVNC_PORT"       "$NOVNC_PORT" NOVNC_PORT
else
    resolve_port "code-server" "CODE_SERVER_PORT" "$CODE_PORT" CODE_PORT
    resolve_port "noVNC"       "NOVNC_PORT"       "$NOVNC_PORT" NOVNC_PORT
    resolve_port "OmniRoute"   "OMNIROUTE_PORT"   "$OMNI_PORT" OMNI_PORT
fi

if [[ "$CHECK_PORTS" -eq 1 ]]; then
    if [[ "$HAS_CONFLICT" -eq 1 ]]; then
        echo ""
        echo "Fix: run './run-env.sh --auto-port' or update conflicting ports in ${ENV_FILE}." >&2
        exit 1
    fi
    echo ""
    echo "All configured host ports are ready for project '${PROJECT_NAME}'."
    exit 0
fi

if [[ "$HAS_CONFLICT" -eq 1 ]]; then
    echo "" >&2
    echo "ERROR: Host port conflict detected. Re-run with './run-env.sh --auto-port' or change ports in ${ENV_FILE}." >&2
    exit 1
fi

mkdir -p "$WORKSPACE_DIR"

COMPOSE_FILES=(-f docker-compose.yaml)
if [[ "$PROFILE" == "lite" ]]; then
    COMPOSE_FILES+=(-f docker-compose.lite.yaml)
fi
if [[ "$MODE" == "wslg" ]]; then
    COMPOSE_FILES+=(-f docker-compose.wslg.yaml)
elif [[ "$MODE" == "x11" ]]; then
    export HOST_DISPLAY="${DISPLAY:-:0}"
    echo "[SECURITY WARNING] --mode x11 shares the host X11 display socket and IPC namespace with the container." >&2
    echo "                   For sensitive account logins or untrusted browsing, prefer '--mode headless' (isolated noVNC)." >&2
    if [[ ! -d /tmp/.X11-unix ]]; then
        echo "[run-env] WARNING: /tmp/.X11-unix not found on host; container will fall back to noVNC (:99)." >&2
    elif command -v xhost >/dev/null 2>&1; then
        xhost +local: >/dev/null 2>&1 || true
        echo "[run-env] X11 mode: forwarding host DISPLAY=${HOST_DISPLAY} (granted local access via 'xhost +local:')."
        echo "          When finished, revoke local X11 grant on the host with: xhost -local:"
    else
        echo "[run-env] X11 mode: forwarding host DISPLAY=${HOST_DISPLAY} (install 'x11-xserver-utils' or run 'xhost +local:' if window is denied)."
    fi
    COMPOSE_FILES+=(-f docker-compose.x11.yaml)
else
    COMPOSE_FILES+=(-f docker-compose.headless.yaml)
fi

export DEV_INFRA_PROFILE="$PROFILE"
export DOCKER_BUILDKIT=1
export COMPOSE_DOCKER_CLI_BUILD=1

# 4b. CPU limit preflight: clamp CPUS to Docker daemon NCPU so hosts/VMs with <6 CPUs never fail startup
DESIRED_CPUS="${CPUS:-$(get_env_val CPUS)}"
DESIRED_CPUS="${DESIRED_CPUS:-6}"
DOCKER_NCPU="$(docker info --format '{{.NCPU}}' 2>/dev/null | tr -d '[:space:]' || true)"
if [[ "$DOCKER_NCPU" =~ ^[1-9][0-9]*$ && "$DESIRED_CPUS" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
    if awk -v req="$DESIRED_CPUS" -v avail="$DOCKER_NCPU" 'BEGIN { exit !(req > avail) }'; then
        export CPUS="$DOCKER_NCPU"
        echo "[run-env] Notice: Configured CPUS=${DESIRED_CPUS} exceeds Docker daemon limit (${DOCKER_NCPU} CPUs available) -> auto-clamped CPUS=${DOCKER_NCPU} for this run."
    fi
fi

# 5. Host DNS preflight (catches broken [::1]:53 / sleeping systemd-resolved on Ubuntu VMs before docker fails)
if [[ "$NO_BUILD" -eq 0 ]] && command -v getent >/dev/null 2>&1; then
    REG_HOST="${IMAGE_REPO%%/*}"
    if ! getent ahosts "$REG_HOST" >/dev/null 2>&1 && ! getent ahosts "github.com" >/dev/null 2>&1; then
        echo "[run-env] WARNING: Host DNS failed to resolve '${REG_HOST}' and 'github.com'!" >&2
        echo "          On Ubuntu VMs (e.g. osboxes), try: sudo systemctl restart systemd-resolved" >&2
        echo "          Or set '\"dns\": [\"1.1.1.1\", \"8.8.8.8\"]' in /etc/docker/daemon.json & restart docker." >&2
    fi
fi

if [[ "$LOCAL_BUILD" -eq 1 ]]; then
    echo "[run-env] Local build requested: building and starting developer-infra (mode=${MODE}, profile=${PROFILE}, env=${ENV_FILE})..."
    docker compose --env-file "$ENV_FILE" "${COMPOSE_FILES[@]}" up -d --build
elif [[ "$NO_BUILD" -eq 1 ]]; then
    echo "[run-env] Starting developer-infra without pull/build (mode=${MODE}, profile=${PROFILE}, env=${ENV_FILE})..."
    docker compose --env-file "$ENV_FILE" "${COMPOSE_FILES[@]}" up -d --no-build
else
    echo "[run-env] Pull-first mode: checking pre-built image ${IMAGE_REPO}:${PROFILE}..."
    if docker compose --env-file "$ENV_FILE" "${COMPOSE_FILES[@]}" pull ubuntu-dev; then
        echo "[run-env] Pulled ${IMAGE_REPO}:${PROFILE}. Starting container (mode=${MODE}, profile=${PROFILE}, env=${ENV_FILE})..."
        docker compose --env-file "$ENV_FILE" "${COMPOSE_FILES[@]}" up -d --no-build
    else
        echo "[run-env] Notice: Pre-built image ${IMAGE_REPO}:${PROFILE} not reachable (offline, unpublished, or private GHCR)." >&2
        echo "          Falling back to local BuildKit build (use --local-build to skip pull check)..." >&2
        docker compose --env-file "$ENV_FILE" "${COMPOSE_FILES[@]}" up -d --build
    fi
fi

echo ""
if [[ "$PROFILE" == "lite" ]]; then
    echo "Ready (profile=lite: VPN + Chromium verification build, mode=${MODE}):"
    if [[ "$MODE" == "x11" ]]; then
        echo "  Chromium    : Native host X11 window (DISPLAY=${HOST_DISPLAY:-:0})"
    else
        echo "  noVNC       : http://${BIND_HOST}:${NOVNC_PORT}/vnc.html"
    fi
    echo "  VPN status  : ./vpn-ctl.sh status  (in Chromium: http://127.0.0.1:9099)"
    echo "  Diagnostics : ./diag-env.sh"
    echo "  Upgrade full: ./run-env.sh --mode ${MODE} --profile full --auto-port"
else
    echo "Ready (profile=full, mode=${MODE}):"
    echo "  code-server : http://${BIND_HOST}:${CODE_PORT}"
    if [[ "$MODE" == "x11" ]]; then
        echo "  Chromium    : Native host X11 window (DISPLAY=${HOST_DISPLAY:-:0})"
    else
        echo "  noVNC       : http://${BIND_HOST}:${NOVNC_PORT}/vnc.html"
    fi
    echo "  OmniRoute   : http://${BIND_HOST}:${OMNI_PORT}"
    echo "  VPN status  : ./vpn-ctl.sh status  (in Chromium: http://127.0.0.1:9099)"
    echo "  Claude Code : docker compose --env-file ${ENV_FILE} exec -it -u coder ubuntu-dev start-claude"
fi
if [[ "$MODE" == "headless" && -n "${DISPLAY:-}" ]]; then
    echo "  Desktop tip : Detected host DISPLAY=${DISPLAY}. For a native Chromium window on your Linux desktop, run:"
    echo "                ./run-env.sh --mode x11 --profile ${PROFILE} --auto-port --detach"
fi
echo ""

if [[ "$DETACH" -eq 0 ]]; then
    exec docker compose --env-file "$ENV_FILE" "${COMPOSE_FILES[@]}" exec -it -u coder -w /home/coder/workspace ubuntu-dev bash
fi