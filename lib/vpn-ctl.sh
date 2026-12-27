#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Native Linux Host VPN Control Plane & Host-Safe Kill-Switch (D1-D6)
#
# CRITICAL SAFETY INVARIANTS (Host Linux):
#   - NEVER runs `iptables -F OUTPUT` or `iptables -P OUTPUT DROP` (preserves host
#     UFW / firewalld / Docker / Tailscale / WireGuard rules).
#   - Manages strictly dedicated jump chains:
#       DEVINFRA_OUT, DEVINFRA_OUT6, DEVINFRA_BS, DEVINFRA_FWD, DEVINFRA_FWD6,
#       DEVINFRA_MSS, DEVINFRA_MSS6, DEVINFRA_DNS_NAT, DEVINFRA_MASQ.
#   - Rejects ALL 6 cloud metadata CIDRs strictly ABOVE fwmark 0xff, DEVINFRA_BS,
#     LAN, and Tailscale rules in OUTPUT/OUTPUT6/FORWARD/FORWARD6.
#   - Allows DHCP renew, validated LAN/SSH (when VPN_ALLOW_LAN=1), Docker/Podman/
#     LXD/Incus/VM bridges (routing container egress through sing-tun), and
#     UP Tailscale CGNAT (scoped strictly to -o tailscale+).
#   - Blocks direct ISP DNS (:53/:853) while transparently redirecting host :53
#     to sing-box dns-in (127.0.0.1:1053).
# ==============================================================================
set -euo pipefail

# ST-G0: resolve symlinks (/usr/local/bin/vpn-ctl -> /usr/local/lib/devinfra-vpn/vpn-ctl.sh)
if [[ -L "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
else
    SCRIPT_PATH="${BASH_SOURCE[0]}"
fi
if [[ "$SCRIPT_PATH" == /* ]]; then
    SCRIPT_DIR="${SCRIPT_PATH%/*}"
else
    SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
fi

# CTL-12: Pin PATH strictly when running as real root (keep caller PATH only for non-root tests)
if (( EUID == 0 )) && [[ "${VPN_CTL_ALLOW_NONROOT_TEST:-0}" != "1" ]]; then
    export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
fi

HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-$SCRIPT_DIR}"

# W3.4 ultra-fast unprivileged `vpn-ctl status` path (< 0.3s SLO even under VM CPU load):
# skip parsing adapters.sh + admin functions when vpn.env is unreadable/absent.
if [[ "${1:-status}" == "status" && ! -r "${HOST_VPN_ENV_FILE:-/etc/devinfra-vpn/vpn.env}" ]] && command -v python3 >/dev/null 2>&1; then
    unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy
    shift || true
    _fast_refresh="0"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --refresh|-r) _fast_refresh="1"; shift ;;
            -h|--help) echo "Usage: vpn-ctl status [--refresh]"; exit 0 ;;
            *) echo "[vpn-ctl] ERROR: Unknown status option '$1' (expected: --refresh)." >&2; exit 1 ;;
        esac
    done
    _uvpn_dir="${HOST_VPN_LIB_DIR}"
    [[ -f "${_uvpn_dir}/ubuntu_vpn/ctl.py" ]] || _uvpn_dir="$SCRIPT_DIR"
    _fast_run_dir="${HOST_VPN_RUN_DIR:-/run/devinfra-vpn}"
    _status_bind="${VPN_STATUS_BIND:-}"
    _status_port="${VPN_STATUS_PORT:-}"
    _status_tun="${VPN_TUN_IFACE:-}"
    if [[ -r "${_fast_run_dir}/status.env" && ! -L "${_fast_run_dir}/status.env" ]]; then
        while IFS='=' read -r _sk _sv || [[ -n "${_sk:-}" ]]; do
            _sv="${_sv%$'\r'}"
            case "$_sk" in
                VPN_STATUS_PORT)
                    if [[ -z "$_status_port" && "$_sv" =~ ^[0-9]+$ ]] && (( 10#$_sv >= 1 && 10#$_sv <= 65535 )); then
                        _status_port="$_sv"
                    fi
                    ;;
                VPN_STATUS_BIND)
                    if [[ -z "$_status_bind" && ( "$_sv" == "127.0.0.1" || "$_sv" == "::1" || "$_sv" == "[::1]" ) ]]; then
                        _status_bind="$_sv"
                    fi
                    ;;
                VPN_TUN_IFACE)
                    if [[ -z "$_status_tun" && "$_sv" =~ ^[a-zA-Z0-9_.:-]{1,15}$ && "$_sv" != -* ]]; then
                        _status_tun="$_sv"
                    fi
                    ;;
            esac
        done < "${_fast_run_dir}/status.env"
    fi
    _status_port="${_status_port:-9099}"
    _status_bind="${_status_bind:-127.0.0.1}"
    _status_tun="${_status_tun:-sing-tun}"
    if [[ "$_status_bind" == "::1" ]]; then
        _fast_url_host="[::1]"
    else
        _fast_url_host="$_status_bind"
    fi
    exec python3 -E -s -S "${_uvpn_dir}/ubuntu_vpn/ctl.py" status \
        "${VPN_STATUS_URL:-http://${_fast_url_host}:${_status_port}}" \
        "${_status_port}" \
        "${_fast_run_dir}" \
        "${HOST_VPN_STATE_DIR:-/var/lib/devinfra-vpn}" \
        "${_status_tun}" \
        "${_fast_refresh}"
fi

# shellcheck source=/dev/null
source "${HOST_VPN_LIB_DIR}/adapters.sh"

sanitize_proxy_env
load_host_vpn_env "${HOST_VPN_ENV_FILE:-/etc/devinfra-vpn/vpn.env}" || true

RUN_VPN_DIR="${HOST_VPN_RUN_DIR:-/run/devinfra-vpn}"
STATE_DIR="${HOST_VPN_STATE_DIR:-/var/lib/devinfra-vpn}"
ETC_DIR="${HOST_VPN_ETC_DIR:-/etc/devinfra-vpn}"
SING_BOX_BIN="${SING_BOX_BIN:-/usr/local/lib/devinfra-vpn/sing-box}"
UPDATER_BIN="${VPN_UPDATER_BIN:-${HOST_VPN_LIB_DIR}/vpn-sub-updater.py}"
DIAG_BIN="${VPN_DIAG_BIN:-${HOST_VPN_LIB_DIR}/vpn-diag.sh}"
if [[ -n "${VPN_CONSISTENCY_BIN:-}" ]]; then
    CONSISTENCY_BIN="$VPN_CONSISTENCY_BIN"
elif [[ -e "${HOST_VPN_LIB_DIR}/check-browser-consistency.sh" ]]; then
    CONSISTENCY_BIN="${HOST_VPN_LIB_DIR}/check-browser-consistency.sh"
elif [[ -e "${SCRIPT_DIR}/../scripts/check-browser-consistency.sh" ]]; then
    CONSISTENCY_BIN="${SCRIPT_DIR}/../scripts/check-browser-consistency.sh"
else
    CONSISTENCY_BIN="${HOST_VPN_LIB_DIR}/check-browser-consistency.sh"
fi

# W1.3 / V3-NEW-15: stdlib-only helpers & updater invoked by absolute path with -E -s
# (never `python3 -m` from an untrusted CWD or honoring PYTHON* env vars as root).
UVPN_PKG_DIR="${HOST_VPN_LIB_DIR}"
[[ -f "${UVPN_PKG_DIR}/ubuntu_vpn/ctl.py" ]] || UVPN_PKG_DIR="$SCRIPT_DIR"
uvpn_ctl() {
    python3 -E -s -S "${UVPN_PKG_DIR}/ubuntu_vpn/ctl.py" "$@"
}
uvpn_updater() {
    python3 -E -s "$UPDATER_BIN" "$@"
}

TUN_IFACE="${VPN_TUN_IFACE:-sing-tun}"
CLASH_PORT="${VPN_CLASH_PORT:-9090}"
STATUS_PORT="${VPN_STATUS_PORT:-9099}"
STATUS_BIND="${VPN_STATUS_BIND:-127.0.0.1}"
MIXED_PORT="${VPN_MIXED_PORT:-2080}"
DNS_LISTEN_PORT="${VPN_DNS_LISTEN_PORT:-1053}"

# CTL-12: Validate runtime ports, interface, loopback bind & API URLs before executing any command
if ! _is_valid_iface "$TUN_IFACE"; then
    echo "[vpn-ctl] ERROR: Invalid VPN_TUN_IFACE '${TUN_IFACE}'." >&2
    exit 1
fi
for _port_pair in "VPN_CLASH_PORT:${CLASH_PORT}" "VPN_STATUS_PORT:${STATUS_PORT}" "VPN_MIXED_PORT:${MIXED_PORT}" "VPN_DNS_LISTEN_PORT:${DNS_LISTEN_PORT}"; do
    _pk="${_port_pair%%:*}"
    _pv="${_port_pair#*:}"
    if ! _is_valid_port "$_pv"; then
        echo "[vpn-ctl] ERROR: Invalid ${_pk} '${_pv}' (must be 1..65535)." >&2
        exit 1
    fi
done
case "$STATUS_BIND" in
    127.0.0.1|::1|"[::1]") ;;
    *)
        echo "[vpn-ctl] ERROR: Invalid VPN_STATUS_BIND '${STATUS_BIND}' (must be loopback: 127.0.0.1 or ::1)." >&2
        exit 1
        ;;
esac
if [[ "$STATUS_BIND" == "::1" ]]; then
    _STATUS_URL_HOST="[::1]"
else
    _STATUS_URL_HOST="$STATUS_BIND"
fi

CLASH_API_URL="${CLASH_API_URL:-http://127.0.0.1:${CLASH_PORT}}"
VPN_STATUS_URL="${VPN_STATUS_URL:-http://${_STATUS_URL_HOST}:${STATUS_PORT}}"
if ! _is_valid_loopback_url "$CLASH_API_URL"; then
    echo "[vpn-ctl] ERROR: CLASH_API_URL must point to loopback (got '${CLASH_API_URL}')." >&2
    exit 1
fi
if ! _is_valid_loopback_url "$VPN_STATUS_URL"; then
    echo "[vpn-ctl] ERROR: VPN_STATUS_URL must point to loopback (got '${VPN_STATUS_URL}')." >&2
    exit 1
fi

# NET-M01: Unified boolean parsing matching Python ubuntu_vpn.config.is_truthy()
ALLOW_LAN_BOOL=0
is_truthy "${VPN_ALLOW_LAN:-1}" && ALLOW_LAN_BOOL=1
ALLOW_HTTP_SUB_BOOL=0
is_truthy "${VPN_ALLOW_HTTP_SUB:-0}" && ALLOW_HTTP_SUB_BOOL=1
AUTO_FAILOVER_BOOL=0
is_truthy "${VPN_AUTO_FAILOVER:-0}" && AUTO_FAILOVER_BOOL=1
LAN_ALLOW_CIDRS_RAW="${VPN_LAN_ALLOW_CIDRS:-}"

DOCKER_MODE="${VPN_DOCKER_MODE:-auto}"
COEXIST_VPN="${VPN_COEXIST_VPN:-safe}"
IPV6_MODE="${VPN_IPV6_MODE:-block}"
case "${IPV6_MODE,,}" in
    block)  IPV6_MODE="block" ;;
    tunnel) IPV6_MODE="tunnel" ;;
    *)
        echo "[vpn-ctl] WARNING: Unknown VPN_IPV6_MODE '${IPV6_MODE}'; failing closed to 'block'." >&2
        IPV6_MODE="block"
        ;;
esac

BOOTSTRAP_TTL="${VPN_BOOTSTRAP_TTL:-60}"
if [[ ! "$BOOTSTRAP_TTL" =~ ^[0-9]+$ ]] || (( 10#$BOOTSTRAP_TTL < 5 || 10#$BOOTSTRAP_TTL > 300 )); then
    BOOTSTRAP_TTL=60
fi

OUT_CHAIN="DEVINFRA_OUT"
OUT6_CHAIN="DEVINFRA_OUT6"
BS_CHAIN="DEVINFRA_BS"
CP_CHAIN="DEVINFRA_CP"
FWD_CHAIN="DEVINFRA_FWD"
FWD6_CHAIN="DEVINFRA_FWD6"
MSS_CHAIN="DEVINFRA_MSS"
MSS6_CHAIN="DEVINFRA_MSS6"
DNS_NAT_CHAIN="DEVINFRA_DNS_NAT"
MASQ_CHAIN="DEVINFRA_MASQ"
PROBE_CHAIN="DEVINFRA_PROBE"
NFT_TABLE="devinfra_vpn"
FWMARK="0xff"
CAPTIVE_PORTAL_DEFAULT_TTL=180
CAPTIVE_PORTAL_MAX_TTL=600

# F-P0-01 / CTL-10: ALL 6 cloud metadata CIDRs blocked strictly ABOVE fwmark 0xff, BS, CP, LAN, Tailscale
METADATA_V4_CIDRS=(
    "169.254.169.254/32"
    "169.254.170.2/32"
    "169.254.169.250/32"
    "169.254.169.253/32"
    "100.100.100.200/32"
)
METADATA_V6_CIDRS=(
    "fd00:ec2::254/128"
)

FW_MODE=""
NFT_BIN=""
IPT4=""
IPT6=""
IPT4_RESTORE=""
IPT6_RESTORE=""

BOOTSTRAP_LOCK_FILE="${RUN_VPN_DIR}/bootstrap.lock"
CAPTIVE_PORTAL_LOCK_FILE="${RUN_VPN_DIR}/captive_portal.lock"

require_root() {
    if [[ "${VPN_CTL_ALLOW_NONROOT_TEST:-0}" == "1" ]]; then
        return 0
    fi
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "[vpn-ctl] ERROR: Root privileges required. Run: sudo vpn-ctl $*" >&2
        exit 1
    fi
}

_ensure_state_dir() {
    mkdir -p "$STATE_DIR"
    chmod 700 "$STATE_DIR" 2>/dev/null || true
}

_ensure_run_dir() {
    mkdir -p "$RUN_VPN_DIR"
    chmod 755 "$RUN_VPN_DIR" 2>/dev/null || true
}

# V3-NEW-09: Safe PPid ancestor walk matching lib/ubuntu_vpn/locking.py:59-79
_read_ppid_from_proc() {
    local pid="$1"
    local line=""
    [[ -r "/proc/${pid}/status" ]] || { printf '0\n'; return 0; }
    while IFS= read -r line; do
        if [[ "$line" == PPid:* ]]; then
            line="${line#PPid:}"
            line="${line#"${line%%[![:space:]]*}"}"
            if [[ "$line" =~ ^[0-9]+$ ]]; then
                printf '%s\n' "$line"
            else
                printf '0\n'
            fi
            return 0
        fi
    done < "/proc/${pid}/status"
    printf '0\n'
}

_is_live_ancestor_or_self() {
    local owner_pid="$1"
    [[ "$owner_pid" =~ ^[0-9]+$ ]] || return 1
    (( owner_pid > 1 )) || return 1
    local cur="${BASHPID:-$$}"
    [[ "$cur" == "$owner_pid" ]] && return 0
    if [[ -d /proc && ! -e "/proc/${owner_pid}" ]]; then
        return 1
    fi
    [[ "${PPID:-0}" == "$owner_pid" ]] && return 0
    local walk="$cur"
    local visited=" ${cur} "
    local i ppid
    for ((i = 0; i < 16; i++)); do
        ppid="$(_read_ppid_from_proc "$walk")"
        if (( ppid <= 1 )) || [[ "$visited" == *" ${ppid} "* ]]; then
            break
        fi
        [[ "$ppid" == "$owner_pid" ]] && return 0
        visited="${visited}${ppid} "
        walk="$ppid"
    done
    return 1
}

_resolve_lock_dir() {
    mkdir -p "$RUN_VPN_DIR" 2>/dev/null || true
    if [[ -d "$RUN_VPN_DIR" && ! -L "$RUN_VPN_DIR" && -w "$RUN_VPN_DIR" ]]; then
        printf '%s\n' "$RUN_VPN_DIR"
        return 0
    fi
    local fallback="${TMPDIR:-/tmp}/devinfra-vpn-locks-$(id -u)"
    if [[ -L "$fallback" ]]; then
        echo "[vpn-ctl] ERROR: Refusing symlinked lock fallback directory '${fallback}'." >&2
        return 1
    fi
    mkdir -p "$fallback"
    chmod 700 "$fallback" 2>/dev/null || true
    if command -v stat >/dev/null 2>&1; then
        local fb_uid=""
        fb_uid="$(stat -c '%u' "$fallback" 2>/dev/null || true)"
        if [[ -n "$fb_uid" && "$fb_uid" != "$(id -u)" ]]; then
            echo "[vpn-ctl] ERROR: Lock fallback directory '${fallback}' owned by UID ${fb_uid}, expected $(id -u)." >&2
            return 1
        fi
    fi
    printf '%s\n' "$fallback"
}

_open_and_acquire_lock() {
    local lock_file="$1"
    local timeout_sec="$2"
    local nonblocking="${3:-0}"
    if [[ -L "$lock_file" ]]; then
        echo "[vpn-ctl] ERROR: Refusing symlinked lock file '${lock_file}'." >&2
        return 1
    fi
    if ! command -v flock >/dev/null 2>&1; then
        echo "[vpn-ctl] ERROR: 'flock' utility is required for locking '${lock_file}' (install util-linux)." >&2
        return 1
    fi
    local lock_fd
    (
        umask 077
        [[ -e "$lock_file" ]] || : > "$lock_file"
    ) 2>/dev/null || true
    if [[ -L "$lock_file" ]]; then
        echo "[vpn-ctl] ERROR: Refusing symlinked lock file '${lock_file}'." >&2
        return 1
    fi
    exec {lock_fd}>>"$lock_file"
    chmod 600 "$lock_file" 2>/dev/null || true
    if [[ "$nonblocking" -eq 1 ]]; then
        if ! flock -n "$lock_fd"; then
            exec {lock_fd}>&-
            return 2
        fi
    else
        if ! flock -w "$timeout_sec" "$lock_fd"; then
            echo "[vpn-ctl] ERROR: Another vpn-ctl or updater operation holds ${lock_file} (timed out)." >&2
            exec {lock_fd}>&-
            return 1
        fi
    fi
    _ACQUIRED_LOCK_FD="$lock_fd"
    return 0
}

with_ctl_lock() {
    # Acquire inter-process flock on /run/devinfra-vpn/ctl.lock (safe ancestor re-entrancy via VPN_CTL_LOCK_OWNER)
    local lock_dir lock_file
    lock_dir="$(_resolve_lock_dir)" || exit 1
    lock_file="$(readlink -f "${lock_dir}/ctl.lock" 2>/dev/null || printf '%s' "${lock_dir}/ctl.lock")"

    if [[ -n "${VPN_CTL_LOCK_OWNER:-}" ]]; then
        local owner_pid="${VPN_CTL_LOCK_OWNER%%:*}"
        local owner_path="${VPN_CTL_LOCK_OWNER#*:}"
        if [[ "$owner_path" == "$lock_file" && "$owner_pid" =~ ^[0-9]+$ ]] && _is_live_ancestor_or_self "$owner_pid"; then
            "$@"
            return $?
        fi
    fi

    local _ACQUIRED_LOCK_FD=""
    _open_and_acquire_lock "$lock_file" "${VPN_CTL_LOCK_TIMEOUT:-30}" 0 || exit 1
    local lock_fd="$_ACQUIRED_LOCK_FD"
    local prev_owner="${VPN_CTL_LOCK_OWNER:-}"
    export VPN_CTL_LOCK_OWNER="${BASHPID:-$$}:${lock_file}"
    local rc=0
    "$@" || rc=$?
    if [[ -n "$prev_owner" ]]; then
        export VPN_CTL_LOCK_OWNER="$prev_owner"
    else
        unset VPN_CTL_LOCK_OWNER
    fi
    flock -u "$lock_fd" 2>/dev/null || true
    exec {lock_fd}>&-
    return "$rc"
}

with_fw_bootstrap_lock() {
    # F-P0-03 / V3-NEW-03: dedicated lock so bootstrap-allow/revoke serialize DEVINFRA_BS
    # without ever deadlocking against a parent or sibling holding ctl.lock.
    local lock_dir lock_file
    lock_dir="$(_resolve_lock_dir)" || exit 1
    lock_file="$(readlink -f "${lock_dir}/fw-bootstrap.lock" 2>/dev/null || printf '%s' "${lock_dir}/fw-bootstrap.lock")"

    local _ACQUIRED_LOCK_FD=""
    _open_and_acquire_lock "$lock_file" "${VPN_BS_LOCK_TIMEOUT:-15}" 0 || exit 1
    local lock_fd="$_ACQUIRED_LOCK_FD"
    local rc=0
    "$@" || rc=$?
    flock -u "$lock_fd" 2>/dev/null || true
    exec {lock_fd}>&-
    return "$rc"
}

with_sync_config_safe() {
    # F-P0-04 / V3-NEW-09: serialize sync-config cleanly WITHOUT deadlocking PID 1 when
    # perform_update() holds ctl.lock while restarting devinfra-sing-box.service.
    local lock_dir ctl_lock
    lock_dir="$(_resolve_lock_dir)" || exit 1
    ctl_lock="$(readlink -f "${lock_dir}/ctl.lock" 2>/dev/null || printf '%s' "${lock_dir}/ctl.lock")"

    if [[ -n "${VPN_CTL_LOCK_OWNER:-}" ]]; then
        local owner_pid="${VPN_CTL_LOCK_OWNER%%:*}"
        local owner_path="${VPN_CTL_LOCK_OWNER#*:}"
        if [[ "$owner_path" == "$ctl_lock" && "$owner_pid" =~ ^[0-9]+$ ]] && _is_live_ancestor_or_self "$owner_pid"; then
            cmd_sync_config "$@"
            return $?
        fi
    fi

    local _ACQUIRED_LOCK_FD=""
    local lrc=0
    _open_and_acquire_lock "$ctl_lock" 0 1 || lrc=$?
    if [[ "$lrc" -eq 2 ]]; then
        # ctl.lock is held by an active update/select; refresh only status.env safely and exit 0.
        require_root "sync-config"
        _ensure_run_dir
        write_status_env
        return 0
    elif [[ "$lrc" -ne 0 ]]; then
        exit 1
    fi
    local lock_fd="$_ACQUIRED_LOCK_FD"
    local prev_owner="${VPN_CTL_LOCK_OWNER:-}"
    export VPN_CTL_LOCK_OWNER="${BASHPID:-$$}:${ctl_lock}"
    local rc=0
    cmd_sync_config "$@" || rc=$?
    if [[ -n "$prev_owner" ]]; then
        export VPN_CTL_LOCK_OWNER="$prev_owner"
    else
        unset VPN_CTL_LOCK_OWNER
    fi
    flock -u "$lock_fd" 2>/dev/null || true
    exec {lock_fd}>&-
    return "$rc"
}

write_file_atomic() {
    local target="$1"
    local val="$2"
    local mode="${3:-644}"
    local parent
    parent="$(dirname -- "$target")"
    mkdir -p "$parent"
    local tmp="${target}.tmp.$$"
    (
        set -C
        printf '%s\n' "$val" > "$tmp"
    ) 2>/dev/null || {
        rm -f -- "$tmp" 2>/dev/null || true
        local alt_tmp=""
        alt_tmp="$(mktemp "${target}.tmp.XXXXXX")" || return 1
        printf '%s\n' "$val" > "$alt_tmp" || { rm -f -- "$alt_tmp"; return 1; }
        chmod "$mode" "$alt_tmp"
        mv -f -- "$alt_tmp" "$target"
        return $?
    }
    chmod "$mode" "$tmp"
    mv -f -- "$tmp" "$target"
}

read_state_file() {
    local path="$1"
    local fallback="${2:-}"
    if [[ -r "$path" && ! -L "$path" ]]; then
        tr -d '\r\n' < "$path"
    else
        printf '%s' "$fallback"
    fi
}

_json_escape() {
    local s="${1:-}"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\r'/ }"
    s="${s//$'\n'/ }"
    s="${s//$'\t'/ }"
    s="$(printf '%s' "$s" | tr -d '\000-\037\177')"
    printf '%s' "$s"
}

write_status_snapshot() {
    # D4: Read-only 0640 root:vpnstatus snapshot so vpnstatus never reads clash_secret or journald.
    # Exact schema: {"mode","state","active_node","node_count","policy","source","clash_ok","updated_at"}
    local mode="${1:-}"
    local state="${2:-}"
    local active_node="${3:-}"
    local clash_ok="${4:-}"

    _ensure_run_dir
    [[ -n "$mode" ]] || mode="$(read_state_file "${RUN_VPN_DIR}/mode" "${VPN_FAIL_MODE:-strict}")"
    [[ -n "$state" ]] || state="$(read_state_file "${RUN_VPN_DIR}/state" "UNKNOWN")"
    if [[ -z "$active_node" ]]; then
        active_node="$(read_state_file "${RUN_VPN_DIR}/selected_node" "")"
        [[ -n "$active_node" ]] || active_node="$(read_state_file "${STATE_DIR}/selected_node" "")"
    fi

    local node_count=0
    local source_name=""
    if command -v python3 >/dev/null 2>&1; then
        local meta_line=""
        meta_line="$(python3 -E -s -S -c '
import json, os, sys
cat_p, cfg_p, act_p = sys.argv[1:4]
cnt = 0
src = ""
if os.path.isfile(cat_p):
    try:
        d = json.load(open(cat_p, "r", encoding="utf-8"))
        nodes = d.get("nodes") if isinstance(d, dict) else []
        if isinstance(nodes, list):
            cnt = len(nodes)
    except Exception:
        pass
if cnt == 0 and os.path.isfile(cfg_p):
    try:
        d = json.load(open(cfg_p, "r", encoding="utf-8"))
        for ob in (d.get("outbounds") or []):
            if isinstance(ob, dict) and ob.get("tag") == "proxy-select":
                cnt = len([n for n in (ob.get("outbounds") or []) if n != "direct"])
                break
    except Exception:
        pass
if os.path.isfile(act_p):
    try:
        d = json.load(open(act_p, "r", encoding="utf-8"))
        if isinstance(d, dict):
            src = str(d.get("source") or "").replace("\t", " ").replace("\n", " ")
    except Exception:
        pass
print(f"{cnt}\t{src}")
' "${STATE_DIR}/nodes.catalog.json" "${STATE_DIR}/config.active.json" "${RUN_VPN_DIR}/active_node.json" 2>/dev/null || true)"
        if [[ "$meta_line" == *$'\t'* ]]; then
            local raw_cnt="${meta_line%%$'\t'*}"
            [[ "$raw_cnt" =~ ^[0-9]+$ ]] && node_count="$raw_cnt"
            source_name="${meta_line#*$'\t'}"
        fi
    fi

    local policy
    policy="$(read_state_file "${RUN_VPN_DIR}/policy" "${VPN_AGENT_POLICY:-open}")"
    [[ -n "$policy" ]] || policy="${VPN_AGENT_POLICY:-open}"

    if [[ "$clash_ok" != "true" && "$clash_ok" != "false" ]]; then
        case "$state" in
            UP|FALLBACK|PROXY_ONLY) clash_ok="true" ;;
            *) clash_ok="false" ;;
        esac
    fi

    local updated_at
    updated_at="$(date +%s)"
    local target="${RUN_VPN_DIR}/status-snapshot.json"
    local tmp=""
    tmp="$(mktemp "${target}.tmp.XXXXXX")" || return 1
    if ! printf '{"mode":"%s","state":"%s","active_node":"%s","node_count":%d,"policy":"%s","source":"%s","clash_ok":%s,"updated_at":%d}\n' \
        "$(_json_escape "$mode")" \
        "$(_json_escape "$state")" \
        "$(_json_escape "$active_node")" \
        "$node_count" \
        "$(_json_escape "$policy")" \
        "$(_json_escape "$source_name")" \
        "$clash_ok" \
        "$updated_at" > "$tmp"; then
        rm -f -- "$tmp" 2>/dev/null || true
        return 1
    fi
    chmod 0640 "$tmp"
    if (( EUID == 0 )) && command -v getent >/dev/null 2>&1 && getent group vpnstatus >/dev/null 2>&1; then
        chgrp vpnstatus "$tmp" 2>/dev/null || true
    fi
    mv -f -- "$tmp" "$target"
}

_enforce_clash_secret_perms() {
    local secret_file="${RUN_VPN_DIR}/clash_secret"
    if (( EUID == 0 )) && [[ "${VPN_CTL_ALLOW_NONROOT_TEST:-0}" != "1" ]] && [[ -f "$secret_file" && ! -L "$secret_file" ]]; then
        chown 0:0 "$secret_file" 2>/dev/null || true
        chmod 0600 "$secret_file" 2>/dev/null || true
    fi
}

# Bootstrap lock: 3-field "${PID} ${epoch} ${ttl}" (0600), reaped on now < ts || now - ts >= ttl
_write_bootstrap_lock() {
    local owner_pid="${1:-${PPID:-$$}}"
    local ttl="${2:-$BOOTSTRAP_TTL}"
    _ensure_run_dir
    local now
    now="$(date +%s)"
    [[ "$owner_pid" =~ ^[0-9]+$ ]] || owner_pid="$$"
    [[ "$ttl" =~ ^[0-9]+$ ]] || ttl=60
    write_file_atomic "$BOOTSTRAP_LOCK_FILE" "${owner_pid} ${now} ${ttl}" "600"
}

_is_bootstrap_lock_active() {
    [[ -r "$BOOTSTRAP_LOCK_FILE" && ! -L "$BOOTSTRAP_LOCK_FILE" ]] || return 1
    local raw="" pid="" ts="" ttl="" now=""
    raw="$(tr -d '\r\n' < "$BOOTSTRAP_LOCK_FILE" 2>/dev/null || true)"
    read -r pid ts ttl <<< "$raw"
    if [[ ! "$pid" =~ ^[0-9]+$ || ! "$ts" =~ ^[0-9]+$ || ! "$ttl" =~ ^[0-9]+$ ]]; then
        return 1
    fi
    (( pid > 0 && ttl > 0 )) || return 1
    now="$(date +%s)"
    if (( now < ts || now - ts >= ttl )); then
        return 1
    fi
    return 0
}

_reap_stale_bootstrap_lock() {
    if [[ -e "$BOOTSTRAP_LOCK_FILE" ]] && ! _is_bootstrap_lock_active; then
        rm -f -- "$BOOTSTRAP_LOCK_FILE" 2>/dev/null || true
        if [[ "$FW_MODE" == "nftables" && -n "$NFT_BIN" ]]; then
            "$NFT_BIN" flush chain inet "$NFT_TABLE" bootstrap 2>/dev/null || true
        elif [[ -n "$IPT4" ]]; then
            "$IPT4" -w 5 -t filter -F "$BS_CHAIN" 2>/dev/null || true
        fi
    fi
}

# Captive-portal lock: 3-field "${PID} ${epoch} ${ttl}" (0600), clock-skew safe, bounded <= 600s.
# Owner PID is recorded for auditability; NOT liveness-checked because vpn-ctl exits after arming.
_write_captive_portal_lock() {
    local owner_pid="${1:-${PPID:-$$}}"
    local ttl="${2:-$CAPTIVE_PORTAL_DEFAULT_TTL}"
    _ensure_run_dir
    local now
    now="$(date +%s)"
    [[ "$owner_pid" =~ ^[0-9]+$ ]] || owner_pid="$$"
    [[ "$ttl" =~ ^[0-9]+$ ]] || ttl="$CAPTIVE_PORTAL_DEFAULT_TTL"
    write_file_atomic "$CAPTIVE_PORTAL_LOCK_FILE" "${owner_pid} ${now} ${ttl}" "600"
}

_is_captive_portal_lock_active() {
    [[ -r "$CAPTIVE_PORTAL_LOCK_FILE" && ! -L "$CAPTIVE_PORTAL_LOCK_FILE" ]] || return 1
    local raw="" pid="" ts="" ttl="" now=""
    raw="$(tr -d '\r\n' < "$CAPTIVE_PORTAL_LOCK_FILE" 2>/dev/null || true)"
    read -r pid ts ttl <<< "$raw"
    if [[ ! "$pid" =~ ^[0-9]+$ || ! "$ts" =~ ^[0-9]+$ || ! "$ttl" =~ ^[0-9]+$ ]]; then
        return 1
    fi
    (( pid > 0 && ttl > 0 && ttl <= CAPTIVE_PORTAL_MAX_TTL )) || return 1
    now="$(date +%s)"
    if (( now < ts || now - ts >= ttl )); then
        return 1
    fi
    return 0
}

_reap_stale_captive_portal_lock() {
    if [[ -e "$CAPTIVE_PORTAL_LOCK_FILE" || -L "$CAPTIVE_PORTAL_LOCK_FILE" ]] && ! _is_captive_portal_lock_active; then
        rm -f -- "$CAPTIVE_PORTAL_LOCK_FILE" 2>/dev/null || true
        if [[ "$FW_MODE" == "nftables" && -n "$NFT_BIN" ]]; then
            "$NFT_BIN" flush chain inet "$NFT_TABLE" captive_portal 2>/dev/null || true
        elif [[ -n "$IPT4" ]]; then
            "$IPT4" -w 5 -t filter -F "$CP_CHAIN" 2>/dev/null || true
        fi
    fi
}

_del_fwmark_rules() {
    local family="${1:-}" i
    for ((i = 0; i < 10; i++)); do
        if [[ -n "$family" ]]; then
            ip "$family" rule del fwmark "$FWMARK" lookup main 2>/dev/null || break
        else
            ip rule del fwmark "$FWMARK" lookup main 2>/dev/null || break
        fi
    done
}

ensure_fwmark_routing() {
    command -v ip >/dev/null 2>&1 || return 0
    _del_fwmark_rules
    ip rule add fwmark "$FWMARK" lookup main pref 100 2>/dev/null || true
    if [[ "$IPV6_MODE" == "tunnel" ]]; then
        _del_fwmark_rules "-6"
        ip -6 rule add fwmark "$FWMARK" lookup main pref 100 2>/dev/null || true
    else
        _del_fwmark_rules "-6"
    fi
}

clear_fwmark_routing() {
    command -v ip >/dev/null 2>&1 || return 0
    _del_fwmark_rules
    _del_fwmark_rules "-6"
}

_save_rp_filter_once() {
    local orig_file="${RUN_VPN_DIR}/rp_filter.orig"
    [[ -s "$orig_file" ]] && return 0
    [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" ]] || return 0
    command -v sysctl >/dev/null 2>&1 || return 0

    local keys=("net.ipv4.conf.all.rp_filter" "net.ipv4.conf.default.rp_filter")
    if [[ -e "/proc/sys/net/ipv4/conf/${TUN_IFACE}/rp_filter" ]]; then
        keys+=("net.ipv4.conf.${TUN_IFACE}.rp_filter")
    fi
    local iface
    for iface in "$@"; do
        [[ -z "$iface" || "$iface" == *"+"* ]] && continue
        if [[ -e "/proc/sys/net/ipv4/conf/${iface}/rp_filter" ]]; then
            keys+=("net.ipv4.conf.${iface}.rp_filter")
        fi
    done

    _ensure_run_dir
    local tmp="" k v
    tmp="$(mktemp "${orig_file}.tmp.XXXXXX" 2>/dev/null || true)"
    [[ -n "$tmp" ]] || return 0
    for k in "${keys[@]}"; do
        v="$(sysctl -n "$k" 2>/dev/null || true)"
        [[ "$v" =~ ^[0-9]+$ ]] && printf '%s=%s\n' "$k" "$v" >> "$tmp"
    done
    if [[ -s "$tmp" ]]; then
        chmod 600 "$tmp" 2>/dev/null || true
        mv -f -- "$tmp" "$orig_file" 2>/dev/null || rm -f -- "$tmp" 2>/dev/null || true
    else
        rm -f -- "$tmp" 2>/dev/null || true
    fi
}

_restore_rp_filter() {
    local orig_file="${RUN_VPN_DIR}/rp_filter.orig"
    [[ -r "$orig_file" ]] || return 0
    [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" ]] || return 0
    command -v sysctl >/dev/null 2>&1 || return 0
    local k v
    while IFS='=' read -r k v; do
        [[ "$k" =~ ^net\.ipv4\.conf\.[a-zA-Z0-9_.-]+\.rp_filter$ && "$v" =~ ^[0-9]+$ ]] || continue
        sysctl -w "${k}=${v}" >/dev/null 2>&1 || true
    done < "$orig_file"
    rm -f -- "$orig_file" 2>/dev/null || true
}

_derive_restore_bin() {
    local ipt_bin="$1"
    local override="${2:-}"
    local explicit_ipt="${3:-}"
    if [[ -n "$override" ]]; then
        command -v "$override" >/dev/null 2>&1 && { printf '%s\n' "$override"; return 0; }
        return 1
    fi
    local candidate=""
    case "$ipt_bin" in
        *iptables-nft)     candidate="${ipt_bin/iptables-nft/iptables-nft-restore}" ;;
        *iptables-legacy)  candidate="${ipt_bin/iptables-legacy/iptables-legacy-restore}" ;;
        *ip6tables-nft)    candidate="${ipt_bin/ip6tables-nft/ip6tables-nft-restore}" ;;
        *ip6tables-legacy) candidate="${ipt_bin/ip6tables-legacy/ip6tables-legacy-restore}" ;;
        *ip6tables)        candidate="${ipt_bin/ip6tables/ip6tables-restore}" ;;
        *iptables)         candidate="${ipt_bin/iptables/iptables-restore}" ;;
    esac
    [[ -n "$candidate" ]] || return 1
    # Never fall back to system *-restore when a test explicitly injected a mock iptables path
    if [[ -n "$explicit_ipt" && "$candidate" != */* ]]; then
        return 1
    fi
    if [[ -n "$explicit_ipt" && ! -x "$candidate" ]]; then
        return 1
    fi
    command -v "$candidate" >/dev/null 2>&1 && { printf '%s\n' "$candidate"; return 0; }
    return 1
}

detect_iptables_backend() {
    local candidates=()
    if [[ -n "${VPN_IPTABLES_BIN:-}" ]]; then
        candidates+=("$VPN_IPTABLES_BIN")
    else
        candidates+=(iptables-nft iptables-legacy iptables)
    fi

    local bin
    for bin in "${candidates[@]}"; do
        command -v "$bin" >/dev/null 2>&1 || continue
        "$bin" -w 5 -N "$PROBE_CHAIN" 2>/dev/null || "$bin" -w 5 -F "$PROBE_CHAIN" 2>/dev/null || true
        if "$bin" -w 5 -A "$PROBE_CHAIN" -m mark --mark "$FWMARK" -j ACCEPT 2>/dev/null; then
            "$bin" -w 5 -F "$PROBE_CHAIN" 2>/dev/null || true
            "$bin" -w 5 -X "$PROBE_CHAIN" 2>/dev/null || true
            IPT4="$bin"
            IPT4_RESTORE="$(_derive_restore_bin "$IPT4" "${VPN_IPTABLES_RESTORE_BIN:-}" "${VPN_IPTABLES_BIN:-}" || true)"
            if [[ -n "${VPN_IP6TABLES_BIN:-}" ]]; then
                IPT6="$VPN_IP6TABLES_BIN"
            else
                case "$bin" in
                    *iptables-nft)    IPT6="${bin/iptables-nft/ip6tables-nft}" ;;
                    *iptables-legacy) IPT6="${bin/iptables-legacy/ip6tables-legacy}" ;;
                    *)                IPT6="ip6tables" ;;
                esac
            fi
            if command -v "$IPT6" >/dev/null 2>&1; then
                IPT6_RESTORE="$(_derive_restore_bin "$IPT6" "${VPN_IP6TABLES_RESTORE_BIN:-}" "${VPN_IP6TABLES_BIN:-}" || true)"
            else
                IPT6=""
                IPT6_RESTORE=""
            fi
            return 0
        fi
        "$bin" -w 5 -F "$PROBE_CHAIN" 2>/dev/null || true
        "$bin" -w 5 -X "$PROBE_CHAIN" 2>/dev/null || true
    done
    return 1
}

detect_nft_backend() {
    local cand=""
    if [[ -n "${VPN_NFT_BIN:-}" ]]; then
        cand="$VPN_NFT_BIN"
    else
        local req="${VPN_FW_BACKEND:-auto}"
        if [[ "$req" == */nft ]]; then
            cand="$req"
        else
            cand="nft"
        fi
    fi
    if command -v "$cand" >/dev/null 2>&1; then
        NFT_BIN="$cand"
        return 0
    fi
    NFT_BIN=""
    return 1
}

_fw_backend_is_nftables() {
    local b="${1:-}"
    case "$b" in
        nftables|nftables-only|nft|*/nft) return 0 ;;
        *) return 1 ;;
    esac
}

ensure_backend_or_fail() {
    local fw_b
    fw_b="$(detect_fw_backend 2>/dev/null || printf 'none')"
    FW_MODE=""
    NFT_BIN=""
    IPT4=""
    IPT6=""
    IPT4_RESTORE=""
    IPT6_RESTORE=""

    if _fw_backend_is_nftables "$fw_b" || { [[ -n "${VPN_NFT_BIN:-}" && -z "${VPN_IPTABLES_BIN:-}" && "$fw_b" == "auto" ]]; }; then
        if ! detect_nft_backend; then
            echo "[vpn-ctl] CRITICAL: nftables backend requested ('${fw_b}') but 'nft' binary not found." >&2
            write_file_atomic "${RUN_VPN_DIR}/state" "KILLSWITCH_ERROR" || true
            write_status_snapshot "" "KILLSWITCH_ERROR" "" "false" || true
            notify_desktop_user \
                "host-vpn: Kill-Switch Error" \
                "nftables backend unavailable; inspect 'sudo vpn-ctl diag'." \
                "critical" 15000 || true
            exit 1
        fi
        FW_MODE="nftables"
        return 0
    fi

    if ! fw_backend_is_supported "$fw_b" && [[ -z "${VPN_IPTABLES_BIN:-}" ]]; then
        echo "[vpn-ctl] CRITICAL: Firewall backend '${fw_b}' is not supported." >&2
        write_file_atomic "${RUN_VPN_DIR}/state" "KILLSWITCH_ERROR" || true
        write_status_snapshot "" "KILLSWITCH_ERROR" "" "false" || true
        notify_desktop_user \
            "host-vpn: Kill-Switch Error" \
            "Unsupported firewall backend (${fw_b}); inspect 'sudo vpn-ctl diag'." \
            "critical" 15000 || true
        exit 1
    fi
    if ! detect_iptables_backend; then
        # Auto-fallback to native nftables when iptables* lacks xt_mark support and backend is auto
        if [[ "${VPN_FW_BACKEND:-auto}" == "auto" && -z "${VPN_IPTABLES_BIN:-}" ]] && detect_nft_backend; then
            FW_MODE="nftables"
            return 0
        fi
        echo "[vpn-ctl] CRITICAL: No working iptables or nftables backend found." >&2
        write_file_atomic "${RUN_VPN_DIR}/state" "KILLSWITCH_ERROR" || true
        write_status_snapshot "" "KILLSWITCH_ERROR" "" "false" || true
        notify_desktop_user \
            "host-vpn: Kill-Switch Error" \
            "iptables/xt_mark and nftables backends unavailable; inspect 'sudo vpn-ctl diag'." \
            "critical" 15000 || true
        exit 1
    fi
    FW_MODE="iptables"
}

_unlink_jump() {
    local bin="$1" table="$2" parent="$3" target="$4"
    local i
    for i in 1 2 3 4 5; do
        "$bin" -w 5 -t "$table" -D "$parent" -j "$target" 2>/dev/null || break
    done
}

# CTL-05: Insert-before-delete jump positioning so parent chain never has a fail-open window.
_ensure_jump_pos1() {
    local bin="$1" table="$2" parent="$3" target="$4"
    local first_rule=""
    first_rule="$("$bin" -w 5 -t "$table" -S "$parent" 2>/dev/null | sed -n '2p' || true)"
    if [[ "$first_rule" == "-A ${parent} -j ${target}" ]]; then
        # Already at pos 1; prune any duplicate jumps at positions >= 2
        local dup_lines=()
        local line_no=0 line
        while IFS= read -r line; do
            ((line_no++))
            if (( line_no >= 2 )) && [[ "$line" == "-A ${parent} -j ${target}" ]]; then
                dup_lines+=("$line_no")
            fi
        done < <("$bin" -w 5 -t "$table" -S "$parent" 2>/dev/null | tail -n +2 || true)
        local idx
        for ((idx = ${#dup_lines[@]} - 1; idx >= 0; idx--)); do
            "$bin" -w 5 -t "$table" -D "$parent" "${dup_lines[$idx]}" 2>/dev/null || true
        done
        return 0
    fi

    # Insert at pos 1 FIRST (zero gap!)
    "$bin" -w 5 -t "$table" -I "$parent" 1 -j "$target"
    # Then delete stale duplicate jumps strictly at position >= 2 (from bottom up)
    local dup_lines=()
    local line_no=0 line
    while IFS= read -r line; do
        ((line_no++))
        if (( line_no >= 2 )) && [[ "$line" == "-A ${parent} -j ${target}" ]]; then
            dup_lines+=("$line_no")
        fi
    done < <("$bin" -w 5 -t "$table" -S "$parent" 2>/dev/null | tail -n +2 || true)
    local idx
    for ((idx = ${#dup_lines[@]} - 1; idx >= 0; idx--)); do
        "$bin" -w 5 -t "$table" -D "$parent" "${dup_lines[$idx]}" 2>/dev/null || true
    done
}

_delete_chain() {
    local bin="$1" table="$2" chain="$3"
    "$bin" -w 5 -t "$table" -F "$chain" 2>/dev/null || true
    "$bin" -w 5 -t "$table" -X "$chain" 2>/dev/null || true
}

clear_killswitch_rules() {
    ensure_backend_or_fail

    if [[ "$FW_MODE" == "nftables" ]]; then
        "$NFT_BIN" delete table inet "$NFT_TABLE" 2>/dev/null || true
        rm -f -- "$BOOTSTRAP_LOCK_FILE" "$CAPTIVE_PORTAL_LOCK_FILE" 2>/dev/null || true
        clear_fwmark_routing
        _restore_rp_filter
        dns_revert_tun "$TUN_IFACE" || true
        return 0
    fi

    # IPv4 filter OUTPUT, FORWARD, BS, CP
    _unlink_jump "$IPT4" filter OUTPUT "$OUT_CHAIN"
    _unlink_jump "$IPT4" filter FORWARD "$FWD_CHAIN"
    _delete_chain "$IPT4" filter "$OUT_CHAIN"
    _delete_chain "$IPT4" filter "$BS_CHAIN"
    _delete_chain "$IPT4" filter "$CP_CHAIN"
    _delete_chain "$IPT4" filter "$FWD_CHAIN"
    rm -f -- "$BOOTSTRAP_LOCK_FILE" "$CAPTIVE_PORTAL_LOCK_FILE" 2>/dev/null || true

    # IPv4 mangle FORWARD (MSS clamp)
    _unlink_jump "$IPT4" mangle FORWARD "$MSS_CHAIN"
    _delete_chain "$IPT4" mangle "$MSS_CHAIN"

    # IPv4 nat OUTPUT (DNS redirect) & POSTROUTING (Docker masquerade)
    _unlink_jump "$IPT4" nat OUTPUT "$DNS_NAT_CHAIN"
    _unlink_jump "$IPT4" nat POSTROUTING "$MASQ_CHAIN"
    _delete_chain "$IPT4" nat "$DNS_NAT_CHAIN"
    _delete_chain "$IPT4" nat "$MASQ_CHAIN"

    # IPv6 filter OUTPUT, FORWARD, mangle FORWARD
    if [[ -n "$IPT6" ]]; then
        _unlink_jump "$IPT6" filter OUTPUT "$OUT6_CHAIN"
        _unlink_jump "$IPT6" filter FORWARD "$FWD6_CHAIN"
        _delete_chain "$IPT6" filter "$OUT6_CHAIN"
        _delete_chain "$IPT6" filter "$FWD6_CHAIN"
        _unlink_jump "$IPT6" mangle FORWARD "$MSS6_CHAIN"
        _delete_chain "$IPT6" mangle "$MSS6_CHAIN"
    fi

    clear_fwmark_routing
    _restore_rp_filter
    dns_revert_tun "$TUN_IFACE" || true
}

# ST-G8: normalize host-address CIDR (e.g. 172.17.0.1/16) into canonical network CIDR (172.17.0.0/16)
_normalize_ipv4_cidr() {
    local cidr="$1"
    if [[ "$cidr" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)/([0-9]+)$ ]]; then
        local a="${BASH_REMATCH[1]}" b="${BASH_REMATCH[2]}" c="${BASH_REMATCH[3]}" d="${BASH_REMATCH[4]}" prefix="${BASH_REMATCH[5]}"
        if (( a <= 255 && b <= 255 && c <= 255 && d <= 255 && prefix <= 32 )); then
            local ip_int=$(( (a << 24) | (b << 16) | (c << 8) | d ))
            local mask=0
            if (( prefix > 0 )); then
                mask=$(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
            fi
            local net=$(( ip_int & mask ))
            printf '%d.%d.%d.%d/%d\n' \
                $(( (net >> 24) & 255 )) \
                $(( (net >> 16) & 255 )) \
                $(( (net >> 8) & 255 )) \
                $(( net & 255 )) \
                "$prefix"
            return 0
        fi
    fi
    printf '%s\n' "$cidr"
}

# D6 / CTL-10: Strict private-only VPN_LAN_ALLOW_CIDRS parser (no globbing; rejects /0, public, metadata overlaps)
_parse_validated_lan_cidrs() {
    local family="$1" # v4 | v6
    if [[ -z "$LAN_ALLOW_CIDRS_RAW" ]]; then
        if [[ "$family" == "v4" ]]; then
            printf '%s\n' "10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16"
        else
            printf '%s\n' "fe80::/10"
        fi
        return 0
    fi

    # Split safely without pathname expansion (globbing)
    local old_noglob=0
    [[ -o noglob ]] && old_noglob=1
    set -f
    local raw_items=()
    IFS=',' read -r -a raw_items <<< "$LAN_ALLOW_CIDRS_RAW"
    (( old_noglob == 0 )) && set +f

    python3 -E -s -S -c '
import ipaddress, sys
family = sys.argv[1]
items = sys.argv[2:]
allowed_v4 = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
]
allowed_v6 = [
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
]
meta_v4 = [
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("169.254.170.2/32"),
    ipaddress.ip_network("169.254.169.250/32"),
    ipaddress.ip_network("169.254.169.253/32"),
    ipaddress.ip_network("100.100.100.200/32"),
]
meta_v6 = [
    ipaddress.ip_network("fd00:ec2::254/128"),
]
seen = set()
for raw in items:
    tok = raw.strip()
    if not tok:
        continue
    try:
        net = ipaddress.ip_network(tok, strict=False)
    except ValueError:
        sys.stderr.write(f"[vpn-ctl] WARNING: Rejecting invalid VPN_LAN_ALLOW_CIDRS entry {tok!r}\n")
        continue
    if family == "v4":
        if net.version != 4:
            continue
        if net.prefixlen == 0 or not any(net.subnet_of(p) for p in allowed_v4):
            sys.stderr.write(f"[vpn-ctl] WARNING: Rejecting non-private/broad VPN_LAN_ALLOW_CIDRS entry {tok!r}\n")
            continue
        if any(net.overlaps(m) for m in meta_v4):
            sys.stderr.write(f"[vpn-ctl] WARNING: Rejecting metadata-overlapping VPN_LAN_ALLOW_CIDRS entry {tok!r}\n")
            continue
    else:
        if net.version != 6:
            continue
        if net.prefixlen == 0 or not any(net.subnet_of(p) for p in allowed_v6):
            sys.stderr.write(f"[vpn-ctl] WARNING: Rejecting non-private/broad VPN_LAN_ALLOW_CIDRS entry {tok!r}\n")
            continue
        if any(net.overlaps(m) for m in meta_v6):
            sys.stderr.write(f"[vpn-ctl] WARNING: Rejecting metadata-overlapping VPN_LAN_ALLOW_CIDRS entry {tok!r}\n")
            continue
    s = str(net)
    if s not in seen:
        seen.add(s)
        print(s)
' "$family" "${raw_items[@]}"
}

_is_public_ipv4() {
    local candidate="${1:-}"
    _is_valid_ipv4 "$candidate" || return 1
    python3 -E -s -S -c '
import ipaddress, sys
ip = ipaddress.IPv4Address(sys.argv[1])
cgnat = ipaddress.ip_network("100.64.0.0/10")
if (
    ip.is_private or ip.is_loopback or ip.is_link_local
    or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    or ip in cgnat
):
    sys.exit(1)
' "$candidate" 2>/dev/null
}

_is_valid_rfc1123_hostname() {
    local h="${1:-}"
    [[ -n "$h" && ${#h} -le 253 ]] || return 1
    [[ "$h" != .* && "$h" != *. && "$h" != *..* ]] || return 1
    case "$h" in
        localhost|*.localhost|localhost.localdomain|*.localdomain|ip6-localhost|ip6-loopback)
            return 1
            ;;
    esac
    local old_noglob=0
    [[ -o noglob ]] && old_noglob=1
    set -f
    local labels=()
    IFS='.' read -r -a labels <<< "$h"
    (( old_noglob == 0 )) && set +f
    [[ ${#labels[@]} -ge 1 ]] || return 1
    local label
    for label in "${labels[@]}"; do
        [[ -n "$label" && ${#label} -le 63 ]] || return 1
        [[ "$label" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || return 1
    done
    return 0
}

_on_killswitch_err() {
    local last_rc=$?
    local lineno="${1:-?}"
    local rc="${2:-$last_rc}"
    [[ "$rc" -eq 0 ]] && rc=1
    echo "[vpn-ctl] CRITICAL: Kill-switch rule application failed (rc=${rc}, line=${lineno})." >&2
    write_file_atomic "${RUN_VPN_DIR}/state" "KILLSWITCH_ERROR" || true
    write_status_snapshot "" "KILLSWITCH_ERROR" "" "false" || true
    notify_desktop_user \
        "host-vpn: Kill-Switch Error" \
        "Firewall update failed (rc=${rc}); inspect 'sudo vpn-ctl diag'." \
        "critical" 15000 || true
}

_nft_join_set() {
    if [[ $# -eq 1 ]]; then
        printf '%s' "$1"
        return 0
    fi
    local out="{"
    local first=1 elem
    for elem in "$@"; do
        if [[ "$first" -eq 1 ]]; then
            out+=" ${elem}"
            first=0
        else
            out+=", ${elem}"
        fi
    done
    out+=" }"
    printf '%s' "$out"
}

_nft_preserve_bootstrap_rules() {
    [[ -n "$NFT_BIN" ]] || return 0
    "$NFT_BIN" list chain inet "$NFT_TABLE" bootstrap 2>/dev/null | awk '
        /meta skuid 0 ip daddr [0-9.]+ tcp dport (443|80) accept/ {
            gsub(/^[[:space:]]+/, "")
            print "        " $0
        }
    ' || true
}

_build_strict_nft_rules() {
    local flush_bs="$1"
    local flush_cp="$2"
    local has_tailscale="$3"
    local br_v4_ifaces=() br_v4_cidrs=() br_v6_ifaces=() lan_v4_cidrs=() lan_v6_cidrs=()
    local iface cidr i

    while read -r iface cidr; do
        [[ -n "$iface" && -n "$cidr" ]] || continue
        _is_valid_iface "$iface" || continue
        if [[ "$cidr" == *:* ]]; then
            br_v6_ifaces+=("$iface")
        else
            br_v4_ifaces+=("$iface")
            br_v4_cidrs+=("$(_normalize_ipv4_cidr "$cidr")")
        fi
    done < <(detect_docker_bridges)

    if [[ "$ALLOW_LAN_BOOL" -eq 1 ]]; then
        while read -r cidr; do
            [[ -n "$cidr" ]] && lan_v4_cidrs+=("$cidr")
        done < <(_parse_validated_lan_cidrs v4)
        while read -r cidr; do
            [[ -n "$cidr" ]] && lan_v6_cidrs+=("$cidr")
        done < <(_parse_validated_lan_cidrs v6)
    fi

    printf 'add table inet %s\n' "$NFT_TABLE"
    printf 'flush table inet %s\n' "$NFT_TABLE"
    printf 'table inet %s {\n' "$NFT_TABLE"

    printf '    chain bootstrap {\n'
    if [[ "$flush_bs" -eq 0 ]]; then
        _nft_preserve_bootstrap_rules
    fi
    printf '    }\n\n'

    printf '    chain captive_portal {\n'
    if [[ "$flush_cp" -eq 0 ]]; then
        printf '        udp dport 53 accept\n'
        printf '        tcp dport { 53, 80, 443 } accept\n'
    fi
    printf '    }\n\n'

    cat <<EOF
    chain output {
        type filter hook output priority filter - 10; policy accept;
        ip daddr { 169.254.169.254, 169.254.170.2, 169.254.169.250, 169.254.169.253, 100.100.100.200 } reject with icmpx admin-prohibited
        ip6 daddr fd00:ec2::254 reject with icmpx admin-prohibited
        meta nfproto ipv4 oifname "${TUN_IFACE}" accept
EOF
    if [[ "$IPV6_MODE" == "tunnel" ]]; then
        printf '        meta nfproto ipv6 oifname "%s" accept\n' "$TUN_IFACE"
    fi
    printf '        meta nfproto ipv4 meta mark %s accept\n' "$FWMARK"
    if [[ "$IPV6_MODE" == "tunnel" ]]; then
        printf '        meta nfproto ipv6 meta mark %s accept\n' "$FWMARK"
    fi
    printf '        oifname "lo" accept\n'
    printf '        udp sport 68 udp dport 67 accept\n'
    if [[ "$IPV6_MODE" == "tunnel" ]]; then
        printf '        icmpv6 type { 133, 134, 135, 136 } accept\n'
        printf '        udp sport 546 udp dport 547 accept\n'
    fi
    printf '        jump bootstrap\n'
    printf '        jump captive_portal\n'
    printf '        udp dport { 53, 853 } reject with icmpx admin-prohibited\n'
    printf '        tcp dport { 53, 853 } reject with tcp reset\n'
    if [[ "$ALLOW_LAN_BOOL" -eq 1 ]]; then
        if [[ ${#lan_v4_cidrs[@]} -gt 0 ]]; then
            printf '        ip daddr %s accept\n' "$(_nft_join_set "${lan_v4_cidrs[@]}")"
        fi
        if [[ ${#lan_v6_cidrs[@]} -gt 0 ]]; then
            printf '        ip6 daddr %s accept\n' "$(_nft_join_set "${lan_v6_cidrs[@]}")"
        fi
    fi
    if [[ "$has_tailscale" -eq 1 ]]; then
        printf '        oifname "tailscale*" ip daddr 100.64.0.0/10 accept\n'
        printf '        oifname "tailscale*" ip6 daddr fd7a:115c:a1e0::/48 accept\n'
    fi
    printf '        meta l4proto tcp reject with tcp reset\n'
    printf '        reject with icmpx admin-prohibited\n'
    printf '    }\n\n'

    cat <<EOF
    chain forward {
        type filter hook forward priority filter - 10; policy accept;
        ip daddr { 169.254.169.254, 169.254.170.2, 169.254.169.250, 169.254.169.253, 100.100.100.200 } reject with icmpx admin-prohibited
        ip6 daddr fd00:ec2::254 reject with icmpx admin-prohibited
EOF
    if [[ "${DOCKER_MODE,,}" != "off" ]]; then
        for ((i = 0; i < ${#br_v4_ifaces[@]}; i++)); do
            printf '        meta nfproto ipv4 iifname "%s" oifname "%s" accept\n' "${br_v4_ifaces[$i]}" "$TUN_IFACE"
            printf '        meta nfproto ipv4 iifname "%s" oifname "%s" ct state established,related accept\n' "$TUN_IFACE" "${br_v4_ifaces[$i]}"
        done
        if [[ ${#br_v4_ifaces[@]} -eq 0 && "${DOCKER_MODE,,}" == "tunnel" ]]; then
            for iface in docker0 "br-*" "podman*" "cni*" "virbr*" "lxdbr*" "incusbr*" "lxcbr*" "vboxnet*" "vmnet*" "mpqemubr*"; do
                printf '        meta nfproto ipv4 iifname "%s" oifname "%s" accept\n' "$iface" "$TUN_IFACE"
                printf '        meta nfproto ipv4 iifname "%s" oifname "%s" ct state established,related accept\n' "$TUN_IFACE" "$iface"
            done
        fi
        if [[ "$IPV6_MODE" == "tunnel" ]]; then
            for iface in "${br_v6_ifaces[@]}"; do
                printf '        meta nfproto ipv6 iifname "%s" oifname "%s" accept\n' "$iface" "$TUN_IFACE"
                printf '        meta nfproto ipv6 iifname "%s" oifname "%s" ct state established,related accept\n' "$TUN_IFACE" "$iface"
            done
        fi
    fi
    printf '        meta l4proto tcp reject with tcp reset\n'
    printf '        reject with icmpx admin-prohibited\n'
    printf '    }\n\n'

    cat <<EOF
    chain dns_nat {
        type nat hook output priority dstnat - 10; policy accept;
        meta mark ${FWMARK} return
        oifname "${TUN_IFACE}" return
        ip daddr 127.0.0.1 return
EOF
    if [[ "$flush_cp" -eq 0 ]]; then
        printf '        meta nfproto ipv4 udp dport 53 return\n'
        printf '        meta nfproto ipv4 tcp dport 53 return\n'
    fi
    cat <<EOF
        meta nfproto ipv4 udp dport 53 counter redirect to :${DNS_LISTEN_PORT}
        meta nfproto ipv4 tcp dport 53 counter redirect to :${DNS_LISTEN_PORT}
    }

    chain postrouting {
        type nat hook postrouting priority srcnat - 10; policy accept;
EOF
    if [[ "${DOCKER_MODE,,}" != "off" ]]; then
        for ((i = 0; i < ${#br_v4_cidrs[@]}; i++)); do
            printf '        ip saddr %s oifname "%s" masquerade\n' "${br_v4_cidrs[$i]}" "$TUN_IFACE"
        done
        if [[ ${#br_v4_ifaces[@]} -eq 0 && "${DOCKER_MODE,,}" == "tunnel" ]]; then
            printf '        ip saddr 172.16.0.0/12 oifname "%s" masquerade\n' "$TUN_IFACE"
        fi
    fi
    cat <<EOF
    }

    chain mss_clamp {
        type filter hook forward priority mangle - 10; policy accept;
        oifname "${TUN_IFACE}" tcp flags syn tcp option maxseg size set rt mtu
    }
}
EOF
}

_build_strict_v4_rules() {
    local flush_bs="$1"
    local has_tailscale="$2"
    local flush_cp="${3:-1}"
    local br_v4_ifaces=() br_v4_cidrs=() lan_v4_cidrs=()
    local iface cidr meta

    while read -r iface cidr; do
        [[ -n "$iface" && -n "$cidr" ]] || continue
        [[ "$cidr" == *:* ]] && continue
        br_v4_ifaces+=("$iface")
        br_v4_cidrs+=("$(_normalize_ipv4_cidr "$cidr")")
    done < <(detect_docker_bridges)

    if [[ "$ALLOW_LAN_BOOL" -eq 1 ]]; then
        while read -r cidr; do
            [[ -n "$cidr" ]] && lan_v4_cidrs+=("$cidr")
        done < <(_parse_validated_lan_cidrs v4)
    fi

    cat <<EOF
*filter
:${OUT_CHAIN} - [0:0]
:${BS_CHAIN} - [0:0]
:${CP_CHAIN} - [0:0]
:${FWD_CHAIN} - [0:0]
-F ${OUT_CHAIN}
EOF
    if [[ "$flush_bs" -eq 1 ]]; then
        printf -- '-F %s\n' "$BS_CHAIN"
    fi
    if [[ "$flush_cp" -eq 1 ]]; then
        printf -- '-F %s\n' "$CP_CHAIN"
    else
        printf -- '-F %s\n' "$CP_CHAIN"
        printf -- '-A %s -p udp --dport 53 -j ACCEPT\n' "$CP_CHAIN"
        printf -- '-A %s -p tcp --dport 53 -j ACCEPT\n' "$CP_CHAIN"
        printf -- '-A %s -p tcp --dport 80 -j ACCEPT\n' "$CP_CHAIN"
        printf -- '-A %s -p tcp --dport 443 -j ACCEPT\n' "$CP_CHAIN"
    fi

    # 1. ALL IPv4 metadata REJECT rules strictly ABOVE fwmark 0xff, BS, CP, LAN, and Tailscale
    for meta in "${METADATA_V4_CIDRS[@]}"; do
        printf -- '-A %s -d %s -j REJECT --reject-with icmp-admin-prohibited\n' "$OUT_CHAIN" "$meta"
    done

    # 2. Tunnel egress & sing-box/updater marked packets (fwmark 0xff)
    printf -- '-A %s -o %s -j ACCEPT\n' "$OUT_CHAIN" "$TUN_IFACE"
    printf -- '-A %s -m mark --mark %s -j ACCEPT\n' "$OUT_CHAIN" "$FWMARK"

    # 3. Loopback (Clash API, status dashboard, mixed proxy, dns-in :1053, systemd-resolved stub)
    printf -- '-A %s -o lo -j ACCEPT\n' "$OUT_CHAIN"

    # 4. DHCP client renewal
    printf -- '-A %s -p udp --sport 68 --dport 67 -j ACCEPT\n' "$OUT_CHAIN"

    # 5. Temporary cold-start bootstrap & captive-portal chains (precede :53/:853 REJECT; flushed unless live lock)
    printf -- '-A %s -j %s\n' "$OUT_CHAIN" "$BS_CHAIN"
    printf -- '-A %s -j %s\n' "$OUT_CHAIN" "$CP_CHAIN"

    # 6. Block direct ISP/LAN cleartext DNS (:53) and DoT (:853) BEFORE LAN allow rules
    printf -- '-A %s -p udp --dport 53 -j REJECT --reject-with icmp-admin-prohibited\n' "$OUT_CHAIN"
    printf -- '-A %s -p tcp --dport 53 -j REJECT --reject-with icmp-admin-prohibited\n' "$OUT_CHAIN"
    printf -- '-A %s -p tcp --dport 853 -j REJECT --reject-with icmp-admin-prohibited\n' "$OUT_CHAIN"
    printf -- '-A %s -p udp --dport 853 -j REJECT --reject-with icmp-admin-prohibited\n' "$OUT_CHAIN"

    # 7. Validated private LAN/SSH access when VPN_ALLOW_LAN is truthy
    if [[ "$ALLOW_LAN_BOOL" -eq 1 ]]; then
        for cidr in "${lan_v4_cidrs[@]}"; do
            printf -- '-A %s -d %s -j ACCEPT\n' "$OUT_CHAIN" "$cidr"
        done
    fi

    # 8. Tailscale CGNAT coexistence ONLY when tailscale* is UP and scoped to -o tailscale+
    if [[ "$has_tailscale" -eq 1 ]]; then
        printf -- '-A %s -o tailscale+ -d 100.64.0.0/10 -j ACCEPT\n' "$OUT_CHAIN"
    fi

    # 9. Fail-closed catch-all
    printf -- '-A %s -j REJECT --reject-with icmp-admin-prohibited\n' "$OUT_CHAIN"

    # --- DEVINFRA_FWD (ALWAYS fail-closed, even with 0 bridges at boot) ---
    printf -- '-F %s\n' "$FWD_CHAIN"
    for meta in "${METADATA_V4_CIDRS[@]}"; do
        printf -- '-A %s -d %s -j REJECT --reject-with icmp-admin-prohibited\n' "$FWD_CHAIN" "$meta"
    done
    local i
    if [[ "${DOCKER_MODE,,}" != "off" ]]; then
        for ((i = 0; i < ${#br_v4_ifaces[@]}; i++)); do
            printf -- '-A %s -i %s -o %s -j ACCEPT\n' "$FWD_CHAIN" "${br_v4_ifaces[$i]}" "$TUN_IFACE"
            printf -- '-A %s -i %s -o %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n' "$FWD_CHAIN" "$TUN_IFACE" "${br_v4_ifaces[$i]}"
        done
        if [[ ${#br_v4_ifaces[@]} -eq 0 && "${DOCKER_MODE,,}" == "tunnel" ]]; then
            for iface in docker0 "br-+" "podman+" "cni+" "virbr+" "lxdbr+" "incusbr+" "lxcbr+" "vboxnet+" "vmnet+" "mpqemubr+"; do
                printf -- '-A %s -i %s -o %s -j ACCEPT\n' "$FWD_CHAIN" "$iface" "$TUN_IFACE"
                printf -- '-A %s -i %s -o %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n' "$FWD_CHAIN" "$TUN_IFACE" "$iface"
            done
        fi
    fi
    printf -- '-A %s -j REJECT --reject-with icmp-admin-prohibited\n' "$FWD_CHAIN"
    printf 'COMMIT\n'

    # --- nat table: DNS redirect & bridge masquerade ---
    cat <<EOF
*nat
:${DNS_NAT_CHAIN} - [0:0]
:${MASQ_CHAIN} - [0:0]
-F ${DNS_NAT_CHAIN}
-A ${DNS_NAT_CHAIN} -m mark --mark ${FWMARK} -j RETURN
-A ${DNS_NAT_CHAIN} -o ${TUN_IFACE} -j RETURN
-A ${DNS_NAT_CHAIN} -d 127.0.0.1 -j RETURN
EOF
    if [[ "$flush_cp" -eq 0 ]]; then
        printf -- '-A %s -p udp --dport 53 -j RETURN\n' "$DNS_NAT_CHAIN"
        printf -- '-A %s -p tcp --dport 53 -j RETURN\n' "$DNS_NAT_CHAIN"
    fi
    cat <<EOF
-A ${DNS_NAT_CHAIN} -p udp --dport 53 -j REDIRECT --to-ports ${DNS_LISTEN_PORT}
-A ${DNS_NAT_CHAIN} -p tcp --dport 53 -j REDIRECT --to-ports ${DNS_LISTEN_PORT}
-F ${MASQ_CHAIN}
EOF
    if [[ "${DOCKER_MODE,,}" != "off" ]]; then
        for ((i = 0; i < ${#br_v4_cidrs[@]}; i++)); do
            printf -- '-A %s -s %s -o %s -j MASQUERADE\n' "$MASQ_CHAIN" "${br_v4_cidrs[$i]}" "$TUN_IFACE"
        done
        if [[ ${#br_v4_ifaces[@]} -eq 0 && "${DOCKER_MODE,,}" == "tunnel" ]]; then
            printf -- '-A %s -s 172.16.0.0/12 -o %s -j MASQUERADE\n' "$MASQ_CHAIN" "$TUN_IFACE"
        fi
    fi
    printf 'COMMIT\n'

    # --- mangle table: TCP MSS clamp on TUN ---
    cat <<EOF
*mangle
:${MSS_CHAIN} - [0:0]
-F ${MSS_CHAIN}
-A ${MSS_CHAIN} -o ${TUN_IFACE} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
COMMIT
EOF
}

_build_strict_v6_rules() {
    local has_tailscale="$1"
    local br_v6_ifaces=() lan_v6_cidrs=()
    local iface cidr meta

    while read -r iface cidr; do
        [[ -n "$iface" && -n "$cidr" ]] || continue
        [[ "$cidr" == *:* ]] || continue
        br_v6_ifaces+=("$iface")
    done < <(detect_docker_bridges)

    if [[ "$ALLOW_LAN_BOOL" -eq 1 ]]; then
        while read -r cidr; do
            [[ -n "$cidr" ]] && lan_v6_cidrs+=("$cidr")
        done < <(_parse_validated_lan_cidrs v6)
    fi

    cat <<EOF
*filter
:${OUT6_CHAIN} - [0:0]
:${FWD6_CHAIN} - [0:0]
-F ${OUT6_CHAIN}
EOF
    # 1. IPv6 metadata REJECT strictly FIRST
    for meta in "${METADATA_V6_CIDRS[@]}"; do
        printf -- '-A %s -d %s -j REJECT --reject-with icmp6-adm-prohibited\n' "$OUT6_CHAIN" "$meta"
    done

    if [[ "$IPV6_MODE" == "tunnel" ]]; then
        printf -- '-A %s -o %s -j ACCEPT\n' "$OUT6_CHAIN" "$TUN_IFACE"
        printf -- '-A %s -m mark --mark %s -j ACCEPT\n' "$OUT6_CHAIN" "$FWMARK"
    fi

    printf -- '-A %s -o lo -j ACCEPT\n' "$OUT6_CHAIN"

    # Reject direct IPv6 DNS / DoT before any LAN rules
    printf -- '-A %s -p udp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited\n' "$OUT6_CHAIN"
    printf -- '-A %s -p tcp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited\n' "$OUT6_CHAIN"
    printf -- '-A %s -p tcp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited\n' "$OUT6_CHAIN"
    printf -- '-A %s -p udp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited\n' "$OUT6_CHAIN"

    if [[ "$IPV6_MODE" == "tunnel" ]]; then
        printf -- '-A %s -p ipv6-icmp --icmpv6-type 133 -j ACCEPT\n' "$OUT6_CHAIN"
        printf -- '-A %s -p ipv6-icmp --icmpv6-type 134 -j ACCEPT\n' "$OUT6_CHAIN"
        printf -- '-A %s -p ipv6-icmp --icmpv6-type 135 -j ACCEPT\n' "$OUT6_CHAIN"
        printf -- '-A %s -p ipv6-icmp --icmpv6-type 136 -j ACCEPT\n' "$OUT6_CHAIN"
        printf -- '-A %s -p udp --sport 546 --dport 547 -j ACCEPT\n' "$OUT6_CHAIN"
    fi

    if [[ "$ALLOW_LAN_BOOL" -eq 1 ]]; then
        for cidr in "${lan_v6_cidrs[@]}"; do
            printf -- '-A %s -d %s -j ACCEPT\n' "$OUT6_CHAIN" "$cidr"
        done
    fi

    if [[ "$has_tailscale" -eq 1 ]]; then
        printf -- '-A %s -o tailscale+ -d fd7a:115c:a1e0::/48 -j ACCEPT\n' "$OUT6_CHAIN"
    fi

    # Fail-fast reject (D2: tcp-reset + icmp6-adm-prohibited)
    printf -- '-A %s -p tcp -j REJECT --reject-with tcp-reset\n' "$OUT6_CHAIN"
    printf -- '-A %s -j REJECT --reject-with icmp6-adm-prohibited\n' "$OUT6_CHAIN"

    # --- DEVINFRA_FWD6 (ALWAYS fail-closed from boot) ---
    printf -- '-F %s\n' "$FWD6_CHAIN"
    for meta in "${METADATA_V6_CIDRS[@]}"; do
        printf -- '-A %s -d %s -j REJECT --reject-with icmp6-adm-prohibited\n' "$FWD6_CHAIN" "$meta"
    done
    if [[ "$IPV6_MODE" == "tunnel" && "${DOCKER_MODE,,}" != "off" ]]; then
        for iface in "${br_v6_ifaces[@]}"; do
            printf -- '-A %s -i %s -o %s -j ACCEPT\n' "$FWD6_CHAIN" "$iface" "$TUN_IFACE"
            printf -- '-A %s -i %s -o %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n' "$FWD6_CHAIN" "$TUN_IFACE" "$iface"
        done
    fi
    printf -- '-A %s -p tcp -j REJECT --reject-with tcp-reset\n' "$FWD6_CHAIN"
    printf -- '-A %s -j REJECT --reject-with icmp6-adm-prohibited\n' "$FWD6_CHAIN"
    printf 'COMMIT\n'

    if [[ "$IPV6_MODE" == "tunnel" ]]; then
        cat <<EOF
*mangle
:${MSS6_CHAIN} - [0:0]
-F ${MSS6_CHAIN}
-A ${MSS6_CHAIN} -o ${TUN_IFACE} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
COMMIT
EOF
    fi
}

_apply_v4_rules_fallback() {
    local flush_bs="$1"
    local has_tailscale="$2"
    local flush_cp="${3:-1}"
    local br_v4_ifaces=() br_v4_cidrs=() lan_v4_cidrs=()
    local iface cidr meta i

    while read -r iface cidr; do
        [[ -n "$iface" && -n "$cidr" ]] || continue
        [[ "$cidr" == *:* ]] && continue
        br_v4_ifaces+=("$iface")
        br_v4_cidrs+=("$(_normalize_ipv4_cidr "$cidr")")
    done < <(detect_docker_bridges)

    if [[ "$ALLOW_LAN_BOOL" -eq 1 ]]; then
        while read -r cidr; do
            [[ -n "$cidr" ]] && lan_v4_cidrs+=("$cidr")
        done < <(_parse_validated_lan_cidrs v4)
    fi

    "$IPT4" -w 5 -t filter -N "$BS_CHAIN" 2>/dev/null || true
    [[ "$flush_bs" -eq 1 ]] && "$IPT4" -w 5 -t filter -F "$BS_CHAIN"
    "$IPT4" -w 5 -t filter -N "$CP_CHAIN" 2>/dev/null || true
    "$IPT4" -w 5 -t filter -F "$CP_CHAIN"
    if [[ "$flush_cp" -eq 0 ]]; then
        "$IPT4" -w 5 -t filter -A "$CP_CHAIN" -p udp --dport 53 -j ACCEPT
        "$IPT4" -w 5 -t filter -A "$CP_CHAIN" -p tcp --dport 53 -j ACCEPT
        "$IPT4" -w 5 -t filter -A "$CP_CHAIN" -p tcp --dport 80 -j ACCEPT
        "$IPT4" -w 5 -t filter -A "$CP_CHAIN" -p tcp --dport 443 -j ACCEPT
    fi
    "$IPT4" -w 5 -t filter -N "$OUT_CHAIN" 2>/dev/null || true
    "$IPT4" -w 5 -t filter -F "$OUT_CHAIN"

    for meta in "${METADATA_V4_CIDRS[@]}"; do
        "$IPT4" -w 5 -t filter -A "$OUT_CHAIN" -d "$meta" -j REJECT --reject-with icmp-admin-prohibited
    done
    "$IPT4" -w 5 -t filter -A "$OUT_CHAIN" -o "$TUN_IFACE" -j ACCEPT
    "$IPT4" -w 5 -t filter -A "$OUT_CHAIN" -m mark --mark "$FWMARK" -j ACCEPT
    "$IPT4" -w 5 -t filter -A "$OUT_CHAIN" -o lo -j ACCEPT
    "$IPT4" -w 5 -t filter -A "$OUT_CHAIN" -p udp --sport 68 --dport 67 -j ACCEPT
    "$IPT4" -w 5 -t filter -A "$OUT_CHAIN" -j "$BS_CHAIN"
    "$IPT4" -w 5 -t filter -A "$OUT_CHAIN" -j "$CP_CHAIN"
    "$IPT4" -w 5 -t filter -A "$OUT_CHAIN" -p udp --dport 53 -j REJECT --reject-with icmp-admin-prohibited
    "$IPT4" -w 5 -t filter -A "$OUT_CHAIN" -p tcp --dport 53 -j REJECT --reject-with icmp-admin-prohibited
    "$IPT4" -w 5 -t filter -A "$OUT_CHAIN" -p tcp --dport 853 -j REJECT --reject-with icmp-admin-prohibited
    "$IPT4" -w 5 -t filter -A "$OUT_CHAIN" -p udp --dport 853 -j REJECT --reject-with icmp-admin-prohibited
    if [[ "$ALLOW_LAN_BOOL" -eq 1 ]]; then
        for cidr in "${lan_v4_cidrs[@]}"; do
            "$IPT4" -w 5 -t filter -A "$OUT_CHAIN" -d "$cidr" -j ACCEPT
        done
    fi
    if [[ "$has_tailscale" -eq 1 ]]; then
        "$IPT4" -w 5 -t filter -A "$OUT_CHAIN" -o tailscale+ -d 100.64.0.0/10 -j ACCEPT
    fi
    "$IPT4" -w 5 -t filter -A "$OUT_CHAIN" -j REJECT --reject-with icmp-admin-prohibited

    # FWD (ALWAYS fail-closed from boot)
    "$IPT4" -w 5 -t filter -N "$FWD_CHAIN" 2>/dev/null || true
    "$IPT4" -w 5 -t filter -F "$FWD_CHAIN"
    for meta in "${METADATA_V4_CIDRS[@]}"; do
        "$IPT4" -w 5 -t filter -A "$FWD_CHAIN" -d "$meta" -j REJECT --reject-with icmp-admin-prohibited
    done
    if [[ "${DOCKER_MODE,,}" != "off" ]]; then
        for ((i = 0; i < ${#br_v4_ifaces[@]}; i++)); do
            "$IPT4" -w 5 -t filter -A "$FWD_CHAIN" -i "${br_v4_ifaces[$i]}" -o "$TUN_IFACE" -j ACCEPT
            "$IPT4" -w 5 -t filter -A "$FWD_CHAIN" -i "$TUN_IFACE" -o "${br_v4_ifaces[$i]}" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        done
        if [[ ${#br_v4_ifaces[@]} -eq 0 && "${DOCKER_MODE,,}" == "tunnel" ]]; then
            for iface in docker0 "br-+" "podman+" "cni+" "virbr+" "lxdbr+" "incusbr+" "lxcbr+" "vboxnet+" "vmnet+" "mpqemubr+"; do
                "$IPT4" -w 5 -t filter -A "$FWD_CHAIN" -i "$iface" -o "$TUN_IFACE" -j ACCEPT
                "$IPT4" -w 5 -t filter -A "$FWD_CHAIN" -i "$TUN_IFACE" -o "$iface" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
            done
        fi
    fi
    "$IPT4" -w 5 -t filter -A "$FWD_CHAIN" -j REJECT --reject-with icmp-admin-prohibited

    # NAT DNS & MASQ
    "$IPT4" -w 5 -t nat -N "$DNS_NAT_CHAIN" 2>/dev/null || true
    "$IPT4" -w 5 -t nat -F "$DNS_NAT_CHAIN"
    "$IPT4" -w 5 -t nat -A "$DNS_NAT_CHAIN" -m mark --mark "$FWMARK" -j RETURN
    "$IPT4" -w 5 -t nat -A "$DNS_NAT_CHAIN" -o "$TUN_IFACE" -j RETURN
    "$IPT4" -w 5 -t nat -A "$DNS_NAT_CHAIN" -d 127.0.0.1 -j RETURN
    if [[ "$flush_cp" -eq 0 ]]; then
        "$IPT4" -w 5 -t nat -A "$DNS_NAT_CHAIN" -p udp --dport 53 -j RETURN
        "$IPT4" -w 5 -t nat -A "$DNS_NAT_CHAIN" -p tcp --dport 53 -j RETURN
    fi
    "$IPT4" -w 5 -t nat -A "$DNS_NAT_CHAIN" -p udp --dport 53 -j REDIRECT --to-ports "$DNS_LISTEN_PORT"
    "$IPT4" -w 5 -t nat -A "$DNS_NAT_CHAIN" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_LISTEN_PORT"

    "$IPT4" -w 5 -t nat -N "$MASQ_CHAIN" 2>/dev/null || true
    "$IPT4" -w 5 -t nat -F "$MASQ_CHAIN"
    if [[ "${DOCKER_MODE,,}" != "off" ]]; then
        for ((i = 0; i < ${#br_v4_cidrs[@]}; i++)); do
            "$IPT4" -w 5 -t nat -A "$MASQ_CHAIN" -s "${br_v4_cidrs[$i]}" -o "$TUN_IFACE" -j MASQUERADE
        done
        if [[ ${#br_v4_ifaces[@]} -eq 0 && "${DOCKER_MODE,,}" == "tunnel" ]]; then
            "$IPT4" -w 5 -t nat -A "$MASQ_CHAIN" -s 172.16.0.0/12 -o "$TUN_IFACE" -j MASQUERADE
        fi
    fi

    # Mangle MSS clamp
    "$IPT4" -w 5 -t mangle -N "$MSS_CHAIN" 2>/dev/null || true
    "$IPT4" -w 5 -t mangle -F "$MSS_CHAIN"
    "$IPT4" -w 5 -t mangle -A "$MSS_CHAIN" -o "$TUN_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
}

_apply_v6_rules_fallback() {
    local has_tailscale="$1"
    local br_v6_ifaces=() lan_v6_cidrs=()
    local iface cidr meta

    while read -r iface cidr; do
        [[ -n "$iface" && -n "$cidr" ]] || continue
        [[ "$cidr" == *:* ]] || continue
        br_v6_ifaces+=("$iface")
    done < <(detect_docker_bridges)

    if [[ "$ALLOW_LAN_BOOL" -eq 1 ]]; then
        while read -r cidr; do
            [[ -n "$cidr" ]] && lan_v6_cidrs+=("$cidr")
        done < <(_parse_validated_lan_cidrs v6)
    fi

    "$IPT6" -w 5 -t filter -N "$OUT6_CHAIN" 2>/dev/null || true
    "$IPT6" -w 5 -t filter -F "$OUT6_CHAIN"
    for meta in "${METADATA_V6_CIDRS[@]}"; do
        "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -d "$meta" -j REJECT --reject-with icmp6-adm-prohibited
    done
    if [[ "$IPV6_MODE" == "tunnel" ]]; then
        "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -o "$TUN_IFACE" -j ACCEPT
        "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -m mark --mark "$FWMARK" -j ACCEPT
    fi
    "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -o lo -j ACCEPT
    "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -p udp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited
    "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -p tcp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited
    "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -p tcp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited
    "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -p udp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited
    if [[ "$IPV6_MODE" == "tunnel" ]]; then
        "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -p ipv6-icmp --icmpv6-type 133 -j ACCEPT
        "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -p ipv6-icmp --icmpv6-type 134 -j ACCEPT
        "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -p ipv6-icmp --icmpv6-type 135 -j ACCEPT
        "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -p ipv6-icmp --icmpv6-type 136 -j ACCEPT
        "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -p udp --sport 546 --dport 547 -j ACCEPT
    fi
    if [[ "$ALLOW_LAN_BOOL" -eq 1 ]]; then
        for cidr in "${lan_v6_cidrs[@]}"; do
            "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -d "$cidr" -j ACCEPT
        done
    fi
    if [[ "$has_tailscale" -eq 1 ]]; then
        "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -o tailscale+ -d fd7a:115c:a1e0::/48 -j ACCEPT
    fi
    "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -p tcp -j REJECT --reject-with tcp-reset
    "$IPT6" -w 5 -t filter -A "$OUT6_CHAIN" -j REJECT --reject-with icmp6-adm-prohibited

    "$IPT6" -w 5 -t filter -N "$FWD6_CHAIN" 2>/dev/null || true
    "$IPT6" -w 5 -t filter -F "$FWD6_CHAIN"
    for meta in "${METADATA_V6_CIDRS[@]}"; do
        "$IPT6" -w 5 -t filter -A "$FWD6_CHAIN" -d "$meta" -j REJECT --reject-with icmp6-adm-prohibited
    done
    if [[ "$IPV6_MODE" == "tunnel" && "${DOCKER_MODE,,}" != "off" ]]; then
        for iface in "${br_v6_ifaces[@]}"; do
            "$IPT6" -w 5 -t filter -A "$FWD6_CHAIN" -i "$iface" -o "$TUN_IFACE" -j ACCEPT
            "$IPT6" -w 5 -t filter -A "$FWD6_CHAIN" -i "$TUN_IFACE" -o "$iface" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        done
    fi
    "$IPT6" -w 5 -t filter -A "$FWD6_CHAIN" -p tcp -j REJECT --reject-with tcp-reset
    "$IPT6" -w 5 -t filter -A "$FWD6_CHAIN" -j REJECT --reject-with icmp6-adm-prohibited

    if [[ "$IPV6_MODE" == "tunnel" ]]; then
        "$IPT6" -w 5 -t mangle -N "$MSS6_CHAIN" 2>/dev/null || true
        "$IPT6" -w 5 -t mangle -F "$MSS6_CHAIN"
        "$IPT6" -w 5 -t mangle -A "$MSS6_CHAIN" -o "$TUN_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    fi
}

apply_strict_rules() {
    ensure_backend_or_fail

    # D2: Fail loudly if IPv6 is active on the host (or tunnel mode requested) and ip6tables is unavailable (iptables mode only)
    if [[ "$FW_MODE" != "nftables" && -z "$IPT6" ]] && { [[ "$IPV6_MODE" == "tunnel" ]] || [[ -s /proc/net/if_inet6 && "${VPN_ADAPTER_DRY_RUN:-0}" != "1" ]]; }; then
        echo "[vpn-ctl] CRITICAL: ip6tables backend unavailable while IPv6 is enabled/requested (VPN_IPV6_MODE=${IPV6_MODE})." >&2
        write_file_atomic "${RUN_VPN_DIR}/state" "KILLSWITCH_ERROR" || true
        write_status_snapshot "" "KILLSWITCH_ERROR" "" "false" || true
        notify_desktop_user \
            "host-vpn: Kill-Switch Error" \
            "ip6tables unavailable; refusing fail-open IPv6 state." \
            "critical" 15000 || true
        exit 1
    fi

    set -E
    trap '_on_killswitch_err $LINENO' ERR

    ensure_fwmark_routing

    # V3-NEW-03: Flush stale bootstrap / captive_portal unless valid non-expired lock is active
    local flush_bs=1
    if _is_bootstrap_lock_active; then
        flush_bs=0
    elif [[ -e "$BOOTSTRAP_LOCK_FILE" || -L "$BOOTSTRAP_LOCK_FILE" ]]; then
        rm -f -- "$BOOTSTRAP_LOCK_FILE" 2>/dev/null || true
    fi

    local flush_cp=1
    if _is_captive_portal_lock_active; then
        flush_cp=0
    elif [[ -e "$CAPTIVE_PORTAL_LOCK_FILE" || -L "$CAPTIVE_PORTAL_LOCK_FILE" ]]; then
        rm -f -- "$CAPTIVE_PORTAL_LOCK_FILE" 2>/dev/null || true
    fi

    local has_tailscale=0
    if [[ "${COEXIST_VPN,,}" == "safe" ]]; then
        if detect_foreign_vpns | grep -q '^tailscale'; then
            has_tailscale=1
        fi
    fi

    local ks_rc=0
    if [[ "$FW_MODE" == "nftables" ]]; then
        _build_strict_nft_rules "$flush_bs" "$flush_cp" "$has_tailscale" | "$NFT_BIN" -f - || ks_rc=$?
        if [[ "$ks_rc" -ne 0 ]]; then
            trap - ERR
            set +E
            _on_killswitch_err "$LINENO" "$ks_rc"
            exit 1
        fi
    else
        # CTL-05: Prefer atomic iptables-restore / ip6tables-restore --noflush -w 5.
        # Explicit failure checks are mandatory because callers under `with_ctl_lock`
        # invoke functions on the left side of `||`, which disables Bash `set -e`/ERR traps.
        if [[ -n "$IPT4_RESTORE" ]]; then
            _build_strict_v4_rules "$flush_bs" "$has_tailscale" "$flush_cp" | "$IPT4_RESTORE" --noflush -w 5 || ks_rc=$?
        else
            _apply_v4_rules_fallback "$flush_bs" "$has_tailscale" "$flush_cp" || ks_rc=$?
        fi
        if [[ "$ks_rc" -ne 0 ]]; then
            trap - ERR
            set +E
            _on_killswitch_err "$LINENO" "$ks_rc"
            exit 1
        fi

        # Insert-before-delete jumps at pos 1 (zero fail-open window)
        _ensure_jump_pos1 "$IPT4" filter OUTPUT "$OUT_CHAIN" || ks_rc=$?
        [[ "$ks_rc" -eq 0 ]] && { _ensure_jump_pos1 "$IPT4" filter FORWARD "$FWD_CHAIN" || ks_rc=$?; }
        [[ "$ks_rc" -eq 0 ]] && { _ensure_jump_pos1 "$IPT4" nat OUTPUT "$DNS_NAT_CHAIN" || ks_rc=$?; }
        [[ "$ks_rc" -eq 0 ]] && { _ensure_jump_pos1 "$IPT4" mangle FORWARD "$MSS_CHAIN" || ks_rc=$?; }
        if [[ "$ks_rc" -eq 0 && "${DOCKER_MODE,,}" != "off" ]]; then
            _ensure_jump_pos1 "$IPT4" nat POSTROUTING "$MASQ_CHAIN" || ks_rc=$?
        fi
        if [[ "$ks_rc" -ne 0 ]]; then
            trap - ERR
            set +E
            _on_killswitch_err "$LINENO" "$ks_rc"
            exit 1
        fi

        # IPv6 fail-closed mirror (atomic restore when available)
        if [[ -n "$IPT6" ]]; then
            if [[ -n "$IPT6_RESTORE" ]]; then
                _build_strict_v6_rules "$has_tailscale" | "$IPT6_RESTORE" --noflush -w 5 || ks_rc=$?
            else
                _apply_v6_rules_fallback "$has_tailscale" || ks_rc=$?
            fi
            [[ "$ks_rc" -eq 0 ]] && { _ensure_jump_pos1 "$IPT6" filter OUTPUT "$OUT6_CHAIN" || ks_rc=$?; }
            [[ "$ks_rc" -eq 0 ]] && { _ensure_jump_pos1 "$IPT6" filter FORWARD "$FWD6_CHAIN" || ks_rc=$?; }
            if [[ "$ks_rc" -eq 0 && "$IPV6_MODE" == "tunnel" ]]; then
                _ensure_jump_pos1 "$IPT6" mangle FORWARD "$MSS6_CHAIN" || ks_rc=$?
            fi
            if [[ "$ks_rc" -ne 0 ]]; then
                trap - ERR
                set +E
                _on_killswitch_err "$LINENO" "$ks_rc"
                exit 1
            fi
        fi
    fi

    # Save original rp_filter once, then apply loose rp_filter=2 for bridge/TUN forwarding
    local detected_ifaces=()
    local _if _cidr
    while read -r _if _cidr; do
        [[ -n "$_if" && "$_cidr" != *:* ]] && detected_ifaces+=("$_if")
    done < <(detect_docker_bridges)
    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" && "${DOCKER_MODE,,}" != "off" ]] && command -v sysctl >/dev/null 2>&1; then
        _save_rp_filter_once "${detected_ifaces[@]}"
        sysctl -w net.ipv4.conf.all.rp_filter=2 >/dev/null 2>&1 || true
        sysctl -w net.ipv4.conf.default.rp_filter=2 >/dev/null 2>&1 || true
        sysctl -w "net.ipv4.conf.${TUN_IFACE}.rp_filter=2" >/dev/null 2>&1 || true
        local br_if
        for br_if in "${detected_ifaces[@]}"; do
            [[ "$br_if" == *"+"* ]] && continue
            sysctl -w "net.ipv4.conf.${br_if}.rp_filter=2" >/dev/null 2>&1 || true
        done
    fi

    dns_activate_tun "$TUN_IFACE" "$(detect_primary_doh_ip)" || echo "[vpn-ctl] WARNING: dns_activate_tun returned non-zero for ${TUN_IFACE}." >&2

    trap - ERR
    set +E
}

_flush_conntrack() {
    [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" ]] || return 0
    if command -v conntrack >/dev/null 2>&1; then
        conntrack -F >/dev/null 2>&1 || true
    fi
}

close_clash_connections() {
    local secret_file="${RUN_VPN_DIR}/clash_secret"
    [[ -r "$secret_file" ]] || return 0
    command -v curl >/dev/null 2>&1 || return 0
    local secret
    secret="$(tr -d '[:space:]' < "$secret_file")"
    [[ -n "$secret" ]] || return 0
    printf 'Authorization: Bearer %s\n' "$secret" | curl -fsS --max-time 2 -X DELETE \
        -H @- "${CLASH_API_URL}/connections" >/dev/null 2>&1 || true
}

clear_singbox_cache() {
    rm -f -- "${STATE_DIR}/cache.db" "${STATE_DIR}/cache.db-wal" "${STATE_DIR}/cache.db-shm" 2>/dev/null || true
}

flush_host_dns_cache() {
    is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" && return 0
    if command -v resolvectl >/dev/null 2>&1; then
        resolvectl flush-caches >/dev/null 2>&1 || true
    elif command -v systemd-resolve >/dev/null 2>&1; then
        systemd-resolve --flush-caches >/dev/null 2>&1 || true
    fi
}

wait_for_clash_api() {
    local max_attempts="${1:-30}"
    local secret_file="${RUN_VPN_DIR}/clash_secret"
    local secret=""
    [[ -r "$secret_file" ]] && secret="$(tr -d '[:space:]' < "$secret_file")"
    local i
    for ((i = 0; i < max_attempts; i++)); do
        if [[ -n "$secret" ]] && printf 'Authorization: Bearer %s\n' "$secret" | curl -fsS --connect-timeout 1 --max-time 1 \
            -H @- "${CLASH_API_URL}/proxies" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.15
    done
    return 1
}

probe_live_egress() {
    # Probe Google and Cloudflare generate_204 in parallel (4s worst-case instead of 12s sequential)
    uvpn_ctl probe-egress
}

set_config_default_node() {
    local target="$1"
    local active_cfg="${STATE_DIR}/config.active.json"
    [[ -f "$active_cfg" ]] || return 1
    uvpn_ctl set-default-node "$active_cfg" "$target"
}

_read_prev_node_from_active_cfg() {
    local active_cfg="${STATE_DIR}/config.active.json"
    [[ -r "$active_cfg" ]] || return 1
    command -v python3 >/dev/null 2>&1 || return 1
    python3 -E -s -S -c '
import json, sys
try:
    cfg = json.load(open(sys.argv[1], "r", encoding="utf-8"))
    for ob in (cfg.get("outbounds") or []):
        if isinstance(ob, dict) and ob.get("tag") == "proxy-select":
            d = str(ob.get("default") or "").strip()
            if d and d.lower() != "direct":
                print(d)
                sys.exit(0)
except Exception:
    pass
sys.exit(1)
' "$active_cfg" 2>/dev/null
}

write_status_env() {
    # ST-G4 / NET-M02: export strictly non-secret runtime settings (incl. VPN_STATUS_BIND)
    _ensure_run_dir
    local tmp="${RUN_VPN_DIR}/status.env.tmp.$$"
    cat > "$tmp" <<EOF
VPN_STATUS_BIND=${STATUS_BIND}
VPN_STATUS_PORT=${STATUS_PORT}
VPN_CLASH_PORT=${CLASH_PORT}
VPN_TUN_IFACE=${TUN_IFACE}
HOST_VPN_SINGBOX_UNIT=${HOST_VPN_SINGBOX_UNIT}
EOF
    chmod 644 "$tmp"
    mv -f -- "$tmp" "${RUN_VPN_DIR}/status.env"
}

sync_active_config_runtime() {
    # 1) Restore /run/devinfra-vpn/clash_secret from persisted config.active.json after tmpfs reboot
    # 2) ST-G9: align stale dns-in.listen_port (e.g. legacy 5353 colliding with Avahi) with DNS_LISTEN_PORT (1053)
    local secret_file="${RUN_VPN_DIR}/clash_secret"
    local active_cfg="${STATE_DIR}/config.active.json"
    [[ -r "$active_cfg" ]] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    uvpn_ctl sync-runtime "$active_cfg" "$secret_file" "$DNS_LISTEN_PORT" 2>/dev/null || true
    _enforce_clash_secret_perms
    if [[ -f "$UPDATER_BIN" ]]; then
        uvpn_updater --sync-meta >/dev/null 2>&1 || true
    fi
}

cmd_init() {
    require_root "init"
    _ensure_run_dir
    _ensure_state_dir
    write_status_env
    sync_active_config_runtime
    local mode prev_state
    mode="$(read_state_file "${RUN_VPN_DIR}/mode" "${VPN_FAIL_MODE:-strict}")"
    prev_state="$(read_state_file "${RUN_VPN_DIR}/state" "")"
    write_file_atomic "${RUN_VPN_DIR}/mode" "$mode"

    case "$mode" in
        strict)
            apply_strict_rules
            flush_host_dns_cache
            if [[ "$prev_state" == "UP" ]] && init_is_singbox_running && command -v ip >/dev/null 2>&1 && ip link show -- "$TUN_IFACE" >/dev/null 2>&1; then
                write_file_atomic "${RUN_VPN_DIR}/state" "UP"
                write_status_snapshot "strict" "UP" "" "true"
            else
                write_file_atomic "${RUN_VPN_DIR}/state" "STARTING"
                write_status_snapshot "strict" "STARTING" "" "false"
            fi
            echo "[vpn-ctl] Host kill-switch initialized in STRICT mode (backend: $([[ "$FW_MODE" == "nftables" ]] && printf 'nftables (%s)' "$NFT_BIN" || printf '%s' "$IPT4"))"
            ;;
        fallback)
            clear_killswitch_rules
            ensure_fwmark_routing
            write_file_atomic "${RUN_VPN_DIR}/state" "FALLBACK"
            write_status_snapshot "fallback" "FALLBACK" "" "true"
            echo "[vpn-ctl] Initialized in FALLBACK mode"
            ;;
        proxy)
            clear_killswitch_rules
            write_file_atomic "${RUN_VPN_DIR}/state" "PROXY_ONLY"
            write_status_snapshot "proxy" "PROXY_ONLY" "" "true"
            echo "[vpn-ctl] Initialized in PROXY mode (127.0.0.1:${MIXED_PORT}, no TUN)"
            ;;
        direct)
            clear_killswitch_rules
            write_file_atomic "${RUN_VPN_DIR}/state" "DIRECT"
            write_status_snapshot "direct" "DIRECT" "" "false"
            echo "[vpn-ctl] Initialized in DIRECT mode (VPN bypassed)"
            ;;
        *)
            write_file_atomic "${RUN_VPN_DIR}/mode" "strict"
            apply_strict_rules
            write_file_atomic "${RUN_VPN_DIR}/state" "STARTING"
            write_status_snapshot "strict" "STARTING" "" "false"
            echo "[vpn-ctl] Unknown mode '${mode}'; defaulted to STRICT"
            ;;
    esac
}

cmd_sync_config() {
    require_root "sync-config"
    _ensure_run_dir
    _ensure_state_dir
    write_status_env
    sync_active_config_runtime
}

cmd_post_start() {
    # ST-G15: Wait up to 3s for sing-tun to appear after sing-box forks before applying
    # per-interface rp_filter=2 and TUN DNS; abort early if sing-box exited.
    require_root "post-start"
    local mode
    mode="$(read_state_file "${RUN_VPN_DIR}/mode" "${VPN_FAIL_MODE:-strict}")"
    [[ "$mode" == "strict" || "$mode" == "fallback" ]] || return 0

    local i
    for ((i = 0; i < 15; i++)); do
        if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" || (command -v ip >/dev/null 2>&1 && ip link show -- "$TUN_IFACE" >/dev/null 2>&1); then
            break
        fi
        # Abort immediately if sing-box already died (prevents crash-loop iptables spam)
        if ! is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" && ! init_is_singbox_running; then
            return 0
        fi
        sleep 0.2
    done

    if ! is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" && command -v sysctl >/dev/null 2>&1 && ip link show -- "$TUN_IFACE" >/dev/null 2>&1; then
        _save_rp_filter_once
        sysctl -w "net.ipv4.conf.${TUN_IFACE}.rp_filter=2" >/dev/null 2>&1 || true
    fi
    dns_activate_tun "$TUN_IFACE" "$(detect_primary_doh_ip)" || true
    if [[ "${VPN_SKIP_LOCALE_SYNC:-0}" != "1" ]]; then
        uvpn_ctl locale-sync apply || true
    fi
}

_stop_updater_timer() {
    if ! is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" && [[ "$(detect_init_backend)" == "systemd" ]]; then
        systemctl stop devinfra-vpn-updater.timer 2>/dev/null || true
    fi
}

cmd_teardown() {
    require_root "teardown"
    # CTL-11: Write mode=direct / state=TEARDOWN BEFORE removing chains so hooks/watchdog stay inert
    write_file_atomic "${RUN_VPN_DIR}/mode" "direct"
    write_file_atomic "${RUN_VPN_DIR}/state" "TEARDOWN"
    write_status_snapshot "direct" "TEARDOWN" "" "false"
    _flush_conntrack
    clear_killswitch_rules
    uvpn_ctl locale-sync revert || true
    echo "[vpn-ctl] Dedicated host-vpn firewall chains & DNS rules removed cleanly."
}

cmd_strict() {
    require_root "strict"
    local prev_mode
    prev_mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
    write_file_atomic "${RUN_VPN_DIR}/mode" "strict"
    apply_strict_rules

    # CTL-03: Rebuild tun-in when transitioning from proxy -> strict (otherwise blackholes!)
    if [[ "$prev_mode" == "proxy" && -f "$UPDATER_BIN" ]]; then
        if ! VPN_FAIL_MODE="strict" uvpn_updater --once; then
            write_file_atomic "${RUN_VPN_DIR}/state" "KILLSWITCH_ERROR"
            write_status_snapshot "strict" "KILLSWITCH_ERROR" "" "false"
            echo "[vpn-ctl] ERROR: Failed to rebuild config with tun-in for STRICT mode; kill-switch remains armed." >&2
            exit 1
        fi
    fi

    close_clash_connections
    _flush_conntrack
    clear_singbox_cache
    flush_host_dns_cache

    if ! init_restart_singbox; then
        write_file_atomic "${RUN_VPN_DIR}/state" "STARTING"
        write_status_snapshot "strict" "STARTING" "" "false"
        echo "[vpn-ctl] ERROR: Failed to restart sing-box in STRICT mode; kill-switch remains armed." >&2
        exit 1
    fi
    if [[ "$(detect_init_backend)" != "systemd" ]]; then
        cmd_post_start || true
    fi
    dns_activate_tun "$TUN_IFACE" "$(detect_primary_doh_ip)" || true
    write_file_atomic "${RUN_VPN_DIR}/state" "UP"
    write_status_snapshot "strict" "UP" "" "true"
    notify_desktop_user "host-vpn: STRICT Mode Active" "Kill-switch armed; all host traffic routed via VPN." "normal" 6000
    echo "[vpn-ctl] Switched to STRICT mode (kill-switch armed)."
}

cmd_fallback() {
    require_root "fallback"
    local prev_mode
    prev_mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"

    # CTL-03: Rebuild tun-in BEFORE dropping kill-switch on proxy -> fallback (prevents 100% leak!)
    if [[ "$prev_mode" == "proxy" && -f "$UPDATER_BIN" ]]; then
        if ! VPN_FAIL_MODE="fallback" uvpn_updater --once; then
            echo "[vpn-ctl] ERROR: Failed to rebuild config with tun-in for FALLBACK mode; aborting transition." >&2
            exit 1
        fi
    fi

    write_file_atomic "${RUN_VPN_DIR}/mode" "fallback"
    close_clash_connections
    _flush_conntrack
    clear_killswitch_rules
    ensure_fwmark_routing
    clear_singbox_cache
    flush_host_dns_cache

    if ! init_restart_singbox; then
        write_file_atomic "${RUN_VPN_DIR}/state" "STARTING"
        write_status_snapshot "fallback" "STARTING" "" "false"
        echo "[vpn-ctl] ERROR: Failed to restart sing-box in FALLBACK mode." >&2
        exit 1
    fi
    if [[ "$(detect_init_backend)" != "systemd" ]]; then
        cmd_post_start || true
    fi
    write_file_atomic "${RUN_VPN_DIR}/state" "FALLBACK"
    write_status_snapshot "fallback" "FALLBACK" "" "true"
    notify_desktop_user "host-vpn: FALLBACK Mode" "Kill-switch disabled; direct ISP fallback allowed if VPN drops." "normal" 8000
    echo "[vpn-ctl] Switched to FALLBACK mode."
}

cmd_proxy() {
    require_root "proxy"
    # CTL-03: Keep kill-switch armed until proxy-mode config rebuild succeeds!
    if [[ -f "$UPDATER_BIN" ]]; then
        if ! VPN_FAIL_MODE="proxy" uvpn_updater --once; then
            echo "[vpn-ctl] ERROR: Failed to rebuild config for PROXY mode; keeping previous mode & kill-switch intact." >&2
            exit 1
        fi
    fi

    write_file_atomic "${RUN_VPN_DIR}/mode" "proxy"
    close_clash_connections
    _flush_conntrack
    clear_killswitch_rules
    clear_singbox_cache
    flush_host_dns_cache

    if ! init_restart_singbox; then
        write_file_atomic "${RUN_VPN_DIR}/state" "STARTING"
        write_status_snapshot "proxy" "STARTING" "" "false"
        echo "[vpn-ctl] ERROR: Failed to restart sing-box in PROXY mode." >&2
        exit 1
    fi
    write_file_atomic "${RUN_VPN_DIR}/state" "PROXY_ONLY"
    write_status_snapshot "proxy" "PROXY_ONLY" "" "true"
    notify_desktop_user "host-vpn: PROXY-ONLY Mode" "TUN disabled; local proxy listening on 127.0.0.1:${MIXED_PORT}." "normal" 8000
    echo "[vpn-ctl] Switched to PROXY mode (127.0.0.1:${MIXED_PORT})."
}

cmd_direct() {
    require_root "direct"
    write_file_atomic "${RUN_VPN_DIR}/mode" "direct"
    _stop_updater_timer
    close_clash_connections
    init_stop_singbox || true
    _flush_conntrack
    clear_killswitch_rules
    uvpn_ctl locale-sync revert || true
    write_file_atomic "${RUN_VPN_DIR}/state" "DIRECT"
    write_status_snapshot "direct" "DIRECT" "" "false"
    notify_desktop_user \
        "host-vpn: DIRECT ISP Egress Active" \
        "VPN is bypassed and kill-switch is OFF. Re-enable with: sudo vpn-ctl strict" \
        "critical" 12000
    echo "[vpn-ctl] Switched to DIRECT mode (VPN stopped, kill-switch removed, direct ISP internet active)."
}

cmd_start() {
    require_root "start"
    local mode
    mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
    if [[ "$mode" == "direct" ]]; then
        write_file_atomic "${RUN_VPN_DIR}/mode" "strict"
    fi
    # ST-G6: arm kill-switch under ctl.lock first, then release ctl.lock BEFORE starting systemd
    # stack so ExecStartPre cold-start updater can acquire ctl.lock without deadlocking PID 1.
    with_ctl_lock cmd_init
    init_start_stack || init_start_singbox
    if [[ "$(detect_init_backend)" != "systemd" ]]; then
        cmd_post_start || true
    fi
    echo "[vpn-ctl] Host VPN stack started."
}

cmd_stop() {
    require_root "stop"
    _stop_updater_timer
    close_clash_connections
    init_stop_stack || init_stop_singbox || true
    _flush_conntrack
    clear_killswitch_rules
    uvpn_ctl locale-sync revert || true
    write_file_atomic "${RUN_VPN_DIR}/mode" "direct"
    write_file_atomic "${RUN_VPN_DIR}/state" "DIRECT"
    write_status_snapshot "direct" "DIRECT" "" "false"
    notify_desktop_user \
        "host-vpn: VPN Stopped (Direct ISP)" \
        "Host VPN stack stopped intentionally. Direct ISP internet is active." \
        "normal" 10000
    echo "[vpn-ctl] Host VPN stack stopped cleanly; direct ISP internet restored."
}

cmd_restart() {
    require_root "restart"
    local cur_mode
    cur_mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
    # CTL-03 / OPS-11: Never restart sing-box or re-arm kill-switch when intentionally in DIRECT mode
    if [[ "$cur_mode" == "direct" ]]; then
        echo "[vpn-ctl] NOTE: VPN is in DIRECT mode; skipping restart (run 'sudo vpn-ctl strict' to re-enable)."
        return 0
    fi

    write_status_env
    sync_active_config_runtime
    close_clash_connections
    _flush_conntrack
    clear_singbox_cache
    flush_host_dns_cache
    if ! init_restart_singbox; then
        write_file_atomic "${RUN_VPN_DIR}/state" "STARTING"
        write_status_snapshot "$cur_mode" "STARTING" "" "false"
        echo "[vpn-ctl] ERROR: Failed to restart sing-box." >&2
        exit 1
    fi
    if [[ "$cur_mode" == "strict" ]]; then
        apply_strict_rules
        write_status_snapshot "strict" "UP" "" "true"
    elif [[ "$cur_mode" == "fallback" ]]; then
        ensure_fwmark_routing
        dns_activate_tun "$TUN_IFACE" "$(detect_primary_doh_ip)" || true
        write_status_snapshot "fallback" "FALLBACK" "" "true"
    else
        write_status_snapshot "$cur_mode" "PROXY_ONLY" "" "true"
    fi
    if [[ "$(detect_init_backend)" != "systemd" ]]; then
        cmd_post_start || true
    fi
    # ST-G14: also restart/start dashboard & watchdog under systemd so upgrades reload updated code cleanly
    if ! is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" && [[ "$(detect_init_backend)" == "systemd" ]]; then
        systemctl restart devinfra-vpn-status.service devinfra-vpn-watchdog.service 2>/dev/null || true
    fi
    echo "[vpn-ctl] Restarted sing-box & host-vpn helpers cleanly."
}

cmd_update() {
    require_root "update"
    uvpn_updater --once
}

cmd_list() {
    local orig_args=("$@")
    local filter_text=""
    local source_filter=""
    local no_lte=0
    local clean_only=0
    local sort_results=0
    local arg
    while [[ $# -gt 0 ]]; do
        arg="$1"
        shift
        case "$arg" in
            --no-lte) no_lte=1 ;;
            --clean) clean_only=1 ;;
            --sort) sort_results=1 ;;
            --source=*) source_filter="${arg#--source=}" ;;
            --source)
                if [[ $# -eq 0 || "$1" == -* ]]; then
                    echo "[vpn-ctl] ERROR: --source requires a non-flag source name." >&2
                    exit 1
                fi
                source_filter="$1"
                shift
                ;;
            --filter=*) filter_text="${arg#--filter=}" ;;
            --filter)
                if [[ $# -eq 0 || "$1" == -* ]]; then
                    echo "[vpn-ctl] ERROR: --filter requires a non-flag filter value." >&2
                    exit 1
                fi
                filter_text="$1"
                shift
                ;;
            -*)
                echo "[vpn-ctl] ERROR: Unknown list option '${arg}'." >&2
                exit 1
                ;;
            *) [[ -z "$filter_text" ]] && filter_text="$arg" ;;
        esac
    done

    local catalog_file="${STATE_DIR}/nodes.catalog.json"
    local list_hint="sudo vpn-ctl list"
    [[ "${#orig_args[@]}" -gt 0 ]] && list_hint="sudo vpn-ctl list ${orig_args[*]}"
    if [[ -d "$STATE_DIR" && ( ! -r "$STATE_DIR" || ! -x "$STATE_DIR" ) ]]; then
        echo "[vpn-ctl] ERROR: Full server catalog (${catalog_file}) requires root. Run: ${list_hint}" >&2
        exit 1
    fi
    if [[ -f "$catalog_file" ]] || [[ -n "$filter_text" || -n "$source_filter" || "$no_lte" -eq 1 || "$clean_only" -eq 1 || "$sort_results" -eq 1 ]]; then
        if [[ -f "$catalog_file" && ! -r "$catalog_file" ]]; then
            echo "[vpn-ctl] ERROR: Full server catalog (${catalog_file}) requires root. Run: ${list_hint}" >&2
            exit 1
        fi
        local py_args=(--list)
        [[ -n "$filter_text" ]] && py_args+=("--filter=${filter_text}")
        [[ -n "$source_filter" ]] && py_args+=("--source=${source_filter}")
        [[ "$no_lte" -eq 1 ]] && py_args+=(--no-lte)
        [[ "$clean_only" -eq 1 ]] && py_args+=(--clean)
        [[ "$sort_results" -eq 1 ]] && py_args+=(--sort)
        uvpn_updater "${py_args[@]}"
        return $?
    fi

    # Legacy fallback when nodes.catalog.json has not been generated yet (pre-v2 or static config)
    local secret_file="${RUN_VPN_DIR}/clash_secret"
    local cur_mode
    cur_mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
    if [[ ! -r "$secret_file" ]]; then
        echo "[vpn-ctl] ERROR: Clash API secret not readable (${secret_file}). Try: sudo vpn-ctl list" >&2
        exit 1
    fi
    uvpn_ctl clash-list "$CLASH_API_URL" "$secret_file" "$cur_mode" "${STATE_DIR}/config.active.json"
}

cmd_urltest() {
    require_root "urltest"
    local filter_text=""
    local source_filter=""
    local no_lte=0
    local clean_only=0
    local tcp_only=0
    local deep_ip=""
    local deep_ip_set=0
    local arg
    while [[ $# -gt 0 ]]; do
        arg="$1"
        shift
        case "$arg" in
            --no-lte) no_lte=1 ;;
            --clean) clean_only=1 ;;
            --tcp-only) tcp_only=1 ;;
            --source=*) source_filter="${arg#--source=}" ;;
            --source)
                if [[ $# -eq 0 || "$1" == -* ]]; then
                    echo "[vpn-ctl] ERROR: --source requires a non-flag source name." >&2
                    exit 1
                fi
                source_filter="$1"
                shift
                ;;
            --deep-ip=*)
                deep_ip="${arg#--deep-ip=}"
                deep_ip_set=1
                ;;
            --deep-ip)
                if [[ $# -eq 0 || "$1" == -* ]]; then
                    echo "[vpn-ctl] ERROR: --deep-ip requires a positive integer." >&2
                    exit 1
                fi
                deep_ip="$1"
                deep_ip_set=1
                shift
                ;;
            --filter=*) filter_text="${arg#--filter=}" ;;
            --filter)
                if [[ $# -eq 0 || "$1" == -* ]]; then
                    echo "[vpn-ctl] ERROR: --filter requires a non-flag filter value." >&2
                    exit 1
                fi
                filter_text="$1"
                shift
                ;;
            -*)
                echo "[vpn-ctl] ERROR: Unknown urltest option '${arg}'." >&2
                exit 1
                ;;
            *)
                [[ -z "$filter_text" ]] && filter_text="$arg"
                ;;
        esac
    done

    if [[ "$deep_ip_set" -eq 1 && ! "$deep_ip" =~ ^[1-9][0-9]*$ ]]; then
        echo "[vpn-ctl] ERROR: Invalid --deep-ip value '${deep_ip}' (must be a positive integer)." >&2
        exit 1
    fi

    local py_args=(--urltest)
    [[ -n "$filter_text" ]] && py_args+=("--filter=${filter_text}")
    [[ -n "$source_filter" ]] && py_args+=("--source=${source_filter}")
    [[ "$no_lte" -eq 1 ]] && py_args+=(--no-lte)
    [[ "$clean_only" -eq 1 ]] && py_args+=(--clean)
    [[ "$tcp_only" -eq 1 ]] && py_args+=(--tcp-only)
    [[ "$deep_ip_set" -eq 1 ]] && py_args+=("--deep-ip=${deep_ip}")
    uvpn_updater "${py_args[@]}"
}

_rollback_select_node() {
    # V3-NEW-18 / CTL-06: unified rollback helper for both --force and normal select failures
    local prev_node="$1"
    local prev_mode="$2"
    local used_catalog="$3"
    local target="$4"
    local reason="$5"

    echo "[vpn-ctl] WARNING: Node '${target}' ${reason}; rolling back to '${prev_node}'..." >&2
    local rb_rc=0
    if [[ "$used_catalog" -eq 1 ]]; then
        VPN_CTL_SKIP_VALIDATE="0" uvpn_updater --activate="$prev_node" >/dev/null 2>&1 || rb_rc=$?
    else
        if ! set_config_default_node "$prev_node"; then
            set_config_default_node "auto-proxy" || rb_rc=$?
            prev_node="auto-proxy"
        fi
        write_file_atomic "${RUN_VPN_DIR}/selected_node" "$prev_node" "644" || rb_rc=$?
        _ensure_state_dir
        write_file_atomic "${STATE_DIR}/selected_node" "$prev_node" "600" || rb_rc=$?
    fi

    local restart_rc=0
    if [[ "$prev_mode" == "direct" ]]; then
        echo "[vpn-ctl] Restoring previous DIRECT mode cleanly..." >&2
        cmd_direct >/dev/null 2>&1 || restart_rc=$?
    else
        close_clash_connections
        _flush_conntrack
        clear_singbox_cache
        flush_host_dns_cache
        init_restart_singbox || restart_rc=$?
        if [[ "$restart_rc" -eq 0 && "$(detect_init_backend)" != "systemd" ]]; then
            VPN_SKIP_LOCALE_SYNC=1 cmd_post_start || true
        fi
    fi

    if [[ "$rb_rc" -eq 0 && "$restart_rc" -eq 0 ]]; then
        local rb_state="UP"
        local rb_clash="true"
        case "$prev_mode" in
            direct)   rb_state="DIRECT"; rb_clash="false" ;;
            fallback) rb_state="FALLBACK" ;;
            proxy)    rb_state="PROXY_ONLY" ;;
        esac
        write_file_atomic "${RUN_VPN_DIR}/state" "$rb_state" || true
        write_status_snapshot "$prev_mode" "$rb_state" "$prev_node" "$rb_clash" || true
        notify_desktop_user \
            "host-vpn: Node Rolled Back" \
            "Selected node '${target}' ${reason}; restored '${prev_node}'." \
            "normal" 8000
    else
        local fail_state="KILLSWITCH_ERROR"
        [[ "$prev_mode" != "strict" ]] && fail_state="STARTING"
        write_file_atomic "${RUN_VPN_DIR}/state" "$fail_state" || true
        write_status_snapshot "$prev_mode" "$fail_state" "$prev_node" "false" || true
        echo "[vpn-ctl] CRITICAL: Rollback to '${prev_node}' failed (activate_rc=${rb_rc}, restart_rc=${restart_rc})." >&2
        notify_desktop_user \
            "host-vpn: Rollback Failed" \
            "Node '${target}' failed AND rollback to '${prev_node}' failed; check 'sudo vpn-ctl diag'." \
            "critical" 15000
    fi
}

cmd_select() {
    local orig_args=("$@")
    local sel_target=""
    local source_filter=""
    local filter_text=""
    local no_lte=0
    local clean_only=0
    local best_mode=0
    local force_select=0
    local list_flag_seen=0
    local tok
    while [[ $# -gt 0 ]]; do
        tok="$1"
        shift
        case "$tok" in
            --best)
                best_mode=1
                ;;
            --force|--no-preflight)
                force_select=1
                ;;
            --no-lte)
                no_lte=1
                list_flag_seen=1
                ;;
            --clean)
                clean_only=1
                list_flag_seen=1
                ;;
            --sort)
                list_flag_seen=1
                ;;
            --filter=*)
                filter_text="${tok#--filter=}"
                list_flag_seen=1
                ;;
            --filter)
                if [[ $# -eq 0 || "$1" == -* ]]; then
                    echo "[vpn-ctl] ERROR: --filter requires a non-flag filter value." >&2
                    exit 1
                fi
                filter_text="$1"
                shift
                list_flag_seen=1
                ;;
            --source=*)
                source_filter="${tok#--source=}"
                ;;
            --source)
                if [[ $# -eq 0 || "$1" == -* ]]; then
                    echo "[vpn-ctl] ERROR: --source requires a non-flag source name." >&2
                    exit 1
                fi
                source_filter="$1"
                shift
                ;;
            -*)
                echo "[vpn-ctl] ERROR: Unknown select option '${tok}'." >&2
                exit 1
                ;;
            *)
                if [[ "$best_mode" -eq 1 && -z "$filter_text" ]]; then
                    filter_text="$tok"
                elif [[ -z "$sel_target" ]]; then
                    sel_target="$tok"
                else
                    echo "[vpn-ctl] ERROR: Unexpected extra argument '${tok}'." >&2
                    exit 1
                fi
                ;;
        esac
    done

    if [[ "$best_mode" -eq 1 && "$force_select" -eq 1 ]]; then
        echo "[vpn-ctl] ERROR: Cannot combine --best with --force." >&2
        exit 1
    fi

    if [[ "$best_mode" -eq 0 && ( -z "$sel_target" || "$list_flag_seen" -eq 1 ) ]]; then
        cmd_list "${orig_args[@]}"
        return $?
    fi
    local arg="$sel_target"
    require_root "select"

    if [[ "$best_mode" -eq 0 && "${arg,,}" == "direct" ]]; then
        echo "[vpn-ctl] ERROR: 'direct' is blocked inside proxy-select to prevent silent kill-switch bypass." >&2
        echo "[vpn-ctl] Use 'sudo vpn-ctl direct' explicitly if you want direct ISP egress." >&2
        exit 1
    fi

    # CTL-06: Read prev_node from config.active.json first (source of truth), then fallback state files
    local prev_node prev_mode
    prev_node="$(_read_prev_node_from_active_cfg || true)"
    [[ -n "$prev_node" ]] || prev_node="$(read_state_file "${RUN_VPN_DIR}/selected_node" "")"
    [[ -n "$prev_node" ]] || prev_node="$(read_state_file "${STATE_DIR}/selected_node" "auto-proxy")"
    prev_mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"

    local catalog_file="${STATE_DIR}/nodes.catalog.json"
    local used_catalog=0
    local target="$arg"

    if [[ "$best_mode" -eq 1 ]]; then
        if [[ ! -f "$catalog_file" ]]; then
            echo "[vpn-ctl] ERROR: Server catalog not found (${catalog_file}). Run 'sudo vpn-ctl update' first." >&2
            exit 1
        fi
        local best_args=(--select-best)
        [[ "$no_lte" -eq 1 ]] && best_args+=(--no-lte)
        [[ "$clean_only" -eq 1 ]] && best_args+=(--clean)
        [[ -n "$source_filter" ]] && best_args+=("--source=${source_filter}")
        [[ -n "$filter_text" ]] && best_args+=("--filter=${filter_text}")
        used_catalog=1
        target="$(VPN_CTL_SKIP_VALIDATE="${VPN_CTL_SKIP_VERIFY:-0}" VPN_PREV_NODE="$prev_node" uvpn_updater "${best_args[@]}")" || exit 1
    elif [[ -f "$catalog_file" ]]; then
        local src_args=()
        [[ -n "$source_filter" ]] && src_args=("--source=${source_filter}")
        # W3.3: Single-process zero-downtime preflight + atomic activation
        used_catalog=1
        if [[ "$force_select" -eq 0 && "${VPN_CTL_SKIP_VERIFY:-0}" != "1" && "${arg,,}" != "auto-proxy" ]]; then
            target="$(VPN_CTL_SKIP_VALIDATE="0" VPN_PREV_NODE="$prev_node" uvpn_updater --preflight="$arg" --activate="$arg" "${src_args[@]}")" || exit 1
        else
            target="$(VPN_CTL_SKIP_VALIDATE="${VPN_CTL_SKIP_VERIFY:-0}" uvpn_updater --activate="$arg" "${src_args[@]}")" || exit 1
            if [[ "$force_select" -eq 1 ]]; then
                echo "[vpn-ctl] Force mode (--force): skipping synthetic generate_204 preflight; validated config for '${target}'." >&2
            fi
        fi
    else
        # Legacy fallback when nodes.catalog.json does not exist yet
        local secret_file="${RUN_VPN_DIR}/clash_secret"

        if [[ "$arg" =~ ^[0-9]+$ ]]; then
            target="$(uvpn_ctl resolve-index "$CLASH_API_URL" "$secret_file" "${STATE_DIR}/config.active.json" "$arg")" || {
                echo "[vpn-ctl] ERROR: Invalid node index '${arg}'. Run 'sudo vpn-ctl list'." >&2
                exit 1
            }
        fi

        if [[ "${target,,}" == "direct" ]]; then
            echo "[vpn-ctl] ERROR: 'direct' is blocked inside proxy-select." >&2
            exit 1
        fi
        set_config_default_node "$target" || exit 1
        write_file_atomic "${RUN_VPN_DIR}/selected_node" "$target" "644" || exit 1
        _ensure_state_dir
        write_file_atomic "${STATE_DIR}/selected_node" "$target" "600" || exit 1
    fi

    # ST-G17: never start sing-box without fwmark 0xff -> main rule (avoids routing loop when coming from direct mode)
    if [[ "$prev_mode" == "direct" ]]; then
        echo "[vpn-ctl] Re-enabling STRICT mode (arming fwmark 0xff + kill-switch) before starting node '${target}'..."
        write_file_atomic "${RUN_VPN_DIR}/mode" "strict"
        apply_strict_rules
    else
        ensure_fwmark_routing
    fi

    # Hard clean session & DNS flush before starting the new server (prevents stale sockets/DNS bleed-through)
    close_clash_connections
    _flush_conntrack
    clear_singbox_cache
    flush_host_dns_cache
    if ! init_restart_singbox; then
        _rollback_select_node "$prev_node" "$prev_mode" "$used_catalog" "$target" "failed to restart sing-box"
        exit 1
    fi
    if [[ "$(detect_init_backend)" != "systemd" ]]; then
        VPN_SKIP_LOCALE_SYNC=1 cmd_post_start || true
    fi

    if [[ "${VPN_CTL_SKIP_VERIFY:-0}" != "1" ]]; then
        if [[ "$force_select" -eq 1 ]]; then
            wait_for_clash_api 15 || true
            if ! is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" && [[ "${VPN_INIT_BACKEND:-}" != "none" ]] && ! init_is_singbox_running; then
                _rollback_select_node "$prev_node" "$prev_mode" "$used_catalog" "$target" "failed to stay running (--force)"
                exit 1
            fi
        else
            wait_for_clash_api 30 || true
            if ! probe_live_egress; then
                _rollback_select_node "$prev_node" "$prev_mode" "$used_catalog" "$target" "failed live L7 HTTPS check"
                exit 1
            fi
        fi
        # Measure live L7 latency & explicit exit-IP VPN/Proxy flags IN PARALLEL (~1-1.5s total)
        local live_metric_json=""
        live_metric_json="$(uvpn_ctl live-metric "$target" 2>/dev/null || true)"
        if [[ -n "$live_metric_json" ]]; then
            uvpn_updater --record-metric="$live_metric_json" >/dev/null 2>&1 || true
            printf '%s' "$live_metric_json" | uvpn_ctl print-live-metric 2>/dev/null || true
        fi
        # Bust status dashboard GeoIP cache asynchronously so CLI returns immediately
        if ! is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
            curl -fsS --connect-timeout 1 --max-time 4 "${VPN_STATUS_URL}/api/status?refresh=1&bust=1" </dev/null >/dev/null 2>&1 &
            disown "$!" 2>/dev/null || true
        fi
    fi

    uvpn_ctl locale-sync apply || true
    local cur_mode_after
    cur_mode_after="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
    local final_state="UP"
    case "$cur_mode_after" in
        fallback) final_state="FALLBACK" ;;
        proxy)    final_state="PROXY_ONLY" ;;
        *)        final_state="UP" ;;
    esac
    write_file_atomic "${RUN_VPN_DIR}/state" "$final_state"
    write_status_snapshot "$cur_mode_after" "$final_state" "$target" "true"
    echo "[vpn-ctl] Pinned active node cleanly to '${target}' (auto-failover is $([[ "$AUTO_FAILOVER_BOOL" -eq 1 ]] && echo ON || echo OFF))."
}

cmd_auto() {
    cmd_select "auto-proxy"
}

cmd_retest() {
    require_root "retest"
    local secret_file="${RUN_VPN_DIR}/clash_secret"
    [[ -r "$secret_file" ]] || { echo "[vpn-ctl] ERROR: Clash API secret missing." >&2; exit 1; }
    local secret
    secret="$(tr -d '[:space:]' < "$secret_file")"
    printf 'Authorization: Bearer %s\n' "$secret" | curl -fsS --max-time 10 -H @- \
        "${CLASH_API_URL}/proxies/auto-proxy/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=4500" >/dev/null 2>&1 || true
    echo "[vpn-ctl] Triggered urltest re-benchmark for auto-proxy."
}

cmd_check_ip() {
    # Read-only live IP reputation & timezone verification (ipinfo.io / ipapi.is / whoerip.com readiness check)
    local host_tz=""
    if [[ -r /etc/timezone ]]; then
        host_tz="$(tr -d '\r\n' < /etc/timezone)"
    elif [[ -L /etc/localtime ]]; then
        host_tz="$(readlink -f /etc/localtime 2>/dev/null | sed -n 's|.*zoneinfo/||p')"
    fi
    uvpn_ctl check-ip "$host_tz"
}

cmd_status() {
    local refresh="0"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --refresh|-r)
                refresh="1"
                shift
                ;;
            -h|--help)
                echo "Usage: vpn-ctl status [--refresh]"
                return 0
                ;;
            *)
                echo "[vpn-ctl] ERROR: Unknown status option '$1' (expected: --refresh)." >&2
                exit 1
                ;;
        esac
    done
    if command -v python3 >/dev/null 2>&1; then
        exec python3 -E -s -S "${UVPN_PKG_DIR}/ubuntu_vpn/ctl.py" status "$VPN_STATUS_URL" "$STATUS_PORT" "$RUN_VPN_DIR" "$STATE_DIR" "$TUN_IFACE" "$refresh"
    fi
    curl -fsS --max-time 8 "${VPN_STATUS_URL}/api/status?fast=1" 2>/dev/null || true
}

_cleanup_bootstrap_on_error() {
    rm -f -- "$BOOTSTRAP_LOCK_FILE" 2>/dev/null || true
    if [[ "$FW_MODE" == "nftables" && -n "$NFT_BIN" ]]; then
        "$NFT_BIN" flush chain inet "$NFT_TABLE" bootstrap 2>/dev/null || true
    elif [[ -n "$IPT4" ]]; then
        "$IPT4" -w 5 -t filter -F "$BS_CHAIN" 2>/dev/null || true
    fi
}

_cleanup_captive_portal_on_error() {
    rm -f -- "$CAPTIVE_PORTAL_LOCK_FILE" 2>/dev/null || true
    if [[ "$FW_MODE" == "nftables" && -n "$NFT_BIN" ]]; then
        "$NFT_BIN" flush chain inet "$NFT_TABLE" captive_portal 2>/dev/null || true
    elif [[ -n "$IPT4" ]]; then
        "$IPT4" -w 5 -t filter -F "$CP_CHAIN" 2>/dev/null || true
    fi
}

cmd_bootstrap_allow() {
    require_root "bootstrap-allow"
    if [[ $# -eq 0 ]]; then
        echo "[vpn-ctl] ERROR: bootstrap-allow requires at least one hostname." >&2
        exit 1
    fi

    local valid_hosts=()
    local seen=" "
    local raw_h h
    for raw_h in "$@"; do
        h="${raw_h,,}"
        [[ -n "$h" ]] || continue
        # V3-NEW-03 / CTL-13: strict public IPv4 or RFC 1123 hostname (no leading/trailing '-', no SSRF)
        if _is_valid_ipv4 "$h"; then
            if ! _is_public_ipv4 "$h"; then
                echo "[vpn-ctl] ERROR: Refusing non-public bootstrap IP '${raw_h}'." >&2
                exit 1
            fi
        elif ! _is_valid_rfc1123_hostname "$h"; then
            echo "[vpn-ctl] ERROR: Invalid bootstrap hostname '${raw_h}'." >&2
            exit 1
        fi
        if [[ "$seen" != *" ${h} "* ]]; then
            seen="${seen}${h} "
            valid_hosts+=("$h")
        fi
    done

    if [[ "${#valid_hosts[@]}" -eq 0 ]]; then
        echo "[vpn-ctl] ERROR: No valid bootstrap hostnames provided." >&2
        exit 1
    fi

    ensure_backend_or_fail
    _reap_stale_bootstrap_lock

    # F-P0-03 / V3-NEW-03: ensure cleanup on any failure or INT/TERM before armed rules finish
    local _bs_armed=0
    trap 'if [[ "$_bs_armed" -eq 0 ]]; then _cleanup_bootstrap_on_error; fi' EXIT
    trap 'if [[ "$_bs_armed" -eq 0 ]]; then _cleanup_bootstrap_on_error; fi; exit 130' INT
    trap 'if [[ "$_bs_armed" -eq 0 ]]; then _cleanup_bootstrap_on_error; fi; exit 143' TERM

    local all_ips=""
    local host ips
    for host in "${valid_hosts[@]}"; do
        # ST-G3 / V3-NEW-03: resolve strictly via marked UDP DNS (SO_MARK=255); NO unmarked getent fallback!
        ips="$(uvpn_ctl resolve-marked "$host" 2>/dev/null || true)"
        [[ -n "$ips" ]] && all_ips="${all_ips}"$'\n'"${ips}"
    done

    local valid_ips=()
    local ip_addr seen_ips=" "
    for ip_addr in $all_ips; do
        if _is_public_ipv4 "$ip_addr" && [[ "$seen_ips" != *" ${ip_addr} "* ]]; then
            seen_ips="${seen_ips}${ip_addr} "
            valid_ips+=("$ip_addr")
        fi
    done

    if [[ "${#valid_ips[@]}" -eq 0 ]]; then
        echo "[vpn-ctl] ERROR: Could not resolve any valid public IPv4 for '${valid_hosts[*]}'." >&2
        exit 1
    fi

    # Record 3-field bootstrap.lock (PID epoch ttl) with 0600 before arming rules
    _write_bootstrap_lock "${PPID:-$$}" "$BOOTSTRAP_TTL" || {
        echo "[vpn-ctl] ERROR: Failed to write ${BOOTSTRAP_LOCK_FILE}." >&2
        exit 1
    }

    # NO hardcoded 1.1.1.1:53 / 8.8.8.8:53 / 1.1.1.1:443!
    # Strictly UID 0 -> resolved public IPs tcp/443 (plus tcp/80 ONLY when VPN_ALLOW_HTTP_SUB is truthy).
    local bs_rc=0
    if [[ "$FW_MODE" == "nftables" ]]; then
        {
            printf 'flush chain inet %s bootstrap\n' "$NFT_TABLE"
            for ip_addr in "${valid_ips[@]}"; do
                printf 'add rule inet %s bootstrap meta skuid 0 ip daddr %s tcp dport 443 accept\n' "$NFT_TABLE" "$ip_addr"
                if [[ "$ALLOW_HTTP_SUB_BOOL" -eq 1 ]]; then
                    printf 'add rule inet %s bootstrap meta skuid 0 ip daddr %s tcp dport 80 accept\n' "$NFT_TABLE" "$ip_addr"
                fi
            done
        } | "$NFT_BIN" -f - || bs_rc=$?
    elif [[ -n "$IPT4_RESTORE" ]]; then
        {
            printf '*filter\n:%s - [0:0]\n-F %s\n' "$BS_CHAIN" "$BS_CHAIN"
            for ip_addr in "${valid_ips[@]}"; do
                printf -- '-A %s -m owner --uid-owner 0 -d %s -p tcp --dport 443 -j ACCEPT\n' "$BS_CHAIN" "$ip_addr"
                if [[ "$ALLOW_HTTP_SUB_BOOL" -eq 1 ]]; then
                    printf -- '-A %s -m owner --uid-owner 0 -d %s -p tcp --dport 80 -j ACCEPT\n' "$BS_CHAIN" "$ip_addr"
                fi
            done
            printf 'COMMIT\n'
        } | "$IPT4_RESTORE" --noflush -w 5 || bs_rc=$?
    else
        "$IPT4" -w 5 -t filter -N "$BS_CHAIN" 2>/dev/null || true
        "$IPT4" -w 5 -t filter -F "$BS_CHAIN" || bs_rc=$?
        if [[ "$bs_rc" -eq 0 ]]; then
            for ip_addr in "${valid_ips[@]}"; do
                "$IPT4" -w 5 -t filter -A "$BS_CHAIN" -m owner --uid-owner 0 -d "$ip_addr" -p tcp --dport 443 -j ACCEPT || { bs_rc=$?; break; }
                if [[ "$ALLOW_HTTP_SUB_BOOL" -eq 1 ]]; then
                    "$IPT4" -w 5 -t filter -A "$BS_CHAIN" -m owner --uid-owner 0 -d "$ip_addr" -p tcp --dport 80 -j ACCEPT || { bs_rc=$?; break; }
                fi
            done
        fi
    fi
    if [[ "$bs_rc" -ne 0 ]]; then
        echo "[vpn-ctl] ERROR: Failed to arm ${BS_CHAIN} rules (rc=${bs_rc})." >&2
        exit 1
    fi

    _bs_armed=1
    trap - EXIT INT TERM
    echo "[vpn-ctl] Scoped bootstrap-allow armed for '${valid_hosts[*]}' (UID 0 only, TTL=${BOOTSTRAP_TTL}s)."
}

cmd_bootstrap_revoke() {
    require_root "bootstrap-revoke"
    ensure_backend_or_fail
    if [[ "$FW_MODE" == "nftables" ]]; then
        "$NFT_BIN" flush chain inet "$NFT_TABLE" bootstrap 2>/dev/null || true
    else
        "$IPT4" -w 5 -t filter -F "$BS_CHAIN" 2>/dev/null || true
    fi
    rm -f -- "$BOOTSTRAP_LOCK_FILE" 2>/dev/null || true
    echo "[vpn-ctl] Scoped bootstrap-allow revoked."
}

_nft_table_has_captive_portal() {
    [[ -n "$NFT_BIN" ]] || return 1
    "$NFT_BIN" list chain inet "$NFT_TABLE" captive_portal >/dev/null 2>&1 || return 1
    local out_dump=""
    out_dump="$("$NFT_BIN" list chain inet "$NFT_TABLE" output 2>/dev/null || true)"
    [[ -n "$out_dump" ]] || return 1
    # Verify all 6 IMDS REJECTs precede jump captive_portal, and jump captive_portal precedes :53 REJECT
    awk '
        function delta_braces(s,   tmp, o, c) {
            tmp = s; o = gsub(/\{/, "{", tmp)
            tmp = s; c = gsub(/\}/, "}", tmp)
            return o - c
        }
        {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line == "" || line ~ /^#/) next
            buf = (buf == "") ? line : (buf " " line)
            depth += delta_braces(line)
            if (depth <= 0) {
                ln++
                if (buf ~ /(reject|drop)/ && buf ~ /(^|[[:space:]])ip[[:space:]]+daddr[[:space:]]/) {
                    for (i = 1; i <= 5; i++) {
                        if (buf ~ ("(^|[^0-9.])" v4[i] "(/32)?([^0-9.]|$)")) {
                            if (!(i in seen4)) seen4[i] = ln
                        }
                    }
                }
                if (buf ~ /(reject|drop)/ && buf ~ /(^|[[:space:]])ip6[[:space:]]+daddr[[:space:]]/ && buf ~ /(^|[^0-9a-fA-F:])fd00:ec2::254(\/128)?([^0-9a-fA-F:]|$)/) {
                    if (!seen6) seen6 = ln
                }
                if (!cp_ln && buf ~ /jump[[:space:]]+captive_portal([[:space:]]|$|;)/) cp_ln = ln
                if (!dns_ln && buf ~ /(reject|drop)/ && buf ~ /dport[[:space:]]+(\{[^}]*53[^}]*\}|53([[:space:]]|$|;))/) dns_ln = ln
                buf = ""
                depth = 0
            }
        }
        BEGIN {
            v4[1] = "169\\.254\\.169\\.254"
            v4[2] = "169\\.254\\.170\\.2"
            v4[3] = "169\\.254\\.169\\.250"
            v4[4] = "169\\.254\\.169\\.253"
            v4[5] = "100\\.100\\.100\\.200"
        }
        END {
            if (!cp_ln || !dns_ln || cp_ln >= dns_ln || !seen6 || seen6 >= cp_ln) exit 1
            for (i = 1; i <= 5; i++) {
                if (!(i in seen4) || seen4[i] >= cp_ln) exit 1
            }
            exit 0
        }
    ' <<< "$out_dump"
}

_ipt_out_has_cp_jump_safe() {
    [[ -n "$IPT4" ]] || return 1
    local out_rules="" cp_line=0 dns_line=0 ln=0 line
    out_rules="$("$IPT4" -w 5 -t filter -S "$OUT_CHAIN" 2>/dev/null || true)"
    [[ -n "$out_rules" ]] || return 1
    while IFS= read -r line; do
        [[ "$line" == "-A ${OUT_CHAIN} "* ]] || continue
        ln=$((ln + 1))
        if [[ "$cp_line" -eq 0 && "$line" == *"-j ${CP_CHAIN}"* ]]; then
            cp_line="$ln"
        fi
        if [[ "$dns_line" -eq 0 && "$line" == *"--dport 53"* && "$line" == *"-j REJECT"* ]]; then
            dns_line="$ln"
        fi
    done <<< "$out_rules"
    (( cp_line > 0 && dns_line > 0 && cp_line < dns_line ))
}

cmd_captive_portal() {
    local raw_arg="${1:-$CAPTIVE_PORTAL_DEFAULT_TTL}"
    if (( $# > 1 )); then
        echo "[vpn-ctl] ERROR: Usage: vpn-ctl captive-portal [seconds|off|status]" >&2
        exit 1
    fi

    if [[ "$raw_arg" == "status" ]]; then
        if _is_captive_portal_lock_active; then
            local raw="" pid="" ts="" ttl="" now="" rem=0
            raw="$(tr -d '\r\n' < "$CAPTIVE_PORTAL_LOCK_FILE" 2>/dev/null || true)"
            read -r pid ts ttl <<< "$raw"
            now="$(date +%s)"
            rem=$(( ttl - (now - ts) ))
            echo "captive-portal: ACTIVE (remaining=${rem}s, ttl=${ttl}s, pid=${pid})"
        else
            echo "captive-portal: INACTIVE"
        fi
        return 0
    fi

    require_root "captive-portal"
    ensure_backend_or_fail

    if [[ "$raw_arg" == "off" ]]; then
        if [[ "$FW_MODE" == "nftables" ]]; then
            "$NFT_BIN" flush chain inet "$NFT_TABLE" captive_portal 2>/dev/null || true
        else
            "$IPT4" -w 5 -t filter -F "$CP_CHAIN" 2>/dev/null || true
        fi
        rm -f -- "$CAPTIVE_PORTAL_LOCK_FILE" 2>/dev/null || true
        local cur_mode
        cur_mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
        if [[ "$cur_mode" == "strict" ]]; then
            apply_strict_rules
            if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" || ( init_is_singbox_running && command -v ip >/dev/null 2>&1 && ip link show -- "$TUN_IFACE" >/dev/null 2>&1 ); then
                write_file_atomic "${RUN_VPN_DIR}/state" "UP"
                write_status_snapshot "strict" "UP" "" "true"
            else
                write_file_atomic "${RUN_VPN_DIR}/state" "DOWN_STRICT"
                write_status_snapshot "strict" "DOWN_STRICT" "" "false"
            fi
        fi
        notify_desktop_user \
            "host-vpn: Captive Portal Window Closed" \
            "Strict kill-switch rules restored; DNS and HTTP/HTTPS bypass revoked." \
            "normal" 6000 || true
        echo "[vpn-ctl] Captive portal window closed; strict kill-switch rules restored."
        return 0
    fi

    if [[ ! "$raw_arg" =~ ^[0-9]+$ ]]; then
        echo "[vpn-ctl] ERROR: Invalid captive-portal TTL '${raw_arg}' (expected 1..${CAPTIVE_PORTAL_MAX_TTL}, off, or status)." >&2
        exit 1
    fi
    local ttl=$(( 10#$raw_arg ))
    if (( ttl < 1 || ttl > CAPTIVE_PORTAL_MAX_TTL )); then
        echo "[vpn-ctl] ERROR: Captive-portal TTL '${ttl}' out of range (must be 1..${CAPTIVE_PORTAL_MAX_TTL} seconds)." >&2
        exit 1
    fi

    local cur_mode
    cur_mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
    if [[ "$cur_mode" != "strict" ]]; then
        echo "[vpn-ctl] NOTE: Captive portal helper is only needed in STRICT mode (current mode: ${cur_mode})."
        return 0
    fi

    _reap_stale_captive_portal_lock

    local _cp_armed=0
    trap 'if [[ "$_cp_armed" -eq 0 ]]; then _cleanup_captive_portal_on_error; fi' EXIT
    trap 'if [[ "$_cp_armed" -eq 0 ]]; then _cleanup_captive_portal_on_error; fi; exit 130' INT
    trap 'if [[ "$_cp_armed" -eq 0 ]]; then _cleanup_captive_portal_on_error; fi; exit 143' TERM

    _write_captive_portal_lock "${PPID:-$$}" "$ttl" || {
        echo "[vpn-ctl] ERROR: Failed to write ${CAPTIVE_PORTAL_LOCK_FILE}." >&2
        exit 1
    }

    local cp_rc=0
    # Always re-apply the full atomic ruleset so IMDS ordering, captive_portal chain rules,
    # and the temporary dns_nat/DEVINFRA_DNS_NAT :53 RETURN bypass stay strictly in sync.
    if [[ "$FW_MODE" == "nftables" ]] && _nft_table_has_captive_portal; then
        apply_strict_rules || cp_rc=$?
    elif [[ "$FW_MODE" == "nftables" ]]; then
        apply_strict_rules || cp_rc=$?
    elif _ipt_out_has_cp_jump_safe; then
        apply_strict_rules || cp_rc=$?
    else
        apply_strict_rules || cp_rc=$?
    fi

    if [[ "$cp_rc" -ne 0 ]]; then
        echo "[vpn-ctl] ERROR: Failed to arm captive-portal rules (rc=${cp_rc})." >&2
        exit 1
    fi

    _cp_armed=1
    trap - EXIT INT TERM
    write_file_atomic "${RUN_VPN_DIR}/state" "CAPTIVE_PORTAL"
    write_status_snapshot "strict" "CAPTIVE_PORTAL" "" "false"
    notify_desktop_user \
        "host-vpn: Captive Portal Window Open (${ttl}s)" \
        "Temporary DNS/HTTP/HTTPS Wi-Fi login allowed (IMDS stays blocked). Close early: sudo vpn-ctl captive-portal off" \
        "normal" 12000 || true
    echo "[vpn-ctl] Captive portal window armed for ${ttl}s (UDP/TCP 53, TCP 80/443; all 6 IMDS CIDRs remain blocked)."
}

cmd_locale_sync() {
    local action="${1:-status}"
    case "$action" in
        apply|revert)
            require_root "locale-sync"
            ;;
        status)
            ;;
        *)
            echo "[vpn-ctl] ERROR: Usage: vpn-ctl locale-sync [apply|revert|status]" >&2
            exit 1
            ;;
    esac
    uvpn_ctl locale-sync "$@"
}

cmd_diag() {
    if [[ -x "$DIAG_BIN" ]]; then
        exec "$DIAG_BIN" "$@"
    elif [[ -r "$DIAG_BIN" ]]; then
        exec bash "$DIAG_BIN" "$@"
    else
        echo "[vpn-ctl] ERROR: Diagnostic script not found at ${DIAG_BIN}" >&2
        exit 1
    fi
}

cmd_consistency() {
    if [[ -x "$CONSISTENCY_BIN" ]]; then
        exec "$CONSISTENCY_BIN" "$@"
    elif [[ -r "$CONSISTENCY_BIN" ]]; then
        exec bash "$CONSISTENCY_BIN" "$@"
    else
        echo "[vpn-ctl] ERROR: Consistency script not found at ${CONSISTENCY_BIN}" >&2
        exit 1
    fi
}

_default_saved_log_path() {
    # V3-NEW-19: Save logs outside diag-* prefix so keep_last=10 never evicts diagnostic bundles.
    local save_dir=""
    if [[ -n "${XDG_STATE_HOME:-}" ]]; then
        save_dir="${XDG_STATE_HOME}/ubuntu-vpn/logs"
    elif [[ "$(id -u)" -eq 0 && -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
        local sudo_home=""
        sudo_home="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6 || true)"
        if [[ -n "$sudo_home" ]]; then
            save_dir="${sudo_home}/.local/state/ubuntu-vpn/logs"
        else
            save_dir="${HOST_VPN_LOG_DIR:-/var/log/devinfra-vpn}/saved-logs"
        fi
    elif [[ "$(id -u)" -eq 0 ]]; then
        save_dir="${HOST_VPN_LOG_DIR:-/var/log/devinfra-vpn}/saved-logs"
    else
        save_dir="${HOME:-/tmp}/.local/state/ubuntu-vpn/logs"
    fi
    printf '%s/vpn-logs-%s.txt\n' "$save_dir" "$(date -u +%Y%m%dT%H%M%SZ)"
}

cmd_logs() {
    local target="all"
    local target_set=0
    local lines="100"
    local follow=0
    local save_logs=0
    local out_path=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            -n|--lines)
                lines="${2:?Option $1 requires a positive integer}"
                shift 2
                ;;
            -n=*|--lines=*)
                lines="${1#*=}"
                shift
                ;;
            -f|--follow)
                follow=1
                shift
                ;;
            --save)
                save_logs=1
                shift
                ;;
            --out)
                save_logs=1
                out_path="${2:?Option --out requires a file path}"
                shift 2
                ;;
            --out=*)
                save_logs=1
                out_path="${1#*=}"
                shift
                ;;
            -h|--help)
                echo "Usage: vpn-ctl logs [sing-box|updater|watchdog|status|all] [-n N] [-f] [--save] [--out <path>]"
                return 0
                ;;
            -*)
                echo "[vpn-ctl] ERROR: Unknown logs option '$1'." >&2
                exit 1
                ;;
            *)
                if [[ "$target_set" -eq 0 ]]; then
                    target="$1"
                    target_set=1
                    shift
                else
                    echo "[vpn-ctl] ERROR: Unexpected extra argument '$1'." >&2
                    exit 1
                fi
                ;;
        esac
    done

    if [[ ! "$lines" =~ ^[1-9][0-9]*$ ]]; then
        echo "[vpn-ctl] ERROR: Invalid line count '${lines}' (must be a positive integer)." >&2
        exit 1
    fi
    if [[ "$follow" -eq 1 && "$save_logs" -eq 1 ]]; then
        echo "[vpn-ctl] ERROR: Cannot combine -f/--follow with --save." >&2
        exit 1
    fi

    local units=()
    local sb_unit="${HOST_VPN_SINGBOX_UNIT:-devinfra-sing-box.service}"
    case "$target" in
        sing-box|singbox) units=("$sb_unit") ;;
        updater)          units=("devinfra-vpn-updater.service") ;;
        watchdog)         units=("devinfra-vpn-watchdog.service") ;;
        status)           units=("devinfra-vpn-status.service") ;;
        all)              units=("$sb_unit" "devinfra-vpn-updater.service" "devinfra-vpn-watchdog.service" "devinfra-vpn-status.service") ;;
        *)
            echo "[vpn-ctl] ERROR: Unknown log target '${target}'. Expected: sing-box | updater | watchdog | status | all" >&2
            exit 1
            ;;
    esac

    local jctl_args=()
    local u
    for u in "${units[@]}"; do
        jctl_args+=(-u "$u")
    done
    jctl_args+=(-n "$lines" -o short-iso)
    if [[ "$follow" -eq 1 ]]; then
        jctl_args+=(-f)
    else
        jctl_args+=(--no-pager)
    fi

    if [[ "$save_logs" -eq 1 && -z "$out_path" ]]; then
        out_path="$(_default_saved_log_path)"
    fi

    if command -v journalctl >/dev/null 2>&1; then
        if [[ "$save_logs" -eq 1 ]]; then
            { journalctl "${jctl_args[@]}" 2>&1 || true; } | uvpn_updater --finalize-diag --diag-out="$out_path"
        else
            journalctl "${jctl_args[@]}" 2>&1 | uvpn_updater --redact-stream
        fi
    else
        local log_dir="${HOST_VPN_LOG_DIR:-/var/log/devinfra-vpn}"
        local tail_args=(-n "$lines")
        [[ "$follow" -eq 1 ]] && tail_args+=(-f)
        local old_nullglob=0
        shopt -q nullglob && old_nullglob=1
        shopt -s nullglob
        local log_files=("${log_dir}"/*.log)
        (( old_nullglob == 0 )) && shopt -u nullglob
        if [[ "$save_logs" -eq 1 ]]; then
            if [[ ${#log_files[@]} -gt 0 ]]; then
                { tail "${tail_args[@]}" -- "${log_files[@]}" 2>&1 || true; } | uvpn_updater --finalize-diag --diag-out="$out_path"
            else
                printf '[vpn-ctl] journalctl and %s/*.log unavailable\n' "$log_dir" | uvpn_updater --finalize-diag --diag-out="$out_path"
            fi
        else
            if [[ ${#log_files[@]} -gt 0 ]]; then
                { tail "${tail_args[@]}" -- "${log_files[@]}" 2>&1 || true; } | uvpn_updater --redact-stream
            else
                printf '[vpn-ctl] journalctl and %s/*.log unavailable\n' "$log_dir" | uvpn_updater --redact-stream
            fi
        fi
    fi
}

cmd_export_sfa() {
    require_root "export-sfa"
    local out_path="${1:-}"
    if [[ -z "$out_path" ]]; then
        echo "Usage: sudo vpn-ctl export-sfa <output.json>" >&2
        exit 1
    fi
    uvpn_updater --export-sfa="$out_path"
}

cmd_export_uris() {
    require_root "export-uris"
    local out_path="-"
    local out_set=0
    local source_filter=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --source=*)
                source_filter="${1#--source=}"
                shift
                ;;
            --source)
                if [[ $# -lt 2 || "$2" == -* ]]; then
                    echo "[vpn-ctl] ERROR: --source requires a non-flag source name." >&2
                    exit 1
                fi
                source_filter="$2"
                shift 2
                ;;
            -)
                if [[ "$out_set" -eq 0 ]]; then
                    out_path="-"
                    out_set=1
                fi
                shift
                ;;
            -*)
                echo "[vpn-ctl] ERROR: Unknown export-uris option '$1'." >&2
                exit 1
                ;;
            *)
                if [[ "$out_set" -eq 0 ]]; then
                    out_path="$1"
                    out_set=1
                fi
                shift
                ;;
        esac
    done
    local py_args=("--export-uris=${out_path}")
    [[ -n "$source_filter" ]] && py_args+=("--source=${source_filter}")
    uvpn_updater "${py_args[@]}"
}

cmd_hwid() {
    require_root "hwid"
    uvpn_updater --show-hwid
}

usage() {
    cat <<EOF
Usage: vpn-ctl <command> [args]

Read-only commands (no root required):
  status [--refresh]          Show fast offline server card (<0.3s) or live egress refresh (--refresh)
  check-ip                    Live non-cached IP reputation (VPN/Proxy/Hosting/Tor/Mobile) & TZ check
  consistency [--json|--dry-run]
                              Check timezone, locale, DNS & IPv6 consistency over tunnel GeoIP
  diag [--fast|--full]        Run 7-step network diagnostics & save redacted report bundle
  logs [unit] [-n N] [-f] [--save]
                              View/follow redacted logs (sing-box|updater|watchdog|status|all)

Administrative commands (sudo):
  init                        Arm host-safe kill-switch according to current mode
  start | stop | restart      Manage host VPN stack
  strict                      Enforce fail-closed IPv4+IPv6+DNS kill-switch (default)
  fallback                    Allow direct ISP fallback if VPN drops
  proxy                       Local mixed proxy only (127.0.0.1:${MIXED_PORT}), no TUN
  direct                      Stop VPN & intentionally bypass kill-switch (direct ISP)
  teardown                    Remove dedicated host-vpn iptables chains & revert DNS
  list [filter] [--no-lte] [--clean] [--sort]
                              Browse/filter ALL 500+ servers with latency & VPN/Proxy IP flags
  urltest [filter] [--no-lte] [--clean] [--tcp-only] [--deep-ip N]
                              Benchmark ALL catalog servers (URLTest + explicit VPN/Proxy IP check)
  select [<num|tag> | --best [--no-lte] [--clean] [--source <name>] | --clean --sort]
                              Browse catalog, auto-pick best live server, or pin strictly 1 server cleanly
  auto                        Opt in to automatic non-LTE urltest pool (auto-proxy)
  retest                      Re-benchmark nodes in auto-proxy
  update                      Refresh full 500+ catalog (Happ/Remnawave HWID supported automatically)
  hwid                        Print the persistent per-host HWID sent to Happ/Remnawave panels
  export-uris [file|-]        Export decoded raw server URIs (e.g. for NekoBox clipboard import)
  export-sfa <path.json>      Export Android sing-box (SFA) compatible config
  bootstrap-allow <host>      Temporarily allow UID 0 HTTPS to subscription host
  bootstrap-revoke            Revoke temporary bootstrap rule
  captive-portal [sec|off|status]
                              Temporarily allow Wi-Fi captive-portal auth (default 180s, max 600s)
  locale-sync [apply|revert|status]
                              Sync/revert host timezone (and optional locale) to tunnel exit GeoIP
EOF
}

_select_needs_lock() {
    # V3-NEW-17: Exact token-based dispatch (fixes substring *"--best"* bug)
    local has_best=0 has_list=0 has_target=0 expect_val=0 tok
    for tok in "$@"; do
        if [[ "$expect_val" -eq 1 ]]; then
            expect_val=0
            continue
        fi
        case "$tok" in
            --best)
                has_best=1
                ;;
            --force|--no-preflight)
                ;;
            --clean|--sort|--no-lte)
                has_list=1
                ;;
            --filter)
                has_list=1
                expect_val=1
                ;;
            --filter=*)
                has_list=1
                ;;
            --source)
                expect_val=1
                ;;
            --source=*)
                ;;
            -*)
                # Let cmd_select reject unknown flags cleanly without grabbing ctl.lock
                return 1
                ;;
            *)
                has_target=1
                ;;
        esac
    done
    if [[ "$has_best" -eq 1 ]]; then
        return 0
    fi
    if [[ "$has_target" -eq 0 || "$has_list" -eq 1 ]]; then
        return 1
    fi
    return 0
}

CMD="${1:-status}"
shift || true

case "$CMD" in
    status)           cmd_status "$@" ;;
    check-ip)         cmd_check_ip "$@" ;;
    init)             with_ctl_lock cmd_init "$@" ;;
    sync-config)      with_sync_config_safe "$@" ;;
    post-start)       cmd_post_start "$@" ;;
    teardown)         with_ctl_lock cmd_teardown "$@" ;;
    strict)           with_ctl_lock cmd_strict "$@" ;;
    fallback)         with_ctl_lock cmd_fallback "$@" ;;
    proxy)            with_ctl_lock cmd_proxy "$@" ;;
    direct)           with_ctl_lock cmd_direct "$@" ;;
    start)            cmd_start "$@" ;;
    stop)             with_ctl_lock cmd_stop "$@" ;;
    restart)          with_ctl_lock cmd_restart "$@" ;;
    update)           with_ctl_lock cmd_update "$@" ;;
    list)             cmd_list "$@" ;;
    urltest|bench)    cmd_urltest "$@" ;;
    select)
        if _select_needs_lock "$@"; then
            with_ctl_lock cmd_select "$@"
        else
            cmd_select "$@"
        fi
        ;;
    auto)             with_ctl_lock cmd_auto "$@" ;;
    retest)           cmd_retest "$@" ;;
    hwid)             cmd_hwid "$@" ;;
    export-uris)      cmd_export_uris "$@" ;;
    bootstrap-allow)  with_fw_bootstrap_lock cmd_bootstrap_allow "$@" ;;
    bootstrap-revoke) with_fw_bootstrap_lock cmd_bootstrap_revoke "$@" ;;
    captive-portal)
        if [[ "${1:-}" == "status" ]]; then
            cmd_captive_portal "$@"
        else
            with_ctl_lock cmd_captive_portal "$@"
        fi
        ;;
    locale-sync)      cmd_locale_sync "$@" ;;
    consistency)      cmd_consistency "$@" ;;
    diag)             cmd_diag "$@" ;;
    logs)             cmd_logs "$@" ;;
    export-sfa)       cmd_export_sfa "$@" ;;
    -h|--help|help)   usage ;;
    *)                echo "[vpn-ctl] Unknown command: ${CMD}" >&2; usage >&2; exit 1 ;;
esac
