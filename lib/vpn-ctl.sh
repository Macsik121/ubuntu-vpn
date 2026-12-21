#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Native Linux Host VPN Control Plane & Host-Safe Kill-Switch (D1-D6)
#
# CRITICAL SAFETY INVARIANTS (Host Linux):
#   - NEVER runs `iptables -F OUTPUT` or `iptables -P OUTPUT DROP` (preserves host
#     UFW / firewalld / Docker / Tailscale / WireGuard rules).
#   - Manages strictly dedicated jump chains: HOSTVPN_OUT, HOSTVPN_OUT6,
#     HOSTVPN_BS, HOSTVPN_FWD, HOSTVPN_FWD6, HOSTVPN_MSS, HOSTVPN_DNS_NAT,
#     HOSTVPN_MASQ — committed atomically via `*-restore -w 5 --noflush`.
#   - Blocks ALL 6 cloud metadata CIDRs strictly ABOVE fwmark 0xff, HOSTVPN_BS,
#     and LAN allow rules in OUTPUT and FORWARD chains.
#   - Enforces VPN_IPV6_MODE=block (default) via fast IPv6 REJECT.
# ==============================================================================
set -euo pipefail

# CTL-12: reset PATH to trusted system directories outside non-root unit tests
if [[ "${VPN_CTL_ALLOW_NONROOT_TEST:-0}" != "1" ]]; then
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    export PATH
fi

# ST-G0: resolve symlinks (/usr/local/bin/vpn-ctl -> /usr/local/lib/host-vpn/vpn-ctl.sh)
SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-$SCRIPT_DIR}"

# shellcheck source=/dev/null
source "${HOST_VPN_LIB_DIR}/adapters.sh"

sanitize_proxy_env
if ! load_host_vpn_env "${HOST_VPN_ENV_FILE:-/etc/host-vpn/vpn.env}"; then
    echo "[vpn-ctl] ERROR: Refusing to run with invalid/insecure vpn.env." >&2
    exit 1
fi

RUN_VPN_DIR="${HOST_VPN_RUN_DIR:-/run/host-vpn}"
STATE_DIR="${HOST_VPN_STATE_DIR:-/var/lib/host-vpn}"
UPDATER_BIN="${VPN_UPDATER_BIN:-${HOST_VPN_LIB_DIR}/vpn-sub-updater.py}"
DIAG_BIN="${VPN_DIAG_BIN:-${HOST_VPN_LIB_DIR}/vpn-diag.sh}"

TUN_IFACE="${VPN_TUN_IFACE:-sing-tun}"
TUN_DNS="${VPN_TUN_DNS:-1.1.1.1}"
TUN_ADDRESS="${VPN_TUN_ADDRESS:-198.18.0.1/30}"
TUN_STACK="${VPN_TUN_STACK:-mixed}"
TUN_MTU="${VPN_MTU:-1280}"
CLASH_PORT="${VPN_CLASH_PORT:-9090}"
STATUS_PORT="${VPN_STATUS_PORT:-9099}"
STATUS_BIND="${VPN_STATUS_BIND:-127.0.0.1}"
STATUS_HOST="$STATUS_BIND"
[[ "$STATUS_HOST" == *:* && "$STATUS_HOST" != \[*\] ]] && STATUS_HOST="[${STATUS_HOST}]"
MIXED_PORT="${VPN_MIXED_PORT:-2080}"
DNS_LISTEN_PORT="${VPN_DNS_LISTEN_PORT:-1053}"
CLASH_API_URL="${CLASH_API_URL:-http://127.0.0.1:${CLASH_PORT}}"
VPN_STATUS_URL="${VPN_STATUS_URL:-http://${STATUS_HOST}:${STATUS_PORT}}"

# NET-M01: normalize boolean flags using shared is_truthy()
ALLOW_LAN="0"; is_truthy "${VPN_ALLOW_LAN:-1}" && ALLOW_LAN="1"
ALLOW_HTTP_SUB="0"; is_truthy "${VPN_ALLOW_HTTP_SUB:-0}" && ALLOW_HTTP_SUB="1"
NO_BOOTSTRAP="0"; is_truthy "${VPN_NO_BOOTSTRAP:-0}" && NO_BOOTSTRAP="1"
LAN_ALLOW_CIDRS="${VPN_LAN_ALLOW_CIDRS:-}"
DOCKER_MODE="${VPN_DOCKER_MODE:-auto}"
COEXIST_VPN="${VPN_COEXIST_VPN:-safe}"
AGENT_POLICY="${VPN_AGENT_POLICY:-open}"
IPV6_MODE="${VPN_IPV6_MODE:-block}"
IPV6_MODE="${IPV6_MODE,,}"
if [[ "$IPV6_MODE" != "block" && "$IPV6_MODE" != "tunnel" ]]; then
    echo "[vpn-ctl] WARNING: Invalid VPN_IPV6_MODE='${IPV6_MODE}'; defaulting to 'block'." >&2
    IPV6_MODE="block"
fi

BOOTSTRAP_TTL="${VPN_BOOTSTRAP_TTL:-120}"
[[ "$BOOTSTRAP_TTL" =~ ^[0-9]+$ ]] && (( 10#$BOOTSTRAP_TTL >= 10 && 10#$BOOTSTRAP_TTL <= 300 )) || BOOTSTRAP_TTL=120

OUT_CHAIN="HOSTVPN_OUT"; OUT6_CHAIN="HOSTVPN_OUT6"; BS_CHAIN="HOSTVPN_BS"
FWD_CHAIN="HOSTVPN_FWD"; FWD6_CHAIN="HOSTVPN_FWD6"; MSS_CHAIN="HOSTVPN_MSS"
DNS_NAT_CHAIN="HOSTVPN_DNS_NAT"; MASQ_CHAIN="HOSTVPN_MASQ"; FWMARK="0xff"
ALL_V4_META_CIDRS=("169.254.169.254/32" "169.254.170.2/32" "169.254.169.250/32" "169.254.169.253/32" "100.100.100.200/32")
ALL_V6_META_CIDRS=("fd00:ec2::254/128")
WILDCARD_BRIDGES=("docker+" "br-+" "podman+" "cni+" "virbr+" "lxdbr+" "incusbr+" "lxcbr+" "vboxnet+" "vmnet+" "mpqemubr+")

BS_LOCK_FILE="${RUN_VPN_DIR}/bootstrap.lock"
BS_FW_LOCK_FILE="${RUN_VPN_DIR}/fw-bootstrap.lock"
RP_FILTER_ORIG_FILE="${RUN_VPN_DIR}/orig_all_rp_filter"
RP_FILTER_BR_ORIG_FILE="${RUN_VPN_DIR}/orig_bridge_rp_filter"
SNAPSHOT_FILE="${RUN_VPN_DIR}/status-snapshot.json"

IPT4=""; IPT6=""; IPT4_RESTORE=""; IPT6_RESTORE=""; IPT_WAIT_ARGS=("-w" "5")
_CTL_LOCK_HELD=0; _LC_LOCK_HELD=0; _BS_FW_LOCK_HELD=0

_is_valid_port() { is_valid_port "$1"; }
_no_nl() { [[ "$1" != *$'\n'* && "$1" != *$'\r'* ]]; }

# CTL-12: strictly enforce http:// loopback URLs (no userinfo, no file://, no off-host secret leak)
_is_loopback_http_url() {
    local url="${1:-}" hostport host port
    _no_nl "$url" || return 1
    [[ "$url" =~ ^http://([^/@[:space:]]+)(/.*)?$ ]] || return 1
    hostport="${BASH_REMATCH[1]}"
    [[ "$hostport" != *@* ]] || return 1
    if [[ "$hostport" =~ ^\[([0-9a-fA-F:]+)\](:([0-9]{1,5}))?$ ]]; then
        host="${BASH_REMATCH[1]}"
        port="${BASH_REMATCH[3]:-}"
        [[ "$host" == "::1" || "$host" == "0:0:0:0:0:0:0:1" ]] || return 1
    elif [[ "$hostport" =~ ^([^:]+)(:([0-9]{1,5}))?$ ]]; then
        host="${BASH_REMATCH[1]}"
        port="${BASH_REMATCH[3]:-}"
        [[ "$host" == "127.0.0.1" || "${host,,}" == "localhost" ]] || return 1
    else
        return 1
    fi
    [[ -z "$port" ]] || is_valid_port "$port"
}

_validate_runtime_config() {
    is_valid_iface "$TUN_IFACE" || { echo "[vpn-ctl] ERROR: Invalid VPN_TUN_IFACE='${TUN_IFACE}'." >&2; return 1; }
    is_valid_ip "$TUN_DNS" || { echo "[vpn-ctl] ERROR: Invalid VPN_TUN_DNS='${TUN_DNS}'." >&2; return 1; }
    is_valid_port "$DNS_LISTEN_PORT" || { echo "[vpn-ctl] ERROR: Invalid VPN_DNS_LISTEN_PORT='${DNS_LISTEN_PORT}'." >&2; return 1; }
    is_valid_port "$CLASH_PORT" || { echo "[vpn-ctl] ERROR: Invalid VPN_CLASH_PORT='${CLASH_PORT}'." >&2; return 1; }
    is_valid_port "$STATUS_PORT" || { echo "[vpn-ctl] ERROR: Invalid VPN_STATUS_PORT='${STATUS_PORT}'." >&2; return 1; }
    is_valid_port "$MIXED_PORT" || { echo "[vpn-ctl] ERROR: Invalid VPN_MIXED_PORT='${MIXED_PORT}'." >&2; return 1; }
    is_valid_ip "$STATUS_BIND" || { echo "[vpn-ctl] ERROR: Invalid VPN_STATUS_BIND='${STATUS_BIND}'." >&2; return 1; }
    _is_loopback_http_url "$CLASH_API_URL" || { echo "[vpn-ctl] ERROR: CLASH_API_URL must be loopback http:// URL (got '${CLASH_API_URL}')." >&2; return 1; }
    _is_loopback_http_url "$VPN_STATUS_URL" || { echo "[vpn-ctl] ERROR: VPN_STATUS_URL must be loopback http:// URL (got '${VPN_STATUS_URL}')." >&2; return 1; }
}

require_root() {
    is_truthy "${VPN_CTL_ALLOW_NONROOT_TEST:-0}" && return 0
    (( EUID == 0 )) || { echo "[vpn-ctl] ERROR: Root privileges required. Run: sudo vpn-ctl $*" >&2; exit 1; }
}

# Lock hierarchy (strict DAG — zero AB-BA / zero self-deadlock):
#   lifecycle.lock (fd 7) -> ctl.lock (fd 9) -> updater.lock (Python) -> fw-bootstrap.lock (fd 8)
_ensure_lock_dir() {
    mkdir -p "$RUN_VPN_DIR"
}

_acquire_lifecycle_lock() {
    (( _LC_LOCK_HELD == 1 )) && return 0
    if ! command -v flock >/dev/null 2>&1; then
        echo "[vpn-ctl] WARNING: flock unavailable; concurrency protection disabled." >&2
        return 0
    fi
    _ensure_lock_dir
    exec 7>"${RUN_VPN_DIR}/lifecycle.lock"
    flock -w 45 7 || { echo "[vpn-ctl] ERROR: Timed out waiting for ${RUN_VPN_DIR}/lifecycle.lock." >&2; exit 1; }
    _LC_LOCK_HELD=1
}

_release_lifecycle_lock() { (( _LC_LOCK_HELD == 1 )) || return 0; exec 7>&-; _LC_LOCK_HELD=0; }

_acquire_ctl_lock() {
    (( _CTL_LOCK_HELD == 1 )) && return 0
    if ! command -v flock >/dev/null 2>&1; then
        if ! is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" && ! is_truthy "${VPN_CTL_ALLOW_NONROOT_TEST:-0}"; then
            echo "[vpn-ctl] ERROR: flock unavailable; refusing unlocked mutation." >&2
            exit 1
        fi
        echo "[vpn-ctl] WARNING: flock unavailable; continuing in test/dry-run mode." >&2
        return 0
    fi
    _ensure_lock_dir
    exec 9>"${RUN_VPN_DIR}/ctl.lock"
    flock -w 30 9 || { echo "[vpn-ctl] ERROR: Timed out waiting for ${RUN_VPN_DIR}/ctl.lock." >&2; exit 1; }
    _CTL_LOCK_HELD=1
}

_release_ctl_lock() { (( _CTL_LOCK_HELD == 1 )) || return 0; exec 9>&-; _CTL_LOCK_HELD=0; }

_acquire_bs_fw_lock() {
    (( _BS_FW_LOCK_HELD == 1 )) && return 0
    if ! command -v flock >/dev/null 2>&1; then
        echo "[vpn-ctl] WARNING: flock unavailable for fw-bootstrap.lock." >&2
        return 0
    fi
    _ensure_lock_dir
    exec 8>"$BS_FW_LOCK_FILE"
    flock -w 15 8 || { echo "[vpn-ctl] ERROR: Timed out waiting for ${BS_FW_LOCK_FILE}." >&2; exit 1; }
    _BS_FW_LOCK_HELD=1
}

_release_bs_fw_lock() { (( _BS_FW_LOCK_HELD == 1 )) || return 0; exec 8>&-; _BS_FW_LOCK_HELD=0; }

_read_clash_secret() {
    local sf="${RUN_VPN_DIR}/clash_secret" val
    [[ -r "$sf" ]] || return 1
    val="$(<"$sf")"; val="${val//[[:space:]]/}"
    [[ -n "$val" ]] || return 1
    printf '%s' "$val"
}

_clash_curl() {
    # Pass bearer token via stdin (-K -) so it never appears in /proc/<pid>/cmdline
    local max_time="$1" secret esc; shift
    _is_loopback_http_url "$CLASH_API_URL" || return 1
    secret="$(_read_clash_secret)" || return 1
    command -v curl >/dev/null 2>&1 || return 1
    esc="${secret//\\/\\\\}"; esc="${esc//\"/\\\"}"
    printf 'header = "Authorization: Bearer %s"\n' "$esc" | curl -fsS --max-time "$max_time" -K - -- "$@"
}

# D4: atomic read-only status snapshot (0640 root:vpnstatus), zero secrets exposed.
write_status_snapshot() {
    local clash_ok_override="${1:-}"
    if [[ -z "$clash_ok_override" ]] && is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
        clash_ok_override="false"
    fi
    [[ -d "$RUN_VPN_DIR" ]] || mkdir -p "$RUN_VPN_DIR" 2>/dev/null || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    local tmp=""
    tmp="$(mktemp "${RUN_VPN_DIR}/.status-snapshot.json.XXXXXX" 2>/dev/null)" || return 0
    if ! python3 - "$tmp" "$RUN_VPN_DIR" "${STATE_DIR}/config.active.json" "$AGENT_POLICY" "$CLASH_API_URL" "$clash_ok_override" <<'PYEOF'
import json, os, sys, time, urllib.request

out_path, run_dir, cfg_path, default_policy, api_url, override = sys.argv[1:7]

def read_txt(p, fallback=""):
    try:
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            v = f.read().strip()
        return v or fallback
    except OSError:
        return fallback

mode = read_txt(os.path.join(run_dir, "mode"), "unknown")
state = read_txt(os.path.join(run_dir, "state"), "UNKNOWN")
active_node = read_txt(os.path.join(run_dir, "selected_node"), "")
policy = read_txt(os.path.join(run_dir, "policy"), default_policy or "open")
node_count = 0

if os.path.isfile(cfg_path):
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        sel = next((ob for ob in (cfg.get("outbounds") or []) if isinstance(ob, dict) and ob.get("tag") == "proxy-select"), None)
        if sel:
            if not active_node:
                active_node = str(sel.get("default") or "")
            outs = [str(o) for o in (sel.get("outbounds") or []) if isinstance(o, str)]
            node_count = len([o for o in outs if o.lower() not in ("direct", "auto-proxy")])
    except Exception:
        pass

if not active_node:
    active_node = "auto-proxy"

if override in ("true", "1"):
    clash_ok = True
elif override in ("false", "0"):
    clash_ok = False
elif mode in ("direct", "stopped"):
    clash_ok = False
else:
    clash_ok = False
    secret = "".join(read_txt(os.path.join(run_dir, "clash_secret"), "").split())
    if secret and api_url.startswith("http://"):
        try:
            req = urllib.request.Request(f"{api_url}/version", headers={"Authorization": f"Bearer {secret}"})
            with urllib.request.urlopen(req, timeout=0.6) as resp:
                clash_ok = (resp.status == 200)
        except Exception:
            clash_ok = False

payload = {
    "mode": mode,
    "state": state,
    "active_node": active_node,
    "node_count": int(node_count),
    "policy": policy,
    "clash_ok": bool(clash_ok),
    "updated_at": int(time.time()),
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(payload, f, ensure_ascii=False)
    f.write("\n")
PYEOF
    then
        rm -f "$tmp"
        return 0
    fi
    if (( EUID == 0 )) && command -v getent >/dev/null 2>&1 && getent group vpnstatus >/dev/null 2>&1; then
        chgrp vpnstatus "$tmp" || { rm -f "$tmp"; return 1; }
    fi
    chmod 0640 "$tmp" && mv -f "$tmp" "$SNAPSHOT_FILE" || { rm -f "$tmp"; return 1; }
}

_find_restore_bin() {
    local bin="$1" rbin=""
    case "$bin" in
        *ip*tables-nft)    rbin="${bin/%-nft/-nft-restore}" ;;
        *ip*tables-legacy) rbin="${bin/%-legacy/-legacy-restore}" ;;
        *iptables)         rbin="${bin/%iptables/iptables-restore}" ;;
        *ip6tables)        rbin="${bin/%ip6tables/ip6tables-restore}" ;;
    esac
    [[ -n "$rbin" ]] && command -v "$rbin" >/dev/null 2>&1 && printf '%s' "$rbin" || true
}

_ipv6_enabled() {
    local f
    for f in /proc/sys/net/ipv6/conf/*/disable_ipv6; do
        [[ -r "$f" && "$(<"$f")" == "0" ]] && return 0
    done
    return 1
}

_fail_killswitch() {
    echo "[vpn-ctl] CRITICAL: $1" >&2
    write_file_atomic "${RUN_VPN_DIR}/state" "KILLSWITCH_ERROR" || true
    write_status_snapshot "false" || true
    notify_desktop_user "host-vpn: Kill-Switch Error" "$2" "critical" 15000 || true
    exit 1
}

# D3 / ADP-01: honor VPN_FW_BACKEND / detect_fw_backend(); refuse nftables-only honestly until Phase 2.
detect_iptables_backend() {
    local fw_req="" candidates=() bin rbin probe="HOSTVPN_P_$$" ok base dir
    IPT4=""; IPT6=""; IPT4_RESTORE=""; IPT6_RESTORE=""; IPT_WAIT_ARGS=("-w" "5")

    if [[ -n "${VPN_IPTABLES_BIN:-}" ]]; then
        candidates=("$VPN_IPTABLES_BIN")
    else
        fw_req="$(detect_fw_backend 2>/dev/null || echo none)"
        if ! fw_backend_is_supported "$fw_req"; then
            echo "[vpn-ctl] ERROR: Firewall backend '${fw_req}' is unsupported in Phase 1 (native nftables lands in Phase 2)." >&2
            return 1
        fi
        case "$fw_req" in
            iptables-nft)    candidates=("iptables-nft" "iptables" "iptables-legacy") ;;
            iptables-legacy) candidates=("iptables-legacy" "iptables" "iptables-nft") ;;
            iptables)        candidates=("iptables" "iptables-nft" "iptables-legacy") ;;
            *)               return 1 ;;
        esac
        # Honor explicit VPN_FW_BACKEND strictly (no silent cross-backend fallback)
        if [[ "${VPN_FW_BACKEND:-auto}" != "auto" && -n "${VPN_FW_BACKEND:-}" ]]; then
            candidates=("$fw_req")
        fi
    fi

    for bin in "${candidates[@]}"; do
        command -v "$bin" >/dev/null 2>&1 || continue
        rbin="$(_find_restore_bin "$bin")"; ok=0
        if [[ -n "$rbin" ]]; then
            # Atomic xt_mark probe with xtables wait flag and zero live-table mutation
            if printf '*filter\n:%s - [0:0]\n-A %s -m mark --mark %s -j ACCEPT\nCOMMIT\n' "$probe" "$probe" "$FWMARK" \
                | "$rbin" -w 5 --noflush --test >/dev/null 2>&1; then
                ok=1; IPT_WAIT_ARGS=("-w" "5")
            elif printf '*filter\n:%s - [0:0]\n-A %s -m mark --mark %s -j ACCEPT\nCOMMIT\n' "$probe" "$probe" "$FWMARK" \
                | "$rbin" --noflush --test >/dev/null 2>&1; then
                ok=1; IPT_WAIT_ARGS=()
            fi
        else
            # Mock binary fallback (no companion *-restore binary)
            if is_truthy "${VPN_CTL_ALLOW_NONROOT_TEST:-0}" || is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
                "$bin" -w 5 -N "$probe" 2>/dev/null || "$bin" -N "$probe" 2>/dev/null || "$bin" -F "$probe" 2>/dev/null || true
                if "$bin" -w 5 -A "$probe" -m mark --mark "$FWMARK" -j ACCEPT 2>/dev/null; then
                    ok=1; IPT_WAIT_ARGS=("-w" "5")
                elif "$bin" -A "$probe" -m mark --mark "$FWMARK" -j ACCEPT 2>/dev/null; then
                    ok=1; IPT_WAIT_ARGS=()
                fi
                "$bin" -F "$probe" 2>/dev/null || true; "$bin" -X "$probe" 2>/dev/null || true
            fi
        fi
        if (( ok == 1 )); then
            IPT4="$bin"; IPT4_RESTORE="$rbin"
            if [[ -n "${VPN_IP6TABLES_BIN:-}" ]]; then
                IPT6="$VPN_IP6TABLES_BIN"
            else
                base="${bin##*/}"; dir=""; [[ "$bin" == */* ]] && dir="${bin%/*}/"
                IPT6="${dir}${base/iptables/ip6tables}"
            fi
            command -v "$IPT6" >/dev/null 2>&1 && IPT6_RESTORE="$(_find_restore_bin "$IPT6")" || IPT6=""
            return 0
        fi
    done
    return 1
}

ensure_backend_or_fail() {
    detect_iptables_backend || _fail_killswitch \
        "No supported iptables backend with xt_mark support found (nftables-only is unsupported until Phase 2)." \
        "Firewall backend unavailable or unsupported; inspect 'sudo vpn-ctl diag'."
}

_ipt_exec() {
    local bin="$1"; shift
    "$bin" "${IPT_WAIT_ARGS[@]}" "$@"
}

_ipt_commit() {
    # Atomic commit via *-restore -w 5 --noflush (line-by-line allowed only in mock test mode)
    local bin="$1" rbin="$2" payload="$3" table="filter" line chain
    if [[ -n "$rbin" ]]; then
        printf '%s\n' "$payload" | "$rbin" "${IPT_WAIT_ARGS[@]}" --noflush
        return $?
    fi
    if ! is_truthy "${VPN_CTL_ALLOW_NONROOT_TEST:-0}" && ! is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
        echo "[vpn-ctl] ERROR: Refusing non-atomic iptables commit without *-restore binary." >&2
        return 1
    fi
    local -a args
    while IFS= read -r line; do
        [[ -z "$line" || "$line" == "COMMIT" || "$line" == \#* ]] && continue
        if [[ "$line" == \** ]]; then table="${line#\*}"
        elif [[ "$line" == :* ]]; then
            chain="${line#:}"; chain="${chain%% *}"
            _ipt_exec "$bin" -t "$table" -N "$chain" 2>/dev/null || true
            _ipt_exec "$bin" -t "$table" -F "$chain"
        else
            read -r -a args <<< "$line"
            _ipt_exec "$bin" -t "$table" "${args[@]}"
        fi
    done <<< "$payload"
}

_flush_unlink_and_delete() {
    local bin="$1" table="$2" parent="$3" target="$4" i
    if [[ -n "$parent" ]]; then
        for ((i = 0; i < 20; i++)); do
            _ipt_exec "$bin" -t "$table" -D "$parent" -j "$target" 2>/dev/null || break
        done
    fi
    _ipt_exec "$bin" -t "$table" -F "$target" 2>/dev/null || true
    _ipt_exec "$bin" -t "$table" -X "$target" 2>/dev/null || true
}

_flush_and_unlink() {
    local bin="$1" table="$2" parent="$3" target="$4" i
    for ((i = 0; i < 20; i++)); do
        _ipt_exec "$bin" -t "$table" -D "$parent" -j "$target" 2>/dev/null || break
    done
    _ipt_exec "$bin" -t "$table" -F "$target" 2>/dev/null || true
}

_ensure_jump_pos1() {
    # Insert at pos 1 before removing stale duplicates so protection never drops
    local bin="$1" table="$2" parent="$3" target="$4" first num idx
    first="$(_ipt_exec "$bin" -t "$table" -S "$parent" 1 2>/dev/null || true)"
    [[ "$first" == "-A ${parent} -j ${target}" ]] || _ipt_exec "$bin" -t "$table" -I "$parent" 1 -j "$target"
    local -a dups=()
    while read -r num _rest; do
        [[ "$num" =~ ^[0-9]+$ ]] && (( num > 1 )) && dups+=("$num")
    done < <(_ipt_exec "$bin" -t "$table" -L "$parent" --line-numbers -n 2>/dev/null | grep -E "^[0-9]+[[:space:]]+${target}([[:space:]]|$)" || true)
    for ((idx = ${#dups[@]} - 1; idx >= 0; idx--)); do
        _ipt_exec "$bin" -t "$table" -D "$parent" "${dups[idx]}" 2>/dev/null || true
    done
}

_fwmark_rule() {
    command -v ip >/dev/null 2>&1 || return 0
    local op="$1" fam i
    for fam in "" "-6"; do
        for ((i = 0; i < 20; i++)); do
            ip $fam rule del fwmark "$FWMARK" lookup main 2>/dev/null || break
        done
        [[ "$op" == "add" ]] && ip $fam rule add fwmark "$FWMARK" lookup main pref 100 2>/dev/null || true
    done
}
ensure_fwmark_routing() { _fwmark_rule add; }
clear_fwmark_routing()  { _fwmark_rule del; }

_restore_rp_filter() {
    is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" && return 0
    command -v sysctl >/dev/null 2>&1 || return 0
    if [[ -r "$RP_FILTER_ORIG_FILE" ]]; then
        local orig; orig="$(read_state_file "$RP_FILTER_ORIG_FILE" "")"
        [[ "$orig" =~ ^[0-2]$ ]] && sysctl -w "net.ipv4.conf.all.rp_filter=${orig}" >/dev/null 2>&1 || true
        rm -f "$RP_FILTER_ORIG_FILE"
    fi
    if [[ -r "$RP_FILTER_BR_ORIG_FILE" ]]; then
        local iface val
        while IFS='=' read -r iface val || [[ -n "$iface" ]]; do
            is_valid_iface "$iface" && [[ "$val" =~ ^[0-2]$ ]] || continue
            [[ -e "/proc/sys/net/ipv4/conf/${iface}/rp_filter" ]] || continue
            sysctl -w "net.ipv4.conf.${iface}.rp_filter=${val}" >/dev/null 2>&1 || true
        done < "$RP_FILTER_BR_ORIG_FILE"
        rm -f "$RP_FILTER_BR_ORIG_FILE"
    fi
}

# CTL-11: flush, unlink, and delete ALL 8 HOSTVPN_* chains (-X) cleanly
clear_killswitch_rules() {
    local delete_chains="${1:-0}"
    # Always clean up fwmark routing, DNS, and rp_filter even if iptables is broken
    clear_fwmark_routing; dns_revert_tun "$TUN_IFACE" || true; _restore_rp_filter
    ensure_backend_or_fail
    _acquire_bs_fw_lock
    rm -f "$BS_LOCK_FILE"
    if (( delete_chains == 1 )); then
        _flush_unlink_and_delete "$IPT4" filter OUTPUT "$OUT_CHAIN"
        _flush_unlink_and_delete "$IPT4" filter "" "$BS_CHAIN"
        _flush_unlink_and_delete "$IPT4" filter FORWARD "$FWD_CHAIN"
        _flush_unlink_and_delete "$IPT4" mangle FORWARD "$MSS_CHAIN"
        _flush_unlink_and_delete "$IPT4" nat OUTPUT "$DNS_NAT_CHAIN"
        _flush_unlink_and_delete "$IPT4" nat POSTROUTING "$MASQ_CHAIN"
        if [[ -n "$IPT6" ]]; then
            _flush_unlink_and_delete "$IPT6" filter OUTPUT "$OUT6_CHAIN"
            _flush_unlink_and_delete "$IPT6" filter FORWARD "$FWD6_CHAIN"
            _flush_unlink_and_delete "$IPT6" mangle FORWARD "$MSS_CHAIN"
        fi
    else
        _flush_and_unlink "$IPT4" filter OUTPUT "$OUT_CHAIN"
        _ipt_exec "$IPT4" -t filter -F "$BS_CHAIN" 2>/dev/null || true
        _flush_and_unlink "$IPT4" filter FORWARD "$FWD_CHAIN"
        _flush_and_unlink "$IPT4" mangle FORWARD "$MSS_CHAIN"
        _flush_and_unlink "$IPT4" nat OUTPUT "$DNS_NAT_CHAIN"
        _flush_and_unlink "$IPT4" nat POSTROUTING "$MASQ_CHAIN"
        if [[ -n "$IPT6" ]]; then
            _flush_and_unlink "$IPT6" filter OUTPUT "$OUT6_CHAIN"
            _flush_and_unlink "$IPT6" filter FORWARD "$FWD6_CHAIN"
            _flush_and_unlink "$IPT6" mangle FORWARD "$MSS_CHAIN"
        fi
    fi
    _release_bs_fw_lock
}

_bs_state_file() { printf '%s' "$BS_LOCK_FILE"; }

_is_bootstrap_active() {
    local sf; sf="$(_bs_state_file)"
    [[ -r "$sf" ]] || return 1
    local pid="" ts="" ttl="" now=""
    read -r pid ts ttl < "$sf" || return 1
    [[ "$pid" =~ ^[0-9]+$ && "$ts" =~ ^[0-9]+$ ]] || { rm -f "$sf"; return 1; }
    [[ "$ttl" =~ ^[0-9]+$ ]] || ttl="$BOOTSTRAP_TTL"
    printf -v now '%(%s)T' -1
    # Handle both expiration and backward NTP clock jumps (CTL-02)
    if (( now < ts || now - ts >= ttl )) || ! kill -0 "$pid" 2>/dev/null; then
        rm -f "$sf"; return 1
    fi
    return 0
}

# ST-G8: normalize host-address CIDR (e.g. 172.17.0.1/16) to canonical network CIDR
_normalize_ipv4_cidr() {
    local cidr="$1"
    if [[ "$cidr" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)/([0-9]+)$ ]]; then
        local a="${BASH_REMATCH[1]}" b="${BASH_REMATCH[2]}" c="${BASH_REMATCH[3]}" d="${BASH_REMATCH[4]}" p="${BASH_REMATCH[5]}"
        if (( 10#$a <= 255 && 10#$b <= 255 && 10#$c <= 255 && 10#$d <= 255 && 10#$p <= 32 )); then
            local ip_i=$(( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d )) m=0
            (( 10#$p > 0 )) && m=$(( (0xFFFFFFFF << (32 - 10#$p)) & 0xFFFFFFFF ))
            local net=$(( ip_i & m ))
            printf '%d.%d.%d.%d/%d\n' $(( (net >> 24) & 255 )) $(( (net >> 16) & 255 )) $(( (net >> 8) & 255 )) $(( net & 255 )) "$((10#$p))"
            return 0
        fi
    fi
    return 1
}

_collect_bridges() {
    BRIDGE_IFACES=(); BRIDGE_CIDRS=()
    [[ "${DOCKER_MODE,,}" != "off" ]] || return 0
    local iface cidr net; local -A seen_i=() seen_c=()
    while read -r iface cidr; do
        [[ -n "$iface" && -n "$cidr" && "$iface" != "br-lan" ]] || continue
        [[ -n "${seen_i[$iface]+x}" ]] || { seen_i[$iface]=1; BRIDGE_IFACES+=("$iface"); }
        # Only feed IPv4 CIDRs to IPv4 MASQUERADE chain
        if [[ "$cidr" == *.* ]] && net="$(_normalize_ipv4_cidr "$cidr")"; then
            [[ -n "${seen_c[$net]+x}" ]] || { seen_c[$net]=1; BRIDGE_CIDRS+=("$net"); }
        fi
    done < <(detect_docker_bridges)
    if (( ${#BRIDGE_IFACES[@]} == 0 )) && [[ "${DOCKER_MODE,,}" == "tunnel" ]]; then
        BRIDGE_CIDRS=("172.16.0.0/12" "10.88.0.0/16" "192.168.122.0/24")
    fi
}

_apply_bridge_rp_filter() {
    is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" && return 0
    command -v sysctl >/dev/null 2>&1 || return 0
    local all_rp iface br_rp saved=""
    all_rp="$(sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null || echo "")"
    if [[ "$all_rp" == "1" ]]; then
        [[ -f "$RP_FILTER_ORIG_FILE" ]] || write_file_atomic "$RP_FILTER_ORIG_FILE" "$all_rp"
        sysctl -w net.ipv4.conf.all.rp_filter=2 >/dev/null 2>&1 || true
    fi
    is_valid_iface "$TUN_IFACE" && sysctl -w "net.ipv4.conf.${TUN_IFACE}.rp_filter=2" >/dev/null 2>&1 || true
    for iface in "${BRIDGE_IFACES[@]}"; do
        is_valid_iface "$iface" || continue
        [[ -e "/proc/sys/net/ipv4/conf/${iface}/rp_filter" ]] || continue
        if [[ ! -f "$RP_FILTER_BR_ORIG_FILE" ]]; then
            br_rp="$(sysctl -n "net.ipv4.conf.${iface}.rp_filter" 2>/dev/null || echo "")"
            [[ "$br_rp" =~ ^[0-2]$ ]] && saved+="${iface}=${br_rp}"$'\n'
        fi
        sysctl -w "net.ipv4.conf.${iface}.rp_filter=2" >/dev/null 2>&1 || true
    done
    if [[ -n "$saved" && ! -f "$RP_FILTER_BR_ORIG_FILE" ]]; then
        write_file_atomic "$RP_FILTER_BR_ORIG_FILE" "${saved%$'\n'}"
    fi
}

# CTL-09 / D6: validate single CIDR strictly; reject 0.0.0.0/0, ::/0, invalid octets/masks,
# hostnames, metadata IPs, and public prefixes. Prints normalized CIDR matching family ("4"|"6").
_validate_lan_cidr() {
    local fam="$1" entry="$2"
    entry="${entry#"${entry%%[![:space:]]*}"}"
    entry="${entry%"${entry##*[![:space:]]}"}"
    [[ -n "$entry" && "$entry" != *[[:space:]]* && "$entry" != *"*"* && "$entry" != *"?"* ]] || return 1
    [[ "$entry" =~ ^[0-9a-fA-F.:]+(/[0-9]{1,3})?$ ]] || return 1
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$fam" "$entry" <<'PYEOF'
import ipaddress, sys
fam, raw = sys.argv[1], sys.argv[2]
try:
    net = ipaddress.ip_network(raw, strict=False)
except Exception:
    sys.exit(1)
if fam == "4":
    if net.version != 4 or net.prefixlen == 0:
        sys.exit(1)
    allowed = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("169.254.0.0/16"),
    ]
    meta = [
        ipaddress.ip_network("169.254.169.254/32"),
        ipaddress.ip_network("169.254.170.2/32"),
        ipaddress.ip_network("169.254.169.250/32"),
        ipaddress.ip_network("169.254.169.253/32"),
        ipaddress.ip_network("100.100.100.200/32"),
    ]
    if not any(net.subnet_of(a) for a in allowed):
        sys.exit(1)
    if any(net == m or net.subnet_of(m) for m in meta):
        sys.exit(1)
    print(str(net))
elif fam == "6":
    if net.version != 6 or net.prefixlen == 0:
        sys.exit(1)
    allowed6 = [
        ipaddress.ip_network("fe80::/10"),
        ipaddress.ip_network("fc00::/7"),
    ]
    meta6 = [ipaddress.ip_network("fd00:ec2::254/128")]
    if not any(net.subnet_of(a) for a in allowed6):
        sys.exit(1)
    if any(net == m or net.subnet_of(m) for m in meta6):
        sys.exit(1)
    print(str(net))
else:
    sys.exit(1)
PYEOF
        return $?
    fi
    # Pure-Bash strict IPv4 fallback when python3 is unavailable
    [[ "$fam" == "4" ]] || return 1
    local ip_part="$entry" prefix="32"
    if [[ "$entry" == */* ]]; then
        ip_part="${entry%%/*}"
        prefix="${entry#*/}"
        [[ "$prefix" != */* && "$prefix" =~ ^[0-9]{1,2}$ ]] || return 1
        (( 10#$prefix >= 8 && 10#$prefix <= 32 )) || return 1
    fi
    is_valid_ipv4 "$ip_part" || return 1
    local norm a b c d p
    norm="$(_normalize_ipv4_cidr "${ip_part}/${prefix}")" || return 1
    [[ "$norm" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)/([0-9]+)$ ]] || return 1
    a="${BASH_REMATCH[1]}" b="${BASH_REMATCH[2]}" c="${BASH_REMATCH[3]}" d="${BASH_REMATCH[4]}" p="${BASH_REMATCH[5]}"
    if (( a == 10 && p >= 8 )) \
        || (( a == 172 && b >= 16 && b <= 31 && p >= 12 )) \
        || (( a == 192 && b == 168 && p >= 16 )) \
        || (( a == 169 && b == 254 && p >= 16 )); then
        case "$norm" in
            169.254.169.254/32|169.254.170.2/32|169.254.169.250/32|169.254.169.253/32|100.100.100.200/32)
                return 1 ;;
        esac
        printf '%s\n' "$norm"
        return 0
    fi
    return 1
}

_emit_metadata_rejects() {
    local fam="$1" chain="$2" cidr
    if [[ "$fam" == "4" ]]; then
        for cidr in "${ALL_V4_META_CIDRS[@]}"; do
            printf -- '-A %s -d %s -j REJECT --reject-with icmp-admin-prohibited\n' "$chain" "$cidr"
        done
    else
        for cidr in "${ALL_V6_META_CIDRS[@]}"; do
            printf -- '-A %s -d %s -j REJECT --reject-with icmp6-adm-prohibited\n' "$chain" "$cidr"
        done
    fi
}

_emit_lan_rules() {
    local fam="$1" chain="$2" raw_entry norm valid_any=0
    [[ "$ALLOW_LAN" == "1" ]] || return 0
    if [[ -n "$LAN_ALLOW_CIDRS" ]]; then
        local -a entries=()
        local -
        local IFS=','
        set -f
        read -r -a entries <<< "$LAN_ALLOW_CIDRS"
        unset IFS
        for raw_entry in "${entries[@]}"; do
            # Trim spaces strictly without globbing
            raw_entry="${raw_entry#"${raw_entry%%[![:space:]]*}"}"
            raw_entry="${raw_entry%"${raw_entry##*[![:space:]]}"}"
            [[ -n "$raw_entry" ]] || continue
            if [[ ( "$fam" == "4" && "$raw_entry" == *:* ) || ( "$fam" == "6" && "$raw_entry" == *.* && "$raw_entry" != *:* ) ]]; then
                continue
            fi
            if norm="$(_validate_lan_cidr "$fam" "$raw_entry")"; then
                valid_any=1
                printf -- '-A %s -d %s -j ACCEPT\n' "$chain" "$norm"
            else
                echo "[vpn-ctl] WARNING: Rejecting disallowed/invalid VPN_LAN_ALLOW_CIDRS entry '${raw_entry}' (IPv${fam})." >&2
            fi
        done
        if [[ "$fam" == "4" ]] && (( valid_any == 0 )); then
            echo "[vpn-ctl] WARNING: VPN_LAN_ALLOW_CIDRS contains no valid IPv4 private CIDRs; emitting no IPv4 LAN allow rules." >&2
        fi
        return 0
    elif [[ "$fam" == "4" ]]; then
        # Default preserves RFC1918 + link-local (all 5 IPv4 metadata CIDRs already REJECTed above)
        for norm in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16; do
            printf -- '-A %s -d %s -j ACCEPT\n' "$chain" "$norm"
        done
    else
        for norm in fe80::/10 fc00::/7; do
            printf -- '-A %s -d %s -j ACCEPT\n' "$chain" "$norm"
        done
    fi
}

# F-P0-08 / RT-10 / CTL-08: ALWAYS emit fail-closed FORWARD chain with metadata REJECTs at top.
_emit_fwd_chain() {
    local fam="$1" chain="$2" rej="$3" iface dst
    local -a guard_ifaces=()
    printf ':%s - [0:0]\n' "$chain"
    _emit_metadata_rejects "$fam" "$chain"

    if [[ "$fam" == "6" && "$IPV6_MODE" == "block" ]]; then
        printf -- '-A %s -p tcp -j REJECT --reject-with tcp-reset\n' "$chain"
        printf -- '-A %s -j REJECT --reject-with %s\n' "$chain" "$rej"
        return 0
    fi

    if [[ "${DOCKER_MODE,,}" == "off" ]]; then
        printf -- '-A %s -j REJECT --reject-with %s\n' "$chain" "$rej"
        return 0
    fi

    # Never hijack host physical LAN bridge br-lan into container rules
    printf -- '-A %s -i br-lan -j RETURN\n' "$chain"

    if (( ${#BRIDGE_IFACES[@]} > 0 )); then
        guard_ifaces=("${BRIDGE_IFACES[@]}")
        for iface in "${guard_ifaces[@]}"; do
            printf -- '-A %s -i %s -o %s -j ACCEPT\n' "$chain" "$iface" "$TUN_IFACE"
            printf -- '-A %s -i %s -o %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n' "$chain" "$TUN_IFACE" "$iface"
            # Return bridge-to-bridge traffic to Docker's own isolation rules
            for dst in "${guard_ifaces[@]}"; do
                printf -- '-A %s -i %s -o %s -j RETURN\n' "$chain" "$iface" "$dst"
            done
            printf -- '-A %s -i %s -j REJECT --reject-with %s\n' "$chain" "$iface" "$rej"
        done
    fi

    # Always cover late-starting container/VM bridge families (0ms boot leak window)
    for iface in "${WILDCARD_BRIDGES[@]}"; do
        printf -- '-A %s -i %s -o %s -j ACCEPT\n' "$chain" "$iface" "$TUN_IFACE"
        printf -- '-A %s -i %s -o %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n' "$chain" "$TUN_IFACE" "$iface"
        printf -- '-A %s -i %s -j REJECT --reject-with %s\n' "$chain" "$iface" "$rej"
    done

    # Fail-closed catch-all for any unlisted non-TUN forwarded egress
    [[ "$fam" == "6" ]] && printf -- '-A %s -p tcp -j REJECT --reject-with tcp-reset\n' "$chain"
    printf -- '-A %s -j REJECT --reject-with %s\n' "$chain" "$rej"
}

_sync_bridge_jumps_and_mss() {
    local bin="$1" rbin="$2" fwd_ch="$3" has_masq="$4"
    # F-P0-08: ALWAYS link fail-closed HOSTVPN_FWD / HOSTVPN_FWD6 at pos 1
    _ensure_jump_pos1 "$bin" filter FORWARD "$fwd_ch" || return 1
    if (( has_masq == 1 && ${#BRIDGE_CIDRS[@]} > 0 )); then
        _ensure_jump_pos1 "$bin" nat POSTROUTING "$MASQ_CHAIN" || return 1
    elif (( has_masq == 1 )); then
        _flush_and_unlink "$bin" nat POSTROUTING "$MASQ_CHAIN"
    fi
    if [[ "$fwd_ch" == "$FWD_CHAIN" || "$IPV6_MODE" == "tunnel" ]]; then
        local mss=$'*mangle\n:'"${MSS_CHAIN}"$' - [0:0]\n-A '"${MSS_CHAIN} -o ${TUN_IFACE} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"$'\nCOMMIT'
        _ipt_commit "$bin" "$rbin" "$mss" 2>/dev/null && _ensure_jump_pos1 "$bin" mangle FORWARD "$MSS_CHAIN" || true
    else
        _flush_and_unlink "$bin" mangle FORWARD "$MSS_CHAIN"
    fi
}

apply_strict_rules() {
    _validate_runtime_config || _fail_killswitch "Invalid runtime configuration." "Invalid VPN configuration; inspect 'sudo vpn-ctl diag'."
    ensure_backend_or_fail
    [[ -z "$IPT6" ]] && _ipv6_enabled && _fail_killswitch \
        "ip6tables backend unavailable while IPv6 is enabled; failing closed." \
        "ip6tables unavailable while IPv6 is enabled; inspect 'sudo vpn-ctl diag'."
    ensure_fwmark_routing

    local ts_on=0 bs_on=0 net_cidr bs_hdr="" masq_blk="" ts4="" ts6="" meta4 lan4 lan6 fwd4 fwd6 t nd6=""
    if [[ "${COEXIST_VPN,,}" == "safe" ]] && detect_foreign_vpns | grep -q '^tailscale'; then
        ts_on=1
    fi
    # CTL-10 / ADP-08: strictly scope Tailscale CGNAT & ULA to -o tailscale+ (only when UP)
    if (( ts_on == 1 )); then
        ts4="-A ${OUT_CHAIN} -o tailscale+ -d 100.64.0.0/10 -j ACCEPT"$'\n'
        ts6="-A ${OUT6_CHAIN} -o tailscale+ -d fd7a:115c:a1e0::/48 -j ACCEPT"$'\n'
    fi

    _collect_bridges
    _acquire_bs_fw_lock
    _is_bootstrap_active && bs_on=1
    if (( bs_on == 1 )); then
        _ipt_exec "$IPT4" -t filter -N "$BS_CHAIN" 2>/dev/null || true
    else
        bs_hdr=":${BS_CHAIN} - [0:0]"$'\n'
    fi

    meta4="$(_emit_metadata_rejects 4 "$OUT_CHAIN")"$'\n'
    lan4="$(_emit_lan_rules 4 "$OUT_CHAIN")"; [[ -n "$lan4" ]] && lan4+=$'\n'
    fwd4="$(_emit_fwd_chain 4 "$FWD_CHAIN" icmp-admin-prohibited)"$'\n'
    if (( ${#BRIDGE_CIDRS[@]} > 0 )); then
        masq_blk=":${MASQ_CHAIN} - [0:0]"$'\n'
        for net_cidr in "${BRIDGE_CIDRS[@]}"; do
            masq_blk+="-A ${MASQ_CHAIN} -s ${net_cidr} -o ${TUN_IFACE} -j MASQUERADE"$'\n'
        done
    fi

    # F-P0-01 / RT-01: ALL 5 IPv4 metadata REJECTs sit strictly ABOVE fwmark 0xff, HOSTVPN_BS, and LAN rules.
    local v4_rules="*filter
${bs_hdr}:${OUT_CHAIN} - [0:0]
${meta4}-A ${OUT_CHAIN} -o ${TUN_IFACE} -j ACCEPT
-A ${OUT_CHAIN} -m mark --mark ${FWMARK} -j ACCEPT
-A ${OUT_CHAIN} -o lo -j ACCEPT
-A ${OUT_CHAIN} -p udp --sport 68 --dport 67 -d 255.255.255.255 -j ACCEPT
-A ${OUT_CHAIN} -j ${BS_CHAIN}
-A ${OUT_CHAIN} -p udp --dport 53 -j REJECT --reject-with icmp-admin-prohibited
-A ${OUT_CHAIN} -p tcp --dport 53 -j REJECT --reject-with icmp-admin-prohibited
-A ${OUT_CHAIN} -p tcp --dport 853 -j REJECT --reject-with icmp-admin-prohibited
-A ${OUT_CHAIN} -p udp --dport 853 -j REJECT --reject-with icmp-admin-prohibited
${lan4}${ts4}-A ${OUT_CHAIN} -j REJECT --reject-with icmp-admin-prohibited
${fwd4}COMMIT
*nat
:${DNS_NAT_CHAIN} - [0:0]
-A ${DNS_NAT_CHAIN} -m mark --mark ${FWMARK} -j RETURN
-A ${DNS_NAT_CHAIN} -o ${TUN_IFACE} -j RETURN
-A ${DNS_NAT_CHAIN} -d 127.0.0.1 -j RETURN
-A ${DNS_NAT_CHAIN} -p udp --dport 53 -j REDIRECT --to-ports ${DNS_LISTEN_PORT}
-A ${DNS_NAT_CHAIN} -p tcp --dport 53 -j REDIRECT --to-ports ${DNS_LISTEN_PORT}
${masq_blk}COMMIT"

    # CTL-05: explicit error handling invokes _fail_killswitch on ANY IPv4 or IPv6 failure
    if ! _ipt_commit "$IPT4" "$IPT4_RESTORE" "$v4_rules"; then
        _release_bs_fw_lock
        _fail_killswitch "Atomic IPv4 kill-switch commit failed." "IPv4 kill-switch commit failed; inspect 'sudo vpn-ctl diag'."
    fi
    _release_bs_fw_lock
    if ! _ensure_jump_pos1 "$IPT4" filter OUTPUT "$OUT_CHAIN" \
        || ! _ensure_jump_pos1 "$IPT4" nat OUTPUT "$DNS_NAT_CHAIN" \
        || ! _sync_bridge_jumps_and_mss "$IPT4" "$IPT4_RESTORE" "$FWD_CHAIN" 1; then
        _fail_killswitch "Failed linking IPv4 kill-switch chains." "IPv4 kill-switch chain link failed; inspect 'sudo vpn-ctl diag'."
    fi
    _apply_bridge_rp_filter

    # D2 / CTL-05: atomic IPv6 kill-switch (default VPN_IPV6_MODE=block via fast REJECT)
    if [[ -n "$IPT6" ]]; then
        local meta6 v6_rules
        meta6="$(_emit_metadata_rejects 6 "$OUT6_CHAIN")"$'\n'
        fwd6="$(_emit_fwd_chain 6 "$FWD6_CHAIN" icmp6-adm-prohibited)"$'\n'
        if [[ "$IPV6_MODE" == "block" ]]; then
            v6_rules="*filter
:${OUT6_CHAIN} - [0:0]
${meta6}-A ${OUT6_CHAIN} -o lo -j ACCEPT
-A ${OUT6_CHAIN} -p tcp -j REJECT --reject-with tcp-reset
-A ${OUT6_CHAIN} -j REJECT --reject-with icmp6-adm-prohibited
${fwd6}COMMIT"
        else
            for t in 133 134 135 136; do
                nd6+="-A ${OUT6_CHAIN} -p ipv6-icmp --icmpv6-type ${t} -d ff02::/16 -j ACCEPT"$'\n'
                nd6+="-A ${OUT6_CHAIN} -p ipv6-icmp --icmpv6-type ${t} -d fe80::/10 -j ACCEPT"$'\n'
            done
            lan6="$(_emit_lan_rules 6 "$OUT6_CHAIN")"; [[ -n "$lan6" ]] && lan6+=$'\n'
            v6_rules="*filter
:${OUT6_CHAIN} - [0:0]
${meta6}-A ${OUT6_CHAIN} -o ${TUN_IFACE} -j ACCEPT
-A ${OUT6_CHAIN} -m mark --mark ${FWMARK} -j ACCEPT
-A ${OUT6_CHAIN} -o lo -j ACCEPT
${nd6}-A ${OUT6_CHAIN} -p udp --sport 546 --dport 547 -d ff02::/16 -j ACCEPT
-A ${OUT6_CHAIN} -p udp --sport 546 --dport 547 -d fe80::/10 -j ACCEPT
-A ${OUT6_CHAIN} -p udp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited
-A ${OUT6_CHAIN} -p tcp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited
-A ${OUT6_CHAIN} -p tcp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited
-A ${OUT6_CHAIN} -p udp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited
${lan6}${ts6}-A ${OUT6_CHAIN} -p tcp -j REJECT --reject-with tcp-reset
-A ${OUT6_CHAIN} -j REJECT --reject-with icmp6-adm-prohibited
${fwd6}COMMIT"
        fi
        if ! _ipt_commit "$IPT6" "$IPT6_RESTORE" "$v6_rules" \
            || ! _ensure_jump_pos1 "$IPT6" filter OUTPUT "$OUT6_CHAIN" \
            || ! _sync_bridge_jumps_and_mss "$IPT6" "$IPT6_RESTORE" "$FWD6_CHAIN" 0; then
            _fail_killswitch "Atomic IPv6 kill-switch commit/link failed." "IPv6 kill-switch failed; inspect 'sudo vpn-ctl diag'."
        fi
    fi

    if is_tun_present "$TUN_IFACE" || is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
        dns_activate_tun "$TUN_IFACE" "$TUN_DNS" || true
    fi
}

close_clash_connections() { _clash_curl 1 -X DELETE "${CLASH_API_URL}/connections" >/dev/null 2>&1 || true; }

# CTL-04: safely flush kernel conntrack entries on node/mode switches (+ Clash fallback)
_flush_conntrack() {
    close_clash_connections
    is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" && return 0
    if command -v conntrack >/dev/null 2>&1; then
        conntrack -F >/dev/null 2>&1 || echo "[vpn-ctl] WARNING: conntrack -F failed; relied on Clash connection close." >&2
    fi
}

clear_singbox_cache() { rm -f "${STATE_DIR}/cache.db" "${STATE_DIR}/cache.db-wal" "${STATE_DIR}/cache.db-shm" 2>/dev/null || true; }

wait_for_clash_api() {
    local max_attempts="${1:-35}" i
    for ((i = 0; i < max_attempts; i++)); do
        _clash_curl 1 "${CLASH_API_URL}/proxies" >/dev/null 2>&1 && return 0
        sleep 0.15
    done
    return 1
}

_restart_singbox_clean_cache() {
    # Never unlink cache.db while old sing-box still holds it open (CM-03)
    init_stop_singbox || true; clear_singbox_cache; init_start_singbox
}

_post_start_wait_and_dns() {
    # CTL-07: shared across systemd ExecStartPost AND non-systemd backends
    local mode i tun_up=0
    mode="$(read_state_file "${RUN_VPN_DIR}/mode" "${VPN_FAIL_MODE:-strict}")"
    [[ "$mode" == "strict" || "$mode" == "fallback" ]] || return 0
    for ((i = 0; i < 15; i++)); do
        if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" || is_tun_present "$TUN_IFACE"; then tun_up=1; break; fi
        ! is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" && ! init_is_singbox_running && return 0
        sleep 0.2
    done
    if (( tun_up == 1 )); then
        ! is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" && command -v sysctl >/dev/null 2>&1 \
            && is_valid_iface "$TUN_IFACE" \
            && sysctl -w "net.ipv4.conf.${TUN_IFACE}.rp_filter=2" >/dev/null 2>&1 || true
        dns_activate_tun "$TUN_IFACE" "$TUN_DNS" || true
    fi
}

_active_config_has_tun() {
    local cfg_path="${STATE_DIR}/config.active.json"
    [[ -f "$cfg_path" && -r "$cfg_path" ]] && command -v python3 >/dev/null 2>&1 || return 1
    python3 - "$cfg_path" <<'PYEOF'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        cfg = json.load(f)
except Exception:
    sys.exit(1)
sys.exit(0 if any(isinstance(i, dict) and i.get("type") == "tun" for i in (cfg.get("inbounds") or [])) else 1)
PYEOF
}

_active_config_default_node() {
    local cfg_path="${STATE_DIR}/config.active.json"
    [[ -f "$cfg_path" && -r "$cfg_path" ]] && command -v python3 >/dev/null 2>&1 || return 1
    python3 - "$cfg_path" <<'PYEOF'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        cfg = json.load(f)
    sel = next((ob for ob in (cfg.get("outbounds") or []) if isinstance(ob, dict) and ob.get("tag") == "proxy-select"), None)
    val = str((sel or {}).get("default") or "").strip()
    if val:
        print(val)
        sys.exit(0)
except Exception:
    pass
sys.exit(1)
PYEOF
}

_ensure_tun_inbound_offline() {
    # CTL-03: deterministically rebuild tun-in in config.active.json when switching proxy -> strict/fallback offline
    local cfg_path="${STATE_DIR}/config.active.json"
    [[ -f "$cfg_path" && -r "$cfg_path" ]] && command -v python3 >/dev/null 2>&1 || return 1
    python3 - "$cfg_path" "$TUN_IFACE" "$TUN_ADDRESS" "$TUN_STACK" "$TUN_MTU" "$ALLOW_LAN" "$LAN_ALLOW_CIDRS" "$IPV6_MODE" <<'PYEOF'
import ipaddress, json, os, sys, tempfile

cfg_path, iface, addr_raw, stack, mtu_raw, allow_lan, lan_raw, ipv6_mode = sys.argv[1:9]
try:
    mtu = max(1200, min(1500, int(mtu_raw)))
except Exception:
    mtu = 1280
if stack not in ("mixed", "system", "gvisor"):
    stack = "mixed"
with open(cfg_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)
inbounds = list(cfg.get("inbounds") or [])
if any(isinstance(i, dict) and i.get("type") == "tun" for i in inbounds):
    sys.exit(0)

addrs = [a.strip() for a in addr_raw.split(",") if a.strip()] or ["198.18.0.1/30"]
excludes = []
meta_reject = [
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("169.254.170.2/32"),
    ipaddress.ip_network("169.254.169.250/32"),
    ipaddress.ip_network("169.254.169.253/32"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
]
if allow_lan == "1":
    raw_list = [x.strip() for x in lan_raw.split(",") if x.strip()] or [
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fe80::/10", "fc00::/7"
    ]
    allowed_v4 = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")]
    allowed_v6 = [ipaddress.ip_network(x) for x in ("fe80::/10", "fc00::/7")]
    for raw in raw_list:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except Exception:
            continue
        if net.prefixlen == 0:
            continue
        if net.version == 4 and any(net.subnet_of(a) for a in allowed_v4):
            cur = [net]
            for m in meta_reject:
                if m.version != 4:
                    continue
                nxt = []
                for c in cur:
                    nxt.extend(c.address_exclude(m) if m.subnet_of(c) else ([] if c.subnet_of(m) else [c]))
                cur = nxt
            excludes.extend(str(c) for c in cur)
        elif net.version == 6 and any(net.subnet_of(a) for a in allowed_v6):
            cur = [net]
            for m in meta_reject:
                if m.version != 6:
                    continue
                nxt = []
                for c in cur:
                    nxt.extend(c.address_exclude(m) if m.subnet_of(c) else ([] if c.subnet_of(m) else [c]))
                cur = nxt
            excludes.extend(str(c) for c in cur)

tun_in = {
    "type": "tun",
    "tag": "tun-in",
    "interface_name": iface,
    "address": addrs,
    "mtu": mtu,
    "auto_route": True,
    "strict_route": True,
    "stack": stack,
}
if excludes:
    tun_in["route_exclude_address"] = excludes
inbounds.insert(0, tun_in)
cfg["inbounds"] = inbounds

if ipv6_mode == "block":
    dns = cfg.setdefault("dns", {})
    dns["strategy"] = "ipv4_only"
    route = cfg.setdefault("route", {})
    rules = list(route.get("rules") or [])
    if not any(isinstance(r, dict) and r.get("ip_version") == 6 and r.get("action") == "reject" for r in rules):
        rules.append({"ip_version": 6, "action": "reject"})
    route["rules"] = rules

fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(cfg_path)), prefix=".config.tun.")
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, cfg_path)
except Exception:
    try: os.unlink(tmp)
    except OSError: pass
    raise
PYEOF
}

_ensure_tun_for_mode() {
    # Rebuild config.active.json with tun-in when coming from proxy mode or tun-in is absent (CTL-03)
    local prev_mode="${1:-}"
    if [[ "$prev_mode" != "proxy" ]] && _active_config_has_tun; then
        return 0
    fi
    if [[ -f "${STATE_DIR}/config.pre-proxy.json" ]] && [[ "$prev_mode" == "proxy" ]]; then
        if python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if any(isinstance(i,dict) and i.get("type")=="tun" for i in (d.get("inbounds") or [])) else 1)' "${STATE_DIR}/config.pre-proxy.json" 2>/dev/null; then
            local tmp
            tmp="$(mktemp "${STATE_DIR}/.config.restore.XXXXXX")" || return 1
            if cp "${STATE_DIR}/config.pre-proxy.json" "$tmp" && chmod 0600 "$tmp" && mv -f "$tmp" "${STATE_DIR}/config.active.json"; then
                rm -f "${STATE_DIR}/config.pre-proxy.json"
                sync_active_config_runtime || true
                return 0
            fi
            rm -f "$tmp"
        fi
    fi
    if command -v python3 >/dev/null 2>&1 && [[ -r "$UPDATER_BIN" ]]; then
        python3 "$UPDATER_BIN" --once >/dev/null 2>&1 || true
    fi
    _active_config_has_tun && return 0
    _ensure_tun_inbound_offline
}

_probe_selected_egress() {
    if [[ "$(read_state_file "${RUN_VPN_DIR}/mode" "strict")" == "proxy" ]]; then
        local url code
        for url in "https://www.gstatic.com/generate_204" "https://cp.cloudflare.com/generate_204"; do
            code="$(curl -4 -sS --max-time 4 -x "http://127.0.0.1:${MIXED_PORT}" -o /dev/null -w '%{http_code}' -- "$url" 2>/dev/null || echo 000)"
            [[ "$code" == "204" ]] && return 0
        done
        return 1
    fi
    is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" || is_tun_present "$TUN_IFACE" || return 1
    probe_l7_204 4
}

write_status_env() {
    # ST-G4 / NET-M02: export strictly non-secret validated settings incl. VPN_STATUS_BIND
    _is_valid_port "$STATUS_PORT" && _is_valid_port "$CLASH_PORT" && _is_valid_port "$MIXED_PORT" \
        || { echo "[vpn-ctl] ERROR: Invalid port value in status.env generation." >&2; return 1; }
    is_valid_ip "$STATUS_BIND" \
        || { echo "[vpn-ctl] ERROR: Invalid VPN_STATUS_BIND in status.env generation." >&2; return 1; }
    _no_nl "$TUN_IFACE" && _no_nl "$AGENT_POLICY" && _no_nl "$HOST_VPN_SINGBOX_UNIT" && _no_nl "$STATUS_BIND" \
        || { echo "[vpn-ctl] ERROR: Newline rejected in status.env value." >&2; return 1; }
    write_file_atomic "${RUN_VPN_DIR}/status.env" "VPN_STATUS_BIND=${STATUS_BIND}
VPN_STATUS_PORT=${STATUS_PORT}
VPN_CLASH_PORT=${CLASH_PORT}
VPN_MIXED_PORT=${MIXED_PORT}
VPN_TUN_IFACE=${TUN_IFACE}
VPN_AGENT_POLICY=${AGENT_POLICY}
HOST_VPN_SINGBOX_UNIT=${HOST_VPN_SINGBOX_UNIT}" 0644
}

sync_active_config_runtime() {
    [[ -r "${STATE_DIR}/config.active.json" ]] && command -v python3 >/dev/null 2>&1 || return 0
    python3 "$UPDATER_BIN" --sync-runtime || {
        echo "[vpn-ctl] WARNING: --sync-runtime failed; inspect ${STATE_DIR}/config.active.json." >&2
        return 1
    }
}

_select_node_tx() {
    # Resolve ASCII numeric index (reading clash_secret internally) + atomically update config.active.json
    python3 - "$CLASH_API_URL" "${RUN_VPN_DIR}/clash_secret" "${STATE_DIR}/config.active.json" "$1" <<'PYEOF'
import json, os, sys, tempfile, urllib.request
api_url, secret_path, cfg_path, target = sys.argv[1:5]
if not os.path.isfile(cfg_path):
    sys.exit(f"[vpn-ctl] ERROR: Active config missing: {cfg_path}")
with open(cfg_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)
sel_ob = next((ob for ob in (cfg.get("outbounds") or []) if isinstance(ob, dict) and ob.get("tag") == "proxy-select"), None)
if sel_ob is None:
    sys.stderr.write("proxy-select outbound not found\n"); sys.exit(3)
if target.isascii() and target.isdigit():
    options = []
    try:
        secret = "".join(open(secret_path, encoding="utf-8").read().split()) if os.path.isfile(secret_path) else ""
        if secret and api_url.startswith("http://"):
            req = urllib.request.Request(f"{api_url}/proxies", headers={"Authorization": f"Bearer {secret}"})
            with urllib.request.urlopen(req, timeout=2) as resp:
                proxies = json.loads(resp.read().decode("utf-8", errors="ignore")).get("proxies", {})
            options = [n for n in (proxies.get("proxy-select", {}).get("all") or []) if str(n).lower() != "direct"]
    except Exception:
        pass
    options = options or [n for n in (sel_ob.get("outbounds") or []) if str(n).lower() != "direct"]
    idx = int(target)
    if not (1 <= idx <= len(options)):
        sys.exit(f"[vpn-ctl] ERROR: Invalid node index '{target}'. Run 'sudo vpn-ctl list'.")
    target = options[idx - 1]
if target.lower() == "direct":
    sys.exit(4)
if target not in (sel_ob.get("outbounds") or []):
    sys.stderr.write(f"Node '{target}' not found in proxy-select outbounds\n"); sys.exit(2)
sel_ob["default"] = target
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(cfg_path)), prefix=".config.sel.")
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False); f.write("\n")
        f.flush(); os.fsync(f.fileno())
    os.replace(tmp, cfg_path)
except Exception:
    try: os.unlink(tmp)
    except OSError: pass
    raise
print(target)
PYEOF
}

_reject_direct_msg() {
    echo "[vpn-ctl] ERROR: 'direct' is blocked inside proxy-select to prevent silent kill-switch bypass." >&2
    echo "[vpn-ctl] Use 'sudo vpn-ctl direct' explicitly if you want direct ISP egress." >&2
    exit 1
}

_warn_host_firewalls() {
    local fws
    fws="$(detect_host_firewalls || true)"
    if [[ -n "$fws" ]]; then
        echo "[vpn-ctl] WARNING: Active host firewall(s) detected ($(tr '\n' ' ' <<< "$fws")). Ensure reloads keep HOSTVPN_* jumps at pos 1." >&2
    fi
}

# Internal helper: caller MUST hold ctl.lock (never releases ctl.lock prematurely).
_cmd_init_locked() {
    _validate_runtime_config || exit 1
    install -d -m 0755 "$RUN_VPN_DIR"
    install -d -m 0700 "$STATE_DIR"
    _warn_host_firewalls
    local mode cur_state
    mode="$(read_state_file "${RUN_VPN_DIR}/mode" "${VPN_FAIL_MODE:-strict}")"
    cur_state="$(read_state_file "${RUN_VPN_DIR}/state" "")"
    [[ "$mode" =~ ^(strict|fallback|proxy|direct|stopped)$ ]] || { echo "[vpn-ctl] Unknown mode '${mode}'; defaulted to STRICT"; mode="strict"; }
    write_file_atomic "${RUN_VPN_DIR}/mode" "$mode"
    case "$mode" in
        strict)
            apply_strict_rules
            if [[ "$cur_state" == "UP" ]] && init_is_singbox_running && is_tun_present "$TUN_IFACE"; then
                write_file_atomic "${RUN_VPN_DIR}/state" "UP"
            else write_file_atomic "${RUN_VPN_DIR}/state" "STARTING"; fi
            echo "[vpn-ctl] Host kill-switch initialized in STRICT mode (backend: ${IPT4}, ipv6: ${IPV6_MODE})" ;;
        fallback)
            clear_killswitch_rules 0; ensure_fwmark_routing
            write_file_atomic "${RUN_VPN_DIR}/state" "FALLBACK"
            echo "[vpn-ctl] Initialized in FALLBACK mode" ;;
        proxy)
            clear_killswitch_rules 0; write_file_atomic "${RUN_VPN_DIR}/state" "PROXY_ONLY"
            echo "[vpn-ctl] Initialized in PROXY mode (127.0.0.1:${MIXED_PORT}, no TUN)" ;;
        direct)
            clear_killswitch_rules 0; write_file_atomic "${RUN_VPN_DIR}/state" "DIRECT"
            echo "[vpn-ctl] Initialized in DIRECT mode (VPN bypassed)" ;;
        stopped)
            clear_killswitch_rules 1; write_file_atomic "${RUN_VPN_DIR}/state" "STOPPED"
            echo "[vpn-ctl] Initialized in STOPPED mode (chains removed)" ;;
    esac
    write_status_env
    sync_active_config_runtime || true
    write_status_snapshot
}

cmd_init() {
    require_root "init"
    _acquire_ctl_lock
    _cmd_init_locked
    _release_ctl_lock
}

cmd_sync_config() {
    # Do NOT take ctl.lock here: ExecStartPre runs while cmd_select holds ctl.lock.
    # write_status_env is atomic and --sync-runtime takes updater.lock inside Python (zero deadlock).
    require_root "sync-config"
    _validate_runtime_config || exit 1
    install -d -m 0755 "$RUN_VPN_DIR"
    install -d -m 0700 "$STATE_DIR"
    write_status_env
    sync_active_config_runtime
}

cmd_post_start() {
    require_root "post-start"
    _validate_runtime_config || exit 1
    _post_start_wait_and_dns
}

cmd_teardown() {
    require_root "teardown"
    _acquire_lifecycle_lock
    _acquire_ctl_lock
    # CTL-11: transition mode to stopped & clear stale state so watchdog/hooks cannot re-arm strict
    write_file_atomic "${RUN_VPN_DIR}/mode" "stopped"
    write_file_atomic "${RUN_VPN_DIR}/state" "STOPPED"
    clear_killswitch_rules 1
    write_status_snapshot "false"
    _release_ctl_lock
    _release_lifecycle_lock
    echo "[vpn-ctl] Dedicated host-vpn firewall chains (all 8) & DNS rules removed cleanly."
}

cmd_strict() {
    require_root "strict"
    _validate_runtime_config || exit 1
    _acquire_lifecycle_lock
    _acquire_ctl_lock
    local prev_mode
    prev_mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
    write_file_atomic "${RUN_VPN_DIR}/mode" "strict"
    apply_strict_rules
    if ! _ensure_tun_for_mode "$prev_mode"; then
        write_file_atomic "${RUN_VPN_DIR}/state" "DEGRADED"
        write_status_snapshot "false"
        _release_ctl_lock; _release_lifecycle_lock
        echo "[vpn-ctl] ERROR: Failed to ensure tun-in in config.active.json while arming STRICT mode (kill-switch remains ARMED)." >&2
        exit 1
    fi
    write_file_atomic "${RUN_VPN_DIR}/state" "STARTING"
    _flush_conntrack
    init_restart_singbox || true
    _post_start_wait_and_dns
    write_status_snapshot
    _release_ctl_lock
    _release_lifecycle_lock
    notify_desktop_user "host-vpn: STRICT Mode Active" "Kill-switch armed; all host traffic routed via VPN." "normal" 6000
    echo "[vpn-ctl] Switched to STRICT mode (kill-switch armed, ipv6: ${IPV6_MODE})."
}

cmd_fallback() {
    require_root "fallback"
    _validate_runtime_config || exit 1
    _acquire_lifecycle_lock
    _acquire_ctl_lock
    local prev_mode
    prev_mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
    # CTL-03: rebuild tun-in BEFORE clearing kill-switch on proxy -> fallback
    if ! _ensure_tun_for_mode "$prev_mode"; then
        _release_ctl_lock; _release_lifecycle_lock
        echo "[vpn-ctl] ERROR: Cannot switch to FALLBACK without valid tun-in config; kill-switch unchanged." >&2
        exit 1
    fi
    write_file_atomic "${RUN_VPN_DIR}/mode" "fallback"
    clear_killswitch_rules 0; ensure_fwmark_routing
    write_file_atomic "${RUN_VPN_DIR}/state" "FALLBACK"
    _flush_conntrack
    init_restart_singbox || true
    _post_start_wait_and_dns
    write_status_snapshot
    _release_ctl_lock
    _release_lifecycle_lock
    notify_desktop_user "host-vpn: FALLBACK Mode" "Kill-switch disabled; direct ISP fallback allowed if VPN drops." "normal" 8000
    echo "[vpn-ctl] Switched to FALLBACK mode."
}

cmd_proxy() {
    require_root "proxy"
    _validate_runtime_config || exit 1
    _acquire_lifecycle_lock
    _acquire_ctl_lock
    local prev_mode backup_made=0
    prev_mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
    # CTL-03: generate proxy config FIRST while kill-switch remains armed
    if _active_config_has_tun && [[ -f "${STATE_DIR}/config.active.json" ]]; then
        local btmp
        if btmp="$(mktemp "${STATE_DIR}/.config.pre-proxy.XXXXXX")" \
            && cp "${STATE_DIR}/config.active.json" "$btmp" \
            && chmod 0600 "$btmp" \
            && mv -f "$btmp" "${STATE_DIR}/config.pre-proxy.json"; then
            backup_made=1
        else
            rm -f "${btmp:-}"
        fi
    fi
    write_file_atomic "${RUN_VPN_DIR}/mode" "proxy"
    if ! python3 "$UPDATER_BIN" --once; then
        write_file_atomic "${RUN_VPN_DIR}/mode" "$prev_mode"
        (( backup_made == 1 )) && rm -f "${STATE_DIR}/config.pre-proxy.json"
        write_status_snapshot
        _release_ctl_lock; _release_lifecycle_lock
        echo "[vpn-ctl] ERROR: Proxy config generation failed; kill-switch NOT cleared." >&2
        exit 1
    fi
    if _active_config_has_tun; then
        write_file_atomic "${RUN_VPN_DIR}/mode" "$prev_mode"
        write_status_snapshot
        _release_ctl_lock; _release_lifecycle_lock
        echo "[vpn-ctl] ERROR: Generated config still contains tun-in; kill-switch NOT cleared." >&2
        exit 1
    fi
    # Clear kill-switch strictly AFTER proxy config generation succeeded
    clear_killswitch_rules 0
    _flush_conntrack
    if init_restart_singbox; then
        write_file_atomic "${RUN_VPN_DIR}/state" "PROXY_ONLY"
        write_status_snapshot
        _release_ctl_lock; _release_lifecycle_lock
        notify_desktop_user "host-vpn: PROXY-ONLY Mode" "TUN disabled; local proxy listening on 127.0.0.1:${MIXED_PORT}." "normal" 8000
        echo "[vpn-ctl] Switched to PROXY mode (127.0.0.1:${MIXED_PORT})."
    else
        write_file_atomic "${RUN_VPN_DIR}/state" "PROXY_ERROR"
        write_status_snapshot "false"
        _release_ctl_lock; _release_lifecycle_lock
        echo "[vpn-ctl] ERROR: sing-box failed to restart in PROXY mode." >&2
        exit 1
    fi
}

cmd_direct() {
    require_root "direct"
    _acquire_lifecycle_lock
    _acquire_ctl_lock
    write_file_atomic "${RUN_VPN_DIR}/mode" "direct"
    init_stop_singbox || true
    clear_killswitch_rules 0
    write_file_atomic "${RUN_VPN_DIR}/state" "DIRECT"
    write_status_snapshot "false"
    _release_ctl_lock
    _release_lifecycle_lock
    notify_desktop_user "host-vpn: DIRECT ISP Egress Active" "VPN is bypassed and kill-switch is OFF. Re-enable with: sudo vpn-ctl strict" "critical" 12000
    echo "[vpn-ctl] Switched to DIRECT mode (VPN stopped, kill-switch removed, direct ISP internet active)."
}

cmd_start() {
    require_root "start"
    _validate_runtime_config || exit 1
    _acquire_lifecycle_lock
    _acquire_ctl_lock
    local cur_mode
    cur_mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
    [[ "$cur_mode" == "direct" || "$cur_mode" == "stopped" ]] && write_file_atomic "${RUN_VPN_DIR}/mode" "strict"
    # CTL-15: arm kill-switch & write status.env WITHOUT releasing ctl.lock prematurely
    _cmd_init_locked
    # Avoid systemd self-stall only when killswitch unit is inactive (lifecycle.lock still prevents cmd_stop)
    if [[ "$(detect_init_backend)" == "systemd" ]] && ! is_truthy "${VPN_ADAPTER_DRY_RUN:-0}" \
        && ! systemctl is-active --quiet host-vpn-killswitch.service 2>/dev/null; then
        _release_ctl_lock
        init_start_stack || init_start_singbox
        _acquire_ctl_lock
    else
        init_start_stack || init_start_singbox
    fi
    _post_start_wait_and_dns
    write_status_snapshot
    _release_ctl_lock
    _release_lifecycle_lock
    echo "[vpn-ctl] Host VPN stack started."
}

cmd_stop() {
    require_root "stop"
    _acquire_lifecycle_lock
    _acquire_ctl_lock
    # Persist direct mode BEFORE clearing kill-switch so NM roaming hook cannot re-arm
    write_file_atomic "${RUN_VPN_DIR}/mode" "direct"
    init_stop_stack || init_stop_singbox || true
    clear_killswitch_rules 0
    write_file_atomic "${RUN_VPN_DIR}/state" "DIRECT"
    write_status_snapshot "false"
    _release_ctl_lock
    _release_lifecycle_lock
    notify_desktop_user "host-vpn: VPN Stopped (Direct ISP)" "Host VPN stack stopped intentionally. Direct ISP internet is active." "normal" 10000
    echo "[vpn-ctl] Host VPN stack stopped cleanly; direct ISP internet restored."
}

cmd_restart() {
    require_root "restart"
    _validate_runtime_config || exit 1
    local soft=0 mode
    [[ "${1:-}" == "--soft" ]] && soft=1
    _acquire_lifecycle_lock
    _acquire_ctl_lock
    write_status_env
    sync_active_config_runtime || true
    mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
    # RT-15: fail closed to strict on unknown/corrupted mode
    if [[ ! "$mode" =~ ^(strict|fallback|proxy|direct|stopped)$ ]]; then
        echo "[vpn-ctl] WARNING: Unknown mode '${mode}'; failing closed to STRICT." >&2
        mode="strict"
        write_file_atomic "${RUN_VPN_DIR}/mode" "strict"
    fi
    [[ "$mode" == "strict" ]] && apply_strict_rules
    _flush_conntrack
    if (( soft == 1 )); then
        init_restart_singbox
    else
        _restart_singbox_clean_cache
        # Cross-distro helper restart via adapters.sh (ADP-09 / CTL-07)
        init_restart_helpers 2>/dev/null || true
    fi
    _post_start_wait_and_dns
    write_status_snapshot
    _release_ctl_lock
    _release_lifecycle_lock
    echo "[vpn-ctl] Restarted sing-box & host-vpn helpers cleanly."
}

cmd_update() {
    require_root "update"
    local rc=0
    python3 "$UPDATER_BIN" --once || rc=$?
    write_status_snapshot || true
    exit "$rc"
}

cmd_list() {
    _is_loopback_http_url "$CLASH_API_URL" || { echo "[vpn-ctl] ERROR: Invalid CLASH_API_URL." >&2; exit 1; }
    local sf="${RUN_VPN_DIR}/clash_secret"
    [[ -r "$sf" ]] || { echo "[vpn-ctl] ERROR: Clash API secret not readable (${sf}). Try: sudo vpn-ctl list" >&2; exit 1; }
    python3 - "$CLASH_API_URL" "$sf" <<'PYEOF'
import json, re, sys, urllib.error, urllib.request
api_url, secret_path = sys.argv[1], sys.argv[2]
_CTRL_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|[\x00-\x1f\x7f-\x9f]")
def clean(s): return _CTRL_RE.sub("", str(s))
secret = "".join(open(secret_path, encoding="utf-8").read().split())
req = urllib.request.Request(f"{api_url}/proxies", headers={"Authorization": f"Bearer {secret}"})
try:
    with urllib.request.urlopen(req, timeout=3) as resp:
        proxies = json.loads(resp.read().decode("utf-8", errors="ignore")).get("proxies", {})
except (urllib.error.URLError, OSError, TimeoutError) as exc:
    sys.stderr.write(f"[vpn-ctl] ERROR: Clash API unreachable at {api_url} ({exc}). Check: sudo journalctl -u host-vpn-sing-box -n 20 --no-pager\n")
    sys.exit(1)
sel = proxies.get("proxy-select", {}); now = sel.get("now", ""); auto_now = (proxies.get("auto-proxy") or {}).get("now", "")
print(f"Active selector: {clean(now)}" + (f" -> {clean(auto_now)}" if now == "auto-proxy" and auto_now else ""))
for idx, name in enumerate([n for n in (sel.get("all") or []) if str(n).lower() != "direct"], 1):
    hist = (proxies.get(name) or {}).get("history") or []
    d = hist[-1].get("delay") if hist else None
    print(f" {'*' if name == now else ' '} {idx:2d}. {clean(name)} ({f'{int(d)} ms' if isinstance(d, (int, float)) and d > 0 else 'n/a'})")
PYEOF
}

cmd_select() {
    require_root "select"
    _validate_runtime_config || exit 1
    local arg="${1:-}" mode prev_node target rc=0 restored rollback_ok=0
    [[ -n "$arg" ]] || { cmd_list; return 0; }
    [[ "${arg,,}" == "direct" ]] && _reject_direct_msg

    # CTL-06 / F-P0-04: hold lifecycle.lock + ctl.lock across full switch -> restart -> verify -> rollback
    _acquire_lifecycle_lock
    _acquire_ctl_lock
    mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
    if [[ "$mode" == "direct" || "$mode" == "stopped" ]]; then
        _release_ctl_lock; _release_lifecycle_lock
        echo "[vpn-ctl] ERROR: Cannot select a node in '${mode}' mode. Switch to strict/fallback/proxy first." >&2
        exit 1
    fi

    prev_node="$(_active_config_default_node 2>/dev/null || read_state_file "${RUN_VPN_DIR}/selected_node" "auto-proxy")"
    target="$(_select_node_tx "$arg")" || rc=$?
    if (( rc == 4 )); then
        _release_ctl_lock; _release_lifecycle_lock; _reject_direct_msg
    elif (( rc != 0 )); then
        _release_ctl_lock; _release_lifecycle_lock; exit "$rc"
    fi
    write_file_atomic "${RUN_VPN_DIR}/selected_node" "$target"
    _flush_conntrack
    _restart_singbox_clean_cache || true
    _post_start_wait_and_dns

    if ! is_truthy "${VPN_CTL_SKIP_VERIFY:-0}"; then
        wait_for_clash_api 35 || true
        if ! _probe_selected_egress; then
            echo "[vpn-ctl] WARNING: Node '${target}' failed live L7 HTTPS check; rolling back to '${prev_node}'..." >&2
            restored="$prev_node"
            if ! _select_node_tx "$prev_node" >/dev/null 2>&1; then
                restored="auto-proxy"
                _select_node_tx "auto-proxy" >/dev/null 2>&1 || true
            fi
            write_file_atomic "${RUN_VPN_DIR}/selected_node" "$restored"
            _flush_conntrack
            if _restart_singbox_clean_cache; then
                rollback_ok=1
                _post_start_wait_and_dns
            fi
            if (( rollback_ok == 1 )); then
                write_status_snapshot
                notify_desktop_user "host-vpn: Node Rolled Back" "Selected node '${target}' failed live check; restored '${restored}'." "normal" 8000
            else
                write_file_atomic "${RUN_VPN_DIR}/state" "DEGRADED"
                write_status_snapshot "false"
                notify_desktop_user "host-vpn: Node Rollback Failed" "Selected node '${target}' failed and restarting '${restored}' also failed." "critical" 12000
            fi
            _release_ctl_lock
            _release_lifecycle_lock
            exit 1
        fi
        (curl -fsS --max-time 2 -- "${VPN_STATUS_URL}/api/status?refresh=1&bust=1" </dev/null >/dev/null 2>&1 || true) &
        disown 2>/dev/null || true
    fi
    write_status_snapshot
    _release_ctl_lock
    _release_lifecycle_lock
    echo "[vpn-ctl] Switched active node cleanly to '${target}'."
}

cmd_auto() { cmd_select "auto-proxy"; }

cmd_retest() {
    require_root "retest"
    _is_loopback_http_url "$CLASH_API_URL" || { echo "[vpn-ctl] ERROR: Invalid CLASH_API_URL." >&2; exit 1; }
    [[ -r "${RUN_VPN_DIR}/clash_secret" ]] || { echo "[vpn-ctl] ERROR: Clash API secret missing." >&2; exit 1; }
    _clash_curl 15 "${CLASH_API_URL}/group/auto-proxy/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=5000" >/dev/null \
        || { echo "[vpn-ctl] ERROR: Failed to trigger urltest re-benchmark via Clash API." >&2; exit 1; }
    echo "[vpn-ctl] Triggered urltest re-benchmark for auto-proxy."
}

cmd_status() {
    if _is_loopback_http_url "$VPN_STATUS_URL" && python3 - "$VPN_STATUS_URL" <<'PYEOF'
import json, sys, urllib.request
try:
    with urllib.request.urlopen(f"{sys.argv[1]}/api/status", timeout=8) as resp:
        d = json.loads(resp.read().decode("utf-8", errors="ignore"))
except Exception:
    sys.exit(1)
eg = d.get("egress") or {}
eg_s = f"{eg.get('ip','n/a')} ({eg.get('country','')}) {eg.get('org','')}".strip() if eg.get("ok") else f"FAILED: {eg.get('error','no egress')}"
print(f"Mode / State    : {d.get('mode')} / {d.get('state')}")
print(f"sing-box / TUN  : {'RUNNING' if d.get('singbox_running') else 'STOPPED'} / {'UP' if d.get('tun_up') else 'DOWN'} ({d.get('tun_iface')})")
print(f"Active Node     : {d.get('active_node')} ({d.get('delay_ms') or 'n/a'} ms)")
print(f"Reachable Pool  : {d.get('reachable_nodes')}/{d.get('total_nodes')}")
print(f"Live Egress     : {eg_s}")
print(f"Dashboard       : {sys.argv[1]}")
PYEOF
    then return 0; fi
    echo "Mode / State    : $(read_state_file "${RUN_VPN_DIR}/mode" "unknown") / $(read_state_file "${RUN_VPN_DIR}/state" "UNKNOWN")"
    echo "sing-box        : $(init_is_singbox_running && echo RUNNING || echo STOPPED)"
    echo "Dashboard       : unreachable at ${VPN_STATUS_URL}"
}

# CTL-13: RFC 1123 hostname validation (forbids leading/trailing '-' labels)
_is_valid_hostname() {
    local host="$1" label
    local -a labels=()
    (( ${#host} >= 1 && ${#host} <= 253 )) && [[ "$host" =~ ^[a-zA-Z0-9.-]+$ && "$host" != .* && "$host" != *. && "$host" != *..* ]] || return 1
    local IFS='.'
    read -r -a labels <<< "$host"
    unset IFS
    for label in "${labels[@]}"; do
        (( ${#label} >= 1 && ${#label} <= 63 )) || return 1
        [[ "$label" != -* && "$label" != *- ]] || return 1
    done
    return 0
}

# Reject private, loopback, link-local, CGNAT, multicast, reserved, and metadata IPv4 addresses
_is_public_bootstrap_ipv4() {
    local ip="$1"
    is_valid_ipv4 "$ip" || return 1
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$ip" <<'PYEOF'
import ipaddress, sys
ip = ipaddress.IPv4Address(sys.argv[1])
meta = {
    ipaddress.IPv4Address("169.254.169.254"),
    ipaddress.IPv4Address("169.254.170.2"),
    ipaddress.IPv4Address("169.254.169.250"),
    ipaddress.IPv4Address("169.254.169.253"),
    ipaddress.IPv4Address("100.100.100.200"),
}
if ip in meta or not ip.is_global:
    sys.exit(1)
if ip in ipaddress.IPv4Network("100.64.0.0/10"):
    sys.exit(1)
PYEOF
        return $?
    fi
    [[ "$ip" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || return 1
    local a="${BASH_REMATCH[1]}" b="${BASH_REMATCH[2]}"
    (( a == 0 || a == 10 || a == 127 || a >= 224 )) && return 1
    (( a == 100 && b >= 64 && b <= 127 )) && return 1
    (( a == 169 && b == 254 )) && return 1
    (( a == 172 && b >= 16 && b <= 31 )) && return 1
    (( a == 192 && b == 168 )) && return 1
    return 0
}

cmd_bootstrap_allow() {
    require_root "bootstrap-allow"
    # NET-M01: check VPN_NO_BOOTSTRAP via shared is_truthy()
    [[ "$NO_BOOTSTRAP" == "1" ]] && { echo "[vpn-ctl] ERROR: bootstrap-allow refused (VPN_NO_BOOTSTRAP enabled)." >&2; exit 1; }
    local host="${1:-}" ips="" ip_addr now bs_rules sf committed=0
    local -a valid_ips=()
    _is_valid_hostname "$host" || { echo "[vpn-ctl] ERROR: Invalid bootstrap hostname '${host}'." >&2; exit 1; }
    sf="$(_bs_state_file)"

    # F-P0-04 / CTL-01: dedicated fw-bootstrap.lock (NOT ctl.lock) prevents AB-BA deadlock with updater.lock
    _acquire_bs_fw_lock
    _bs_allow_cleanup() {
        if (( committed == 0 )); then
            rm -f "$sf"
            [[ -n "$IPT4" ]] && _ipt_exec "$IPT4" -t filter -F "$BS_CHAIN" 2>/dev/null || true
        fi
        _release_bs_fw_lock
    }
    trap _bs_allow_cleanup EXIT INT TERM

    ensure_backend_or_fail
    if command -v python3 >/dev/null 2>&1 && [[ -r "$UPDATER_BIN" ]]; then
        ips="$(python3 "$UPDATER_BIN" --resolve-marked="$host" 2>/dev/null || true)"
    fi
    # Fail closed: accept strictly global public IPv4 (no metadata/RFC1918/CGNAT/loopback)
    local -a raw_ips=()
    local -
    set -f
    read -r -a raw_ips <<< "$ips"
    for ip_addr in "${raw_ips[@]}"; do
        if _is_public_bootstrap_ipv4 "$ip_addr"; then
            valid_ips+=("$ip_addr")
        fi
    done
    if (( ${#valid_ips[@]} == 0 )); then
        echo "[vpn-ctl] ERROR: Failed to resolve any valid public IPv4 address for bootstrap host '${host}'." >&2
        exit 1
    fi
    printf -v now '%(%s)T' -1
    write_file_atomic "$sf" "${PPID:-$$} ${now} ${BOOTSTRAP_TTL}" 0600
    bs_rules="*filter"$'\n'":${BS_CHAIN} - [0:0]"$'\n'
    for ip_addr in "${valid_ips[@]}"; do
        bs_rules+="-A ${BS_CHAIN} -m owner --uid-owner 0 -d ${ip_addr}/32 -p tcp --dport 443 -j ACCEPT"$'\n'
        [[ "$ALLOW_HTTP_SUB" == "1" ]] && bs_rules+="-A ${BS_CHAIN} -m owner --uid-owner 0 -d ${ip_addr}/32 -p tcp --dport 80 -j ACCEPT"$'\n'
    done
    bs_rules+="COMMIT"
    _ipt_commit "$IPT4" "$IPT4_RESTORE" "$bs_rules" || {
        echo "[vpn-ctl] ERROR: Failed committing ${BS_CHAIN} rules." >&2
        exit 1
    }
    committed=1
    trap - EXIT INT TERM
    unset -f _bs_allow_cleanup
    _release_bs_fw_lock
    echo "[vpn-ctl] Scoped bootstrap-allow armed for '${host}' (UID 0 only, TTL=${BOOTSTRAP_TTL}s)."
}

cmd_bootstrap_revoke() {
    require_root "bootstrap-revoke"
    local sf; sf="$(_bs_state_file)"
    _acquire_bs_fw_lock
    rm -f "$sf"
    ensure_backend_or_fail
    _ipt_exec "$IPT4" -t filter -F "$BS_CHAIN" 2>/dev/null || true
    _release_bs_fw_lock
    echo "[vpn-ctl] Scoped bootstrap-allow revoked."
}

# F-P0-03 / CTL-02: active TTL reaper callable by watchdog/timer to flush expired HOSTVPN_BS
cmd_bootstrap_reap() {
    require_root "bootstrap-reap"
    _acquire_bs_fw_lock
    if ! _is_bootstrap_active; then
        ensure_backend_or_fail
        _ipt_exec "$IPT4" -t filter -F "$BS_CHAIN" 2>/dev/null || true
        _release_bs_fw_lock
        return 0
    fi
    _release_bs_fw_lock
    return 0
}

cmd_diag() {
    if [[ -x "$DIAG_BIN" ]]; then exec "$DIAG_BIN" "$@"
    elif [[ -r "$DIAG_BIN" ]]; then exec bash "$DIAG_BIN" "$@"
    else echo "[vpn-ctl] ERROR: Diagnostic script not found at ${DIAG_BIN}" >&2; exit 1; fi
}

cmd_export_sfa() {
    require_root "export-sfa"
    [[ -n "${1:-}" ]] || { echo "Usage: sudo vpn-ctl export-sfa <output.json>" >&2; exit 1; }
    python3 "$UPDATER_BIN" --export-sfa="$1"
}

usage() {
    cat <<EOF
Usage: vpn-ctl <command> [args]

Read-only commands (no root required):
  status                      Show VPN mode, active node, reachable pool & live egress IP
  diag                        Run full 7-step network diagnostic suite

Administrative commands (sudo):
  init                        Arm host-safe kill-switch according to current mode
  start | stop | restart      Manage host VPN stack (restart --soft keeps cache.db)
  strict                      Enforce fail-closed IPv4+IPv6+DNS kill-switch (default)
  fallback                    Allow direct ISP fallback if VPN drops
  proxy                       Local mixed proxy only (127.0.0.1:${MIXED_PORT}), no TUN
  direct                      Stop VPN & intentionally bypass kill-switch (direct ISP)
  teardown                    Remove all 8 dedicated host-vpn firewall chains & revert DNS
  list                        List available nodes with measured delays
  select [number|node-tag]    Switch active node cleanly (auto-rolls back dead nodes)
  auto                        Return selector to auto-proxy urltest
  retest                      Re-benchmark all nodes in auto-proxy
  update                      Refresh dynamic subscription immediately
  export-sfa <path.json>      Export Android sing-box (SFA) compatible config
  bootstrap-allow <host>      Temporarily allow UID 0 HTTPS to subscription host (TTL)
  bootstrap-revoke            Revoke temporary bootstrap rule
  bootstrap-reap              Flush expired HOSTVPN_BS bootstrap rule if TTL elapsed
EOF
}

CMD="${1:-status}"; shift || true
case "$CMD" in
    status)           cmd_status "$@" ;;
    init)             cmd_init "$@" ;;
    sync-config)      cmd_sync_config "$@" ;;
    post-start)       cmd_post_start "$@" ;;
    teardown)         cmd_teardown "$@" ;;
    strict)           cmd_strict "$@" ;;
    fallback)         cmd_fallback "$@" ;;
    proxy)            cmd_proxy "$@" ;;
    direct)           cmd_direct "$@" ;;
    start)            cmd_start "$@" ;;
    stop)             cmd_stop "$@" ;;
    restart)          cmd_restart "$@" ;;
    update)           cmd_update "$@" ;;
    list)             cmd_list "$@" ;;
    select)           cmd_select "$@" ;;
    auto)             cmd_auto "$@" ;;
    retest)           cmd_retest "$@" ;;
    bootstrap-allow)  cmd_bootstrap_allow "$@" ;;
    bootstrap-revoke) cmd_bootstrap_revoke "$@" ;;
    bootstrap-reap)   cmd_bootstrap_reap "$@" ;;
    diag)             cmd_diag "$@" ;;
    export-sfa)       cmd_export_sfa "$@" ;;
    -h|--help|help)   usage ;;
    *)                echo "[vpn-ctl] Unknown command: ${CMD}" >&2; usage >&2; exit 1 ;;
esac
