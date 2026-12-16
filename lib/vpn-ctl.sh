#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Native Linux Host VPN Control Plane & Host-Safe Kill-Switch (D1-D6)
#
# CRITICAL SAFETY INVARIANTS (Host Linux):
#   - NEVER runs `iptables -F OUTPUT` or `iptables -P OUTPUT DROP` (preserves host
#     UFW / firewalld / Docker / Tailscale / WireGuard rules).
#   - Manages strictly dedicated jump chains:
#       DEVINFRA_OUT, DEVINFRA_OUT6, DEVINFRA_BS, DEVINFRA_FWD,
#       DEVINFRA_DNS_NAT, DEVINFRA_MASQ.
#   - Allows DHCP renew, LAN/SSH (when VPN_ALLOW_LAN=1), Docker/Podman bridges
#     (routing container egress through sing-tun), and Tailscale CGNAT (safe mode).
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
HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-$SCRIPT_DIR}"

# W3.4 ultra-fast unprivileged `vpn-ctl status` path (< 0.3s SLO even under VM CPU load):
# skip parsing 611 lines of adapters.sh + 1300 lines of admin functions when vpn.env is unreadable/absent.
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
    _status_port="${VPN_STATUS_PORT:-9099}"
    exec python3 -E -s -S "${_uvpn_dir}/ubuntu_vpn/ctl.py" status \
        "${VPN_STATUS_URL:-http://127.0.0.1:${_status_port}}" \
        "${_status_port}" \
        "${HOST_VPN_RUN_DIR:-/run/devinfra-vpn}" \
        "${HOST_VPN_STATE_DIR:-/var/lib/devinfra-vpn}" \
        "${VPN_TUN_IFACE:-sing-tun}" \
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

# W1.3: stdlib-only control-plane helpers (replaces former inline python heredocs).
# Invoked by absolute path with -E -s (never `python3 -m` from an untrusted CWD as root).
UVPN_PKG_DIR="${HOST_VPN_LIB_DIR}"
[[ -f "${UVPN_PKG_DIR}/ubuntu_vpn/ctl.py" ]] || UVPN_PKG_DIR="$SCRIPT_DIR"
uvpn_ctl() {
    python3 -E -s -S "${UVPN_PKG_DIR}/ubuntu_vpn/ctl.py" "$@"
}

TUN_IFACE="${VPN_TUN_IFACE:-sing-tun}"
CLASH_PORT="${VPN_CLASH_PORT:-9090}"
STATUS_PORT="${VPN_STATUS_PORT:-9099}"
MIXED_PORT="${VPN_MIXED_PORT:-2080}"
DNS_LISTEN_PORT="${VPN_DNS_LISTEN_PORT:-1053}"
CLASH_API_URL="${CLASH_API_URL:-http://127.0.0.1:${CLASH_PORT}}"
VPN_STATUS_URL="${VPN_STATUS_URL:-http://127.0.0.1:${STATUS_PORT}}"

ALLOW_LAN="${VPN_ALLOW_LAN:-1}"
DOCKER_MODE="${VPN_DOCKER_MODE:-auto}"
COEXIST_VPN="${VPN_COEXIST_VPN:-safe}"

OUT_CHAIN="DEVINFRA_OUT"
OUT6_CHAIN="DEVINFRA_OUT6"
BS_CHAIN="DEVINFRA_BS"
FWD_CHAIN="DEVINFRA_FWD"
DNS_NAT_CHAIN="DEVINFRA_DNS_NAT"
MASQ_CHAIN="DEVINFRA_MASQ"
PROBE_CHAIN="DEVINFRA_PROBE"
FWMARK="0xff"

IPT4=""
IPT6=""

require_root() {
    if [[ "${VPN_CTL_ALLOW_NONROOT_TEST:-0}" == "1" ]]; then
        return 0
    fi
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "[vpn-ctl] ERROR: Root privileges required. Run: sudo vpn-ctl $*" >&2
        exit 1
    fi
}

with_ctl_lock() {
    # Acquire inter-process flock on /run/devinfra-vpn/ctl.lock (safe ancestor re-entrancy via VPN_CTL_LOCK_OWNER)
    mkdir -p "$RUN_VPN_DIR" 2>/dev/null || true
    local lock_dir="$RUN_VPN_DIR"
    if [[ ! -w "$lock_dir" ]]; then
        lock_dir="${TMPDIR:-/tmp}/devinfra-vpn-locks-$(id -u)"
        mkdir -p "$lock_dir"
    fi
    local lock_file
    lock_file="$(readlink -f "${lock_dir}/ctl.lock" 2>/dev/null || printf '%s' "${lock_dir}/ctl.lock")"

    if [[ -n "${VPN_CTL_LOCK_OWNER:-}" ]]; then
        local owner_pid="${VPN_CTL_LOCK_OWNER%%:*}"
        local owner_path="${VPN_CTL_LOCK_OWNER#*:}"
        if [[ "$owner_path" == "$lock_file" && "$owner_pid" =~ ^[0-9]+$ ]] && [[ "$owner_pid" == "$$" || "$owner_pid" == "${PPID:-0}" || -d "/proc/${owner_pid}" ]]; then
            "$@"
            return $?
        fi
    fi

    if command -v flock >/dev/null 2>&1; then
        local lock_fd
        exec {lock_fd}>>"$lock_file"
        if ! flock -w "${VPN_CTL_LOCK_TIMEOUT:-30}" "$lock_fd"; then
            echo "[vpn-ctl] ERROR: Another vpn-ctl or updater operation holds ${lock_file} (timed out)." >&2
            exec {lock_fd}>&-
            exit 1
        fi
        local prev_owner="${VPN_CTL_LOCK_OWNER:-}"
        export VPN_CTL_LOCK_OWNER="$$:${lock_file}"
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
    fi

    "$@"
}

write_file_atomic() {
    local target="$1"
    local val="$2"
    local tmp="${target}.tmp.$$"
    mkdir -p "$RUN_VPN_DIR"
    printf '%s\n' "$val" > "$tmp"
    chmod 644 "$tmp"
    mv -f "$tmp" "$target"
}

read_state_file() {
    local path="$1"
    local fallback="${2:-}"
    if [[ -r "$path" ]]; then
        tr -d '\r\n' < "$path"
    else
        printf '%s' "$fallback"
    fi
}

ensure_fwmark_routing() {
    command -v ip >/dev/null 2>&1 || return 0
    ip rule del fwmark "$FWMARK" lookup main 2>/dev/null || true
    ip rule add fwmark "$FWMARK" lookup main pref 100 2>/dev/null || true
    ip -6 rule del fwmark "$FWMARK" lookup main 2>/dev/null || true
    ip -6 rule add fwmark "$FWMARK" lookup main pref 100 2>/dev/null || true
}

clear_fwmark_routing() {
    command -v ip >/dev/null 2>&1 || return 0
    ip rule del fwmark "$FWMARK" lookup main 2>/dev/null || true
    ip -6 rule del fwmark "$FWMARK" lookup main 2>/dev/null || true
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
        "$bin" -N "$PROBE_CHAIN" 2>/dev/null || "$bin" -F "$PROBE_CHAIN" 2>/dev/null || true
        if "$bin" -A "$PROBE_CHAIN" -m mark --mark "$FWMARK" -j ACCEPT 2>/dev/null; then
            "$bin" -F "$PROBE_CHAIN" 2>/dev/null || true
            "$bin" -X "$PROBE_CHAIN" 2>/dev/null || true
            IPT4="$bin"
            if [[ -n "${VPN_IP6TABLES_BIN:-}" ]]; then
                IPT6="$VPN_IP6TABLES_BIN"
            else
                case "$bin" in
                    *iptables-nft)    IPT6="${bin/iptables-nft/ip6tables-nft}" ;;
                    *iptables-legacy) IPT6="${bin/iptables-legacy/ip6tables-legacy}" ;;
                    *)                IPT6="ip6tables" ;;
                esac
            fi
            command -v "$IPT6" >/dev/null 2>&1 || IPT6=""
            return 0
        fi
        "$bin" -F "$PROBE_CHAIN" 2>/dev/null || true
        "$bin" -X "$PROBE_CHAIN" 2>/dev/null || true
    done
    return 1
}

ensure_backend_or_fail() {
    if ! detect_iptables_backend; then
        echo "[vpn-ctl] CRITICAL: No working iptables backend with xt_mark support found." >&2
        write_file_atomic "${RUN_VPN_DIR}/state" "KILLSWITCH_ERROR"
        notify_desktop_user \
            "host-vpn: Kill-Switch Error" \
            "iptables/xt_mark backend unavailable; inspect 'sudo vpn-ctl diag'." \
            "critical" 15000
        exit 1
    fi
}

_unlink_jump() {
    local bin="$1" table="$2" parent="$3" target="$4"
    local i
    for i in 1 2 3 4 5; do
        "$bin" -t "$table" -D "$parent" -j "$target" 2>/dev/null || break
    done
}

clear_killswitch_rules() {
    ensure_backend_or_fail

    # IPv4 filter OUTPUT & FORWARD
    _unlink_jump "$IPT4" filter OUTPUT "$OUT_CHAIN"
    "$IPT4" -t filter -F "$OUT_CHAIN" 2>/dev/null || true
    "$IPT4" -t filter -F "$BS_CHAIN" 2>/dev/null || true

    _unlink_jump "$IPT4" filter FORWARD "$FWD_CHAIN"
    "$IPT4" -t filter -F "$FWD_CHAIN" 2>/dev/null || true

    # IPv4 nat OUTPUT (DNS redirect) & POSTROUTING (Docker masquerade)
    _unlink_jump "$IPT4" nat OUTPUT "$DNS_NAT_CHAIN"
    "$IPT4" -t nat -F "$DNS_NAT_CHAIN" 2>/dev/null || true

    _unlink_jump "$IPT4" nat POSTROUTING "$MASQ_CHAIN"
    "$IPT4" -t nat -F "$MASQ_CHAIN" 2>/dev/null || true

    # IPv6 filter OUTPUT
    if [[ -n "$IPT6" ]]; then
        _unlink_jump "$IPT6" filter OUTPUT "$OUT6_CHAIN"
        "$IPT6" -t filter -F "$OUT6_CHAIN" 2>/dev/null || true
    fi

    clear_fwmark_routing
    dns_revert_tun "$TUN_IFACE"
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

apply_docker_bridge_rules() {
    [[ "${DOCKER_MODE,,}" != "off" ]] || return 0

    "$IPT4" -t filter -N "$FWD_CHAIN" 2>/dev/null || true
    "$IPT4" -t filter -F "$FWD_CHAIN"
    "$IPT4" -t nat -N "$MASQ_CHAIN" 2>/dev/null || true
    "$IPT4" -t nat -F "$MASQ_CHAIN"

    local bridges_found=0
    local detected_ifaces=()
    local iface cidr net_cidr
    while read -r iface cidr; do
        [[ -n "$iface" && -n "$cidr" ]] || continue
        bridges_found=1
        detected_ifaces+=("$iface")
        net_cidr="$(_normalize_ipv4_cidr "$cidr")"
        "$IPT4" -t filter -A "$FWD_CHAIN" -i "$iface" -o "$TUN_IFACE" -j ACCEPT
        "$IPT4" -t filter -A "$FWD_CHAIN" -i "$TUN_IFACE" -o "$iface" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        "$IPT4" -t nat -A "$MASQ_CHAIN" -s "$net_cidr" -o "$TUN_IFACE" -j MASQUERADE
    done < <(detect_docker_bridges)

    if [[ "$bridges_found" -eq 0 && "${DOCKER_MODE,,}" == "tunnel" ]]; then
        # Proactive wildcard rules if Docker starts after vpn-ctl init
        for iface in docker0 "br-+" "podman+"; do
            "$IPT4" -t filter -A "$FWD_CHAIN" -i "$iface" -o "$TUN_IFACE" -j ACCEPT
            "$IPT4" -t filter -A "$FWD_CHAIN" -i "$TUN_IFACE" -o "$iface" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        done
        "$IPT4" -t nat -A "$MASQ_CHAIN" -s 172.16.0.0/12 -o "$TUN_IFACE" -j MASQUERADE
        bridges_found=1
    fi

    if [[ "$bridges_found" -eq 1 ]]; then
        _unlink_jump "$IPT4" filter FORWARD "$FWD_CHAIN"
        "$IPT4" -t filter -I FORWARD 1 -j "$FWD_CHAIN"
        _unlink_jump "$IPT4" nat POSTROUTING "$MASQ_CHAIN"
        "$IPT4" -t nat -I POSTROUTING 1 -j "$MASQ_CHAIN"
        # ST-G7 + W4.2: loose reverse-path filtering (rp_filter=2) across all/default/TUN/bridges prevents
        # kernel martian drops when existing or newly created Docker/Podman bridges forward into sing-tun.
        if [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" ]] && command -v sysctl >/dev/null 2>&1; then
            sysctl -w net.ipv4.conf.all.rp_filter=2 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.conf.default.rp_filter=2 >/dev/null 2>&1 || true
            sysctl -w "net.ipv4.conf.${TUN_IFACE}.rp_filter=2" >/dev/null 2>&1 || true
            local br_if
            for br_if in "${detected_ifaces[@]}"; do
                [[ "$br_if" == *"+"* ]] && continue
                sysctl -w "net.ipv4.conf.${br_if}.rp_filter=2" >/dev/null 2>&1 || true
            done
        fi
    fi
}

apply_dns_nat_redirect() {
    # Transparently redirect host-originated cleartext :53 queries to sing-box dns-in (127.0.0.1:1053).
    # Docker container DNS enters sing-tun via FORWARD and is handled by tun-in hijack-dns (never PREROUTING DNAT to lo).
    "$IPT4" -t nat -N "$DNS_NAT_CHAIN" 2>/dev/null || true
    "$IPT4" -t nat -F "$DNS_NAT_CHAIN"
    "$IPT4" -t nat -A "$DNS_NAT_CHAIN" -m mark --mark "$FWMARK" -j RETURN
    "$IPT4" -t nat -A "$DNS_NAT_CHAIN" -o "$TUN_IFACE" -j RETURN
    "$IPT4" -t nat -A "$DNS_NAT_CHAIN" -d 127.0.0.1 -j RETURN
    "$IPT4" -t nat -A "$DNS_NAT_CHAIN" -p udp --dport 53 -j REDIRECT --to-ports "$DNS_LISTEN_PORT"
    "$IPT4" -t nat -A "$DNS_NAT_CHAIN" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_LISTEN_PORT"

    _unlink_jump "$IPT4" nat OUTPUT "$DNS_NAT_CHAIN"
    "$IPT4" -t nat -I OUTPUT 1 -j "$DNS_NAT_CHAIN"
}

apply_strict_rules() {
    ensure_backend_or_fail
    ensure_fwmark_routing

    # --- IPv4 filter OUTPUT (dedicated chain DEVINFRA_OUT; NEVER flushes host OUTPUT) ---
    "$IPT4" -t filter -N "$BS_CHAIN" 2>/dev/null || true
    "$IPT4" -t filter -N "$OUT_CHAIN" 2>/dev/null || true
    "$IPT4" -t filter -F "$OUT_CHAIN"

    # 1. Tunnel egress & sing-box/updater marked packets (fwmark 0xff)
    "$IPT4" -t filter -A "$OUT_CHAIN" -o "$TUN_IFACE" -j ACCEPT
    "$IPT4" -t filter -A "$OUT_CHAIN" -m mark --mark "$FWMARK" -j ACCEPT

    # 2. Loopback (Clash API, status dashboard, mixed proxy, dns-in :1053, systemd-resolved stub)
    "$IPT4" -t filter -A "$OUT_CHAIN" -o lo -j ACCEPT

    # 3. DHCP client renewal so Wi-Fi/Ethernet leases never expire under strict kill-switch
    "$IPT4" -t filter -A "$OUT_CHAIN" -p udp --sport 68 --dport 67 -j ACCEPT

    # 4. Temporary cold-start bootstrap chain (ST-G3: MUST precede :53/:853 REJECT; empty during normal operation)
    "$IPT4" -t filter -A "$OUT_CHAIN" -j "$BS_CHAIN"

    # 5. Block direct ISP/LAN cleartext DNS (:53) and DoT (:853) BEFORE LAN allow rules
    "$IPT4" -t filter -A "$OUT_CHAIN" -p udp --dport 53 -j REJECT --reject-with icmp-admin-prohibited
    "$IPT4" -t filter -A "$OUT_CHAIN" -p tcp --dport 53 -j REJECT --reject-with icmp-admin-prohibited
    "$IPT4" -t filter -A "$OUT_CHAIN" -p tcp --dport 853 -j REJECT --reject-with icmp-admin-prohibited
    "$IPT4" -t filter -A "$OUT_CHAIN" -p udp --dport 853 -j REJECT --reject-with icmp-admin-prohibited

    # 6. Local LAN & SSH access (RFC1918 + link-local) when VPN_ALLOW_LAN=1
    if [[ "$ALLOW_LAN" == "1" ]]; then
        "$IPT4" -t filter -A "$OUT_CHAIN" -d 10.0.0.0/8 -j ACCEPT
        "$IPT4" -t filter -A "$OUT_CHAIN" -d 172.16.0.0/12 -j ACCEPT
        "$IPT4" -t filter -A "$OUT_CHAIN" -d 192.168.0.0/16 -j ACCEPT
        "$IPT4" -t filter -A "$OUT_CHAIN" -d 169.254.0.0/16 -j ACCEPT
    fi

    # 7. Tailscale CGNAT coexistence (D5) when detected & VPN_COEXIST_VPN=safe
    if [[ "${COEXIST_VPN,,}" == "safe" ]]; then
        if detect_foreign_vpns | grep -q '^tailscale'; then
            "$IPT4" -t filter -A "$OUT_CHAIN" -d 100.64.0.0/10 -j ACCEPT
        fi
    fi

    # 8. Fail-closed reject for all remaining non-VPN IPv4 egress
    "$IPT4" -t filter -A "$OUT_CHAIN" -j REJECT --reject-with icmp-admin-prohibited

    _unlink_jump "$IPT4" filter OUTPUT "$OUT_CHAIN"
    "$IPT4" -t filter -I OUTPUT 1 -j "$OUT_CHAIN"

    # --- IPv6 filter OUTPUT (zero IPv6 leak mirror) ---
    if [[ -n "$IPT6" ]]; then
        "$IPT6" -t filter -N "$OUT6_CHAIN" 2>/dev/null || true
        "$IPT6" -t filter -F "$OUT6_CHAIN"
        "$IPT6" -t filter -A "$OUT6_CHAIN" -o "$TUN_IFACE" -j ACCEPT
        "$IPT6" -t filter -A "$OUT6_CHAIN" -m mark --mark "$FWMARK" -j ACCEPT
        "$IPT6" -t filter -A "$OUT6_CHAIN" -o lo -j ACCEPT
        # Neighbor Discovery & DHCPv6
        "$IPT6" -t filter -A "$OUT6_CHAIN" -p ipv6-icmp --icmpv6-type 133 -j ACCEPT
        "$IPT6" -t filter -A "$OUT6_CHAIN" -p ipv6-icmp --icmpv6-type 134 -j ACCEPT
        "$IPT6" -t filter -A "$OUT6_CHAIN" -p ipv6-icmp --icmpv6-type 135 -j ACCEPT
        "$IPT6" -t filter -A "$OUT6_CHAIN" -p ipv6-icmp --icmpv6-type 136 -j ACCEPT
        "$IPT6" -t filter -A "$OUT6_CHAIN" -p udp --sport 546 --dport 547 -j ACCEPT
        # Block direct IPv6 DNS / DoT before LAN rules
        "$IPT6" -t filter -A "$OUT6_CHAIN" -p udp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited
        "$IPT6" -t filter -A "$OUT6_CHAIN" -p tcp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited
        "$IPT6" -t filter -A "$OUT6_CHAIN" -p tcp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited
        "$IPT6" -t filter -A "$OUT6_CHAIN" -p udp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited
        if [[ "$ALLOW_LAN" == "1" ]]; then
            "$IPT6" -t filter -A "$OUT6_CHAIN" -d fe80::/10 -j ACCEPT
            "$IPT6" -t filter -A "$OUT6_CHAIN" -d fc00::/7 -j ACCEPT
        fi
        "$IPT6" -t filter -A "$OUT6_CHAIN" -j REJECT --reject-with icmp6-adm-prohibited

        _unlink_jump "$IPT6" filter OUTPUT "$OUT6_CHAIN"
        "$IPT6" -t filter -I OUTPUT 1 -j "$OUT6_CHAIN"
    fi

    # Transparent local DNS redirect + Docker bridge forwarding + DnsAdapter
    apply_dns_nat_redirect
    apply_docker_bridge_rules
    dns_activate_tun "$TUN_IFACE" "1.1.1.1"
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
    rm -f "${STATE_DIR}/cache.db" "${STATE_DIR}/cache.db-wal" "${STATE_DIR}/cache.db-shm" 2>/dev/null || true
}

flush_host_dns_cache() {
    [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" ]] || return 0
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

write_status_env() {
    # ST-G4: export strictly non-secret runtime settings for unprivileged vpnstatus dashboard
    mkdir -p "$RUN_VPN_DIR"
    local tmp="${RUN_VPN_DIR}/status.env.tmp.$$"
    cat > "$tmp" <<EOF
VPN_STATUS_PORT=${STATUS_PORT}
VPN_CLASH_PORT=${CLASH_PORT}
VPN_TUN_IFACE=${TUN_IFACE}
HOST_VPN_SINGBOX_UNIT=${HOST_VPN_SINGBOX_UNIT}
EOF
    chmod 644 "$tmp"
    mv -f "$tmp" "${RUN_VPN_DIR}/status.env"
}

sync_active_config_runtime() {
    # 1) Restore /run/devinfra-vpn/clash_secret from persisted config.active.json after tmpfs reboot
    # 2) ST-G9: align stale dns-in.listen_port (e.g. legacy 5353 colliding with Avahi) with DNS_LISTEN_PORT (1053)
    local secret_file="${RUN_VPN_DIR}/clash_secret"
    local active_cfg="${STATE_DIR}/config.active.json"
    [[ -r "$active_cfg" ]] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    uvpn_ctl sync-runtime "$active_cfg" "$secret_file" "$DNS_LISTEN_PORT" 2>/dev/null || true
    if [[ -f "$UPDATER_BIN" ]]; then
        python3 "$UPDATER_BIN" --sync-meta >/dev/null 2>&1 || true
    fi
}

cmd_init() {
    require_root "init"
    mkdir -p "$RUN_VPN_DIR" "$STATE_DIR"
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
            if [[ "$prev_state" == "UP" ]] && init_is_singbox_running && command -v ip >/dev/null 2>&1 && ip link show "$TUN_IFACE" >/dev/null 2>&1; then
                write_file_atomic "${RUN_VPN_DIR}/state" "UP"
            else
                write_file_atomic "${RUN_VPN_DIR}/state" "STARTING"
            fi
            echo "[vpn-ctl] Host kill-switch initialized in STRICT mode (backend: ${IPT4})"
            ;;
        fallback)
            clear_killswitch_rules
            ensure_fwmark_routing
            write_file_atomic "${RUN_VPN_DIR}/state" "FALLBACK"
            echo "[vpn-ctl] Initialized in FALLBACK mode"
            ;;
        proxy)
            clear_killswitch_rules
            write_file_atomic "${RUN_VPN_DIR}/state" "PROXY_ONLY"
            echo "[vpn-ctl] Initialized in PROXY mode (127.0.0.1:${MIXED_PORT}, no TUN)"
            ;;
        direct)
            clear_killswitch_rules
            write_file_atomic "${RUN_VPN_DIR}/state" "DIRECT"
            echo "[vpn-ctl] Initialized in DIRECT mode (VPN bypassed)"
            ;;
        *)
            write_file_atomic "${RUN_VPN_DIR}/mode" "strict"
            apply_strict_rules
            write_file_atomic "${RUN_VPN_DIR}/state" "STARTING"
            echo "[vpn-ctl] Unknown mode '${mode}'; defaulted to STRICT"
            ;;
    esac
}

cmd_sync_config() {
    require_root "sync-config"
    mkdir -p "$RUN_VPN_DIR" "$STATE_DIR"
    write_status_env
    sync_active_config_runtime
}

cmd_post_start() {
    # ST-G15: Wait up to 3s for sing-tun to appear after sing-box forks before applying
    # per-interface rp_filter=2 and systemd-resolved TUN DNS; abort early if sing-box exited.
    require_root "post-start"
    local mode
    mode="$(read_state_file "${RUN_VPN_DIR}/mode" "${VPN_FAIL_MODE:-strict}")"
    [[ "$mode" == "strict" || "$mode" == "fallback" ]] || return 0

    local i
    for ((i = 0; i < 15; i++)); do
        if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]] || (command -v ip >/dev/null 2>&1 && ip link show "$TUN_IFACE" >/dev/null 2>&1); then
            break
        fi
        # Abort immediately if sing-box already died (prevents crash-loop iptables spam)
        if [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" ]] && command -v pgrep >/dev/null 2>&1 && ! pgrep -x sing-box >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.2
    done

    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" ]] && command -v sysctl >/dev/null 2>&1 && ip link show "$TUN_IFACE" >/dev/null 2>&1; then
        sysctl -w "net.ipv4.conf.${TUN_IFACE}.rp_filter=2" >/dev/null 2>&1 || true
    fi
    dns_activate_tun "$TUN_IFACE" "1.1.1.1"
}

cmd_teardown() {
    require_root "teardown"
    clear_killswitch_rules
    echo "[vpn-ctl] Dedicated host-vpn firewall chains & DNS rules removed cleanly."
}

cmd_strict() {
    require_root "strict"
    write_file_atomic "${RUN_VPN_DIR}/mode" "strict"
    apply_strict_rules
    init_restart_singbox || true
    dns_activate_tun "$TUN_IFACE" "1.1.1.1"
    write_file_atomic "${RUN_VPN_DIR}/state" "UP"
    notify_desktop_user "host-vpn: STRICT Mode Active" "Kill-switch armed; all host traffic routed via VPN." "normal" 6000
    echo "[vpn-ctl] Switched to STRICT mode (kill-switch armed)."
}

cmd_fallback() {
    require_root "fallback"
    write_file_atomic "${RUN_VPN_DIR}/mode" "fallback"
    clear_killswitch_rules
    ensure_fwmark_routing
    init_restart_singbox || true
    write_file_atomic "${RUN_VPN_DIR}/state" "FALLBACK"
    notify_desktop_user "host-vpn: FALLBACK Mode" "Kill-switch disabled; direct ISP fallback allowed if VPN drops." "normal" 8000
    echo "[vpn-ctl] Switched to FALLBACK mode."
}

cmd_proxy() {
    require_root "proxy"
    write_file_atomic "${RUN_VPN_DIR}/mode" "proxy"
    clear_killswitch_rules
    python3 "$UPDATER_BIN" --once || true
    init_restart_singbox || true
    write_file_atomic "${RUN_VPN_DIR}/state" "PROXY_ONLY"
    notify_desktop_user "host-vpn: PROXY-ONLY Mode" "TUN disabled; local proxy listening on 127.0.0.1:${MIXED_PORT}." "normal" 8000
    echo "[vpn-ctl] Switched to PROXY mode (127.0.0.1:${MIXED_PORT})."
}

cmd_direct() {
    require_root "direct"
    write_file_atomic "${RUN_VPN_DIR}/mode" "direct"
    init_stop_singbox || true
    clear_killswitch_rules
    write_file_atomic "${RUN_VPN_DIR}/state" "DIRECT"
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
    echo "[vpn-ctl] Host VPN stack started."
}

cmd_stop() {
    require_root "stop"
    init_stop_stack || init_stop_singbox || true
    clear_killswitch_rules
    write_file_atomic "${RUN_VPN_DIR}/mode" "direct"
    write_file_atomic "${RUN_VPN_DIR}/state" "DIRECT"
    notify_desktop_user \
        "host-vpn: VPN Stopped (Direct ISP)" \
        "Host VPN stack stopped intentionally. Direct ISP internet is active." \
        "normal" 10000
    echo "[vpn-ctl] Host VPN stack stopped cleanly; direct ISP internet restored."
}

cmd_restart() {
    require_root "restart"
    write_status_env
    sync_active_config_runtime
    close_clash_connections
    clear_singbox_cache
    flush_host_dns_cache
    init_restart_singbox || true
    local cur_mode
    cur_mode="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
    if [[ "$cur_mode" == "strict" ]]; then
        apply_strict_rules
    elif [[ "$cur_mode" == "fallback" ]]; then
        ensure_fwmark_routing
        dns_activate_tun "$TUN_IFACE" "1.1.1.1"
    fi
    # ST-G14: also restart/start dashboard & watchdog under systemd so upgrades reload updated code cleanly
    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" && "$(detect_init_backend)" == "systemd" ]]; then
        systemctl restart devinfra-vpn-status.service devinfra-vpn-watchdog.service 2>/dev/null || true
    fi
    echo "[vpn-ctl] Restarted sing-box & host-vpn helpers cleanly."
}

cmd_update() {
    require_root "update"
    python3 "$UPDATER_BIN" --once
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
                if [[ $# -gt 0 ]]; then
                    source_filter="$1"
                    shift
                fi
                ;;
            --filter=*) filter_text="${arg#--filter=}" ;;
            --filter)
                if [[ $# -gt 0 ]]; then
                    filter_text="$1"
                    shift
                fi
                ;;
            -*) ;;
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
        [[ -n "$filter_text" ]] && py_args+=(--filter "$filter_text")
        [[ -n "$source_filter" ]] && py_args+=(--source "$source_filter")
        [[ "$no_lte" -eq 1 ]] && py_args+=(--no-lte)
        [[ "$clean_only" -eq 1 ]] && py_args+=(--clean)
        [[ "$sort_results" -eq 1 ]] && py_args+=(--sort)
        python3 "$UPDATER_BIN" "${py_args[@]}"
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
    local deep_ip=0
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
                if [[ $# -gt 0 ]]; then
                    source_filter="$1"
                    shift
                fi
                ;;
            --deep-ip=*) deep_ip="${arg#--deep-ip=}" ;;
            --deep-ip)
                if [[ $# -gt 0 ]]; then
                    deep_ip="$1"
                    shift
                fi
                ;;
            --filter=*) filter_text="${arg#--filter=}" ;;
            --filter)
                if [[ $# -gt 0 ]]; then
                    filter_text="$1"
                    shift
                fi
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

    local py_args=(--urltest)
    [[ -n "$filter_text" ]] && py_args+=(--filter "$filter_text")
    [[ -n "$source_filter" ]] && py_args+=(--source "$source_filter")
    [[ "$no_lte" -eq 1 ]] && py_args+=(--no-lte)
    [[ "$clean_only" -eq 1 ]] && py_args+=(--clean)
    [[ "$tcp_only" -eq 1 ]] && py_args+=(--tcp-only)
    if [[ "$deep_ip" =~ ^[0-9]+$ ]] && [[ "$deep_ip" -gt 0 ]]; then
        py_args+=(--deep-ip "$deep_ip")
    fi
    python3 "$UPDATER_BIN" "${py_args[@]}"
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
                if [[ $# -gt 0 ]]; then
                    filter_text="$1"
                    shift
                fi
                list_flag_seen=1
                ;;
            --source=*)
                source_filter="${tok#--source=}"
                ;;
            --source)
                if [[ $# -gt 0 ]]; then
                    source_filter="$1"
                    shift
                fi
                ;;
            -*)
                list_flag_seen=1
                ;;
            *)
                if [[ "$best_mode" -eq 1 && -z "$filter_text" ]]; then
                    filter_text="$tok"
                elif [[ -z "$sel_target" ]]; then
                    sel_target="$tok"
                fi
                ;;
        esac
    done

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

    local prev_node prev_mode
    prev_node="$(read_state_file "${RUN_VPN_DIR}/selected_node" "")"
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
        [[ -n "$source_filter" ]] && best_args+=(--source "$source_filter")
        [[ -n "$filter_text" ]] && best_args+=(--filter "$filter_text")
        used_catalog=1
        target="$(VPN_CTL_SKIP_VALIDATE="${VPN_CTL_SKIP_VERIFY:-0}" VPN_PREV_NODE="$prev_node" python3 "$UPDATER_BIN" "${best_args[@]}")" || exit 1
    elif [[ -f "$catalog_file" ]]; then
        local src_args=()
        [[ -n "$source_filter" ]] && src_args=(--source "$source_filter")
        # W3.3: Single-process zero-downtime preflight + atomic activation (eliminates redundant Python cold starts
        # and duplicate nodes.catalog.json loads while rejecting dead servers in <= 3.5s with 0ms VPN downtime).
        used_catalog=1
        if [[ "$force_select" -eq 0 && "${VPN_CTL_SKIP_VERIFY:-0}" != "1" && "${arg,,}" != "auto-proxy" ]]; then
            target="$(VPN_CTL_SKIP_VALIDATE="0" VPN_PREV_NODE="$prev_node" python3 "$UPDATER_BIN" --preflight "$arg" --activate "$arg" "${src_args[@]}")" || exit 1
        else
            target="$(VPN_CTL_SKIP_VALIDATE="${VPN_CTL_SKIP_VERIFY:-0}" python3 "$UPDATER_BIN" --activate "$arg" "${src_args[@]}")" || exit 1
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
        set_config_default_node "$target"
        write_file_atomic "${RUN_VPN_DIR}/selected_node" "$target"
        mkdir -p "$STATE_DIR"
        printf '%s\n' "$target" > "${STATE_DIR}/selected_node.tmp.$$"
        chmod 600 "${STATE_DIR}/selected_node.tmp.$$"
        mv -f "${STATE_DIR}/selected_node.tmp.$$" "${STATE_DIR}/selected_node"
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
    clear_singbox_cache
    flush_host_dns_cache
    init_restart_singbox

    if [[ "${VPN_CTL_SKIP_VERIFY:-0}" != "1" ]]; then
        if [[ "$force_select" -eq 1 ]]; then
            wait_for_clash_api 15 || true
            if [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" && "${VPN_INIT_BACKEND:-}" != "none" ]] && ! init_is_singbox_running; then
                echo "[vpn-ctl] ERROR: sing-box failed to stay running on '${target}' (--force); rolling back to '${prev_node}'..." >&2
                if [[ "$used_catalog" -eq 1 ]]; then
                    VPN_CTL_SKIP_VALIDATE="0" python3 "$UPDATER_BIN" --activate "$prev_node" >/dev/null 2>&1 || true
                else
                    set_config_default_node "$prev_node" || set_config_default_node "auto-proxy" || true
                    write_file_atomic "${RUN_VPN_DIR}/selected_node" "$prev_node"
                fi
                if [[ "$prev_mode" == "direct" ]]; then
                    cmd_direct >/dev/null 2>&1 || true
                else
                    init_restart_singbox || true
                fi
                exit 1
            fi
        else
            wait_for_clash_api 30 || true
            if ! probe_live_egress; then
                echo "[vpn-ctl] WARNING: Node '${target}' failed live L7 HTTPS check; rolling back to '${prev_node}'..." >&2
                if [[ "$used_catalog" -eq 1 ]]; then
                    VPN_CTL_SKIP_VALIDATE="0" python3 "$UPDATER_BIN" --activate "$prev_node" >/dev/null 2>&1 || true
                else
                    set_config_default_node "$prev_node" || set_config_default_node "auto-proxy" || true
                    write_file_atomic "${RUN_VPN_DIR}/selected_node" "$prev_node"
                fi
                if [[ "$prev_mode" == "direct" ]]; then
                    echo "[vpn-ctl] Restoring previous DIRECT mode cleanly..." >&2
                    cmd_direct >/dev/null 2>&1 || true
                else
                    close_clash_connections
                    clear_singbox_cache
                    flush_host_dns_cache
                    init_restart_singbox || true
                fi
                notify_desktop_user \
                    "host-vpn: Node Rolled Back" \
                    "Selected node '${target}' failed live check; restored '${prev_node}'." \
                    "normal" 8000
                exit 1
            fi
        fi
        # Measure live L7 latency & explicit exit-IP VPN/Proxy flags IN PARALLEL (~1-1.5s total),
        # persist into nodes.metrics.json, and print BOTH metrics right next to the active server name.
        local live_metric_json=""
        live_metric_json="$(uvpn_ctl live-metric "$target" 2>/dev/null || true)"
        if [[ -n "$live_metric_json" ]]; then
            python3 "$UPDATER_BIN" --record-metric "$live_metric_json" >/dev/null 2>&1 || true
            printf '%s' "$live_metric_json" | uvpn_ctl print-live-metric 2>/dev/null || true
        fi
        # Bust status dashboard GeoIP cache asynchronously so CLI returns immediately
        if [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" ]]; then
            (curl -fsS --connect-timeout 1 --max-time 4 "${VPN_STATUS_URL}/api/status?refresh=1&bust=1" </dev/null >/dev/null 2>&1 &) || true
        fi
    fi

    local cur_mode_after
    cur_mode_after="$(read_state_file "${RUN_VPN_DIR}/mode" "strict")"
    case "$cur_mode_after" in
        fallback) write_file_atomic "${RUN_VPN_DIR}/state" "FALLBACK" ;;
        proxy)    write_file_atomic "${RUN_VPN_DIR}/state" "PROXY_ONLY" ;;
        *)        write_file_atomic "${RUN_VPN_DIR}/state" "UP" ;;
    esac
    echo "[vpn-ctl] Pinned active node cleanly to '${target}' (auto-failover is $([[ "${VPN_AUTO_FAILOVER:-0}" == "1" ]] && echo ON || echo OFF))."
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
        if [[ ! "$h" =~ ^[a-zA-Z0-9.-]+$ ]] || [[ "$h" == .* || "$h" == *. || "$h" == *..* ]]; then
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
    "$IPT4" -t filter -N "$BS_CHAIN" 2>/dev/null || true
    "$IPT4" -t filter -F "$BS_CHAIN"

    # Scoped strictly to UID 0 (root updater) -> HTTPS/HTTP to resolved IPs (or DNS bootstrap)
    "$IPT4" -t filter -A "$BS_CHAIN" -m owner --uid-owner 0 -d 1.1.1.1 -p udp --dport 53 -j ACCEPT
    "$IPT4" -t filter -A "$BS_CHAIN" -m owner --uid-owner 0 -d 8.8.8.8 -p udp --dport 53 -j ACCEPT
    "$IPT4" -t filter -A "$BS_CHAIN" -m owner --uid-owner 0 -d 1.1.1.1 -p tcp --dport 443 -j ACCEPT

    local all_ips=""
    local host ips
    for host in "${valid_hosts[@]}"; do
        ips=""
        # ST-G3: resolve via marked UDP DNS (SO_MARK=255) so DEVINFRA_DNS_NAT never hijacks cold-start lookup
        ips="$(uvpn_ctl resolve-marked "$host" 2>/dev/null || true)"
        if [[ -z "$ips" ]] && command -v getent >/dev/null 2>&1; then
            ips="$(getent ahostsv4 "$host" 2>/dev/null | awk '{print $1}' | sort -u || true)"
        fi
        [[ -n "$ips" ]] && all_ips="${all_ips}"$'\n'"${ips}"
    done

    local ip_addr
    local seen_ips=" "
    for ip_addr in $all_ips; do
        if [[ "$ip_addr" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && [[ "$seen_ips" != *" ${ip_addr} "* ]]; then
            seen_ips="${seen_ips}${ip_addr} "
            "$IPT4" -t filter -A "$BS_CHAIN" -m owner --uid-owner 0 -d "$ip_addr" -p tcp --dport 443 -j ACCEPT
            "$IPT4" -t filter -A "$BS_CHAIN" -m owner --uid-owner 0 -d "$ip_addr" -p tcp --dport 80 -j ACCEPT
        fi
    done
    echo "[vpn-ctl] Scoped bootstrap-allow armed for '${valid_hosts[*]}' (UID 0 only)."
}

cmd_bootstrap_revoke() {
    require_root "bootstrap-revoke"
    ensure_backend_or_fail
    "$IPT4" -t filter -F "$BS_CHAIN" 2>/dev/null || true
    echo "[vpn-ctl] Scoped bootstrap-allow revoked."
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

    if command -v journalctl >/dev/null 2>&1; then
        if [[ "$save_logs" -eq 1 ]]; then
            local fin_args=(--finalize-diag)
            [[ -n "$out_path" ]] && fin_args+=(--diag-out "$out_path")
            { journalctl "${jctl_args[@]}" 2>&1 || true; } | python3 "$UPDATER_BIN" "${fin_args[@]}"
        else
            journalctl "${jctl_args[@]}" 2>&1 | python3 "$UPDATER_BIN" --redact-stream
        fi
    else
        local log_dir="${HOST_VPN_LOG_DIR:-/var/log/devinfra-vpn}"
        local tail_args=(-n "$lines")
        [[ "$follow" -eq 1 ]] && tail_args+=(-f)
        if [[ "$save_logs" -eq 1 ]]; then
            local fin_args=(--finalize-diag)
            [[ -n "$out_path" ]] && fin_args+=(--diag-out "$out_path")
            { tail "${tail_args[@]}" "${log_dir}"/*.log 2>&1 || echo "[vpn-ctl] journalctl and ${log_dir}/*.log unavailable"; } \
                | python3 "$UPDATER_BIN" "${fin_args[@]}"
        else
            { tail "${tail_args[@]}" "${log_dir}"/*.log 2>&1 || echo "[vpn-ctl] journalctl and ${log_dir}/*.log unavailable"; } \
                | python3 "$UPDATER_BIN" --redact-stream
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
    python3 "$UPDATER_BIN" --export-sfa "$out_path"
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
                source_filter="${2:?--source requires a source name}"
                shift 2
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
    local py_args=(--export-uris "$out_path")
    [[ -n "$source_filter" ]] && py_args+=(--source "$source_filter")
    python3 "$UPDATER_BIN" "${py_args[@]}"
}

cmd_hwid() {
    require_root "hwid"
    python3 "$UPDATER_BIN" --show-hwid
}

usage() {
    cat <<EOF
Usage: vpn-ctl <command> [args]

Read-only commands (no root required):
  status [--refresh]          Show fast offline server card (<0.3s) or live egress refresh (--refresh)
  check-ip                    Live non-cached IP reputation (VPN/Proxy/Hosting/Tor/Mobile) & TZ check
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
EOF
}

CMD="${1:-status}"
shift || true

case "$CMD" in
    status)           cmd_status "$@" ;;
    check-ip)         cmd_check_ip "$@" ;;
    init)             with_ctl_lock cmd_init "$@" ;;
    sync-config)      cmd_sync_config "$@" ;;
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
        if [[ "$*" == *"--best"* ]]; then
            with_ctl_lock cmd_select "$@"
        elif [[ -z "${1:-}" ]] || [[ "$*" == *"--clean"* || "$*" == *"--sort"* || "$*" == *"--no-lte"* || "$*" == *"--filter"* ]] || [[ "$#" -eq 2 && "$1" == "--source" ]] || [[ "$#" -eq 1 && "$1" == --source=* ]]; then
            cmd_select "$@"
        else
            with_ctl_lock cmd_select "$@"
        fi
        ;;
    auto)             with_ctl_lock cmd_auto "$@" ;;
    retest)           cmd_retest "$@" ;;
    hwid)             cmd_hwid "$@" ;;
    export-uris)      cmd_export_uris "$@" ;;
    bootstrap-allow)  cmd_bootstrap_allow "$@" ;;
    bootstrap-revoke) cmd_bootstrap_revoke "$@" ;;
    diag)             cmd_diag "$@" ;;
    logs)             cmd_logs "$@" ;;
    export-sfa)       cmd_export_sfa "$@" ;;
    -h|--help|help)   usage ;;
    *)                echo "[vpn-ctl] Unknown command: ${CMD}" >&2; usage >&2; exit 1 ;;
esac
