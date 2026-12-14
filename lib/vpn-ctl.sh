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
SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-$SCRIPT_DIR}"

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
    local iface cidr net_cidr
    while read -r iface cidr; do
        [[ -n "$iface" && -n "$cidr" ]] || continue
        bridges_found=1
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
        # ST-G7: loose reverse-path filtering (rp_filter=2) prevents kernel martian drops on Docker -> sing-tun forwarding
        if [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" ]] && command -v sysctl >/dev/null 2>&1; then
            sysctl -w net.ipv4.conf.all.rp_filter=2 >/dev/null 2>&1 || true
            sysctl -w "net.ipv4.conf.${TUN_IFACE}.rp_filter=2" >/dev/null 2>&1 || true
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
    curl -fsS --max-time 2 -X DELETE \
        -H "Authorization: Bearer ${secret}" \
        "${CLASH_API_URL}/connections" >/dev/null 2>&1 || true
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
        if [[ -n "$secret" ]] && curl -fsS --connect-timeout 1 --max-time 1 \
            -H "Authorization: Bearer ${secret}" \
            "${CLASH_API_URL}/proxies" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.15
    done
    return 1
}

probe_live_egress() {
    # Probe Google and Cloudflare generate_204 in parallel (4s worst-case instead of 12s sequential)
    python3 - <<'PYEOF'
import concurrent.futures, shutil, subprocess, sys

curl_bin = shutil.which("curl")
if not curl_bin:
    sys.exit(1)

urls = (
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
)

def _probe(u: str) -> bool:
    try:
        p = subprocess.run(
            [curl_bin, "-4", "--noproxy", "*", "-sS", "--connect-timeout", "2", "--max-time", "4", "-o", "/dev/null", "-w", "%{http_code}", u],
            capture_output=True, text=True,
        )
        return p.stdout.strip() in {"204", "200"}
    except Exception:
        return False

pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
futs = [pool.submit(_probe, u) for u in urls]
ok = False
try:
    for fut in concurrent.futures.as_completed(futs):
        if fut.result():
            ok = True
            break
finally:
    pool.shutdown(wait=False, cancel_futures=True)
sys.exit(0 if ok else 1)
PYEOF
}

set_config_default_node() {
    local target="$1"
    local active_cfg="${STATE_DIR}/config.active.json"
    [[ -f "$active_cfg" ]] || return 1
    python3 - "$active_cfg" "$target" <<'PYEOF'
import json, os, sys

cfg_path, target = sys.argv[1], sys.argv[2]
with open(cfg_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

changed = False
for ob in cfg.get("outbounds") or []:
    if isinstance(ob, dict) and ob.get("tag") == "proxy-select":
        allowed = list(ob.get("outbounds") or [])
        if target not in allowed:
            sys.stderr.write(f"Node '{target}' not found in proxy-select outbounds\n")
            sys.exit(2)
        ob["default"] = target
        changed = True
        break

if not changed:
    sys.stderr.write("proxy-select outbound not found\n")
    sys.exit(3)

tmp = cfg_path + ".sel.tmp"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
    f.write("\n")
os.replace(tmp, cfg_path)
PYEOF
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
    python3 - "$active_cfg" "$secret_file" "$DNS_LISTEN_PORT" <<'PYEOF' 2>/dev/null || true
import json, os, sys
cfg_path, secret_path, dns_port_s = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    dns_port = int(dns_port_s)
    if not (1 <= dns_port <= 65535):
        dns_port = 1053
except ValueError:
    dns_port = 1053

with open(cfg_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

if not isinstance(cfg, dict):
    sys.exit(0)

# Sync dns-in listen_port if stale (e.g. upgraded from 5353 -> 1053)
modified = False
for ib in cfg.get("inbounds") or []:
    if isinstance(ib, dict) and ib.get("tag") == "dns-in":
        if ib.get("listen_port") != dns_port or ib.get("listen") != "127.0.0.1":
            ib["listen"] = "127.0.0.1"
            ib["listen_port"] = dns_port
            modified = True

if modified:
    tmp_cfg = cfg_path + ".dns.tmp"
    fd = os.open(tmp_cfg, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp_cfg, cfg_path)

# Restore clash_secret if missing/empty
if not (os.path.isfile(secret_path) and os.path.getsize(secret_path) > 0):
    secret = str(((cfg.get("experimental") or {}).get("clash_api") or {}).get("secret") or "").strip()
    if secret:
        tmp = secret_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(secret + "\n")
        os.replace(tmp, secret_path)
        mode = 0o600
        try:
            import grp
            gid = grp.getgrnam("vpnstatus").gr_gid
            os.chown(secret_path, 0, gid)
            mode = 0o640
        except Exception:
            pass
        os.chmod(secret_path, mode)
PYEOF
    if [[ -f "$UPDATER_BIN" ]]; then
        python3 "$UPDATER_BIN" --sync-meta >/dev/null 2>&1 || true
    fi
}

cmd_init() {
    require_root "init"
    mkdir -p "$RUN_VPN_DIR" "$STATE_DIR"
    write_status_env
    sync_active_config_runtime
    local mode
    mode="$(read_state_file "${RUN_VPN_DIR}/mode" "${VPN_FAIL_MODE:-strict}")"
    write_file_atomic "${RUN_VPN_DIR}/mode" "$mode"

    case "$mode" in
        strict)
            apply_strict_rules
            write_file_atomic "${RUN_VPN_DIR}/state" "STARTING"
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
    init_restart_singbox
    if [[ "$(read_state_file "${RUN_VPN_DIR}/mode" "strict")" == "strict" ]]; then
        apply_strict_rules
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
    local filter_text=""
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
    if [[ -f "$catalog_file" ]] || [[ -n "$filter_text" || "$no_lte" -eq 1 || "$clean_only" -eq 1 || "$sort_results" -eq 1 ]]; then
        if [[ -f "$catalog_file" && ! -r "$catalog_file" ]]; then
            echo "[vpn-ctl] ERROR: Full server catalog (${catalog_file}) requires root. Run: sudo vpn-ctl list $*" >&2
            exit 1
        fi
        local py_args=(--list)
        [[ -n "$filter_text" ]] && py_args+=(--filter "$filter_text")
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
    local secret
    secret="$(tr -d '[:space:]' < "$secret_file")"
    python3 - "$CLASH_API_URL" "$secret" "$cur_mode" "${STATE_DIR}/config.active.json" <<'PYEOF'
import json, os, sys, urllib.error, urllib.request

api_url, secret, cur_mode, active_cfg = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
req = urllib.request.Request(f"{api_url}/proxies", headers={"Authorization": f"Bearer {secret}"})
try:
    with urllib.request.urlopen(req, timeout=3) as resp:
        proxies = json.loads(resp.read().decode("utf-8", errors="ignore")).get("proxies", {})
except (urllib.error.URLError, OSError, TimeoutError) as exc:
    if cur_mode == "direct":
        sys.stderr.write(
            "[vpn-ctl] NOTE: VPN is currently in DIRECT mode (sing-box stopped). "
            "Run 'sudo vpn-ctl strict' (or 'sudo vpn-ctl select <num>') to re-enable VPN.\n"
        )
        if os.path.isfile(active_cfg):
            try:
                with open(active_cfg, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                for ob in cfg.get("outbounds") or []:
                    if isinstance(ob, dict) and ob.get("tag") == "proxy-select":
                        opts = [n for n in (ob.get("outbounds") or []) if n != "direct"]
                        dflt = ob.get("default", "")
                        print(f"Configured nodes (VPN stopped; default: {dflt}):")
                        for idx, name in enumerate(opts, 1):
                            mark = "*" if name == dflt else " "
                            print(f" {mark} {idx:2d}. {name}")
                        sys.exit(0)
            except Exception:
                pass
    sys.stderr.write(
        f"[vpn-ctl] ERROR: Clash API unreachable at {api_url} ({exc}). "
        "Check: sudo journalctl -u devinfra-sing-box -n 20 --no-pager\n"
    )
    sys.exit(1)

sel = proxies.get("proxy-select", {})
now = sel.get("now", "")
auto_now = (proxies.get("auto-proxy") or {}).get("now", "")
options = [n for n in (sel.get("all") or []) if n != "direct"]

print(f"Active selector: {now}" + (f" -> {auto_now}" if now == "auto-proxy" and auto_now else ""))
for idx, name in enumerate(options, 1):
    obj = proxies.get(name) or {}
    hist = obj.get("history") or []
    delay = hist[-1].get("delay") if hist else None
    delay_str = f"{int(delay)} ms" if isinstance(delay, (int, float)) and delay > 0 else "n/a"
    mark = "*" if name == now else " "
    print(f" {mark} {idx:2d}. {name} ({delay_str})")
PYEOF
}

cmd_urltest() {
    require_root "urltest"
    local filter_text=""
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
    [[ "$no_lte" -eq 1 ]] && py_args+=(--no-lte)
    [[ "$clean_only" -eq 1 ]] && py_args+=(--clean)
    [[ "$tcp_only" -eq 1 ]] && py_args+=(--tcp-only)
    if [[ "$deep_ip" =~ ^[0-9]+$ ]] && [[ "$deep_ip" -gt 0 ]]; then
        py_args+=(--deep-ip "$deep_ip")
    fi
    python3 "$UPDATER_BIN" "${py_args[@]}"
}

cmd_select() {
    local arg="${1:-}"
    if [[ -z "$arg" || "$arg" == -* ]]; then
        cmd_list "$@"
        return $?
    fi
    require_root "select"

    if [[ "${arg,,}" == "direct" ]]; then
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

    if [[ -f "$catalog_file" ]]; then
        # Zero-downtime preflight BEFORE touching config.active.json or restarting active sing-box:
        # rejects dead TCP/TLS nodes in ~1-3.5s while keeping the current working VPN uninterrupted.
        if [[ "${VPN_CTL_SKIP_VERIFY:-0}" != "1" && "${arg,,}" != "auto-proxy" ]]; then
            local preflight_json="" preflight_rc=0
            preflight_json="$(python3 "$UPDATER_BIN" --preflight "$arg" 2>/dev/null)" || preflight_rc=$?
            if [[ "$preflight_rc" -ne 0 && -n "$preflight_json" ]]; then
                PREFLIGHT_JSON="$preflight_json" PREV_NODE="$prev_node" python3 - <<'PYEOF' >&2
import json, os
d = json.loads(os.environ["PREFLIGHT_JSON"])
tag = d.get("tag") or "target"
err = d.get("error") or "unreachable"
prev = os.environ.get("PREV_NODE") or "previous server"
print(f"[vpn-ctl] REJECTED: '{tag}' failed preflight ({err}).")
print(f"[vpn-ctl] Active server '{prev}' kept running untouched (0ms downtime; marked TIMEOUT in catalog).")
PYEOF
                exit 1
            elif [[ -n "$preflight_json" ]]; then
                PREFLIGHT_JSON="$preflight_json" python3 - <<'PYEOF' 2>/dev/null || true
import json, os
d = json.loads(os.environ["PREFLIGHT_JSON"])
tag = d.get("tag") or ""
ms = d.get("latency_ms")
ms_s = f" ({int(ms)} ms)" if isinstance(ms, (int, float)) and ms > 0 else ""
if tag:
    print(f"[vpn-ctl] Preflight OK: '{tag}'{ms_s} — switching cleanly...")
PYEOF
            fi
        fi
        # v2: activate ANY server from the full 500+ persistent catalog in single-node pinning mode
        used_catalog=1
        target="$(VPN_CTL_SKIP_VALIDATE="${VPN_CTL_SKIP_VERIFY:-0}" python3 "$UPDATER_BIN" --activate "$arg")" || exit 1
    else
        # Legacy fallback when nodes.catalog.json does not exist yet
        local secret_file="${RUN_VPN_DIR}/clash_secret"
        local secret=""
        [[ -r "$secret_file" ]] && secret="$(tr -d '[:space:]' < "$secret_file")"

        if [[ "$arg" =~ ^[0-9]+$ ]]; then
            target="$(python3 - "$CLASH_API_URL" "$secret" "${STATE_DIR}/config.active.json" "$arg" <<'PYEOF'
import json, os, sys, urllib.request

api_url, secret, active_cfg, idx_s = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
idx = int(idx_s)
options = []
if secret:
    try:
        req = urllib.request.Request(f"{api_url}/proxies", headers={"Authorization": f"Bearer {secret}"})
        with urllib.request.urlopen(req, timeout=2) as resp:
            proxies = json.loads(resp.read().decode("utf-8", errors="ignore")).get("proxies", {})
        options = [n for n in (proxies.get("proxy-select", {}).get("all") or []) if n != "direct"]
    except Exception:
        pass
if not options and os.path.isfile(active_cfg):
    with open(active_cfg, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    for ob in cfg.get("outbounds") or []:
        if isinstance(ob, dict) and ob.get("tag") == "proxy-select":
            options = [n for n in (ob.get("outbounds") or []) if n != "direct"]
            break
if 1 <= idx <= len(options):
    print(options[idx - 1])
else:
    sys.exit(1)
PYEOF
            )" || {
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
        # Measure live L7 latency & explicit exit-IP VPN/Proxy flags IN PARALLEL (~1-1.5s total),
        # persist into nodes.metrics.json, and print BOTH metrics right next to the active server name.
        local live_metric_json=""
        live_metric_json="$(python3 - "$target" <<'PYEOF' 2>/dev/null || true
import concurrent.futures, json, shutil, subprocess, sys, time

tag = sys.argv[1]
curl_bin = shutil.which("curl")
if not curl_bin:
    sys.exit(0)

def fetch_json(url, timeout=4):
    proc = subprocess.run(
        [curl_bin, "-4", "--noproxy", "*", "-fsS", "--connect-timeout", "2", "--max-time", str(timeout), url],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        return None
    try:
        return json.loads(proc.stdout)
    except Exception:
        return None

def measure_rtt():
    t0 = time.monotonic()
    probe = subprocess.run(
        [curl_bin, "-4", "--noproxy", "*", "-fsS", "--connect-timeout", "2", "--max-time", "4", "-o", "/dev/null", "https://www.gstatic.com/generate_204"],
        capture_output=True, text=True,
    )
    if probe.returncode == 0:
        return max(1, int((time.monotonic() - t0) * 1000))
    return None

with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
    f_rtt = pool.submit(measure_rtt)
    f_ipapi_is = pool.submit(fetch_json, "https://api.ipapi.is/", 4)
    f_ipinfo = pool.submit(fetch_json, "https://ipinfo.io/json", 4)
    latency_ms = f_rtt.result()
    ipapi_is = f_ipapi_is.result()
    ipinfo = f_ipinfo.result()

ipapi = None
if not isinstance(ipapi_is, dict):
    ipapi = fetch_json(
        "http://ip-api.com/json/?fields=status,countryCode,city,isp,org,as,mobile,proxy,hosting,query",
        timeout=4,
    )

ip = ""
country = ""
city = ""
org = ""
hosting = False
proxy = False
mobile = False
is_vpn = False
is_tor = False
checked = False

if isinstance(ipapi_is, dict) and ipapi_is.get("ip"):
    checked = True
    ip = str(ipapi_is.get("ip") or "")
    loc = ipapi_is.get("location") if isinstance(ipapi_is.get("location"), dict) else {}
    asn = ipapi_is.get("asn") if isinstance(ipapi_is.get("asn"), dict) else {}
    comp = ipapi_is.get("company") if isinstance(ipapi_is.get("company"), dict) else {}
    country = str(loc.get("country_code") or "")
    city = str(loc.get("city") or "")
    org = str(asn.get("org") or comp.get("name") or "")
    is_vpn = bool(ipapi_is.get("is_vpn", False))
    proxy = bool(ipapi_is.get("is_proxy", False))
    hosting = bool(ipapi_is.get("is_datacenter", False))
    is_tor = bool(ipapi_is.get("is_tor", False))
    mobile = bool(ipapi_is.get("is_mobile", False))

if isinstance(ipinfo, dict):
    ip = ip or str(ipinfo.get("ip") or "")
    country = country or str(ipinfo.get("country") or "")
    city = city or str(ipinfo.get("city") or "")
    org = org or str(ipinfo.get("org") or "")

if isinstance(ipapi, dict) and ipapi.get("status") == "success":
    checked = True
    ip = ip or str(ipapi.get("query") or "")
    country = country or str(ipapi.get("countryCode") or "")
    city = city or str(ipapi.get("city") or "")
    org = org or str(ipapi.get("as") or ipapi.get("org") or ipapi.get("isp") or "")
    hosting = hosting or bool(ipapi.get("hosting", False))
    proxy = proxy or bool(ipapi.get("proxy", False))
    mobile = mobile or bool(ipapi.get("mobile", False))

out = {
    "tag": tag,
    "latency_ms": latency_ms,
    "exit_ip": ip,
    "country": country,
    "city": city,
    "org": org,
    "hosting": hosting,
    "proxy": proxy,
    "mobile": mobile,
    "is_vpn": is_vpn,
    "is_tor": is_tor,
    "checked": checked,
}
print(json.dumps(out))
PYEOF
        )"
        if [[ -n "$live_metric_json" ]]; then
            python3 "$UPDATER_BIN" --record-metric "$live_metric_json" >/dev/null 2>&1 || true
            LIVE_METRIC_JSON="$live_metric_json" python3 - <<'PYEOF' 2>/dev/null || true
import json, os

d = json.loads(os.environ["LIVE_METRIC_JSON"])
tag = d.get("tag", "")
lat = d.get("latency_ms")
lat_str = f"{int(lat)} ms" if isinstance(lat, (int, float)) and lat > 0 else "n/a"
if d.get("checked"):
    if d.get("is_tor"):
        flag = "TOR/VPN*"
    elif d.get("is_vpn") and d.get("proxy"):
        flag = "VPN/PROXY*"
    elif d.get("is_vpn"):
        flag = "VPN*"
    elif d.get("proxy"):
        flag = "PROXY/VPN*"
    elif d.get("hosting"):
        flag = "VPN/HOSTING*"
    elif d.get("mobile"):
        flag = "MOBILE/LTE*"
    else:
        flag = "CLEAN*"
else:
    flag = "n/a"

loc = ", ".join(p for p in (d.get("country"), d.get("city")) if p)
ip_desc = f"{d.get('exit_ip', 'n/a')} ({loc}) {d.get('org', '')}".strip()
print(f"[vpn-ctl] Active Node   : {tag} | {lat_str} | {flag}")
if d.get("exit_ip"):
    print(f"[vpn-ctl] Verified Exit : {ip_desc}")
if d.get("checked") and flag != "CLEAN*":
    print("[vpn-ctl] Reputation    : WARN — explicit VPN/Proxy/Hosting IP flag detected (ipinfo.io / whoerip.com may flag it)")
elif d.get("checked"):
    print("[vpn-ctl] Reputation    : CLEAN (no explicit VPN/Proxy/Hosting flags)")
PYEOF
        fi
        # Bust status dashboard GeoIP cache asynchronously so CLI returns immediately
        (curl -fsS --connect-timeout 1 --max-time 4 "${VPN_STATUS_URL}/api/status?refresh=1&bust=1" >/dev/null 2>&1 &) || true
    fi

    if [[ "$prev_mode" == "direct" ]]; then
        write_file_atomic "${RUN_VPN_DIR}/state" "UP"
    fi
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
    curl -fsS --max-time 10 \
        -H "Authorization: Bearer ${secret}" \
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
    python3 - "$host_tz" <<'PYEOF'
import json, shutil, subprocess, sys

host_tz = sys.argv[1].strip()
curl_bin = shutil.which("curl")
if not curl_bin:
    sys.stderr.write("[vpn-ctl] ERROR: curl is required for check-ip\n")
    sys.exit(1)

def fetch_json(url, timeout=5):
    proc = subprocess.run(
        [curl_bin, "-4", "--noproxy", "*", "-fsS", "--connect-timeout", "3", "--max-time", str(timeout), url],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        return None, (proc.stderr or f"curl exit {proc.returncode}").strip(), proc.returncode
    try:
        return json.loads(proc.stdout), "", 0
    except Exception as exc:
        return None, str(exc), -1

ipapi_is, err0, rc0 = fetch_json("https://api.ipapi.is/", timeout=5)
ipinfo, err1, rc1 = fetch_json("https://ipinfo.io/json", timeout=5)
if not ipapi_is and not ipinfo and rc0 in (6, 7, 28) and rc1 in (6, 7, 28):
    ipapi, err2, rc2 = None, "skipped (tunnel egress/DNS unreachable)", 28
else:
    ipapi, err2, rc2 = fetch_json(
        "http://ip-api.com/json/?fields=status,country,countryCode,city,isp,org,as,timezone,mobile,proxy,hosting,query",
        timeout=5,
    )

if not ipapi_is and not ipinfo and not ipapi:
    sys.stderr.write(f"[vpn-ctl] ERROR: Live IP check failed (ipapi.is: {err0}; ipinfo: {err1}; ip-api: {err2})\n")
    sys.stderr.write("[vpn-ctl] Hint: Live tunnel egress appears down. Run 'sudo vpn-ctl urltest' and 'sudo vpn-ctl select <num>' (or 'vpn-ctl diag').\n")
    sys.exit(1)

loc_is = (ipapi_is or {}).get("location") if isinstance((ipapi_is or {}).get("location"), dict) else {}
asn_is = (ipapi_is or {}).get("asn") if isinstance((ipapi_is or {}).get("asn"), dict) else {}
comp_is = (ipapi_is or {}).get("company") if isinstance((ipapi_is or {}).get("company"), dict) else {}

ip = (ipinfo or {}).get("ip") or (ipapi_is or {}).get("ip") or (ipapi or {}).get("query") or "n/a"
country = (ipinfo or {}).get("country") or loc_is.get("country_code") or (ipapi or {}).get("countryCode") or ""
city = (ipinfo or {}).get("city") or loc_is.get("city") or (ipapi or {}).get("city") or ""
org = (ipinfo or {}).get("org") or asn_is.get("org") or comp_is.get("name") or (ipapi or {}).get("as") or (ipapi or {}).get("isp") or ""
isp = (ipapi or {}).get("isp") or comp_is.get("name") or ""
ip_tz = (ipinfo or {}).get("timezone") or loc_is.get("timezone") or (ipapi or {}).get("timezone") or ""

print(f"Exit IP         : {ip}")
print(f"Location        : {', '.join(p for p in (country, city) if p) or 'n/a'}")
print(f"ASN / Org       : {org or 'n/a'}")
if isp and isp not in org:
    print(f"ISP             : {isp}")

checked = False
is_vpn = False
is_proxy = False
is_hosting = False
is_tor = False
is_mobile = False
sources = []

if isinstance(ipapi_is, dict) and ipapi_is.get("ip"):
    checked = True
    sources.append("ipapi.is")
    is_vpn = is_vpn or bool(ipapi_is.get("is_vpn", False))
    is_proxy = is_proxy or bool(ipapi_is.get("is_proxy", False))
    is_hosting = is_hosting or bool(ipapi_is.get("is_datacenter", False))
    is_tor = is_tor or bool(ipapi_is.get("is_tor", False))
    is_mobile = is_mobile or bool(ipapi_is.get("is_mobile", False))

if isinstance(ipapi, dict) and ipapi.get("status") == "success":
    checked = True
    sources.append("ip-api.com")
    is_hosting = is_hosting or bool(ipapi.get("hosting", False))
    is_proxy = is_proxy or bool(ipapi.get("proxy", False))
    is_mobile = is_mobile or bool(ipapi.get("mobile", False))

if checked:
    flags = [
        name for name, val in (
            ("VPN", is_vpn),
            ("PROXY", is_proxy),
            ("HOSTING/DATACENTER", is_hosting),
            ("TOR", is_tor),
            ("MOBILE/LTE", is_mobile),
        ) if val
    ]
    src_note = f" [{', '.join(sources)}]" if sources else ""
    if flags:
        print(f"IP Reputation   : WARN — FLAGGED ({', '.join(flags)}){src_note}")
        print("Privacy Verdict : Explicit VPN/Proxy/Datacenter IP (ipinfo.io / whoerip.com will likely flag it; NOT a kill-switch leak).")
    else:
        print(f"IP Reputation   : CLEAN (vpn=false, proxy=false, hosting=false, tor=false, mobile=false){src_note}")
        print("Privacy Verdict : CLEAN (residential/ISP ASN).")
else:
    print(f"IP Reputation   : unavailable ({err0 or err2 or 'reputation APIs unreachable'})")

if ip_tz:
    if host_tz:
        match = "MATCH" if ip_tz == host_tz else "MISMATCH (browser JS timezone differs from exit IP)"
        print(f"Timezone Check  : IP={ip_tz} | Host={host_tz} -> {match}")
    else:
        print(f"Timezone Check  : IP={ip_tz}")
PYEOF
}

cmd_status() {
    local raw_json=""
    if raw_json="$(curl -fsS --max-time 8 "${VPN_STATUS_URL}/api/status" 2>/dev/null)" && [[ -n "$raw_json" ]]; then
        if STATUS_JSON="$raw_json" python3 - "$STATUS_PORT" <<'PYEOF'
import json, os, sys

status_port = sys.argv[1]
d = json.loads(os.environ["STATUS_JSON"])
ni = d.get("node_info") or {}
eg = d.get("egress") or {}
rep = eg.get("reputation") or {}

if eg.get("ok"):
    country = str(eg.get("country") or "").strip()
    city = str(eg.get("city") or "").strip()
    loc = f"{country}, {city}" if (country and city) else (country or city)
    eg_str = f"{eg.get('ip', 'n/a')} ({loc}) {eg.get('org', '')}".strip() if loc else f"{eg.get('ip', 'n/a')} {eg.get('org', '')}".strip()
else:
    eg_str = f"FAILED: {eg.get('error', 'no egress')}"

sb_up = d.get("singbox_running")
sb_uptime = str(d.get("singbox_uptime") or "").strip()
sb_state = f"RUNNING (up {sb_uptime})" if (sb_up and sb_uptime) else ("RUNNING" if sb_up else "STOPPED")
tun_state = "UP" if d.get("tun_up") else "DOWN"
tun_parts = [str(d.get("tun_iface") or "sing-tun")]
if d.get("tun_ip"):
    tun_parts.append(str(d["tun_ip"]))
if d.get("tun_mtu"):
    tun_parts.append(f"MTU {d['tun_mtu']}")
if ni.get("tun_stack"):
    tun_parts.append(f"stack={ni['tun_stack']}")
if ni.get("dns_listen_port"):
    tun_parts.append(f"dns :{ni['dns_listen_port']}")

delay = d.get("delay_ms")
delay_str = f"{delay} ms" if delay else "n/a"
pin_mode = str(d.get("pin_mode") or "").strip()
auto_fo = d.get("auto_failover")
pin_suffix = ""
if pin_mode:
    fo_str = "ON" if auto_fo else "OFF"
    pin_suffix = f"  [Pinning: {pin_mode} | Auto-Failover: {fo_str}]"

cat_idx = ni.get("catalog_index") or 0
cat_total = d.get("catalog_total") or ni.get("catalog_total") or 0
idx_suffix = f"  [#{cat_idx}/{cat_total}]" if (cat_idx and cat_total) else ""
lte_suffix = " [LTE]" if ni.get("is_lte") else ""

print(f"Mode / State    : {d.get('mode')} / {d.get('state')}{pin_suffix}")
print(f"Active Node     : {d.get('active_node')} ({delay_str}){idx_suffix}{lte_suffix}")

proto_parts = []
if ni.get("type"):
    proto_parts.append(str(ni["type"]))
if ni.get("flow"):
    proto_parts.append(f"flow={ni['flow']}")
if ni.get("security") and ni.get("security") != "none":
    sec_s = str(ni["security"])
    if ni.get("utls"):
        sec_s += f" (uTLS={ni['utls']})"
    proto_parts.append(sec_s)
if ni.get("sni"):
    proto_parts.append(f"SNI={ni['sni']}")
if ni.get("transport"):
    proto_parts.append(f"transport={ni['transport']}")
if proto_parts:
    print(f"Protocol        : {' | '.join(proto_parts)}")

if ni.get("server") and ni.get("server_port"):
    print(f"Endpoint        : {ni['server']}:{ni['server_port']}")

print(f"sing-box / TUN  : {sb_state} / {tun_state} ({' | '.join(tun_parts)})")
if cat_total and cat_total > (d.get("total_nodes") or 0):
    print(f"Catalog / Pool  : {d.get('total_nodes', 1)} active in sing-box / {cat_total} total in catalog")
else:
    print(f"Reachable Pool  : {d.get('reachable_nodes')}/{d.get('total_nodes')}")
print(f"Live Egress     : {eg_str}")

if rep.get("checked"):
    flags = [name for name in ("hosting", "proxy", "mobile") if rep.get(name)]
    if flags:
        print(f"IP Reputation   : FLAGGED ({', '.join(flags)}) — whoerip.com may mark VPN: Detected")
    else:
        print("IP Reputation   : CLEAN (no hosting/proxy/mobile flags)")

ip_tz = str(eg.get("timezone") or rep.get("timezone") or "").strip()
host_tz = str(d.get("host_timezone") or "").strip()
if ip_tz and host_tz:
    tz_flag = "MATCH" if ip_tz == host_tz else "MISMATCH"
    print(f"Timezone Check  : IP={ip_tz} | Host={host_tz} ({tz_flag})")

print(f"Dashboard       : http://127.0.0.1:{status_port}")
PYEOF
        then
            return 0
        fi
    fi

    echo "Mode / State    : $(read_state_file "${RUN_VPN_DIR}/mode" "unknown") / $(read_state_file "${RUN_VPN_DIR}/state" "UNKNOWN")"
    echo "sing-box        : $(init_is_singbox_running && echo RUNNING || echo STOPPED)"
    echo "Dashboard       : unreachable at ${VPN_STATUS_URL}"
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
        if command -v python3 >/dev/null 2>&1; then
            ips="$(python3 - "$host" <<'PYEOF' 2>/dev/null || true
import ipaddress, random, socket, struct, sys
host = sys.argv[1].strip()
try:
    ipaddress.IPv4Address(host)
    print(host)
    sys.exit(0)
except ValueError:
    pass
SO_MARK = 36
for srv in ("1.1.1.1", "8.8.8.8"):
    txid = random.randint(1, 65534)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in host.strip(".").split(".") if p)
    pkt = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(2.0)
        try:
            s.setsockopt(socket.SOL_SOCKET, SO_MARK, 255)
        except OSError:
            pass
        s.sendto(pkt, (srv, 53))
        data, _ = s.recvfrom(1500)
        if len(data) < 12:
            continue
        r_txid, _, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
        if r_txid != txid:
            continue
        off = 12
        def skip(buf, o):
            while o < len(buf):
                l = buf[o]
                if l == 0:
                    return o + 1
                if (l & 0xC0) == 0xC0:
                    return o + 2
                o += 1 + l
            return len(buf)
        for _ in range(qd):
            off = skip(data, off) + 4
        found = []
        for _ in range(an):
            off = skip(data, off)
            if off + 10 > len(data):
                break
            rt, rc, _, rl = struct.unpack("!HHIH", data[off:off+10])
            off += 10
            if rt == 1 and rc == 1 and rl == 4 and off + 4 <= len(data):
                found.append(str(ipaddress.IPv4Address(data[off:off+4])))
            off += rl
        if found:
            for ip in sorted(set(found)):
                print(ip)
            sys.exit(0)
    except OSError:
        continue
    finally:
        s.close()
PYEOF
)"
        fi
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
    local out_path="${1:--}"
    python3 "$UPDATER_BIN" --export-uris "$out_path"
}

cmd_hwid() {
    require_root "hwid"
    python3 "$UPDATER_BIN" --show-hwid
}

usage() {
    cat <<EOF
Usage: vpn-ctl <command> [args]

Read-only commands (no root required):
  status                      Show detailed server card (protocol, endpoint, IP reputation, TZ check)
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
  select [<num|tag> | --clean --sort --no-lte]
                              Show servers with latency & IP flags, or pin strictly 1 server cleanly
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
        if [[ -z "${1:-}" || "${1:-}" == -* ]]; then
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
