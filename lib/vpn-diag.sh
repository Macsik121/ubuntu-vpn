#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Sequential 7-Step Linux Host Network Diagnostic Suite (D6)
#
# Runs all essential network, VPN, DNS, leak, and coexistence checks sequentially:
#   [1/7] Service, sing-box & TUN status
#   [2/7] OS adapters, Docker/foreign-VPN coexistence & port conflicts
#   [3/7] Default routes, fwmark 0xff rule, kill-switch chains & DNS config
#   [4/7] ping -c 4 (google.com, github.com, cloudflare.com, 1.1.1.1, 8.8.4.4)
#         + real L7 HTTPS timing (accounts for ICMP-over-VLESS/Hysteria2 TUN)
#   [5/7] dig google.com / github.com + direct-DNS leak check (@8.8.8.8 / @1.1.1.1)
#   [6/7] curl https://ipinfo.io/json + IPv6 leak test
#   [7/7] MTU check, redacted recent errors & PASS / WARN / FAIL summary
# ==============================================================================
set -euo pipefail

# ST-G0: resolve symlinks (/usr/local/bin/vpn-diag -> /usr/local/lib/devinfra-vpn/vpn-diag.sh)
SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-$SCRIPT_DIR}"

# shellcheck source=/dev/null
source "${HOST_VPN_LIB_DIR}/adapters.sh"

sanitize_proxy_env
load_host_vpn_env "${HOST_VPN_ENV_FILE:-/etc/devinfra-vpn/vpn.env}" || true

TUN_IFACE="${VPN_TUN_IFACE:-sing-tun}"
STATUS_PORT="${VPN_STATUS_PORT:-9099}"
CLASH_PORT="${VPN_CLASH_PORT:-9090}"
MIXED_PORT="${VPN_MIXED_PORT:-2080}"
DNS_LISTEN_PORT="${VPN_DNS_LISTEN_PORT:-1053}"
RUN_VPN_DIR="${HOST_VPN_RUN_DIR:-/run/devinfra-vpn}"
LOG_DIR="${HOST_VPN_LOG_DIR:-/var/log/devinfra-vpn}"
VPN_CTL_BIN="${VPN_CTL_BIN:-/usr/local/bin/vpn-ctl}"
[[ -x "$VPN_CTL_BIN" ]] || VPN_CTL_BIN="${HOST_VPN_LIB_DIR}/vpn-ctl.sh"

PING_TARGETS=(google.com github.com cloudflare.com 1.1.1.1 8.8.4.4)
DIG_TARGETS=(google.com github.com)
HTTPS_TARGETS=(https://google.com https://github.com https://cloudflare.com)

DRY_RUN=0
[[ "${1:-}" == "--dry-run" ]] && DRY_RUN=1

PASS_CNT=0
WARN_CNT=0
FAIL_CNT=0

pass() { PASS_CNT=$((PASS_CNT + 1)); printf '  [PASS] %s\n' "$*"; }
warn() { WARN_CNT=$((WARN_CNT + 1)); printf '  [WARN] %s\n' "$*"; }
fail() { FAIL_CNT=$((FAIL_CNT + 1)); printf '  [FAIL] %s\n' "$*"; }
info() { printf '  [INFO] %s\n' "$*"; }

section() {
    printf '\n==================================================================\n'
    printf ' %s\n' "$1"
    printf '==================================================================\n'
}

echo "host-vpn Network Diagnostics — $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
echo "Dashboard: http://127.0.0.1:${STATUS_PORT}  (Exit IP JSON: https://ipinfo.io/json)"

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] Planned sequential checks:"
    echo "  [1/7] Service & TUN status (${TUN_IFACE})"
    echo "  [2/7] Adapters, Docker bridges, foreign VPNs, system proxies, port conflicts"
    echo "  [3/7] Routes, fwmark 0xff, DEVINFRA_* kill-switch chains, DNS resolver"
    echo "  [4/7] ping -c 4: ${PING_TARGETS[*]} + HTTPS timing"
    echo "  [5/7] dig: ${DIG_TARGETS[*]} + @8.8.8.8 leak check"
    echo "  [6/7] curl https://ipinfo.io/json + IPv6 leak check"
    echo "  [7/7] MTU check, redacted recent errors & summary"
    exit 0
fi

# ------------------------------------------------------------------------------
# [1/7] Service, sing-box & TUN Status
# ------------------------------------------------------------------------------
section "[1/7] Service, sing-box & TUN Status"
MODE="unknown"
STATE="UNKNOWN"
[[ -r "${RUN_VPN_DIR}/mode" ]] && MODE="$(tr -d '\r\n' < "${RUN_VPN_DIR}/mode")"
[[ -r "${RUN_VPN_DIR}/state" ]] && STATE="$(tr -d '\r\n' < "${RUN_VPN_DIR}/state")"
info "Mode / State : ${MODE} / ${STATE}"

if init_is_singbox_running; then
    pass "sing-box process is running (PID: $(pgrep -x sing-box 2>/dev/null | head -n 1 || echo n/a))"
else
    if [[ "$MODE" == "direct" ]]; then
        warn "sing-box is stopped (expected in direct mode)"
    else
        fail "sing-box process is NOT running"
    fi
fi

if command -v ip >/dev/null 2>&1 && ip link show "$TUN_IFACE" >/dev/null 2>&1; then
    TUN_INFO="$(ip -o -4 addr show dev "$TUN_IFACE" 2>/dev/null | awk '{print $4}' | head -n 1 || true)"
    TUN_MTU="$(ip -o link show dev "$TUN_IFACE" 2>/dev/null | grep -Eo 'mtu [0-9]+' | awk '{print $2}' || true)"
    pass "TUN interface ${TUN_IFACE} is UP (ip=${TUN_INFO:-n/a}, mtu=${TUN_MTU:-n/a})"
else
    if [[ "$MODE" == "direct" || "$MODE" == "proxy" ]]; then
        info "TUN interface ${TUN_IFACE} is absent (expected in ${MODE} mode)"
    else
        fail "TUN interface ${TUN_IFACE} is DOWN"
    fi
fi

if [[ -x "$VPN_CTL_BIN" ]]; then
    "$VPN_CTL_BIN" status 2>/dev/null | sed 's/^/  /' || true
fi

# ------------------------------------------------------------------------------
# [2/7] OS Adapters, Coexistence & Port Conflicts
# ------------------------------------------------------------------------------
section "[2/7] OS Adapters, Coexistence & Port Conflicts"
info "InitAdapter=$(detect_init_backend) | DnsAdapter=$(detect_dns_backend) | FirewallAdapter=$(detect_fw_backend || echo none) | NotifyAdapter=$(detect_notify_backend)"

BRIDGES="$(detect_docker_bridges || true)"
if [[ -n "$BRIDGES" ]]; then
    info "Docker/Podman bridges detected:"
    printf '%s\n' "$BRIDGES" | sed 's/^/    - /'
else
    info "No Docker/Podman bridges detected"
fi

FOREIGN="$(detect_foreign_vpns || true)"
if [[ -n "$FOREIGN" ]]; then
    warn "Foreign VPN interfaces detected: $(echo "$FOREIGN" | tr '\n' ' ')"
else
    pass "No conflicting foreign VPN interfaces detected"
fi

PROXIES="$(detect_system_proxies || true)"
if [[ -n "$PROXIES" ]]; then
    warn "Pre-existing system proxy detected (bypassed internally by host-vpn):"
    printf '%s\n' "$PROXIES" | sed 's/^/    - /'
else
    pass "No conflicting system proxy env/DE variables detected"
fi

CONFLICTS="$(detect_port_conflicts "$CLASH_PORT" "$STATUS_PORT" "$MIXED_PORT" "$DNS_LISTEN_PORT" || true)"
if [[ -n "$CONFLICTS" ]]; then
    fail "Foreign port conflicts on host-vpn loopback ports: $(echo "$CONFLICTS" | tr '\n' ' ')"
else
    pass "Control loopback ports (${CLASH_PORT}, ${STATUS_PORT}, ${MIXED_PORT}, ${DNS_LISTEN_PORT}) free of foreign conflicts"
fi

# ------------------------------------------------------------------------------
# [3/7] Routing, fwmark 0xff, Kill-Switch Chains & DNS Config
# ------------------------------------------------------------------------------
section "[3/7] Routing, fwmark 0xff, Kill-Switch & DNS Config"
if command -v ip >/dev/null 2>&1; then
    info "Default IPv4 routes:"
    ip -4 route show default 2>/dev/null | sed 's/^/    /' || true
    if ip rule show 2>/dev/null | grep -Eq 'fwmark (0xff|255)'; then
        pass "Policy routing rule for fwmark 0xff -> main is active"
    elif [[ "$MODE" == "strict" || "$MODE" == "fallback" ]]; then
        fail "Missing ip rule for fwmark 0xff lookup main"
    else
        info "fwmark 0xff rule not active (mode=${MODE})"
    fi
fi

IPT_BIN=""
for cand in iptables-nft iptables-legacy iptables; do
    command -v "$cand" >/dev/null 2>&1 && { IPT_BIN="$cand"; break; }
done
if [[ -n "$IPT_BIN" && "$(id -u)" -eq 0 ]]; then
    if "$IPT_BIN" -S OUTPUT 2>/dev/null | grep -q -- '-j DEVINFRA_OUT'; then
        pass "IPv4 kill-switch jump (-j DEVINFRA_OUT) is armed (${IPT_BIN})"
    elif [[ "$MODE" == "strict" ]]; then
        fail "IPv4 kill-switch chain DEVINFRA_OUT is NOT linked in OUTPUT"
    else
        info "Kill-switch chain DEVINFRA_OUT inactive (mode=${MODE})"
    fi
    if "$IPT_BIN" -t nat -S OUTPUT 2>/dev/null | grep -q -- '-j DEVINFRA_DNS_NAT'; then
        pass "Transparent DNS NAT redirect (:53 -> 127.0.0.1:${DNS_LISTEN_PORT}) is armed"
    elif [[ "$MODE" == "strict" ]]; then
        warn "DEVINFRA_DNS_NAT not linked in nat OUTPUT"
    fi
else
    info "Run with sudo to inspect kernel iptables chains (DEVINFRA_OUT / DEVINFRA_DNS_NAT)"
fi

if [[ -r /etc/resolv.conf ]]; then
    info "/etc/resolv.conf nameservers: $(grep -E '^nameserver' /etc/resolv.conf | tr '\n' ' ' || echo none)"
fi

# ST-G7: check rp_filter when Docker/Podman bridges exist
if [[ -n "$BRIDGES" && -r /proc/sys/net/ipv4/conf/all/rp_filter ]]; then
    RP_ALL="$(tr -d '\r\n' < /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null || echo "")"
    if [[ "$RP_ALL" == "1" ]]; then
        warn "Strict net.ipv4.conf.all.rp_filter=1 with active Docker bridges may drop container -> ${TUN_IFACE} traffic (run 'sudo vpn-ctl init' to set loose rp_filter=2)"
    else
        pass "Kernel rp_filter=${RP_ALL:-unknown} compatible with Docker -> ${TUN_IFACE} forwarding"
    fi
fi

# ------------------------------------------------------------------------------
# [4/7] ICMP ping -c 4 (5 targets) + Real L7 HTTPS Timing
# ------------------------------------------------------------------------------
section "[4/7] ICMP ping -c 4 & Real L7 HTTPS Timing"
info "Note: VLESS/Hysteria2 TUN proxies tunnel TCP/UDP; raw ICMP echo loss is normal if upstream drops ICMP."

HTTPS_OK_COUNT=0
for url in "${HTTPS_TARGETS[@]}"; do
    out="$(curl -4 -sS --max-time 6 -o /dev/null -w '%{http_code} %{time_total}s' "$url" 2>/dev/null || true)"
    [[ -n "$out" ]] || out="000 0s"
    code="${out%% *}"
    elapsed="${out#* }"
    if [[ "$code" =~ ^(200|204|301|302)$ ]]; then
        HTTPS_OK_COUNT=$((HTTPS_OK_COUNT + 1))
        pass "HTTPS ${url} -> HTTP ${code} (${elapsed})"
    else
        fail "HTTPS ${url} -> failed (${out})"
    fi
done

if [[ "$HTTPS_OK_COUNT" -eq 0 ]] && init_is_singbox_running; then
    proxy_code="$(curl -4 -sS --max-time 6 --proxy "http://127.0.0.1:${MIXED_PORT}" -o /dev/null -w '%{http_code}' https://www.gstatic.com/generate_204 2>/dev/null || echo 000)"
    if [[ "$proxy_code" == "204" || "$proxy_code" == "200" ]]; then
        info "Mixed proxy 127.0.0.1:${MIXED_PORT} SUCCEEDED (HTTP ${proxy_code}) while TUN failed -> outbound proxy works; issue is TUN/DNS routing."
    else
        info "Mixed proxy 127.0.0.1:${MIXED_PORT} also failed (HTTP ${proxy_code}) -> outbound proxy/node handshake or upstream DNS failed."
    fi
fi

if command -v ping >/dev/null 2>&1; then
    for host in "${PING_TARGETS[@]}"; do
        printf '  --- ping -c 4 %s ---\n' "$host"
        if ping_out="$(ping -4 -c 4 -W 2 "$host" 2>&1)"; then
            summary="$(printf '%s\n' "$ping_out" | tail -n 2 | tr '\n' ' ')"
            pass "ping -c 4 ${host}: ${summary}"
        else
            summary="$(printf '%s\n' "$ping_out" | tail -n 2 | tr '\n' ' ')"
            if [[ "$HTTPS_OK_COUNT" -gt 0 ]]; then
                warn "ping -c 4 ${host} dropped/timed out (expected for ICMP over VLESS/Hy2 TUN; HTTPS is healthy): ${summary}"
            else
                fail "ping -c 4 ${host} failed and HTTPS is down: ${summary}"
            fi
        fi
    done
else
    warn "ping command not installed (install iputils-ping)"
fi

# ------------------------------------------------------------------------------
# [5/7] DNS Resolution (dig) & Direct-DNS Leak Test
# ------------------------------------------------------------------------------
section "[5/7] DNS Resolution (dig) & Direct-DNS Leak Check"
if command -v dig >/dev/null 2>&1; then
    for dom in "${DIG_TARGETS[@]}"; do
        raw_dig="$(dig +short +time=3 +tries=1 "$dom" A 2>&1 || true)"
        # ST-G10: dig +short prints ';; communications error...' to stdout on timeout — match strictly IPv4 A records
        ans="$(printf '%s\n' "$raw_dig" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -n 3 | tr '\n' ' ' || true)"
        if [[ -n "$ans" ]]; then
            pass "dig ${dom} -> ${ans}"
        else
            err_hint="$(printf '%s\n' "$raw_dig" | head -n 2 | tr '\n' ' ')"
            fail "dig ${dom} returned no A records (${err_hint:-timeout})"
        fi
    done

    # Leak check: raw UDP:53 to 8.8.8.8 must be transparently hijacked by sing-box dns-in or rejected in strict mode
    leak_out="$(dig @8.8.8.8 +time=2 +tries=1 +stats google.com A 2>&1 || true)"
    if grep -q 'ANSWER SECTION' <<< "$leak_out"; then
        info "dig @8.8.8.8 answered (in strict mode this is transparently intercepted by sing-box dns-in :${DNS_LISTEN_PORT} -> DoH)"
    elif [[ "$MODE" == "strict" ]]; then
        pass "dig @8.8.8.8 blocked directly by strict kill-switch (zero cleartext ISP DNS leak)"
    else
        warn "dig @8.8.8.8 failed in ${MODE} mode"
    fi
else
    warn "dig command not installed (install dnsutils / bind-utils); falling back to getent"
    for dom in "${DIG_TARGETS[@]}"; do
        ans="$(getent ahostsv4 "$dom" 2>/dev/null | awk '{print $1}' | sort -u | head -n 3 | tr '\n' ' ' || true)"
        if [[ -n "$ans" ]]; then
            pass "getent ${dom} -> ${ans}"
        else
            fail "getent ${dom} failed"
        fi
    done
fi

# ------------------------------------------------------------------------------
# [6/7] Exit IP (curl https://ipinfo.io/json) & IPv6 Leak Test
# ------------------------------------------------------------------------------
section "[6/7] Exit IP (curl https://ipinfo.io/json) & IPv6 Leak Check"
if ipinfo_body="$(curl -4 -fsS --max-time 6 https://ipinfo.io/json 2>&1)"; then
    pass "curl https://ipinfo.io/json succeeded:"
    printf '%s\n' "$ipinfo_body" | sed 's/^/    /'
else
    warn "curl https://ipinfo.io/json failed or rate-limited (${ipinfo_body}); checking fallback https://api.ip.sb/geoip"
    if fallback_body="$(curl -4 -fsS --max-time 6 https://api.ip.sb/geoip 2>&1)"; then
        pass "Fallback GeoIP succeeded: ${fallback_body}"
    else
        fail "Both ipinfo.io/json and fallback GeoIP failed"
    fi
fi

# IPv6 leak check
if v6_ip="$(curl -6 -fsS --max-time 3 https://api64.ipify.org 2>/dev/null)" && [[ -n "$v6_ip" && "$v6_ip" == *:* ]]; then
    if [[ "$MODE" == "strict" ]]; then
        fail "IPv6 LEAK DETECTED! Public IPv6 returned in strict mode: ${v6_ip}"
    else
        warn "Public IPv6 egress active (${v6_ip}) in ${MODE} mode"
    fi
else
    pass "Zero IPv6 leak (public IPv6 egress blocked/unavailable as expected)"
fi

# ------------------------------------------------------------------------------
# [7/7] MTU Check, Recent Errors & Summary
# ------------------------------------------------------------------------------
section "[7/7] MTU Check, Recent Errors & Final Summary"
if [[ -n "${TUN_MTU:-}" ]]; then
    if (( TUN_MTU >= 1200 && TUN_MTU <= 1420 )); then
        pass "TUN MTU=${TUN_MTU} is within safe range (1200..1420; use 1200 for nested double-VPN)"
    else
        warn "TUN MTU=${TUN_MTU} is outside recommended range (1200..1420)"
    fi
fi

if [[ -r "${LOG_DIR}/sing-box.log" ]]; then
    info "Recent sing-box warnings/errors (${LOG_DIR}/sing-box.log):"
    grep -E 'WARN|ERROR|FATAL' "${LOG_DIR}/sing-box.log" | tail -n 5 | sed -E 's|https?://[^ ]+|<url-redacted>|g; s/^/    /' || true
elif command -v journalctl >/dev/null 2>&1; then
    info "Recent devinfra-sing-box.service warnings/errors (journald):"
    journalctl -u "${HOST_VPN_SINGBOX_UNIT:-devinfra-sing-box.service}" -n 50 --no-pager 2>/dev/null \
        | grep -E 'WARN|ERROR|FATAL' | tail -n 5 | sed -E 's|https?://[^ ]+|<url-redacted>|g; s/^/    /' || true
fi

echo ""
echo "=================================================================="
printf ' SUMMARY:  PASS=%d  |  WARN=%d  |  FAIL=%d\n' "$PASS_CNT" "$WARN_CNT" "$FAIL_CNT"
echo "=================================================================="

if (( FAIL_CNT > 0 )); then
    exit 1
fi
exit 0
