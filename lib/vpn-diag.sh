#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Sequential 7-Step Linux Host Network Diagnostic Suite (D6)
# ==============================================================================
set -euo pipefail

# ST-G0: resolve symlinks (/usr/local/bin/vpn-diag -> /usr/local/lib/devinfra-vpn/vpn-diag.sh)
SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-$(cd "$(dirname "$SCRIPT_PATH")" && pwd)}"
# shellcheck source=/dev/null
source "${HOST_VPN_LIB_DIR}/adapters.sh"
sanitize_proxy_env

ENV_FILE="${HOST_VPN_ENV_FILE:-/etc/devinfra-vpn/vpn.env}"
load_host_vpn_env "$ENV_FILE" || { echo "[vpn-diag] ERROR: Refusing to run with rejected ${ENV_FILE}" >&2; exit 1; }

TUN_IFACE="${VPN_TUN_IFACE:-sing-tun}"
STATUS_BIND="${VPN_STATUS_BIND:-127.0.0.1}"
STATUS_HOST="$STATUS_BIND"
[[ "$STATUS_HOST" == *:* && "$STATUS_HOST" != \[*\] ]] && STATUS_HOST="[${STATUS_HOST}]"
STATUS_PORT="${VPN_STATUS_PORT:-9099}"
STATUS_URL="http://${STATUS_HOST}:${STATUS_PORT}"
CLASH_PORT="${VPN_CLASH_PORT:-9090}"
MIXED_PORT="${VPN_MIXED_PORT:-2080}"
DNS_LISTEN_PORT="${VPN_DNS_LISTEN_PORT:-1053}"
RUN_VPN_DIR="${HOST_VPN_RUN_DIR:-/run/devinfra-vpn}"
LOG_DIR="${HOST_VPN_LOG_DIR:-/var/log/devinfra-vpn}"
SINGBOX_UNIT="${HOST_VPN_SINGBOX_UNIT:-devinfra-sing-box.service}"
VPN_CTL_BIN="${VPN_CTL_BIN:-/usr/local/bin/vpn-ctl}"
[[ -x "$VPN_CTL_BIN" ]] || VPN_CTL_BIN="${HOST_VPN_LIB_DIR}/vpn-ctl.sh"

PING_TARGETS=(google.com github.com cloudflare.com 1.1.1.1 8.8.4.4)
DIG_TARGETS=(google.com github.com)
HTTPS_TARGETS=(https://google.com https://github.com https://cloudflare.com)

DRY_RUN=0; [[ "${1:-}" == "--dry-run" ]] && DRY_RUN=1
PASS_CNT=0 WARN_CNT=0 FAIL_CNT=0 ROOT_KS_VERIFIED=0 DIAG_TMP=""

pass() { PASS_CNT=$((PASS_CNT + 1)); printf '  [PASS] %s\n' "$*"; }
warn() { WARN_CNT=$((WARN_CNT + 1)); printf '  [WARN] %s\n' "$*"; }
fail() { FAIL_CNT=$((FAIL_CNT + 1)); printf '  [FAIL] %s\n' "$*"; }
info() { printf '  [INFO] %s\n' "$*"; }
section() { printf '\n==================================================================\n %s\n==================================================================\n' "$1"; }

redact_text() {
    sed -E \
        -e 's#(https?|vless|vmess|trojan|ss|hy2|hysteria2|tuic|socks[45][ah]?|wg)://[^[:space:]"'\'']+#\1://<redacted>#gi' \
        -e 's#((Bearer|Basic)[[:space:]]+)[^[:space:]"'\'',;]+#\1<redacted>#gi' \
        -e 's#(["'\'']?(password|uuid|secret|private_key|public_key|pbk|short_id|sid|auth|authorization|auth_str|obfs_password)["'\'']?[[:space:]]*[:=][[:space:]]*["'\'']?)[^[:space:],"'\''\}]+#\1<redacted>#gi'
}

route_via_tun() {
    command -v ip >/dev/null 2>&1 || return 1
    local rt
    rt="$(ip -4 route get "$1" 2>/dev/null || true)"
    [[ "$rt" =~ dev[[:space:]]+${TUN_IFACE}([[:space:]]|$) ]]
}

first_rule_matches_jump() {
    local rules="$1" parent="$2" chain="$3" line
    while IFS= read -r line; do
        if [[ "$line" == "-A ${parent} "* ]]; then
            [[ "$line" == *"-j ${chain}" || "$line" == *"-j ${chain} "* ]] && return 0
            return 1
        fi
    done <<< "$rules"
    return 1
}

sum_nat_redirect_pkts() {
    awk '/REDIRECT/{sum+=$1} END{print sum+0}' <<< "$("$1" -t nat -L DEVINFRA_DNS_NAT -v -n -x 2>/dev/null || true)"
}
ipv6_enabled() { grep -qs '^0$' /proc/sys/net/ipv6/conf/*/disable_ipv6 2>/dev/null; }

echo "host-vpn Network Diagnostics — $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
echo "Dashboard: ${STATUS_URL}  (Exit IP JSON: https://ipinfo.io/json)"

if [[ "$DRY_RUN" -eq 1 ]]; then
    cat <<EOF
[dry-run] Planned sequential checks:
  [1/7] Service & TUN status (${TUN_IFACE})
  [2/7] Adapters, Docker bridges, foreign VPNs, system proxies, port conflicts
  [3/7] Routes, fwmark 0xff, DEVINFRA_* kill-switch chains, DNS resolver
  [4/7] ping -c 4: ${PING_TARGETS[*]} + HTTPS timing
  [5/7] dig: ${DIG_TARGETS[*]} + @8.8.8.8 / @1.1.1.1 / +tcp / :853 / IPv6 DNS leak checks
  [6/7] curl https://ipinfo.io/json + 2-endpoint IPv6 leak check
  [7/7] MTU check, redacted recent errors & summary
EOF
    exit 0
fi

DIAG_TMP="$(mktemp -d)"
trap 'rm -rf "${DIAG_TMP:-}"' EXIT

INIT_BACKEND="$(detect_init_backend)"
export VPN_INIT_BACKEND="$INIT_BACKEND"
DNS_BACKEND="$(detect_dns_backend)"
FW_BACKEND="$(detect_fw_backend || echo none)"
NOTIFY_BACKEND="$(detect_notify_backend)"

IPT_BIN="" IP6T_BIN=""
if [[ "$FW_BACKEND" == *iptables* ]] && command -v "$FW_BACKEND" >/dev/null 2>&1; then
    IPT_BIN="$FW_BACKEND"
    case "$IPT_BIN" in
        *iptables-nft)    IP6T_BIN="${IPT_BIN/iptables-nft/ip6tables-nft}" ;;
        *iptables-legacy) IP6T_BIN="${IPT_BIN/iptables-legacy/ip6tables-legacy}" ;;
        *)                IP6T_BIN="ip6tables" ;;
    esac
    command -v "$IP6T_BIN" >/dev/null 2>&1 || IP6T_BIN=""
fi

# [1/7] Service, sing-box & TUN Status
section "[1/7] Service, sing-box & TUN Status"
MODE="$(read_state_file "${RUN_VPN_DIR}/mode" "unknown")"
STATE="$(read_state_file "${RUN_VPN_DIR}/state" "UNKNOWN")"
info "Mode / State : ${MODE} / ${STATE}"

if init_is_singbox_running; then
    pass "sing-box process is running (PID: $(pgrep -x sing-box 2>/dev/null | head -n 1 || echo n/a))"
elif [[ "$MODE" == "direct" ]]; then
    warn "sing-box is stopped (expected in direct mode)"
else
    fail "sing-box process is NOT running"
fi

TUN_MTU="" TUN_LINK=""
if command -v ip >/dev/null 2>&1 && TUN_LINK="$(ip -o link show dev "$TUN_IFACE" 2>/dev/null)" && [[ -n "$TUN_LINK" ]]; then
    TUN_INFO="$(ip -o -4 addr show dev "$TUN_IFACE" 2>/dev/null | awk '{print $4}' | head -n 1 || true)"
    [[ "$TUN_LINK" =~ mtu[[:space:]]+([0-9]+) ]] && TUN_MTU="${BASH_REMATCH[1]}"
    pass "TUN interface ${TUN_IFACE} is UP (ip=${TUN_INFO:-n/a}, mtu=${TUN_MTU:-n/a})"
elif [[ "$MODE" == "direct" || "$MODE" == "proxy" ]]; then
    info "TUN interface ${TUN_IFACE} is absent (expected in ${MODE} mode)"
else
    fail "TUN interface ${TUN_IFACE} is DOWN"
fi

if command -v curl >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
    if status_json="$(curl -fsS --connect-timeout 1 --max-time 2 "${STATUS_URL}/api/status?fast=1" 2>/dev/null)"; then
        printf '%s' "$status_json" | python3 -c '
import json, sys
d = json.load(sys.stdin)
eg = d.get("egress") or {}
co = eg.get("country") or ""
eg_str = " ".join(p for p in (eg.get("ip", "n/a"), f"({co})" if co else "", eg.get("org") or "") if p) if eg.get("ok") else "FAILED: " + str(eg.get("error", "no egress"))
sb = "RUNNING" if d.get("singbox_running") else "STOPPED"
tun = "UP" if d.get("tun_up") else "DOWN"
mode, state, tif, node = d.get("mode"), d.get("state"), d.get("tun_iface"), d.get("active_node")
delay = d.get("delay_ms") or "n/a"
reach, total = d.get("reachable_nodes"), d.get("total_nodes")
print(f"  Mode / State    : {mode} / {state}")
print(f"  sing-box / TUN  : {sb} / {tun} ({tif})")
print(f"  Active Node     : {node} ({delay} ms)")
print(f"  Reachable Pool  : {reach}/{total}")
print(f"  Live Egress     : {eg_str}")
print(f"  Dashboard       : {sys.argv[1]}")
' "$STATUS_URL" 2>/dev/null || true
    else
        info "Dashboard unreachable at ${STATUS_URL} (fast status check)"
    fi
elif [[ -x "$VPN_CTL_BIN" ]]; then
    "$VPN_CTL_BIN" status 2>/dev/null | sed 's/^/  /' || true
fi

# [2/7] OS Adapters, Coexistence & Port Conflicts
section "[2/7] OS Adapters, Coexistence & Port Conflicts"
info "InitAdapter=${INIT_BACKEND} | DnsAdapter=${DNS_BACKEND} | FirewallAdapter=${FW_BACKEND} | NotifyAdapter=${NOTIFY_BACKEND}"

BRIDGES="$(detect_docker_bridges || true)"
if [[ -n "$BRIDGES" ]]; then
    info "Docker/Podman bridges detected:"; printf '%s\n' "$BRIDGES" | sed 's/^/    - /'
else
    info "No Docker/Podman bridges detected"
fi
FOREIGN="$(detect_foreign_vpns || true)"
if [[ -n "$FOREIGN" ]]; then warn "Foreign VPN interfaces detected: $(tr '\n' ' ' <<< "$FOREIGN")"; else pass "No conflicting foreign VPN interfaces detected"; fi
PROXIES="$(detect_system_proxies || true)"
if [[ -n "$PROXIES" ]]; then
    warn "Pre-existing system proxy detected (bypassed internally by host-vpn):"; printf '%s\n' "$PROXIES" | redact_text | sed 's/^/    - /'
else
    pass "No conflicting system proxy env/DE variables detected"
fi
CONFLICTS="$(detect_port_conflicts "$CLASH_PORT" "$STATUS_PORT" "$MIXED_PORT" "$DNS_LISTEN_PORT" || true)"
if [[ -n "$CONFLICTS" ]]; then
    fail "Foreign port conflicts on host-vpn loopback ports: $(tr '\n' ' ' <<< "$CONFLICTS")"
else
    pass "Control loopback ports (${CLASH_PORT}, ${STATUS_PORT}, ${MIXED_PORT}, ${DNS_LISTEN_PORT}) free of foreign conflicts"
fi

# [3/7] Routing, fwmark 0xff, Kill-Switch Chains & DNS Config
section "[3/7] Routing, fwmark 0xff, Kill-Switch & DNS Config"
HAS_V6_DEFAULT=0 HAS_V6_GLOBAL=0
if command -v ip >/dev/null 2>&1; then
    info "Default IPv4 routes:"
    ip -4 route show default 2>/dev/null | sed 's/^/    /' || true
    if ip -4 rule show 2>/dev/null | grep -Eq 'fwmark (0xff|255).*lookup main'; then
        pass "Policy routing rule for IPv4 fwmark 0xff -> main is active"
    elif [[ "$MODE" == "strict" || "$MODE" == "fallback" ]]; then
        fail "Missing IPv4 ip rule for fwmark 0xff lookup main"
    else
        info "fwmark 0xff IPv4 rule not active (mode=${MODE})"
    fi
    [[ -n "$(ip -6 route show default 2>/dev/null || true)" ]] && HAS_V6_DEFAULT=1
    [[ -n "$(ip -6 addr show scope global 2>/dev/null || true)" ]] && HAS_V6_GLOBAL=1
    if ipv6_enabled; then
        if ip -6 rule show 2>/dev/null | grep -Eq 'fwmark (0xff|255).*lookup main'; then
            pass "Policy routing rule for IPv6 fwmark 0xff -> main is active"
        elif [[ "$MODE" == "strict" || "$MODE" == "fallback" ]]; then
            fail "Missing IPv6 ip -6 rule for fwmark 0xff lookup main"
        fi
    fi
fi

V6_KS_OK=0
if [[ -n "$IPT_BIN" && "$EUID" -eq 0 ]]; then
    ROOT_KS_VERIFIED=1
    out_rules="$("$IPT_BIN" -t filter -S OUTPUT 2>/dev/null || true)"
    out_chain_rules="$("$IPT_BIN" -t filter -S DEVINFRA_OUT 2>/dev/null || true)"
    if first_rule_matches_jump "$out_rules" OUTPUT DEVINFRA_OUT; then
        if [[ "$out_chain_rules" == *"-j REJECT"* ]]; then
            pass "IPv4 kill-switch DEVINFRA_OUT is at OUTPUT pos 1 with REJECT (${IPT_BIN})"
        else
            fail "IPv4 kill-switch chain DEVINFRA_OUT has NO REJECT rule"
        fi
    elif [[ "$MODE" == "strict" ]]; then
        fail "IPv4 kill-switch chain DEVINFRA_OUT is missing or NOT at OUTPUT pos 1"
    else
        info "Kill-switch chain DEVINFRA_OUT inactive (mode=${MODE})"
    fi

    [[ "$("$IPT_BIN" -t filter -S DEVINFRA_BS 2>/dev/null || true)" == *"-A DEVINFRA_BS "* ]] \
        && warn "Temporary bootstrap chain DEVINFRA_BS is non-empty (UID 0 direct egress permitted until revoked)"

    if first_rule_matches_jump "$("$IPT_BIN" -t nat -S OUTPUT 2>/dev/null || true)" OUTPUT DEVINFRA_DNS_NAT; then
        pass "Transparent DNS NAT redirect (:53 -> 127.0.0.1:${DNS_LISTEN_PORT}) is at nat OUTPUT pos 1"
    elif [[ "$MODE" == "strict" ]]; then
        fail "DEVINFRA_DNS_NAT is missing or NOT at nat OUTPUT pos 1 in strict mode"
    fi

    if [[ -n "$BRIDGES" ]]; then
        if grep -q -- '-j DEVINFRA_FWD' <<< "$("$IPT_BIN" -t filter -S FORWARD 2>/dev/null || true)" \
            && grep -q -- '-j DEVINFRA_MASQ' <<< "$("$IPT_BIN" -t nat -S POSTROUTING 2>/dev/null || true)"; then
            pass "Docker bridge chains DEVINFRA_FWD & DEVINFRA_MASQ are linked"
        elif [[ "$MODE" == "strict" ]]; then
            warn "Docker bridges present but DEVINFRA_FWD or DEVINFRA_MASQ is not linked"
        fi
        if ipv6_enabled && [[ -n "$IP6T_BIN" ]]; then
            if grep -q -- '-j DEVINFRA_FWD6' <<< "$("$IP6T_BIN" -t filter -S FORWARD 2>/dev/null || true)"; then
                pass "IPv6 Docker bridge chain DEVINFRA_FWD6 is linked"
            elif [[ "$MODE" == "strict" ]]; then
                warn "Docker bridges present with IPv6 enabled but DEVINFRA_FWD6 is not linked"
            fi
        fi
    fi

    if grep -q -- '-j DEVINFRA_MSS' <<< "$("$IPT_BIN" -t mangle -S 2>/dev/null || true)"; then
        pass "TCP MSS clamping chain DEVINFRA_MSS is linked (mangle)"
    elif [[ -n "$BRIDGES" && "$MODE" == "strict" ]]; then
        warn "DEVINFRA_MSS TCP MSS clamping chain is not linked"
    fi

    if ipv6_enabled; then
        if [[ -n "$IP6T_BIN" ]]; then
            if first_rule_matches_jump "$("$IP6T_BIN" -t filter -S OUTPUT 2>/dev/null || true)" OUTPUT DEVINFRA_OUT6 \
                && [[ "$("$IP6T_BIN" -t filter -S DEVINFRA_OUT6 2>/dev/null || true)" == *"-j REJECT"* ]]; then
                V6_KS_OK=1
                pass "IPv6 kill-switch DEVINFRA_OUT6 is at OUTPUT pos 1 with REJECT (${IP6T_BIN})"
            elif [[ "$MODE" == "strict" ]]; then
                fail "IPv6 kill-switch DEVINFRA_OUT6 is missing, not at pos 1, or lacks REJECT"
            fi
        elif [[ "$MODE" == "strict" ]]; then
            fail "ip6tables unavailable while IPv6 is enabled in strict mode"
        fi
    else
        V6_KS_OK=1; info "IPv6 disabled in kernel sysctl"
    fi
elif [[ "$EUID" -ne 0 ]]; then
    info "Run with sudo to inspect kernel iptables/ip6tables chains (DEVINFRA_OUT / OUT6 / DNS_NAT / BS / FWD)"
fi

[[ -r /etc/resolv.conf ]] && info "/etc/resolv.conf nameservers: $(grep -E '^nameserver' /etc/resolv.conf | tr '\n' ' ' || echo none)"
if command -v resolvectl >/dev/null 2>&1 && [[ -n "$TUN_LINK" ]]; then
    r_dns="$(resolvectl dns "$TUN_IFACE" 2>/dev/null || true)"
    r_dom="$(resolvectl domain "$TUN_IFACE" 2>/dev/null || true)"
    [[ -n "$r_dns" ]] && info "resolvectl dns: ${r_dns}"
    [[ -n "$r_dom" ]] && info "resolvectl domain: ${r_dom}"
fi

# ST-G7: check rp_filter (kernel uses max(all, iface)) when Docker/Podman bridges exist
if [[ -n "$BRIDGES" ]]; then
    RP_ALL="$(read_state_file /proc/sys/net/ipv4/conf/all/rp_filter "")"
    RP_TUN="$(read_state_file "/proc/sys/net/ipv4/conf/${TUN_IFACE}/rp_filter" "")"
    if [[ "$RP_ALL" == "1" || "$RP_TUN" == "1" ]]; then
        warn "Strict rp_filter=1 (all=${RP_ALL:-n/a}, ${TUN_IFACE}=${RP_TUN:-n/a}) with Docker bridges may drop container -> ${TUN_IFACE} traffic"
    elif [[ -n "$RP_ALL" || -n "$RP_TUN" ]]; then
        pass "Kernel rp_filter (all=${RP_ALL:-n/a}, ${TUN_IFACE}=${RP_TUN:-n/a}) compatible with Docker -> ${TUN_IFACE} forwarding"
    fi
fi

# [4/7] ICMP ping -c 4 (5 targets) + Real L7 HTTPS Timing (parallelized)
section "[4/7] ICMP ping -c 4 & Real L7 HTTPS Timing"
info "Note: VLESS/Hysteria2 TUN proxies tunnel TCP/UDP; raw ICMP echo loss is normal if upstream drops ICMP."

HTTPS_OK_COUNT=0 HAVE_CURL=0 HAVE_PING=0
command -v curl >/dev/null 2>&1 && HAVE_CURL=1
command -v ping >/dev/null 2>&1 && HAVE_PING=1

if [[ "$HAVE_CURL" -eq 1 ]]; then
    for i in "${!HTTPS_TARGETS[@]}"; do
        ( out="$(curl -4 -sS --connect-timeout 3 --max-time 6 -o /dev/null -w '%{http_code} %{time_total}s' "${HTTPS_TARGETS[$i]}" 2>/dev/null || true)"; printf '%s' "${out:-000 0s}" > "${DIAG_TMP}/https_${i}"; ) &
    done
fi
if [[ "$HAVE_PING" -eq 1 ]]; then
    for i in "${!PING_TARGETS[@]}"; do
        ( ping -4 -c 4 -W 2 "${PING_TARGETS[$i]}" > "${DIAG_TMP}/ping_${i}" 2>&1; echo $? > "${DIAG_TMP}/ping_rc_${i}"; ) &
    done
fi
wait

if [[ "$HAVE_CURL" -eq 1 ]]; then
    for i in "${!HTTPS_TARGETS[@]}"; do
        url="${HTTPS_TARGETS[$i]}"; out="$(read_state_file "${DIAG_TMP}/https_${i}" "000 0s")"
        code="${out%% *}"; elapsed="${out#* }"
        if [[ "$code" =~ ^(200|204|301|302)$ ]]; then
            HTTPS_OK_COUNT=$((HTTPS_OK_COUNT + 1)); pass "HTTPS ${url} -> HTTP ${code} (${elapsed})"
        else
            fail "HTTPS ${url} -> failed (${out})"
        fi
    done
else
    fail "curl command not installed"
fi

if [[ "$HAVE_PING" -eq 1 ]]; then
    for i in "${!PING_TARGETS[@]}"; do
        host="${PING_TARGETS[$i]}"; rc="$(read_state_file "${DIAG_TMP}/ping_rc_${i}" "1")"
        summary="$(tail -n 2 "${DIAG_TMP}/ping_${i}" 2>/dev/null | tr '\n' ' ' || true)"
        printf '  --- ping -c 4 %s ---\n' "$host"
        if [[ "$rc" -eq 0 ]]; then pass "ping -c 4 ${host}: ${summary}"
        elif [[ "$HTTPS_OK_COUNT" -gt 0 ]]; then warn "ping -c 4 ${host} dropped/timed out (expected for ICMP over VLESS/Hy2 TUN; HTTPS is healthy): ${summary}"
        else fail "ping -c 4 ${host} failed and HTTPS is down: ${summary}"; fi
    done
else
    warn "ping command not installed (install iputils-ping)"
fi

# [5/7] DNS Resolution (dig) & Direct-DNS Leak Test
section "[5/7] DNS Resolution (dig) & Direct-DNS Leak Check"
if command -v dig >/dev/null 2>&1; then
    for i in "${!DIG_TARGETS[@]}"; do
        ( dig +short +time=3 +tries=1 "${DIG_TARGETS[$i]}" A > "${DIAG_TMP}/dig_${i}" 2>&1 || true ) &
    done
    wait
    for i in "${!DIG_TARGETS[@]}"; do
        dom="${DIG_TARGETS[$i]}"; raw_dig="$(cat "${DIAG_TMP}/dig_${i}" 2>/dev/null || true)"
        ans="$(grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' <<< "$raw_dig" | head -n 3 | tr '\n' ' ' || true)"
        if [[ -n "$ans" ]]; then pass "dig ${dom} -> ${ans}"; else fail "dig ${dom} returned no A records ($(head -n 2 <<< "$raw_dig" | tr '\n' ' '))"; fi
    done

    nat_pkts_before=""
    [[ "$ROOT_KS_VERIFIED" -eq 1 && -n "$IPT_BIN" ]] && nat_pkts_before="$(sum_nat_redirect_pkts "$IPT_BIN")"
    tun_tx_before=""
    [[ -r "/sys/class/net/${TUN_IFACE}/statistics/tx_packets" ]] && tun_tx_before="$(read_state_file "/sys/class/net/${TUN_IFACE}/statistics/tx_packets" "")"

    r8888_tun=0; route_via_tun 8.8.8.8 && r8888_tun=1
    r1111_tun=0; route_via_tun 1.1.1.1 && r1111_tun=1

    ( dig @8.8.8.8 +time=2 +tries=1 +stats google.com A > "${DIAG_TMP}/leak_8888" 2>&1 || true ) &
    ( dig @1.1.1.1 +time=2 +tries=1 +stats google.com A > "${DIAG_TMP}/leak_1111" 2>&1 || true ) &
    ( dig @8.8.8.8 +tcp +time=2 +tries=1 +stats google.com A > "${DIAG_TMP}/leak_tcp53" 2>&1 || true ) &
    ( dig -6 @2606:4700:4700::1111 +time=2 +tries=1 +stats google.com A > "${DIAG_TMP}/leak_v6dns" 2>&1 || true ) &
    ( dig +short +time=2 +tries=1 o-o.myaddr.l.google.com TXT > "${DIAG_TMP}/resolver_txt" 2>&1 || true ) &
    ( timeout 2 bash -c 'exec 3<>/dev/tcp/1.1.1.1/853' 2>/dev/null && printf 'OPEN' || printf 'BLOCKED' ) > "${DIAG_TMP}/dot_853" &
    wait

    any_direct=0 answered_list="" bypass_any=0 bypass_list=""
    for entry in "8.8.8.8:leak_8888:${r8888_tun}" "1.1.1.1:leak_1111:${r1111_tun}" "8.8.8.8+tcp:leak_tcp53:${r8888_tun}"; do
        IFS=':' read -r lbl fname via_tun <<< "$entry"
        if grep -q 'ANSWER SECTION' "${DIAG_TMP}/${fname}" 2>/dev/null; then
            any_direct=1; answered_list+="${lbl} "
            [[ "$via_tun" -eq 0 ]] && { bypass_any=1; bypass_list+="${lbl} "; }
        fi
    done

    if [[ "$MODE" == "strict" ]]; then
        if [[ "$any_direct" -eq 1 ]]; then
            if [[ "$bypass_any" -eq 0 ]]; then
                tun_delta_msg=""
                if [[ "$tun_tx_before" =~ ^[0-9]+$ && -r "/sys/class/net/${TUN_IFACE}/statistics/tx_packets" ]]; then
                    tun_tx_after="$(read_state_file "/sys/class/net/${TUN_IFACE}/statistics/tx_packets" "")"
                    [[ "$tun_tx_after" =~ ^[0-9]+$ ]] && tun_delta_msg=" (+$(( tun_tx_after - tun_tx_before )) tx pkts)"
                fi
                pass "Direct :53 (${answered_list% }) routed into ${TUN_IFACE}${tun_delta_msg} (DEVINFRA_DNS_NAT bypassed by -o ${TUN_IFACE} -j RETURN)"
            elif [[ -n "$nat_pkts_before" && -n "$IPT_BIN" ]]; then
                nat_delta=$(( $(sum_nat_redirect_pkts "$IPT_BIN") - nat_pkts_before ))
                if (( nat_delta > 0 )); then pass "Direct :53 (${bypass_list% }) intercepted by DEVINFRA_DNS_NAT (+${nat_delta} pkts -> :${DNS_LISTEN_PORT})"
                else fail "DNS LEAK DETECTED: ${bypass_list% } bypassed ${TUN_IFACE} and answered WITHOUT incrementing DEVINFRA_DNS_NAT counter"; fi
            else
                info "Direct :53 (${bypass_list% }) bypassed ${TUN_IFACE}; run with sudo to verify DEVINFRA_DNS_NAT intercepted it"
            fi
        else
            pass "Direct :53 (@8.8.8.8 / @1.1.1.1 / +tcp) blocked directly by strict kill-switch"
        fi
    elif [[ "$any_direct" -eq 1 ]]; then
        info "Direct :53 (${answered_list% }) answered in ${MODE} mode (expected when kill-switch is inactive)"
    else
        warn "Direct :53 (@8.8.8.8 / @1.1.1.1 / +tcp) failed in ${MODE} mode"
    fi

    if [[ "$(read_state_file "${DIAG_TMP}/dot_853" "BLOCKED")" == "OPEN" ]]; then
        if [[ "$MODE" == "strict" ]]; then
            if [[ "$r1111_tun" -eq 1 ]]; then pass "TCP/853 to 1.1.1.1 routed via ${TUN_IFACE} (tunneled, no direct ISP DoT leak)"
            else fail "DoT LEAK: direct TCP/853 to 1.1.1.1 bypassed ${TUN_IFACE} in strict mode"; fi
        else
            info "Direct DoT TCP/853 to 1.1.1.1 is reachable in ${MODE} mode"
        fi
    else
        pass "Direct DoT (1.1.1.1:853) blocked/unreachable"
    fi

    if grep -q 'ANSWER SECTION' "${DIAG_TMP}/leak_v6dns" 2>/dev/null; then
        if [[ "$MODE" == "strict" ]]; then fail "IPv6 DNS LEAK DETECTED via @2606:4700:4700::1111"
        else warn "Direct IPv6 DNS (@2606:4700:4700::1111) answered in ${MODE} mode"; fi
    else
        pass "Direct IPv6 DNS (@2606:4700:4700::1111) blocked/unavailable"
    fi

    res_txt="$(grep -E '^"[0-9a-fA-F:.]+"$' "${DIAG_TMP}/resolver_txt" 2>/dev/null | tr '\n' ' ' || true)"
    [[ -n "$res_txt" ]] && info "Resolver echo (o-o.myaddr.l.google.com TXT): ${res_txt}"
else
    warn "dig command not installed (install dnsutils / bind-utils); falling back to getent"
    for dom in "${DIG_TARGETS[@]}"; do
        ans="$(getent ahostsv4 "$dom" 2>/dev/null | awk '{print $1}' | sort -u | head -n 3 | tr '\n' ' ' || true)"
        if [[ -n "$ans" ]]; then pass "getent ${dom} -> ${ans}"; else fail "getent ${dom} failed"; fi
    done
fi

# [6/7] Exit IP (curl https://ipinfo.io/json) & 2-Endpoint IPv6 Leak Test
section "[6/7] Exit IP (curl https://ipinfo.io/json) & IPv6 Leak Check"
if [[ "$HAVE_CURL" -eq 1 ]]; then
    if ipinfo_body="$(curl -4 -fsS --connect-timeout 3 --max-time 6 https://ipinfo.io/json 2>&1)"; then
        pass "curl https://ipinfo.io/json succeeded:"; printf '%s\n' "$ipinfo_body" | sed 's/^/    /'
    else
        warn "curl https://ipinfo.io/json failed or rate-limited ($(tr '\n' ' ' <<< "$ipinfo_body" | redact_text)); checking fallback https://api.ip.sb/geoip"
        if fallback_body="$(curl -4 -fsS --connect-timeout 3 --max-time 6 https://api.ip.sb/geoip 2>&1)"; then
            pass "Fallback GeoIP succeeded: ${fallback_body}"
        else
            fail "Both ipinfo.io/json and fallback GeoIP failed"
        fi
    fi

    [[ "$MODE" == "strict" && "$ROOT_KS_VERIFIED" -eq 0 ]] \
        && warn "Non-root run cannot verify kernel kill-switch chains; confirm exit IP above matches your VPN (re-run with sudo for full leak proof)"

    v6_ip="" v6_rc=0
    for v6_url in "https://api64.ipify.org" "https://ipv6.icanhazip.com"; do
        cand="" cand_rc=0
        cand="$(curl -6 -fsS --connect-timeout 2 --max-time 3 "$v6_url" 2>/dev/null)" || cand_rc=$?
        cand="${cand//[[:space:]]/}"
        if [[ "$cand_rc" -eq 0 && -n "$cand" && "$cand" == *:* ]]; then v6_ip="$cand"; break; fi
        v6_rc="$cand_rc"
    done

    if [[ -n "$v6_ip" ]]; then
        if [[ "$MODE" == "strict" ]]; then fail "IPv6 LEAK DETECTED! Public IPv6 returned in strict mode: ${v6_ip}"
        else warn "Public IPv6 egress active (${v6_ip}) in ${MODE} mode"; fi
    elif [[ "$HAS_V6_DEFAULT" -eq 0 && "$HAS_V6_GLOBAL" -eq 0 ]]; then
        pass "Zero IPv6 leak (no global IPv6 address or default route)"
    elif [[ "$V6_KS_OK" -eq 1 || "$v6_rc" -eq 7 ]]; then
        pass "Zero IPv6 leak (public IPv6 egress blocked/rejected as expected)"
    else
        warn "IPv6 leak test inconclusive (curl rc=${v6_rc} with global IPv6 present and DEVINFRA_OUT6 unverified; re-run with sudo)"
    fi
else
    fail "curl unavailable; skipped Exit IP & IPv6 leak checks"
fi

# [7/7] MTU Check, Recent Errors & Summary
section "[7/7] MTU Check, Recent Errors & Final Summary"
if [[ -n "$TUN_MTU" ]]; then
    if (( TUN_MTU >= 1200 && TUN_MTU <= 1420 )); then
        pass "TUN MTU=${TUN_MTU} is within safe range (1200..1420; use 1200 for nested double-VPN)"
    else
        warn "TUN MTU=${TUN_MTU} is outside recommended range (1200..1420)"
    fi
fi

if [[ -s "${LOG_DIR}/sing-box.log" ]]; then
    info "Recent sing-box warnings/errors (${LOG_DIR}/sing-box.log):"
    grep -E 'WARN|ERROR|FATAL' "${LOG_DIR}/sing-box.log" | tail -n 5 | redact_text | sed 's/^/    /' || true
elif command -v journalctl >/dev/null 2>&1; then
    info "Recent ${SINGBOX_UNIT} warnings/errors (journald):"
    journalctl -u "$SINGBOX_UNIT" -n 50 --no-pager 2>/dev/null \
        | grep -E 'WARN|ERROR|FATAL' | tail -n 5 | redact_text | sed 's/^/    /' || true
fi

printf '\n==================================================================\n SUMMARY:  PASS=%d  |  WARN=%d  |  FAIL=%d\n==================================================================\n' "$PASS_CNT" "$WARN_CNT" "$FAIL_CNT"
(( FAIL_CNT > 0 )) && exit 1
exit 0
