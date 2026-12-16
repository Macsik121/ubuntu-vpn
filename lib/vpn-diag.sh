#!/usr/bin/env bash
# ==============================================================================
# ubuntu-vpn — 7-Step Linux Host Network Diagnostic & Redacted Bundle Suite
#
# Runs all essential network, VPN, DNS, leak, coexistence, journal, and config
# checks with two-layer secret redaction and safe auto-saving:
#   - Default (--fast): parallel HTTPS/DNS/GeoIP probes (<= 5s) + auto-save bundle
#   - --full          : also runs parallel ICMP `ping -4 -c 4` across 5 targets
#   - --no-save       : print redacted report to stdout without writing disk bundle
#   - --out <path>    : write redacted report to <path> (0600, O_NOFOLLOW)
#   - --dry-run       : print planned 7-step check summary and exit 0
# ==============================================================================
set -euo pipefail

# ST-G0: resolve symlinks (/usr/local/bin/vpn-diag -> /usr/local/lib/devinfra-vpn/vpn-diag.sh)
SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-$SCRIPT_DIR}"

# shellcheck source=/dev/null
source "${HOST_VPN_LIB_DIR}/adapters.sh"

sanitize_proxy_env
ENV_FILE_PATH="${HOST_VPN_ENV_FILE:-${HOST_VPN_ETC_DIR:-/etc/devinfra-vpn}/vpn.env}"
load_host_vpn_env "$ENV_FILE_PATH" || true

TUN_IFACE="${VPN_TUN_IFACE:-sing-tun}"
STATUS_PORT="${VPN_STATUS_PORT:-9099}"
CLASH_PORT="${VPN_CLASH_PORT:-9090}"
MIXED_PORT="${VPN_MIXED_PORT:-2080}"
DNS_LISTEN_PORT="${VPN_DNS_LISTEN_PORT:-1053}"
ETC_DIR="${HOST_VPN_ETC_DIR:-/etc/devinfra-vpn}"
STATE_DIR="${HOST_VPN_STATE_DIR:-/var/lib/devinfra-vpn}"
RUN_VPN_DIR="${HOST_VPN_RUN_DIR:-/run/devinfra-vpn}"
LOG_DIR="${HOST_VPN_LOG_DIR:-/var/log/devinfra-vpn}"
UPDATER_BIN="${VPN_UPDATER_BIN:-${HOST_VPN_LIB_DIR}/vpn-sub-updater.py}"
VPN_CTL_BIN="${VPN_CTL_BIN:-/usr/local/bin/vpn-ctl}"
[[ -x "$VPN_CTL_BIN" ]] || VPN_CTL_BIN="${HOST_VPN_LIB_DIR}/vpn-ctl.sh"

PING_TARGETS=(google.com github.com cloudflare.com 1.1.1.1 8.8.4.4)
DIG_TARGETS=(google.com github.com)
HTTPS_TARGETS=(https://google.com https://github.com https://cloudflare.com)

DRY_RUN=0
FULL_MODE=0
NO_SAVE=0
OUT_PATH=""

usage() {
    cat <<EOF
Usage: vpn-ctl diag [OPTIONS]

Options:
  --fast          Fast parallel HTTPS/DNS/GeoIP audit without slow ICMP sweep (default, <= 5s)
  --full          Full audit including parallel 'ping -4 -c 4' across 5 targets
  --no-save       Print redacted report to stdout only (do not write disk bundle)
  --out <path>    Save redacted report to explicit file path (0600, O_NOFOLLOW)
  --dry-run       Print planned 7-step diagnostic checks and exit
  -h, --help      Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)   DRY_RUN=1; shift ;;
        --fast)      FULL_MODE=0; shift ;;
        --full)      FULL_MODE=1; shift ;;
        --no-save)   NO_SAVE=1; shift ;;
        --out=*)     OUT_PATH="${1#--out=}"; shift ;;
        --out)       OUT_PATH="${2:?--out requires a target file path}"; shift 2 ;;
        -h|--help)   usage; exit 0 ;;
        *)           echo "[vpn-diag] ERROR: Unknown option '$1'" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "host-vpn Network Diagnostics — $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    echo "Dashboard: http://127.0.0.1:${STATUS_PORT}  (Exit IP JSON: https://ipinfo.io/json)"
    echo "[dry-run] Planned sequential checks:"
    echo "  [1/7] Service & TUN status (${TUN_IFACE})"
    echo "  [2/7] Adapters, Docker bridges, foreign VPNs, system proxies, port conflicts"
    echo "  [3/7] Routes, fwmark 0xff, DEVINFRA_* kill-switch chains, DNS resolver"
    echo "  [4/7] ping -c 4: ${PING_TARGETS[*]} + HTTPS timing"
    echo "  [5/7] dig: ${DIG_TARGETS[*]} + @8.8.8.8 leak check"
    echo "  [6/7] curl https://ipinfo.io/json + IPv6 leak check"
    echo "  [7/7] MTU check, redacted recent errors, 4-unit journals, redacted configs & summary"
    exit 0
fi

TMP_WORK="$(mktemp -d)"
cleanup() {
    rm -rf "${TMP_WORK:-}"
}
trap cleanup EXIT

RAW_REPORT="${TMP_WORK}/raw-report.txt"
FAIL_MARKER="${TMP_WORK}/fail.count"
echo "0" > "$FAIL_MARKER"

run_diag_collection() {
    local PASS_CNT=0
    local WARN_CNT=0
    local FAIL_CNT=0

    pass() { PASS_CNT=$((PASS_CNT + 1)); printf '  [PASS] %s\n' "$*"; }
    warn() { WARN_CNT=$((WARN_CNT + 1)); printf '  [WARN] %s\n' "$*"; }
    fail() { FAIL_CNT=$((FAIL_CNT + 1)); printf '  [FAIL] %s\n' "$*"; }
    info() { printf '  [INFO] %s\n' "$*"; }

    section() {
        printf '\n==================================================================\n'
        printf ' %s\n' "$1"
        printf '==================================================================\n'
    }

    echo "ubuntu-vpn Network Diagnostics — $(date -u '+%Y-%m-%d %H:%M:%S UTC') (mode=$([[ "$FULL_MODE" -eq 1 ]] && echo full || echo fast))"
    echo "Dashboard: http://127.0.0.1:${STATUS_PORT}  (Exit IP JSON: https://ipinfo.io/json)"

    # --------------------------------------------------------------------------
    # [1/7] Service, sing-box & TUN Status
    # --------------------------------------------------------------------------
    section "[1/7] Service, sing-box & TUN Status"
    local MODE="unknown" STATE="UNKNOWN"
    [[ -r "${RUN_VPN_DIR}/mode" ]] && MODE="$(tr -d '\r\n' < "${RUN_VPN_DIR}/mode")"
    [[ -r "${RUN_VPN_DIR}/state" ]] && STATE="$(tr -d '\r\n' < "${RUN_VPN_DIR}/state")"
    info "Mode / State : ${MODE} / ${STATE}"

    local SB_RUNNING=0
    if init_is_singbox_running; then
        SB_RUNNING=1
        pass "sing-box process is running (PID: $(pgrep -x sing-box 2>/dev/null | head -n 1 || echo n/a))"
    else
        if [[ "$MODE" == "direct" ]]; then
            warn "sing-box is stopped (expected in direct mode)"
        else
            fail "sing-box process is NOT running"
        fi
    fi

    local TUN_INFO="" TUN_MTU=""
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

    if [[ -r "${RUN_VPN_DIR}/active_node.json" ]]; then
        info "Active node metadata present (${RUN_VPN_DIR}/active_node.json)"
    fi

    # --------------------------------------------------------------------------
    # [2/7] OS Adapters, Coexistence & Port Conflicts
    # --------------------------------------------------------------------------
    section "[2/7] OS Adapters, Coexistence & Port Conflicts"
    local init_b dns_b fw_b notify_b
    init_b="$(detect_init_backend)"
    dns_b="$(detect_dns_backend)"
    fw_b="$(detect_fw_backend || true)"
    notify_b="$(detect_notify_backend)"
    info "InitAdapter=${init_b} | DnsAdapter=${dns_b} | FirewallAdapter=${fw_b:-none} | NotifyAdapter=${notify_b}"

    local BRIDGES _bln
    BRIDGES="$(detect_docker_bridges || true)"
    if [[ -n "$BRIDGES" ]]; then
        info "Docker/Podman bridges detected:"
        while IFS= read -r _bln; do
            [[ -n "$_bln" ]] && printf '    - %s\n' "$_bln"
        done <<< "$BRIDGES"
    else
        info "No Docker/Podman bridges detected"
    fi

    local FOREIGN
    FOREIGN="$(detect_foreign_vpns || true)"
    if [[ -n "$FOREIGN" ]]; then
        warn "Foreign VPN interfaces detected: ${FOREIGN//$'\n'/ }"
    else
        pass "No conflicting foreign VPN interfaces detected"
    fi

    local PROXIES
    PROXIES="$(detect_system_proxies || true)"
    if [[ -n "$PROXIES" ]]; then
        warn "Pre-existing system proxy detected (bypassed internally by host-vpn):"
        while IFS= read -r _bln; do
            [[ -n "$_bln" ]] && printf '    - %s\n' "$_bln"
        done <<< "$PROXIES"
    else
        pass "No conflicting system proxy env/DE variables detected"
    fi

    local CONFLICTS
    CONFLICTS="$(detect_port_conflicts "$CLASH_PORT" "$STATUS_PORT" "$MIXED_PORT" "$DNS_LISTEN_PORT" || true)"
    if [[ -n "$CONFLICTS" ]]; then
        if [[ "$EUID" -ne 0 && "$SB_RUNNING" -eq 1 && "$CONFLICTS" != *":"* ]]; then
            info "Loopback ports (${CONFLICTS//$'\n'/ }) bound by root daemons (run with sudo to verify PID ownership)"
        else
            fail "Foreign port conflicts on host-vpn loopback ports: ${CONFLICTS//$'\n'/ }"
        fi
    else
        pass "Control loopback ports (${CLASH_PORT}, ${STATUS_PORT}, ${MIXED_PORT}, ${DNS_LISTEN_PORT}) free of foreign conflicts"
    fi

    # --------------------------------------------------------------------------
    # [3/7] Routing, fwmark 0xff, Kill-Switch Chains & DNS Config
    # --------------------------------------------------------------------------
    section "[3/7] Routing, fwmark 0xff, Kill-Switch & DNS Config"
    local IP4_ROUTES="" IP4_RULES=""
    if command -v ip >/dev/null 2>&1; then
        IP4_ROUTES="$(ip -4 route show 2>/dev/null || true)"
        IP4_RULES="$(ip rule show 2>/dev/null || true)"
        info "Default IPv4 routes:"
        while IFS= read -r _bln; do
            [[ "$_bln" == default* ]] && printf '    %s\n' "$_bln"
        done <<< "$IP4_ROUTES"
        if [[ "$IP4_RULES" =~ fwmark[[:space:]]+(0xff|255) ]]; then
            pass "Policy routing rule for fwmark 0xff -> main is active"
        elif [[ "$MODE" == "strict" || "$MODE" == "fallback" ]]; then
            fail "Missing ip rule for fwmark 0xff lookup main"
        else
            info "fwmark 0xff rule not active (mode=${MODE})"
        fi
    fi

    local IPT_BIN="" IPT6_BIN=""
    for cand in iptables-nft iptables-legacy iptables; do
        command -v "$cand" >/dev/null 2>&1 && { IPT_BIN="$cand"; break; }
    done
    for cand6 in ip6tables-nft ip6tables-legacy ip6tables; do
        command -v "$cand6" >/dev/null 2>&1 && { IPT6_BIN="$cand6"; break; }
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
        local _ns_list="" _rln
        while IFS= read -r _rln; do
            [[ "$_rln" =~ ^[[:space:]]*nameserver[[:space:]]+ ]] && _ns_list+="${_rln} "
        done < /etc/resolv.conf
        info "/etc/resolv.conf nameservers: ${_ns_list:-none}"
    fi

    if [[ -n "$BRIDGES" && -r /proc/sys/net/ipv4/conf/all/rp_filter ]]; then
        local RP_ALL
        RP_ALL="$(tr -d '\r\n' < /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null || echo "")"
        if [[ "$RP_ALL" == "1" ]]; then
            warn "Strict net.ipv4.conf.all.rp_filter=1 with active Docker bridges may drop container -> ${TUN_IFACE} traffic (run 'sudo vpn-ctl init' to set loose rp_filter=2)"
        else
            pass "Kernel rp_filter=${RP_ALL:-unknown} compatible with Docker -> ${TUN_IFACE} forwarding"
        fi
    fi

    # --------------------------------------------------------------------------
    # [4/7] Parallel L7 HTTPS Timing (+ optional --full parallel ICMP ping -c 4)
    # --------------------------------------------------------------------------
    # Launch [4/7] HTTPS, [5/7] DNS, and [6/7] GeoIP/IPv6 network probes IN PARALLEL
    # so worst-case total network probe wall-clock time stays <= 3.5s in --fast mode!
    local idx=0
    for url in "${HTTPS_TARGETS[@]}"; do
        (
            out="$(curl -4 -sS --connect-timeout 2 --max-time 3 -o /dev/null -w '%{http_code} %{time_total}s' "$url" 2>/dev/null || true)"
            printf '%s\n' "${out:-000 0s}" > "${TMP_WORK}/https_${idx}.out"
        ) &
        idx=$((idx + 1))
    done

    if command -v dig >/dev/null 2>&1; then
        idx=0
        for dom in "${DIG_TARGETS[@]}"; do
            (
                dig +short +time=2 +tries=1 "$dom" A > "${TMP_WORK}/dig_${idx}.out" 2>&1 || true
                grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' "${TMP_WORK}/dig_${idx}.out" > "${TMP_WORK}/dig_${idx}.ans" 2>/dev/null || true
            ) &
            idx=$((idx + 1))
        done
        (
            dig @8.8.8.8 +time=2 +tries=1 +stats google.com A > "${TMP_WORK}/dig_leak.out" 2>&1 || true
        ) &
    fi

    (
        if curl -4 -fsS --connect-timeout 2 --max-time 3 https://ipinfo.io/json > "${TMP_WORK}/ipinfo.ok" 2>"${TMP_WORK}/ipinfo.err"; then
            echo "ok" > "${TMP_WORK}/ipinfo.state"
        elif curl -4 -fsS --connect-timeout 2 --max-time 3 https://api.ip.sb/geoip > "${TMP_WORK}/ipsb.ok" 2>/dev/null; then
            echo "fallback" > "${TMP_WORK}/ipinfo.state"
        else
            echo "fail" > "${TMP_WORK}/ipinfo.state"
        fi
    ) &

    (
        curl -6 -fsS --connect-timeout 1 --max-time 2 https://api64.ipify.org > "${TMP_WORK}/v6.out" 2>/dev/null || true
    ) &

    if [[ "$FULL_MODE" -eq 1 ]] && command -v ping >/dev/null 2>&1; then
        idx=0
        for host in "${PING_TARGETS[@]}"; do
            (
                if ping_out="$(ping -4 -c 4 -W 1 "$host" 2>&1)"; then
                    printf 'OK|%s\n' "$(printf '%s\n' "$ping_out" | tail -n 2 | tr '\n' ' ')" > "${TMP_WORK}/ping_${idx}.out"
                else
                    printf 'ERR|%s\n' "$(printf '%s\n' "$ping_out" | tail -n 2 | tr '\n' ' ')" > "${TMP_WORK}/ping_${idx}.out"
                fi
            ) &
            idx=$((idx + 1))
        done
    fi

    if command -v ip >/dev/null 2>&1; then
        (
            {
                echo "--- ip -6 route show ---"
                ip -6 route show 2>/dev/null || true
                echo "--- ip -6 rule show ---"
                ip -6 rule show 2>/dev/null || true
            } > "${TMP_WORK}/ip6_snap.out"
        ) &
    fi

    if command -v timedatectl >/dev/null 2>&1; then
        (
            timedatectl show -p NTPSynchronized --value > "${TMP_WORK}/ntp_sync.out" 2>/dev/null || true
        ) &
    fi

    if command -v journalctl >/dev/null 2>&1; then
        local u_idx=0 u_name
        for u_name in \
            "${HOST_VPN_SINGBOX_UNIT:-devinfra-sing-box.service}" \
            "devinfra-vpn-updater.service" \
            "devinfra-vpn-watchdog.service" \
            "devinfra-vpn-status.service"; do
            (
                journalctl -u "$u_name" -n 100 --no-pager -o short-iso > "${TMP_WORK}/jctl_${u_idx}.out" 2>/dev/null \
                    || echo "  (no journal entries or insufficient permissions)" > "${TMP_WORK}/jctl_${u_idx}.out"
            ) &
            u_idx=$((u_idx + 1))
        done
    fi

    wait || true

    section "[4/7] Real L7 HTTPS Timing & ICMP Connectivity"
    local HTTPS_OK_COUNT=0
    idx=0
    for url in "${HTTPS_TARGETS[@]}"; do
        local out="000 0s" code elapsed
        [[ -r "${TMP_WORK}/https_${idx}.out" ]] && out="$(< "${TMP_WORK}/https_${idx}.out")"
        out="${out:-000 0s}"
        code="${out%% *}"
        elapsed="${out#* }"
        if [[ "$code" =~ ^(200|204|301|302)$ ]]; then
            HTTPS_OK_COUNT=$((HTTPS_OK_COUNT + 1))
            pass "HTTPS ${url} -> HTTP ${code} (${elapsed})"
        else
            fail "HTTPS ${url} -> failed (${out})"
        fi
        idx=$((idx + 1))
    done

    if [[ "$HTTPS_OK_COUNT" -eq 0 && "$SB_RUNNING" -eq 1 ]]; then
        local proxy_code
        proxy_code="$(curl -4 -sS --connect-timeout 1 --max-time 2 --proxy "http://127.0.0.1:${MIXED_PORT}" -o /dev/null -w '%{http_code}' https://www.gstatic.com/generate_204 2>/dev/null || echo 000)"
        if [[ "$proxy_code" == "204" || "$proxy_code" == "200" ]]; then
            info "Mixed proxy 127.0.0.1:${MIXED_PORT} SUCCEEDED (HTTP ${proxy_code}) while TUN failed -> outbound proxy works; issue is TUN/DNS routing."
        else
            info "Mixed proxy 127.0.0.1:${MIXED_PORT} also failed (HTTP ${proxy_code}) -> outbound proxy handshake or upstream DNS failed."
        fi
    fi

    if [[ "$FULL_MODE" -eq 1 ]]; then
        if command -v ping >/dev/null 2>&1; then
            idx=0
            for host in "${PING_TARGETS[@]}"; do
                local prow pstat psum
                prow="$(cat "${TMP_WORK}/ping_${idx}.out" 2>/dev/null || echo "ERR|no output")"
                pstat="${prow%%|*}"
                psum="${prow#*|}"
                if [[ "$pstat" == "OK" ]]; then
                    pass "ping -c 4 ${host}: ${psum}"
                elif [[ "$HTTPS_OK_COUNT" -gt 0 ]]; then
                    warn "ping -c 4 ${host} dropped/timed out (expected for ICMP over VLESS/Hy2 TUN; HTTPS is healthy): ${psum}"
                else
                    fail "ping -c 4 ${host} failed and HTTPS is down: ${psum}"
                fi
                idx=$((idx + 1))
            done
        else
            warn "ping command not installed (install iputils-ping)"
        fi
    else
        info "Fast mode (--fast default): skipped slow 5x ICMP ping -c 4 sweep (re-run 'sudo vpn-ctl diag --full' for parallel ICMP test)."
    fi

    # --------------------------------------------------------------------------
    # [5/7] DNS Resolution (dig) & Direct-DNS Leak Test
    # --------------------------------------------------------------------------
    section "[5/7] DNS Resolution (dig) & Direct-DNS Leak Check"
    if command -v dig >/dev/null 2>&1; then
        idx=0
        for dom in "${DIG_TARGETS[@]}"; do
            local raw_dig="" ans=""
            [[ -r "${TMP_WORK}/dig_${idx}.out" ]] && raw_dig="$(< "${TMP_WORK}/dig_${idx}.out")"
            [[ -r "${TMP_WORK}/dig_${idx}.ans" ]] && ans="$(< "${TMP_WORK}/dig_${idx}.ans")"
            ans="${ans//$'\n'/ }"
            if [[ -n "${ans// /}" ]]; then
                pass "dig ${dom} -> ${ans}"
            else
                fail "dig ${dom} returned no A records (${raw_dig//$'\n'/ })"
            fi
            idx=$((idx + 1))
        done

        local leak_out=""
        [[ -r "${TMP_WORK}/dig_leak.out" ]] && leak_out="$(< "${TMP_WORK}/dig_leak.out")"
        if [[ "$leak_out" == *"ANSWER SECTION"* ]]; then
            info "dig @8.8.8.8 answered (in strict mode transparently intercepted by sing-box dns-in :${DNS_LISTEN_PORT} -> DoH)"
        elif [[ "$MODE" == "strict" ]]; then
            pass "dig @8.8.8.8 blocked directly by strict kill-switch (zero cleartext ISP DNS leak)"
        else
            warn "dig @8.8.8.8 failed in ${MODE} mode"
        fi
    else
        warn "dig command not installed; falling back to getent"
        for dom in "${DIG_TARGETS[@]}"; do
            local ans
            ans="$(getent ahostsv4 "$dom" 2>/dev/null | awk '{print $1}' | sort -u | head -n 3 | tr '\n' ' ' || true)"
            if [[ -n "$ans" ]]; then
                pass "getent ${dom} -> ${ans}"
            else
                fail "getent ${dom} failed"
            fi
        done
    fi

    # --------------------------------------------------------------------------
    # [6/7] Exit IP (curl https://ipinfo.io/json) & IPv6 Leak Test
    # --------------------------------------------------------------------------
    section "[6/7] Exit IP (curl https://ipinfo.io/json) & IPv6 Leak Check"
    local ip_state="fail"
    [[ -r "${TMP_WORK}/ipinfo.state" ]] && ip_state="$(< "${TMP_WORK}/ipinfo.state")"
    ip_state="${ip_state//$'\n'/}"
    if [[ "$ip_state" == "ok" ]]; then
        pass "curl https://ipinfo.io/json succeeded:"
        if [[ -r "${TMP_WORK}/ipinfo.ok" ]]; then
            while IFS= read -r _bln || [[ -n "$_bln" ]]; do
                printf '    %s\n' "$_bln"
            done < "${TMP_WORK}/ipinfo.ok"
        fi
    elif [[ "$ip_state" == "fallback" ]]; then
        local _ipsb=""
        [[ -r "${TMP_WORK}/ipsb.ok" ]] && _ipsb="$(< "${TMP_WORK}/ipsb.ok")"
        pass "Fallback GeoIP (api.ip.sb) succeeded: ${_ipsb}"
    else
        local _iperr="unreachable"
        [[ -r "${TMP_WORK}/ipinfo.err" ]] && _iperr="$(< "${TMP_WORK}/ipinfo.err")"
        fail "Both ipinfo.io/json and fallback GeoIP failed (${_iperr//$'\n'/ })"
    fi

    local v6_ip=""
    [[ -r "${TMP_WORK}/v6.out" ]] && v6_ip="$(< "${TMP_WORK}/v6.out")"
    v6_ip="${v6_ip//[[:space:]]/}"
    if [[ -n "$v6_ip" && "$v6_ip" == *:* ]]; then
        if [[ "$MODE" == "strict" ]]; then
            fail "IPv6 LEAK DETECTED! Public IPv6 returned in strict mode: ${v6_ip}"
        else
            warn "Public IPv6 egress active (${v6_ip}) in ${MODE} mode"
        fi
    else
        pass "Zero IPv6 leak (public IPv6 egress blocked/unavailable as expected)"
    fi

    # --------------------------------------------------------------------------
    # [7/7] MTU Check, Recent Errors & Summary
    # --------------------------------------------------------------------------
    section "[7/7] MTU Check, Recent Errors & Final Summary"
    if [[ -n "${TUN_MTU:-}" ]]; then
        if (( TUN_MTU >= 1200 && TUN_MTU <= 1420 )); then
            pass "TUN MTU=${TUN_MTU} is within safe range (1200..1420; use 1200 for nested double-VPN)"
        else
            warn "TUN MTU=${TUN_MTU} is outside recommended range (1200..1420)"
        fi
    fi

    local ntp_sync=""
    [[ -r "${TMP_WORK}/ntp_sync.out" ]] && ntp_sync="$(tr -d '[:space:]' < "${TMP_WORK}/ntp_sync.out" 2>/dev/null || true)"
    if [[ "$ntp_sync" == "yes" ]]; then
        pass "System clock NTP synchronized (required for REALITY / TLS)"
    elif [[ "$ntp_sync" == "no" ]]; then
        warn "System clock is NOT NTP-synchronized (may break REALITY / TLS; run 'sudo systemctl restart systemd-timesyncd')"
    else
        info "System clock NTP status unavailable (timedatectl/systemd not active)"
    fi

    if [[ -r "${LOG_DIR}/sing-box.log" ]]; then
        info "Recent sing-box warnings/errors (${LOG_DIR}/sing-box.log):"
        grep -E 'WARN|ERROR|FATAL' "${LOG_DIR}/sing-box.log" | tail -n 8 | sed 's/^/    /' || true
    elif [[ -r "${TMP_WORK}/jctl_0.out" ]]; then
        info "Recent devinfra-sing-box.service warnings/errors (journald):"
        local _j0 _ew_cnt=0
        _j0="$(< "${TMP_WORK}/jctl_0.out")"
        while IFS= read -r _bln; do
            if [[ "$_bln" =~ WARN|ERROR|FATAL ]]; then
                printf '    %s\n' "$_bln"
                _ew_cnt=$((_ew_cnt + 1))
                (( _ew_cnt >= 8 )) && break
            fi
        done <<< "$_j0"
    fi

    echo ""
    echo "=================================================================="
    printf ' SUMMARY:  PASS=%d  |  WARN=%d  |  FAIL=%d\n' "$PASS_CNT" "$WARN_CNT" "$FAIL_CNT"
    echo "=================================================================="
    echo "$FAIL_CNT" > "$FAIL_MARKER"

    # --------------------------------------------------------------------------
    # [Appendix A] systemd Journal Tails (4 units, redacted)
    # --------------------------------------------------------------------------
    section "[Appendix A] systemd Journal Tails (4 units)"
    local unit u_idx=0
    for unit in \
        "${HOST_VPN_SINGBOX_UNIT:-devinfra-sing-box.service}" \
        "devinfra-vpn-updater.service" \
        "devinfra-vpn-watchdog.service" \
        "devinfra-vpn-status.service"; do
        printf '\n--- journalctl -u %s -n 100 ---\n' "$unit"
        if [[ -f "${TMP_WORK}/jctl_${u_idx}.out" ]]; then
            printf '%s\n' "$(< "${TMP_WORK}/jctl_${u_idx}.out")"
        else
            echo "  (journalctl not available)"
        fi
        u_idx=$((u_idx + 1))
    done

    # --------------------------------------------------------------------------
    # [Appendix C] Routing Tables, Policy Rules & Dedicated DEVINFRA_* Chains
    # ([Appendix B] Redacted Config & State Snapshots is appended in-process by --finalize-diag)
    # --------------------------------------------------------------------------
    section "[Appendix C] Routing Tables & DEVINFRA_* Firewall Chains"
    if command -v ip >/dev/null 2>&1; then
        echo "--- ip -4 route show ---"
        printf '%s\n' "$IP4_ROUTES"
        echo "--- ip rule show ---"
        printf '%s\n' "$IP4_RULES"
        if [[ -r "${TMP_WORK}/ip6_snap.out" ]]; then
            printf '%s\n' "$(< "${TMP_WORK}/ip6_snap.out")"
        fi
    fi

    if [[ -n "$IPT_BIN" && "$(id -u)" -eq 0 ]]; then
        local ch
        for ch in DEVINFRA_OUT DEVINFRA_BS DEVINFRA_FWD; do
            printf -- '--- %s -S %s ---\n' "$IPT_BIN" "$ch"
            "$IPT_BIN" -S "$ch" 2>/dev/null || echo "  (chain not present)"
        done
        for ch in DEVINFRA_DNS_NAT DEVINFRA_MASQ; do
            printf -- '--- %s -t nat -S %s ---\n' "$IPT_BIN" "$ch"
            "$IPT_BIN" -t nat -S "$ch" 2>/dev/null || echo "  (chain not present)"
        done
        if [[ -n "$IPT6_BIN" ]]; then
            printf -- '--- %s -S DEVINFRA_OUT6 ---\n' "$IPT6_BIN"
            "$IPT6_BIN" -S DEVINFRA_OUT6 2>/dev/null || echo "  (chain not present)"
        fi
    else
        echo "--- iptables -S DEVINFRA_* ---"
        echo "  (run with sudo to capture live DEVINFRA_* chain rules)"
    fi
}

run_diag_collection > "$RAW_REPORT" 2>&1 || true

FINALIZE_ARGS=(--finalize-diag)
[[ "$NO_SAVE" -eq 1 ]] && FINALIZE_ARGS+=(--diag-no-save)
[[ -n "$OUT_PATH" ]] && FINALIZE_ARGS+=(--diag-out "$OUT_PATH")

if ! python3 "$UPDATER_BIN" "${FINALIZE_ARGS[@]}" < "$RAW_REPORT"; then
    exit 2
fi

TOTAL_FAILS="$(cat "$FAIL_MARKER" 2>/dev/null || echo 0)"
if (( TOTAL_FAILS > 0 )); then
    exit 1
fi
exit 0
