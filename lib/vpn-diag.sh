#!/usr/bin/env bash
# ==============================================================================
# host-vpn — 7-Step Linux Host Network Diagnostic Suite (D6, fail-closed)
# Note: Steps [4/7] and [5/7] parallelize independent probes internally.
# Exit codes: 0=verified pass, 1=check failure(s), 2=kernel checks skipped.
# ==============================================================================
set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-$(cd "$(dirname "$SCRIPT_PATH")" && pwd)}"
# shellcheck source=/dev/null
source "${HOST_VPN_LIB_DIR}/adapters.sh"
sanitize_proxy_env

ENV_FILE="${HOST_VPN_ENV_FILE:-/etc/host-vpn/vpn.env}"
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
RUN_VPN_DIR="${HOST_VPN_RUN_DIR:-/run/host-vpn}"
LOG_DIR="${HOST_VPN_LOG_DIR:-/var/log/host-vpn}"
VPN_CTL_BIN="${VPN_CTL_BIN:-/usr/local/bin/vpn-ctl}"
[[ -x "$VPN_CTL_BIN" ]] || VPN_CTL_BIN="${HOST_VPN_LIB_DIR}/vpn-ctl.sh"

PING_TARGETS=(google.com github.com cloudflare.com 1.1.1.1 8.8.4.4)
DIG_TARGETS=(google.com github.com)
HTTPS_TARGETS=(https://google.com https://github.com https://cloudflare.com)

DRY_RUN=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help)
            echo "Usage: [sudo] vpn-diag [--dry-run]"
            exit 0
            ;;
        *)
            echo "[vpn-diag] ERROR: Unknown option: $1" >&2
            echo "Usage: [sudo] vpn-diag [--dry-run]" >&2
            exit 1
            ;;
    esac
done

PASS_CNT=0 WARN_CNT=0 FAIL_CNT=0 ROOT_KS_VERIFIED=0 KS_ACTIVE_OK=0 SKIPPED_KERNEL=0 DIAG_TMP=""

pass() { PASS_CNT=$((PASS_CNT + 1)); printf '  [PASS] %s\n' "$*"; }
warn() { WARN_CNT=$((WARN_CNT + 1)); printf '  [WARN] %s\n' "$*"; }
fail() { FAIL_CNT=$((FAIL_CNT + 1)); printf '  [FAIL] %s\n' "$*"; }
info() { printf '  [INFO] %s\n' "$*"; }
section() { printf '\n==================================================================\n %s\n==================================================================\n' "$1"; }

redact_text() {
    sed -E \
        -e 's#\<(https?|vless|vmess|trojan|ssr?|hy2|hysteria2?|tuic|socks[45][ah]?|wg)://[^[:space:]"'\''<>]+#<url-redacted>#gi' \
        -e 's#/sub/[^[:space:]"'\''<>?#&,;]+#/sub/<redacted>#gi' \
        -e 's#(\<(set-)?cookie["'\'']?[[:space:]]*[:=][[:space:]]*)("[^"]*"|'\''[^'\'']*'\''|[^[:cntrl:]"'\''<>]+)#\1<redacted>#gi' \
        -e 's#(\<authorization["'\'']?[[:space:]]*[:=][[:space:]]*["'\'']?)((Bearer|Basic)[[:space:]]+)?[^[:space:]"'\'',;}&]+#\1<redacted>#gi' \
        -e 's#(\<(Bearer|Basic)[[:space:]]+)[^[:space:]"'\'',;}&]+#\1<redacted>#gi' \
        -e 's#(\<(password|secret|access[_-]?token|refresh[_-]?token|api[_-]?key|token|private[_-]?key|public[_-]?key|pbk|short[_-]?id|sid|psk|key|uuid|auth([_-]?str)?|obfs[_-]?password|userinfo)["'\'']?[[:space:]]*[:=][[:space:]]*)("[^"]*"|'\''[^'\'']*'\''|[^[:space:]"'\'',;}&]+)#\1<redacted>#gi' \
        -e 's#\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b#<uuid-redacted>#g'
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
            [[ "$line" == "-A ${parent} -j ${chain}" ]] && return 0
            return 1
        fi
    done <<< "$rules"
    return 1
}

has_unconditional_jump() {
    local rules="$1" parent="$2" chain="$3" line
    while IFS= read -r line; do
        [[ "$line" == "-A ${parent} -j ${chain}" ]] && return 0
    done <<< "$rules"
    return 1
}

has_catchall_reject() {
    local rules="$1" chain="$2" line
    while IFS= read -r line; do
        [[ "$line" =~ ^-A[[:space:]]+${chain}[[:space:]]+-j[[:space:]]+REJECT([[:space:]]+--reject-with[[:space:]]+[a-z0-9-]+)?$ ]] && return 0
    done <<< "$rules"
    return 1
}

check_metadata_reject_order() {
    local rules="$1" line meta_pos=0 first_allow_pos=0 idx=0
    while IFS= read -r line; do
        [[ "$line" == "-A HOSTVPN_OUT "* ]] || continue
        idx=$((idx + 1))
        if (( meta_pos == 0 )) && [[ "$line" =~ ^-A[[:space:]]+HOSTVPN_OUT[[:space:]]+-d[[:space:]]+169\.254\.169\.254/32[[:space:]]+-j[[:space:]]+REJECT ]]; then
            meta_pos=$idx
        elif (( first_allow_pos == 0 )); then
            if [[ "$line" == *"-m mark --mark 0xff -j ACCEPT"* || "$line" == *"-j HOSTVPN_BS"* ]] \
                || { [[ "$line" == *"-j ACCEPT"* ]] && [[ "$line" =~ -d[[:space:]]+(10\.|172\.16\.|192\.168\.|169\.254\.|100\.64\.) ]]; }; then
                first_allow_pos=$idx
            fi
        fi
    done <<< "$rules"
    (( meta_pos > 0 && (first_allow_pos == 0 || meta_pos < first_allow_pos) ))
}

sum_nat_redirect_pkts() {
    awk '/REDIRECT/{sum+=$1} END{print sum+0}' <<< "$("$1" -t nat -L HOSTVPN_DNS_NAT -v -n -x 2>/dev/null || true)"
}

ipv6_enabled() { grep -qs '^0$' /proc/sys/net/ipv6/conf/*/disable_ipv6 2>/dev/null; }

dig_has_noerror_answer() {
    local file="$1"
    grep -q 'status: NOERROR' "$file" 2>/dev/null || return 1
    awk '/^;; ANSWER SECTION:/{f=1; next} /^;;/{f=0} f && NF>=5 && $0 !~ /^;/{ok=1} END{exit(ok?0:1)}' "$file" 2>/dev/null
}

dig_error_status() {
    local file="$1"
    if grep -qE 'connection timed out|no servers could be reached' "$file" 2>/dev/null; then
        printf 'timeout'
    elif grep -q 'status: SERVFAIL' "$file" 2>/dev/null; then
        printf 'SERVFAIL'
    elif grep -q 'status: REFUSED' "$file" 2>/dev/null; then
        printf 'REFUSED'
    elif grep -q 'status: NXDOMAIN' "$file" 2>/dev/null; then
        printf 'NXDOMAIN'
    elif grep -q 'status: NOERROR' "$file" 2>/dev/null; then
        printf 'empty-NOERROR'
    elif grep -qiE 'network unreachable|host unreachable|connection refused' "$file" 2>/dev/null; then
        printf 'rejected'
    else
        printf 'unknown-error'
    fi
}

echo "host-vpn Network Diagnostics — $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
echo "Dashboard: ${STATUS_URL}  (Exit IP JSON: https://ipinfo.io/json)"

if [[ "$DRY_RUN" -eq 1 ]]; then
    cat <<EOF
[dry-run] Planned 7-step diagnostic checks (steps 4-5 run internal probes in parallel):
  [1/7] Service & TUN status (${TUN_IFACE})
  [2/7] Adapters, Docker/VM bridges, foreign VPNs, system proxies, port conflicts
  [3/7] Routes, fwmark 0xff, HOSTVPN_* kill-switch & FORWARD chains, metadata REJECT, DNS NAT body
  [4/7] ping -c 4: ${PING_TARGETS[*]} + HTTPS timing (skipped if kill-switch broken)
  [5/7] dig: ${DIG_TARGETS[*]} + @8.8.8.8 / @1.1.1.1 / +tcp / :853 / IPv6 DNS leak checks
  [6/7] curl https://ipinfo.io/json + strict 2-endpoint IPv6 leak check
  [7/7] MTU check, redacted sing-box.log errors & summary (exit 2 if kernel checks skipped)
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
count = d.get("node_count", d.get("total_nodes", 0))
ctl = "OK" if d.get("clash_ok") else "DEGRADED"
print(f"  Mode / State    : {mode} / {state}")
print(f"  sing-box / TUN  : {sb} / {tun} ({tif})")
print(f"  Active Node     : {node}")
print(f"  Pool / Control  : {count} nodes / {ctl}")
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
    info "Docker/Podman/VM bridges detected:"; printf '%s\n' "$BRIDGES" | sed 's/^/    - /'
else
    info "No container/VM bridges detected"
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
    [[ -n "$(ip -6 route show table all default 2>/dev/null || true)" ]] && HAS_V6_DEFAULT=1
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
if [[ "$FW_BACKEND" == "nftables" || "$FW_BACKEND" == "nftables-only" || "$FW_BACKEND" == "none" ]]; then
    SKIPPED_KERNEL=1
    fail "Firewall backend '${FW_BACKEND}' cannot be verified in Phase 1 (native nftables lands in Phase 2, D3)"
elif [[ "$EUID" -ne 0 ]]; then
    SKIPPED_KERNEL=1
    warn "Non-root run skipped kernel iptables/ip6tables verification (re-run with sudo; exit code will be non-zero)"
elif [[ -n "$IPT_BIN" ]]; then
    ROOT_KS_VERIFIED=1
    KS_ACTIVE_OK=1
    out_rules="$("$IPT_BIN" -t filter -S OUTPUT 2>/dev/null || true)"
    out_chain_rules="$("$IPT_BIN" -t filter -S HOSTVPN_OUT 2>/dev/null || true)"
    if first_rule_matches_jump "$out_rules" OUTPUT HOSTVPN_OUT; then
        if has_catchall_reject "$out_chain_rules" HOSTVPN_OUT; then
            pass "IPv4 kill-switch HOSTVPN_OUT is unconditional OUTPUT pos 1 with catch-all REJECT (${IPT_BIN})"
        else
            KS_ACTIVE_OK=0
            fail "IPv4 kill-switch chain HOSTVPN_OUT has NO catch-all REJECT rule"
        fi
        if check_metadata_reject_order "$out_chain_rules"; then
            pass "HOSTVPN_OUT blocks 169.254.169.254/32 BEFORE fwmark 0xff / HOSTVPN_BS / LAN allow rules"
        else
            KS_ACTIVE_OK=0
            fail "HOSTVPN_OUT missing 169.254.169.254/32 REJECT or placed after allow rules"
        fi
    elif [[ "$MODE" == "strict" ]]; then
        KS_ACTIVE_OK=0
        fail "IPv4 kill-switch chain HOSTVPN_OUT is missing or NOT unconditional OUTPUT pos 1"
    else
        info "Kill-switch chain HOSTVPN_OUT inactive (mode=${MODE})"
    fi

    [[ "$("$IPT_BIN" -t filter -S HOSTVPN_BS 2>/dev/null || true)" == *"-A HOSTVPN_BS "* ]] \
        && warn "Temporary bootstrap chain HOSTVPN_BS is non-empty (UID 0 direct egress permitted until revoked)"

    dns_nat_jump="$("$IPT_BIN" -t nat -S OUTPUT 2>/dev/null || true)"
    dns_nat_body="$("$IPT_BIN" -t nat -S HOSTVPN_DNS_NAT 2>/dev/null || true)"
    if first_rule_matches_jump "$dns_nat_jump" OUTPUT HOSTVPN_DNS_NAT; then
        if grep -qE "^-A HOSTVPN_DNS_NAT -p udp --dport 53 -j REDIRECT --to-ports ${DNS_LISTEN_PORT}\$" <<< "$dns_nat_body" \
            && grep -qE "^-A HOSTVPN_DNS_NAT -p tcp --dport 53 -j REDIRECT --to-ports ${DNS_LISTEN_PORT}\$" <<< "$dns_nat_body"; then
            pass "Transparent DNS NAT redirect (UDP+TCP :53 -> :${DNS_LISTEN_PORT}) verified at nat OUTPUT pos 1"
        else
            KS_ACTIVE_OK=0
            fail "HOSTVPN_DNS_NAT is missing UDP or TCP :53 REDIRECT --to-ports ${DNS_LISTEN_PORT} rule"
        fi
    elif [[ "$MODE" == "strict" ]]; then
        KS_ACTIVE_OK=0
        fail "HOSTVPN_DNS_NAT is missing or NOT unconditional nat OUTPUT pos 1 in strict mode"
    fi

    # RT-10 / OBS-09: ALWAYS verify HOSTVPN_FWD (and HOSTVPN_FWD6) in strict mode; treat missing as [FAIL].
    fwd_rules="$("$IPT_BIN" -t filter -S FORWARD 2>/dev/null || true)"
    fwd_body="$("$IPT_BIN" -t filter -S HOSTVPN_FWD 2>/dev/null || true)"
    if has_unconditional_jump "$fwd_rules" FORWARD HOSTVPN_FWD && [[ "$fwd_body" == *"-A HOSTVPN_FWD "* ]]; then
        pass "FORWARD fail-closed chain HOSTVPN_FWD is unconditionally linked"
    elif [[ "$MODE" == "strict" ]]; then
        KS_ACTIVE_OK=0
        fail "HOSTVPN_FWD is missing, empty, or not unconditionally jumped from FORWARD (container/VM leak risk)"
    fi

    if [[ -n "$BRIDGES" ]]; then
        if has_unconditional_jump "$("$IPT_BIN" -t nat -S POSTROUTING 2>/dev/null || true)" POSTROUTING HOSTVPN_MASQ; then
            pass "Bridge NAT chain HOSTVPN_MASQ is unconditionally linked"
        elif [[ "$MODE" == "strict" ]]; then
            KS_ACTIVE_OK=0
            fail "Bridges detected but HOSTVPN_MASQ is not unconditionally linked"
        fi
    fi

    if has_unconditional_jump "$("$IPT_BIN" -t mangle -S FORWARD 2>/dev/null || true)" FORWARD HOSTVPN_MSS; then
        pass "TCP MSS clamping chain HOSTVPN_MSS is unconditionally linked (mangle FORWARD)"
    elif [[ -n "$BRIDGES" && "$MODE" == "strict" ]]; then
        warn "HOSTVPN_MSS TCP MSS clamping chain is not unconditionally linked"
    fi

    if ipv6_enabled; then
        if [[ -n "$IP6T_BIN" ]]; then
            out6_rules="$("$IP6T_BIN" -t filter -S OUTPUT 2>/dev/null || true)"
            out6_body="$("$IP6T_BIN" -t filter -S HOSTVPN_OUT6 2>/dev/null || true)"
            if first_rule_matches_jump "$out6_rules" OUTPUT HOSTVPN_OUT6 && has_catchall_reject "$out6_body" HOSTVPN_OUT6; then
                V6_KS_OK=1
                pass "IPv6 kill-switch HOSTVPN_OUT6 is unconditional OUTPUT pos 1 with catch-all REJECT (${IP6T_BIN})"
            elif [[ "$MODE" == "strict" ]]; then
                KS_ACTIVE_OK=0
                fail "IPv6 kill-switch HOSTVPN_OUT6 is missing, not unconditional pos 1, or lacks catch-all REJECT"
            fi
            fwd6_rules="$("$IP6T_BIN" -t filter -S FORWARD 2>/dev/null || true)"
            fwd6_body="$("$IP6T_BIN" -t filter -S HOSTVPN_FWD6 2>/dev/null || true)"
            if has_unconditional_jump "$fwd6_rules" FORWARD HOSTVPN_FWD6 && [[ "$fwd6_body" == *"-A HOSTVPN_FWD6 "* ]]; then
                pass "IPv6 FORWARD fail-closed chain HOSTVPN_FWD6 is unconditionally linked"
            elif [[ "$MODE" == "strict" ]]; then
                KS_ACTIVE_OK=0
                fail "IPv6 HOSTVPN_FWD6 is missing, empty, or not unconditionally jumped from FORWARD"
            fi
        elif [[ "$MODE" == "strict" ]]; then
            KS_ACTIVE_OK=0
            fail "ip6tables unavailable while IPv6 is enabled in strict mode"
        fi
    else
        V6_KS_OK=1; info "IPv6 disabled in kernel sysctl"
    fi
fi

[[ -r /etc/resolv.conf ]] && info "/etc/resolv.conf nameservers: $(grep -E '^nameserver' /etc/resolv.conf | tr '\n' ' ' || echo none)"
if command -v resolvectl >/dev/null 2>&1 && [[ -n "$TUN_LINK" ]]; then
    r_dns="$(resolvectl dns "$TUN_IFACE" 2>/dev/null || true)"
    r_dom="$(resolvectl domain "$TUN_IFACE" 2>/dev/null || true)"
    [[ -n "$r_dns" ]] && info "resolvectl dns: ${r_dns}"
    [[ -n "$r_dom" ]] && info "resolvectl domain: ${r_dom}"
fi

if [[ -n "$BRIDGES" ]]; then
    RP_ALL="$(read_state_file /proc/sys/net/ipv4/conf/all/rp_filter "")"
    RP_TUN="$(read_state_file "/proc/sys/net/ipv4/conf/${TUN_IFACE}/rp_filter" "")"
    if [[ "$RP_ALL" == "1" || "$RP_TUN" == "1" ]]; then
        warn "Strict rp_filter=1 (all=${RP_ALL:-n/a}, ${TUN_IFACE}=${RP_TUN:-n/a}) with bridges may drop container -> ${TUN_IFACE} traffic"
    elif [[ -n "$RP_ALL" || -n "$RP_TUN" ]]; then
        pass "Kernel rp_filter (all=${RP_ALL:-n/a}, ${TUN_IFACE}=${RP_TUN:-n/a}) compatible with bridge -> ${TUN_IFACE} forwarding"
    fi
fi

# RT-14 / OBS-12: refuse direct external probes when kill-switch is broken or inactive without tunnel/proxy.
ALLOW_LIVE_PROBES=0
ALLOW_DIRECT_DNS_PING=0
CURL_PROXY_ARGS=()
case "$MODE" in
    strict)
        if [[ "$STATE" == "KILLSWITCH_ERROR" ]]; then
            fail "Skipping live external probes: state is KILLSWITCH_ERROR (refusing direct leak)"
        elif [[ "$ROOT_KS_VERIFIED" -eq 1 && "$KS_ACTIVE_OK" -eq 0 ]]; then
            fail "Skipping live external probes: kill-switch failed integrity checks (refusing direct leak)"
        elif [[ "$SKIPPED_KERNEL" -eq 1 && ( "$FW_BACKEND" == "nftables" || "$FW_BACKEND" == "nftables-only" ) ]]; then
            fail "Skipping live external probes: nftables backend unverified (refusing direct leak)"
        else
            ALLOW_LIVE_PROBES=1
            ALLOW_DIRECT_DNS_PING=1
        fi
        ;;
    proxy)
        if [[ "$MIXED_PORT" =~ ^[0-9]+$ ]] && (( MIXED_PORT >= 1 && MIXED_PORT <= 65535 )); then
            CURL_PROXY_ARGS=(--proxy "http://127.0.0.1:${MIXED_PORT}")
            ALLOW_LIVE_PROBES=1
            info "Proxy mode: routing curl probes via http://127.0.0.1:${MIXED_PORT}; skipping raw ping/direct dig/IPv6 probes"
        else
            warn "Proxy mode: invalid VPN_MIXED_PORT; skipping live probes"
        fi
        ;;
    fallback)
        if [[ -n "$TUN_LINK" ]] && route_via_tun 1.1.1.1; then
            ALLOW_LIVE_PROBES=1
            info "Fallback mode: ${TUN_IFACE} route active; allowing tunneled HTTP checks (skipping raw IPv6 direct probes)"
        else
            warn "Fallback mode without active ${TUN_IFACE} default route; skipping direct probes to avoid leak"
        fi
        ;;
    direct)
        warn "Direct mode: VPN bypassed intentionally; skipping leak-check probes"
        ;;
    *)
        fail "Unknown mode '${MODE}'; skipping live external probes (fail-closed)"
        ;;
esac

# [4/7] ICMP ping -c 4 (5 targets) + Real L7 HTTPS Timing
section "[4/7] ICMP ping -c 4 & Real L7 HTTPS Timing"
info "Note: VLESS/Hysteria2 TUN proxies tunnel TCP/UDP; raw ICMP echo loss is normal if upstream drops ICMP."

HTTPS_OK_COUNT=0 HAVE_CURL=0 HAVE_PING=0
command -v curl >/dev/null 2>&1 && HAVE_CURL=1
command -v ping >/dev/null 2>&1 && HAVE_PING=1

if [[ "$ALLOW_LIVE_PROBES" -eq 0 ]]; then
    warn "Live HTTPS/ICMP probes skipped for safety (mode=${MODE}, state=${STATE})"
else
    if [[ "$HAVE_CURL" -eq 1 ]]; then
        for i in "${!HTTPS_TARGETS[@]}"; do
            (
                out="$(curl -4 "${CURL_PROXY_ARGS[@]}" -sS --connect-timeout 3 --max-time 6 -o /dev/null -w '%{http_code} %{time_total}s' "${HTTPS_TARGETS[$i]}" 2>/dev/null || true)"
                printf '%s' "${out:-000 0s}" > "${DIAG_TMP}/https_${i}"
            ) &
        done
    fi
    if [[ "$HAVE_PING" -eq 1 && "$ALLOW_DIRECT_DNS_PING" -eq 1 ]]; then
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

    if [[ "$ALLOW_DIRECT_DNS_PING" -eq 1 ]]; then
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
    fi
fi

# [5/7] DNS Resolution (dig) & Direct-DNS Leak Test
section "[5/7] DNS Resolution (dig) & Direct-DNS Leak Check"
if [[ "$ALLOW_DIRECT_DNS_PING" -eq 0 ]]; then
    warn "Direct DNS leak probes skipped (mode=${MODE}, state=${STATE})"
elif command -v dig >/dev/null 2>&1; then
    for i in "${!DIG_TARGETS[@]}"; do
        ( dig +short +time=3 +tries=1 "${DIG_TARGETS[$i]}" A > "${DIAG_TMP}/dig_${i}" 2>&1 || true ) &
    done
    wait
    for i in "${!DIG_TARGETS[@]}"; do
        dom="${DIG_TARGETS[$i]}"; raw_dig="$(cat "${DIAG_TMP}/dig_${i}" 2>/dev/null || true)"
        ans="$(grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' <<< "$raw_dig" | head -n 3 | tr '\n' ' ' || true)"
        if [[ -n "$ans" ]]; then pass "dig ${dom} -> ${ans}"; else fail "dig ${dom} returned no valid A records ($(head -n 2 <<< "$raw_dig" | tr '\n' ' '))"; fi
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

    any_direct=0 answered_list="" bypass_any=0 bypass_list="" err_list=""
    for entry in "8.8.8.8:leak_8888:${r8888_tun}" "1.1.1.1:leak_1111:${r1111_tun}" "8.8.8.8+tcp:leak_tcp53:${r8888_tun}"; do
        IFS=':' read -r lbl fname via_tun <<< "$entry"
        if dig_has_noerror_answer "${DIAG_TMP}/${fname}"; then
            any_direct=1; answered_list+="${lbl} "
            [[ "$via_tun" -eq 0 ]] && { bypass_any=1; bypass_list+="${lbl} "; }
        else
            err_list+="${lbl}=$(dig_error_status "${DIAG_TMP}/${fname}") "
        fi
    done

    if [[ "$MODE" == "strict" ]]; then
        if [[ "$any_direct" -eq 1 ]]; then
            if [[ "$bypass_any" -eq 0 ]]; then
                tun_delta_msg=""
                if [[ "$tun_tx_before" =~ ^[0-9]+$ && -r "/sys/class/net/${TUN_IFACE}/statistics/tx_packets" ]]; then
                    tun_tx_after="$(read_state_file "/sys/class/net/${TUN_IFACE}/statistics/tx_packets" "")"
                    [[ "$tun_tx_after" =~ ^[0-9]+$ ]] && tun_delta_msg=" (+$(( tun_tx_after - tun_tx_before )) global tx pkts; note: non-isolated counter)"
                fi
                pass "Direct :53 (${answered_list% }) main route points to ${TUN_IFACE}${tun_delta_msg} (note: ip route get ignores fwmark/OUTPUT policy)"
            elif [[ -n "$nat_pkts_before" && -n "$IPT_BIN" ]]; then
                nat_delta=$(( $(sum_nat_redirect_pkts "$IPT_BIN") - nat_pkts_before ))
                if (( nat_delta > 0 )); then
                    pass "Direct :53 (${bypass_list% }) intercepted while HOSTVPN_DNS_NAT increased (+${nat_delta} global pkts -> :${DNS_LISTEN_PORT})"
                else
                    fail "DNS LEAK DETECTED: ${bypass_list% } bypassed ${TUN_IFACE} and answered WITHOUT incrementing HOSTVPN_DNS_NAT"
                fi
            else
                warn "Direct :53 (${bypass_list% }) bypassed ${TUN_IFACE}; run with sudo to verify HOSTVPN_DNS_NAT intercepted it"
            fi
        elif [[ "$ROOT_KS_VERIFIED" -eq 1 && "$KS_ACTIVE_OK" -eq 1 && "$err_list" != *timeout* && "$err_list" != *SERVFAIL* && "$err_list" != *REFUSED* && "$err_list" != *empty-NOERROR* ]]; then
            pass "Direct :53 actively rejected under verified strict kill-switch (${err_list% })"
        elif [[ "$ROOT_KS_VERIFIED" -eq 1 && "$KS_ACTIVE_OK" -eq 1 ]]; then
            warn "Direct :53 returned non-answer error/timeout (${err_list% }); not counted as PASS (verify DNS NAT/reject counters)"
        else
            warn "Direct :53 did not answer (${err_list% }); inconclusive because kernel kill-switch is unverified"
        fi
    fi

    if [[ "$(read_state_file "${DIAG_TMP}/dot_853" "BLOCKED")" == "OPEN" ]]; then
        if [[ "$MODE" == "strict" ]]; then
            if [[ "$r1111_tun" -eq 1 ]]; then
                pass "TCP/853 to 1.1.1.1 route points via ${TUN_IFACE} (verify no fwmark bypass)"
            else
                fail "DoT LEAK: direct TCP/853 to 1.1.1.1 bypassed ${TUN_IFACE} in strict mode"
            fi
        fi
    elif [[ "$ROOT_KS_VERIFIED" -eq 1 && "$KS_ACTIVE_OK" -eq 1 ]]; then
        pass "Direct DoT (1.1.1.1:853) blocked under verified strict kill-switch"
    else
        warn "Direct DoT (1.1.1.1:853) unreachable (inconclusive without sudo kill-switch verification)"
    fi

    v6dns_status="$(dig_error_status "${DIAG_TMP}/leak_v6dns")"
    if dig_has_noerror_answer "${DIAG_TMP}/leak_v6dns"; then
        fail "IPv6 DNS LEAK DETECTED via @2606:4700:4700::1111"
    elif [[ "$V6_KS_OK" -eq 1 && "$v6dns_status" == "rejected" ]]; then
        pass "Direct IPv6 DNS (@2606:4700:4700::1111) actively rejected under verified IPv6 kill-switch"
    elif [[ "$V6_KS_OK" -eq 1 ]]; then
        warn "Direct IPv6 DNS check did not return clean reject (${v6dns_status}); HOSTVPN_OUT6 verified, not counted as PASS"
    else
        warn "Direct IPv6 DNS check inconclusive (${v6dns_status}; HOSTVPN_OUT6 unverified)"
    fi

    res_txt="$(grep -E '^"[0-9a-fA-F:.]+"$' "${DIAG_TMP}/resolver_txt" 2>/dev/null | tr '\n' ' ' || true)"
    [[ -n "$res_txt" ]] && info "Resolver echo (informational; o-o.myaddr.l.google.com TXT): ${res_txt}"
else
    warn "dig command not installed (install dnsutils / bind-utils); falling back to getent"
    for dom in "${DIG_TARGETS[@]}"; do
        ans="$(getent ahostsv4 "$dom" 2>/dev/null | awk '{print $1}' | sort -u | head -n 3 | tr '\n' ' ' || true)"
        if [[ -n "$ans" ]]; then pass "getent ${dom} -> ${ans}"; else fail "getent ${dom} failed"; fi
    done
fi

# [6/7] Exit IP (curl https://ipinfo.io/json) & Strict 2-Endpoint IPv6 Leak Test
section "[6/7] Exit IP (curl https://ipinfo.io/json) & IPv6 Leak Check"
if [[ "$ALLOW_LIVE_PROBES" -eq 0 ]]; then
    warn "Exit IP & IPv6 leak probes skipped for safety (mode=${MODE}, state=${STATE})"
elif [[ "$HAVE_CURL" -eq 1 ]]; then
    if ipinfo_body="$(curl -4 "${CURL_PROXY_ARGS[@]}" -fsS --connect-timeout 3 --max-time 6 https://ipinfo.io/json 2>&1)"; then
        if [[ "$ROOT_KS_VERIFIED" -eq 1 && "$KS_ACTIVE_OK" -eq 1 ]]; then
            pass "curl https://ipinfo.io/json succeeded (kill-switch verified):"
        else
            warn "curl https://ipinfo.io/json returned below — confirm exit IP matches VPN (kill-switch unverified):"
        fi
        printf '%s\n' "$ipinfo_body" | redact_text | sed 's/^/    /'
    else
        warn "curl https://ipinfo.io/json failed or rate-limited ($(tr '\n' ' ' <<< "$ipinfo_body" | redact_text)); checking fallback https://api.ip.sb/geoip"
        if fallback_body="$(curl -4 "${CURL_PROXY_ARGS[@]}" -fsS --connect-timeout 3 --max-time 6 https://api.ip.sb/geoip 2>&1)"; then
            if [[ "$ROOT_KS_VERIFIED" -eq 1 && "$KS_ACTIVE_OK" -eq 1 ]]; then
                pass "Fallback GeoIP succeeded: $(redact_text <<< "$fallback_body")"
            else
                warn "Fallback GeoIP returned (confirm exit IP matches VPN; kill-switch unverified): $(redact_text <<< "$fallback_body")"
            fi
        else
            fail "Both ipinfo.io/json and fallback GeoIP failed"
        fi
    fi

    if [[ "$ALLOW_DIRECT_DNS_PING" -eq 1 ]]; then
        v6_ip="" v6_all_rejected=1 v6_rc_summary=""
        for v6_url in "https://api64.ipify.org" "https://ipv6.icanhazip.com"; do
            cand="" cand_rc=0
            cand="$(curl -6 -fsS --connect-timeout 2 --max-time 3 "$v6_url" 2>/dev/null)" || cand_rc=$?
            cand="${cand//[[:space:]]/}"
            if [[ "$cand_rc" -eq 0 && -n "$cand" && "$cand" == *:* ]]; then
                v6_ip="$cand"
                v6_all_rejected=0
                v6_rc_summary+="${v6_url}=LEAK "
                break
            fi
            v6_rc_summary+="${v6_url}=rc${cand_rc} "
            [[ "$cand_rc" -eq 7 ]] || v6_all_rejected=0
        done

        if [[ -n "$v6_ip" ]]; then
            fail "IPv6 LEAK DETECTED! Public IPv6 returned in strict mode: ${v6_ip}"
        elif [[ "$HAS_V6_DEFAULT" -eq 0 && "$HAS_V6_GLOBAL" -eq 0 ]]; then
            pass "Zero IPv6 leak (no global IPv6 address or default route in any table)"
        elif [[ "$V6_KS_OK" -eq 1 && "$v6_all_rejected" -eq 1 ]]; then
            pass "Zero IPv6 leak (HOSTVPN_OUT6 verified and all IPv6 endpoints rejected: ${v6_rc_summary% })"
        elif [[ "$V6_KS_OK" -eq 1 ]]; then
            warn "HOSTVPN_OUT6 verified, but IPv6 probe did not get clean rc=7 reject on all endpoints (${v6_rc_summary% })"
        else
            warn "IPv6 leak test inconclusive (${v6_rc_summary% }; HOSTVPN_OUT6 unverified — re-run with sudo)"
        fi
    fi
else
    fail "curl unavailable; skipped Exit IP & IPv6 leak checks"
fi

# [7/7] MTU Check, Redacted Recent Errors & Summary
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
else
    info "No warnings/errors in ${LOG_DIR}/sing-box.log (file missing or empty)."
fi

printf '\n==================================================================\n SUMMARY:  PASS=%d  |  WARN=%d  |  FAIL=%d  |  SKIPPED_KERNEL=%d\n==================================================================\n' \
    "$PASS_CNT" "$WARN_CNT" "$FAIL_CNT" "$SKIPPED_KERNEL"
if (( FAIL_CNT > 0 )); then
    exit 1
fi
if (( SKIPPED_KERNEL > 0 )); then
    echo "[vpn-diag] Incomplete verification: kernel kill-switch checks were skipped (exit 2)." >&2
    exit 2
fi
exit 0
