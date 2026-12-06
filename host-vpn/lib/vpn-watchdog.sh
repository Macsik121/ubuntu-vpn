#!/usr/bin/env bash
# ==============================================================================
# host-vpn — L7 Tunnel Watchdog & Auto-Failover Daemon (D2, D3)
#
# - Monitors sing-box, sing-tun, and real L7 HTTPS connectivity (generate_204).
# - Single manually-pinned node death -> auto-switches back to auto-proxy
#   (when VPN_AUTO_FAILOVER=1) + desktop alert.
# - Full VPN outage in strict mode -> keeps traffic strictly blocked (fail-closed)
#   and notifies user with password-protected Polkit pkexec bypass command.
# - Rate-limits repeated desktop alerts using VPN_NOTIFY_COOLDOWN (default 600s).
# ==============================================================================
set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-$SCRIPT_DIR}"

# shellcheck source=/dev/null
source "${HOST_VPN_LIB_DIR}/adapters.sh"

sanitize_proxy_env
load_host_vpn_env "${HOST_VPN_ENV_FILE:-/etc/devinfra-vpn/vpn.env}" || true

RUN_VPN_DIR="${HOST_VPN_RUN_DIR:-/run/devinfra-vpn}"
VPN_CTL_BIN="${VPN_CTL_BIN:-/usr/local/bin/vpn-ctl}"
[[ -x "$VPN_CTL_BIN" ]] || VPN_CTL_BIN="${HOST_VPN_LIB_DIR}/vpn-ctl.sh"

TUN_IFACE="${VPN_TUN_IFACE:-sing-tun}"
CHECK_INTERVAL="${VPN_WATCHDOG_INTERVAL:-15}"
NOTIFY_COOLDOWN="${VPN_NOTIFY_COOLDOWN:-600}"
AUTO_FAILOVER="${VPN_AUTO_FAILOVER:-1}"
BYPASS_HELPER="${HOST_VPN_LIB_DIR}/vpn-emergency-bypass.sh"

FAIL_STREAK=0
LAST_ALERT_TS=0
WAS_DEGRADED=0

log() {
    printf '[%s] [host-vpn-watchdog] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
}

write_state() {
    mkdir -p "$RUN_VPN_DIR"
    local tmp="${RUN_VPN_DIR}/state.tmp.$$"
    printf '%s\n' "$1" > "$tmp"
    chmod 644 "$tmp"
    mv -f "$tmp" "${RUN_VPN_DIR}/state"
}

read_mode() {
    if [[ -r "${RUN_VPN_DIR}/mode" ]]; then
        tr -d '\r\n' < "${RUN_VPN_DIR}/mode"
    else
        printf '%s' "${VPN_FAIL_MODE:-strict}"
    fi
}

check_l7_https() {
    local url code
    for url in "https://www.gstatic.com/generate_204" "https://cp.cloudflare.com/generate_204"; do
        code="$(curl -4 -sS --max-time 4 -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || echo 000)"
        if [[ "$code" == "204" || "$code" == "200" ]]; then
            return 0
        fi
    done
    return 1
}

send_rate_limited_alert() {
    local title="$1" body="$2" urgency="${3:-critical}"
    local now
    now="$(date +%s)"
    if (( now - LAST_ALERT_TS >= NOTIFY_COOLDOWN )); then
        LAST_ALERT_TS="$now"
        notify_desktop_user "$title" "$body" "$urgency" 15000
    fi
}

run_once() {
    local mode
    mode="$(read_mode)"

    case "$mode" in
        direct)
            write_state "DIRECT"
            FAIL_STREAK=0
            WAS_DEGRADED=0
            return 0
            ;;
        proxy)
            if init_is_singbox_running; then
                write_state "PROXY_ONLY"
            else
                write_state "DOWN_PROXY"
            fi
            return 0
            ;;
    esac

    local sb_up=0 tun_up=0 l7_ok=0
    init_is_singbox_running && sb_up=1
    ip link show "$TUN_IFACE" >/dev/null 2>&1 && tun_up=1
    if [[ "$sb_up" -eq 1 && "$tun_up" -eq 1 ]]; then
        check_l7_https && l7_ok=1
    fi

    if [[ "$sb_up" -eq 1 && "$tun_up" -eq 1 && "$l7_ok" -eq 1 ]]; then
        write_state "UP"
        if [[ "$WAS_DEGRADED" -eq 1 ]]; then
            log "VPN tunnel recovered (L7 HTTPS verified)."
            notify_desktop_user \
                "host-vpn: Connection Restored" \
                "Encrypted VPN tunnel is UP and verified." \
                "normal" 6000
        fi
        FAIL_STREAK=0
        WAS_DEGRADED=0
        return 0
    fi

    FAIL_STREAK=$((FAIL_STREAK + 1))
    WAS_DEGRADED=1
    log "Health check failed (streak=${FAIL_STREAK}, sb=${sb_up}, tun=${tun_up}, l7=${l7_ok}, mode=${mode})"

    if [[ "$sb_up" -eq 0 || "$tun_up" -eq 0 ]]; then
        write_state "$([[ "$mode" == "strict" ]] && echo DOWN_STRICT || echo DOWN_FALLBACK)"
    else
        write_state "DEGRADED_NO_EGRESS"
    fi

    # On 2nd consecutive failure: if pinned to a manual node, auto-failover to auto-proxy (D3)
    if [[ "$FAIL_STREAK" -eq 2 && "$AUTO_FAILOVER" == "1" ]]; then
        local pinned=""
        [[ -r "${RUN_VPN_DIR}/selected_node" ]] && pinned="$(tr -d '\r\n' < "${RUN_VPN_DIR}/selected_node")"
        if [[ -n "$pinned" && "$pinned" != "auto-proxy" ]]; then
            log "Pinned node '${pinned}' unreachable; auto-failing over to auto-proxy."
            "$VPN_CTL_BIN" auto >/dev/null 2>&1 || true
            notify_desktop_user \
                "host-vpn: Auto-Failover" \
                "Pinned server '${pinned}' stopped responding; switched automatically to auto-proxy." \
                "normal" 9000
            return 0
        fi
        log "Triggering auto-proxy retest..."
        "$VPN_CTL_BIN" retest >/dev/null 2>&1 || true
    fi

    # On 3rd+ failure: keep kill-switch strictly CLOSED in strict mode and alert user (D3)
    if [[ "$FAIL_STREAK" -ge 3 ]]; then
        if [[ "$FAIL_STREAK" -eq 3 ]]; then
            log "Sustained outage; refreshing subscription pool..."
            "$VPN_CTL_BIN" update >/dev/null 2>&1 || true
        fi

        if [[ "$mode" == "strict" ]]; then
            local bypass_hint="sudo vpn-ctl direct"
            if [[ "${VPN_PKEXEC_BYPASS:-1}" == "1" ]]; then
                bypass_hint="pkexec ${BYPASS_HELPER}  (or sudo vpn-ctl direct)"
            fi
            send_rate_limited_alert \
                "host-vpn: VPN Down — Traffic Blocked (Fail-Closed)" \
                "Kill-switch is protecting your IP. To bypass manually with admin password, run: ${bypass_hint}" \
                "critical"
        else
            send_rate_limited_alert \
                "host-vpn: VPN Down (Fallback Mode)" \
                "VPN tunnel is down; direct ISP traffic is allowed in fallback mode." \
                "normal"
        fi
    fi
}

main() {
    if [[ "${1:-}" == "--once" ]]; then
        run_once
        exit 0
    fi

    log "Started host-vpn L7 watchdog (interval=${CHECK_INTERVAL}s, cooldown=${NOTIFY_COOLDOWN}s)"
    while true; do
        run_once || true
        sleep "$CHECK_INTERVAL"
    done
}

main "$@"
