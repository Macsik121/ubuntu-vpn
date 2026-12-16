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
STATE_DIR="${HOST_VPN_STATE_DIR:-/var/lib/devinfra-vpn}"
VPN_CTL_BIN="${VPN_CTL_BIN:-/usr/local/bin/vpn-ctl}"
[[ -x "$VPN_CTL_BIN" ]] || VPN_CTL_BIN="${HOST_VPN_LIB_DIR}/vpn-ctl.sh"

TUN_IFACE="${VPN_TUN_IFACE:-sing-tun}"
CHECK_INTERVAL="${VPN_WATCHDOG_INTERVAL:-15}"
MAX_BACKOFF="${VPN_WATCHDOG_MAX_BACKOFF:-120}"
NOTIFY_COOLDOWN="${VPN_NOTIFY_COOLDOWN:-600}"
# v2 default: OFF (0) — never silently switch the user's pinned server on transient jitter
AUTO_FAILOVER="${VPN_AUTO_FAILOVER:-0}"
BYPASS_HELPER="${HOST_VPN_LIB_DIR}/vpn-emergency-bypass.sh"

FAIL_STREAK=0
LAST_ALERT_TS=0
WAS_DEGRADED=0
OUTAGE_ALERT_SENT=0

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

read_pinned_node() {
    if [[ -r "${RUN_VPN_DIR}/selected_node" ]]; then
        tr -d '\r\n' < "${RUN_VPN_DIR}/selected_node"
    elif [[ -r "${STATE_DIR}/selected_node" ]]; then
        tr -d '\r\n' < "${STATE_DIR}/selected_node"
    else
        printf ''
    fi
}

check_l7_https() {
    # W3.4: Probe Google and Cloudflare generate_204 concurrently (--connect-timeout 2 --max-time 4)
    # and return 0 immediately as soon as the faster endpoint responds 204/200.
    local tmp_dir pid1 pid2 url1 url2 c1 c2
    url1="https://www.gstatic.com/generate_204"
    url2="https://cp.cloudflare.com/generate_204"
    tmp_dir="$(mktemp -d "${RUN_VPN_DIR}/wdprobe.XXXXXX" 2>/dev/null || mktemp -d)"

    (
        curl -4 --noproxy '*' -sS --connect-timeout 2 --max-time 4 -o /dev/null -w '%{http_code}' "$url1" \
            > "${tmp_dir}/1" 2>/dev/null || true
    ) &
    pid1=$!
    (
        curl -4 --noproxy '*' -sS --connect-timeout 2 --max-time 4 -o /dev/null -w '%{http_code}' "$url2" \
            > "${tmp_dir}/2" 2>/dev/null || true
    ) &
    pid2=$!

    local _step
    for _step in 1 2; do
        wait -n "$pid1" "$pid2" 2>/dev/null || true
        c1=""
        c2=""
        [[ -r "${tmp_dir}/1" ]] && c1="$(< "${tmp_dir}/1")"
        [[ -r "${tmp_dir}/2" ]] && c2="$(< "${tmp_dir}/2")"
        if [[ "$c1" == "204" || "$c1" == "200" || "$c2" == "204" || "$c2" == "200" ]]; then
            kill "$pid1" "$pid2" 2>/dev/null || true
            wait "$pid1" "$pid2" 2>/dev/null || true
            rm -rf "$tmp_dir"
            return 0
        fi
    done

    wait "$pid1" "$pid2" 2>/dev/null || true
    c1=""
    c2=""
    [[ -r "${tmp_dir}/1" ]] && c1="$(< "${tmp_dir}/1")"
    [[ -r "${tmp_dir}/2" ]] && c2="$(< "${tmp_dir}/2")"
    rm -rf "$tmp_dir"
    [[ "$c1" == "204" || "$c1" == "200" || "$c2" == "204" || "$c2" == "200" ]]
}

compute_watchdog_sleep_seconds() {
    local streak="${1:-${FAIL_STREAK:-0}}"
    local base="${CHECK_INTERVAL:-15}"
    local cap="${MAX_BACKOFF:-120}"
    if (( streak < 4 )); then
        printf '%d\n' "$base"
        return 0
    fi
    local exp=$(( streak - 3 ))
    (( exp > 4 )) && exp=4
    local delay=$(( base * (1 << exp) ))
    (( delay > cap )) && delay="$cap"
    printf '%d\n' "$delay"
}

send_rate_limited_alert() {
    local title="$1" body="$2" urgency="${3:-critical}"
    local now
    now="$(date +%s)"
    OUTAGE_ALERT_SENT=1
    if (( now - LAST_ALERT_TS >= NOTIFY_COOLDOWN )); then
        LAST_ALERT_TS="$now"
        notify_desktop_user "$title" "$body" "$urgency" 15000
    fi
}

run_once() {
    # Skip health probe gracefully while vpn-ctl / updater holds exclusive ctl.lock
    # (prevents false DEGRADED_NO_EGRESS writes mid-switch or mid-restart).
    if command -v flock >/dev/null 2>&1 && [[ -e "${RUN_VPN_DIR}/ctl.lock" ]]; then
        if ! ( exec 9<"${RUN_VPN_DIR}/ctl.lock" && flock -n -s 9 ) 2>/dev/null; then
            return 0
        fi
    fi

    local mode
    mode="$(read_mode)"

    case "$mode" in
        direct)
            write_state "DIRECT"
            FAIL_STREAK=0
            WAS_DEGRADED=0
            OUTAGE_ALERT_SENT=0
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
            if [[ "$OUTAGE_ALERT_SENT" -eq 1 ]]; then
                notify_desktop_user \
                    "host-vpn: Connection Restored" \
                    "Encrypted VPN tunnel is UP and verified." \
                    "normal" 6000
            fi
        fi
        FAIL_STREAK=0
        WAS_DEGRADED=0
        OUTAGE_ALERT_SENT=0
        return 0
    fi

    FAIL_STREAK=$((FAIL_STREAK + 1))
    WAS_DEGRADED=1
    log "Health check failed (streak=${FAIL_STREAK}, sb=${sb_up}, tun=${tun_up}, l7=${l7_ok}, mode=${mode}, auto_failover=${AUTO_FAILOVER})"

    if [[ "$sb_up" -eq 0 || "$tun_up" -eq 0 ]]; then
        write_state "$([[ "$mode" == "strict" ]] && echo DOWN_STRICT || echo DOWN_FALLBACK)"
    elif [[ "$FAIL_STREAK" -ge 2 || ! -f "${RUN_VPN_DIR}/state" ]]; then
        write_state "DEGRADED_NO_EGRESS"
    fi

    # Optional opt-in auto-failover (ONLY when user explicitly sets VPN_AUTO_FAILOVER=1)
    if [[ "$AUTO_FAILOVER" == "1" ]]; then
        if [[ "$FAIL_STREAK" -eq 4 ]]; then
            local pinned
            pinned="$(read_pinned_node)"
            if [[ -n "$pinned" && "$pinned" != "auto-proxy" ]]; then
                log "Pinned node '${pinned}' unreachable for 60s; auto-failing over to auto-proxy (VPN_AUTO_FAILOVER=1)."
                "$VPN_CTL_BIN" auto >/dev/null 2>&1 || true
                notify_desktop_user \
                    "host-vpn: Auto-Failover" \
                    "Pinned server '${pinned}' stopped responding; switched automatically to auto-proxy." \
                    "normal" 9000
                return 0
            fi
            log "Triggering auto-proxy retest..."
            "$VPN_CTL_BIN" retest >/dev/null 2>&1 || true
        elif [[ "$FAIL_STREAK" -eq 6 ]]; then
            log "Sustained outage (90s); refreshing subscription pool (VPN_AUTO_FAILOVER=1)..."
            "$VPN_CTL_BIN" update >/dev/null 2>&1 || true
        fi
    fi

    # On sustained failure (4+ checks = ~60s): keep kill-switch strictly CLOSED in strict mode and alert user (D3)
    if [[ "$FAIL_STREAK" -ge 4 ]]; then
        local pinned_hint=""
        pinned_hint="$(read_pinned_node)"
        if [[ "$mode" == "strict" ]]; then
            local bypass_hint="sudo vpn-ctl direct"
            if [[ "${VPN_PKEXEC_BYPASS:-1}" == "1" ]]; then
                bypass_hint="pkexec ${BYPASS_HELPER}  (or sudo vpn-ctl direct)"
            fi
            if [[ -n "$pinned_hint" && "$pinned_hint" != "auto-proxy" && "$AUTO_FAILOVER" != "1" ]]; then
                send_rate_limited_alert \
                    "host-vpn: Pinned Server Unreachable (Fail-Closed)" \
                    "Pinned server '${pinned_hint}' is not responding (auto-failover is OFF). Switch manually: sudo vpn-ctl select <num>  |  Bypass: ${bypass_hint}" \
                    "critical"
            else
                send_rate_limited_alert \
                    "host-vpn: VPN Down — Traffic Blocked (Fail-Closed)" \
                    "Kill-switch is protecting your IP. To bypass manually with admin password, run: ${bypass_hint}" \
                    "critical"
            fi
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

    log "Started host-vpn L7 watchdog (interval=${CHECK_INTERVAL}s, max_backoff=${MAX_BACKOFF}s, cooldown=${NOTIFY_COOLDOWN}s, auto_failover=${AUTO_FAILOVER})"
    while true; do
        run_once || true
        sleep "$(compute_watchdog_sleep_seconds "$FAIL_STREAK")"
    done
}

main "$@"
