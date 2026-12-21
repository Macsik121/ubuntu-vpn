#!/usr/bin/env bash
# ==============================================================================
# host-vpn — L7 Tunnel Watchdog & Auto-Failover Daemon (D2, D3)
# ==============================================================================
set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-$(cd "$(dirname "$SCRIPT_PATH")" && pwd)}"
# shellcheck source=/dev/null
source "${HOST_VPN_LIB_DIR}/adapters.sh"
sanitize_proxy_env

log() { local ts; printf -v ts '%(%Y-%m-%d %H:%M:%S)T' -1; printf '[%s] [host-vpn-watchdog] %s\n' "$ts" "$*"; }

ENV_FILE="${HOST_VPN_ENV_FILE:-/etc/devinfra-vpn/vpn.env}"
load_host_vpn_env "$ENV_FILE" || { log "ERROR: Refusing to start with rejected ${ENV_FILE} (fail-closed)." >&2; exit 1; }

RUN_VPN_DIR="${HOST_VPN_RUN_DIR:-/run/devinfra-vpn}"
VPN_CTL_BIN="${VPN_CTL_BIN:-/usr/local/bin/vpn-ctl}"
[[ -x "$VPN_CTL_BIN" ]] || VPN_CTL_BIN="${HOST_VPN_LIB_DIR}/vpn-ctl.sh"
TUN_IFACE="${VPN_TUN_IFACE:-sing-tun}"
MIXED_PORT="${VPN_MIXED_PORT:-2080}"
CHECK_INTERVAL="${VPN_WATCHDOG_INTERVAL:-15}"
[[ "$CHECK_INTERVAL" =~ ^[0-9]+$ && "$CHECK_INTERVAL" -ge 1 ]] || CHECK_INTERVAL=15
NOTIFY_COOLDOWN="${VPN_NOTIFY_COOLDOWN:-600}"
[[ "$NOTIFY_COOLDOWN" =~ ^[0-9]+$ ]] || NOTIFY_COOLDOWN=600
AUTO_FAILOVER="${VPN_AUTO_FAILOVER:-1}"
BYPASS_HELPER="${HOST_VPN_LIB_DIR}/vpn-emergency-bypass.sh"
UPDATE_RETRY_INTERVAL="${VPN_WATCHDOG_UPDATE_RETRY:-600}"
RETEST_RETRY_INTERVAL="${VPN_WATCHDOG_RETEST_RETRY:-120}"
KS_REPAIR_COOLDOWN=30

INIT_BACKEND="$(detect_init_backend)"
export VPN_INIT_BACKEND="$INIT_BACKEND"
FW_BACKEND="$(detect_fw_backend || echo none)"
IPT4="" IPT6=""
if [[ "$FW_BACKEND" == *iptables* ]] && command -v "$FW_BACKEND" >/dev/null 2>&1; then
    IPT4="$FW_BACKEND"
    case "$IPT4" in
        *iptables-nft)    IPT6="${IPT4/iptables-nft/ip6tables-nft}" ;;
        *iptables-legacy) IPT6="${IPT4/iptables-legacy/ip6tables-legacy}" ;;
        *)                IPT6="ip6tables" ;;
    esac
    command -v "$IPT6" >/dev/null 2>&1 || IPT6=""
fi

FAIL_STREAK=0 WAS_DEGRADED=0 LAST_STATE="" LAST_MODE=""
LAST_UPDATE_TS=0 LAST_RETEST_TS=0 LAST_KS_REPAIR_TS=0 LAST_BS_WARN_TS=0
STOP=0 SLEEP_PID="" KS_ERROR=""
declare -A LAST_ALERT_BY_KIND=()

sanitize_markup() { local s="$1"; s="${s//&/&amp;}"; s="${s//</&lt;}"; printf '%s' "${s//>/&gt;}"; }

write_state() {
    local target="${RUN_VPN_DIR}/state" new_state="$1" cur
    cur="$(read_state_file "$target" "")"
    [[ "$cur" == "$new_state" ]] && { LAST_STATE="$new_state"; return 0; }
    write_file_atomic "$target" "$new_state" 0644
    LAST_STATE="$new_state"
}

send_rate_limited_alert() {
    local title="$1" body="$2" urgency="${3:-critical}" expire_ms="${4:-15000}" kind="${5:-outage}" now last
    printf -v now '%(%s)T' -1
    last="${LAST_ALERT_BY_KIND[$kind]:-0}"
    if (( now - last >= NOTIFY_COOLDOWN )); then
        LAST_ALERT_BY_KIND[$kind]="$now"
        notify_desktop_user "$(sanitize_markup "$title")" "$(sanitize_markup "$body")" "$urgency" "$expire_ms"
    fi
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

check_killswitch_integrity() {
    KS_ERROR=""
    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]] || (( EUID != 0 )); then return 0; fi
    [[ -n "$IPT4" ]] || { KS_ERROR="no iptables backend"; return 1; }
    first_rule_matches_jump "$("$IPT4" -t filter -S OUTPUT 2>/dev/null || true)" OUTPUT DEVINFRA_OUT \
        || { KS_ERROR="DEVINFRA_OUT missing or not at OUTPUT pos 1"; return 1; }
    first_rule_matches_jump "$("$IPT4" -t nat -S OUTPUT 2>/dev/null || true)" OUTPUT DEVINFRA_DNS_NAT \
        || { KS_ERROR="DEVINFRA_DNS_NAT missing or not at nat OUTPUT pos 1"; return 1; }
    if grep -qs '^0$' /proc/sys/net/ipv6/conf/*/disable_ipv6 2>/dev/null; then
        [[ -n "$IPT6" ]] || { KS_ERROR="ip6tables missing while IPv6 is enabled"; return 1; }
        first_rule_matches_jump "$("$IPT6" -t filter -S OUTPUT 2>/dev/null || true)" OUTPUT DEVINFRA_OUT6 \
            || { KS_ERROR="DEVINFRA_OUT6 missing or not at IPv6 OUTPUT pos 1"; return 1; }
    fi
    if [[ "$("$IPT4" -t filter -S DEVINFRA_BS 2>/dev/null || true)" == *"-A DEVINFRA_BS "* ]]; then
        local now; printf -v now '%(%s)T' -1
        if (( now - LAST_BS_WARN_TS >= NOTIFY_COOLDOWN )); then
            LAST_BS_WARN_TS="$now"
            log "WARNING: DEVINFRA_BS contains active UID 0 bootstrap rules."
        fi
    fi
    return 0
}

has_upstream_route() {
    command -v ip >/dev/null 2>&1 || return 0
    local line dev carrier
    while IFS= read -r line; do
        [[ "$line" == default* && "$line" =~ dev[[:space:]]+([^[:space:]]+) ]] || continue
        dev="${BASH_REMATCH[1]}"
        [[ "$dev" == "$TUN_IFACE" || "$dev" == "lo" ]] && continue
        if [[ -r "/sys/class/net/${dev}/carrier" ]]; then
            IFS= read -r carrier < "/sys/class/net/${dev}/carrier" || carrier="1"
            [[ "$carrier" == "0" ]] && continue
        fi
        return 0
    done < <(ip -4 route show default 2>/dev/null || true)
    return 1
}

check_mixed_port() {
    [[ "$MIXED_PORT" =~ ^[0-9]+$ ]] && timeout 1 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' _ "$MIXED_PORT" 2>/dev/null
}

trigger_async_update() {
    LAST_UPDATE_TS="$1"
    log "Sustained outage; refreshing subscription pool (no direct-ISP bootstrap)..."
    (
        if command -v flock >/dev/null 2>&1; then
            mkdir -p "$RUN_VPN_DIR" 2>/dev/null || exit 0
            exec 8>"${RUN_VPN_DIR}/watchdog-update.lock" || exit 0
            flock -n 8 || exit 0
        fi
        VPN_NO_BOOTSTRAP=1 exec "$VPN_CTL_BIN" update
    ) </dev/null >/dev/null 2>&1 &
}

run_once() {
    local raw_mode mode now
    printf -v now '%(%s)T' -1
    raw_mode="$(read_state_file "${RUN_VPN_DIR}/mode" "${VPN_FAIL_MODE:-strict}")"
    mode="${raw_mode,,}"
    case "$mode" in
        direct|proxy|strict|fallback) ;;
        *) log "WARNING: Unknown mode '${raw_mode}'; treating as strict (fail-closed)."; mode="strict" ;;
    esac
    if [[ "$mode" != "$LAST_MODE" ]]; then FAIL_STREAK=0; WAS_DEGRADED=0; LAST_MODE="$mode"; fi

    case "$mode" in
        direct) write_state "DIRECT"; FAIL_STREAK=0; WAS_DEGRADED=0; return 0 ;;
        proxy)
            FAIL_STREAK=0; WAS_DEGRADED=0
            if init_is_singbox_running && check_mixed_port; then write_state "PROXY_ONLY"; else write_state "DOWN_PROXY"; fi
            return 0 ;;
    esac

    local sb_up=0 tun_up=0 l7_ok=0 ks_ok=1
    if [[ "$mode" == "strict" ]] && ! check_killswitch_integrity; then
        ks_ok=0
        log "CRITICAL: Kill-switch integrity check failed (${KS_ERROR})."
        if (( now - LAST_KS_REPAIR_TS >= KS_REPAIR_COOLDOWN )); then
            LAST_KS_REPAIR_TS="$now"
            VPN_NO_BOOTSTRAP=1 "$VPN_CTL_BIN" init </dev/null >/dev/null 2>&1 || true
            check_killswitch_integrity && ks_ok=1
        fi
    fi

    init_is_singbox_running && sb_up=1
    is_tun_present "$TUN_IFACE" && tun_up=1
    [[ "$sb_up" -eq 1 && "$tun_up" -eq 1 ]] && probe_l7_204 4 && l7_ok=1

    if [[ "$ks_ok" -eq 1 && "$sb_up" -eq 1 && "$tun_up" -eq 1 && "$l7_ok" -eq 1 ]]; then
        write_state "UP"
        if [[ "$WAS_DEGRADED" -eq 1 ]]; then
            log "VPN tunnel recovered (L7 HTTPS verified)."
            send_rate_limited_alert "host-vpn: Connection Restored" "Encrypted VPN tunnel is UP and verified." "normal" 6000 "recovery"
        fi
        FAIL_STREAK=0; WAS_DEGRADED=0; return 0
    fi

    FAIL_STREAK=$((FAIL_STREAK + 1)); WAS_DEGRADED=1
    log "Health check failed (streak=${FAIL_STREAK}, sb=${sb_up}, tun=${tun_up}, l7=${l7_ok}, ks=${ks_ok}, mode=${mode})"

    if [[ "$ks_ok" -eq 0 ]]; then
        write_state "KILLSWITCH_ERROR"
        send_rate_limited_alert "host-vpn: Kill-Switch Disarmed — Leak Risk" \
            "Kill-switch check failed (${KS_ERROR}). Run: sudo vpn-ctl init  (or sudo vpn-ctl diag)" "critical" 15000 "killswitch"
    elif [[ "$sb_up" -eq 0 || "$tun_up" -eq 0 ]]; then
        write_state "$([[ "$mode" == "strict" ]] && echo DOWN_STRICT || echo DOWN_FALLBACK)"
    else
        write_state "DEGRADED_NO_EGRESS"
    fi

    # 2nd consecutive failure with live tunnel + upstream route: failover pinned node or retest (D3)
    if [[ "$FAIL_STREAK" -eq 2 && "$AUTO_FAILOVER" == "1" && "$sb_up" -eq 1 && "$tun_up" -eq 1 ]] && has_upstream_route; then
        local pinned; pinned="$(read_state_file "${RUN_VPN_DIR}/selected_node" "")"
        if [[ -n "$pinned" && "$pinned" != "auto-proxy" ]]; then
            log "Pinned node '${pinned}' unreachable; auto-failing over to auto-proxy."
            if "$VPN_CTL_BIN" auto >/dev/null 2>&1; then
                send_rate_limited_alert "host-vpn: Auto-Failover" \
                    "Pinned server '${pinned}' stopped responding; switched automatically to auto-proxy." "normal" 9000 "failover"
            else
                log "Auto-failover to auto-proxy failed (rolled back or unreachable)."
            fi
            return 0
        fi
        LAST_RETEST_TS="$now"
        log "Triggering auto-proxy retest..."
        "$VPN_CTL_BIN" retest >/dev/null 2>&1 || true
    fi

    # 3rd+ failure: keep fail-closed, retry with backoff (no direct-ISP bootstrap), alert user (D3)
    if [[ "$FAIL_STREAK" -ge 3 ]]; then
        if [[ "$FAIL_STREAK" -eq 3 ]] || (( now - LAST_UPDATE_TS >= UPDATE_RETRY_INTERVAL )); then
            trigger_async_update "$now"
        elif [[ "$sb_up" -eq 1 && "$tun_up" -eq 1 ]] && (( now - LAST_RETEST_TS >= RETEST_RETRY_INTERVAL )) && has_upstream_route; then
            LAST_RETEST_TS="$now"
            log "Periodic outage recovery: triggering auto-proxy retest..."
            "$VPN_CTL_BIN" retest >/dev/null 2>&1 || true
        fi
        if [[ "$mode" == "strict" && "$ks_ok" -eq 1 ]]; then
            local bypass_hint="sudo vpn-ctl direct"
            [[ "${VPN_PKEXEC_BYPASS:-1}" == "1" ]] && bypass_hint="pkexec ${BYPASS_HELPER}  (or sudo vpn-ctl direct)"
            send_rate_limited_alert "host-vpn: VPN Down — Traffic Blocked (Fail-Closed)" \
                "Kill-switch is protecting your IP. To bypass manually with admin password, run: ${bypass_hint}" "critical" 15000 "outage"
        elif [[ "$mode" == "fallback" ]]; then
            send_rate_limited_alert "host-vpn: VPN Down (Fallback Mode)" \
                "VPN tunnel is down; direct ISP traffic is allowed in fallback mode." "normal" 15000 "outage"
        fi
    fi
}

_on_signal() { STOP=1; [[ -n "$SLEEP_PID" ]] && kill "$SLEEP_PID" 2>/dev/null || true; }

main() {
    [[ "${1:-}" == "--once" ]] && { run_once; exit 0; }
    trap _on_signal TERM INT
    log "Started host-vpn L7 watchdog (interval=${CHECK_INTERVAL}s +/-20%, cooldown=${NOTIFY_COOLDOWN}s)"
    local jitter_range delay
    jitter_range=$(( CHECK_INTERVAL / 5 ))
    while [[ "$STOP" -eq 0 ]]; do
        run_once || true
        [[ "$STOP" -eq 0 ]] || break
        delay=$(( jitter_range > 0 ? CHECK_INTERVAL - jitter_range + (RANDOM % (2 * jitter_range + 1)) : CHECK_INTERVAL ))
        sleep "$delay" &
        SLEEP_PID=$!
        wait "$SLEEP_PID" 2>/dev/null || true
        SLEEP_PID=""
    done
    log "Watchdog exiting cleanly."
}

main "$@"
