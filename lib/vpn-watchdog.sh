#!/usr/bin/env bash
# ==============================================================================
# host-vpn — L7 Tunnel Watchdog, TTL Reaper & Status Snapshot Writer (D2-D4)
# ==============================================================================
set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-$(cd "$(dirname "$SCRIPT_PATH")" && pwd)}"
# shellcheck source=/dev/null
source "${HOST_VPN_LIB_DIR}/adapters.sh"
sanitize_proxy_env

log() { local ts; printf -v ts '%(%Y-%m-%d %H:%M:%S)T' -1; printf '[%s] [host-vpn-watchdog] %s\n' "$ts" "$*"; }

_is_truthy() {
    if declare -F is_truthy >/dev/null 2>&1; then
        is_truthy "${1:-}"
        return $?
    fi
    case "${1:-}" in
        1|[Tt][Rr][Uu][Ee]|[Yy][Ee][Ss]|[Oo][Nn]) return 0 ;;
        *) return 1 ;;
    esac
}

ENV_FILE="${HOST_VPN_ENV_FILE:-/etc/host-vpn/vpn.env}"
load_host_vpn_env "$ENV_FILE" || { log "ERROR: Refusing to start with rejected ${ENV_FILE} (fail-closed)." >&2; exit 1; }

RUN_VPN_DIR="${HOST_VPN_RUN_DIR:-/run/host-vpn}"
VPN_CTL_BIN="${VPN_CTL_BIN:-/usr/local/bin/vpn-ctl}"
[[ -x "$VPN_CTL_BIN" ]] || VPN_CTL_BIN="${HOST_VPN_LIB_DIR}/vpn-ctl.sh"
TUN_IFACE="${VPN_TUN_IFACE:-sing-tun}"
CLASH_PORT="${VPN_CLASH_PORT:-9090}"
MIXED_PORT="${VPN_MIXED_PORT:-2080}"
CHECK_INTERVAL="${VPN_WATCHDOG_INTERVAL:-15}"
[[ "$CHECK_INTERVAL" =~ ^[0-9]+$ && "$CHECK_INTERVAL" -ge 1 ]] || CHECK_INTERVAL=15
NOTIFY_COOLDOWN="${VPN_NOTIFY_COOLDOWN:-600}"
[[ "$NOTIFY_COOLDOWN" =~ ^[0-9]+$ ]] || NOTIFY_COOLDOWN=600
BOOTSTRAP_TTL="${VPN_BOOTSTRAP_TTL:-120}"
[[ "$BOOTSTRAP_TTL" =~ ^[0-9]+$ && "$BOOTSTRAP_TTL" -ge 10 ]] || BOOTSTRAP_TTL=120
AUTO_FAILOVER="${VPN_AUTO_FAILOVER:-1}"
BYPASS_HELPER="${HOST_VPN_LIB_DIR}/vpn-emergency-bypass.sh"
UPDATE_RETRY_INTERVAL="${VPN_WATCHDOG_UPDATE_RETRY:-600}"
RETEST_RETRY_INTERVAL="${VPN_WATCHDOG_RETEST_RETRY:-120}"
KS_REPAIR_COOLDOWN=30
BS_LOCK_FILE="${RUN_VPN_DIR}/bootstrap.lock"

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

write_state() {
    local target="${RUN_VPN_DIR}/state" new_state="$1" cur
    cur="$(read_state_file "$target" "")"
    [[ "$cur" == "$new_state" ]] && { LAST_STATE="$new_state"; return 0; }
    write_file_atomic "$target" "$new_state" 0644
    LAST_STATE="$new_state"
}

write_status_snapshot() {
    local mode="$1" state="$2"
    command -v python3 >/dev/null 2>&1 || return 0
    local policy
    policy="$(read_state_file "${RUN_VPN_DIR}/policy" "${VPN_AGENT_POLICY:-open}")"
    python3 - "$RUN_VPN_DIR" "$mode" "$state" "$policy" "$CLASH_PORT" <<'PYEOF' 2>/dev/null || true
import grp, json, os, sys, tempfile, time, urllib.request

run_dir, mode, state, policy, clash_port = sys.argv[1:6]
active_node = "n/a"
node_count = 0
clash_ok = False
secret_path = os.path.join(run_dir, "clash_secret")
try:
    port = int(clash_port)
    if 1 <= port <= 65535 and os.path.isfile(secret_path):
        with open(secret_path, "r", encoding="utf-8") as sf:
            secret = "".join(sf.read().split())
        if secret:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/proxies",
                headers={"Authorization": f"Bearer {secret}"},
            )
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(req, timeout=1.5) as resp:
                raw = resp.read(2 * 1024 * 1024)
            data = json.loads(raw.decode("utf-8", errors="ignore"))
            proxies = data.get("proxies", {}) if isinstance(data, dict) else {}
            clash_ok = True
            sel_now = (proxies.get("proxy-select") or {}).get("now") or "n/a"
            all_nodes = [
                n for n in ((proxies.get("auto-proxy") or {}).get("all") or [])
                if n not in {"auto-proxy", "proxy-select", "direct"}
            ]
            node_count = len(all_nodes)
            if sel_now == "auto-proxy":
                active_node = (proxies.get("auto-proxy") or {}).get("now") or sel_now
            else:
                active_node = sel_now
except Exception:
    pass

snapshot = {
    "mode": mode,
    "state": state,
    "active_node": active_node,
    "node_count": node_count,
    "policy": policy or "open",
    "clash_ok": clash_ok,
    "updated_at": int(time.time()),
}
os.makedirs(run_dir, exist_ok=True)
target = os.path.join(run_dir, "status-snapshot.json")
fd, tmp = tempfile.mkstemp(dir=run_dir, prefix=".status-snapshot.")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, ensure_ascii=False)
        f.write("\n")
    try:
        gid = grp.getgrnam("vpnstatus").gr_gid
        os.chown(tmp, 0, gid)
        os.chmod(tmp, 0o640)
    except (KeyError, PermissionError):
        os.chmod(tmp, 0o600)
    os.replace(tmp, target)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PYEOF
}

send_rate_limited_alert() {
    local title="$1" body="$2" urgency="${3:-critical}" expire_ms="${4:-15000}" kind="${5:-outage}" now last
    printf -v now '%(%s)T' -1
    last="${LAST_ALERT_BY_KIND[$kind]:-0}"
    if (( now - last >= NOTIFY_COOLDOWN )); then
        LAST_ALERT_BY_KIND[$kind]="$now"
        notify_desktop_user "$title" "$body" "$urgency" "$expire_ms"
    fi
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

_reap_expired_bootstrap() {
    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]] || (( EUID != 0 )) || [[ -z "$IPT4" ]]; then
        return 0
    fi
    local bs_rules
    bs_rules="$("$IPT4" -t filter -S HOSTVPN_BS 2>/dev/null || true)"
    [[ "$bs_rules" == *"-A HOSTVPN_BS "* ]] || return 0

    local now expired=0 reason="" pid="" ts="" ttl="" _rest=""
    printf -v now '%(%s)T' -1
    if [[ ! -r "$BS_LOCK_FILE" ]]; then
        expired=1; reason="bootstrap.lock missing"
    elif ! read -r pid ts ttl _rest < "$BS_LOCK_FILE" || [[ ! "$pid" =~ ^[0-9]+$ || ! "$ts" =~ ^[0-9]+$ ]]; then
        expired=1; reason="bootstrap.lock malformed"
    else
        [[ "$ttl" =~ ^[0-9]+$ && "$ttl" -ge 10 ]] || ttl="$BOOTSTRAP_TTL"
        if (( now < ts )); then
            expired=1; reason="clock skew detected (now=${now} < ts=${ts})"
        elif (( now - ts >= ttl )); then
            expired=1; reason="TTL exceeded ($(( now - ts ))s >= ${ttl}s)"
        elif ! kill -0 "$pid" 2>/dev/null; then
            expired=1; reason="owner PID ${pid} exited"
        fi
    fi

    if (( expired == 1 )); then
        log "WARNING: Reaping expired HOSTVPN_BS rules (${reason})."
        if ! "$VPN_CTL_BIN" bootstrap-revoke </dev/null >/dev/null 2>&1; then
            "$IPT4" -t filter -F HOSTVPN_BS 2>/dev/null || true
            rm -f "$BS_LOCK_FILE"
        fi
    elif (( now - LAST_BS_WARN_TS >= NOTIFY_COOLDOWN )); then
        LAST_BS_WARN_TS="$now"
        log "WARNING: HOSTVPN_BS contains active UID 0 bootstrap rules (PID=${pid}, age=$(( now - ts ))s)."
    fi
}

check_killswitch_integrity() {
    KS_ERROR=""
    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]] || (( EUID != 0 )); then return 0; fi
    [[ -n "$IPT4" ]] || { KS_ERROR="no iptables backend"; return 1; }

    local out_rules out_body dns_nat_rules dns_nat_body fwd_rules fwd_body
    out_rules="$("$IPT4" -t filter -S OUTPUT 2>/dev/null || true)"
    first_rule_matches_jump "$out_rules" OUTPUT HOSTVPN_OUT \
        || { KS_ERROR="HOSTVPN_OUT missing or not unconditional OUTPUT pos 1"; return 1; }
    out_body="$("$IPT4" -t filter -S HOSTVPN_OUT 2>/dev/null || true)"
    has_catchall_reject "$out_body" HOSTVPN_OUT \
        || { KS_ERROR="HOSTVPN_OUT missing catch-all REJECT"; return 1; }
    grep -qE '^-A HOSTVPN_OUT -d 169\.254\.169\.254/32 -j REJECT' <<< "$out_body" \
        || { KS_ERROR="HOSTVPN_OUT missing 169.254.169.254/32 REJECT"; return 1; }

    dns_nat_rules="$("$IPT4" -t nat -S OUTPUT 2>/dev/null || true)"
    first_rule_matches_jump "$dns_nat_rules" OUTPUT HOSTVPN_DNS_NAT \
        || { KS_ERROR="HOSTVPN_DNS_NAT missing or not unconditional nat OUTPUT pos 1"; return 1; }
    dns_nat_body="$("$IPT4" -t nat -S HOSTVPN_DNS_NAT 2>/dev/null || true)"
    if ! grep -qE '^-A HOSTVPN_DNS_NAT -p udp --dport 53 -j REDIRECT' <<< "$dns_nat_body" \
        || ! grep -qE '^-A HOSTVPN_DNS_NAT -p tcp --dport 53 -j REDIRECT' <<< "$dns_nat_body"; then
        KS_ERROR="HOSTVPN_DNS_NAT missing UDP/TCP :53 REDIRECT rules"
        return 1
    fi

    fwd_rules="$("$IPT4" -t filter -S FORWARD 2>/dev/null || true)"
    has_unconditional_jump "$fwd_rules" FORWARD HOSTVPN_FWD \
        || { KS_ERROR="HOSTVPN_FWD missing or not unconditionally jumped from FORWARD"; return 1; }
    fwd_body="$("$IPT4" -t filter -S HOSTVPN_FWD 2>/dev/null || true)"
    [[ "$fwd_body" == *"-A HOSTVPN_FWD "* ]] \
        || { KS_ERROR="HOSTVPN_FWD chain is empty"; return 1; }

    if grep -qs '^0$' /proc/sys/net/ipv6/conf/*/disable_ipv6 2>/dev/null; then
        [[ -n "$IPT6" ]] || { KS_ERROR="ip6tables missing while IPv6 is enabled"; return 1; }
        local out6_rules out6_body fwd6_rules fwd6_body
        out6_rules="$("$IPT6" -t filter -S OUTPUT 2>/dev/null || true)"
        first_rule_matches_jump "$out6_rules" OUTPUT HOSTVPN_OUT6 \
            || { KS_ERROR="HOSTVPN_OUT6 missing or not unconditional IPv6 OUTPUT pos 1"; return 1; }
        out6_body="$("$IPT6" -t filter -S HOSTVPN_OUT6 2>/dev/null || true)"
        has_catchall_reject "$out6_body" HOSTVPN_OUT6 \
            || { KS_ERROR="HOSTVPN_OUT6 missing catch-all REJECT"; return 1; }
        fwd6_rules="$("$IPT6" -t filter -S FORWARD 2>/dev/null || true)"
        has_unconditional_jump "$fwd6_rules" FORWARD HOSTVPN_FWD6 \
            || { KS_ERROR="HOSTVPN_FWD6 missing or not unconditionally jumped from IPv6 FORWARD"; return 1; }
        fwd6_body="$("$IPT6" -t filter -S HOSTVPN_FWD6 2>/dev/null || true)"
        [[ "$fwd6_body" == *"-A HOSTVPN_FWD6 "* ]] \
            || { KS_ERROR="HOSTVPN_FWD6 chain is empty"; return 1; }
    fi

    _reap_expired_bootstrap
    return 0
}

route_via_tun() {
    command -v ip >/dev/null 2>&1 || return 1
    local rt
    rt="$(ip -4 route get "$1" 2>/dev/null || true)"
    [[ "$rt" =~ dev[[:space:]]+${TUN_IFACE}([[:space:]]|$) ]]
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

probe_via_mixed_proxy() {
    local timeout_s="${1:-4}" url code
    command -v curl >/dev/null 2>&1 && [[ "$MIXED_PORT" =~ ^[0-9]+$ ]] || return 1
    for url in "https://www.gstatic.com/generate_204" "https://cp.cloudflare.com/generate_204"; do
        code="$(curl -4 -sS -o /dev/null -w '%{http_code}' --proxy "http://127.0.0.1:${MIXED_PORT}" \
            --connect-timeout 3 --max-time "$timeout_s" "$url" 2>/dev/null || true)"
        [[ "$code" == "200" || "$code" == "204" ]] && return 0
    done
    return 1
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
        direct)
            write_state "DIRECT"; FAIL_STREAK=0; WAS_DEGRADED=0
            write_status_snapshot "$mode" "DIRECT"
            return 0 ;;
        proxy)
            FAIL_STREAK=0; WAS_DEGRADED=0
            local pstate="DOWN_PROXY"
            if init_is_singbox_running && check_mixed_port; then pstate="PROXY_ONLY"; fi
            write_state "$pstate"
            write_status_snapshot "$mode" "$pstate"
            return 0 ;;
    esac

    local sb_up=0 tun_up=0 l7_ok=0 ks_ok=1
    if [[ "$mode" == "strict" ]]; then
        if ! check_killswitch_integrity; then
            ks_ok=0
            log "CRITICAL: Kill-switch integrity check failed (${KS_ERROR})."
            if (( now - LAST_KS_REPAIR_TS >= KS_REPAIR_COOLDOWN )); then
                LAST_KS_REPAIR_TS="$now"
                VPN_NO_BOOTSTRAP=1 "$VPN_CTL_BIN" init </dev/null >/dev/null 2>&1 || true
                check_killswitch_integrity && ks_ok=1
            fi
        fi
    else
        # In fallback mode, still reap expired HOSTVPN_BS rules if any were left behind.
        _reap_expired_bootstrap
    fi

    init_is_singbox_running && sb_up=1
    is_tun_present "$TUN_IFACE" && tun_up=1

    # RT-14 / OPS-06: NEVER call direct probe_l7_204 when ks_ok=0 or in fallback without active tunnel.
    if [[ "$mode" == "strict" ]]; then
        if [[ "$ks_ok" -eq 1 && "$sb_up" -eq 1 && "$tun_up" -eq 1 ]]; then
            probe_l7_204 4 && l7_ok=1
        fi
    elif [[ "$mode" == "fallback" ]]; then
        if [[ "$sb_up" -eq 1 && "$tun_up" -eq 1 ]] && route_via_tun 1.1.1.1; then
            if check_mixed_port; then
                probe_via_mixed_proxy 4 && l7_ok=1
            fi
        fi
    fi

    if [[ "$ks_ok" -eq 1 && "$sb_up" -eq 1 && "$tun_up" -eq 1 && "$l7_ok" -eq 1 ]]; then
        write_state "UP"
        write_status_snapshot "$mode" "UP"
        if [[ "$WAS_DEGRADED" -eq 1 ]]; then
            log "VPN tunnel recovered (L7 HTTPS verified)."
            send_rate_limited_alert "host-vpn: Connection Restored" "Encrypted VPN tunnel is UP and verified." "normal" 6000 "recovery"
        fi
        FAIL_STREAK=0; WAS_DEGRADED=0; return 0
    fi

    FAIL_STREAK=$((FAIL_STREAK + 1)); WAS_DEGRADED=1
    log "Health check failed (streak=${FAIL_STREAK}, sb=${sb_up}, tun=${tun_up}, l7=${l7_ok}, ks=${ks_ok}, mode=${mode})"

    local cur_state
    if [[ "$ks_ok" -eq 0 ]]; then
        cur_state="KILLSWITCH_ERROR"
        write_state "$cur_state"
        send_rate_limited_alert "host-vpn: Kill-Switch Disarmed — Leak Risk" \
            "Kill-switch check failed (${KS_ERROR}). Run: sudo vpn-ctl init  (or sudo vpn-ctl diag)" "critical" 15000 "killswitch"
    elif [[ "$sb_up" -eq 0 || "$tun_up" -eq 0 ]]; then
        cur_state="$([[ "$mode" == "strict" ]] && echo DOWN_STRICT || echo DOWN_FALLBACK)"
        write_state "$cur_state"
    else
        cur_state="DEGRADED_NO_EGRESS"
        write_state "$cur_state"
    fi
    write_status_snapshot "$mode" "$cur_state"

    # 2nd consecutive failure with live tunnel + upstream route: failover pinned node or retest (D3)
    if [[ "$FAIL_STREAK" -eq 2 ]] && _is_truthy "$AUTO_FAILOVER" && [[ "$sb_up" -eq 1 && "$tun_up" -eq 1 ]] && has_upstream_route; then
        local pinned; pinned="$(read_state_file "${RUN_VPN_DIR}/selected_node" "")"
        if [[ -n "$pinned" && "$pinned" != "auto-proxy" ]]; then
            log "Pinned node '${pinned}' unreachable; auto-failing over to auto-proxy."
            if "$VPN_CTL_BIN" auto >/dev/null 2>&1; then
                FAIL_STREAK=0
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
            _is_truthy "${VPN_PKEXEC_BYPASS:-1}" && bypass_hint="pkexec ${BYPASS_HELPER}  (or sudo vpn-ctl direct)"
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
