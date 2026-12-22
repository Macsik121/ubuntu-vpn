#!/usr/bin/env bash
# ==============================================================================
# host-vpn — L7 Tunnel Watchdog & Auto-Failover Daemon (D2, D3, D4, OPS-06/07/15)
#
# - Verifies host-safe firewall invariants (DEVINFRA_OUT, DEVINFRA_OUT6, IMDS
#   REJECT ordering, DNS_NAT, DEVINFRA_FWD/FWD6, fwmark 0xff) BEFORE any L7 probe.
# - Actively reaps expired/skewed/dead 3-field bootstrap.lock (PID ts ttl) and
#   DEVINFRA_BS rules.
# - Blocks direct curl probes whenever ks_ok=0 or fallback tunnel is unrouted.
# - Publishes non-secret read-only status-snapshot.json (0640 root:vpnstatus).
# - Strictly enforces HTTP 204 HTTPS-only probes with SIGTERM cleanup trap.
# - Preserves VPN_AUTO_FAILOVER=0 default (zero silent server switching).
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
DNS_LISTEN_PORT="${VPN_DNS_LISTEN_PORT:-1053}"
CLASH_PORT="${VPN_CLASH_PORT:-9090}"
CLASH_API_URL="${CLASH_API_URL:-http://127.0.0.1:${CLASH_PORT}}"
DOCKER_MODE="${VPN_DOCKER_MODE:-auto}"
CHECK_INTERVAL="${VPN_WATCHDOG_INTERVAL:-15}"
MAX_BACKOFF="${VPN_WATCHDOG_MAX_BACKOFF:-120}"
NOTIFY_COOLDOWN="${VPN_NOTIFY_COOLDOWN:-600}"
# v2 default: OFF (0) — never silently switch the user's pinned server on transient jitter
AUTO_FAILOVER="${VPN_AUTO_FAILOVER:-0}"
BYPASS_HELPER="${HOST_VPN_LIB_DIR}/vpn-emergency-bypass.sh"

OUT_CHAIN="DEVINFRA_OUT"
OUT6_CHAIN="DEVINFRA_OUT6"
BS_CHAIN="DEVINFRA_BS"
FWD_CHAIN="DEVINFRA_FWD"
FWD6_CHAIN="DEVINFRA_FWD6"
DNS_NAT_CHAIN="DEVINFRA_DNS_NAT"
FWMARK="0xff"

FAIL_STREAK=0
LAST_ALERT_TS=0
LAST_REARM_TS=0
WAS_DEGRADED=0
OUTAGE_ALERT_SENT=0

# V3-NEW-24: track active probe temp dir & background curl PIDs for clean SIGTERM/SIGINT/EXIT teardown
ACTIVE_PROBE_DIR=""
ACTIVE_PROBE_PIDS=()

cleanup_active_probe() {
    local p
    if (( ${#ACTIVE_PROBE_PIDS[@]} > 0 )); then
        for p in "${ACTIVE_PROBE_PIDS[@]}"; do
            [[ -n "$p" ]] && kill "$p" 2>/dev/null || true
        done
        for p in "${ACTIVE_PROBE_PIDS[@]}"; do
            [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
        done
        ACTIVE_PROBE_PIDS=()
    fi
    if [[ -n "${ACTIVE_PROBE_DIR:-}" && -d "$ACTIVE_PROBE_DIR" ]]; then
        rm -rf "$ACTIVE_PROBE_DIR" 2>/dev/null || true
    fi
    ACTIVE_PROBE_DIR=""
}

trap 'cleanup_active_probe; exit 143' TERM
trap 'cleanup_active_probe; exit 130' INT
trap 'cleanup_active_probe' EXIT

_is_truthy() {
    local v="${1:-0}"
    v="${v,,}"
    case "$v" in
        1|true|yes|on) return 0 ;;
        *) return 1 ;;
    esac
}

log() {
    printf '[%s] [host-vpn-watchdog] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
}

check_clash_api_ok() {
    local secret_file="${RUN_VPN_DIR}/clash_secret"
    [[ -r "$secret_file" && ! -L "$secret_file" ]] || return 1
    command -v curl >/dev/null 2>&1 || return 1
    local secret
    secret="$(tr -d '[:space:]' < "$secret_file")"
    [[ -n "$secret" ]] || return 1
    printf 'Authorization: Bearer %s\n' "$secret" | curl -fsS --connect-timeout 1 --max-time 2 \
        -H @- "${CLASH_API_URL}/proxies" >/dev/null 2>&1
}

write_status_snapshot() {
    local cur_mode="$1" cur_state="$2" clash_ok_flag="$3"
    mkdir -p "$RUN_VPN_DIR"
    local tmp="${RUN_VPN_DIR}/status-snapshot.json.tmp.$$"
    local active_meta="${RUN_VPN_DIR}/active_node.json"
    local policy_file="${RUN_VPN_DIR}/policy"
    local default_policy="${VPN_AGENT_POLICY:-open}"
    local pinned_hint
    pinned_hint="$(read_pinned_node)"

    python3 -E -s - "$tmp" "$cur_mode" "$cur_state" "$clash_ok_flag" \
        "$active_meta" "$policy_file" "$default_policy" "$pinned_hint" <<'PY'
import json
import os
import sys
import time

tmp, mode, state, clash_ok_s, meta_path, policy_path, def_policy, pinned_hint = sys.argv[1:9]
active_node = pinned_hint
node_count = 0
source = ""
policy = def_policy or "open"

try:
    if os.path.isfile(policy_path) and not os.path.islink(policy_path):
        with open(policy_path, "r", encoding="utf-8") as f:
            val = f.read().strip()
            if val:
                policy = val
except OSError:
    pass

try:
    if os.path.isfile(meta_path) and not os.path.islink(meta_path):
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
        if isinstance(meta, dict):
            active_node = str(meta.get("tag") or active_node or "")
            source = str(meta.get("source") or "")
            raw_cnt = meta.get("catalog_total") or meta.get("total_nodes") or 0
            try:
                node_count = max(0, int(raw_cnt))
            except (TypeError, ValueError):
                node_count = 0
except (OSError, ValueError):
    pass

snap = {
    "mode": mode,
    "state": state,
    "active_node": active_node,
    "node_count": node_count,
    "policy": policy,
    "source": source,
    "clash_ok": clash_ok_s == "1",
    "updated_at": int(time.time()),
}
with open(tmp, "w", encoding="utf-8", newline="\n") as f:
    json.dump(snap, f, ensure_ascii=False)
    f.write("\n")
PY
    chmod 0640 "$tmp"
    if [[ "$(id -u)" -eq 0 ]] && getent group vpnstatus >/dev/null 2>&1; then
        chown root:vpnstatus "$tmp" 2>/dev/null || true
    fi
    mv -f "$tmp" "${RUN_VPN_DIR}/status-snapshot.json"
}

write_state() {
    local st="$1"
    local cur_mode="${2:-}"
    local clash_ok_flag="${3:-0}"
    mkdir -p "$RUN_VPN_DIR"
    local tmp="${RUN_VPN_DIR}/state.tmp.$$"
    printf '%s\n' "$st" > "$tmp"
    chmod 644 "$tmp"
    mv -f "$tmp" "${RUN_VPN_DIR}/state"
    [[ -n "$cur_mode" ]] || cur_mode="$(read_mode)"
    write_status_snapshot "$cur_mode" "$st" "$clash_ok_flag"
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

_resolve_ipt_bins() {
    IPT4=""
    IPT6=""
    local fw_b
    fw_b="$(detect_fw_backend || echo none)"
    if [[ "$fw_b" == "nftables" || "$fw_b" == "nftables-only" || "$fw_b" == "none" ]]; then
        return 1
    fi
    local cand
    if [[ -n "${VPN_IPTABLES_BIN:-}" ]]; then
        IPT4="$VPN_IPTABLES_BIN"
    else
        for cand in iptables-nft iptables-legacy iptables; do
            command -v "$cand" >/dev/null 2>&1 && { IPT4="$cand"; break; }
        done
    fi
    [[ -n "$IPT4" ]] && command -v "$IPT4" >/dev/null 2>&1 || return 1

    if [[ -n "${VPN_IP6TABLES_BIN:-}" ]]; then
        IPT6="$VPN_IP6TABLES_BIN"
    else
        case "$IPT4" in
            *iptables-nft)    IPT6="${IPT4/iptables-nft/ip6tables-nft}" ;;
            *iptables-legacy) IPT6="${IPT4/iptables-legacy/ip6tables-legacy}" ;;
            *)                IPT6="ip6tables" ;;
        esac
    fi
    command -v "$IPT6" >/dev/null 2>&1 || IPT6=""
    return 0
}

_first_rule_is_unconditional_jump() {
    local bin="$1" table="$2" chain="$3" target="$4"
    local first
    first="$("$bin" -w 5 -t "$table" -S "$chain" 2>/dev/null | awk -v ch="$chain" '$1 == "-A" && $2 == ch { print; exit }')"
    [[ "$first" == "-A ${chain} -j ${target}" ]]
}

_last_rule_is_catchall_block() {
    local bin="$1" table="$2" chain="$3"
    local last
    last="$("$bin" -w 5 -t "$table" -S "$chain" 2>/dev/null | awk -v ch="$chain" '$1 == "-A" && $2 == ch { r=$0 } END { print r }')"
    [[ "$last" =~ ^-A[[:space:]]+${chain}[[:space:]]+-j[[:space:]]+(REJECT|DROP)([[:space:]]|$) ]]
}

_verify_imds_before_allows() {
    local rules="$1"
    shift
    local -a imds_cidrs=("$@")
    local first_allow_line=0
    local lineno=0
    local line
    declare -A imds_line=()

    while IFS= read -r line; do
        [[ "$line" == -A\ * ]] || continue
        lineno=$((lineno + 1))
        local cidr
        for cidr in "${imds_cidrs[@]}"; do
            if [[ "$line" == *"-d ${cidr}"* && ( "$line" == *"-j REJECT"* || "$line" == *"-j DROP"* ) ]]; then
                [[ -z "${imds_line[$cidr]+x}" ]] && imds_line["$cidr"]="$lineno"
            fi
        done
        if [[ "$first_allow_line" -eq 0 ]]; then
            if [[ "$line" == *"--mark "* || "$line" == *"-j ${BS_CHAIN}"* || "$line" == *"-d 10.0.0.0/8"* || "$line" == *"-d 172.16.0.0/12"* || "$line" == *"-d 192.168.0.0/16"* || "$line" == *"-d 169.254.0.0/16"* || "$line" == *"-d 100.64.0.0/10"* || "$line" == *"-d fe80::/10"* || "$line" == *"-d fc00::/7"* ]]; then
                if [[ "$line" == *"-j ACCEPT"* || "$line" == *"-j ${BS_CHAIN}"* ]]; then
                    first_allow_line="$lineno"
                fi
            fi
        fi
    done <<< "$rules"

    local cidr
    for cidr in "${imds_cidrs[@]}"; do
        local pos="${imds_line[$cidr]:-0}"
        [[ "$pos" -gt 0 ]] || return 1
        if [[ "$first_allow_line" -gt 0 && "$pos" -gt "$first_allow_line" ]]; then
            return 1
        fi
    done
    return 0
}

# F-P0-03: active reaper for 3-field bootstrap.lock (PID ts ttl), clock-skew safe, plus orphaned DEVINFRA_BS rules
reap_bootstrap_chain() {
    local ipt4="${1:-}"
    local bs_lock="${RUN_VPN_DIR}/bootstrap.lock"
    local need_reap=0
    local reason=""

    if [[ -L "$bs_lock" ]]; then
        need_reap=1
        reason="symlink bootstrap.lock"
    elif [[ -f "$bs_lock" ]]; then
        local content pid ts ttl now
        content="$(tr -d '\r\n' < "$bs_lock" 2>/dev/null || true)"
        read -r pid ts ttl _extra <<< "$content"
        now="$(date +%s)"
        if [[ ! "${pid:-}" =~ ^[0-9]+$ || ! "${ts:-}" =~ ^[0-9]+$ || ! "${ttl:-}" =~ ^[0-9]+$ || "${ttl:-0}" -le 0 ]]; then
            need_reap=1
            reason="malformed bootstrap.lock"
        elif (( now < ts )); then
            need_reap=1
            reason="clock skew detected (now=${now} < ts=${ts})"
        elif (( now - ts >= ttl )); then
            need_reap=1
            reason="bootstrap TTL expired (age=$((now - ts))s >= ${ttl}s)"
        elif [[ ! -d "/proc/${pid}" ]]; then
            need_reap=1
            reason="bootstrap owner PID=${pid} no longer running"
        fi
    elif [[ -n "$ipt4" ]]; then
        if "$ipt4" -w 5 -t filter -S "$BS_CHAIN" 2>/dev/null | grep -q "^-A ${BS_CHAIN} "; then
            need_reap=1
            reason="orphaned ${BS_CHAIN} rules without bootstrap.lock"
        fi
    fi

    if [[ "$need_reap" -eq 1 ]]; then
        log "Reaping stale bootstrap state: ${reason}"
        if [[ -x "$VPN_CTL_BIN" ]]; then
            "$VPN_CTL_BIN" bootstrap-revoke >/dev/null 2>&1 || true
        fi
        if [[ -n "$ipt4" ]]; then
            "$ipt4" -w 5 -t filter -F "$BS_CHAIN" >/dev/null 2>&1 || true
        fi
        rm -f "$bs_lock" 2>/dev/null || true
    fi
}

# OPS-06 / OPS-07: verify full kill-switch chain positions, catch-alls, IMDS ordering, DNS_NAT, FWD & FWD6
KS_ERROR_REASON=""
verify_strict_firewall() {
    KS_ERROR_REASON=""
    if ! _resolve_ipt_bins; then
        KS_ERROR_REASON="no working iptables backend (nftables-only unsupported until Stage 3)"
        return 1
    fi

    # 1. Policy routing fwmark 0xff -> main
    if command -v ip >/dev/null 2>&1; then
        if ! ip rule show 2>/dev/null | grep -qE "fwmark[[:space:]]+(0xff|255)([[:space:]]|/|$).*lookup[[:space:]]+main"; then
            KS_ERROR_REASON="missing ip rule fwmark ${FWMARK} lookup main"
            return 1
        fi
    fi

    # 2. IPv4 filter OUTPUT pos-1 unconditional jump + body checks
    if ! _first_rule_is_unconditional_jump "$IPT4" filter OUTPUT "$OUT_CHAIN"; then
        KS_ERROR_REASON="${OUT_CHAIN} is not unconditional rule #1 in IPv4 OUTPUT"
        return 1
    fi
    local out4_rules
    out4_rules="$("$IPT4" -w 5 -t filter -S "$OUT_CHAIN" 2>/dev/null || true)"
    if ! _last_rule_is_catchall_block "$IPT4" filter "$OUT_CHAIN"; then
        KS_ERROR_REASON="${OUT_CHAIN} missing unconditional catch-all REJECT/DROP"
        return 1
    fi
    if ! _verify_imds_before_allows "$out4_rules" \
        "169.254.169.254/32" "169.254.170.2/32" "169.254.169.250/32" "169.254.169.253/32" "100.100.100.200/32"; then
        KS_ERROR_REASON="${OUT_CHAIN} missing IMDS REJECT rules ahead of allow rules"
        return 1
    fi
    local p proto
    for p in 53 853; do
        for proto in udp tcp; do
            if ! printf '%s\n' "$out4_rules" | grep -qE "^-A ${OUT_CHAIN} .*-p ${proto} .*--dport ${p} .*-j (REJECT|DROP)"; then
                KS_ERROR_REASON="${OUT_CHAIN} missing ${proto}/${p} DNS/DoT REJECT"
                return 1
            fi
        done
    done

    # 3. IPv4 nat OUTPUT pos-1 unconditional jump + REDIRECT ports
    if ! _first_rule_is_unconditional_jump "$IPT4" nat OUTPUT "$DNS_NAT_CHAIN"; then
        KS_ERROR_REASON="${DNS_NAT_CHAIN} is not unconditional rule #1 in nat OUTPUT"
        return 1
    fi
    local dns_nat_rules
    dns_nat_rules="$("$IPT4" -w 5 -t nat -S "$DNS_NAT_CHAIN" 2>/dev/null || true)"
    for proto in udp tcp; do
        if ! printf '%s\n' "$dns_nat_rules" | grep -qE "^-A ${DNS_NAT_CHAIN} .*-p ${proto} .*--dport 53 .*-j REDIRECT --to-ports ${DNS_LISTEN_PORT}([[:space:]]|$)"; then
            KS_ERROR_REASON="${DNS_NAT_CHAIN} missing ${proto}/53 REDIRECT --to-ports ${DNS_LISTEN_PORT}"
            return 1
        fi
    done

    # 4. IPv4 filter FORWARD (fail-closed DEVINFRA_FWD when DOCKER_MODE != off)
    if [[ "${DOCKER_MODE,,}" != "off" ]]; then
        if ! _first_rule_is_unconditional_jump "$IPT4" filter FORWARD "$FWD_CHAIN"; then
            KS_ERROR_REASON="${FWD_CHAIN} is not unconditional rule #1 in IPv4 FORWARD"
            return 1
        fi
        if ! _last_rule_is_catchall_block "$IPT4" filter "$FWD_CHAIN"; then
            KS_ERROR_REASON="${FWD_CHAIN} missing unconditional catch-all REJECT/DROP"
            return 1
        fi
    fi

    # 5. IPv6 filter OUTPUT & FORWARD (fail closed when matching ip6tables* missing)
    if [[ -z "$IPT6" ]]; then
        KS_ERROR_REASON="matching ip6tables backend unavailable (cannot verify IPv6 kill-switch)"
        return 1
    fi
    if ! _first_rule_is_unconditional_jump "$IPT6" filter OUTPUT "$OUT6_CHAIN"; then
        KS_ERROR_REASON="${OUT6_CHAIN} is not unconditional rule #1 in IPv6 OUTPUT"
        return 1
    fi
    local out6_rules
    out6_rules="$("$IPT6" -w 5 -t filter -S "$OUT6_CHAIN" 2>/dev/null || true)"
    if ! _last_rule_is_catchall_block "$IPT6" filter "$OUT6_CHAIN"; then
        KS_ERROR_REASON="${OUT6_CHAIN} missing unconditional catch-all REJECT/DROP"
        return 1
    fi
    if ! _verify_imds_before_allows "$out6_rules" "fd00:ec2::254/128"; then
        KS_ERROR_REASON="${OUT6_CHAIN} missing fd00:ec2::254/128 IMDS REJECT ahead of allow rules"
        return 1
    fi
    for p in 53 853; do
        for proto in udp tcp; do
            if ! printf '%s\n' "$out6_rules" | grep -qE "^-A ${OUT6_CHAIN} .*-p ${proto} .*--dport ${p} .*-j (REJECT|DROP)"; then
                KS_ERROR_REASON="${OUT6_CHAIN} missing IPv6 ${proto}/${p} DNS/DoT REJECT"
                return 1
            fi
        done
    done
    if [[ "${DOCKER_MODE,,}" != "off" ]]; then
        if ! _first_rule_is_unconditional_jump "$IPT6" filter FORWARD "$FWD6_CHAIN"; then
            KS_ERROR_REASON="${FWD6_CHAIN} is not unconditional rule #1 in IPv6 FORWARD"
            return 1
        fi
        if ! _last_rule_is_catchall_block "$IPT6" filter "$FWD6_CHAIN"; then
            KS_ERROR_REASON="${FWD6_CHAIN} missing unconditional catch-all REJECT/DROP"
            return 1
        fi
    fi

    return 0
}

_collect_probe_urls() {
    local raw="${VPN_PROBE_URLS:-https://www.gstatic.com/generate_204 https://cp.cloudflare.com/generate_204}"
    local normalized="${raw//,/ }"
    local -a urls=()
    local u
    for u in $normalized; do
        # ADP-13 / V3-NEW-10: HTTPS-only probe URLs
        if [[ "$u" == https://* ]]; then
            urls+=("$u")
        fi
    done
    if (( ${#urls[@]} == 0 )); then
        urls=("https://www.gstatic.com/generate_204" "https://cp.cloudflare.com/generate_204")
    fi
    printf '%s\n' "${urls[@]}"
}

check_l7_https() {
    # W3.4 / ADP-13 / V3-NEW-24: Probe HTTPS generate_204 endpoints concurrently
    # (--connect-timeout 2 --max-time 4), strictly accept HTTP 204 ONLY, and track
    # temp dir/PIDs for clean SIGTERM termination.
    local -a urls=()
    local u
    while IFS= read -r u; do
        [[ -n "$u" ]] && urls+=("$u")
    done < <(_collect_probe_urls)

    ACTIVE_PROBE_DIR="$(mktemp -d "${RUN_VPN_DIR}/wdprobe.XXXXXX" 2>/dev/null || mktemp -d)"
    ACTIVE_PROBE_PIDS=()

    local idx=0
    for u in "${urls[@]}"; do
        (
            curl -4 --noproxy '*' -sS --max-redirs 0 --connect-timeout 2 --max-time 4 \
                -o /dev/null -w '%{http_code}' "$u" \
                > "${ACTIVE_PROBE_DIR}/${idx}" 2>/dev/null || true
        ) &
        ACTIVE_PROBE_PIDS+=($!)
        idx=$((idx + 1))
    done

    local i step code
    for ((step = 0; step < idx; step++)); do
        wait -n "${ACTIVE_PROBE_PIDS[@]}" 2>/dev/null || true
        for ((i = 0; i < idx; i++)); do
            code=""
            [[ -r "${ACTIVE_PROBE_DIR}/${i}" ]] && code="$(< "${ACTIVE_PROBE_DIR}/${i}")"
            if [[ "$code" == "204" ]]; then
                cleanup_active_probe
                return 0
            fi
        done
    done

    for ((i = 0; i < idx; i++)); do
        code=""
        [[ -r "${ACTIVE_PROBE_DIR}/${i}" ]] && code="$(< "${ACTIVE_PROBE_DIR}/${i}")"
        if [[ "$code" == "204" ]]; then
            cleanup_active_probe
            return 0
        fi
    done

    cleanup_active_probe
    return 1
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
    # Pass raw unescaped strings; adapters.sh handles escaping once (CTL-14/ADP-10).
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
            write_state "DIRECT" "direct" "0"
            FAIL_STREAK=0
            WAS_DEGRADED=0
            OUTAGE_ALERT_SENT=0
            return 0
            ;;
        proxy)
            local p_clash=0
            if init_is_singbox_running; then
                check_clash_api_ok && p_clash=1
                write_state "PROXY_ONLY" "proxy" "$p_clash"
            else
                write_state "DOWN_PROXY" "proxy" "0"
            fi
            return 0
            ;;
    esac

    # Active DEVINFRA_BS reaper (even before L7 probes)
    _resolve_ipt_bins || true
    reap_bootstrap_chain "${IPT4:-}"

    local ks_ok=1
    if [[ "$mode" == "strict" ]]; then
        if ! verify_strict_firewall; then
            ks_ok=0
            log "CRITICAL: Kill-switch verification failed: ${KS_ERROR_REASON}"
            write_state "KILLSWITCH_ERROR" "strict" "0"
            send_rate_limited_alert \
                "host-vpn: Kill-Switch Error" \
                "Firewall invariant failed (${KS_ERROR_REASON}); L7 probes paused. Inspect: sudo vpn-ctl diag" \
                "critical"
            # Attempt rate-limited kill-switch re-arm as root (never switches pinned server)
            local now_ts
            now_ts="$(date +%s)"
            if [[ "$(id -u)" -eq 0 && -x "$VPN_CTL_BIN" ]] && (( now_ts - LAST_REARM_TS >= 60 )); then
                LAST_REARM_TS="$now_ts"
                log "Attempting kill-switch re-arm via vpn-ctl init..."
                "$VPN_CTL_BIN" init >/dev/null 2>&1 || log "Kill-switch re-arm failed."
            fi
            return 0
        fi
    fi

    local sb_up=0 tun_up=0 l7_ok=0 clash_ok=0
    init_is_singbox_running && sb_up=1
    ip link show "$TUN_IFACE" >/dev/null 2>&1 && tun_up=1
    if [[ "$sb_up" -eq 1 ]]; then
        check_clash_api_ok && clash_ok=1
    fi

    # Block direct curl when ks_ok=0 (already returned above) or unrouted fallback tunnel!
    if [[ "$sb_up" -eq 1 && "$tun_up" -eq 1 && ( "$mode" != "strict" || "$ks_ok" -eq 1 ) ]]; then
        check_l7_https && l7_ok=1
    fi

    if [[ "$sb_up" -eq 1 && "$tun_up" -eq 1 && "$l7_ok" -eq 1 ]]; then
        write_state "UP" "$mode" "$clash_ok"
        if [[ "$WAS_DEGRADED" -eq 1 ]]; then
            log "VPN tunnel recovered (L7 HTTPS 204 verified)."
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
    log "Health check failed (streak=${FAIL_STREAK}, sb=${sb_up}, tun=${tun_up}, l7=${l7_ok}, ks=${ks_ok}, mode=${mode}, auto_failover=${AUTO_FAILOVER})"

    if [[ "$sb_up" -eq 0 || "$tun_up" -eq 0 ]]; then
        write_state "$([[ "$mode" == "strict" ]] && echo DOWN_STRICT || echo DOWN_FALLBACK)" "$mode" "$clash_ok"
    elif [[ "$FAIL_STREAK" -ge 2 || ! -f "${RUN_VPN_DIR}/state" ]]; then
        write_state "DEGRADED_NO_EGRESS" "$mode" "$clash_ok"
    else
        write_status_snapshot "$mode" "$(cat "${RUN_VPN_DIR}/state" 2>/dev/null || echo UNKNOWN)" "$clash_ok"
    fi

    # Optional opt-in auto-failover (ONLY when user explicitly enables VPN_AUTO_FAILOVER)
    if _is_truthy "$AUTO_FAILOVER"; then
        if [[ "$FAIL_STREAK" -eq 4 ]]; then
            local pinned
            pinned="$(read_pinned_node)"
            if [[ -n "$pinned" && "$pinned" != "auto-proxy" ]]; then
                log "Pinned node '${pinned}' unreachable for 60s; auto-failing over to auto-proxy (VPN_AUTO_FAILOVER=1)."
                if "$VPN_CTL_BIN" auto >/dev/null 2>&1; then
                    FAIL_STREAK=0
                    notify_desktop_user \
                        "host-vpn: Auto-Failover" \
                        "Pinned server '${pinned}' stopped responding; switched automatically to auto-proxy." \
                        "normal" 9000
                    return 0
                fi
            else
                log "Triggering auto-proxy retest..."
                if "$VPN_CTL_BIN" retest >/dev/null 2>&1; then
                    FAIL_STREAK=0
                    return 0
                fi
            fi
        elif [[ "$FAIL_STREAK" -eq 6 ]]; then
            log "Sustained outage (90s); refreshing subscription pool (VPN_AUTO_FAILOVER=1)..."
            if "$VPN_CTL_BIN" update >/dev/null 2>&1; then
                FAIL_STREAK=0
                return 0
            fi
        fi
    fi

    # On sustained failure (4+ checks = ~60s): keep kill-switch strictly CLOSED in strict mode and alert user (D3)
    if [[ "$FAIL_STREAK" -ge 4 ]]; then
        local pinned_hint=""
        pinned_hint="$(read_pinned_node)"
        if [[ "$mode" == "strict" ]]; then
            local bypass_hint="sudo vpn-ctl direct"
            if _is_truthy "${VPN_PKEXEC_BYPASS:-1}"; then
                bypass_hint="pkexec ${BYPASS_HELPER}  (or sudo vpn-ctl direct)"
            fi
            if [[ -n "$pinned_hint" && "$pinned_hint" != "auto-proxy" ]] && ! _is_truthy "$AUTO_FAILOVER"; then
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
