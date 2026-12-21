#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Native Linux Host VPN Control Plane & Host-Safe Kill-Switch (D1-D6)
#
# CRITICAL SAFETY INVARIANTS (Host Linux):
#   - NEVER runs `iptables -F OUTPUT` or `iptables -P OUTPUT DROP` (preserves host
#     UFW / firewalld / Docker / Tailscale / WireGuard rules).
#   - Manages strictly dedicated jump chains: DEVINFRA_OUT, DEVINFRA_OUT6,
#     DEVINFRA_BS, DEVINFRA_FWD, DEVINFRA_FWD6, DEVINFRA_MSS, DEVINFRA_DNS_NAT,
#     DEVINFRA_MASQ — committed atomically via `*-restore --noflush`.
#   - Blocks direct ISP DNS (:53/:853) and 169.254.169.254/32; redirects host :53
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
if ! load_host_vpn_env "${HOST_VPN_ENV_FILE:-/etc/devinfra-vpn/vpn.env}"; then
    echo "[vpn-ctl] ERROR: Refusing to run with invalid/insecure vpn.env." >&2
    exit 1
fi

RUN_VPN_DIR="${HOST_VPN_RUN_DIR:-/run/devinfra-vpn}"
STATE_DIR="${HOST_VPN_STATE_DIR:-/var/lib/devinfra-vpn}"
UPDATER_BIN="${VPN_UPDATER_BIN:-${HOST_VPN_LIB_DIR}/vpn-sub-updater.py}"
DIAG_BIN="${VPN_DIAG_BIN:-${HOST_VPN_LIB_DIR}/vpn-diag.sh}"

TUN_IFACE="${VPN_TUN_IFACE:-sing-tun}"
TUN_DNS="${VPN_TUN_DNS:-1.1.1.1}"
CLASH_PORT="${VPN_CLASH_PORT:-9090}"
STATUS_PORT="${VPN_STATUS_PORT:-9099}"
STATUS_BIND="${VPN_STATUS_BIND:-127.0.0.1}"
STATUS_HOST="$STATUS_BIND"
[[ "$STATUS_HOST" == *:* && "$STATUS_HOST" != \[*\] ]] && STATUS_HOST="[${STATUS_HOST}]"
MIXED_PORT="${VPN_MIXED_PORT:-2080}"
DNS_LISTEN_PORT="${VPN_DNS_LISTEN_PORT:-1053}"
CLASH_API_URL="${CLASH_API_URL:-http://127.0.0.1:${CLASH_PORT}}"
VPN_STATUS_URL="${VPN_STATUS_URL:-http://${STATUS_HOST}:${STATUS_PORT}}"

ALLOW_LAN="${VPN_ALLOW_LAN:-1}"
LAN_ALLOW_CIDRS="${VPN_LAN_ALLOW_CIDRS:-}"
DOCKER_MODE="${VPN_DOCKER_MODE:-auto}"
COEXIST_VPN="${VPN_COEXIST_VPN:-safe}"
AGENT_POLICY="${VPN_AGENT_POLICY:-open}"
ALLOW_HTTP_SUB="${VPN_ALLOW_HTTP_SUB:-0}"

OUT_CHAIN="DEVINFRA_OUT"; OUT6_CHAIN="DEVINFRA_OUT6"; BS_CHAIN="DEVINFRA_BS"
FWD_CHAIN="DEVINFRA_FWD"; FWD6_CHAIN="DEVINFRA_FWD6"; MSS_CHAIN="DEVINFRA_MSS"
DNS_NAT_CHAIN="DEVINFRA_DNS_NAT"; MASQ_CHAIN="DEVINFRA_MASQ"; FWMARK="0xff"
BS_LOCK_FILE="${RUN_VPN_DIR}/bootstrap.lock"
RP_FILTER_ORIG_FILE="${RUN_VPN_DIR}/orig_all_rp_filter"

IPT4=""; IPT6=""; IPT4_RESTORE=""; IPT6_RESTORE=""; _CTL_LOCK_HELD=0

_is_valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
_no_nl() { [[ "$1" != *$'\n'* && "$1" != *$'\r'* ]]; }

require_root() {
    [[ "${VPN_CTL_ALLOW_NONROOT_TEST:-0}" == "1" ]] && return 0
    (( EUID == 0 )) || { echo "[vpn-ctl] ERROR: Root privileges required. Run: sudo vpn-ctl $*" >&2; exit 1; }
}

_acquire_ctl_lock() {
    (( _CTL_LOCK_HELD == 1 )) && return 0
    command -v flock >/dev/null 2>&1 || return 0
    mkdir -p "$RUN_VPN_DIR"
    exec 9>"${RUN_VPN_DIR}/ctl.lock"
    flock -w 30 9 || { echo "[vpn-ctl] ERROR: Timed out waiting for ${RUN_VPN_DIR}/ctl.lock." >&2; exit 1; }
    _CTL_LOCK_HELD=1
}

_release_ctl_lock() { (( _CTL_LOCK_HELD == 1 )) || return 0; exec 9>&-; _CTL_LOCK_HELD=0; }

_read_clash_secret() {
    local sf="${RUN_VPN_DIR}/clash_secret" val
    [[ -r "$sf" ]] || return 1
    val="$(<"$sf")"; val="${val//[[:space:]]/}"
    [[ -n "$val" ]] || return 1
    printf '%s' "$val"
}

_clash_curl() {
    # Pass bearer token via stdin (-K -) so it never appears in /proc/<pid>/cmdline
    local max_time="$1" secret esc; shift
    secret="$(_read_clash_secret)" || return 1
    command -v curl >/dev/null 2>&1 || return 1
    esc="${secret//\\/\\\\}"; esc="${esc//\"/\\\"}"
    printf 'header = "Authorization: Bearer %s"\n' "$esc" | curl -fsS --max-time "$max_time" -K - "$@"
}

_find_restore_bin() {
    local bin="$1" rbin=""
    case "$bin" in
        *ip*tables-nft)    rbin="${bin/%-nft/-nft-restore}" ;;
        *ip*tables-legacy) rbin="${bin/%-legacy/-legacy-restore}" ;;
        *iptables)         rbin="${bin/%iptables/iptables-restore}" ;;
        *ip6tables)        rbin="${bin/%ip6tables/ip6tables-restore}" ;;
    esac
    [[ -n "$rbin" ]] && command -v "$rbin" >/dev/null 2>&1 && printf '%s' "$rbin" || true
}

_ipv6_enabled() {
    local f
    for f in /proc/sys/net/ipv6/conf/*/disable_ipv6; do
        [[ -r "$f" && "$(<"$f")" == "0" ]] && return 0
    done
    return 1
}

_fail_killswitch() {
    echo "[vpn-ctl] CRITICAL: $1" >&2
    write_file_atomic "${RUN_VPN_DIR}/state" "KILLSWITCH_ERROR"
    notify_desktop_user "host-vpn: Kill-Switch Error" "$2" "critical" 15000
    exit 1
}

detect_iptables_backend() {
    local candidates=() bin rbin probe="DEVINFRA_P_$$" ok base dir
    if [[ -n "${VPN_IPTABLES_BIN:-}" ]]; then candidates=("$VPN_IPTABLES_BIN")
    else candidates=(iptables-nft iptables-legacy iptables); fi
    IPT4=""; IPT6=""; IPT4_RESTORE=""; IPT6_RESTORE=""
    for bin in "${candidates[@]}"; do
        command -v "$bin" >/dev/null 2>&1 || continue
        rbin="$(_find_restore_bin "$bin")"; ok=0
        if [[ -n "$rbin" ]]; then
            # Atomic xt_mark probe with zero live-table mutation
            printf '*filter\n:%s - [0:0]\n-A %s -m mark --mark %s -j ACCEPT\nCOMMIT\n' "$probe" "$probe" "$FWMARK" \
                | "$rbin" --noflush --test >/dev/null 2>&1 && ok=1
        else
            # Mock binary fallback (no companion *-restore binary)
            "$bin" -N "$probe" 2>/dev/null || "$bin" -F "$probe" 2>/dev/null || true
            "$bin" -A "$probe" -m mark --mark "$FWMARK" -j ACCEPT 2>/dev/null && ok=1
            "$bin" -F "$probe" 2>/dev/null || true; "$bin" -X "$probe" 2>/dev/null || true
        fi
        if (( ok == 1 )); then
            IPT4="$bin"; IPT4_RESTORE="$rbin"
            if [[ -n "${VPN_IP6TABLES_BIN:-}" ]]; then IPT6="$VPN_IP6TABLES_BIN"
            else
                base="${bin##*/}"; dir=""; [[ "$bin" == */* ]] && dir="${bin%/*}/"
                IPT6="${dir}${base/iptables/ip6tables}"
            fi
            command -v "$IPT6" >/dev/null 2>&1 && IPT6_RESTORE="$(_find_restore_bin "$IPT6")" || IPT6=""
            return 0
        fi
    done
    return 1
}

ensure_backend_or_fail() {
    detect_iptables_backend || _fail_killswitch \
        "No working iptables backend with xt_mark support found." \
        "iptables/xt_mark backend unavailable; inspect 'sudo vpn-ctl diag'."
}

_ipt_commit() {
    # Atomic commit via *-restore --noflush, or line-by-line for mock bins without *-restore
    local bin="$1" rbin="$2" payload="$3" table="filter" line chain
    if [[ -n "$rbin" ]]; then
        printf '%s\n' "$payload" | "$rbin" --noflush
        return $?
    fi
    local -a args
    while IFS= read -r line; do
        [[ -z "$line" || "$line" == "COMMIT" || "$line" == \#* ]] && continue
        if [[ "$line" == \** ]]; then table="${line#\*}"
        elif [[ "$line" == :* ]]; then
            chain="${line#:}"; chain="${chain%% *}"
            "$bin" -t "$table" -N "$chain" 2>/dev/null || true
            "$bin" -t "$table" -F "$chain"
        else
            read -r -a args <<< "$line"
            "$bin" -t "$table" "${args[@]}"
        fi
    done <<< "$payload"
}

_flush_and_unlink() {
    local bin="$1" table="$2" parent="$3" target="$4" i
    for ((i = 0; i < 20; i++)); do
        "$bin" -t "$table" -D "$parent" -j "$target" 2>/dev/null || break
    done
    "$bin" -t "$table" -F "$target" 2>/dev/null || true
}

_ensure_jump_pos1() {
    # Insert at pos 1 before removing stale duplicates so protection never drops
    local bin="$1" table="$2" parent="$3" target="$4" first num idx
    first="$("$bin" -t "$table" -S "$parent" 1 2>/dev/null || true)"
    [[ "$first" == "-A ${parent} -j ${target}" ]] || "$bin" -t "$table" -I "$parent" 1 -j "$target"
    local -a dups=()
    while read -r num _rest; do
        [[ "$num" =~ ^[0-9]+$ ]] && (( num > 1 )) && dups+=("$num")
    done < <("$bin" -t "$table" -L "$parent" --line-numbers -n 2>/dev/null | grep -E "^[0-9]+[[:space:]]+${target}([[:space:]]|$)" || true)
    for ((idx = ${#dups[@]} - 1; idx >= 0; idx--)); do
        "$bin" -t "$table" -D "$parent" "${dups[idx]}" 2>/dev/null || true
    done
}

_fwmark_rule() {
    command -v ip >/dev/null 2>&1 || return 0
    local op="$1" fam
    for fam in "" "-6"; do
        ip $fam rule del fwmark "$FWMARK" lookup main 2>/dev/null || true
        [[ "$op" == "add" ]] && ip $fam rule add fwmark "$FWMARK" lookup main pref 100 2>/dev/null || true
    done
}
ensure_fwmark_routing() { _fwmark_rule add; }
clear_fwmark_routing()  { _fwmark_rule del; }

_restore_rp_filter() {
    [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" && -r "$RP_FILTER_ORIG_FILE" ]] || return 0
    command -v sysctl >/dev/null 2>&1 || return 0
    local orig; orig="$(read_state_file "$RP_FILTER_ORIG_FILE" "")"
    [[ "$orig" =~ ^[0-2]$ ]] && sysctl -w "net.ipv4.conf.all.rp_filter=${orig}" >/dev/null 2>&1 || true
    rm -f "$RP_FILTER_ORIG_FILE"
}

clear_killswitch_rules() {
    # Always clean up fwmark routing, DNS, and rp_filter even if iptables is broken
    clear_fwmark_routing; dns_revert_tun "$TUN_IFACE"; _restore_rp_filter
    ensure_backend_or_fail
    _flush_and_unlink "$IPT4" filter OUTPUT "$OUT_CHAIN"
    "$IPT4" -t filter -F "$BS_CHAIN" 2>/dev/null || true
    rm -f "$BS_LOCK_FILE"
    _flush_and_unlink "$IPT4" filter FORWARD "$FWD_CHAIN"
    _flush_and_unlink "$IPT4" mangle FORWARD "$MSS_CHAIN"
    _flush_and_unlink "$IPT4" nat OUTPUT "$DNS_NAT_CHAIN"
    _flush_and_unlink "$IPT4" nat POSTROUTING "$MASQ_CHAIN"
    if [[ -n "$IPT6" ]]; then
        _flush_and_unlink "$IPT6" filter OUTPUT "$OUT6_CHAIN"
        _flush_and_unlink "$IPT6" filter FORWARD "$FWD6_CHAIN"
        _flush_and_unlink "$IPT6" mangle FORWARD "$MSS_CHAIN"
    fi
}

_is_bootstrap_active() {
    [[ -r "$BS_LOCK_FILE" ]] || return 1
    local pid="" ts="" now=""
    read -r pid ts < "$BS_LOCK_FILE" || return 1
    [[ "$pid" =~ ^[0-9]+$ && "$ts" =~ ^[0-9]+$ ]] || { rm -f "$BS_LOCK_FILE"; return 1; }
    printf -v now '%(%s)T' -1
    if (( now - ts >= 120 )) || ! kill -0 "$pid" 2>/dev/null; then
        rm -f "$BS_LOCK_FILE"; return 1
    fi
}

# ST-G8: normalize host-address CIDR (e.g. 172.17.0.1/16) to canonical network CIDR
_normalize_ipv4_cidr() {
    local cidr="$1"
    if [[ "$cidr" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)/([0-9]+)$ ]]; then
        local a="${BASH_REMATCH[1]}" b="${BASH_REMATCH[2]}" c="${BASH_REMATCH[3]}" d="${BASH_REMATCH[4]}" p="${BASH_REMATCH[5]}"
        if (( a <= 255 && b <= 255 && c <= 255 && d <= 255 && p <= 32 )); then
            local ip_i=$(( (a << 24) | (b << 16) | (c << 8) | d )) m=0
            (( p > 0 )) && m=$(( (0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF ))
            local net=$(( ip_i & m ))
            printf '%d.%d.%d.%d/%d\n' $(( (net >> 24) & 255 )) $(( (net >> 16) & 255 )) $(( (net >> 8) & 255 )) $(( net & 255 )) "$p"
            return 0
        fi
    fi
    printf '%s\n' "$cidr"
}

_collect_bridges() {
    BRIDGE_IFACES=(); BRIDGE_CIDRS=()
    [[ "${DOCKER_MODE,,}" != "off" ]] || return 0
    local iface cidr net; local -A seen_i=() seen_c=()
    while read -r iface cidr; do
        [[ -n "$iface" && -n "$cidr" ]] || continue
        [[ -n "${seen_i[$iface]+x}" ]] || { seen_i[$iface]=1; BRIDGE_IFACES+=("$iface"); }
        net="$(_normalize_ipv4_cidr "$cidr")"
        [[ -n "${seen_c[$net]+x}" ]] || { seen_c[$net]=1; BRIDGE_CIDRS+=("$net"); }
    done < <(detect_docker_bridges)
    if (( ${#BRIDGE_IFACES[@]} == 0 )) && [[ "${DOCKER_MODE,,}" == "tunnel" ]]; then
        BRIDGE_IFACES=("docker+" "br-+" "podman+" "cni+" "virbr+")
        BRIDGE_CIDRS=("172.16.0.0/12" "10.88.0.0/16" "192.168.122.0/24")
    fi
}

_apply_bridge_rp_filter() {
    (( ${#BRIDGE_IFACES[@]} > 0 )) && [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" ]] && command -v sysctl >/dev/null 2>&1 || return 0
    # ST-G7: Linux effective rp_filter is max(all, iface); lower all=1 -> 2 only if strict
    local all_rp iface
    all_rp="$(sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null || echo "")"
    if [[ "$all_rp" == "1" ]]; then
        [[ -f "$RP_FILTER_ORIG_FILE" ]] || write_file_atomic "$RP_FILTER_ORIG_FILE" "$all_rp"
        sysctl -w net.ipv4.conf.all.rp_filter=2 >/dev/null 2>&1 || true
    fi
    sysctl -w "net.ipv4.conf.${TUN_IFACE}.rp_filter=2" >/dev/null 2>&1 || true
    for iface in "${BRIDGE_IFACES[@]}"; do
        [[ "$iface" =~ ^[a-zA-Z0-9_.-]+$ ]] && sysctl -w "net.ipv4.conf.${iface}.rp_filter=2" >/dev/null 2>&1 || true
    done
}

_emit_lan_rules() {
    local fam="$1" chain="$2" cidr
    # Always block cloud metadata SSRF before any RFC1918/link-local allow rule
    [[ "$fam" == "4" ]] && printf -- '-A %s -d 169.254.169.254/32 -j REJECT --reject-with icmp-admin-prohibited\n' "$chain"
    [[ "$ALLOW_LAN" == "1" ]] || return 0
    if [[ -n "$LAN_ALLOW_CIDRS" ]]; then
        local valid_any=0
        for cidr in ${LAN_ALLOW_CIDRS//,/ }; do
            if [[ ! "$cidr" =~ ^[0-9a-fA-F.:/]+$ ]]; then
                [[ "$fam" == "4" ]] && echo "[vpn-ctl] WARNING: Ignoring invalid VPN_LAN_ALLOW_CIDRS entry '${cidr}'." >&2
                continue
            fi
            valid_any=1
            [[ ( "$fam" == "4" && "$cidr" == *.* ) || ( "$fam" == "6" && "$cidr" == *:* ) ]] && printf -- '-A %s -d %s -j ACCEPT\n' "$chain" "$cidr"
        done
        if [[ "$fam" == "4" ]] && (( valid_any == 0 )); then
            echo "[vpn-ctl] WARNING: VPN_LAN_ALLOW_CIDRS contains no valid CIDRs; emitting no LAN allow rules." >&2
        fi
        return 0
    elif [[ "$fam" == "4" ]]; then
        # Default preserves RFC1918 (incl. Hyper-V VM SCP 172.21.188.19) + link-local
        for cidr in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16; do printf -- '-A %s -d %s -j ACCEPT\n' "$chain" "$cidr"; done
    else
        for cidr in fe80::/10 fc00::/7; do printf -- '-A %s -d %s -j ACCEPT\n' "$chain" "$cidr"; done
    fi
}

_emit_fwd_chain() {
    local chain="$1" rej="$2" iface dst
    (( ${#BRIDGE_IFACES[@]} > 0 )) || return 0
    printf ':%s - [0:0]\n' "$chain"
    for iface in "${BRIDGE_IFACES[@]}"; do
        printf -- '-A %s -i %s -o %s -j ACCEPT\n' "$chain" "$iface" "$TUN_IFACE"
        printf -- '-A %s -i %s -o %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n' "$chain" "$TUN_IFACE" "$iface"
        # Return bridge-to-bridge traffic to Docker's own isolation rules; reject all other non-TUN egress
        for dst in "${BRIDGE_IFACES[@]}"; do
            printf -- '-A %s -i %s -o %s -j RETURN\n' "$chain" "$iface" "$dst"
        done
        printf -- '-A %s -i %s -j REJECT --reject-with %s\n' "$chain" "$iface" "$rej"
    done
}

_sync_bridge_jumps_and_mss() {
    local bin="$1" rbin="$2" fwd_ch="$3" has_masq="$4"
    if (( ${#BRIDGE_IFACES[@]} > 0 )); then
        _ensure_jump_pos1 "$bin" filter FORWARD "$fwd_ch"
        (( has_masq == 1 )) && _ensure_jump_pos1 "$bin" nat POSTROUTING "$MASQ_CHAIN"
        local mss=$'*mangle\n:'"${MSS_CHAIN}"$' - [0:0]\n-A '"${MSS_CHAIN} -o ${TUN_IFACE} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"$'\nCOMMIT'
        _ipt_commit "$bin" "$rbin" "$mss" 2>/dev/null && _ensure_jump_pos1 "$bin" mangle FORWARD "$MSS_CHAIN" || true
    else
        _flush_and_unlink "$bin" filter FORWARD "$fwd_ch"
        (( has_masq == 1 )) && _flush_and_unlink "$bin" nat POSTROUTING "$MASQ_CHAIN"
        _flush_and_unlink "$bin" mangle FORWARD "$MSS_CHAIN"
    fi
}

apply_strict_rules() {
    ensure_backend_or_fail
    [[ -z "$IPT6" ]] && _ipv6_enabled && _fail_killswitch \
        "ip6tables backend unavailable while IPv6 is enabled; failing closed." \
        "ip6tables unavailable while IPv6 is enabled; inspect 'sudo vpn-ctl diag'."
    ensure_fwmark_routing

    local ts_on=0 bs_on=0 net_cidr bs_hdr="" masq_blk="" ts4="" ts6="" lan4 lan6 fwd4 fwd6 t nd6=""
    [[ "${COEXIST_VPN,,}" == "safe" ]] && detect_foreign_vpns | grep -q '^tailscale' && ts_on=1
    (( ts_on == 1 )) && { ts4="-A ${OUT_CHAIN} -d 100.64.0.0/10 -j ACCEPT"$'\n'; ts6="-A ${OUT6_CHAIN} -d fd7a:115c:a1e0::/48 -j ACCEPT"$'\n'; }
    _collect_bridges
    _is_bootstrap_active && bs_on=1
    if (( bs_on == 1 )); then "$IPT4" -t filter -N "$BS_CHAIN" 2>/dev/null || true; else bs_hdr=":${BS_CHAIN} - [0:0]"$'\n'; fi

    lan4="$(_emit_lan_rules 4 "$OUT_CHAIN")"; [[ -n "$lan4" ]] && lan4+=$'\n'
    fwd4="$(_emit_fwd_chain "$FWD_CHAIN" icmp-admin-prohibited)"; [[ -n "$fwd4" ]] && fwd4+=$'\n'
    if (( ${#BRIDGE_CIDRS[@]} > 0 )); then
        masq_blk=":${MASQ_CHAIN} - [0:0]"$'\n'
        for net_cidr in "${BRIDGE_CIDRS[@]}"; do masq_blk+="-A ${MASQ_CHAIN} -s ${net_cidr} -o ${TUN_IFACE} -j MASQUERADE"$'\n'; done
    fi

    # Atomic IPv4 filter + nat commit (ST-G3: DEVINFRA_BS precedes :53/:853 REJECT)
    local v4_rules="*filter
${bs_hdr}:${OUT_CHAIN} - [0:0]
-A ${OUT_CHAIN} -o ${TUN_IFACE} -j ACCEPT
-A ${OUT_CHAIN} -m mark --mark ${FWMARK} -j ACCEPT
-A ${OUT_CHAIN} -o lo -j ACCEPT
-A ${OUT_CHAIN} -p udp --sport 68 --dport 67 -d 255.255.255.255 -j ACCEPT
-A ${OUT_CHAIN} -j ${BS_CHAIN}
-A ${OUT_CHAIN} -p udp --dport 53 -j REJECT --reject-with icmp-admin-prohibited
-A ${OUT_CHAIN} -p tcp --dport 53 -j REJECT --reject-with icmp-admin-prohibited
-A ${OUT_CHAIN} -p tcp --dport 853 -j REJECT --reject-with icmp-admin-prohibited
-A ${OUT_CHAIN} -p udp --dport 853 -j REJECT --reject-with icmp-admin-prohibited
${lan4}${ts4}-A ${OUT_CHAIN} -j REJECT --reject-with icmp-admin-prohibited
${fwd4}COMMIT
*nat
:${DNS_NAT_CHAIN} - [0:0]
-A ${DNS_NAT_CHAIN} -m mark --mark ${FWMARK} -j RETURN
-A ${DNS_NAT_CHAIN} -o ${TUN_IFACE} -j RETURN
-A ${DNS_NAT_CHAIN} -d 127.0.0.1 -j RETURN
-A ${DNS_NAT_CHAIN} -p udp --dport 53 -j REDIRECT --to-ports ${DNS_LISTEN_PORT}
-A ${DNS_NAT_CHAIN} -p tcp --dport 53 -j REDIRECT --to-ports ${DNS_LISTEN_PORT}
${masq_blk}COMMIT"

    _ipt_commit "$IPT4" "$IPT4_RESTORE" "$v4_rules"
    _ensure_jump_pos1 "$IPT4" filter OUTPUT "$OUT_CHAIN"
    _ensure_jump_pos1 "$IPT4" nat OUTPUT "$DNS_NAT_CHAIN"
    _sync_bridge_jumps_and_mss "$IPT4" "$IPT4_RESTORE" "$FWD_CHAIN" 1
    _apply_bridge_rp_filter

    # Atomic IPv6 filter commit (zero IPv6 leak mirror + Docker IPv6 fail-closed)
    if [[ -n "$IPT6" ]]; then
        for t in 133 134 135 136; do
            nd6+="-A ${OUT6_CHAIN} -p ipv6-icmp --icmpv6-type ${t} -d ff02::/16 -j ACCEPT"$'\n'
            nd6+="-A ${OUT6_CHAIN} -p ipv6-icmp --icmpv6-type ${t} -d fe80::/10 -j ACCEPT"$'\n'
        done
        lan6="$(_emit_lan_rules 6 "$OUT6_CHAIN")"; [[ -n "$lan6" ]] && lan6+=$'\n'
        fwd6="$(_emit_fwd_chain "$FWD6_CHAIN" icmp6-adm-prohibited)"; [[ -n "$fwd6" ]] && fwd6+=$'\n'
        local v6_rules="*filter
:${OUT6_CHAIN} - [0:0]
-A ${OUT6_CHAIN} -o ${TUN_IFACE} -j ACCEPT
-A ${OUT6_CHAIN} -m mark --mark ${FWMARK} -j ACCEPT
-A ${OUT6_CHAIN} -o lo -j ACCEPT
${nd6}-A ${OUT6_CHAIN} -p udp --sport 546 --dport 547 -d ff02::/16 -j ACCEPT
-A ${OUT6_CHAIN} -p udp --sport 546 --dport 547 -d fe80::/10 -j ACCEPT
-A ${OUT6_CHAIN} -p udp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited
-A ${OUT6_CHAIN} -p tcp --dport 53 -j REJECT --reject-with icmp6-adm-prohibited
-A ${OUT6_CHAIN} -p tcp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited
-A ${OUT6_CHAIN} -p udp --dport 853 -j REJECT --reject-with icmp6-adm-prohibited
${lan6}${ts6}-A ${OUT6_CHAIN} -j REJECT --reject-with icmp6-adm-prohibited
${fwd6}COMMIT"
        _ipt_commit "$IPT6" "$IPT6_RESTORE" "$v6_rules"
        _ensure_jump_pos1 "$IPT6" filter OUTPUT "$OUT6_CHAIN"
        _sync_bridge_jumps_and_mss "$IPT6" "$IPT6_RESTORE" "$FWD6_CHAIN" 0
    fi

    if is_tun_present "$TUN_IFACE" || [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]]; then
        dns_activate_tun "$TUN_IFACE" "$TUN_DNS"
    fi
}

close_clash_connections() { _clash_curl 1 -X DELETE "${CLASH_API_URL}/connections" >/dev/null 2>&1 || true; }
clear_singbox_cache() { rm -f "${STATE_DIR}/cache.db" "${STATE_DIR}/cache.db-wal" "${STATE_DIR}/cache.db-shm" 2>/dev/null || true; }

wait_for_clash_api() {
    local max_attempts="${1:-35}" i
    for ((i = 0; i < max_attempts; i++)); do
        _clash_curl 1 "${CLASH_API_URL}/proxies" >/dev/null 2>&1 && return 0
        sleep 0.15
    done
    return 1
}

_restart_singbox_clean_cache() {
    # Never unlink cache.db while old sing-box still holds it open
    init_stop_singbox || true; clear_singbox_cache; init_start_singbox
}

_probe_selected_egress() {
    if [[ "$(read_state_file "${RUN_VPN_DIR}/mode" "strict")" == "proxy" ]]; then
        local url code
        for url in "https://www.gstatic.com/generate_204" "https://cp.cloudflare.com/generate_204"; do
            code="$(curl -4 -sS --max-time 4 -x "http://127.0.0.1:${MIXED_PORT}" -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || echo 000)"
            [[ "$code" == "204" || "$code" == "200" ]] && return 0
        done
        return 1
    fi
    [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]] || is_tun_present "$TUN_IFACE" || return 1
    probe_l7_204 4
}

write_status_env() {
    # ST-G4: export strictly non-secret validated runtime settings for unprivileged vpnstatus dashboard
    _is_valid_port "$STATUS_PORT" && _is_valid_port "$CLASH_PORT" && _is_valid_port "$MIXED_PORT" \
        || { echo "[vpn-ctl] ERROR: Invalid port value in status.env generation." >&2; return 1; }
    _no_nl "$TUN_IFACE" && _no_nl "$AGENT_POLICY" && _no_nl "$HOST_VPN_SINGBOX_UNIT" \
        || { echo "[vpn-ctl] ERROR: Newline rejected in status.env value." >&2; return 1; }
    write_file_atomic "${RUN_VPN_DIR}/status.env" "VPN_STATUS_PORT=${STATUS_PORT}
VPN_CLASH_PORT=${CLASH_PORT}
VPN_MIXED_PORT=${MIXED_PORT}
VPN_TUN_IFACE=${TUN_IFACE}
VPN_AGENT_POLICY=${AGENT_POLICY}
HOST_VPN_SINGBOX_UNIT=${HOST_VPN_SINGBOX_UNIT}" 0644
}

sync_active_config_runtime() {
    [[ -r "${STATE_DIR}/config.active.json" ]] && command -v python3 >/dev/null 2>&1 || return 0
    python3 "$UPDATER_BIN" --sync-runtime || {
        echo "[vpn-ctl] WARNING: --sync-runtime failed; inspect ${STATE_DIR}/config.active.json." >&2
        return 1
    }
}

_select_node_tx() {
    # Single Python call: resolve numeric index (reading clash_secret internally) + atomically update config.active.json
    python3 - "$CLASH_API_URL" "${RUN_VPN_DIR}/clash_secret" "${STATE_DIR}/config.active.json" "$1" <<'PYEOF'
import json, os, sys, tempfile, urllib.request
api_url, secret_path, cfg_path, target = sys.argv[1:5]
if not os.path.isfile(cfg_path):
    sys.exit(f"[vpn-ctl] ERROR: Active config missing: {cfg_path}")
with open(cfg_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)
sel_ob = next((ob for ob in (cfg.get("outbounds") or []) if isinstance(ob, dict) and ob.get("tag") == "proxy-select"), None)
if sel_ob is None:
    sys.stderr.write("proxy-select outbound not found\n"); sys.exit(3)
if target.isdigit():
    options = []
    try:
        secret = "".join(open(secret_path, encoding="utf-8").read().split()) if os.path.isfile(secret_path) else ""
        if secret:
            req = urllib.request.Request(f"{api_url}/proxies", headers={"Authorization": f"Bearer {secret}"})
            with urllib.request.urlopen(req, timeout=2) as resp:
                proxies = json.loads(resp.read().decode("utf-8", errors="ignore")).get("proxies", {})
            options = [n for n in (proxies.get("proxy-select", {}).get("all") or []) if n != "direct"]
    except Exception:
        pass
    options = options or [n for n in (sel_ob.get("outbounds") or []) if n != "direct"]
    if not (1 <= int(target) <= len(options)):
        sys.exit(f"[vpn-ctl] ERROR: Invalid node index '{target}'. Run 'sudo vpn-ctl list'.")
    target = options[int(target) - 1]
if target.lower() == "direct":
    sys.exit(4)
if target not in (sel_ob.get("outbounds") or []):
    sys.stderr.write(f"Node '{target}' not found in proxy-select outbounds\n"); sys.exit(2)
sel_ob["default"] = target
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(cfg_path)), prefix=".config.sel.")
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False); f.write("\n")
    os.replace(tmp, cfg_path)
except Exception:
    try: os.unlink(tmp)
    except OSError: pass
    raise
print(target)
PYEOF
}

_reject_direct_msg() {
    echo "[vpn-ctl] ERROR: 'direct' is blocked inside proxy-select to prevent silent kill-switch bypass." >&2
    echo "[vpn-ctl] Use 'sudo vpn-ctl direct' explicitly if you want direct ISP egress." >&2
    exit 1
}

cmd_init() {
    require_root "init"; _acquire_ctl_lock
    mkdir -p "$RUN_VPN_DIR" "$STATE_DIR"
    local mode cur_state
    mode="$(read_state_file "${RUN_VPN_DIR}/mode" "${VPN_FAIL_MODE:-strict}")"
    cur_state="$(read_state_file "${RUN_VPN_DIR}/state" "")"
    [[ "$mode" =~ ^(strict|fallback|proxy|direct)$ ]] || { echo "[vpn-ctl] Unknown mode '${mode}'; defaulted to STRICT"; mode="strict"; }
    write_file_atomic "${RUN_VPN_DIR}/mode" "$mode"
    case "$mode" in
        strict)
            apply_strict_rules
            if [[ "$cur_state" == "UP" ]] && init_is_singbox_running && is_tun_present "$TUN_IFACE"; then
                write_file_atomic "${RUN_VPN_DIR}/state" "UP"
            else write_file_atomic "${RUN_VPN_DIR}/state" "STARTING"; fi
            echo "[vpn-ctl] Host kill-switch initialized in STRICT mode (backend: ${IPT4})" ;;
        fallback)
            clear_killswitch_rules; ensure_fwmark_routing
            write_file_atomic "${RUN_VPN_DIR}/state" "FALLBACK"
            echo "[vpn-ctl] Initialized in FALLBACK mode" ;;
        proxy)
            clear_killswitch_rules; write_file_atomic "${RUN_VPN_DIR}/state" "PROXY_ONLY"
            echo "[vpn-ctl] Initialized in PROXY mode (127.0.0.1:${MIXED_PORT}, no TUN)" ;;
        direct)
            clear_killswitch_rules; write_file_atomic "${RUN_VPN_DIR}/state" "DIRECT"
            echo "[vpn-ctl] Initialized in DIRECT mode (VPN bypassed)" ;;
    esac
    write_status_env; sync_active_config_runtime || true; _release_ctl_lock
}

cmd_sync_config() {
    require_root "sync-config"; _acquire_ctl_lock
    mkdir -p "$RUN_VPN_DIR" "$STATE_DIR"
    write_status_env; sync_active_config_runtime; _release_ctl_lock
}

cmd_post_start() {
    # ST-G15: Wait up to 3s for sing-tun after sing-box forks; abort early if sing-box exited.
    require_root "post-start"
    local mode i tun_up=0
    mode="$(read_state_file "${RUN_VPN_DIR}/mode" "${VPN_FAIL_MODE:-strict}")"
    [[ "$mode" == "strict" || "$mode" == "fallback" ]] || return 0
    for ((i = 0; i < 15; i++)); do
        if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]] || is_tun_present "$TUN_IFACE"; then tun_up=1; break; fi
        [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" ]] && ! init_is_singbox_running && return 0
        sleep 0.2
    done
    if (( tun_up == 1 )); then
        [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" ]] && command -v sysctl >/dev/null 2>&1 \
            && sysctl -w "net.ipv4.conf.${TUN_IFACE}.rp_filter=2" >/dev/null 2>&1 || true
        dns_activate_tun "$TUN_IFACE" "$TUN_DNS"
    fi
}

cmd_teardown() {
    require_root "teardown"; _acquire_ctl_lock; clear_killswitch_rules; _release_ctl_lock
    echo "[vpn-ctl] Dedicated host-vpn firewall chains & DNS rules removed cleanly."
}

cmd_strict() {
    require_root "strict"; _acquire_ctl_lock
    write_file_atomic "${RUN_VPN_DIR}/mode" "strict"; apply_strict_rules
    write_file_atomic "${RUN_VPN_DIR}/state" "STARTING"; _release_ctl_lock
    init_restart_singbox || true
    if is_tun_present "$TUN_IFACE" || [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]]; then dns_activate_tun "$TUN_IFACE" "$TUN_DNS"; fi
    notify_desktop_user "host-vpn: STRICT Mode Active" "Kill-switch armed; all host traffic routed via VPN." "normal" 6000
    echo "[vpn-ctl] Switched to STRICT mode (kill-switch armed)."
}

cmd_fallback() {
    require_root "fallback"; _acquire_ctl_lock
    write_file_atomic "${RUN_VPN_DIR}/mode" "fallback"; clear_killswitch_rules; ensure_fwmark_routing
    write_file_atomic "${RUN_VPN_DIR}/state" "FALLBACK"; _release_ctl_lock
    init_restart_singbox || true
    notify_desktop_user "host-vpn: FALLBACK Mode" "Kill-switch disabled; direct ISP fallback allowed if VPN drops." "normal" 8000
    echo "[vpn-ctl] Switched to FALLBACK mode."
}

cmd_proxy() {
    require_root "proxy"; _acquire_ctl_lock
    write_file_atomic "${RUN_VPN_DIR}/mode" "proxy"; clear_killswitch_rules; _release_ctl_lock
    python3 "$UPDATER_BIN" --once || true
    init_restart_singbox || true
    _acquire_ctl_lock; write_file_atomic "${RUN_VPN_DIR}/state" "PROXY_ONLY"; _release_ctl_lock
    notify_desktop_user "host-vpn: PROXY-ONLY Mode" "TUN disabled; local proxy listening on 127.0.0.1:${MIXED_PORT}." "normal" 8000
    echo "[vpn-ctl] Switched to PROXY mode (127.0.0.1:${MIXED_PORT})."
}

cmd_direct() {
    require_root "direct"; _acquire_ctl_lock; write_file_atomic "${RUN_VPN_DIR}/mode" "direct"; _release_ctl_lock
    init_stop_singbox || true
    _acquire_ctl_lock; clear_killswitch_rules; write_file_atomic "${RUN_VPN_DIR}/state" "DIRECT"; _release_ctl_lock
    notify_desktop_user "host-vpn: DIRECT ISP Egress Active" "VPN is bypassed and kill-switch is OFF. Re-enable with: sudo vpn-ctl strict" "critical" 12000
    echo "[vpn-ctl] Switched to DIRECT mode (VPN stopped, kill-switch removed, direct ISP internet active)."
}

cmd_start() {
    require_root "start"
    _acquire_ctl_lock
    [[ "$(read_state_file "${RUN_VPN_DIR}/mode" "strict")" == "direct" ]] && write_file_atomic "${RUN_VPN_DIR}/mode" "strict"
    # ST-G6: always arm kill-switch & write status.env before starting services (cmd_init releases ctl.lock)
    cmd_init
    init_start_stack || init_start_singbox
    echo "[vpn-ctl] Host VPN stack started."
}

cmd_stop() {
    require_root "stop"
    # Persist direct mode BEFORE clearing kill-switch so NM roaming hook cannot re-arm
    _acquire_ctl_lock; write_file_atomic "${RUN_VPN_DIR}/mode" "direct"; _release_ctl_lock
    init_stop_stack || init_stop_singbox || true
    _acquire_ctl_lock; clear_killswitch_rules; write_file_atomic "${RUN_VPN_DIR}/state" "DIRECT"; _release_ctl_lock
    notify_desktop_user "host-vpn: VPN Stopped (Direct ISP)" "Host VPN stack stopped intentionally. Direct ISP internet is active." "normal" 10000
    echo "[vpn-ctl] Host VPN stack stopped cleanly; direct ISP internet restored."
}

cmd_restart() {
    require_root "restart"
    local soft=0; [[ "${1:-}" == "--soft" ]] && soft=1
    _acquire_ctl_lock; write_status_env; sync_active_config_runtime || true
    [[ "$(read_state_file "${RUN_VPN_DIR}/mode" "strict")" == "strict" ]] && apply_strict_rules
    _release_ctl_lock
    close_clash_connections
    if (( soft == 1 )); then
        init_restart_singbox
    else
        _restart_singbox_clean_cache
        # ST-G14: restart dashboard & watchdog under systemd so upgrades reload updated code cleanly
        if [[ "${VPN_ADAPTER_DRY_RUN:-0}" != "1" && "$(detect_init_backend)" == "systemd" ]]; then
            systemctl restart devinfra-vpn-status.service devinfra-vpn-watchdog.service 2>/dev/null || true
        fi
    fi
    echo "[vpn-ctl] Restarted sing-box & host-vpn helpers cleanly."
}

cmd_update() { require_root "update"; python3 "$UPDATER_BIN" --once; }

cmd_list() {
    local sf="${RUN_VPN_DIR}/clash_secret"
    [[ -r "$sf" ]] || { echo "[vpn-ctl] ERROR: Clash API secret not readable (${sf}). Try: sudo vpn-ctl list" >&2; exit 1; }
    python3 - "$CLASH_API_URL" "$sf" <<'PYEOF'
import json, sys, urllib.error, urllib.request
api_url, secret_path = sys.argv[1], sys.argv[2]
secret = "".join(open(secret_path, encoding="utf-8").read().split())
req = urllib.request.Request(f"{api_url}/proxies", headers={"Authorization": f"Bearer {secret}"})
try:
    with urllib.request.urlopen(req, timeout=3) as resp:
        proxies = json.loads(resp.read().decode("utf-8", errors="ignore")).get("proxies", {})
except (urllib.error.URLError, OSError, TimeoutError) as exc:
    sys.stderr.write(f"[vpn-ctl] ERROR: Clash API unreachable at {api_url} ({exc}). Check: sudo journalctl -u devinfra-sing-box -n 20 --no-pager\n")
    sys.exit(1)
sel = proxies.get("proxy-select", {}); now = sel.get("now", ""); auto_now = (proxies.get("auto-proxy") or {}).get("now", "")
print(f"Active selector: {now}" + (f" -> {auto_now}" if now == "auto-proxy" and auto_now else ""))
for idx, name in enumerate([n for n in (sel.get("all") or []) if n != "direct"], 1):
    hist = (proxies.get(name) or {}).get("history") or []
    d = hist[-1].get("delay") if hist else None
    print(f" {'*' if name == now else ' '} {idx:2d}. {name} ({f'{int(d)} ms' if isinstance(d, (int, float)) and d > 0 else 'n/a'})")
PYEOF
}

cmd_select() {
    require_root "select"
    local arg="${1:-}" prev_node target rc=0 restored
    [[ -n "$arg" ]] || { cmd_list; return 0; }
    [[ "${arg,,}" == "direct" ]] && _reject_direct_msg
    _acquire_ctl_lock
    prev_node="$(read_state_file "${RUN_VPN_DIR}/selected_node" "auto-proxy")"
    target="$(_select_node_tx "$arg")" || rc=$?
    if (( rc == 4 )); then _release_ctl_lock; _reject_direct_msg
    elif (( rc != 0 )); then _release_ctl_lock; exit "$rc"; fi
    write_file_atomic "${RUN_VPN_DIR}/selected_node" "$target"
    _release_ctl_lock
    close_clash_connections; _restart_singbox_clean_cache
    if [[ "${VPN_CTL_SKIP_VERIFY:-0}" != "1" ]]; then
        wait_for_clash_api 35 || true
        if ! _probe_selected_egress; then
            echo "[vpn-ctl] WARNING: Node '${target}' failed live L7 HTTPS check; rolling back to '${prev_node}'..." >&2
            restored="$prev_node"
            _acquire_ctl_lock
            if ! _select_node_tx "$prev_node" >/dev/null 2>&1; then
                restored="auto-proxy"; _select_node_tx "auto-proxy" >/dev/null 2>&1 || true
            fi
            write_file_atomic "${RUN_VPN_DIR}/selected_node" "$restored"; _release_ctl_lock
            close_clash_connections; _restart_singbox_clean_cache || true
            notify_desktop_user "host-vpn: Node Rolled Back" "Selected node '${target}' failed live check; restored '${restored}'." "normal" 8000
            exit 1
        fi
        (curl -fsS --max-time 2 "${VPN_STATUS_URL}/api/status?refresh=1&bust=1" </dev/null >/dev/null 2>&1 || true) &
    fi
    echo "[vpn-ctl] Switched active node cleanly to '${target}'."
}

cmd_auto() { cmd_select "auto-proxy"; }

cmd_retest() {
    require_root "retest"
    [[ -r "${RUN_VPN_DIR}/clash_secret" ]] || { echo "[vpn-ctl] ERROR: Clash API secret missing." >&2; exit 1; }
    _clash_curl 15 "${CLASH_API_URL}/group/auto-proxy/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=5000" >/dev/null \
        || { echo "[vpn-ctl] ERROR: Failed to trigger urltest re-benchmark via Clash API." >&2; exit 1; }
    echo "[vpn-ctl] Triggered urltest re-benchmark for auto-proxy."
}

cmd_status() {
    if python3 - "$VPN_STATUS_URL" <<'PYEOF'
import json, sys, urllib.request
try:
    with urllib.request.urlopen(f"{sys.argv[1]}/api/status", timeout=8) as resp:
        d = json.loads(resp.read().decode("utf-8", errors="ignore"))
except Exception:
    sys.exit(1)
eg = d.get("egress") or {}
eg_s = f"{eg.get('ip','n/a')} ({eg.get('country','')}) {eg.get('org','')}".strip() if eg.get("ok") else f"FAILED: {eg.get('error','no egress')}"
print(f"Mode / State    : {d.get('mode')} / {d.get('state')}")
print(f"sing-box / TUN  : {'RUNNING' if d.get('singbox_running') else 'STOPPED'} / {'UP' if d.get('tun_up') else 'DOWN'} ({d.get('tun_iface')})")
print(f"Active Node     : {d.get('active_node')} ({d.get('delay_ms') or 'n/a'} ms)")
print(f"Reachable Pool  : {d.get('reachable_nodes')}/{d.get('total_nodes')}")
print(f"Live Egress     : {eg_s}")
print(f"Dashboard       : {sys.argv[1]}")
PYEOF
    then return 0; fi
    echo "Mode / State    : $(read_state_file "${RUN_VPN_DIR}/mode" "unknown") / $(read_state_file "${RUN_VPN_DIR}/state" "UNKNOWN")"
    echo "sing-box        : $(init_is_singbox_running && echo RUNNING || echo STOPPED)"
    echo "Dashboard       : unreachable at ${VPN_STATUS_URL}"
}

_is_valid_hostname() {
    local host="$1" label IFS='.'
    (( ${#host} >= 1 && ${#host} <= 253 )) && [[ "$host" =~ ^[a-zA-Z0-9.-]+$ && "$host" != .* && "$host" != *. && "$host" != *..* ]] || return 1
    for label in $host; do (( ${#label} >= 1 && ${#label} <= 63 )) || return 1; done
}

cmd_bootstrap_allow() {
    require_root "bootstrap-allow"
    [[ "${VPN_NO_BOOTSTRAP:-0}" == "1" ]] && { echo "[vpn-ctl] ERROR: bootstrap-allow refused (VPN_NO_BOOTSTRAP=1)." >&2; exit 1; }
    local host="${1:-}" ips="" ip_addr now bs_rules; local -a valid_ips=()
    _is_valid_hostname "$host" || { echo "[vpn-ctl] ERROR: Invalid bootstrap hostname '${host}'." >&2; exit 1; }
    _acquire_ctl_lock; ensure_backend_or_fail
    if command -v python3 >/dev/null 2>&1 && [[ -r "$UPDATER_BIN" ]]; then
        ips="$(python3 "$UPDATER_BIN" --resolve-marked "$host" 2>/dev/null || true)"
    fi
    # Fail closed: never fall back to unfiltered getent/plaintext DNS (prevents SSRF/RFC1918/metadata injection)
    for ip_addr in $ips; do [[ "$ip_addr" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && valid_ips+=("$ip_addr"); done
    if (( ${#valid_ips[@]} == 0 )); then
        rm -f "$BS_LOCK_FILE"; "$IPT4" -t filter -F "$BS_CHAIN" 2>/dev/null || true; _release_ctl_lock
        echo "[vpn-ctl] ERROR: Failed to resolve any IPv4 address for bootstrap host '${host}'." >&2; exit 1
    fi
    printf -v now '%(%s)T' -1
    write_file_atomic "$BS_LOCK_FILE" "${PPID:-$$} ${now}" 0600
    bs_rules="*filter"$'\n'":${BS_CHAIN} - [0:0]"$'\n'
    for ip_addr in "${valid_ips[@]}"; do
        bs_rules+="-A ${BS_CHAIN} -m owner --uid-owner 0 -d ${ip_addr} -p tcp --dport 443 -j ACCEPT"$'\n'
        [[ "$ALLOW_HTTP_SUB" == "1" ]] && bs_rules+="-A ${BS_CHAIN} -m owner --uid-owner 0 -d ${ip_addr} -p tcp --dport 80 -j ACCEPT"$'\n'
    done
    bs_rules+="COMMIT"
    _ipt_commit "$IPT4" "$IPT4_RESTORE" "$bs_rules" || { rm -f "$BS_LOCK_FILE"; _release_ctl_lock; exit 1; }
    _release_ctl_lock
    echo "[vpn-ctl] Scoped bootstrap-allow armed for '${host}' (UID 0 only)."
}

cmd_bootstrap_revoke() {
    require_root "bootstrap-revoke"; _acquire_ctl_lock; rm -f "$BS_LOCK_FILE"; ensure_backend_or_fail
    "$IPT4" -t filter -F "$BS_CHAIN" 2>/dev/null || true; _release_ctl_lock
    echo "[vpn-ctl] Scoped bootstrap-allow revoked."
}

cmd_diag() {
    if [[ -x "$DIAG_BIN" ]]; then exec "$DIAG_BIN" "$@"
    elif [[ -r "$DIAG_BIN" ]]; then exec bash "$DIAG_BIN" "$@"
    else echo "[vpn-ctl] ERROR: Diagnostic script not found at ${DIAG_BIN}" >&2; exit 1; fi
}

cmd_export_sfa() {
    require_root "export-sfa"
    [[ -n "${1:-}" ]] || { echo "Usage: sudo vpn-ctl export-sfa <output.json>" >&2; exit 1; }
    python3 "$UPDATER_BIN" --export-sfa "$1"
}

usage() {
    cat <<EOF
Usage: vpn-ctl <command> [args]

Read-only commands (no root required):
  status                      Show VPN mode, active node, reachable pool & live egress IP
  diag                        Run full 7-step sequential network diagnostic suite

Administrative commands (sudo):
  init                        Arm host-safe kill-switch according to current mode
  start | stop | restart      Manage host VPN stack (restart --soft keeps cache.db)
  strict                      Enforce fail-closed IPv4+IPv6+DNS kill-switch (default)
  fallback                    Allow direct ISP fallback if VPN drops
  proxy                       Local mixed proxy only (127.0.0.1:${MIXED_PORT}), no TUN
  direct                      Stop VPN & intentionally bypass kill-switch (direct ISP)
  teardown                    Remove dedicated host-vpn iptables chains & revert DNS
  list                        List available nodes with measured delays
  select [number|node-tag]    Switch active node cleanly (auto-rolls back dead nodes)
  auto                        Return selector to auto-proxy urltest
  retest                      Re-benchmark all nodes in auto-proxy
  update                      Refresh dynamic subscription immediately
  export-sfa <path.json>      Export Android sing-box (SFA) compatible config
  bootstrap-allow <host>      Temporarily allow UID 0 HTTPS to subscription host
  bootstrap-revoke            Revoke temporary bootstrap rule
EOF
}

CMD="${1:-status}"; shift || true
case "$CMD" in
    status)           cmd_status "$@" ;;
    init)             cmd_init "$@" ;;
    sync-config)      cmd_sync_config "$@" ;;
    post-start)       cmd_post_start "$@" ;;
    teardown)         cmd_teardown "$@" ;;
    strict)           cmd_strict "$@" ;;
    fallback)         cmd_fallback "$@" ;;
    proxy)            cmd_proxy "$@" ;;
    direct)           cmd_direct "$@" ;;
    start)            cmd_start "$@" ;;
    stop)             cmd_stop "$@" ;;
    restart)          cmd_restart "$@" ;;
    update)           cmd_update "$@" ;;
    list)             cmd_list "$@" ;;
    select)           cmd_select "$@" ;;
    auto)             cmd_auto "$@" ;;
    retest)           cmd_retest "$@" ;;
    bootstrap-allow)  cmd_bootstrap_allow "$@" ;;
    bootstrap-revoke) cmd_bootstrap_revoke "$@" ;;
    diag)             cmd_diag "$@" ;;
    export-sfa)       cmd_export_sfa "$@" ;;
    -h|--help|help)   usage ;;
    *)                echo "[vpn-ctl] Unknown command: ${CMD}" >&2; usage >&2; exit 1 ;;
esac
