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

# ADP-12: capture pre-existing proxy environment variables strictly BEFORE sanitizing
PRE_SANITIZE_PROXIES=""
for _pvar in HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy; do
    if [[ -n "${!_pvar:-}" ]]; then
        PRE_SANITIZE_PROXIES+="env:${_pvar}=${!_pvar}"$'\n'
    fi
done

sanitize_proxy_env
ENV_FILE_PATH="${HOST_VPN_ENV_FILE:-${HOST_VPN_ETC_DIR:-/etc/devinfra-vpn}/vpn.env}"
load_host_vpn_env "$ENV_FILE_PATH" || true

TUN_IFACE="${VPN_TUN_IFACE:-sing-tun}"
STATUS_PORT="${VPN_STATUS_PORT:-9099}"
CLASH_PORT="${VPN_CLASH_PORT:-9090}"
MIXED_PORT="${VPN_MIXED_PORT:-2080}"
DNS_LISTEN_PORT="${VPN_DNS_LISTEN_PORT:-1053}"
DOCKER_MODE="${VPN_DOCKER_MODE:-auto}"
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
INCOMPLETE_MARKER="${TMP_WORK}/incomplete.flag"
echo "0" > "$FAIL_MARKER"
echo "0" > "$INCOMPLETE_MARKER"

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

_verify_imds_order() {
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
            if [[ "$line" == *"--mark "* || "$line" == *"-j DEVINFRA_BS"* || "$line" == *"-d 10.0.0.0/8"* || "$line" == *"-d 172.16.0.0/12"* || "$line" == *"-d 192.168.0.0/16"* || "$line" == *"-d 169.254.0.0/16"* || "$line" == *"-d 100.64.0.0/10"* || "$line" == *"-d fe80::/10"* || "$line" == *"-d fc00::/7"* ]]; then
                if [[ "$line" == *"-j ACCEPT"* || "$line" == *"-j DEVINFRA_BS"* ]]; then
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

_fw_backend_is_nftables() {
    local b="${1:-}"
    case "$b" in
        nftables|nftables-only|nft|*/nft) return 0 ;;
        *) return 1 ;;
    esac
}

_nft_extract_chain() {
    local dump="$1"
    local chain="$2"
    printf '%s\n' "$dump" | awk -v target="$chain" '
        function delta_braces(s,   tmp, o, c) {
            tmp = s; o = gsub(/\{/, "{", tmp)
            tmp = s; c = gsub(/\}/, "}", tmp)
            return o - c
        }
        function emit_inline(s,   n, i, ch, bdepth, buf) {
            bdepth = 0
            buf = ""
            n = length(s)
            for (i = 1; i <= n; i++) {
                ch = substr(s, i, 1)
                if (ch == "{") bdepth++
                else if (ch == "}" && bdepth > 0) bdepth--
                if (ch == ";" && bdepth == 0) {
                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", buf)
                    if (buf != "") print buf
                    buf = ""
                } else {
                    buf = buf ch
                }
            }
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", buf)
            if (buf != "") print buf
        }
        !in_chain && $0 ~ ("^[[:space:]]*chain[[:space:]]+" target "[[:space:]]*\\{") {
            pos = index($0, "{")
            rest = substr($0, pos + 1)
            d = delta_braces($0)
            if (d <= 0) {
                sub(/\}[[:space:]]*$/, "", rest)
                emit_inline(rest)
                next
            }
            in_chain = 1
            depth = d
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", rest)
            if (rest != "") emit_inline(rest)
            next
        }
        in_chain {
            d = delta_braces($0)
            if (depth + d <= 0) {
                line = $0
                sub(/\}[[:space:]]*$/, "", line)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
                if (line != "") emit_inline(line)
                in_chain = 0
                next
            }
            depth += d
            print
        }
    '
}

_nft_flatten_rules() {
    local rules="$1"
    printf '%s\n' "$rules" | awk '
        function delta_braces(s,   tmp, o, c) {
            tmp = s; o = gsub(/\{/, "{", tmp)
            tmp = s; c = gsub(/\}/, "}", tmp)
            return o - c
        }
        function emit_stmt(s,   n, i, ch, bdepth, out) {
            bdepth = 0; out = ""; n = length(s)
            for (i = 1; i <= n; i++) {
                ch = substr(s, i, 1)
                if (ch == "{") bdepth++
                else if (ch == "}" && bdepth > 0) bdepth--
                if (ch == ";" && bdepth == 0) {
                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", out)
                    if (out != "") print out
                    out = ""
                } else {
                    out = out ch
                }
            }
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", out)
            if (out != "") print out
        }
        {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line == "" || line ~ /^#/) next
            if (buf == "") {
                buf = line
            } else {
                buf = buf " " line
            }
            depth += delta_braces(line)
            if (depth <= 0) {
                emit_stmt(buf)
                buf = ""
                depth = 0
            }
        }
        END {
            if (buf != "") emit_stmt(buf)
        }
    '
}

_nft_chain_has_rules() {
    local dump="$1"
    local chain="$2"
    local extracted flat
    extracted="$(_nft_extract_chain "$dump" "$chain")"
    [[ -n "$extracted" ]] || return 1
    flat="$(_nft_flatten_rules "$extracted")"
    printf '%s\n' "$flat" | grep -vqE '^[[:space:]]*(#.*)?$|^[[:space:]]*(type|policy)[[:space:]]+'
}

_nft_verify_imds_order() {
    local rules
    rules="$(_nft_flatten_rules "$1")"
    local first_allow_line=0
    local lineno=0
    local line cidr
    local -a v4_imds=("169.254.169.254" "169.254.170.2" "169.254.169.250" "169.254.169.253" "100.100.100.200")
    local -a v6_imds=("fd00:ec2::254")
    declare -A imds_line=()

    while IFS= read -r line; do
        line="${line#"${line%%[![:space:]]*}"}"
        [[ -z "$line" || "$line" == \#* || "$line" == type\ * || "$line" == policy\ * ]] && continue
        lineno=$((lineno + 1))

        if [[ "$line" =~ (reject|drop) ]]; then
            if [[ "$line" =~ (^|[[:space:]])ip[[:space:]]+daddr[[:space:]] ]]; then
                for cidr in "${v4_imds[@]}"; do
                    if [[ "$line" =~ (^|[^0-9.])${cidr//./\\.}(/32)?([^0-9.]|$) ]]; then
                        [[ -z "${imds_line[$cidr]+x}" ]] && imds_line["$cidr"]="$lineno"
                    fi
                done
            fi
            if [[ "$line" =~ (^|[[:space:]])ip6[[:space:]]+daddr[[:space:]] ]]; then
                for cidr in "${v6_imds[@]}"; do
                    if [[ "$line" =~ (^|[^0-9a-fA-F:])${cidr}(/128)?([^0-9a-fA-F:]|$) ]]; then
                        [[ -z "${imds_line[$cidr]+x}" ]] && imds_line["$cidr"]="$lineno"
                    fi
                done
            fi
        fi

        if [[ "$first_allow_line" -eq 0 ]]; then
            if [[ "$line" =~ (^|[[:space:]])(accept|jump[[:space:]]+bootstrap|jump[[:space:]]+captive_portal)([[:space:]]|$) ]] \
                || [[ "$line" == *"meta mark "* ]] \
                || [[ "$line" == *"10.0.0.0/8"* || "$line" == *"172.16.0.0/12"* || "$line" == *"192.168.0.0/16"* || "$line" == *"169.254.0.0/16"* || "$line" == *"100.64.0.0/10"* || "$line" == *"fe80::/10"* || "$line" == *"fc00::/7"* || "$line" == *"fd7a:115c:a1e0::/48"* ]]; then
                first_allow_line="$lineno"
            fi
        fi
    done <<< "$rules"

    for cidr in "${v4_imds[@]}" "${v6_imds[@]}"; do
        local pos="${imds_line[$cidr]:-0}"
        [[ "$pos" -gt 0 ]] || return 1
        if [[ "$first_allow_line" -gt 0 && "$pos" -gt "$first_allow_line" ]]; then
            return 1
        fi
    done
    return 0
}

_nft_last_rule_is_catchall_block() {
    local rules
    rules="$(_nft_flatten_rules "$1")"
    local last=""
    last="$(printf '%s\n' "$rules" | awk '
        /^[[:space:]]*(#|$)/ { next }
        /^[[:space:]]*(type|policy)[[:space:]]+/ { next }
        { r = $0 }
        END { print r }
    ')"
    [[ "$last" =~ ^[[:space:]]*(counter([[:space:]]+packets[[:space:]]+[0-9]+[[:space:]]+bytes[[:space:]]+[0-9]+)?[[:space:]]+)?(reject|drop)([[:space:]]|$) ]]
}

_nft_has_proto_port_block() {
    local rules
    rules="$(_nft_flatten_rules "$1")"
    local proto="$2" port="$3"
    local line
    while IFS= read -r line; do
        [[ "$line" =~ (^|[[:space:]])${proto}[[:space:]]+dport[[:space:]]+ ]] || continue
        [[ "$line" =~ (reject|drop) ]] || continue
        if [[ "$line" =~ dport[[:space:]]+${port}([[:space:]]|$) ]] \
            || [[ "$line" =~ dport[[:space:]]+\{([^}]*[^0-9])?${port}([^0-9][^}]*)?\} ]]; then
            return 0
        fi
    done <<< "$rules"
    return 1
}

_dns_nat_redirect_pkts() {
    local bin="$1" port="$2" mode="${3:-iptables}"
    [[ "$port" =~ ^[0-9]+$ ]] || { echo 0; return 0; }
    if [[ "$mode" == "nftables" ]]; then
        local dump dnat
        dump="$("$bin" list table inet devinfra_vpn 2>/dev/null || true)"
        dnat="$(_nft_extract_chain "$dump" "dns_nat")"
        printf '%s\n' "$dnat" | awk -v port="$port" '
            /redirect to :/ && $0 ~ ("redirect to :" port "([^0-9]|$)") && /counter packets [0-9]+/ {
                for (i = 1; i < NF; i++) {
                    if ($i == "packets" && $(i + 1) ~ /^[0-9]+$/) {
                        sum += $(i + 1)
                    }
                }
            }
            END { print sum + 0 }
        '
        return 0
    fi
    "$bin" -w 5 -t nat -L DEVINFRA_DNS_NAT -v -n -x 2>/dev/null \
        | awk -v port="$port" '
            /REDIRECT/ && ($0 ~ ("redir ports " port "([^0-9]|$)") || $0 ~ ("ports " port "([^0-9]|$)") || $0 ~ ("dpt:" port "([^0-9]|$)")) {
                sum += $1
            }
            END { print sum + 0 }
        '
}

run_diag_collection() {
    local PASS_CNT=0
    local WARN_CNT=0
    local FAIL_CNT=0
    local INCOMPLETE=0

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
    fw_b="$(detect_fw_backend || echo none)"
    notify_b="$(detect_notify_backend)"
    info "InitAdapter=${init_b} | DnsAdapter=${dns_b} | FirewallAdapter=${fw_b:-none} | NotifyAdapter=${notify_b}"

    if _fw_backend_is_nftables "$fw_b"; then
        pass "Native nftables firewall backend supported (${fw_b}, table inet devinfra_vpn)"
    elif [[ "$fw_b" == "none" ]] || ! fw_backend_is_supported "$fw_b"; then
        fail "No supported firewall backend found (got '${fw_b}')"
        INCOMPLETE=1
    fi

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

    local DE_PROXIES ALL_PROXIES
    DE_PROXIES="$(detect_system_proxies || true)"
    ALL_PROXIES="${PRE_SANITIZE_PROXIES}${DE_PROXIES}"
    if [[ -n "$ALL_PROXIES" ]]; then
        warn "Pre-existing system proxy detected (captured before sanitizing; bypassed internally):"
        while IFS= read -r _bln; do
            [[ -n "$_bln" ]] && printf '    - %s\n' "$_bln"
        done <<< "$ALL_PROXIES"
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
    # [3/7] Routing, fwmark 0xff, Kill-Switch Chains & DNS Config (runs BEFORE live probes!)
    # --------------------------------------------------------------------------
    section "[3/7] Routing, fwmark 0xff, Kill-Switch & DNS Config"
    local IP4_ROUTES="" IP4_RULES="" IP6_DEFAULT_ROUTE=""
    if command -v ip >/dev/null 2>&1; then
        IP4_ROUTES="$(ip -4 route show 2>/dev/null || true)"
        IP4_RULES="$(ip rule show 2>/dev/null || true)"
        IP6_DEFAULT_ROUTE="$(ip -6 route show default 2>/dev/null || true)"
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

    local FW_MODE="iptables" NFT_BIN="" IPT_BIN="" IPT6_BIN="" cand
    if _fw_backend_is_nftables "$fw_b" || { [[ -n "${VPN_NFT_BIN:-}" && -z "${VPN_IPTABLES_BIN:-}" && "$fw_b" == "auto" ]]; }; then
        FW_MODE="nftables"
        NFT_BIN="${VPN_NFT_BIN:-nft}"
        [[ "$fw_b" == */nft && -z "${VPN_NFT_BIN:-}" ]] && NFT_BIN="$fw_b"
        command -v "$NFT_BIN" >/dev/null 2>&1 || NFT_BIN=""
    else
        if [[ -n "${VPN_IPTABLES_BIN:-}" ]]; then
            IPT_BIN="$VPN_IPTABLES_BIN"
        else
            for cand in iptables-nft iptables-legacy iptables; do
                command -v "$cand" >/dev/null 2>&1 && { IPT_BIN="$cand"; break; }
            done
        fi
        if [[ -z "$IPT_BIN" && "${VPN_FW_BACKEND:-auto}" == "auto" && -z "${VPN_IPTABLES_BIN:-}" ]] && command -v "${VPN_NFT_BIN:-nft}" >/dev/null 2>&1; then
            FW_MODE="nftables"
            NFT_BIN="${VPN_NFT_BIN:-nft}"
        else
            if [[ -n "${VPN_IP6TABLES_BIN:-}" ]]; then
                IPT6_BIN="$VPN_IP6TABLES_BIN"
            else
                case "$IPT_BIN" in
                    *iptables-nft)    IPT6_BIN="${IPT_BIN/iptables-nft/ip6tables-nft}" ;;
                    *iptables-legacy) IPT6_BIN="${IPT_BIN/iptables-legacy/ip6tables-legacy}" ;;
                    *)                IPT6_BIN="ip6tables" ;;
                esac
            fi
            command -v "$IPT6_BIN" >/dev/null 2>&1 || IPT6_BIN=""
        fi
    fi

    local KS_OK=0 OUT6_OK=0 NFT_DUMP=""
    if [[ "$(id -u)" -ne 0 ]]; then
        warn "INCOMPLETE: non-root execution cannot inspect kernel DEVINFRA_* / inet devinfra_vpn chains or run stopped-proxy kill-switch check (re-run with sudo)"
        INCOMPLETE=1
    elif [[ "$FW_MODE" == "nftables" ]]; then
        if [[ -z "$NFT_BIN" ]]; then
            fail "Kernel nftables verification unavailable ('nft' binary missing)"
            INCOMPLETE=1
        else
            NFT_DUMP="$("$NFT_BIN" list table inet devinfra_vpn 2>/dev/null || true)"
            KS_OK=1
            if [[ "$MODE" == "strict" ]]; then
                if [[ -z "$NFT_DUMP" ]]; then
                    fail "nftables table inet devinfra_vpn is missing"
                    KS_OK=0
                else
                    local out_body dnat_body fwd_body p proto nft_out_ok=1 nft_dnat_ok=1
                    out_body="$(_nft_extract_chain "$NFT_DUMP" "output")"
                    if [[ -z "$out_body" ]] || ! printf '%s\n' "$out_body" | grep -qE 'hook[[:space:]]+output'; then
                        fail "inet devinfra_vpn missing output chain hook"
                        nft_out_ok=0
                    else
                        if ! _nft_last_rule_is_catchall_block "$out_body"; then
                            fail "inet devinfra_vpn output missing unconditional catch-all reject/drop"
                            nft_out_ok=0
                        fi
                        if ! _nft_verify_imds_order "$out_body"; then
                            fail "inet devinfra_vpn output missing all 6 IMDS rejects ahead of allow rules"
                            nft_out_ok=0
                        fi
                        if ! _nft_flatten_rules "$out_body" | grep -qE 'meta[[:space:]]+mark[[:space:]]+(0x0*ff|255)([[:space:]]|$).*accept'; then
                            fail "inet devinfra_vpn output missing meta mark 0xff accept"
                            nft_out_ok=0
                        fi
                        for p in 53 853; do
                            for proto in udp tcp; do
                                if ! _nft_has_proto_port_block "$out_body" "$proto" "$p"; then
                                    fail "inet devinfra_vpn output missing ${proto}/${p} DNS/DoT reject"
                                    nft_out_ok=0
                                fi
                            done
                        done
                    fi
                    if [[ "$nft_out_ok" -eq 1 ]]; then
                        OUT6_OK=1
                        pass "nftables inet devinfra_vpn output verified (IPv4+IPv6 IMDS-first, fwmark 0xff, DNS/DoT reject, catch-all)"
                    else
                        KS_OK=0
                    fi

                    dnat_body="$(_nft_extract_chain "$NFT_DUMP" "dns_nat")"
                    if [[ -z "$dnat_body" ]] || ! printf '%s\n' "$dnat_body" | grep -qE 'type[[:space:]]+nat[[:space:]]+hook[[:space:]]+output'; then
                        fail "inet devinfra_vpn missing dns_nat output hook"
                        nft_dnat_ok=0
                    else
                        if ! _nft_flatten_rules "$dnat_body" | grep -qE 'meta[[:space:]]+mark[[:space:]]+(0x0*ff|255)([[:space:]]|$).*return'; then
                            fail "inet devinfra_vpn dns_nat missing meta mark 0xff return"
                            nft_dnat_ok=0
                        fi
                        for proto in udp tcp; do
                            if ! printf '%s\n' "$dnat_body" | grep -qE "${proto}[[:space:]]+dport[[:space:]]+53[[:space:]].*redirect[[:space:]]+to[[:space:]]+:${DNS_LISTEN_PORT}([^0-9]|$)"; then
                                fail "inet devinfra_vpn dns_nat missing ${proto}/53 redirect to :${DNS_LISTEN_PORT}"
                                nft_dnat_ok=0
                            fi
                        done
                    fi
                    if [[ "$nft_dnat_ok" -eq 1 ]]; then
                        pass "Transparent DNS NAT inet devinfra_vpn dns_nat verified (udp/tcp :53 -> :${DNS_LISTEN_PORT})"
                    else
                        KS_OK=0
                    fi

                    if [[ "${DOCKER_MODE,,}" != "off" || -n "$BRIDGES" ]]; then
                        fwd_body="$(_nft_extract_chain "$NFT_DUMP" "forward")"
                        if [[ -n "$fwd_body" ]] \
                            && printf '%s\n' "$fwd_body" | grep -qE 'hook[[:space:]]+forward' \
                            && _nft_verify_imds_order "$fwd_body" \
                            && _nft_last_rule_is_catchall_block "$fwd_body"; then
                            pass "nftables container forward kill-switch inet devinfra_vpn forward verified (IMDS-first + catch-all)"
                        else
                            fail "inet devinfra_vpn forward chain missing, lacks IMDS rejects, or lacks catch-all reject/drop"
                            KS_OK=0
                        fi
                    fi

                    if _nft_chain_has_rules "$NFT_DUMP" "bootstrap"; then
                        if [[ -f "${RUN_VPN_DIR}/bootstrap.lock" ]]; then
                            warn "inet devinfra_vpn bootstrap currently contains temporary rules (bootstrap.lock present)"
                        else
                            fail "Stale inet devinfra_vpn bootstrap rules present with no active bootstrap.lock"
                            KS_OK=0
                        fi
                    else
                        pass "inet devinfra_vpn bootstrap chain is clean (empty)"
                    fi

                    if _nft_chain_has_rules "$NFT_DUMP" "captive_portal"; then
                        if [[ -f "${RUN_VPN_DIR}/captive_portal.lock" ]]; then
                            warn "inet devinfra_vpn captive_portal currently active (captive_portal.lock present)"
                        else
                            fail "Stale inet devinfra_vpn captive_portal rules present with no active captive_portal.lock"
                            KS_OK=0
                        fi
                    else
                        pass "inet devinfra_vpn captive_portal chain is clean (empty)"
                    fi
                fi
            else
                info "Kill-switch chain strict check skipped (mode=${MODE})"
                KS_OK=0
            fi
        fi
    elif [[ -z "$IPT_BIN" ]]; then
        fail "Kernel iptables verification unavailable (backend=${fw_b})"
        INCOMPLETE=1
    else
        KS_OK=1
        if [[ "$MODE" == "strict" ]]; then
            # IPv4 OUTPUT pos-1 + catch-all + IMDS ordering + DNS/DoT REJECT
            if _first_rule_is_unconditional_jump "$IPT_BIN" filter OUTPUT DEVINFRA_OUT; then
                local out4_rules p proto body_ok=1
                out4_rules="$("$IPT_BIN" -w 5 -t filter -S DEVINFRA_OUT 2>/dev/null || true)"
                if ! _last_rule_is_catchall_block "$IPT_BIN" filter DEVINFRA_OUT; then
                    fail "DEVINFRA_OUT missing unconditional catch-all REJECT/DROP"
                    body_ok=0
                fi
                if ! _verify_imds_order "$out4_rules" \
                    "169.254.169.254/32" "169.254.170.2/32" "169.254.169.250/32" "169.254.169.253/32" "100.100.100.200/32"; then
                    fail "DEVINFRA_OUT missing IMDS REJECT rules ahead of allow rules"
                    body_ok=0
                fi
                for p in 53 853; do
                    for proto in udp tcp; do
                        if ! printf '%s\n' "$out4_rules" | grep -qE "^-A DEVINFRA_OUT .*-p ${proto} .*--dport ${p} .*-j (REJECT|DROP)"; then
                            fail "DEVINFRA_OUT missing ${proto}/${p} DNS/DoT REJECT"
                            body_ok=0
                        fi
                    done
                done
                if [[ "$body_ok" -eq 1 ]]; then
                    pass "IPv4 kill-switch DEVINFRA_OUT verified (pos-1 unconditional, IMDS-first, DNS/DoT REJECT, catch-all)"
                else
                    KS_OK=0
                fi
            else
                fail "IPv4 kill-switch DEVINFRA_OUT is NOT unconditional rule #1 in OUTPUT (${IPT_BIN})"
                KS_OK=0
            fi

            # IPv4 nat OUTPUT pos-1 + body/ports (missing is FAIL in strict!)
            if _first_rule_is_unconditional_jump "$IPT_BIN" nat OUTPUT DEVINFRA_DNS_NAT; then
                local dns_nat_rules dnat_ok=1
                dns_nat_rules="$("$IPT_BIN" -w 5 -t nat -S DEVINFRA_DNS_NAT 2>/dev/null || true)"
                for proto in udp tcp; do
                    if ! printf '%s\n' "$dns_nat_rules" | grep -qE "^-A DEVINFRA_DNS_NAT .*-p ${proto} .*--dport 53 .*-j REDIRECT --to-ports ${DNS_LISTEN_PORT}([[:space:]]|$)"; then
                        fail "DEVINFRA_DNS_NAT missing ${proto}/53 REDIRECT --to-ports ${DNS_LISTEN_PORT}"
                        dnat_ok=0
                    fi
                done
                if [[ "$dnat_ok" -eq 1 ]]; then
                    pass "Transparent DNS NAT DEVINFRA_DNS_NAT verified (pos-1 unconditional, udp/tcp :53 -> :${DNS_LISTEN_PORT})"
                else
                    KS_OK=0
                fi
            else
                fail "DEVINFRA_DNS_NAT is NOT unconditional rule #1 in nat OUTPUT"
                KS_OK=0
            fi

            # IPv4 FORWARD (DEVINFRA_FWD) — FAIL when missing or not pos-1!
            if [[ "${DOCKER_MODE,,}" != "off" || -n "$BRIDGES" ]]; then
                if _first_rule_is_unconditional_jump "$IPT_BIN" filter FORWARD DEVINFRA_FWD \
                    && _last_rule_is_catchall_block "$IPT_BIN" filter DEVINFRA_FWD; then
                    pass "IPv4 container FORWARD kill-switch DEVINFRA_FWD verified (pos-1 unconditional + catch-all)"
                else
                    fail "IPv4 container FORWARD chain DEVINFRA_FWD missing, not pos-1 unconditional, or lacking catch-all REJECT/DROP"
                    KS_OK=0
                fi
            fi

            # IPv6 OUTPUT (DEVINFRA_OUT6) & FORWARD (DEVINFRA_FWD6)
            if [[ -z "$IPT6_BIN" ]]; then
                fail "Matching ip6tables backend missing (cannot verify IPv6 kill-switch)"
                KS_OK=0
            else
                if _first_rule_is_unconditional_jump "$IPT6_BIN" filter OUTPUT DEVINFRA_OUT6; then
                    local out6_rules out6_body_ok=1
                    out6_rules="$("$IPT6_BIN" -w 5 -t filter -S DEVINFRA_OUT6 2>/dev/null || true)"
                    if ! _last_rule_is_catchall_block "$IPT6_BIN" filter DEVINFRA_OUT6; then
                        fail "DEVINFRA_OUT6 missing unconditional catch-all REJECT/DROP"
                        out6_body_ok=0
                    fi
                    if ! _verify_imds_order "$out6_rules" "fd00:ec2::254/128"; then
                        fail "DEVINFRA_OUT6 missing fd00:ec2::254/128 IMDS REJECT ahead of allow rules"
                        out6_body_ok=0
                    fi
                    for p in 53 853; do
                        for proto in udp tcp; do
                            if ! printf '%s\n' "$out6_rules" | grep -qE "^-A DEVINFRA_OUT6 .*-p ${proto} .*--dport ${p} .*-j (REJECT|DROP)"; then
                                fail "DEVINFRA_OUT6 missing IPv6 ${proto}/${p} DNS/DoT REJECT"
                                out6_body_ok=0
                            fi
                        done
                    done
                    if [[ "$out6_body_ok" -eq 1 ]]; then
                        OUT6_OK=1
                        pass "IPv6 kill-switch DEVINFRA_OUT6 verified (pos-1 unconditional, IMDS-first, DNS/DoT REJECT, catch-all)"
                    else
                        KS_OK=0
                    fi
                else
                    fail "IPv6 kill-switch DEVINFRA_OUT6 is NOT unconditional rule #1 in ip6tables OUTPUT"
                    KS_OK=0
                fi

                if [[ "${DOCKER_MODE,,}" != "off" || -n "$BRIDGES" ]]; then
                    if _first_rule_is_unconditional_jump "$IPT6_BIN" filter FORWARD DEVINFRA_FWD6 \
                        && _last_rule_is_catchall_block "$IPT6_BIN" filter DEVINFRA_FWD6; then
                        pass "IPv6 container FORWARD kill-switch DEVINFRA_FWD6 verified (pos-1 unconditional + catch-all)"
                    else
                        fail "IPv6 container FORWARD chain DEVINFRA_FWD6 missing, not pos-1 unconditional, or lacking catch-all REJECT/DROP"
                        KS_OK=0
                    fi
                fi
            fi

            # Stale DEVINFRA_BS check
            if "$IPT_BIN" -w 5 -t filter -S DEVINFRA_BS 2>/dev/null | grep -q '^-A DEVINFRA_BS '; then
                if [[ -f "${RUN_VPN_DIR}/bootstrap.lock" ]]; then
                    warn "DEVINFRA_BS currently contains temporary bootstrap rules (bootstrap.lock present)"
                else
                    fail "Stale DEVINFRA_BS rules present with no active bootstrap.lock"
                    KS_OK=0
                fi
            else
                pass "DEVINFRA_BS bootstrap chain is clean (empty)"
            fi

            # Stale DEVINFRA_CP check
            if "$IPT_BIN" -w 5 -t filter -S DEVINFRA_CP 2>/dev/null | grep -q '^-A DEVINFRA_CP '; then
                if [[ -f "${RUN_VPN_DIR}/captive_portal.lock" ]]; then
                    warn "DEVINFRA_CP currently active (captive_portal.lock present)"
                else
                    fail "Stale DEVINFRA_CP rules present with no active captive_portal.lock"
                    KS_OK=0
                fi
            else
                pass "DEVINFRA_CP captive-portal chain is clean (empty)"
            fi
        else
            info "Kill-switch chain strict check skipped (mode=${MODE})"
            KS_OK=0
        fi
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
    # Gate live network probes strictly! (OBS-12)
    # --------------------------------------------------------------------------
    local RUN_LIVE_PROBES=0
    local DNS_NAT_BEFORE=0 DNS_NAT_AFTER=0
    if [[ "$STATE" == "KILLSWITCH_ERROR" ]]; then
        info "Live network probes SKIPPED (state=KILLSWITCH_ERROR)"
    elif [[ "$MODE" == "strict" && "$KS_OK" -eq 1 && "$SB_RUNNING" -eq 1 ]]; then
        RUN_LIVE_PROBES=1
    elif [[ "$MODE" == "strict" && "$KS_OK" -eq 1 && "$SB_RUNNING" -eq 0 ]]; then
        # Stopped-proxy live kill-switch verification (strict + root + verified firewall + sing-box stopped)
        local stop_rc=0 stop_code=""
        stop_code="$(curl -4 --noproxy '*' -sS --max-redirs 0 --connect-timeout 2 --max-time 3 -o /dev/null -w '%{http_code}' https://www.gstatic.com/generate_204 2>/dev/null)" || stop_rc=$?
        if [[ "$stop_rc" -eq 0 && "$stop_code" =~ ^(200|204|301|302)$ ]]; then
            fail "STOPPED-PROXY KILL-SWITCH LEAK! Direct egress succeeded (HTTP ${stop_code}) while sing-box is stopped!"
        elif [[ "$stop_rc" -eq 7 ]]; then
            pass "Stopped-proxy kill-switch verified: direct egress rejected immediately (curl rc=7)"
        else
            warn "Stopped-proxy kill-switch test returned curl rc=${stop_rc} (code=${stop_code:-000}); expected rc=7"
        fi
        info "Regular live tunnel probes skipped because sing-box is stopped"
    elif [[ "$MODE" == "strict" ]]; then
        info "Live network probes SKIPPED (strict kill-switch broken or unverified)"
    else
        info "Live network probes SKIPPED (mode=${MODE}; run live probes only in verified strict mode)"
    fi

    # Gather local snapshots (always safe, zero external network traffic)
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

    if [[ "$RUN_LIVE_PROBES" -eq 1 ]]; then
        DNS_NAT_BEFORE="$(_dns_nat_redirect_pkts "$([[ "$FW_MODE" == "nftables" ]] && printf '%s' "$NFT_BIN" || printf '%s' "$IPT_BIN")" "$DNS_LISTEN_PORT" "$FW_MODE")"
        local idx=0
        for url in "${HTTPS_TARGETS[@]}"; do
            (
                out="$(curl -4 --noproxy '*' -sS --max-redirs 0 --connect-timeout 2 --max-time 3 -o /dev/null -w '%{http_code} %{time_total}s' "$url" 2>/dev/null || true)"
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
            if curl -4 --noproxy '*' -fsS --max-redirs 0 --connect-timeout 2 --max-time 3 https://ipinfo.io/json > "${TMP_WORK}/ipinfo.ok" 2>"${TMP_WORK}/ipinfo.err"; then
                echo "ok" > "${TMP_WORK}/ipinfo.state"
            elif curl -4 --noproxy '*' -fsS --max-redirs 0 --connect-timeout 2 --max-time 3 https://api.ip.sb/geoip > "${TMP_WORK}/ipsb.ok" 2>/dev/null; then
                echo "fallback" > "${TMP_WORK}/ipinfo.state"
            else
                echo "fail" > "${TMP_WORK}/ipinfo.state"
            fi
        ) &

        # OBS-11: NEVER swallow curl -6 exit code! Record exact rc and body separately.
        (
            v6_rc=0
            v6_body="$(curl -6 --noproxy '*' -fsS --max-redirs 0 --connect-timeout 1 --max-time 2 https://api64.ipify.org 2>"${TMP_WORK}/v6.err")" || v6_rc=$?
            printf '%s\n' "$v6_rc" > "${TMP_WORK}/v6.rc"
            printf '%s\n' "$v6_body" > "${TMP_WORK}/v6.out"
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
    fi

    wait || true

    if [[ "$RUN_LIVE_PROBES" -eq 1 ]]; then
        DNS_NAT_AFTER="$(_dns_nat_redirect_pkts "$([[ "$FW_MODE" == "nftables" ]] && printf '%s' "$NFT_BIN" || printf '%s' "$IPT_BIN")" "$DNS_LISTEN_PORT" "$FW_MODE")"
    fi

    # --------------------------------------------------------------------------
    # [4/7] Real L7 HTTPS Timing & ICMP Connectivity
    # --------------------------------------------------------------------------
    section "[4/7] Real L7 HTTPS Timing & ICMP Connectivity"
    local HTTPS_OK_COUNT=0
    if [[ "$RUN_LIVE_PROBES" -eq 1 ]]; then
        local idx=0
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
            proxy_code="$(curl -4 -sS --max-redirs 0 --connect-timeout 1 --max-time 2 --proxy "http://127.0.0.1:${MIXED_PORT}" -o /dev/null -w '%{http_code}' https://www.gstatic.com/generate_204 2>/dev/null || echo 000)"
            if [[ "$proxy_code" == "204" ]]; then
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
    else
        info "Skipped live HTTPS/ICMP probes (kill-switch unverified/broken or mode=${MODE})."
        if [[ "$MODE" == "strict" && "$KS_OK" -eq 1 && "$SB_RUNNING" -eq 1 ]]; then
            info "Stopped-proxy check skipped because sing-box is running."
        fi
    fi

    # --------------------------------------------------------------------------
    # [5/7] DNS Resolution (dig), NAT Counter Delta & Direct-DNS Leak Check (OBS-10)
    # --------------------------------------------------------------------------
    section "[5/7] DNS Resolution (dig) & Direct-DNS Leak Check"
    if [[ "$RUN_LIVE_PROBES" -eq 1 ]]; then
        local nat_delta=$(( DNS_NAT_AFTER - DNS_NAT_BEFORE ))
        if (( nat_delta > 0 )); then
            pass "DEVINFRA_DNS_NAT packet counter incremented by +${nat_delta} (host :53 transparently redirected to :${DNS_LISTEN_PORT})"
        else
            fail "DEVINFRA_DNS_NAT packet counter delta is ${nat_delta} (DNS queries were NOT intercepted by :${DNS_LISTEN_PORT}!)"
        fi

        if command -v dig >/dev/null 2>&1; then
            local idx=0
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
                if (( nat_delta > 0 )); then
                    pass "dig @8.8.8.8 answered via transparent DEVINFRA_DNS_NAT intercept (delta=+${nat_delta})"
                else
                    fail "dig @8.8.8.8 answered with DEVINFRA_DNS_NAT delta=0 (direct ISP DNS leak!)"
                fi
            elif [[ "$leak_out" =~ (status:\ SERVFAIL|status:\ REFUSED|connection\ timed\ out|no\ servers\ could\ be\ reached) ]]; then
                warn "dig @8.8.8.8 returned timeout/SERVFAIL/REFUSED (NOT confirmed as firewall REJECT)"
            elif [[ "$leak_out" =~ (administratively\ prohibited|network\ unreachable|permission\ denied|connection\ refused|EPERM|EACCES) ]]; then
                pass "dig @8.8.8.8 actively rejected by kill-switch"
            else
                warn "dig @8.8.8.8 inconclusive (${leak_out//$'\n'/ })"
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
    else
        info "Skipped live DNS probes (kill-switch unverified/broken or mode=${MODE})."
    fi

    # --------------------------------------------------------------------------
    # [6/7] Exit IP (curl https://ipinfo.io/json) & IPv6 Leak Test (OBS-11)
    # --------------------------------------------------------------------------
    section "[6/7] Exit IP (curl https://ipinfo.io/json) & IPv6 Leak Check"
    if [[ "$RUN_LIVE_PROBES" -eq 1 ]]; then
        local ip_state="fail"
        [[ -r "${TMP_WORK}/ipinfo.state" ]] && ip_state="$(< "${TMP_WORK}/ipinfo.state")"
        ip_state="${ip_state//$'\n'/}"
        if [[ "$ip_state" == "ok" ]]; then
            pass "curl https://ipinfo.io/json succeeded:"
            if [[ -r "${TMP_WORK}/ipinfo.ok" ]]; then
                while IFS= read -r _bln || [[ -n "$_bln" ]]; do
                    printf '    %s\n' "$_bln"
                done < "${TMP_WORK}/ipinfo.ok"
                local exit_cc
                exit_cc="$(python3 -E -s -c 'import json,sys
with open(sys.argv[1], encoding="utf-8") as f:
    print(json.load(f).get("country",""))' "${TMP_WORK}/ipinfo.ok" 2>/dev/null || true)"
                [[ -n "$exit_cc" ]] && info "Exit country=${exit_cc} (compare manually with resolver country at ipleak.net)"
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

        local v6_ip="" v6_rc="1"
        [[ -r "${TMP_WORK}/v6.out" ]] && v6_ip="$(< "${TMP_WORK}/v6.out")"
        [[ -r "${TMP_WORK}/v6.rc" ]] && v6_rc="$(< "${TMP_WORK}/v6.rc")"
        v6_ip="${v6_ip//[[:space:]]/}"
        v6_rc="${v6_rc//[[:space:]]/}"

        if [[ -n "$v6_ip" && "$v6_ip" == *:* ]]; then
            fail "IPv6 LEAK DETECTED! Public IPv6 returned in strict mode: ${v6_ip}"
        elif [[ "$v6_rc" == "7" && "$OUT6_OK" -eq 1 ]]; then
            pass "Zero IPv6 leak: DEVINFRA_OUT6 armed and curl -6 rejected immediately (rc=7)"
        elif [[ -z "$IP6_DEFAULT_ROUTE" && "$OUT6_OK" -eq 1 ]]; then
            pass "Zero IPv6 leak: DEVINFRA_OUT6 armed and host has no IPv6 default route (curl rc=${v6_rc})"
        else
            fail "IPv6 leak test unverified/inconclusive (OUT6_OK=${OUT6_OK}, curl -6 rc=${v6_rc}; expected rc=7)"
        fi
    else
        info "Skipped live GeoIP / IPv6 leak probes (kill-switch unverified/broken or mode=${MODE})."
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
    printf ' SUMMARY:  PASS=%d  |  WARN=%d  |  FAIL=%d  |  INCOMPLETE=%d\n' "$PASS_CNT" "$WARN_CNT" "$FAIL_CNT" "$INCOMPLETE"
    echo "=================================================================="
    echo "$FAIL_CNT" > "$FAIL_MARKER"
    echo "$INCOMPLETE" > "$INCOMPLETE_MARKER"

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

    if [[ "$FW_MODE" == "nftables" && -n "$NFT_BIN" && "$(id -u)" -eq 0 ]]; then
        printf -- '--- %s list table inet devinfra_vpn ---\n' "$NFT_BIN"
        if [[ -n "$NFT_DUMP" ]]; then
            printf '%s\n' "$NFT_DUMP"
        else
            "$NFT_BIN" list table inet devinfra_vpn 2>/dev/null || echo "  (table not present)"
        fi
    elif [[ -n "$IPT_BIN" && "$(id -u)" -eq 0 ]]; then
        local ch
        for ch in DEVINFRA_OUT DEVINFRA_BS DEVINFRA_CP DEVINFRA_FWD; do
            printf -- '--- %s -S %s ---\n' "$IPT_BIN" "$ch"
            "$IPT_BIN" -w 5 -S "$ch" 2>/dev/null || echo "  (chain not present)"
        done
        for ch in DEVINFRA_DNS_NAT DEVINFRA_MASQ; do
            printf -- '--- %s -t nat -S %s ---\n' "$IPT_BIN" "$ch"
            "$IPT_BIN" -w 5 -t nat -S "$ch" 2>/dev/null || echo "  (chain not present)"
        done
        if [[ -n "$IPT6_BIN" ]]; then
            for ch in DEVINFRA_OUT6 DEVINFRA_FWD6; do
                printf -- '--- %s -S %s ---\n' "$IPT6_BIN" "$ch"
                "$IPT6_BIN" -w 5 -S "$ch" 2>/dev/null || echo "  (chain not present)"
            done
        fi
    else
        echo "--- firewall rules (DEVINFRA_* / inet devinfra_vpn) ---"
        echo "  (run with sudo to capture live firewall rules)"
    fi
}

# OBS-12: NEVER swallow crashes with `|| true`! Still redact/save partial output, then exit non-zero.
COLLECT_RC=0
run_diag_collection > "$RAW_REPORT" 2>&1 || COLLECT_RC=$?

FINALIZE_ARGS=(--finalize-diag)
[[ "$NO_SAVE" -eq 1 ]] && FINALIZE_ARGS+=(--diag-no-save)
[[ -n "$OUT_PATH" ]] && FINALIZE_ARGS+=("--diag-out=${OUT_PATH}")

if ! python3 -E -s "$UPDATER_BIN" "${FINALIZE_ARGS[@]}" < "$RAW_REPORT"; then
    exit 2
fi

if (( COLLECT_RC != 0 )); then
    echo "[vpn-diag] ERROR: diagnostic collection crashed with exit code ${COLLECT_RC}" >&2
    exit "$COLLECT_RC"
fi

TOTAL_INCOMPLETE="$(cat "$INCOMPLETE_MARKER" 2>/dev/null || echo 0)"
if (( TOTAL_INCOMPLETE > 0 )); then
    exit 2
fi

TOTAL_FAILS="$(cat "$FAIL_MARKER" 2>/dev/null || echo 0)"
if (( TOTAL_FAILS > 0 )); then
    exit 1
fi
exit 0
