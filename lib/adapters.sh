#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Distro-Agnostic Linux Host Adapters (D1, D2, D3, D4, D5)
#
# Provides 4 pluggable OS adapters + environment conflict detectors + shared
# state/file/probe/validation helpers so core VPN scripts stay identical:
#   1. InitAdapter     (systemd | openrc | runit | supervisor)
#   2. DnsAdapter      (systemd-resolved | resolvconf | nat-redirect | direct-file)
#   3. FirewallAdapter (iptables-nft | iptables-legacy | iptables | nftables-only*)
#      * nftables-only is detected and honestly reported unsupported until Phase 2.
#   4. NotifyAdapter   (dbus-notify | dunst | none)
# ==============================================================================

# Default FHS host paths (all overridable for unit tests or custom distros)
HOST_VPN_ETC_DIR="${HOST_VPN_ETC_DIR:-/etc/host-vpn}"
HOST_VPN_ENV_FILE="${HOST_VPN_ENV_FILE:-${HOST_VPN_ETC_DIR}/vpn.env}"
HOST_VPN_RUN_DIR="${HOST_VPN_RUN_DIR:-/run/host-vpn}"
HOST_VPN_STATE_DIR="${HOST_VPN_STATE_DIR:-/var/lib/host-vpn}"
HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-/usr/local/lib/host-vpn}"
HOST_VPN_LOG_DIR="${HOST_VPN_LOG_DIR:-/var/log/host-vpn}"
HOST_VPN_SINGBOX_UNIT="${HOST_VPN_SINGBOX_UNIT:-host-vpn-sing-box.service}"
HOST_VPN_TARGET_UNIT="${HOST_VPN_TARGET_UNIT:-host-vpn.target}"
HOST_VPN_RESOLV_CONF="${HOST_VPN_RESOLV_CONF:-/etc/resolv.conf}"

# ------------------------------------------------------------------------------
# 0. Shared State, Validation, Atomic File, TUN, Probe & Env Helpers
# ------------------------------------------------------------------------------

# Canonical truthy check matching Python is_truthy(): 1|true|yes|on (NET-M01).
is_truthy() {
    local val="${1:-}"
    val="${val%$'\r'}"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    case "${val,,}" in
        1|true|yes|on) return 0 ;;
        *)             return 1 ;;
    esac
}

is_valid_port() {
    local p="${1:-}"
    [[ "$p" =~ ^[0-9]+$ ]] && (( 10#$p >= 1 && 10#$p <= 65535 ))
}

# Validate Linux interface name (1..15 chars, no slash, dot-traversal, or leading '-').
is_valid_iface() {
    local iface="${1:-}"
    (( ${#iface} >= 1 && ${#iface} <= 15 )) || return 1
    [[ "$iface" =~ ^[a-zA-Z0-9_.-]+$ ]] || return 1
    [[ "$iface" != -* && "$iface" != .* && "$iface" != *..* ]]
}

# Strict IPv4 literal check (4 octets, 0..255, no leading zeros except '0').
is_valid_ipv4() {
    local ip="${1:-}" o1 o2 o3 o4
    [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    o1="${BASH_REMATCH[1]}" o2="${BASH_REMATCH[2]}" o3="${BASH_REMATCH[3]}" o4="${BASH_REMATCH[4]}"
    local oct
    for oct in "$o1" "$o2" "$o3" "$o4"; do
        [[ "$oct" == "0" || "$oct" != 0* ]] || return 1
        (( 10#$oct >= 0 && 10#$oct <= 255 )) || return 1
    done
    return 0
}

# Strict IPv4 or IPv6 literal check (uses Python ipaddress for IPv6 edge cases).
is_valid_ip() {
    local ip="${1:-}"
    [[ -n "$ip" && "$ip" != -* && "$ip" != *[[:space:]]* ]] || return 1
    if is_valid_ipv4 "$ip"; then
        return 0
    fi
    [[ "$ip" == *:* ]] || return 1
    if command -v python3 >/dev/null 2>&1; then
        python3 -c '
import ipaddress, sys
s = sys.argv[1]
try:
    ipaddress.IPv6Address(s)
except Exception:
    sys.exit(1)
' "$ip" >/dev/null 2>&1
        return $?
    fi
    [[ "$ip" =~ ^[0-9a-fA-F:]+$ ]]
}

# Centralized Pango/HTML escaping + control/ANSI stripping for desktop notifications (ADP-10).
sanitize_pango_markup() {
    local s="${1:-}"
    s="${s//$'\r'/ }"
    s="${s//$'\n'/ }"
    s="${s//$'\t'/ }"
    if command -v sed >/dev/null 2>&1; then
        # Use sed (not bash ${//} with '&') to stay safe under Bash 5.2 patsub_replacement
        printf '%s' "$s" | LC_ALL=C sed -E $'s/\x1b\\[[0-9;?]*[ -/]*[@-~]//g; s/[\x01-\x1f\x7f]//g; s/&/\\&amp;/g; s/</\\&lt;/g; s/>/\\&gt;/g'
        return 0
    fi
    local out="" i ch
    for (( i = 0; i < ${#s}; i++ )); do
        ch="${s:i:1}"
        case "$ch" in
            '&') out+='&amp;' ;;
            '<') out+='&lt;' ;;
            '>') out+='&gt;' ;;
            *)   out+="$ch" ;;
        esac
    done
    printf '%s' "$out"
}

# Strip inherited system proxy env vars so internal VPN tooling never loops (D5).
sanitize_proxy_env() {
    unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy
}

# Pure-bash state reader (0 forks): strips CR/LF and surrounding whitespace.
read_state_file() {
    local path="$1" fallback="${2:-}" val="" line
    if [[ -f "$path" && -r "$path" ]]; then
        while IFS= read -r line || [[ -n "$line" ]]; do
            line="${line%$'\r'}"
            val+="${val:+$'\n'}${line}"
        done < "$path"
        val="${val#"${val%%[![:space:]]*}"}"
        val="${val%"${val##*[![:space:]]}"}"
    fi
    printf '%s\n' "${val:-$fallback}"
}

# Atomic single-value file writer (same-dir mktemp + chmod + mv).
write_file_atomic() {
    local path="$1" value="$2" mode="${3:-0644}"
    local dir base tmp
    dir="${path%/*}"
    [[ "$dir" == "$path" ]] && dir="."
    [[ -n "$dir" ]] || dir="/"
    base="${path##*/}"
    mkdir -p "$dir" || return 1
    tmp="$(mktemp "${dir}/.${base}.XXXXXX")" || return 1
    if printf '%s\n' "$value" > "$tmp" && chmod "$mode" "$tmp" && mv -f "$tmp" "$path"; then
        return 0
    fi
    rm -f "$tmp"
    return 1
}

# 0-fork TUN presence check (rejects path traversal / empty iface / invalid names).
is_tun_present() {
    local iface="${1:-}"
    is_valid_iface "$iface" && [[ -e "/sys/class/net/${iface}" ]]
}

# Lightweight L7 connectivity check against configurable 204 endpoints (ADP-13).
# Requires strict HTTP 204 unless VPN_PROBE_ACCEPT_200 is truthy.
probe_l7_204() {
    local timeout_s="${1:-4}" url code accept_200=0
    local urls_raw="${VPN_PROBE_URLS:-https://www.gstatic.com/generate_204 https://cp.cloudflare.com/generate_204}"
    local -a urls=()
    command -v curl >/dev/null 2>&1 || return 1
    is_truthy "${VPN_PROBE_ACCEPT_200:-0}" && accept_200=1
    local IFS=' ,'
    read -r -a urls <<< "$urls_raw"
    unset IFS
    for url in "${urls[@]}"; do
        [[ "$url" == https://* || "$url" == http://* ]] || continue
        code="$(curl -4 -sS -o /dev/null -w '%{http_code}' --noproxy '*' \
            --connect-timeout 3 --max-time "$timeout_s" -- "$url" 2>/dev/null || true)"
        [[ "$code" == "204" ]] && return 0
        (( accept_200 == 1 )) && [[ "$code" == "200" ]] && return 0
    done
    return 1
}

# Allow strictly VPN_* config keys; forbid executable/path/test/dry-run overrides (ST-1).
_is_allowed_vpn_env_key() {
    local key="$1"
    case "$key" in
        VPN_MOCK_*|VPN_ADAPTER_DRY_RUN|*_BIN|*_DIR|*_PATH|*_CMD|*_EXEC|*_HOOK|*_SCRIPT|*_TEST|*_SKIP_VERIFY)
            return 1
            ;;
    esac
    [[ "$key" =~ ^VPN_[A-Z0-9_]+$ ]]
}

# Safe KEY=VALUE env loader (never executes shell commands; caller env wins).
load_host_vpn_env() {
    local env_file="${1:-$HOST_VPN_ENV_FILE}"
    [[ -e "$env_file" || -L "$env_file" ]] || return 0
    if [[ -L "$env_file" ]]; then
        echo "[adapters] Refusing to load ${env_file}: symlinks are disallowed" >&2
        return 1
    fi
    if [[ ! -f "$env_file" ]]; then
        echo "[adapters] Refusing to load ${env_file}: not a regular file" >&2
        return 1
    fi
    [[ -r "$env_file" ]] || {
        if (( EUID == 0 )); then
            echo "[adapters] Refusing to load ${env_file}: not readable" >&2
            return 1
        fi
        return 0
    }

    # ST-1 / CTL-12 security gate: stat without -L; root requires 0600 (no group/other bits).
    if command -v stat >/dev/null 2>&1; then
        local owner_uid="" perm_oct="" perm_dec
        read -r owner_uid perm_oct < <(stat -c '%u %a' "$env_file" 2>/dev/null || true)
        if [[ -z "$owner_uid" || -z "$perm_oct" || ! "$perm_oct" =~ ^[0-7]+$ ]]; then
            if (( EUID == 0 )); then
                echo "[adapters] Refusing to load ${env_file}: stat failed or invalid metadata" >&2
                return 1
            fi
        else
            perm_dec=$(( 8#$perm_oct ))
            if (( EUID == 0 && owner_uid != 0 )); then
                echo "[adapters] Refusing to load ${env_file}: owner UID=${owner_uid} (must be root/0)" >&2
                return 1
            fi
            if (( EUID == 0 && (perm_dec & 077) != 0 )); then
                echo "[adapters] Refusing to load ${env_file}: insecure permissions 0${perm_oct} (must be 0600 root:root)" >&2
                return 1
            fi
            if (( EUID != 0 && (perm_dec & 022) != 0 )); then
                echo "[adapters] Refusing to load ${env_file}: insecure permissions 0${perm_oct} (must not be group/world writable)" >&2
                return 1
            fi
        fi
    elif (( EUID == 0 )); then
        echo "[adapters] Refusing to load ${env_file}: stat unavailable" >&2
        return 1
    fi

    local dq_re='^(([^"\\]|\\.)*)"([[:space:]]*(#.*)?)?$'
    local sq_re="^([^']*)'([[:space:]]*(#.*)?)?$"
    local line key val rest
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        line="${line#"${line%%[![:space:]]*}"}"
        [[ -z "$line" || "${line:0:1}" == "#" || "$line" != *=* ]] && continue

        key="${line%%=*}"
        val="${line#*=}"
        key="${key%"${key##*[![:space:]]}"}"
        if ! _is_allowed_vpn_env_key "$key"; then
            echo "[adapters] Ignoring disallowed env key '${key}' in ${env_file}" >&2
            continue
        fi

        if [[ "$val" == \"* ]]; then
            rest="${val#\"}"
            if [[ "$rest" =~ $dq_re ]]; then
                val="${BASH_REMATCH[1]}"
                val="${val//\\\"/\"}"
                val="${val//\\\\/\\}"
            fi
        elif [[ "$val" == \'* ]]; then
            rest="${val#\'}"
            if [[ "$rest" =~ $sq_re ]]; then
                val="${BASH_REMATCH[1]}"
            fi
        else
            [[ "$val" == \#* ]] && val="" || val="${val%%[[:space:]]#*}"
            val="${val%"${val##*[![:space:]]}"}"
        fi

        [[ -z "${!key+x}" ]] && export "${key}=${val}"
    done < "$env_file"
}

# ------------------------------------------------------------------------------
# 1. InitAdapter (systemd | openrc | runit | supervisor)
# ------------------------------------------------------------------------------
detect_init_backend() {
    local requested="${VPN_INIT_BACKEND:-auto}"
    if [[ "$requested" != "auto" && -n "$requested" ]]; then
        case "$requested" in
            systemd|openrc|runit|supervisor|none) printf '%s\n' "$requested"; return 0 ;;
            *) echo "[adapters] Unsupported init backend: ${requested}" >&2; return 1 ;;
        esac
    fi

    if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
        printf 'systemd\n'
    elif command -v rc-service >/dev/null 2>&1 && [[ -d /run/openrc ]]; then
        printf 'openrc\n'
    elif command -v sv >/dev/null 2>&1 && [[ -d /var/service || -d /etc/service ]]; then
        printf 'runit\n'
    elif command -v supervisorctl >/dev/null 2>&1; then
        printf 'supervisor\n'
    else
        printf 'none\n'
    fi
}

_is_valid_unit_name() {
    local u="${1:-}"
    [[ -n "$u" && "$u" != -* && "$u" =~ ^[a-zA-Z0-9_.@-]+$ ]]
}

_init_ctl() {
    local dry_tag="$1" kind="$2" action="$3"
    local backend sb_svc target_svc sv_act
    backend="$(detect_init_backend)" || return 1

    if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
        printf '[dry-run] %s backend=%s\n' "$dry_tag" "$backend"
        return 0
    fi

    sb_svc="${HOST_VPN_SINGBOX_UNIT%.service}"
    target_svc="${HOST_VPN_TARGET_UNIT%.target}"
    _is_valid_unit_name "$HOST_VPN_SINGBOX_UNIT" && _is_valid_unit_name "$HOST_VPN_TARGET_UNIT" \
        || { echo "[adapters] Invalid unit/service name configured." >&2; return 1; }
    # CM-01: keep supervisor program name identical across Bash and Python (host-vpn-sing-box)
    case "$action" in
        start)   sv_act="up" ;;
        stop)    sv_act="down" ;;
        restart) sv_act="restart" ;;
        *)       return 1 ;;
    esac

    local -a svcs
    case "$kind" in
        singbox)
            case "$backend" in
                systemd)    systemctl "$action" -- "$HOST_VPN_SINGBOX_UNIT" ;;
                openrc)     rc-service "$sb_svc" "$action" ;;
                runit)      sv "$sv_act" "$sb_svc" ;;
                supervisor) supervisorctl "$action" "$sb_svc" ;;
                *)          return 1 ;;
            esac
            ;;
        helpers)
            svcs=("${target_svc}-status" "${target_svc}-watchdog")
            case "$backend" in
                systemd)    systemctl "$action" -- "${target_svc}-status.service" "${target_svc}-watchdog.service" ;;
                openrc)
                    local s rc=0
                    for s in "${svcs[@]}"; do rc-service "$s" "$action" || rc=1; done
                    return "$rc"
                    ;;
                runit)      sv "$sv_act" "${svcs[@]}" ;;
                supervisor) supervisorctl "$action" "${svcs[@]}" ;;
                *)          return 1 ;;
            esac
            ;;
        stack)
            if [[ "$action" == "stop" ]]; then
                svcs=("${target_svc}-watchdog" "${target_svc}-status" "$sb_svc")
            else
                svcs=("$sb_svc" "${target_svc}-status" "${target_svc}-watchdog")
            fi
            case "$backend" in
                systemd)    systemctl "$action" -- "$HOST_VPN_TARGET_UNIT" ;;
                openrc)     rc-service "$target_svc" "$action" ;;
                runit)      sv "$sv_act" "${svcs[@]}" ;;
                supervisor) supervisorctl "$action" "${svcs[@]}" ;;
                *)          return 1 ;;
            esac
            ;;
        *) return 1 ;;
    esac
}

init_restart_singbox() { _init_ctl init_restart_singbox singbox restart; }
init_start_singbox()   { _init_ctl init_start_singbox   singbox start; }
init_stop_singbox()    { _init_ctl init_stop_singbox    singbox stop; }
init_start_stack()     { _init_ctl init_start_stack     stack   start; }
init_stop_stack()      { _init_ctl init_stop_stack      stack   stop; }
init_restart_helpers() { _init_ctl init_restart_helpers helpers restart; }

init_is_singbox_running() {
    local backend sb_svc out
    backend="$(detect_init_backend)" || return 1
    sb_svc="${HOST_VPN_SINGBOX_UNIT%.service}"
    _is_valid_unit_name "$HOST_VPN_SINGBOX_UNIT" || return 1
    case "$backend" in
        systemd) systemctl is-active --quiet -- "$HOST_VPN_SINGBOX_UNIT" 2>/dev/null ;;
        openrc)  rc-service "$sb_svc" status >/dev/null 2>&1 ;;
        runit)
            out="$(sv status "$sb_svc" 2>/dev/null)" || return 1
            [[ "$out" =~ ^run: ]]
            ;;
        supervisor)
            # CM-01: exact unstripped service name host-vpn-sing-box
            out="$(supervisorctl status "$sb_svc" 2>/dev/null)" || return 1
            [[ "$out" =~ (^|$'\n')[^[:space:]]+[[:space:]]+RUNNING([[:space:]]|$) ]]
            ;;
        none)
            # Avoid matching unrelated container sing-box processes (ADP-09)
            pgrep -f -- "^${HOST_VPN_LIB_DIR}/sing-box([[:space:]]|$)" >/dev/null 2>&1
            ;;
        *)    return 1 ;;
    esac
}

# ------------------------------------------------------------------------------
# 2. DnsAdapter (systemd-resolved | resolvconf | nat-redirect | direct-file)
# ------------------------------------------------------------------------------
_is_managed_resolv_symlink() {
    local path="$1" raw_target=""
    _RESOLV_TARGET=""
    if [[ -L "$path" ]]; then
        raw_target="$(readlink "$path" 2>/dev/null || true)"
    fi
    _RESOLV_TARGET="$(readlink -f "$path" 2>/dev/null || printf '%s' "$raw_target")"
    case "$_RESOLV_TARGET" in
        */systemd/resolve/*|*/NetworkManager/*|*/resolvconf/*|*/openresolv/*|*/connman/*|*/dhcpcd/*|*/netconfig/*|*/wicked/*)
            return 0
            ;;
    esac
    case "$raw_target" in
        */systemd/resolve/*|*/NetworkManager/*|*/resolvconf/*|*/openresolv/*|*/connman/*|*/dhcpcd/*|*/netconfig/*|*/wicked/*)
            return 0
            ;;
    esac
    return 1
}

# ADP-04: Return 0 strictly when /etc/resolv.conf uses systemd-resolved's stub resolver
# (127.0.0.53 / 127.0.0.54 ONLY) and never match /run/systemd/resolve/resolv.conf or mixed files.
_resolv_uses_stub() {
    local path="$1" target="" line ns saw_stub=0 saw_other=0
    local -a f
    target="$(readlink -f "$path" 2>/dev/null || true)"
    case "$target" in
        */systemd/resolve/resolv.conf)
            return 1
            ;;
    esac
    if [[ -f "$path" && -r "$path" ]]; then
        while IFS= read -r line || [[ -n "$line" ]]; do
            line="${line%$'\r'}"
            line="${line%%#*}"
            read -ra f <<< "$line"
            [[ "${f[0]:-}" == "nameserver" ]] || continue
            ns="${f[1]:-}"
            [[ -n "$ns" ]] || continue
            if [[ "$ns" == "127.0.0.53" || "$ns" == "127.0.0.54" ]]; then
                saw_stub=1
            else
                saw_other=1
            fi
        done < "$path"
        (( saw_stub == 1 && saw_other == 0 )) && return 0
        return 1
    fi
    [[ "$target" == *"/systemd/resolve/stub-resolv.conf" ]]
}

detect_dns_backend() {
    local requested="${VPN_DNS_BACKEND:-auto}"
    if [[ "$requested" != "auto" && -n "$requested" ]]; then
        case "$requested" in
            systemd-resolved|resolvconf|nat-redirect|direct-file) printf '%s\n' "$requested"; return 0 ;;
            *) echo "[adapters] Unsupported DNS backend: ${requested}" >&2; return 1 ;;
        esac
    fi

    local resolv_path="${HOST_VPN_RESOLV_CONF:-/etc/resolv.conf}"
    local target="" rc_bin="" rc_real=""
    [[ -e "$resolv_path" || -L "$resolv_path" ]] && target="$(readlink -f "$resolv_path" 2>/dev/null || true)"

    if command -v resolvectl >/dev/null 2>&1 \
        && command -v systemctl >/dev/null 2>&1 \
        && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        if [[ ! -e "$resolv_path" && ! -L "$resolv_path" ]] || _resolv_uses_stub "$resolv_path"; then
            printf 'systemd-resolved\n'
            return 0
        fi
        echo "[adapters] systemd-resolved is active but ${resolv_path} does not use its stub; falling back." >&2
    fi

    # ADP-05: detect /usr/sbin/resolvconf -> ../bin/resolvectl compat shim via readlink -f
    rc_bin="$(command -v resolvconf 2>/dev/null || true)"
    if [[ -n "$rc_bin" ]]; then
        rc_real="$(readlink -f "$rc_bin" 2>/dev/null || printf '%s' "$rc_bin")"
        if [[ "${rc_real##*/}" == "resolvectl" ]]; then
            if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved 2>/dev/null && _resolv_uses_stub "$resolv_path"; then
                printf 'systemd-resolved\n'
                return 0
            fi
            echo "[adapters] Skipping resolvconf compat shim (${rc_bin} -> ${rc_real}); falling back to nat-redirect." >&2
        else
            case "$target" in
                */systemd/resolve/*|*/NetworkManager/*|*/connman/*|*/dhcpcd/*|*/netconfig/*|*/wicked/*) ;;
                *) printf 'resolvconf\n'; return 0 ;;
            esac
        fi
    fi

    # Transparent iptables/nftables NAT redirect (:53 -> 127.0.0.1:1053) never mutates /etc/resolv.conf
    printf 'nat-redirect\n'
}

_list_physical_links() {
    command -v ip >/dev/null 2>&1 || return 0
    local tun_iface="$1" line iface
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        iface="${line#*: }"
        iface="${iface%%[:@]*}"
        iface="${iface#"${iface%%[![:space:]]*}"}"
        is_valid_iface "$iface" || continue
        [[ "$iface" == "lo" || "$iface" == "$tun_iface" ]] && continue
        case "$iface" in
            docker*|br-*|podman*|cni*|virbr*|lxdbr*|incusbr*|lxcbr*|vboxnet*|vmnet*|mpqemubr*|veth*|tailscale*|wg*|tun*|tap*)
                continue
                ;;
        esac
        if [[ -e "/sys/class/net/${iface}/device" ]] || [[ "$iface" =~ ^(en|eth|wl|ww) ]]; then
            printf '%s\n' "$iface"
        fi
    done < <(ip -o link show 2>/dev/null || true)
}

_parse_resolvectl_setting() {
    local out="${1:-}"
    case "${out,,}" in
        *": resolve"*) printf 'resolve\n' ;;
        *": yes"*)     printf 'yes\n' ;;
        *": no"*)      printf 'no\n' ;;
        *)             printf '\n' ;;
    esac
}

_harden_physical_resolved_links() {
    local tun_iface="$1"
    local state_file="${HOST_VPN_RUN_DIR}/resolved-link-hardening.state"
    local link mdns_val llmnr_val droute_val saved=""
    local -a links=()
    mapfile -t links < <(_list_physical_links "$tun_iface")
    (( ${#links[@]} > 0 )) || return 0

    if [[ ! -s "$state_file" ]]; then
        for link in "${links[@]}"; do
            mdns_val="$(_parse_resolvectl_setting "$(resolvectl mdns "$link" 2>/dev/null || true)")"
            llmnr_val="$(_parse_resolvectl_setting "$(resolvectl llmnr "$link" 2>/dev/null || true)")"
            droute_val="$(_parse_resolvectl_setting "$(resolvectl default-route "$link" 2>/dev/null || true)")"
            saved+="${link}|${mdns_val}|${llmnr_val}|${droute_val}"$'\n'
        done
        saved="${saved%$'\n'}"
        [[ -n "$saved" ]] && write_file_atomic "$state_file" "$saved" 0644 || true
    fi

    for link in "${links[@]}"; do
        resolvectl mdns "$link" no 2>/dev/null || true
        resolvectl llmnr "$link" no 2>/dev/null || true
        resolvectl default-route "$link" false 2>/dev/null || true
    done
}

_restore_physical_resolved_links() {
    local state_file="${HOST_VPN_RUN_DIR}/resolved-link-hardening.state"
    [[ -f "$state_file" && -r "$state_file" ]] || return 0
    local link mdns_val llmnr_val droute_val
    while IFS='|' read -r link mdns_val llmnr_val droute_val || [[ -n "$link" ]]; do
        is_valid_iface "$link" || continue
        [[ -e "/sys/class/net/${link}" ]] || continue
        [[ "$mdns_val" =~ ^(yes|no|resolve)$ ]] && resolvectl mdns "$link" "$mdns_val" 2>/dev/null || true
        [[ "$llmnr_val" =~ ^(yes|no|resolve)$ ]] && resolvectl llmnr "$link" "$llmnr_val" 2>/dev/null || true
        [[ "$droute_val" =~ ^(yes|no)$ ]] && resolvectl default-route "$link" "$droute_val" 2>/dev/null || true
    done < "$state_file"
    rm -f "$state_file"
}

_warn_if_immutable_file() {
    local path="$1" attrs=""
    command -v lsattr >/dev/null 2>&1 || return 0
    attrs="$(lsattr -d "$path" 2>/dev/null | awk '{print $1}' || true)"
    [[ "$attrs" == *i* ]] && echo "[adapters] Hint: ${path} has immutable flag (+i); run 'chattr -i ${path}' if intended." >&2 || true
}

dns_activate_tun() {
    local tun_iface="${1:-${VPN_TUN_IFACE:-sing-tun}}"
    local dns_ip="${2:-1.1.1.1}"
    is_valid_iface "$tun_iface" || { echo "[adapters] dns_activate_tun: invalid interface '${tun_iface}'" >&2; return 1; }
    is_valid_ip "$dns_ip" || { echo "[adapters] dns_activate_tun: invalid DNS IP '${dns_ip}'" >&2; return 1; }

    local backend
    backend="$(detect_dns_backend)" || return 1

    if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
        printf '[dry-run] dns_activate_tun backend=%s iface=%s dns=%s\n' "$backend" "$tun_iface" "$dns_ip"
        return 0
    fi

    local resolv_path="${HOST_VPN_RESOLV_CONF:-/etc/resolv.conf}"
    local orig_file="${HOST_VPN_RUN_DIR}/resolv.conf.orig"
    case "$backend" in
        systemd-resolved)
            if ! is_tun_present "$tun_iface"; then
                echo "[adapters] dns_activate_tun: interface '${tun_iface}' not present" >&2
                return 1
            fi
            local rc=0
            resolvectl dns "$tun_iface" "$dns_ip" || { echo "[adapters] resolvectl dns failed for ${tun_iface}" >&2; rc=1; }
            resolvectl domain "$tun_iface" '~.' || { echo "[adapters] resolvectl domain failed for ${tun_iface}" >&2; rc=1; }
            resolvectl default-route "$tun_iface" true || { echo "[adapters] resolvectl default-route failed for ${tun_iface}" >&2; rc=1; }
            # Keep DoT disabled on sing-tun (sing-box handles upstream DoH after hijack)
            resolvectl dnsovertls "$tun_iface" no 2>/dev/null || true
            resolvectl mdns "$tun_iface" no 2>/dev/null || true
            resolvectl llmnr "$tun_iface" no 2>/dev/null || true
            # ADP-06: harden physical links (mDNS/LLMNR/default-route) with revert state
            _harden_physical_resolved_links "$tun_iface"
            resolvectl flush-caches 2>/dev/null || echo "[adapters] Warning: resolvectl flush-caches failed" >&2
            return "$rc"
            ;;
        resolvconf)
            if ! printf 'nameserver %s\n' "$dns_ip" | resolvconf -x -a "${tun_iface}.inet" 2>/dev/null; then
                if ! printf 'nameserver %s\n' "$dns_ip" | resolvconf -a "${tun_iface}.inet"; then
                    echo "[adapters] resolvconf -a ${tun_iface}.inet failed" >&2
                    return 1
                fi
                # Warn if Debian resolvconf merged other nameservers ahead of sing-tun.inet (ADP-05)
                if [[ -r "$resolv_path" ]] && grep -Eq "^[[:space:]]*nameserver[[:space:]]+" "$resolv_path"; then
                    local mixed_ns=""
                    mixed_ns="$(grep -E '^[[:space:]]*nameserver[[:space:]]+' "$resolv_path" | awk '{print $2}' | grep -vxF "$dns_ip" || true)"
                    if [[ -n "$mixed_ns" ]]; then
                        echo "[adapters] WARNING: resolvconf merged non-VPN nameservers alongside ${dns_ip}: $(tr '\n' ' ' <<< "$mixed_ns")" >&2
                    fi
                fi
            fi
            ;;
        direct-file)
            # ADP-07: MUST return non-zero when refusing managed symlink overwrite
            if _is_managed_resolv_symlink "$resolv_path"; then
                echo "[adapters] Refusing to overwrite managed symlink (${resolv_path} -> ${_RESOLV_TARGET}); use systemd-resolved or nat-redirect." >&2
                return 1
            fi
            # ADP-15: atomic backup; avoid overwriting original with our own sentinel
            if [[ -f "$resolv_path" && -r "$resolv_path" && ! -s "$orig_file" ]]; then
                local cur_content=""
                cur_content="$(read_state_file "$resolv_path" "")"
                if [[ "$cur_content" != "nameserver ${dns_ip}" ]]; then
                    mkdir -p "$HOST_VPN_RUN_DIR" || { echo "[adapters] Cannot create ${HOST_VPN_RUN_DIR}" >&2; return 1; }
                    local btmp
                    btmp="$(mktemp "${HOST_VPN_RUN_DIR}/.resolv.conf.orig.XXXXXX")" || { echo "[adapters] Failed to create temp backup" >&2; return 1; }
                    if cp "$resolv_path" "$btmp" && chmod 0644 "$btmp" && mv -f "$btmp" "$orig_file"; then
                        :
                    else
                        rm -f "$btmp"
                        echo "[adapters] Failed to back up ${resolv_path}" >&2
                        return 1
                    fi
                fi
            fi
            if ! write_file_atomic "$resolv_path" "nameserver ${dns_ip}" 0644; then
                _warn_if_immutable_file "$resolv_path"
                echo "[adapters] Failed to update ${resolv_path}" >&2
                return 1
            fi
            ;;
        nat-redirect)
            return 0
            ;;
        *)
            echo "[adapters] Unsupported DNS backend: ${backend}" >&2
            return 1
            ;;
    esac
}

dns_revert_tun() {
    local tun_iface="${1:-${VPN_TUN_IFACE:-sing-tun}}"
    is_valid_iface "$tun_iface" || { echo "[adapters] dns_revert_tun: invalid interface '${tun_iface}'" >&2; return 1; }

    local backend
    backend="$(detect_dns_backend)" || return 1

    if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
        printf '[dry-run] dns_revert_tun backend=%s iface=%s\n' "$backend" "$tun_iface"
        return 0
    fi

    local resolv_path="${HOST_VPN_RESOLV_CONF:-/etc/resolv.conf}"
    local orig_file="${HOST_VPN_RUN_DIR}/resolv.conf.orig"
    case "$backend" in
        systemd-resolved)
            local rc=0
            _restore_physical_resolved_links
            if ! resolvectl revert "$tun_iface" 2>/dev/null && is_tun_present "$tun_iface"; then
                echo "[adapters] resolvectl revert failed for ${tun_iface}" >&2
                rc=1
            fi
            resolvectl flush-caches 2>/dev/null || echo "[adapters] Warning: resolvectl flush-caches failed" >&2
            return "$rc"
            ;;
        resolvconf)
            resolvconf -d "${tun_iface}.inet" || { echo "[adapters] Warning: resolvconf -d ${tun_iface}.inet failed" >&2; return 1; }
            ;;
        direct-file)
            if [[ -s "$orig_file" ]]; then
                if _is_managed_resolv_symlink "$resolv_path"; then
                    rm -f "$orig_file"
                    echo "[adapters] Refusing to overwrite managed symlink (${resolv_path} -> ${_RESOLV_TARGET}); removed stale backup." >&2
                    return 1
                fi
                local dir base tmp
                dir="${resolv_path%/*}"
                [[ "$dir" == "$resolv_path" ]] && dir="."
                [[ -n "$dir" ]] || dir="/"
                base="${resolv_path##*/}"
                tmp="$(mktemp "${dir}/.${base}.XXXXXX")" || return 1
                if cp "$orig_file" "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$resolv_path"; then
                    rm -f "$orig_file"
                else
                    rm -f "$tmp"
                    _warn_if_immutable_file "$resolv_path"
                    echo "[adapters] Failed to restore ${resolv_path}" >&2
                    return 1
                fi
            fi
            ;;
        nat-redirect)
            return 0
            ;;
        *)
            echo "[adapters] Unsupported DNS backend: ${backend}" >&2
            return 1
            ;;
    esac
}

# ------------------------------------------------------------------------------
# 3. FirewallAdapter Detection (D3: iptables-nft supported; nftables-only honest)
# ------------------------------------------------------------------------------
detect_fw_backend() {
    local requested="${VPN_FW_BACKEND:-auto}"
    if [[ "$requested" != "auto" && -n "$requested" ]]; then
        case "$requested" in
            iptables-nft|iptables-legacy|iptables)
                printf '%s\n' "$requested"
                return 0
                ;;
            nftables|nftables-only)
                echo "[adapters] WARNING: nftables-only backend is unsupported until Phase 2 (requires iptables-nft/iptables-legacy/iptables)." >&2
                printf 'nftables-only\n'
                return 0
                ;;
            none)
                printf 'none\n'
                return 1
                ;;
            *)
                echo "[adapters] Unsupported firewall backend: ${requested}" >&2
                return 1
                ;;
        esac
    fi

    local bin
    for bin in iptables-nft iptables-legacy iptables; do
        if command -v "$bin" >/dev/null 2>&1; then
            printf '%s\n' "$bin"
            return 0
        fi
    done

    if command -v nft >/dev/null 2>&1; then
        echo "[adapters] WARNING: nftables-only host detected; native nftables backend is unsupported until Phase 2." >&2
        printf 'nftables-only\n'
        return 0
    fi

    printf 'none\n'
    return 1
}

# Returns 0 strictly for firewall backends implemented in Phase 1.
fw_backend_is_supported() {
    local backend="${1:-}"
    [[ -n "$backend" ]] || backend="$(detect_fw_backend 2>/dev/null || echo none)"
    case "$backend" in
        iptables-nft|iptables-legacy|iptables) return 0 ;;
        *) return 1 ;;
    esac
}

# ADP-02: Detect active host firewall managers (UFW / firewalld) for coexistence warnings.
detect_host_firewalls() {
    local ufw_out="" fwd_backend=""
    if command -v ufw >/dev/null 2>&1; then
        if (( EUID == 0 )); then
            ufw_out="$(ufw status 2>/dev/null | head -n 1 || true)"
            [[ "$ufw_out" == *"Status: active"* ]] && printf 'ufw:active\n'
        elif command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet ufw 2>/dev/null; then
            printf 'ufw:active\n'
        fi
    fi

    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        if [[ -r /etc/firewalld/firewalld.conf ]]; then
            fwd_backend="$(grep -E '^[[:space:]]*FirewallBackend=' /etc/firewalld/firewalld.conf | tail -n 1 | cut -d= -f2- | tr -d '[:space:]' || true)"
        fi
        printf 'firewalld:active(%s)\n' "${fwd_backend:-unknown}"
    elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        printf 'firewalld:active(unknown)\n'
    fi
}

# ------------------------------------------------------------------------------
# 4. NotifyAdapter (dbus-notify | dunst | none) — Native Desktop Alerts (D3)
# ------------------------------------------------------------------------------
detect_notify_backend() {
    local requested="${VPN_NOTIFY_BACKEND:-auto}"
    if [[ "$requested" != "auto" && -n "$requested" ]]; then
        case "$requested" in
            dbus-notify|dunst|none) printf '%s\n' "$requested"; return 0 ;;
            *) echo "[adapters] Unsupported notify backend: ${requested}" >&2; return 1 ;;
        esac
    fi

    if command -v notify-send >/dev/null 2>&1; then
        printf 'dbus-notify\n'
    elif command -v dunstify >/dev/null 2>&1; then
        printf 'dunst\n'
    else
        printf 'none\n'
    fi
}

# Prints: "<user>|<uid>|<bus_path>|<display>|<wayland_display>" (prefers active over online; ADP-14)
discover_desktop_session() {
    local user="" uid="" bus="" disp="" wayland_disp=""
    local online_user="" online_uid="" online_bus="" online_disp=""

    if command -v loginctl >/dev/null 2>&1; then
        local sid s_uid s_user _rest
        local -a sids=()
        local -A sid_uid=() sid_user=()
        while read -r sid s_uid s_user _rest; do
            [[ -n "$sid" && "$s_uid" =~ ^[0-9]+$ ]] || continue
            (( s_uid >= 1000 )) || continue
            sids+=("$sid")
            sid_uid["$sid"]="$s_uid"
            sid_user["$sid"]="$s_user"
        done < <(loginctl list-sessions --no-legend 2>/dev/null || true)

        if [[ ${#sids[@]} -gt 0 ]]; then
            local line cur_id="" cur_type="" cur_state="" cur_disp=""
            _match_session_stanza() {
                [[ -n "$cur_id" ]] || return 1
                local mu="${sid_uid[$cur_id]:-}" muser="${sid_user[$cur_id]:-}"
                [[ -n "$mu" && -n "$muser" ]] || return 1
                [[ "$cur_type" == "x11" || "$cur_type" == "wayland" ]] || return 1
                [[ -S "/run/user/${mu}/bus" ]] || return 1
                local mdisp="${cur_disp:-$([[ "$cur_type" == "x11" ]] && printf ':0' || true)}"
                if [[ "$cur_state" == "active" ]]; then
                    user="$muser"; uid="$mu"; bus="/run/user/${mu}/bus"; disp="$mdisp"
                    return 0
                elif [[ "$cur_state" == "online" && -z "$online_uid" ]]; then
                    online_user="$muser"; online_uid="$mu"; online_bus="/run/user/${mu}/bus"; online_disp="$mdisp"
                fi
                return 1
            }
            while IFS= read -r line || [[ -n "$line" ]]; do
                if [[ -z "$line" ]]; then
                    _match_session_stanza && break
                    cur_id=""; cur_type=""; cur_state=""; cur_disp=""
                    continue
                fi
                case "$line" in
                    Id=*)      cur_id="${line#Id=}" ;;
                    Type=*)    cur_type="${line#Type=}" ;;
                    State=*)   cur_state="${line#State=}" ;;
                    Display=*) cur_disp="${line#Display=}" ;;
                esac
            done < <(loginctl show-session "${sids[@]}" -p Id -p Type -p State -p Display 2>/dev/null || true)
            [[ -n "$uid" ]] || _match_session_stanza || true
            unset -f _match_session_stanza
            if [[ -z "$uid" && -n "$online_uid" ]]; then
                user="$online_user"; uid="$online_uid"; bus="$online_bus"; disp="$online_disp"
            fi
        fi
    fi

    # Fallback: scan /run/user/*/bus verifying socket owner UID & graphical display (ADP-14)
    if [[ -z "$uid" ]]; then
        local sock cand_uid cand_user sock_owner="" xsock xowner=""
        local fb_user="" fb_uid="" fb_bus="" fb_disp=""
        for sock in /run/user/*/bus; do
            [[ -S "$sock" ]] || continue
            cand_uid="${sock#/run/user/}"
            cand_uid="${cand_uid%/bus}"
            [[ "$cand_uid" =~ ^[0-9]+$ ]] && (( cand_uid >= 1000 )) || continue
            if command -v stat >/dev/null 2>&1; then
                sock_owner="$(stat -c '%u' "$sock" 2>/dev/null || true)"
                [[ "$sock_owner" == "$cand_uid" ]] || continue
            fi
            cand_user="$(id -nu "$cand_uid" 2>/dev/null || true)"
            [[ -n "$cand_user" ]] || continue
            local has_wl=0 found_disp=""
            local wcand
            for wcand in "/run/user/${cand_uid}"/wayland-[0-9]*; do
                if [[ -S "$wcand" ]]; then has_wl=1; break; fi
            done
            for xsock in /tmp/.X11-unix/X[0-9]*; do
                [[ -S "$xsock" ]] || continue
                if command -v stat >/dev/null 2>&1; then
                    xowner="$(stat -c '%u' "$xsock" 2>/dev/null || true)"
                    [[ "$xowner" == "$cand_uid" ]] || continue
                fi
                found_disp=":${xsock##*/X}"
                break
            done
            if (( has_wl == 1 )) || [[ -n "$found_disp" ]]; then
                user="$cand_user"; uid="$cand_uid"; bus="$sock"; disp="$found_disp"
                break
            elif [[ -z "$fb_uid" ]]; then
                fb_user="$cand_user"; fb_uid="$cand_uid"; fb_bus="$sock"
            fi
        done
        if [[ -z "$uid" && -n "$fb_uid" ]]; then
            user="$fb_user"; uid="$fb_uid"; bus="$fb_bus"; disp="$fb_disp"
        fi
    fi

    [[ -n "$user" && -n "$uid" && -n "$bus" ]] || return 1

    local wsock
    for wsock in "/run/user/${uid}"/wayland-[0-9]*; do
        if [[ -S "$wsock" ]]; then
            wayland_disp="${wsock##*/}"
            break
        fi
    done

    printf '%s|%s|%s|%s|%s\n' "$user" "$uid" "$bus" "$disp" "$wayland_disp"
}

notify_desktop_user() {
    local title="${1:-}" body="${2:-}" urgency="${3:-normal}" expire_ms="${4:-8000}"

    is_truthy "${VPN_GUI_NOTIFICATIONS:-1}" || return 0
    local backend
    backend="$(detect_notify_backend)" || return 0
    [[ "$backend" != "none" ]] || return 0

    case "$urgency" in
        low|normal|critical) ;;
        *) urgency="normal" ;;
    esac
    [[ "$expire_ms" =~ ^[0-9]+$ ]] || expire_ms="8000"

    # ADP-10: centralized Pango/HTML escaping + control/ANSI stripping before display
    local safe_title safe_body
    safe_title="$(sanitize_pango_markup "$title")"
    safe_body="$(sanitize_pango_markup "$body")"

    if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
        printf '[dry-run] notify_desktop_user backend=%s urgency=%s title=%s body=%s\n' \
            "$backend" "$urgency" "$safe_title" "$safe_body"
        return 0
    fi

    local session=""
    session="$(discover_desktop_session 2>/dev/null || true)"
    [[ -n "$session" ]] || return 0

    local user uid bus disp wayland_disp
    IFS='|' read -r user uid bus disp wayland_disp <<< "$session"

    local nbin="notify-send"
    if [[ "$backend" == "dunst" ]] || { ! command -v notify-send >/dev/null 2>&1 && command -v dunstify >/dev/null 2>&1; }; then
        nbin="dunstify"
    fi
    command -v "$nbin" >/dev/null 2>&1 || return 0

    local -a env_args=(
        "XDG_RUNTIME_DIR=/run/user/${uid}"
        "DBUS_SESSION_BUS_ADDRESS=unix:path=${bus}"
    )
    [[ -n "$disp" ]] && env_args+=("DISPLAY=${disp}")
    [[ -n "$wayland_disp" ]] && env_args+=("WAYLAND_DISPLAY=${wayland_disp}")

    # ADP-10: '--' prevents title/body starting with '-' from being parsed as CLI flags
    local -a notify_cmd=(
        timeout 3 "$nbin"
        -a "host-vpn"
        -u "$urgency"
        -t "$expire_ms"
        -h "string:x-canonical-private-synchronous:host-vpn"
        -- "$safe_title" "$safe_body"
    )

    if (( EUID == uid )); then
        env "${env_args[@]}" "${notify_cmd[@]}" >/dev/null 2>&1 || true
    elif command -v runuser >/dev/null 2>&1; then
        runuser -u "$user" -- env "${env_args[@]}" "${notify_cmd[@]}" >/dev/null 2>&1 || true
    elif command -v su >/dev/null 2>&1; then
        su -s /bin/sh "$user" -c 'exec env "$@"' _ "${env_args[@]}" "${notify_cmd[@]}" >/dev/null 2>&1 || true
    fi
}

# ------------------------------------------------------------------------------
# 5. Environment & Coexistence Detectors (D5: Docker, Foreign VPNs, System Proxy)
# ------------------------------------------------------------------------------

# Prints "<iface> <cidr>" for container/VM bridges (ADP-03; excludes br-lan, includes IPv6).
detect_docker_bridges() {
    local ip_output="${VPN_MOCK_IP_ADDR_OUTPUT:-}"
    if [[ -z "$ip_output" ]]; then
        command -v ip >/dev/null 2>&1 || return 0
        ip_output="$(ip -4 -o addr show 2>/dev/null || true)"
        local ip6_output=""
        ip6_output="$(ip -6 -o addr show scope global 2>/dev/null || true)"
        [[ -n "$ip6_output" ]] && ip_output+="${ip_output:+$'\n'}${ip6_output}"
    fi
    [[ -n "$ip_output" ]] || return 0

    local line iface cidr i
    local -a f
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        read -ra f <<< "$line"
        iface="${f[1]:-}"
        iface="${iface%%[:@]*}"
        # Explicitly exclude host physical LAN bridge br-lan (ADP-03)
        [[ "$iface" == "br-lan" ]] && continue
        case "$iface" in
            docker*|br-*|podman*|cni*|virbr*|lxdbr*|incusbr*|lxcbr*|vboxnet*|vmnet*|mpqemubr*)
                cidr=""
                for (( i = 2; i < ${#f[@]} - 1; i++ )); do
                    if [[ "${f[i]}" == "inet" || "${f[i]}" == "inet6" ]]; then
                        cidr="${f[i+1]}"
                        break
                    fi
                done
                if [[ -n "$cidr" && "${cidr,,}" != fe80:* ]]; then
                    printf '%s %s\n' "$iface" "$cidr"
                fi
                ;;
        esac
    done <<< "$ip_output"
}

# Prints "<iface>" for UP foreign VPN/tunnel interfaces (excluding our own sing-tun; ADP-08).
detect_foreign_vpns() {
    local tun_iface="${VPN_TUN_IFACE:-sing-tun}"
    local link_output="${VPN_MOCK_IP_LINK_OUTPUT:-}"
    if [[ -z "$link_output" ]]; then
        command -v ip >/dev/null 2>&1 || return 0
        link_output="$(ip -o link show 2>/dev/null || true)"
    fi
    [[ -n "$link_output" ]] || return 0

    local line iface flags
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        # ADP-08: require IFF_UP inside <...> flags (handles wg/tailscale state UNKNOWN while UP)
        if [[ "$line" =~ \<([^>]*)\> ]]; then
            flags=",${BASH_REMATCH[1]},"
            [[ "$flags" == *",UP,"* ]] || continue
        else
            continue
        fi
        iface="${line#*: }"
        [[ "$iface" == "$line" ]] && iface="${line#*:}"
        iface="${iface%%[:@]*}"
        iface="${iface#"${iface%%[![:space:]]*}"}"
        [[ -n "$iface" && "$iface" != "$tun_iface" ]] || continue
        # Avoid false-positive dummy kernel tunl0
        [[ "$iface" =~ ^tunl[0-9]*$ ]] && continue
        case "$iface" in
            tailscale*|wg*|tun*|tap*|nordlynx*|ppp*|zt*|mullvad*|proton*|ovpn*|ipsec*|xfrm*|wt[0-9]*|awg*|CloudflareWARP*|nebula*|cscotun*|gpd*)
                printf '%s\n' "$iface"
                ;;
        esac
    done <<< "$link_output"
}

# Prints detected system/environment proxy variables or GNOME/KDE proxy mode
detect_system_proxies() {
    local var val
    for var in HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy; do
        val="${!var:-}"
        [[ -n "$val" ]] && printf 'env:%s=%s\n' "$var" "$val"
    done

    if command -v gsettings >/dev/null 2>&1; then
        local gmode=""
        gmode="$(gsettings get org.gnome.system.proxy mode 2>/dev/null || true)"
        gmode="${gmode//\'/}"
        [[ -n "$gmode" && "$gmode" != "none" ]] && printf 'gnome:mode=%s\n' "$gmode"
    fi

    local kde_rc="${HOME:-/root}/.config/kioslaverc"
    if [[ -r "$kde_rc" ]]; then
        local k ktype=""
        while IFS='=' read -r k val || [[ -n "$k" ]]; do
            if [[ "$k" == "ProxyType" ]]; then
                ktype="${val%$'\r'}"
                break
            fi
        done < "$kde_rc"
        [[ -n "$ktype" && "$ktype" != "0" ]] && printf 'kde:ProxyType=%s\n' "$ktype"
    fi
}

# Checks whether requested loopback ports are already bound by a foreign process (ST-5 / ADP-12).
detect_port_conflicts() {
    local ports=("$@")
    if [[ ${#ports[@]} -eq 0 ]]; then
        ports=(
            "${VPN_CLASH_PORT:-9090}"
            "${VPN_STATUS_PORT:-9099}"
            "${VPN_MIXED_PORT:-2080}"
            "${VPN_DNS_LISTEN_PORT:-1053}"
        )
    fi

    local ss_out="${VPN_MOCK_SS_OUTPUT:-}"
    local is_mock=0
    if [[ -n "$ss_out" ]]; then
        is_mock=1
    else
        command -v ss >/dev/null 2>&1 || return 0
        ss_out="$(ss -Hlnptu 2>/dev/null || true)"
    fi
    [[ -n "$ss_out" ]] || return 0

    local wanted=" ${ports[*]} "
    local proc_re='"([^"]+)",pid=([0-9]+)'
    local line local_addr lport rest p_name p_pid conflict_name saw_own cmdline
    local -a f _cmd
    local -A seen_ports=()

    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        read -ra f <<< "$line"
        local_addr="${f[4]:-}"
        [[ "$local_addr" == *:* ]] || continue
        lport="${local_addr##*:}"
        [[ "$lport" =~ ^[0-9]+$ && "$wanted" == *" ${lport} "* ]] || continue

        rest="${f[*]:6}"
        # ADP-12: when non-root ss omits process metadata, avoid false-positive conflict reports
        if [[ -z "$rest" && "$is_mock" -eq 0 && "$EUID" -ne 0 ]]; then
            echo "[adapters] Note: ss omitted owner info for port ${lport} (non-root); skipping unverified conflict." >&2
            continue
        fi

        conflict_name=""
        saw_own=0
        while [[ "$rest" =~ $proc_re ]]; do
            p_name="${BASH_REMATCH[1]}"
            p_pid="${BASH_REMATCH[2]}"
            rest="${rest#*"${BASH_REMATCH[0]}"}"

            case "$p_name" in
                sing-box|vpn-status-serv*)
                    saw_own=1
                    continue
                    ;;
                python*)
                    if [[ -n "$p_pid" && -r "/proc/${p_pid}/cmdline" ]]; then
                        _cmd=()
                        mapfile -d '' -t _cmd < "/proc/${p_pid}/cmdline" 2>/dev/null || true
                        cmdline="${_cmd[*]}"
                        if [[ "$cmdline" == *"vpn-status-server.py"* ]]; then
                            saw_own=1
                            continue
                        fi
                    fi
                    ;;
            esac

            [[ -z "$conflict_name" ]] && conflict_name="$p_name"
        done

        [[ -z "$conflict_name" && "$saw_own" == "1" ]] && continue

        if [[ -z "${seen_ports[$lport]+x}" ]]; then
            seen_ports[$lport]=1
            if [[ -n "$conflict_name" ]]; then
                printf '%s:%s\n' "$lport" "$conflict_name"
            else
                printf '%s\n' "$lport"
            fi
        fi
    done <<< "$ss_out"
}
