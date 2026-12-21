#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Distro-Agnostic Linux Host Adapters (D1, D2, D3, D4, D5)
#
# Provides 4 pluggable OS adapters + environment conflict detectors + shared
# state/file/probe helpers so core VPN scripts stay identical across distros:
#   1. InitAdapter     (systemd | openrc | runit | supervisor)
#   2. DnsAdapter      (systemd-resolved | resolvconf | nat-redirect | direct-file)
#   3. FirewallAdapter (detection: iptables-nft | iptables-legacy | iptables | nftables)
#   4. NotifyAdapter   (dbus-notify | dunst | none)
# ==============================================================================

# Default FHS host paths (all overridable for unit tests or custom distros)
HOST_VPN_ETC_DIR="${HOST_VPN_ETC_DIR:-/etc/devinfra-vpn}"
HOST_VPN_ENV_FILE="${HOST_VPN_ENV_FILE:-${HOST_VPN_ETC_DIR}/vpn.env}"
HOST_VPN_RUN_DIR="${HOST_VPN_RUN_DIR:-/run/devinfra-vpn}"
HOST_VPN_STATE_DIR="${HOST_VPN_STATE_DIR:-/var/lib/devinfra-vpn}"
HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-/usr/local/lib/devinfra-vpn}"
HOST_VPN_LOG_DIR="${HOST_VPN_LOG_DIR:-/var/log/devinfra-vpn}"
HOST_VPN_SINGBOX_UNIT="${HOST_VPN_SINGBOX_UNIT:-devinfra-sing-box.service}"
HOST_VPN_TARGET_UNIT="${HOST_VPN_TARGET_UNIT:-devinfra-vpn.target}"
HOST_VPN_RESOLV_CONF="${HOST_VPN_RESOLV_CONF:-/etc/resolv.conf}"

# ------------------------------------------------------------------------------
# 0. Shared State, Atomic File, TUN, Probe & Env Helpers
# ------------------------------------------------------------------------------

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

# 0-fork TUN presence check (rejects path traversal / empty iface).
is_tun_present() {
    local iface="${1:-}"
    [[ -n "$iface" && "$iface" != */* && "$iface" != "." && "$iface" != ".." && -e "/sys/class/net/${iface}" ]]
}

# Lightweight L7 connectivity check against 204 endpoints (no custom UA).
probe_l7_204() {
    local timeout_s="${1:-4}" url code
    command -v curl >/dev/null 2>&1 || return 1
    for url in "https://www.gstatic.com/generate_204" "https://cp.cloudflare.com/generate_204"; do
        code="$(curl -4 -sS -o /dev/null -w '%{http_code}' --noproxy '*' \
            --connect-timeout 3 --max-time "$timeout_s" "$url" 2>/dev/null || true)"
        [[ "$code" == "200" || "$code" == "204" ]] && return 0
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
    [[ -e "$env_file" && -r "$env_file" ]] || return 0
    if [[ ! -f "$env_file" ]]; then
        echo "[adapters] Refusing to load ${env_file}: not a regular file" >&2
        return 1
    fi

    # ST-1 security gate: single stat call; fail closed when running as root.
    if command -v stat >/dev/null 2>&1; then
        local owner_uid="" perm_oct="" perm_dec
        read -r owner_uid perm_oct < <(stat -L -c '%u %a' "$env_file" 2>/dev/null || true)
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
            if (( (perm_dec & 022) != 0 )); then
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

_init_ctl() {
    local dry_tag="$1" kind="$2" action="$3"
    local backend sb_svc target_svc sup_sb sv_act
    backend="$(detect_init_backend)" || return 1

    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]]; then
        printf '[dry-run] %s backend=%s\n' "$dry_tag" "$backend"
        return 0
    fi

    sb_svc="${HOST_VPN_SINGBOX_UNIT%.service}"
    target_svc="${HOST_VPN_TARGET_UNIT%.target}"
    sup_sb="${sb_svc#devinfra-}"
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
                systemd)    systemctl "$action" "$HOST_VPN_SINGBOX_UNIT" ;;
                openrc)     rc-service "$sb_svc" "$action" ;;
                runit)      sv "$sv_act" "$sb_svc" ;;
                supervisor) supervisorctl "$action" "$sup_sb" ;;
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
                systemd)    systemctl "$action" "$HOST_VPN_TARGET_UNIT" ;;
                openrc)     rc-service "$target_svc" "$action" ;;
                runit)      sv "$sv_act" "${svcs[@]}" ;;
                supervisor)
                    svcs[$([[ "$action" == "stop" ]] && echo 2 || echo 0)]="$sup_sb"
                    supervisorctl "$action" "${svcs[@]}"
                    ;;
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

init_is_singbox_running() {
    local backend sb_svc out
    backend="$(detect_init_backend)" || return 1
    sb_svc="${HOST_VPN_SINGBOX_UNIT%.service}"
    case "$backend" in
        systemd) systemctl is-active --quiet "$HOST_VPN_SINGBOX_UNIT" 2>/dev/null ;;
        openrc)  rc-service "$sb_svc" status >/dev/null 2>&1 ;;
        runit)
            out="$(sv status "$sb_svc" 2>/dev/null)" || return 1
            [[ "$out" =~ ^run: ]]
            ;;
        supervisor)
            out="$(supervisorctl status "${sb_svc#devinfra-}" 2>/dev/null)" || return 1
            [[ "$out" =~ (^|$'\n')[^[:space:]]+[[:space:]]+RUNNING([[:space:]]|$) ]]
            ;;
        none) pgrep -x sing-box >/dev/null 2>&1 ;;
        *)    return 1 ;;
    esac
}

# ------------------------------------------------------------------------------
# 2. DnsAdapter (systemd-resolved | resolvconf | nat-redirect | direct-file)
# ------------------------------------------------------------------------------
_is_managed_resolv_symlink() {
    local path="$1"
    _RESOLV_TARGET="$(readlink -f "$path" 2>/dev/null || true)"
    case "$_RESOLV_TARGET" in
        */systemd/resolve/*|*/NetworkManager/*|*/resolvconf/*) return 0 ;;
    esac
    return 1
}

_resolv_uses_stub() {
    local path="$1" target="" line
    target="$(readlink -f "$path" 2>/dev/null || true)"
    [[ "$target" == *"/systemd/resolve/"* ]] && return 0
    if [[ -f "$path" && -r "$path" ]]; then
        while IFS= read -r line || [[ -n "$line" ]]; do
            line="${line%$'\r'}"
            [[ "$line" =~ ^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.53([[:space:]]|$) ]] && return 0
        done < "$path"
    fi
    return 1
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
    local target=""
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

    if command -v resolvconf >/dev/null 2>&1; then
        case "$target" in
            */systemd/resolve/*|*/NetworkManager/*) ;;
            *) printf 'resolvconf\n'; return 0 ;;
        esac
    fi

    # Transparent iptables/nftables NAT redirect (:53 -> 127.0.0.1:1053) never mutates /etc/resolv.conf
    printf 'nat-redirect\n'
}

dns_activate_tun() {
    local tun_iface="${1:-${VPN_TUN_IFACE:-sing-tun}}"
    local dns_ip="${2:-1.1.1.1}"
    local backend
    backend="$(detect_dns_backend)" || return 1

    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]]; then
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
            # Best-effort per-link hardening (older systemd versions may lack subcommands).
            resolvectl dnsovertls "$tun_iface" no 2>/dev/null || true
            resolvectl mdns "$tun_iface" no 2>/dev/null || true
            resolvectl llmnr "$tun_iface" no 2>/dev/null || true
            resolvectl flush-caches 2>/dev/null || echo "[adapters] Warning: resolvectl flush-caches failed" >&2
            return "$rc"
            ;;
        resolvconf)
            if ! printf 'nameserver %s\n' "$dns_ip" | resolvconf -x -a "${tun_iface}.inet" 2>/dev/null; then
                if ! printf 'nameserver %s\n' "$dns_ip" | resolvconf -a "${tun_iface}.inet"; then
                    echo "[adapters] resolvconf -a ${tun_iface}.inet failed" >&2
                    return 1
                fi
            fi
            ;;
        direct-file)
            if _is_managed_resolv_symlink "$resolv_path"; then
                echo "[adapters] Refusing to overwrite managed symlink (${resolv_path} -> ${_RESOLV_TARGET}); use systemd-resolved or nat-redirect." >&2
                return 0
            fi
            if [[ -f "$resolv_path" && -r "$resolv_path" && ! -s "$orig_file" ]]; then
                mkdir -p "$HOST_VPN_RUN_DIR" || { echo "[adapters] Cannot create ${HOST_VPN_RUN_DIR}" >&2; return 1; }
                cp "$resolv_path" "$orig_file" && chmod 644 "$orig_file" \
                    || { echo "[adapters] Failed to back up ${resolv_path}" >&2; return 1; }
            fi
            write_file_atomic "$resolv_path" "nameserver ${dns_ip}" 0644 \
                || { echo "[adapters] Failed to update ${resolv_path}" >&2; return 1; }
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
    local backend
    backend="$(detect_dns_backend)" || return 1

    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]]; then
        printf '[dry-run] dns_revert_tun backend=%s iface=%s\n' "$backend" "$tun_iface"
        return 0
    fi

    local resolv_path="${HOST_VPN_RESOLV_CONF:-/etc/resolv.conf}"
    local orig_file="${HOST_VPN_RUN_DIR}/resolv.conf.orig"
    case "$backend" in
        systemd-resolved)
            local rc=0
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
                    echo "[adapters] Refusing to overwrite managed symlink (${resolv_path} -> ${_RESOLV_TARGET})." >&2
                    return 0
                fi
                local dir base tmp
                dir="${resolv_path%/*}"
                [[ "$dir" == "$resolv_path" ]] && dir="."
                [[ -n "$dir" ]] || dir="/"
                base="${resolv_path##*/}"
                tmp="$(mktemp "${dir}/.${base}.XXXXXX")" || return 1
                if cp "$orig_file" "$tmp" && chmod 644 "$tmp" && mv -f "$tmp" "$resolv_path"; then
                    rm -f "$orig_file"
                else
                    rm -f "$tmp"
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
# 3. FirewallAdapter Detection (iptables-nft | iptables-legacy | iptables | nftables)
# ------------------------------------------------------------------------------
detect_fw_backend() {
    local requested="${VPN_FW_BACKEND:-auto}"
    if [[ "$requested" != "auto" && -n "$requested" ]]; then
        case "$requested" in
            iptables-nft|iptables-legacy|iptables|nftables|none) printf '%s\n' "$requested"; return 0 ;;
            *) echo "[adapters] Unsupported firewall backend: ${requested}" >&2; return 1 ;;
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
        printf 'nftables\n'
        return 0
    fi

    printf 'none\n'
    return 1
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

# Prints: "<user>|<uid>|<bus_path>|<display>|<wayland_display>" for first active desktop session
discover_desktop_session() {
    local user="" uid="" bus="" disp="" wayland_disp=""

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
                [[ "$cur_state" == "active" || "$cur_state" == "online" ]] || return 1
                [[ -S "/run/user/${mu}/bus" ]] || return 1
                user="$muser"; uid="$mu"; bus="/run/user/${mu}/bus"
                disp="${cur_disp:-$([[ "$cur_type" == "x11" ]] && printf ':0' || true)}"
                return 0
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
        fi
    fi

    # Fallback: scan /run/user/*/bus for first desktop user (UID >= 1000)
    if [[ -z "$uid" ]]; then
        local sock cand_uid cand_user
        for sock in /run/user/*/bus; do
            [[ -S "$sock" ]] || continue
            cand_uid="${sock#/run/user/}"
            cand_uid="${cand_uid%/bus}"
            [[ "$cand_uid" =~ ^[0-9]+$ ]] && (( cand_uid >= 1000 )) || continue
            cand_user="$(id -nu "$cand_uid" 2>/dev/null || true)"
            if [[ -n "$cand_user" ]]; then
                user="$cand_user"; uid="$cand_uid"; bus="$sock"
                break
            fi
        done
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
    local title="$1" body="$2" urgency="${3:-normal}" expire_ms="${4:-8000}"

    [[ "${VPN_GUI_NOTIFICATIONS:-1}" == "1" ]] || return 0
    local backend
    backend="$(detect_notify_backend)" || return 0
    [[ "$backend" != "none" ]] || return 0

    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]]; then
        printf '[dry-run] notify_desktop_user backend=%s urgency=%s title=%s\n' "$backend" "$urgency" "$title"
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

    local -a notify_cmd=(
        timeout 3 "$nbin"
        -a "devinfra-vpn"
        -u "$urgency"
        -t "$expire_ms"
        -h "string:x-canonical-private-synchronous:devinfra-vpn"
        "$title" "$body"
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

# Prints "<iface> <cidr>" for Docker / Podman / CNI / Libvirt bridges on the host
detect_docker_bridges() {
    local ip_output="${VPN_MOCK_IP_ADDR_OUTPUT:-}"
    if [[ -z "$ip_output" ]]; then
        command -v ip >/dev/null 2>&1 || return 0
        ip_output="$(ip -4 -o addr show 2>/dev/null || true)"
    fi
    [[ -n "$ip_output" ]] || return 0

    local line iface cidr i
    local -a f
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        read -ra f <<< "$line"
        iface="${f[1]:-}"
        iface="${iface%%[:@]*}"
        case "$iface" in
            docker0|br-*|podman*|cni*|virbr*)
                cidr=""
                for (( i = 2; i < ${#f[@]} - 1; i++ )); do
                    if [[ "${f[i]}" == "inet" ]]; then
                        cidr="${f[i+1]}"
                        break
                    fi
                done
                [[ -n "$cidr" ]] && printf '%s %s\n' "$iface" "$cidr"
                ;;
        esac
    done <<< "$ip_output"
}

# Prints "<iface>" for foreign VPN/tunnel interfaces (excluding our own sing-tun)
detect_foreign_vpns() {
    local tun_iface="${VPN_TUN_IFACE:-sing-tun}"
    local link_output="${VPN_MOCK_IP_LINK_OUTPUT:-}"
    if [[ -z "$link_output" ]]; then
        command -v ip >/dev/null 2>&1 || return 0
        link_output="$(ip -o link show 2>/dev/null || true)"
    fi
    [[ -n "$link_output" ]] || return 0

    local line iface
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        iface="${line#*: }"
        [[ "$iface" == "$line" ]] && iface="${line#*:}"
        iface="${iface%%[:@]*}"
        iface="${iface#"${iface%%[![:space:]]*}"}"
        [[ -n "$iface" && "$iface" != "$tun_iface" ]] || continue
        case "$iface" in
            tailscale*|wg*|tun*|tap*|nordlynx*|ppp*|zt*|mullvad*|proton*|ovpn*|ipsec*|xfrm*|wt*|awg*|CloudflareWARP*)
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

# Checks whether requested loopback ports are already bound by a foreign process (ST-5).
# Strictly inspects column 5 (Local Address:Port) and ignores our own sing-box /
# vpn-status-server processes so restarts and diagnostics never produce false positives.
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
    if [[ -z "$ss_out" ]]; then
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
