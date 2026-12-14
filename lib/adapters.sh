#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Distro-Agnostic Linux Host Adapters (D1, D2, D3, D4, D5)
#
# Provides 4 pluggable OS adapters + environment conflict detectors so core VPN
# scripts stay identical across Ubuntu, Debian, Fedora, Arch, openSUSE, Alpine,
# and Void Linux:
#   1. InitAdapter     (systemd | openrc | runit | supervisor)
#   2. DnsAdapter      (systemd-resolved | resolvconf | nat-redirect | direct-file)
#   3. FirewallAdapter (iptables-nft | iptables-legacy | nftables)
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

# Strip inherited system proxy env vars so internal VPN tooling never loops or
# breaks when the user has a pre-existing HTTP_PROXY/HTTPS_PROXY configured (D5).
sanitize_proxy_env() {
    unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy
}

# Safe KEY=VALUE env loader (never executes arbitrary shell commands from vpn.env).
# Enforces strict key allowlist (ST-1) and rejects group/world-writable or
# non-root-owned files when running as root. Pre-existing caller env wins.
_is_allowed_vpn_env_key() {
    local key="$1"
    # Allow strictly VPN_* configuration keys; forbid executable/path overrides & test mocks
    case "$key" in
        VPN_MOCK_*|*_BIN|*_DIR|*_PATH|*_CMD|*_EXEC|*_HOOK|*_SCRIPT)
            return 1
            ;;
    esac
    [[ "$key" =~ ^VPN_[A-Z0-9_]+$ ]]
}

load_host_vpn_env() {
    local env_file="${1:-$HOST_VPN_ENV_FILE}"
    [[ -r "$env_file" ]] || return 0

    # Security gate (ST-1): reject group/other-writable files and non-root files when running as root
    if command -v stat >/dev/null 2>&1; then
        local owner_uid perm_oct perm_dec
        owner_uid="$(stat -L -c '%u' "$env_file" 2>/dev/null || echo "")"
        perm_oct="$(stat -L -c '%a' "$env_file" 2>/dev/null || echo "")"
        if [[ -n "$owner_uid" && -n "$perm_oct" && "$perm_oct" =~ ^[0-7]+$ ]]; then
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
    fi

    local line key val
    while IFS= read -r line || [[ -n "$line" ]]; do
        # Strip CR (CRLF tolerance) and leading whitespace
        line="${line%$'\r'}"
        line="${line#"${line%%[![:space:]]*}"}"
        [[ -z "$line" || "${line:0:1}" == "#" ]] && continue
        [[ "$line" == *=* ]] || continue

        key="${line%%=*}"
        val="${line#*=}"
        # Trim whitespace around key
        key="${key%"${key##*[![:space:]]}"}"
        if ! _is_allowed_vpn_env_key "$key"; then
            echo "[adapters] Ignoring disallowed env key '${key}' in ${env_file}" >&2
            continue
        fi

        # Strip optional matching single or double quotes
        if [[ "$val" =~ ^\"(.*)\"$ ]]; then
            val="${BASH_REMATCH[1]}"
        elif [[ "$val" =~ ^\'(.*)\'$ ]]; then
            val="${BASH_REMATCH[1]}"
        fi

        # Do not clobber explicit caller env overrides
        if [[ -z "${!key+x}" ]]; then
            export "${key}=${val}"
        fi
    done < "$env_file"
}

# ------------------------------------------------------------------------------
# 1. InitAdapter (systemd | openrc | runit | supervisor)
# ------------------------------------------------------------------------------
detect_init_backend() {
    local requested="${VPN_INIT_BACKEND:-auto}"
    if [[ "$requested" != "auto" && -n "$requested" ]]; then
        printf '%s\n' "$requested"
        return 0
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

init_restart_singbox() {
    local backend
    backend="$(detect_init_backend)"
    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]]; then
        printf '[dry-run] init_restart_singbox backend=%s\n' "$backend"
        return 0
    fi
    case "$backend" in
        systemd)    systemctl restart "$HOST_VPN_SINGBOX_UNIT" ;;
        openrc)     rc-service devinfra-sing-box restart ;;
        runit)      sv restart devinfra-sing-box ;;
        supervisor) supervisorctl restart sing-box ;;
        *)          return 1 ;;
    esac
}

init_start_singbox() {
    local backend
    backend="$(detect_init_backend)"
    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]]; then
        printf '[dry-run] init_start_singbox backend=%s\n' "$backend"
        return 0
    fi
    case "$backend" in
        systemd)    systemctl start "$HOST_VPN_SINGBOX_UNIT" ;;
        openrc)     rc-service devinfra-sing-box start ;;
        runit)      sv up devinfra-sing-box ;;
        supervisor) supervisorctl start sing-box ;;
        *)          return 1 ;;
    esac
}

init_stop_singbox() {
    local backend
    backend="$(detect_init_backend)"
    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]]; then
        printf '[dry-run] init_stop_singbox backend=%s\n' "$backend"
        return 0
    fi
    case "$backend" in
        systemd)    systemctl stop "$HOST_VPN_SINGBOX_UNIT" ;;
        openrc)     rc-service devinfra-sing-box stop ;;
        runit)      sv down devinfra-sing-box ;;
        supervisor) supervisorctl stop sing-box ;;
        *)          return 1 ;;
    esac
}

init_start_stack() {
    local backend
    backend="$(detect_init_backend)"
    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]]; then
        printf '[dry-run] init_start_stack backend=%s\n' "$backend"
        return 0
    fi
    case "$backend" in
        systemd)    systemctl start "$HOST_VPN_TARGET_UNIT" ;;
        openrc)     rc-service devinfra-vpn start ;;
        runit)      sv up devinfra-sing-box devinfra-vpn-status devinfra-vpn-watchdog ;;
        supervisor) supervisorctl start all ;;
        *)          return 1 ;;
    esac
}

init_stop_stack() {
    local backend
    backend="$(detect_init_backend)"
    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]]; then
        printf '[dry-run] init_stop_stack backend=%s\n' "$backend"
        return 0
    fi
    case "$backend" in
        systemd)    systemctl stop "$HOST_VPN_TARGET_UNIT" ;;
        openrc)     rc-service devinfra-vpn stop ;;
        runit)      sv down devinfra-vpn-watchdog devinfra-sing-box ;;
        supervisor) supervisorctl stop sing-box ;;
        *)          return 1 ;;
    esac
}

init_is_singbox_running() {
    local backend
    backend="$(detect_init_backend)"
    case "$backend" in
        systemd)    systemctl is-active --quiet "$HOST_VPN_SINGBOX_UNIT" 2>/dev/null ;;
        openrc)     rc-service devinfra-sing-box status >/dev/null 2>&1 ;;
        runit)      sv status devinfra-sing-box 2>/dev/null | grep -q '^run:' ;;
        supervisor) supervisorctl status sing-box 2>/dev/null | grep -q 'RUNNING' ;;
        *)          pgrep -x sing-box >/dev/null 2>&1 ;;
    esac
}

# ------------------------------------------------------------------------------
# 2. DnsAdapter (systemd-resolved | resolvconf | nat-redirect | direct-file)
# ------------------------------------------------------------------------------
detect_dns_backend() {
    local requested="${VPN_DNS_BACKEND:-auto}"
    if [[ "$requested" != "auto" && -n "$requested" ]]; then
        printf '%s\n' "$requested"
        return 0
    fi

    if command -v resolvectl >/dev/null 2>&1 \
        && command -v systemctl >/dev/null 2>&1 \
        && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        printf 'systemd-resolved\n'
    elif command -v resolvconf >/dev/null 2>&1; then
        printf 'resolvconf\n'
    else
        # Transparent iptables/nftables NAT redirect (:53 -> 127.0.0.1:1053) never mutates /etc/resolv.conf
        printf 'nat-redirect\n'
    fi
}

dns_activate_tun() {
    local tun_iface="${1:-${VPN_TUN_IFACE:-sing-tun}}"
    local dns_ip="${2:-1.1.1.1}"
    local backend
    backend="$(detect_dns_backend)"

    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]]; then
        printf '[dry-run] dns_activate_tun backend=%s iface=%s dns=%s\n' "$backend" "$tun_iface" "$dns_ip"
        return 0
    fi

    case "$backend" in
        systemd-resolved)
            if ip link show "$tun_iface" >/dev/null 2>&1; then
                resolvectl dns "$tun_iface" "$dns_ip" 2>/dev/null || true
                resolvectl domain "$tun_iface" '~.' 2>/dev/null || true
                resolvectl default-route "$tun_iface" true 2>/dev/null || true
                resolvectl flush-caches 2>/dev/null || true
            fi
            ;;
        resolvconf)
            printf 'nameserver %s\n' "$dns_ip" | resolvconf -a "${tun_iface}.inet" 2>/dev/null || true
            ;;
        direct-file)
            # Only touch /etc/resolv.conf if it is NOT a systemd-resolved stub symlink
            local resolv_path="${HOST_VPN_RESOLV_CONF:-/etc/resolv.conf}"
            local target=""
            target="$(readlink -f "$resolv_path" 2>/dev/null || true)"
            if [[ "$target" == *"/systemd/resolve/"* ]]; then
                echo "[adapters] Refusing to overwrite systemd-resolved symlink (${resolv_path} -> ${target}); use systemd-resolved or nat-redirect." >&2
                return 0
            fi
            mkdir -p "$HOST_VPN_RUN_DIR"
            if [[ -r "$resolv_path" && ! -s "${HOST_VPN_RUN_DIR}/resolv.conf.orig" ]]; then
                cp "$resolv_path" "${HOST_VPN_RUN_DIR}/resolv.conf.orig" 2>/dev/null || true
                chmod 644 "${HOST_VPN_RUN_DIR}/resolv.conf.orig" 2>/dev/null || true
            fi
            printf 'nameserver %s\n' "$dns_ip" > "$resolv_path" 2>/dev/null || true
            ;;
        nat-redirect)
            # Handled transparently by FirewallAdapter NAT redirect (:53 -> 127.0.0.1:VPN_DNS_LISTEN_PORT)
            return 0
            ;;
    esac
}

dns_revert_tun() {
    local tun_iface="${1:-${VPN_TUN_IFACE:-sing-tun}}"
    local backend
    backend="$(detect_dns_backend)"

    if [[ "${VPN_ADAPTER_DRY_RUN:-0}" == "1" ]]; then
        printf '[dry-run] dns_revert_tun backend=%s iface=%s\n' "$backend" "$tun_iface"
        return 0
    fi

    case "$backend" in
        systemd-resolved)
            resolvectl revert "$tun_iface" 2>/dev/null || true
            resolvectl flush-caches 2>/dev/null || true
            ;;
        resolvconf)
            resolvconf -d "${tun_iface}.inet" 2>/dev/null || true
            ;;
        direct-file)
            local resolv_path="${HOST_VPN_RESOLV_CONF:-/etc/resolv.conf}"
            if [[ -s "${HOST_VPN_RUN_DIR}/resolv.conf.orig" ]]; then
                local target=""
                target="$(readlink -f "$resolv_path" 2>/dev/null || true)"
                if [[ "$target" == *"/systemd/resolve/"* ]]; then
                    echo "[adapters] Refusing to overwrite systemd-resolved symlink (${resolv_path} -> ${target})." >&2
                    return 0
                fi
                cat "${HOST_VPN_RUN_DIR}/resolv.conf.orig" > "$resolv_path" 2>/dev/null || true
            fi
            ;;
        nat-redirect)
            return 0
            ;;
    esac
}

# ------------------------------------------------------------------------------
# 3. FirewallAdapter Detection (iptables-nft | iptables-legacy | nftables)
# ------------------------------------------------------------------------------
detect_fw_backend() {
    local requested="${VPN_FW_BACKEND:-auto}"
    if [[ "$requested" != "auto" && -n "$requested" ]]; then
        printf '%s\n' "$requested"
        return 0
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
        printf '%s\n' "$requested"
        return 0
    fi

    if command -v notify-send >/dev/null 2>&1; then
        printf 'dbus-notify\n'
    else
        printf 'none\n'
    fi
}

# Prints: "<user>|<uid>|<bus_path>|<display>|<wayland_display>" for the first active desktop session
discover_desktop_session() {
    local user="" uid="" bus="" disp="" wayland_disp=""

    if command -v loginctl >/dev/null 2>&1; then
        local sid s_uid s_user s_type s_state s_disp
        while read -r sid s_uid s_user _rest; do
            [[ -n "$sid" && "$s_uid" =~ ^[0-9]+$ ]] || continue
            (( s_uid >= 1000 )) || continue
            s_type="$(loginctl show-session "$sid" -p Type --value 2>/dev/null || true)"
            s_state="$(loginctl show-session "$sid" -p State --value 2>/dev/null || true)"
            if [[ "$s_type" == "x11" || "$s_type" == "wayland" ]] && [[ "$s_state" == "active" || "$s_state" == "online" ]]; then
                if [[ -S "/run/user/${s_uid}/bus" ]]; then
                    user="$s_user"
                    uid="$s_uid"
                    bus="/run/user/${s_uid}/bus"
                    s_disp="$(loginctl show-session "$sid" -p Display --value 2>/dev/null || true)"
                    if [[ -n "$s_disp" ]]; then
                        disp="$s_disp"
                    elif [[ "$s_type" == "x11" ]]; then
                        disp=":0"
                    fi
                    break
                fi
            fi
        done < <(loginctl list-sessions --no-legend 2>/dev/null || true)
    fi

    # Fallback: scan /run/user/*/bus for first desktop user (UID >= 1000)
    if [[ -z "$uid" ]]; then
        local sock cand_uid cand_user
        for sock in /run/user/*/bus; do
            [[ -S "$sock" ]] || continue
            cand_uid="${sock#/run/user/}"
            cand_uid="${cand_uid%/bus}"
            [[ "$cand_uid" =~ ^[0-9]+$ ]] || continue
            (( cand_uid >= 1000 )) || continue
            cand_user="$(id -nu "$cand_uid" 2>/dev/null || true)"
            if [[ -n "$cand_user" ]]; then
                user="$cand_user"
                uid="$cand_uid"
                bus="$sock"
                break
            fi
        done
    fi

    [[ -n "$user" && -n "$uid" && -n "$bus" ]] || return 1

    # Detect Wayland socket if present (ST-6: GNOME/Sway/Hyprland Wayland sessions)
    local wsock
    for wsock in "/run/user/${uid}"/wayland-[0-9]*; do
        if [[ -S "$wsock" ]]; then
            wayland_disp="$(basename "$wsock")"
            break
        fi
    done

    printf '%s|%s|%s|%s|%s\n' "$user" "$uid" "$bus" "$disp" "$wayland_disp"
}

notify_desktop_user() {
    local title="$1"
    local body="$2"
    local urgency="${3:-normal}"
    local expire_ms="${4:-8000}"

    [[ "${VPN_GUI_NOTIFICATIONS:-1}" == "1" ]] || return 0
    local backend
    backend="$(detect_notify_backend)"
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

    local env_args=(
        "XDG_RUNTIME_DIR=/run/user/${uid}"
        "DBUS_SESSION_BUS_ADDRESS=unix:path=${bus}"
    )
    [[ -n "$disp" ]] && env_args+=("DISPLAY=${disp}")
    [[ -n "$wayland_disp" ]] && env_args+=("WAYLAND_DISPLAY=${wayland_disp}")

    if command -v runuser >/dev/null 2>&1; then
        runuser -u "$user" -- env "${env_args[@]}" \
            timeout 3 notify-send \
            -a "devinfra-vpn" \
            -u "$urgency" \
            -t "$expire_ms" \
            -h "string:x-canonical-private-synchronous:devinfra-vpn" \
            "$title" "$body" >/dev/null 2>&1 || true
    elif command -v su >/dev/null 2>&1; then
        su -s /bin/sh "$user" -c 'XDG_RUNTIME_DIR="$1" DBUS_SESSION_BUS_ADDRESS="$2" DISPLAY="$3" WAYLAND_DISPLAY="$4" timeout 3 notify-send -a devinfra-vpn -u "$5" -t "$6" -h "string:x-canonical-private-synchronous:devinfra-vpn" "$7" "$8"' \
            _ "/run/user/${uid}" "unix:path=${bus}" "$disp" "$wayland_disp" "$urgency" "$expire_ms" "$title" "$body" >/dev/null 2>&1 || true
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

    local line iface cidr
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        iface="$(awk '{print $2}' <<< "$line")"
        iface="${iface%%@*}"
        case "$iface" in
            docker0|br-*|podman*|cni*|virbr*)
                cidr="$(awk '{for(i=1;i<=NF;i++) if($i=="inet"){print $(i+1); exit}}' <<< "$line")"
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
        iface="$(awk -F': ' '{print $2}' <<< "$line")"
        iface="${iface%%@*}"
        [[ -n "$iface" && "$iface" != "$tun_iface" ]] || continue
        case "$iface" in
            tailscale*|wg*|tun*|tap*|nordlynx*|ppp*|zt*|mullvad*|proton*)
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
        if [[ -n "$val" ]]; then
            printf 'env:%s=%s\n' "$var" "$val"
        fi
    done

    if [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]] && command -v gsettings >/dev/null 2>&1; then
        local gmode=""
        if command -v timeout >/dev/null 2>&1; then
            gmode="$(timeout 1 gsettings get org.gnome.system.proxy mode 2>/dev/null | tr -d "'" || true)"
        else
            gmode="$(gsettings get org.gnome.system.proxy mode 2>/dev/null | tr -d "'" || true)"
        fi
        if [[ -n "$gmode" && "$gmode" != "none" ]]; then
            printf 'gnome:mode=%s\n' "$gmode"
        fi
    fi

    local kde_rc="${HOME:-/root}/.config/kioslaverc"
    if [[ -r "$kde_rc" ]]; then
        local ktype=""
        ktype="$(awk -F= '/^ProxyType=/{print $2; exit}' "$kde_rc" 2>/dev/null || true)"
        if [[ -n "$ktype" && "$ktype" != "0" ]]; then
            printf 'kde:ProxyType=%s\n' "$ktype"
        fi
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
    local line local_addr lport proc_field proc_name proc_pid cmdline
    local -A seen_ports=()

    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        local_addr="$(awk '{print $5}' <<< "$line")"
        [[ "$local_addr" == *:* ]] || continue
        lport="${local_addr##*:}"
        [[ "$lport" =~ ^[0-9]+$ ]] || continue
        [[ "$wanted" == *" ${lport} "* ]] || continue

        proc_field="$(awk '{for(i=7;i<=NF;i++) printf "%s ", $i}' <<< "$line")"
        proc_name=""
        proc_pid=""
        if [[ "$proc_field" =~ \(\(\"([^\"]+)\",pid=([0-9]+) ]]; then
            proc_name="${BASH_REMATCH[1]}"
            proc_pid="${BASH_REMATCH[2]}"
        fi

        # Exclude our own host-vpn daemons
        case "$proc_name" in
            sing-box|vpn-status-serv*)
                continue
                ;;
            python*)
                if [[ -n "$proc_pid" && -r "/proc/${proc_pid}/cmdline" ]]; then
                    cmdline="$(tr '\0' ' ' < "/proc/${proc_pid}/cmdline" 2>/dev/null || true)"
                    if [[ "$cmdline" == *"vpn-status-server.py"* ]]; then
                        continue
                    fi
                fi
                ;;
        esac

        if [[ -z "${seen_ports[$lport]+x}" ]]; then
            seen_ports[$lport]=1
            if [[ -n "$proc_name" ]]; then
                printf '%s:%s\n' "$lport" "$proc_name"
            else
                printf '%s\n' "$lport"
            fi
        fi
    done <<< "$ss_out"
}
