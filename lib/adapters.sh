#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Distro-Agnostic Linux Host Adapters (D1, D2, D3, D4, D5)
#
# Provides 4 pluggable OS adapters + environment conflict detectors so core VPN
# scripts stay identical across Ubuntu, Debian, Fedora, Arch, openSUSE, Alpine,
# and Void Linux:
#   1. InitAdapter     (systemd | openrc | runit | supervisor)
#   2. DnsAdapter      (systemd-resolved | resolvconf | nat-redirect | direct-file)
#   3. FirewallAdapter (iptables-nft | iptables-legacy | nftables-only)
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

# Match Python ubuntu_vpn.config.is_truthy(): 1|true|yes|on (case-insensitive).
is_truthy() {
    local val="${1:-}"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    case "${val,,}" in
        1|true|yes|on) return 0 ;;
        *) return 1 ;;
    esac
}

# Strict input validators shared across adapters and control plane.
_is_valid_iface() {
    local iface="${1:-}"
    [[ -n "$iface" && "$iface" != "." && "$iface" != ".." && "$iface" != -* ]] || return 1
    [[ "$iface" =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]]
}

_is_valid_port() {
    local port="${1:-}"
    [[ "$port" =~ ^[0-9]+$ ]] || return 1
    (( 10#$port >= 1 && 10#$port <= 65535 ))
}

_is_valid_ipv4() {
    local ip="${1:-}"
    local oct='(0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])'
    [[ "$ip" =~ ^${oct}\.${oct}\.${oct}\.${oct}$ ]]
}

_is_valid_ipv6() {
    local ip="${1:-}"
    [[ -n "$ip" && "$ip" == *:* && "$ip" != -* && ${#ip} -le 45 ]] || return 1
    [[ "$ip" =~ ^[0-9a-fA-F:.]+$ ]]
}

_is_valid_ip() {
    _is_valid_ipv4 "${1:-}" || _is_valid_ipv6 "${1:-}"
}

_is_valid_loopback_url() {
    local url="${1:-}"
    if [[ "$url" =~ ^https?://(127\.0\.0\.1|\[::1\]|localhost)(:([0-9]{1,5}))?(/[^[:space:]]*)?$ ]]; then
        local port="${BASH_REMATCH[3]:-}"
        if [[ -n "$port" ]]; then
            _is_valid_port "$port" || return 1
        fi
        return 0
    fi
    return 1
}

# Escape Pango markup metacharacters and strip control chars for notify-send.
# Uses sed (not Bash ${//} replacement) to avoid Bash 5.2+ patsub_replacement '&' expansion.
sanitize_pango_markup() {
    local s="${1:-}"
    s="${s//$'\r'/ }"
    s="${s//$'\n'/ }"
    s="${s//$'\t'/ }"
    s="$(printf '%s' "$s" | tr -d '\000-\037\177' | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')"
    printf '%s' "$s"
}

# Safe KEY=VALUE env loader (never executes arbitrary shell commands from vpn.env).
# Enforces strict key allowlist (ST-1), blocks test/verification hook overrides,
# refuses symlinks, and enforces 0600 root-owned files when running as root.
# Pre-existing caller env wins.
_is_allowed_vpn_env_key() {
    local key="$1"
    # Allow strictly VPN_* configuration keys; forbid executable/path overrides & test hooks
    case "$key" in
        VPN_MOCK_*|VPN_ADAPTER_DRY_RUN|VPN_CTL_ALLOW_NONROOT_TEST|VPN_PKEXEC_ALLOW_NONROOT_TEST|*_TEST|*_SKIP_VERIFY|*_BIN|*_DIR|*_PATH|*_CMD|*_EXEC|*_HOOK|*_SCRIPT)
            return 1
            ;;
    esac
    [[ "$key" =~ ^VPN_[A-Z0-9_]+$ ]]
}

load_host_vpn_env() {
    local env_file="${1:-$HOST_VPN_ENV_FILE}"
    if [[ -L "$env_file" ]]; then
        echo "[adapters] Refusing to load symlinked env file: ${env_file}" >&2
        return 1
    fi
    [[ -r "$env_file" ]] || return 0

    # Security gate (ST-1 / CTL-12): never follow symlinks; require 0600 root-owned as root,
    # and refuse group/other-writable files for all users.
    if command -v stat >/dev/null 2>&1; then
        local owner_uid perm_oct perm_dec
        owner_uid="$(stat -c '%u' "$env_file" 2>/dev/null || echo "")"
        perm_oct="$(stat -c '%a' "$env_file" 2>/dev/null || echo "")"
        if [[ -z "$owner_uid" || -z "$perm_oct" || ! "$perm_oct" =~ ^[0-7]+$ ]]; then
            if (( EUID == 0 )); then
                echo "[adapters] Refusing to load ${env_file}: unable to verify ownership/permissions" >&2
                return 1
            fi
        else
            perm_dec=$(( 8#$perm_oct ))
            if (( EUID == 0 && owner_uid != 0 )); then
                echo "[adapters] Refusing to load ${env_file}: owner UID=${owner_uid} (must be root/0)" >&2
                return 1
            fi
            if (( EUID == 0 && (perm_dec & 077) != 0 )); then
                echo "[adapters] Refusing to load ${env_file}: insecure permissions 0${perm_oct} (must be 0600 as root)" >&2
                return 1
            fi
            if (( (perm_dec & 022) != 0 )); then
                echo "[adapters] Refusing to load ${env_file}: insecure permissions 0${perm_oct} (must not be group/world writable)" >&2
                return 1
            fi
        fi
    elif (( EUID == 0 )); then
        echo "[adapters] Refusing to load ${env_file}: 'stat' unavailable to verify permissions" >&2
        return 1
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

_is_host_singbox_running() {
    local expected_bin="${SING_BOX_BIN:-${HOST_VPN_LIB_DIR}/sing-box}"
    local pid exe_path self_ns pid_ns
    self_ns="$(readlink /proc/self/ns/pid 2>/dev/null || true)"
    command -v pgrep >/dev/null 2>&1 || return 1

    while read -r pid; do
        [[ "$pid" =~ ^[0-9]+$ ]] || continue
        if [[ -n "$self_ns" ]]; then
            pid_ns="$(readlink "/proc/${pid}/ns/pid" 2>/dev/null || true)"
            if [[ -n "$pid_ns" && "$pid_ns" != "$self_ns" ]]; then
                continue
            fi
        fi
        exe_path="$(readlink -f "/proc/${pid}/exe" 2>/dev/null || true)"
        if [[ -n "$exe_path" ]]; then
            if [[ "$exe_path" == "$expected_bin" || "$exe_path" == "${expected_bin} (deleted)" ]]; then
                return 0
            fi
            # Skip foreign/containerized sing-box binaries
            continue
        fi
        # Unreadable /proc/<pid>/exe (non-root caller): require cmdline match if readable
        if [[ -r "/proc/${pid}/cmdline" ]]; then
            local cmdline=""
            cmdline="$(tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null || true)"
            if [[ "$cmdline" == *"${HOST_VPN_STATE_DIR:-/var/lib/devinfra-vpn}"* || "$cmdline" == *"$expected_bin"* ]]; then
                return 0
            fi
        fi
    done < <(pgrep -x sing-box 2>/dev/null || true)
    return 1
}

init_restart_singbox() {
    local backend
    backend="$(detect_init_backend)"
    if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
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
    if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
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
    if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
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
    if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
        printf '[dry-run] init_start_stack backend=%s\n' "$backend"
        return 0
    fi
    case "$backend" in
        systemd)    systemctl start "$HOST_VPN_TARGET_UNIT" ;;
        openrc)     rc-service devinfra-vpn start ;;
        runit)      sv up devinfra-sing-box devinfra-vpn-status devinfra-vpn-watchdog ;;
        supervisor) supervisorctl start sing-box devinfra-vpn-status devinfra-vpn-watchdog ;;
        *)          return 1 ;;
    esac
}

init_stop_stack() {
    local backend
    backend="$(detect_init_backend)"
    if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
        printf '[dry-run] init_stop_stack backend=%s\n' "$backend"
        return 0
    fi
    case "$backend" in
        systemd)    systemctl stop "$HOST_VPN_TARGET_UNIT" ;;
        openrc)     rc-service devinfra-vpn stop ;;
        runit)      sv down devinfra-vpn-watchdog devinfra-vpn-status devinfra-sing-box ;;
        supervisor) supervisorctl stop devinfra-vpn-watchdog devinfra-vpn-status sing-box ;;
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
        *)          _is_host_singbox_running ;;
    esac
}

# ------------------------------------------------------------------------------
# 2. DnsAdapter (systemd-resolved | resolvconf | nat-redirect | direct-file)
# ------------------------------------------------------------------------------
_resolv_uses_stub() {
    local resolv_path="${1:-${HOST_VPN_RESOLV_CONF:-/etc/resolv.conf}}"
    local target=""
    target="$(readlink -f "$resolv_path" 2>/dev/null || true)"
    if [[ "$target" == *"/systemd/resolve/stub-resolv.conf" ]]; then
        return 0
    fi
    [[ -r "$resolv_path" ]] || return 1
    awk '
        /^[[:space:]]*#/ { next }
        /^[[:space:]]*nameserver[[:space:]]+/ {
            if ($2 == "127.0.0.53" || $2 == "127.0.0.54") found = 1
        }
        END { exit(found ? 0 : 1) }
    ' "$resolv_path" 2>/dev/null
}

_is_standalone_resolvconf() {
    local bin="" cur="" next="" i
    bin="$(command -v resolvconf 2>/dev/null || true)"
    [[ -n "$bin" ]] || return 1
    cur="$bin"
    # Walk symlink chain so Ubuntu/Debian wrappers (resolvconf -> resolvectl -> ...) are detected even across chains.
    for ((i = 0; i < 8; i++)); do
        [[ -L "$cur" ]] || break
        next="$(readlink "$cur" 2>/dev/null || true)"
        [[ -n "$next" ]] || break
        if [[ "$next" != /* ]]; then
            next="$(dirname -- "$cur")/${next}"
        fi
        case "$(basename -- "$next")" in
            resolvectl|systemd-resolve)
                return 1
                ;;
        esac
        cur="$next"
    done
    local final=""
    final="$(readlink -f "$bin" 2>/dev/null || printf '%s' "$bin")"
    case "$(basename -- "$final")" in
        resolvectl|systemd-resolve)
            return 1
            ;;
    esac
    return 0
}

_is_managed_resolv_conf() {
    local resolv_path="$1"
    local target=""
    target="$(readlink -f "$resolv_path" 2>/dev/null || true)"
    case "$target" in
        */systemd/resolve/*|*/NetworkManager/*|*/connman/*|*/netconfig/*|*/resolvconf/*)
            return 0
            ;;
    esac
    if [[ -L "$resolv_path" ]]; then
        return 0
    fi
    return 1
}

_is_immutable_file() {
    local path="$1"
    command -v lsattr >/dev/null 2>&1 || return 1
    local attrs=""
    attrs="$(lsattr -d -- "$path" 2>/dev/null | awk '{print $1}' || true)"
    [[ "$attrs" == *i* ]]
}

_is_virtual_or_vpn_iface() {
    local iface="$1"
    local tun_iface="${2:-${VPN_TUN_IFACE:-sing-tun}}"
    [[ "$iface" == "lo" || "$iface" == "$tun_iface" ]] && return 0
    case "$iface" in
        docker*|br-*|podman*|cni*|virbr*|veth*|lxdbr*|incusbr*|lxcbr*|vboxnet*|vmnet*|mpqemubr*|tailscale*|wg*|tun*|tap*|nordlynx*|ppp*|zt*|mullvad*|proton*|ovpn*|ipsec*|xfrm*|nebula*|cscotun*|gpd*|CloudflareWARP*)
            return 0
            ;;
    esac
    return 1
}

_parse_resolvectl_setting() {
    local link="$1" field="$2"
    resolvectl "$field" "$link" 2>/dev/null | awk -F: '{
        val = $NF
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
        if (val == "yes" || val == "no" || val == "resolve" || val == "opportunistic") print val
    }' | tail -n 1
}

_harden_physical_links_resolved() {
    local tun_iface="$1"
    local state_file="${HOST_VPN_RUN_DIR}/dns-phys-links.state"
    command -v ip >/dev/null 2>&1 || return 0

    local links=()
    local _idx iface _rest
    while IFS=':' read -r _idx iface _rest; do
        iface="${iface#"${iface%%[![:space:]]*}"}"
        iface="${iface%"${iface##*[![:space:]]}"}"
        iface="${iface%%@*}"
        [[ -n "$iface" ]] || continue
        _is_valid_iface "$iface" || continue
        _is_virtual_or_vpn_iface "$iface" "$tun_iface" && continue
        links+=("$iface")
    done < <(ip -o link show 2>/dev/null || true)

    [[ ${#links[@]} -gt 0 ]] || return 0

    local save_state=0
    local tmp=""
    if [[ ! -s "$state_file" ]]; then
        if mkdir -p "$HOST_VPN_RUN_DIR" 2>/dev/null; then
            tmp="$(mktemp "${state_file}.tmp.XXXXXX" 2>/dev/null || true)"
            [[ -n "$tmp" ]] && save_state=1
        fi
    fi

    local link orig_mdns orig_llmnr orig_dot
    for link in "${links[@]}"; do
        if [[ "$save_state" -eq 1 ]]; then
            orig_mdns="$(_parse_resolvectl_setting "$link" mdns || true)"
            orig_llmnr="$(_parse_resolvectl_setting "$link" llmnr || true)"
            orig_dot="$(_parse_resolvectl_setting "$link" dnsovertls || true)"
            printf '%s|%s|%s|%s\n' "$link" "${orig_mdns:-default}" "${orig_llmnr:-default}" "${orig_dot:-default}" >> "$tmp"
        fi
        resolvectl mdns "$link" no >/dev/null 2>&1 || true
        resolvectl llmnr "$link" no >/dev/null 2>&1 || true
        resolvectl dnsovertls "$link" no >/dev/null 2>&1 || true
    done

    if [[ "$save_state" -eq 1 && -n "$tmp" ]]; then
        chmod 644 "$tmp" 2>/dev/null || true
        mv -f "$tmp" "$state_file" 2>/dev/null || rm -f "$tmp" 2>/dev/null || true
    fi
}

_restore_physical_links_resolved() {
    local state_file="${HOST_VPN_RUN_DIR}/dns-phys-links.state"
    [[ -r "$state_file" ]] || return 0
    local link mdns llmnr dot
    while IFS='|' read -r link mdns llmnr dot; do
        _is_valid_iface "$link" || continue
        [[ -n "$mdns" && "$mdns" != "default" ]] && resolvectl mdns "$link" "$mdns" >/dev/null 2>&1 || true
        [[ -n "$llmnr" && "$llmnr" != "default" ]] && resolvectl llmnr "$link" "$llmnr" >/dev/null 2>&1 || true
        [[ -n "$dot" && "$dot" != "default" ]] && resolvectl dnsovertls "$link" "$dot" >/dev/null 2>&1 || true
    done < "$state_file"
    rm -f "$state_file" 2>/dev/null || true
}

detect_dns_backend() {
    local requested="${VPN_DNS_BACKEND:-auto}"
    if [[ "$requested" != "auto" && -n "$requested" ]]; then
        printf '%s\n' "$requested"
        return 0
    fi

    if command -v resolvectl >/dev/null 2>&1 \
        && command -v systemctl >/dev/null 2>&1 \
        && systemctl is-active --quiet systemd-resolved 2>/dev/null \
        && _resolv_uses_stub; then
        printf 'systemd-resolved\n'
    elif _is_standalone_resolvconf; then
        printf 'resolvconf\n'
    else
        # Transparent iptables NAT redirect (:53 -> 127.0.0.1:1053) never mutates /etc/resolv.conf
        printf 'nat-redirect\n'
    fi
}

dns_activate_tun() {
    local tun_iface="${1:-${VPN_TUN_IFACE:-sing-tun}}"
    local dns_ip="${2:-1.1.1.1}"
    if ! _is_valid_iface "$tun_iface"; then
        echo "[adapters] Invalid TUN interface name: '${tun_iface}'" >&2
        return 1
    fi
    if ! _is_valid_ip "$dns_ip"; then
        echo "[adapters] Invalid DNS IP address: '${dns_ip}'" >&2
        return 1
    fi

    local backend
    backend="$(detect_dns_backend)"

    if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
        printf '[dry-run] dns_activate_tun backend=%s iface=%s dns=%s\n' "$backend" "$tun_iface" "$dns_ip"
        return 0
    fi

    case "$backend" in
        systemd-resolved)
            if ip link show -- "$tun_iface" >/dev/null 2>&1; then
                local rc=0
                resolvectl dns "$tun_iface" "$dns_ip" || rc=1
                resolvectl domain "$tun_iface" '~.' || rc=1
                resolvectl default-route "$tun_iface" true || rc=1
                resolvectl dnsovertls "$tun_iface" no >/dev/null 2>&1 || true
                resolvectl mdns "$tun_iface" no >/dev/null 2>&1 || true
                resolvectl llmnr "$tun_iface" no >/dev/null 2>&1 || true
                _harden_physical_links_resolved "$tun_iface"
                resolvectl flush-caches >/dev/null 2>&1 || true
                return "$rc"
            fi
            ;;
        resolvconf)
            if ! _is_standalone_resolvconf; then
                echo "[adapters] Refusing resolvconf backend: resolvconf points to resolvectl/systemd-resolve." >&2
                return 1
            fi
            printf 'nameserver %s\n' "$dns_ip" | resolvconf -x -a "${tun_iface}.inet" || return 1
            ;;
        direct-file)
            local resolv_path="${HOST_VPN_RESOLV_CONF:-/etc/resolv.conf}"
            if _is_managed_resolv_conf "$resolv_path"; then
                local target=""
                target="$(readlink -f "$resolv_path" 2>/dev/null || printf '%s' "$resolv_path")"
                echo "[adapters] Refusing to overwrite systemd-resolved symlink (${resolv_path} -> ${target}); use systemd-resolved or nat-redirect." >&2
                return 1
            fi
            if _is_immutable_file "$resolv_path"; then
                echo "[adapters] Refusing to overwrite immutable resolv.conf: ${resolv_path}" >&2
                return 1
            fi
            mkdir -p "$HOST_VPN_RUN_DIR" || return 1
            local orig_file="${HOST_VPN_RUN_DIR}/resolv.conf.orig"
            local sentinel_file="${HOST_VPN_RUN_DIR}/resolv.conf.managed"
            if [[ -r "$resolv_path" && ! -s "$orig_file" ]] && ! grep -q '^# managed-by: host-vpn$' "$resolv_path" 2>/dev/null; then
                local bak_tmp=""
                bak_tmp="$(mktemp "${orig_file}.tmp.XXXXXX")" || return 1
                if ! cp -- "$resolv_path" "$bak_tmp" || ! chmod 644 "$bak_tmp" || ! mv -f -- "$bak_tmp" "$orig_file"; then
                    rm -f -- "$bak_tmp" 2>/dev/null || true
                    echo "[adapters] Failed to back up ${resolv_path} atomically." >&2
                    return 1
                fi
            fi
            local resolv_dir="" write_tmp=""
            resolv_dir="$(dirname -- "$resolv_path")"
            write_tmp="$(mktemp "${resolv_dir}/.resolv.conf.hostvpn.XXXXXX")" || {
                echo "[adapters] Failed to create temp file in ${resolv_dir} for atomic resolv.conf write." >&2
                return 1
            }
            if ! printf '# managed-by: host-vpn\nnameserver %s\n' "$dns_ip" > "$write_tmp" \
                || ! chmod 644 "$write_tmp" \
                || ! mv -f -- "$write_tmp" "$resolv_path"; then
                rm -f -- "$write_tmp" 2>/dev/null || true
                echo "[adapters] Failed to atomically update ${resolv_path}." >&2
                return 1
            fi
            printf '1\n' > "$sentinel_file" 2>/dev/null || true
            chmod 644 "$sentinel_file" 2>/dev/null || true
            ;;
        nat-redirect)
            local ipv6_mode="${VPN_IPV6_MODE:-block}"
            if [[ "${ipv6_mode,,}" == "tunnel" ]]; then
                # Caller (vpn-ctl.sh) must enforce IPv6 DNS rejection or IPv6 NAT parity when tunneling IPv6.
                echo "[adapters] NOTE: nat-redirect handles IPv4 :53; IPv6 DNS must be guarded by DEVINFRA_OUT6/NAT6 in VPN_IPV6_MODE=tunnel." >&2
            fi
            return 0
            ;;
        *)
            echo "[adapters] Unknown DNS backend: '${backend}'" >&2
            return 1
            ;;
    esac
}

dns_revert_tun() {
    local tun_iface="${1:-${VPN_TUN_IFACE:-sing-tun}}"
    if ! _is_valid_iface "$tun_iface"; then
        echo "[adapters] Invalid TUN interface name: '${tun_iface}'" >&2
        return 1
    fi

    local backend
    backend="$(detect_dns_backend)"

    if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
        printf '[dry-run] dns_revert_tun backend=%s iface=%s\n' "$backend" "$tun_iface"
        return 0
    fi

    case "$backend" in
        systemd-resolved)
            _restore_physical_links_resolved
            resolvectl revert "$tun_iface" >/dev/null 2>&1 || true
            resolvectl flush-caches >/dev/null 2>&1 || true
            ;;
        resolvconf)
            if ! _is_standalone_resolvconf; then
                echo "[adapters] Refusing resolvconf revert: resolvconf points to resolvectl/systemd-resolve." >&2
                return 1
            fi
            resolvconf -d "${tun_iface}.inet" >/dev/null 2>&1 || true
            ;;
        direct-file)
            local resolv_path="${HOST_VPN_RESOLV_CONF:-/etc/resolv.conf}"
            local orig_file="${HOST_VPN_RUN_DIR}/resolv.conf.orig"
            local sentinel_file="${HOST_VPN_RUN_DIR}/resolv.conf.managed"
            if [[ -s "$orig_file" ]]; then
                if _is_managed_resolv_conf "$resolv_path"; then
                    local target=""
                    target="$(readlink -f "$resolv_path" 2>/dev/null || printf '%s' "$resolv_path")"
                    echo "[adapters] Refusing to overwrite systemd-resolved symlink (${resolv_path} -> ${target})." >&2
                    return 1
                fi
                if _is_immutable_file "$resolv_path"; then
                    echo "[adapters] Refusing to overwrite immutable resolv.conf: ${resolv_path}" >&2
                    return 1
                fi
                if [[ ! -f "$sentinel_file" ]] && ! grep -q '^# managed-by: host-vpn$' "$resolv_path" 2>/dev/null; then
                    echo "[adapters] Skipping resolv.conf restore: sentinel missing and ${resolv_path} was modified externally." >&2
                    return 1
                fi
                local resolv_dir="" restore_tmp=""
                resolv_dir="$(dirname -- "$resolv_path")"
                restore_tmp="$(mktemp "${resolv_dir}/.resolv.conf.restore.XXXXXX")" || return 1
                if ! cp -- "$orig_file" "$restore_tmp" \
                    || ! chmod 644 "$restore_tmp" \
                    || ! mv -f -- "$restore_tmp" "$resolv_path"; then
                    rm -f -- "$restore_tmp" 2>/dev/null || true
                    echo "[adapters] Failed to atomically restore ${resolv_path}." >&2
                    return 1
                fi
                rm -f -- "$orig_file" "$sentinel_file" 2>/dev/null || true
            fi
            ;;
        nat-redirect)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

# ------------------------------------------------------------------------------
# 3. FirewallAdapter Detection (iptables-nft | iptables-legacy | nftables-only)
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
        printf 'nftables-only\n'
        return 0
    fi

    printf 'none\n'
    return 1
}

# Returns the first valid non-loopback IPv4 from VPN_DOH_SERVERS (default 1.1.1.1).
detect_primary_doh_ip() {
    local raw="${VPN_DOH_SERVERS:-}"
    local normalized="${raw//,/ }"
    local tok cand oct1
    for tok in $normalized; do
        cand="$tok"
        cand="${cand#https://}"
        cand="${cand#http://}"
        cand="${cand%%/*}"
        cand="${cand%%:*}"
        if _is_valid_ipv4 "$cand"; then
            oct1="${cand%%.*}"
            if (( 10#$oct1 >= 1 && 10#$oct1 <= 223 && 10#$oct1 != 127 )); then
                printf '%s\n' "$cand"
                return 0
            fi
        fi
    done
    printf '1.1.1.1\n'
}

fw_backend_is_supported() {
    local backend="${1-$(detect_fw_backend 2>/dev/null || printf 'none')}"
    case "$backend" in
        iptables-nft|iptables-legacy|iptables|*/iptables-nft|*/iptables-legacy|*/iptables)
            return 0
            ;;
        nftables|nftables-only|nft|*/nft)
            return 0
            ;;
        none|"")
            return 1
            ;;
        *)
            return 1
            ;;
    esac
}

# Prints active host firewalls ("ufw", "firewalld") that may reorder/clobber chains.
detect_host_firewalls() {
    if command -v ufw >/dev/null 2>&1; then
        if ufw status 2>/dev/null | grep -qi '^Status:[[:space:]]*active'; then
            printf 'ufw\n'
        elif command -v systemctl >/dev/null 2>&1 \
            && systemctl is-active --quiet ufw 2>/dev/null \
            && [[ -r /etc/ufw/ufw.conf ]] \
            && grep -qi '^ENABLED=yes' /etc/ufw/ufw.conf 2>/dev/null; then
            printf 'ufw\n'
        fi
    fi

    if command -v firewall-cmd >/dev/null 2>&1; then
        if firewall-cmd --state 2>/dev/null | grep -qx 'running'; then
            printf 'firewalld\n'
        elif command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
            printf 'firewalld\n'
        fi
    elif command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        printf 'firewalld\n'
    fi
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

_socket_owned_by_uid() {
    local sock="$1" expected_uid="$2"
    [[ -S "$sock" ]] || return 1
    if command -v stat >/dev/null 2>&1; then
        local owner_uid=""
        owner_uid="$(stat -c '%u' "$sock" 2>/dev/null || true)"
        [[ "$owner_uid" == "$expected_uid" ]] || return 1
    fi
    return 0
}

# Prints: "<user>|<uid>|<bus_path>|<display>|<wayland_display>" for the best desktop session
discover_desktop_session() {
    local user="" uid="" bus="" disp="" wayland_disp=""

    if command -v loginctl >/dev/null 2>&1; then
        local want_state sid s_uid s_user s_type s_state s_disp
        for want_state in active online; do
            while read -r sid s_uid s_user _rest; do
                [[ -n "$sid" && "$s_uid" =~ ^[0-9]+$ ]] || continue
                (( s_uid >= 1000 )) || continue
                s_type="$(loginctl show-session "$sid" -p Type --value 2>/dev/null || true)"
                s_state="$(loginctl show-session "$sid" -p State --value 2>/dev/null || true)"
                if [[ "$s_type" == "x11" || "$s_type" == "wayland" ]] && [[ "$s_state" == "$want_state" ]]; then
                    if _socket_owned_by_uid "/run/user/${s_uid}/bus" "$s_uid"; then
                        user="$s_user"
                        uid="$s_uid"
                        bus="/run/user/${s_uid}/bus"
                        s_disp="$(loginctl show-session "$sid" -p Display --value 2>/dev/null || true)"
                        if [[ -n "$s_disp" ]]; then
                            disp="$s_disp"
                        elif [[ "$s_type" == "x11" ]]; then
                            disp=":0"
                        fi
                        break 2
                    fi
                fi
            done < <(loginctl list-sessions --no-legend 2>/dev/null || true)
        done
    fi

    # Fallback: scan /run/user/*/bus for first desktop user (UID >= 1000) with matching socket ownership
    if [[ -z "$uid" ]]; then
        local sock cand_uid cand_user xsock
        for sock in /run/user/*/bus; do
            [[ -S "$sock" ]] || continue
            cand_uid="${sock#/run/user/}"
            cand_uid="${cand_uid%/bus}"
            [[ "$cand_uid" =~ ^[0-9]+$ ]] || continue
            (( cand_uid >= 1000 )) || continue
            _socket_owned_by_uid "$sock" "$cand_uid" || continue
            cand_user="$(id -nu "$cand_uid" 2>/dev/null || true)"
            if [[ -n "$cand_user" ]]; then
                user="$cand_user"
                uid="$cand_uid"
                bus="$sock"
                for xsock in /tmp/.X11-unix/X[0-9]*; do
                    if _socket_owned_by_uid "$xsock" "$cand_uid"; then
                        disp=":${xsock##*/X}"
                        break
                    fi
                done
                break
            fi
        done
    fi

    [[ -n "$user" && -n "$uid" && -n "$bus" ]] || return 1

    # Detect Wayland socket if present and owned by session user (ST-6)
    local wsock
    for wsock in "/run/user/${uid}"/wayland-[0-9]*; do
        if _socket_owned_by_uid "$wsock" "$uid"; then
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

    is_truthy "${VPN_GUI_NOTIFICATIONS:-1}" || return 0
    local backend
    backend="$(detect_notify_backend)"
    [[ "$backend" != "none" ]] || return 0

    case "$urgency" in
        low|normal|critical) ;;
        *) urgency="normal" ;;
    esac
    if [[ ! "$expire_ms" =~ ^[0-9]+$ ]]; then
        expire_ms=8000
    elif (( expire_ms > 60000 )); then
        expire_ms=60000
    fi

    local safe_title safe_body
    safe_title="$(sanitize_pango_markup "$title")"
    safe_body="$(sanitize_pango_markup "$body")"

    if is_truthy "${VPN_ADAPTER_DRY_RUN:-0}"; then
        printf '[dry-run] notify_desktop_user backend=%s urgency=%s title=%s\n' "$backend" "$urgency" "$safe_title"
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
            -- "$safe_title" "$safe_body" >/dev/null 2>&1 || true
    elif command -v su >/dev/null 2>&1; then
        su -s /bin/sh "$user" -c 'XDG_RUNTIME_DIR="$1" DBUS_SESSION_BUS_ADDRESS="$2" DISPLAY="$3" WAYLAND_DISPLAY="$4" timeout 3 notify-send -a devinfra-vpn -u "$5" -t "$6" -h "string:x-canonical-private-synchronous:devinfra-vpn" -- "$7" "$8"' \
            _ "/run/user/${uid}" "unix:path=${bus}" "$disp" "$wayland_disp" "$urgency" "$expire_ms" "$safe_title" "$safe_body" >/dev/null 2>&1 || true
    fi
}

# ------------------------------------------------------------------------------
# 5. Environment & Coexistence Detectors (D5: Docker, Foreign VPNs, System Proxy)
# ------------------------------------------------------------------------------
_bridge_has_physical_port() {
    local iface="$1"
    [[ -d "/sys/class/net/${iface}/brif" ]] || return 1
    local member
    for member in "/sys/class/net/${iface}/brif"/*; do
        [[ -e "$member" ]] || continue
        if [[ -e "/sys/class/net/$(basename "$member")/device" ]]; then
            return 0
        fi
    done
    return 1
}

# Prints "<iface> <cidr>" for Docker / Podman / CNI / Libvirt / LXD / Incus / VM bridges (IPv4 + IPv6)
detect_docker_bridges() {
    local mock_mode=0
    local ip_output="${VPN_MOCK_IP_ADDR_OUTPUT:-}"
    local ip6_output="${VPN_MOCK_IP6_ADDR_OUTPUT:-}"
    if [[ -n "$ip_output" || -n "$ip6_output" ]]; then
        mock_mode=1
    else
        command -v ip >/dev/null 2>&1 || return 0
        ip_output="$(ip -4 -o addr show 2>/dev/null || true)"
        ip6_output="$(ip -6 -o addr show scope global 2>/dev/null || true)"
    fi

    local combined=""
    [[ -n "$ip_output" ]] && combined+="${ip_output}"$'\n'
    [[ -n "$ip6_output" ]] && combined+="${ip6_output}"$'\n'
    [[ -n "$combined" ]] || return 0

    local _idx iface rest
    while read -r _idx iface rest; do
        [[ -n "${iface:-}" ]] || continue
        iface="${iface%:}"
        iface="${iface%%@*}"
        # Exclude router/physical LAN bridge names (br-lan) and bridges enslaving physical NICs
        [[ "$iface" == "br-lan" ]] && continue
        case "$iface" in
            docker0|docker*|br-*|podman*|cni*|virbr*|lxdbr*|incusbr*|lxcbr*|vboxnet*|vmnet*|mpqemubr*)
                if [[ "$mock_mode" -eq 0 ]] && _bridge_has_physical_port "$iface"; then
                    continue
                fi
                if [[ "$rest" =~ (^|[[:space:]])inet6?[[:space:]]+([^[:space:]]+) ]]; then
                    local cidr="${BASH_REMATCH[2]}"
                    # Skip IPv6 link-local addresses on bridges
                    [[ "${cidr,,}" == fe80:* ]] && continue
                    printf '%s %s\n' "$iface" "$cidr"
                fi
                ;;
        esac
    done <<< "$combined"
}

# Prints "<iface>" for UP foreign VPN/tunnel interfaces (excluding our own sing-tun and tunl*)
detect_foreign_vpns() {
    local tun_iface="${VPN_TUN_IFACE:-sing-tun}"
    local link_output="${VPN_MOCK_IP_LINK_OUTPUT:-}"
    if [[ -z "$link_output" ]]; then
        command -v ip >/dev/null 2>&1 || return 0
        link_output="$(ip -o link show 2>/dev/null || true)"
    fi
    [[ -n "$link_output" ]] || return 0

    local _idx iface rest flags
    while IFS=':' read -r _idx iface rest; do
        iface="${iface#"${iface%%[![:space:]]*}"}"
        iface="${iface%"${iface##*[![:space:]]}"}"
        iface="${iface%%@*}"
        [[ -n "$iface" && "$iface" != "$tun_iface" ]] || continue
        # Exclude kernel IPIP tunnel dummy interface (tunl0, tunl1, ...)
        case "$iface" in
            tunl*) continue ;;
        esac
        # Require UP flag and reject explicitly DOWN state (DOWN tailscale0 must never open CGNAT)
        flags=""
        if [[ "$rest" =~ \<([^>]+)\> ]]; then
            flags=",${BASH_REMATCH[1]},"
        fi
        [[ "$flags" == *",UP,"* ]] || continue
        [[ "$rest" == *" state DOWN"* ]] && continue

        case "$iface" in
            tailscale*|wg*|tun*|tap*|nordlynx*|ppp*|zt*|mullvad*|proton*|ovpn*|ipsec*|xfrm*|nebula*|cscotun*|gpd*|CloudflareWARP*)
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

    local session_user="" session_uid="" session_bus="" session_home=""
    if [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]]; then
        session_bus="$DBUS_SESSION_BUS_ADDRESS"
        session_home="${HOME:-/root}"
    elif (( EUID == 0 )); then
        local session=""
        session="$(discover_desktop_session 2>/dev/null || true)"
        if [[ -n "$session" ]]; then
            local _d _w
            IFS='|' read -r session_user session_uid session_bus _d _w <<< "$session"
            session_bus="unix:path=${session_bus}"
            session_home="$(getent passwd "$session_user" 2>/dev/null | cut -d: -f6 || true)"
        fi
    else
        session_home="${HOME:-/root}"
    fi

    if [[ -n "$session_bus" ]] && command -v gsettings >/dev/null 2>&1; then
        local gmode=""
        if [[ -n "$session_user" ]] && command -v runuser >/dev/null 2>&1; then
            if command -v timeout >/dev/null 2>&1; then
                gmode="$(runuser -u "$session_user" -- env "XDG_RUNTIME_DIR=/run/user/${session_uid}" "DBUS_SESSION_BUS_ADDRESS=${session_bus}" timeout 1 gsettings get org.gnome.system.proxy mode 2>/dev/null | tr -d "'" || true)"
            else
                gmode="$(runuser -u "$session_user" -- env "XDG_RUNTIME_DIR=/run/user/${session_uid}" "DBUS_SESSION_BUS_ADDRESS=${session_bus}" gsettings get org.gnome.system.proxy mode 2>/dev/null | tr -d "'" || true)"
            fi
        elif command -v timeout >/dev/null 2>&1; then
            gmode="$(DBUS_SESSION_BUS_ADDRESS="$session_bus" timeout 1 gsettings get org.gnome.system.proxy mode 2>/dev/null | tr -d "'" || true)"
        else
            gmode="$(DBUS_SESSION_BUS_ADDRESS="$session_bus" gsettings get org.gnome.system.proxy mode 2>/dev/null | tr -d "'" || true)"
        fi
        if [[ -n "$gmode" && "$gmode" != "none" ]]; then
            printf 'gnome:mode=%s\n' "$gmode"
        fi
    fi

    local kde_rc="${session_home:-/root}/.config/kioslaverc"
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

    local mock_ss=0
    local ss_out="${VPN_MOCK_SS_OUTPUT:-}"
    if [[ -n "$ss_out" ]]; then
        mock_ss=1
    else
        command -v ss >/dev/null 2>&1 || return 0
        ss_out="$(ss -Hlnptu 2>/dev/null || true)"
    fi
    [[ -n "$ss_out" ]] || return 0

    local wanted=" ${ports[*]} "
    local _c1 _c2 _c3 _c4 local_addr _c6 proc_field lport proc_name proc_pid cmdline
    local -A seen_ports=()

    while read -r _c1 _c2 _c3 _c4 local_addr _c6 proc_field; do
        [[ -n "${local_addr:-}" && "$local_addr" == *:* ]] || continue
        lport="${local_addr##*:}"
        [[ "$lport" =~ ^[0-9]+$ ]] || continue
        [[ "$wanted" == *" ${lport} "* ]] || continue

        proc_name=""
        proc_pid=""
        if [[ "${proc_field:-}" =~ \(\(\"([^\"]+)\",pid=([0-9]+) ]]; then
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
            elif (( EUID != 0 && mock_ss == 0 )); then
                printf '%s:unverified\n' "$lport"
            else
                printf '%s\n' "$lport"
            fi
        fi
    done <<< "$ss_out"
}
