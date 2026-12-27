#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Clean Native Linux Host Uninstaller
#
# Sets mode=direct and removes roaming/sleep hooks BEFORE stopping units or
# tearing down dedicated HOSTVPN_* chains, refuses to remove vpn-ctl/LIB_DIR
# if teardown fails (unless --force), deletes empty HOSTVPN_* chains, restores
# saved rp_filter values, and revokes vpnstatus journal/account privileges.
# ==============================================================================
set -euo pipefail

ETC_DIR="${HOST_VPN_ETC_DIR:-/etc/host-vpn}"
LIB_DIR="${HOST_VPN_LIB_DIR:-/usr/local/lib/host-vpn}"
BIN_DIR="${HOST_VPN_BIN_DIR:-/usr/local/bin}"
STATE_DIR="${HOST_VPN_STATE_DIR:-/var/lib/host-vpn}"
RUN_DIR="${HOST_VPN_RUN_DIR:-/run/host-vpn}"
LOG_DIR="${HOST_VPN_LOG_DIR:-/var/log/host-vpn}"
SYSTEMD_DIR="${HOST_VPN_SYSTEMD_DIR:-/etc/systemd/system}"
OPENRC_DIR="${HOST_VPN_OPENRC_DIR:-/etc/init.d}"
RUNIT_DIR="${HOST_VPN_RUNIT_DIR:-/etc/sv}"
if [[ -z "${HOST_VPN_RUNIT_SV_DIR:-}" && ! -d /var/service && -d /etc/service ]]; then
    RUNIT_SV_DIR="/etc/service"
else
    RUNIT_SV_DIR="${HOST_VPN_RUNIT_SV_DIR:-/var/service}"
fi
RUNIT_BOOT_DIR="${HOST_VPN_RUNIT_BOOT_DIR:-/etc/runit/core-services}"
SUPERVISOR_DIR="${HOST_VPN_SUPERVISOR_DIR:-/etc/supervisor/conf.d}"
POLKIT_DIR="${HOST_VPN_POLKIT_DIR:-/usr/share/polkit-1/actions}"
NM_HOOK_DIR="${HOST_VPN_NM_HOOK_DIR:-/etc/NetworkManager/dispatcher.d}"
SLEEP_HOOK_DIR="${HOST_VPN_SLEEP_HOOK_DIR:-/usr/lib/systemd/system-sleep}"
if [[ -z "${HOST_VPN_ELOGIND_HOOK_DIR:-}" && ! -d /usr/lib/elogind/system-sleep && -d /lib/elogind/system-sleep ]]; then
    ELOGIND_HOOK_DIR="/lib/elogind/system-sleep"
else
    ELOGIND_HOOK_DIR="${HOST_VPN_ELOGIND_HOOK_DIR:-/usr/lib/elogind/system-sleep}"
fi

SYSTEMD_UNITS=(
    host-vpn.target
    host-vpn-killswitch.service
    host-vpn-killswitch-failclosed.service
    host-vpn-sing-box.service
    host-vpn-updater.service
    host-vpn-updater.timer
    host-vpn-watchdog.service
    host-vpn-status.service
)
OPENRC_SERVICES=(
    host-vpn-killswitch
    host-vpn-sing-box
    host-vpn-watchdog
    host-vpn-status
    host-vpn
)
RUNIT_SERVICES=(
    host-vpn-sing-box
    host-vpn-watchdog
    host-vpn-status
)

PURGE=0
DRY_RUN=0
FORCE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --purge)   PURGE=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --force)   FORCE=1; shift ;;
        -h|--help)
            echo "Usage: sudo ./uninstall.sh [--purge] [--force] [--dry-run]"
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

for _p in "$ETC_DIR" "$LIB_DIR" "$BIN_DIR" "$STATE_DIR" "$RUN_DIR" "$LOG_DIR" \
    "$SYSTEMD_DIR" "$OPENRC_DIR" "$RUNIT_DIR" "$RUNIT_SV_DIR" "$RUNIT_BOOT_DIR" \
    "$SUPERVISOR_DIR" "$POLKIT_DIR" "$NM_HOOK_DIR" "$SLEEP_HOOK_DIR" "$ELOGIND_HOOK_DIR"; do
    if [[ "$_p" != /* || "$_p" == "/" || "$_p" == *$'\n'* || "$_p" == *$'\r'* ]]; then
        echo "[uninstall] ERROR: Invalid path override (must be single-line absolute non-root path)." >&2
        exit 1
    fi
done

_detect_uninstall_init() {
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

ALLOW_STAGE_NONROOT=0
if [[ "${VPN_INSTALL_ALLOW_NONROOT:-0}" == "1" && "$LIB_DIR" != "/usr/local/lib/host-vpn" && "$ETC_DIR" != "/etc/host-vpn" ]]; then
    ALLOW_STAGE_NONROOT=1
fi
if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 && "$ALLOW_STAGE_NONROOT" -ne 1 ]]; then
    echo "[uninstall] ERROR: Root privileges required. Run: sudo ./uninstall.sh" >&2
    exit 1
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] Would write mode=direct, remove roaming/sleep/elogind hooks first, stop systemd/openrc/runit/supervisor services, run vpn-ctl teardown (+ locale-sync revert fallback), delete nftables table inet host_vpn and empty HOSTVPN_* chains (incl. HOSTVPN_CP), restore rp_filter, remove init templates, Polkit policy, and ${LIB_DIR} (including ubuntu_vpn package)."
    echo "[dry-run] Would remove vpnstatus from systemd-journal if present."
    [[ "$PURGE" -eq 1 ]] && echo "[dry-run] Would also remove vpnstatus user/group and purge ${ETC_DIR}, ${STATE_DIR}, and ${LOG_DIR}."
    exit 0
fi

# 1. OPS-05: Write mode=direct and remove roaming/sleep/elogind hooks BEFORE stopping units or tearing down rules
if [[ -d "$RUN_DIR" ]]; then
    _mode_tmp="${RUN_DIR}/mode.tmp.$$"
    printf 'direct\n' > "$_mode_tmp"
    chmod 0644 "$_mode_tmp"
    mv -f "$_mode_tmp" "${RUN_DIR}/mode"
fi
rm -f "${NM_HOOK_DIR}/90-host-vpn"
rm -f "${SLEEP_HOOK_DIR}/host-vpn-sleep"
rm -f "${ELOGIND_HOOK_DIR}/host-vpn-sleep"

# 2. Stop & disable services across systemd, openrc, runit, and supervisor
UNINSTALL_INIT="$(_detect_uninstall_init)"
if [[ "$ALLOW_STAGE_NONROOT" -ne 1 && "$UNINSTALL_INIT" != "none" ]]; then
    case "$UNINSTALL_INIT" in
        systemd)
            if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
                systemctl stop \
                    host-vpn.target \
                    host-vpn-sing-box.service \
                    host-vpn-watchdog.service \
                    host-vpn-status.service \
                    host-vpn-updater.timer \
                    host-vpn-updater.service \
                    host-vpn-killswitch.service \
                    host-vpn-killswitch-failclosed.service 2>/dev/null || true
                systemctl disable \
                    host-vpn.target \
                    host-vpn-killswitch.service \
                    host-vpn-sing-box.service \
                    host-vpn-watchdog.service \
                    host-vpn-status.service \
                    host-vpn-updater.timer 2>/dev/null || true
            fi
            ;;
        openrc)
            if command -v rc-service >/dev/null 2>&1; then
                for _svc in host-vpn host-vpn-watchdog host-vpn-status host-vpn-sing-box host-vpn-killswitch; do
                    rc-service "$_svc" stop 2>/dev/null || true
                done
            fi
            if command -v rc-update >/dev/null 2>&1; then
                for _svc in host-vpn host-vpn-watchdog host-vpn-status host-vpn-sing-box; do
                    rc-update del "$_svc" default 2>/dev/null || true
                done
                rc-update del host-vpn-killswitch boot 2>/dev/null || true
            fi
            ;;
        runit)
            if command -v sv >/dev/null 2>&1; then
                for _svc in "${RUNIT_SERVICES[@]}"; do
                    if [[ -e "${RUNIT_SV_DIR}/${_svc}" || -L "${RUNIT_SV_DIR}/${_svc}" ]]; then
                        sv down "${RUNIT_SV_DIR}/${_svc}" 2>/dev/null || sv down "$_svc" 2>/dev/null || true
                    fi
                done
            fi
            ;;
        supervisor)
            if command -v supervisorctl >/dev/null 2>&1; then
                supervisorctl stop host-vpn: 2>/dev/null \
                    || supervisorctl stop host-vpn-watchdog host-vpn-status host-vpn-sing-box 2>/dev/null || true
            fi
            ;;
    esac
fi

# 3. Tear down dedicated firewall/DNS rules — fail closed and keep tools intact if teardown fails (unless --force)
if [[ "$ALLOW_STAGE_NONROOT" -ne 1 ]]; then
    TEARDOWN_RC=0
    if [[ -x "${BIN_DIR}/vpn-ctl" ]]; then
        "${BIN_DIR}/vpn-ctl" teardown || TEARDOWN_RC=$?
    elif [[ -x "${LIB_DIR}/vpn-ctl.sh" ]]; then
        "${LIB_DIR}/vpn-ctl.sh" teardown || TEARDOWN_RC=$?
    else
        echo "[uninstall] WARNING: No vpn-ctl binary found; attempting direct HOSTVPN_* chain cleanup." >&2
    fi

    if [[ "$TEARDOWN_RC" -ne 0 && "$FORCE" -ne 1 ]]; then
        cat >&2 <<EOF
[uninstall] ERROR: 'vpn-ctl teardown' failed (rc=${TEARDOWN_RC}).
[uninstall] Refusing to delete ${BIN_DIR}/vpn-ctl, ${LIB_DIR}, or ${RUN_DIR} so you are not locked out.
[uninstall] Remediation / rollback steps:
  1. Retry teardown : sudo ${BIN_DIR}/vpn-ctl teardown
  2. Inspect chains : sudo iptables -S OUTPUT && sudo iptables -t nat -S OUTPUT && sudo ip6tables -S OUTPUT
  3. Inspect routes : ip rule show
  4. Force removal  : sudo ./uninstall.sh --force  (only after confirming host firewall is clean)
EOF
        exit 1
    fi

    # 3b. Fallback locale-sync revert if vpn-ctl teardown did not already clear locale_sync.orig.json
    if [[ -f "${STATE_DIR}/locale_sync.orig.json" && -f "${LIB_DIR}/ubuntu_vpn/ctl.py" ]] && command -v python3 >/dev/null 2>&1; then
        HOST_VPN_ETC_DIR="$ETC_DIR" \
        HOST_VPN_LIB_DIR="$LIB_DIR" \
        HOST_VPN_STATE_DIR="$STATE_DIR" \
        HOST_VPN_RUN_DIR="$RUN_DIR" \
        HOST_VPN_LOG_DIR="$LOG_DIR" \
            python3 -E -s -S "${LIB_DIR}/ubuntu_vpn/ctl.py" locale-sync revert 2>/dev/null \
            || echo "[uninstall] WARNING: locale-sync revert fallback failed; check ${STATE_DIR}/locale_sync.orig.json" >&2
    fi

    # 4. Delete dedicated nftables table (never flush ruleset!) and flush/delete HOSTVPN_* chains
    NFT_BIN="${VPN_NFT_BIN:-nft}"
    if command -v "$NFT_BIN" >/dev/null 2>&1; then
        "$NFT_BIN" delete table inet host_vpn 2>/dev/null || true
    fi

    _delete_empty_chains() {
        local bin="$1" table="$2"
        shift 2
        command -v "$bin" >/dev/null 2>&1 || return 0
        local ch
        for ch in "$@"; do
            if "$bin" -w 5 -t "$table" -S "$ch" >/dev/null 2>&1; then
                "$bin" -w 5 -t "$table" -F "$ch" 2>/dev/null || true
                "$bin" -w 5 -t "$table" -X "$ch" 2>/dev/null || true
            fi
        done
    }

    IPT4=""
    for _cand in "${VPN_IPTABLES_BIN:-}" iptables-nft iptables-legacy iptables; do
        [[ -n "$_cand" ]] && command -v "$_cand" >/dev/null 2>&1 && { IPT4="$_cand"; break; }
    done
    IPT6=""
    if [[ -n "${VPN_IP6TABLES_BIN:-}" ]]; then
        IPT6="$VPN_IP6TABLES_BIN"
    else
        case "$IPT4" in
            *iptables-nft)    IPT6="${IPT4/iptables-nft/ip6tables-nft}" ;;
            *iptables-legacy) IPT6="${IPT4/iptables-legacy/ip6tables-legacy}" ;;
            *)                IPT6="ip6tables" ;;
        esac
    fi
    if [[ -n "$IPT4" ]]; then
        for _parent_chain in "OUTPUT:HOSTVPN_OUT" "FORWARD:HOSTVPN_FWD"; do
            _p="${_parent_chain%%:*}"
            _c="${_parent_chain#*:}"
            while "$IPT4" -w 5 -t filter -D "$_p" -j "$_c" 2>/dev/null; do :; done
        done
        for _parent_chain in "OUTPUT:HOSTVPN_DNS_NAT" "POSTROUTING:HOSTVPN_MASQ"; do
            _p="${_parent_chain%%:*}"
            _c="${_parent_chain#*:}"
            while "$IPT4" -w 5 -t nat -D "$_p" -j "$_c" 2>/dev/null; do :; done
        done
        while "$IPT4" -w 5 -t mangle -D FORWARD -j HOSTVPN_MSS 2>/dev/null; do :; done
        _delete_empty_chains "$IPT4" filter HOSTVPN_OUT HOSTVPN_BS HOSTVPN_CP HOSTVPN_FWD HOSTVPN_PROBE
        _delete_empty_chains "$IPT4" nat HOSTVPN_DNS_NAT HOSTVPN_MASQ
        _delete_empty_chains "$IPT4" mangle HOSTVPN_MSS
    fi
    if [[ -n "$IPT6" ]] && command -v "$IPT6" >/dev/null 2>&1; then
        for _parent_chain in "OUTPUT:HOSTVPN_OUT6" "FORWARD:HOSTVPN_FWD6"; do
            _p="${_parent_chain%%:*}"
            _c="${_parent_chain#*:}"
            while "$IPT6" -w 5 -t filter -D "$_p" -j "$_c" 2>/dev/null; do :; done
        done
        while "$IPT6" -w 5 -t mangle -D FORWARD -j HOSTVPN_MSS6 2>/dev/null; do :; done
        _delete_empty_chains "$IPT6" filter HOSTVPN_OUT6 HOSTVPN_FWD6
        _delete_empty_chains "$IPT6" mangle HOSTVPN_MSS6
    fi

    # === BEGIN LEGACY DEVINFRA CLEANUP ===
    # Also delete leftover legacy devinfra_vpn nftables table and DEVINFRA_* chains (never flush ruleset or -F OUTPUT).
    if command -v "$NFT_BIN" >/dev/null 2>&1; then
        "$NFT_BIN" delete table inet devinfra_vpn 2>/dev/null || true
    fi
    if [[ -n "$IPT4" ]]; then
        for _parent_chain in "OUTPUT:DEVINFRA_OUT" "FORWARD:DEVINFRA_FWD"; do
            _p="${_parent_chain%%:*}"
            _c="${_parent_chain#*:}"
            while "$IPT4" -w 5 -t filter -D "$_p" -j "$_c" 2>/dev/null; do :; done
        done
        for _parent_chain in "OUTPUT:DEVINFRA_DNS_NAT" "POSTROUTING:DEVINFRA_MASQ"; do
            _p="${_parent_chain%%:*}"
            _c="${_parent_chain#*:}"
            while "$IPT4" -w 5 -t nat -D "$_p" -j "$_c" 2>/dev/null; do :; done
        done
        while "$IPT4" -w 5 -t mangle -D FORWARD -j DEVINFRA_MSS 2>/dev/null; do :; done
        _delete_empty_chains "$IPT4" filter DEVINFRA_OUT DEVINFRA_BS DEVINFRA_CP DEVINFRA_FWD DEVINFRA_PROBE
        _delete_empty_chains "$IPT4" nat DEVINFRA_DNS_NAT DEVINFRA_MASQ
        _delete_empty_chains "$IPT4" mangle DEVINFRA_MSS
    fi
    if [[ -n "$IPT6" ]] && command -v "$IPT6" >/dev/null 2>&1; then
        for _parent_chain in "OUTPUT:DEVINFRA_OUT6" "FORWARD:DEVINFRA_FWD6"; do
            _p="${_parent_chain%%:*}"
            _c="${_parent_chain#*:}"
            while "$IPT6" -w 5 -t filter -D "$_p" -j "$_c" 2>/dev/null; do :; done
        done
        while "$IPT6" -w 5 -t mangle -D FORWARD -j DEVINFRA_MSS6 2>/dev/null; do :; done
        _delete_empty_chains "$IPT6" filter DEVINFRA_OUT6 DEVINFRA_FWD6
        _delete_empty_chains "$IPT6" mangle DEVINFRA_MSS6
    fi
    # === END LEGACY DEVINFRA CLEANUP ===

    # 5. Restore saved rp_filter values if recorded by vpn-ctl
    if [[ -r "${RUN_DIR}/rp_filter.orig" && ! -L "${RUN_DIR}/rp_filter.orig" ]] && command -v sysctl >/dev/null 2>&1; then
        while IFS= read -r _rpln || [[ -n "$_rpln" ]]; do
            _rpln="${_rpln%$'\r'}"
            if [[ "$_rpln" =~ ^net\.ipv4\.conf\.[a-zA-Z0-9._-]+\.rp_filter=[012]$ ]]; then
                sysctl -w "$_rpln" >/dev/null 2>&1 || echo "[uninstall] WARNING: Failed to restore ${_rpln}" >&2
            fi
        done < "${RUN_DIR}/rp_filter.orig"
    fi
fi

# 6. Remove systemd, openrc, runit, and supervisor service templates
for unit in "${SYSTEMD_UNITS[@]}"; do
    rm -f "${SYSTEMD_DIR}/${unit}"
done
if [[ "$ALLOW_STAGE_NONROOT" -ne 1 && "$UNINSTALL_INIT" == "systemd" ]] && command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemctl daemon-reload 2>/dev/null || true
fi

for _svc in "${OPENRC_SERVICES[@]}"; do
    rm -f "${OPENRC_DIR}/${_svc}"
done

for _svc in "${RUNIT_SERVICES[@]}"; do
    rm -f "${RUNIT_SV_DIR}/${_svc}"
    rm -rf "${RUNIT_DIR}/${_svc}"
done
rm -f "${RUNIT_BOOT_DIR}/host-vpn-killswitch.sh"

rm -f "${SUPERVISOR_DIR}/host-vpn.conf"
if [[ "$ALLOW_STAGE_NONROOT" -ne 1 && "$UNINSTALL_INIT" == "supervisor" ]] && command -v supervisorctl >/dev/null 2>&1; then
    supervisorctl reread 2>/dev/null || true
    supervisorctl update 2>/dev/null || true
fi

# 7. Remove Polkit policy, symlinks, ubuntu_vpn package, and binaries
rm -f "${POLKIT_DIR}/io.hostvpn.vpn.policy"
rm -f "${BIN_DIR}/vpn-ctl" "${BIN_DIR}/vpn-diag"
rm -rf "${LIB_DIR}/ubuntu_vpn" "${LIB_DIR}" "${RUN_DIR}"

# 8. D4 / V3-NEW-07: Remove vpnstatus from systemd-journal on uninstall; remove account/group on --purge
if [[ "$(id -u)" -eq 0 && "$ALLOW_STAGE_NONROOT" -ne 1 ]]; then
    if id -u vpnstatus >/dev/null 2>&1; then
        if id -nG vpnstatus 2>/dev/null | tr ' ' '\n' | grep -qx 'systemd-journal'; then
            if command -v gpasswd >/dev/null 2>&1; then
                gpasswd -d vpnstatus systemd-journal || echo "[uninstall] WARNING: Failed to remove vpnstatus from systemd-journal" >&2
            fi
        fi
        if [[ "$PURGE" -eq 1 ]]; then
            if command -v userdel >/dev/null 2>&1; then
                userdel vpnstatus || echo "[uninstall] WARNING: Failed to delete vpnstatus user" >&2
            elif command -v deluser >/dev/null 2>&1; then
                deluser vpnstatus || echo "[uninstall] WARNING: Failed to delete vpnstatus user" >&2
            fi
        fi
    fi
    if [[ "$PURGE" -eq 1 ]] && getent group vpnstatus >/dev/null 2>&1; then
        if command -v groupdel >/dev/null 2>&1; then
            groupdel vpnstatus || echo "[uninstall] WARNING: Failed to delete vpnstatus group" >&2
        elif command -v delgroup >/dev/null 2>&1; then
            delgroup vpnstatus || echo "[uninstall] WARNING: Failed to delete vpnstatus group" >&2
        fi
    fi
fi

if [[ "$PURGE" -eq 1 ]]; then
    rm -rf "${ETC_DIR}" "${STATE_DIR}" "${LOG_DIR}"
    echo "[uninstall] Purged config, state, and log directories."
else
    echo "[uninstall] Preserved ${ETC_DIR}/vpn.env (re-run with --purge to delete configs)."
fi

echo "[uninstall] host-vpn removed cleanly; direct ISP networking restored."
