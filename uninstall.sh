#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Clean Native Linux Host Uninstaller
#
# Sets mode=direct and removes roaming/sleep hooks BEFORE stopping units or
# tearing down dedicated DEVINFRA_* chains, refuses to remove vpn-ctl/LIB_DIR
# if teardown fails (unless --force), deletes empty DEVINFRA_* chains, restores
# saved rp_filter values, and revokes vpnstatus journal/account privileges.
# ==============================================================================
set -euo pipefail

ETC_DIR="${HOST_VPN_ETC_DIR:-/etc/devinfra-vpn}"
LIB_DIR="${HOST_VPN_LIB_DIR:-/usr/local/lib/devinfra-vpn}"
BIN_DIR="${HOST_VPN_BIN_DIR:-/usr/local/bin}"
STATE_DIR="${HOST_VPN_STATE_DIR:-/var/lib/devinfra-vpn}"
RUN_DIR="${HOST_VPN_RUN_DIR:-/run/devinfra-vpn}"
LOG_DIR="${HOST_VPN_LOG_DIR:-/var/log/devinfra-vpn}"
SYSTEMD_DIR="${HOST_VPN_SYSTEMD_DIR:-/etc/systemd/system}"
POLKIT_DIR="${HOST_VPN_POLKIT_DIR:-/usr/share/polkit-1/actions}"
NM_HOOK_DIR="${HOST_VPN_NM_HOOK_DIR:-/etc/NetworkManager/dispatcher.d}"
SLEEP_HOOK_DIR="${HOST_VPN_SLEEP_HOOK_DIR:-/usr/lib/systemd/system-sleep}"

SYSTEMD_UNITS=(
    devinfra-vpn.target
    devinfra-vpn-killswitch.service
    devinfra-vpn-killswitch-failclosed.service
    devinfra-sing-box.service
    devinfra-vpn-updater.service
    devinfra-vpn-updater.timer
    devinfra-vpn-watchdog.service
    devinfra-vpn-status.service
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

ALLOW_STAGE_NONROOT=0
if [[ "${VPN_INSTALL_ALLOW_NONROOT:-0}" == "1" && "$LIB_DIR" != "/usr/local/lib/devinfra-vpn" && "$ETC_DIR" != "/etc/devinfra-vpn" ]]; then
    ALLOW_STAGE_NONROOT=1
fi
if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 && "$ALLOW_STAGE_NONROOT" -ne 1 ]]; then
    echo "[uninstall] ERROR: Root privileges required. Run: sudo ./uninstall.sh" >&2
    exit 1
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] Would write mode=direct, remove hooks first, stop devinfra-vpn.target, run vpn-ctl teardown, delete empty DEVINFRA_* chains, restore rp_filter, remove systemd units, Polkit policy, and ${LIB_DIR} (including ubuntu_vpn package)."
    echo "[dry-run] Would remove vpnstatus from systemd-journal if present."
    [[ "$PURGE" -eq 1 ]] && echo "[dry-run] Would also remove vpnstatus user/group and purge ${ETC_DIR}, ${STATE_DIR}, and ${LOG_DIR}."
    exit 0
fi

# 1. OPS-05: Write mode=direct and remove roaming/sleep hooks BEFORE stopping units or tearing down rules
if [[ -d "$RUN_DIR" ]]; then
    _mode_tmp="${RUN_DIR}/mode.tmp.$$"
    printf 'direct\n' > "$_mode_tmp"
    chmod 0644 "$_mode_tmp"
    mv -f "$_mode_tmp" "${RUN_DIR}/mode"
fi
rm -f "${NM_HOOK_DIR}/90-devinfra-vpn"
rm -f "${SLEEP_HOOK_DIR}/devinfra-vpn-sleep"

# 2. Stop & disable all systemd units
if [[ "${VPN_INIT_BACKEND:-auto}" != "none" ]] && command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemctl stop \
        devinfra-vpn.target \
        devinfra-sing-box.service \
        devinfra-vpn-watchdog.service \
        devinfra-vpn-status.service \
        devinfra-vpn-updater.timer \
        devinfra-vpn-updater.service \
        devinfra-vpn-killswitch.service \
        devinfra-vpn-killswitch-failclosed.service 2>/dev/null || true
    systemctl disable \
        devinfra-vpn.target \
        devinfra-vpn-killswitch.service \
        devinfra-sing-box.service \
        devinfra-vpn-watchdog.service \
        devinfra-vpn-status.service \
        devinfra-vpn-updater.timer 2>/dev/null || true
fi

# 3. Tear down dedicated firewall/DNS rules — fail closed and keep tools intact if teardown fails (unless --force)
if [[ "$ALLOW_STAGE_NONROOT" -ne 1 ]]; then
    TEARDOWN_RC=0
    if [[ -x "${BIN_DIR}/vpn-ctl" ]]; then
        "${BIN_DIR}/vpn-ctl" teardown || TEARDOWN_RC=$?
    elif [[ -x "${LIB_DIR}/vpn-ctl.sh" ]]; then
        "${LIB_DIR}/vpn-ctl.sh" teardown || TEARDOWN_RC=$?
    else
        echo "[uninstall] WARNING: No vpn-ctl binary found; attempting direct DEVINFRA_* chain cleanup." >&2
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

    # 4. Flush and delete all dedicated DEVINFRA_* chains (never touches host chains)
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
        _delete_empty_chains "$IPT4" filter DEVINFRA_OUT DEVINFRA_BS DEVINFRA_FWD DEVINFRA_PROBE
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

# 6. Remove systemd units
for unit in "${SYSTEMD_UNITS[@]}"; do
    rm -f "${SYSTEMD_DIR}/${unit}"
done
if [[ "${VPN_INIT_BACKEND:-auto}" != "none" ]] && command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemctl daemon-reload 2>/dev/null || true
fi

# 7. Remove Polkit policy, symlinks, ubuntu_vpn package, and binaries
rm -f "${POLKIT_DIR}/io.devinfra.vpn.policy"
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
